"""Inventory and durable commands for locally prepared observer hosts.

Host telemetry is administrative evidence only. This module never enrolls a
probe, accepts traffic reports, changes fleet policy, or updates node health.
The caller authorizes management actions; host polls use a separate bearer.
"""
from contextlib import contextmanager
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
import unicodedata
import uuid
from urllib.parse import urlsplit

from fastapi import HTTPException

from . import config as c


POLL_SUFFIX = '/api/admin/wg-fleet/observer-hosts/poll'
MAX_BODY_BYTES = 512 * 1024
MAX_INSTALLATIONS = 256
MAX_BATCH = 64
MAX_JOBS = 100
FRESH_SECONDS = 180
MAX_INTEGER = 2**63 - 1
ACTIONS = frozenset({'observer_host_enroll', 'observer_host_revoke',
                     'observer_host_jobs', 'observer_host_cancel',
                     'observer_host_plan', 'observer_host_batch_cancel'})
RESULT_ERRORS = frozenset({
    'local_configuration_invalid', 'installation_changed', 'assignment_changed',
    'release_unavailable', 'release_invalid', 'downgrade_refused', 'install_failed',
    'upgrade_failed', 'recovery_failed', 'operation_interrupted',
    'result_unconfirmed', 'agent_error',
})
INSTALLATION_STATES = frozenset({'prepared', 'installed', 'recovery_required', 'invalid'})
JOB_ACTIONS = frozenset({'install', 'upgrade', 'recover'})
ACTION_STATUS = {'install': 'prepared', 'upgrade': 'installed', 'recover': 'recovery_required'}
RESULT_STATES = frozenset({'succeeded', 'failed', 'interrupted'})
OUTSTANDING = ('queued', 'delivered')
JOB_STATES = (*OUTSTANDING, 'succeeded', 'failed', 'interrupted', 'cancelled', 'unconfirmed')
BASE_BINDING = frozenset({'server_id', 'server_version', 'probe_id', 'generation'})
ENDPOINT_BINDING = BASE_BINDING | {'endpoint_id', 'endpoint_version'}
INSTALLATION_FIELDS = frozenset({
    'id', 'kind', 'name', 'binding', 'fingerprint', 'status', 'release',
    'timer_enabled', 'timer_active', 'error_code',
})
JOB_PUBLIC = ('id', 'installation_id', 'action', 'release', 'state',
              'error_code', 'created', 'updated')


def _reject(code, status=409):
    raise HTTPException(status, 'wg_observer_host_' + code)


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False)


def _fields(value, required, optional=()):
    if not isinstance(value, dict) or not set(required) <= value.keys() or value.keys() - set(required) - set(optional):
        _reject('invalid', 422)


def _integer(value):
    if type(value) is not int or not 1 <= value <= MAX_INTEGER:
        _reject('invalid', 422)
    return value


def _uuid(value):
    try:
        if not isinstance(value, str) or str(uuid.UUID(value)) != value:
            raise ValueError()
    except ValueError:
        _reject('invalid', 422)
    return value


def _identity(value, maximum=128):
    if (not isinstance(value, str) or len(value) > maximum
            or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]*', value) is None):
        _reject('invalid', 422)
    return value


def _installation_id(value):
    if not isinstance(value, str) or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', value) is None:
        _reject('invalid', 422)
    return value


def _digest(value):
    if not isinstance(value, str) or re.fullmatch('[0-9a-f]{64}', value) is None:
        _reject('invalid', 422)
    return value


def _release(value):
    if not isinstance(value, str) or re.fullmatch(r'v(0|[1-9][0-9]{0,5})\.[0-9]{3}', value) is None:
        _reject('invalid', 422)
    return value


def _name(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 80
            or any(unicodedata.category(char).startswith('C') for char in value)
            or not value.strip()):
        _reject('invalid', 422)
    return value.strip()


def _fresh(stamp, now):
    return stamp is not None and 0 <= now - stamp <= FRESH_SECONDS


@contextmanager
def _atomic(conn):
    """Keep standalone calls atomic without committing the caller's work."""
    owns = not conn.in_transaction
    if owns:
        conn.execute('BEGIN IMMEDIATE')
    else:
        conn.execute('SAVEPOINT wg_observer_action')
    try:
        yield
    except BaseException:
        if owns:
            conn.rollback()
        else:
            conn.execute('ROLLBACK TO wg_observer_action')
            conn.execute('RELEASE wg_observer_action')
        raise
    else:
        if owns:
            conn.commit()
        else:
            conn.execute('RELEASE wg_observer_action')


def create_schema(conn):
    """Additive schema; no executescript or implicit migration commit."""
    statements = (
        """CREATE TABLE IF NOT EXISTS wg_observer_hosts (
            id TEXT PRIMARY KEY, name TEXT NOT NULL,
            version INTEGER NOT NULL CHECK(version>0),
            generation INTEGER NOT NULL CHECK(generation>0),
            status TEXT NOT NULL CHECK(status IN ('active','revoked')),
            token_hash TEXT NOT NULL UNIQUE, created INTEGER NOT NULL,
            updated INTEGER NOT NULL, last_seen INTEGER,
            last_sequence INTEGER NOT NULL DEFAULT 0 CHECK(last_sequence>=0),
            request_hash TEXT, response TEXT)""",
        """CREATE TABLE IF NOT EXISTS wg_observer_installations (
            host_id TEXT NOT NULL REFERENCES wg_observer_hosts(id),
            id TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('server','endpoint')),
            name TEXT NOT NULL, binding TEXT NOT NULL, fingerprint TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('prepared','installed','recovery_required','invalid')),
            release TEXT, timer_enabled INTEGER, timer_active INTEGER, error_code TEXT,
            reported_at INTEGER NOT NULL, present INTEGER NOT NULL CHECK(present IN (0,1)),
            owner_key TEXT, PRIMARY KEY(host_id,id))""",
        """CREATE UNIQUE INDEX IF NOT EXISTS wg_observer_owner
            ON wg_observer_installations(owner_key) WHERE owner_key IS NOT NULL""",
        """CREATE TABLE IF NOT EXISTS wg_observer_jobs (
            id TEXT PRIMARY KEY, host_id TEXT NOT NULL REFERENCES wg_observer_hosts(id),
            generation INTEGER NOT NULL, installation_id TEXT NOT NULL,
            action TEXT NOT NULL CHECK(action IN ('install','upgrade','recover')),
            release TEXT, fingerprint TEXT NOT NULL, kind TEXT NOT NULL,
            binding TEXT NOT NULL, state TEXT NOT NULL
                CHECK(state IN ('queued','delivered','succeeded','failed','interrupted','cancelled','unconfirmed')),
            error_code TEXT, created INTEGER NOT NULL, updated INTEGER NOT NULL,
            delivery TEXT,
            FOREIGN KEY(host_id,installation_id) REFERENCES wg_observer_installations(host_id,id))""",
        """CREATE UNIQUE INDEX IF NOT EXISTS wg_observer_one_outstanding
            ON wg_observer_jobs(host_id,installation_id) WHERE state IN ('queued','delivered')""",
        """CREATE UNIQUE INDEX IF NOT EXISTS wg_observer_one_delivered
            ON wg_observer_jobs(host_id) WHERE state='delivered'""",
        """CREATE INDEX IF NOT EXISTS wg_observer_job_queue
            ON wg_observer_jobs(host_id,state,created)""",
        """CREATE INDEX IF NOT EXISTS wg_observer_job_history
            ON wg_observer_jobs(host_id,created) WHERE state NOT IN ('queued','delivered')""",
        """CREATE TABLE IF NOT EXISTS wg_observer_batches (
            id TEXT PRIMARY KEY,host_id TEXT NOT NULL REFERENCES wg_observer_hosts(id),
            generation INTEGER NOT NULL CHECK(generation>0),version INTEGER NOT NULL CHECK(version>0),
            state TEXT NOT NULL CHECK(state IN ('active','paused','finished')),
            action TEXT NOT NULL CHECK(action IN ('install','upgrade','recover')),release TEXT,
            created INTEGER NOT NULL,updated INTEGER NOT NULL,stop_job_id TEXT REFERENCES wg_observer_jobs(id),
            stop_reason TEXT CHECK(stop_reason IN ('failed','interrupted','unconfirmed','cancelled','host_revoked','generation_changed')),
            release_check TEXT)""",
        """CREATE TABLE IF NOT EXISTS wg_observer_batch_jobs (
            job_id TEXT PRIMARY KEY REFERENCES wg_observer_jobs(id),
            batch_id TEXT NOT NULL REFERENCES wg_observer_batches(id),
            ordinal INTEGER NOT NULL CHECK(ordinal>=0 AND ordinal<64),UNIQUE(batch_id,ordinal))""",
        """CREATE INDEX IF NOT EXISTS wg_observer_batch_queue
            ON wg_observer_batches(host_id,state,created)""",
        """CREATE INDEX IF NOT EXISTS wg_observer_batch_history
            ON wg_observer_batches(host_id,created) WHERE state='finished'""",
    )
    for statement in statements:
        conn.execute(statement)


class _Bindings:
    """Only registration metadata, cached for this database snapshot."""

    def __init__(self, conn):
        self.conn, self.cache = conn, {}

    def current(self, kind, binding):
        target = binding['server_id'] if kind == 'server' else binding['endpoint_id']
        key = (kind, target)
        if key not in self.cache:
            if kind == 'server':
                raw = self.conn.execute("""SELECT s.id AS server_id,s.protocol,s.version AS node_version,
                    COALESCE(n.archived,0) AS archived,p.server_version,p.probe_id,p.generation,p.revoked_at
                    FROM servers s LEFT JOIN wg_fleet_probes p ON p.server_id=s.id
                    LEFT JOIN wg_fleet_nodes n ON n.server_id=s.id WHERE s.id=?""", (target,)).fetchone()
            else:
                raw = self.conn.execute("""SELECT e.id AS endpoint_id,e.server_id,e.version AS current_endpoint_version,
                    e.family,e.address,e.port,e.enabled,s.protocol,s.version AS node_version,
                    COALESCE(n.archived,0) AS archived,p.server_id AS registration_server_id,
                    p.server_version,p.endpoint_version,
                    p.probe_id,p.generation,p.revoked_at
                    FROM wg_fleet_endpoint_alternates e JOIN servers s ON s.id=e.server_id
                    LEFT JOIN wg_fleet_endpoint_probes p ON p.endpoint_id=e.id
                    LEFT JOIN wg_fleet_nodes n ON n.server_id=s.id WHERE e.id=?""", (target,)).fetchone()
            self.cache[key] = dict(raw) if raw else None
        row = self.cache[key]
        if not row or row['probe_id'] is None:
            return 'missing', None
        if (row['server_id'] != binding['server_id'] or row['probe_id'] != binding['probe_id']
                or row['generation'] != binding['generation']):
            return 'changed', None
        if row['revoked_at'] is not None:
            return 'revoked', None
        if (row['protocol'] != 'wg' or row['archived']
                or row['server_version'] != row['node_version']):
            return 'changed', None
        assignment = {key: row[key] for key in BASE_BINDING}
        if kind == 'server':
            # carry_version rebases descriptive metadata without changing the
            # local config, credential, sequence binding or probe incarnation.
            if binding['server_version'] > row['server_version']:
                return 'changed', None
        else:
            if (not row['enabled'] or row['registration_server_id'] != row['server_id']
                    or row['endpoint_version'] != row['current_endpoint_version']
                    or any(binding[key] != row[key] for key in ('server_version', 'endpoint_version'))):
                return 'changed', None
            assignment.update(schema_version=2, endpoint_id=row['endpoint_id'],
                              endpoint_version=row['endpoint_version'],
                              endpoint={key: row[key] for key in ('family', 'address', 'port')})
        return 'current', assignment


def _owner_key(kind, binding):
    target = binding['server_id'] if kind == 'server' else binding['endpoint_id']
    return _json([kind, target, binding['probe_id'], binding['generation']])


def _job_public(row):
    return {key: row[key] for key in JOB_PUBLIC}


def _batch_public(conn, row):
    jobs = conn.execute("""SELECT j.id,j.state FROM wg_observer_batch_jobs m
        JOIN wg_observer_jobs j ON j.id=m.job_id WHERE m.batch_id=? ORDER BY m.ordinal""", (row['id'],)).fetchall()
    counts = dict.fromkeys(JOB_STATES, 0)
    for job in jobs:
        counts[job['state']] += 1
    return {key: row[key] for key in ('id', 'generation', 'version', 'state', 'action', 'release',
                                    'created', 'updated', 'stop_job_id', 'stop_reason')} | {
        'job_ids': [job['id'] for job in jobs], 'counts': counts,
        'release_check': json.loads(row['release_check']) if row['release_check'] else None,
        'commit_pinned': False,
    }


def batch_snapshot(conn, host_id, batch_id):
    """Fetch current history independently of the bounded host projection."""
    row = conn.execute('SELECT * FROM wg_observer_batches WHERE host_id=? AND id=?',
                       (host_id, batch_id)).fetchone()
    if row is None:
        _reject('batch_missing', 404)
    return _batch_public(conn, row)


def _batches(conn, host_id):
    rows = conn.execute("""SELECT * FROM wg_observer_batches WHERE host_id=?
        AND state IN ('active','paused') ORDER BY created DESC,rowid DESC""", (host_id,)).fetchall()
    if len(rows) < MAX_JOBS:
        rows += conn.execute("""SELECT * FROM wg_observer_batches WHERE host_id=? AND state='finished'
            ORDER BY created DESC,rowid DESC LIMIT ?""", (host_id, MAX_JOBS - len(rows))).fetchall()
    return [_batch_public(conn, row) for row in rows]


def _sync_batch(conn, batch_id, now, *, reason=None, job_id=None):
    """Called once per real transition, never for replayed terminal receipts."""
    row = conn.execute('SELECT * FROM wg_observer_batches WHERE id=?', (batch_id,)).fetchone()
    if row is None:
        return
    counts = _batch_public(conn, row)['counts']
    first_reason = row['stop_reason'] or reason
    first_job = row['stop_job_id'] if row['stop_reason'] else job_id
    if not counts['queued'] and not counts['delivered']:
        state = 'finished'
    elif counts['queued'] and (row['state'] == 'paused' or first_reason in ('failed', 'interrupted', 'unconfirmed')):
        state = 'paused'
    else:
        state = 'active'
    conn.execute("""UPDATE wg_observer_batches SET version=version+1,state=?,updated=?,
        stop_reason=?,stop_job_id=? WHERE id=?""", (state, now, first_reason, first_job, batch_id))


def _job_batch_changed(conn, job_id, now, *, reason=None):
    row = conn.execute('SELECT batch_id FROM wg_observer_batch_jobs WHERE job_id=?', (job_id,)).fetchone()
    if row:
        _sync_batch(conn, row['batch_id'], now, reason=reason, job_id=job_id if reason else None)


def _checked_batch(conn, host, payload):
    bid = _uuid(payload['batch_id'])
    row = conn.execute('SELECT * FROM wg_observer_batches WHERE host_id=? AND id=?', (host['id'], bid)).fetchone()
    if row is None:
        _reject('batch_missing', 404)
    if row['version'] != _integer(payload['batch_version']) or row['generation'] != host['generation']:
        _reject('batch_changed')
    return row


def _cancel_batch(conn, host, payload, now):
    batch = _checked_batch(conn, host, payload)
    changed = conn.execute("""UPDATE wg_observer_jobs SET state='cancelled',updated=? WHERE state='queued'
        AND id IN (SELECT job_id FROM wg_observer_batch_jobs WHERE batch_id=?)""", (now, batch['id'])).rowcount
    if changed:
        _sync_batch(conn, batch['id'], now, reason='cancelled')
        conn.execute('UPDATE wg_observer_hosts SET version=version+1,updated=? WHERE id=?', (now, host['id']))
    return {'host': _host_public(conn, _host(conn, host['id']), _Bindings(conn), now),
            'batch': batch_snapshot(conn, host['id'], batch['id'])}


def _installation_public(row, bindings):
    binding = json.loads(row['binding'])
    status, _ = bindings.current(row['kind'], binding)
    return {
        'id': row['id'], 'kind': row['kind'], 'name': row['name'], 'binding': binding,
        'fingerprint': row['fingerprint'],
        'status': row['status'] if row['present'] else 'invalid',
        'release': row['release'],
        'timer_enabled': None if row['timer_enabled'] is None else bool(row['timer_enabled']),
        'timer_active': None if row['timer_active'] is None else bool(row['timer_active']),
        'error_code': row['error_code'] if row['present'] else 'installation_changed',
        'reported_at': row['reported_at'], 'binding_status': status,
    }


def _host_public(conn, row, bindings, now):
    installations = conn.execute("""SELECT i.* FROM wg_observer_installations i
        WHERE i.host_id=? AND (i.present=1 OR EXISTS(
            SELECT 1 FROM wg_observer_jobs j WHERE j.host_id=i.host_id AND j.installation_id=i.id
                AND j.state IN ('queued','delivered'))) ORDER BY i.id""", (row['id'],)).fetchall()
    jobs = conn.execute("""SELECT * FROM wg_observer_jobs WHERE host_id=?
        AND state IN ('queued','delivered') ORDER BY created DESC,rowid DESC LIMIT ?""",
        (row['id'], MAX_JOBS)).fetchall()
    if len(jobs) < MAX_JOBS:
        jobs += conn.execute("""SELECT * FROM wg_observer_jobs WHERE host_id=?
            AND state NOT IN ('queued','delivered') ORDER BY created DESC,rowid DESC LIMIT ?""",
            (row['id'], MAX_JOBS - len(jobs))).fetchall()
    return {key: row[key] for key in ('id', 'name', 'version', 'generation', 'status', 'last_seen')} | {
        'online': row['status'] == 'active' and _fresh(row['last_seen'], now),
        'installations': [_installation_public(item, bindings) for item in installations],
        'jobs': [_job_public(item) for item in jobs],
        'batches': _batches(conn, row['id']),
    }


def _host(conn, host_id):
    row = conn.execute('SELECT * FROM wg_observer_hosts WHERE id=?', (host_id,)).fetchone()
    if row is None:
        _reject('missing', 404)
    return dict(row)


def snapshot(conn):
    """Read-only projection; hosts being online never makes a tunnel healthy."""
    owns_read = not conn.in_transaction
    if owns_read:
        conn.execute('BEGIN')
    try:
        now, bindings = int(time.time()), _Bindings(conn)
        return [_host_public(conn, row, bindings, now) for row in
                conn.execute('SELECT * FROM wg_observer_hosts ORDER BY created,id').fetchall()]
    finally:
        if owns_read:
            conn.rollback()


def _setup(row):
    value = c.PUBLIC_URL.rstrip('/')
    try:
        parsed = urlsplit(value)
        if (not c.SECURE_COOKIE or parsed.scheme != 'https' or not parsed.hostname
                or parsed.username or parsed.password or parsed.query or parsed.fragment
                or re.fullmatch(r'(?:/[A-Za-z0-9_-]+)*', parsed.path) is None
                or any(ch.isspace() or ord(ch) < 32 or ch == '\\' for ch in value)):
            raise ValueError()
        parsed.port
    except ValueError:
        _reject('inactive')
    poll_url = value + POLL_SUFFIX
    return {'schema_version': 1, 'poll_url': poll_url, 'config_template': {
        'schema_version': 1, 'host_id': row['id'], 'generation': row['generation'],
        'poll_url': poll_url, 'token_file': '<PRIVATE_HOST_TOKEN_FILE>',
        'state_file': '<PERSISTENT_HOST_STATE_FILE>', 'installations': [],
    }, 'required_inputs': ['token_file', 'state_file', 'installations'], 'instructions': [
        'Установите агент на отдельном подготовленном хосте наблюдения из доверенного выпуска.',
        'Сохраните токен отдельным приватным файлом 0600; не передавайте его в аргументе команды.',
        'Разрешите только существующие локальные установки: id, kind, name и config_file.',
        'Технический peer, namespace, WireGuard и SSH-доступ чтения метрик подготавливаются локально.',
        'Агент не передаёт Shop приватные ключи, конфигурации WireGuard или локальные пути.',
        'Установка службы и её состояние не подтверждают прохождение трафика: нужен свежий отчёт probe.',
    ]}


def _checked_host(conn, payload, *, active=True):
    host = _host(conn, _uuid(payload['id']))
    if _integer(payload['version']) != host['version']:
        _reject('changed')
    if active and host['status'] != 'active':
        _reject('inactive')
    return host


def _invalidate_jobs(conn, host_id, now, *, reason='host_revoked'):
    affected = conn.execute("""SELECT DISTINCT m.batch_id FROM wg_observer_batch_jobs m
        JOIN wg_observer_jobs j ON j.id=m.job_id WHERE j.host_id=? AND j.state IN ('queued','delivered')""",
        (host_id,)).fetchall()
    conn.execute("""UPDATE wg_observer_jobs SET state='cancelled',error_code=NULL,updated=?
        WHERE host_id=? AND state='queued'""", (now, host_id))
    conn.execute("""UPDATE wg_observer_jobs SET state='unconfirmed',error_code='result_unconfirmed',updated=?
        WHERE host_id=? AND state='delivered'""", (now, host_id))
    for row in affected:
        _sync_batch(conn, row['batch_id'], now, reason=reason)


def _enroll(conn, payload, now):
    _fields(payload, {'name'}, {'id', 'version'})
    if ('id' in payload) != ('version' in payload):
        _reject('invalid', 422)
    name, token = _name(payload['name']), secrets.token_urlsafe(48)
    if 'id' in payload:
        before = _checked_host(conn, payload, active=False)
        _invalidate_jobs(conn, before['id'], now, reason='generation_changed')
        conn.execute("""UPDATE wg_observer_hosts SET name=?,version=version+1,generation=generation+1,
            status='active',token_hash=?,updated=?,last_seen=NULL,last_sequence=0,request_hash=NULL,response=NULL
            WHERE id=?""", (name, hashlib.sha256(token.encode()).hexdigest(), now, before['id']))
        conn.execute('UPDATE wg_observer_installations SET present=0 WHERE host_id=?', (before['id'],))
        row = _host(conn, before['id'])
    else:
        host_id = str(uuid.uuid4())
        conn.execute("""INSERT INTO wg_observer_hosts
            (id,name,version,generation,status,token_hash,created,updated) VALUES (?,?,1,1,'active',?,?,?)""",
            (host_id, name, hashlib.sha256(token.encode()).hexdigest(), now, now))
        row = _host(conn, host_id)
    return {'host': _host_public(conn, row, _Bindings(conn), now),
            'host_enrollment': {'host_id': row['id'], 'generation': row['generation'], 'token': token},
            'host_setup': _setup(row)}


def _prepare_queue(conn, host, items, now):
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_BATCH:
        _reject('invalid', 422)
    pending = conn.execute("""SELECT count(*) FROM wg_observer_jobs
        WHERE host_id=? AND state IN ('queued','delivered')""", (host['id'],)).fetchone()[0]
    if pending + len(items) > MAX_JOBS:
        _reject('busy')
    if not _fresh(host['last_seen'], now):
        _reject('stale')
    prepared, seen, bindings = [], set(), _Bindings(conn)
    for item in items:
        _fields(item, {'installation_id', 'fingerprint', 'action'}, {'release'})
        iid = _installation_id(item['installation_id'])
        if iid in seen or not isinstance(item['action'], str) or item['action'] not in JOB_ACTIONS:
            _reject('invalid', 422)
        seen.add(iid)
        if item['action'] == 'recover':
            if 'release' in item:
                _reject('invalid', 422)
            release = None
        else:
            release = _release(item.get('release'))
        row = conn.execute('SELECT * FROM wg_observer_installations WHERE host_id=? AND id=?',
                           (host['id'], iid)).fetchone()
        if not row or not row['present'] or not _fresh(row['reported_at'], now):
            _reject('stale')
        if (_digest(item['fingerprint']) != row['fingerprint']
                or row['status'] != ACTION_STATUS[item['action']]):
            _reject('changed')
        binding = json.loads(row['binding'])
        if bindings.current(row['kind'], binding)[0] != 'current':
            _reject('binding_changed')
        if conn.execute("""SELECT 1 FROM wg_observer_jobs WHERE host_id=? AND installation_id=?
                AND state IN ('queued','delivered')""", (host['id'], iid)).fetchone():
            _reject('busy')
        prepared.append((iid, item['action'], release, row['fingerprint'], row['kind'], row['binding']))
    return prepared


def _queue(conn, host, items, now, *, reviewed=False, release_check=None):
    prepared = _prepare_queue(conn, host, items, now)
    batch_id = None
    if reviewed:
        batch_id = str(uuid.uuid4())
        conn.execute("""INSERT INTO wg_observer_batches
            (id,host_id,generation,version,state,action,release,created,updated,release_check)
            VALUES (?,?,?,1,'active',?,?,?,?,?)""", (batch_id, host['id'], host['generation'],
            prepared[0][1], prepared[0][2], now, now, _json(release_check) if release_check is not None else None))
    jobs = []
    for position, (iid, action, release, fingerprint, kind, binding) in enumerate(prepared):
        jid = str(uuid.uuid4())
        conn.execute("""INSERT INTO wg_observer_jobs(id,host_id,generation,installation_id,action,release,
            fingerprint,kind,binding,state,created,updated) VALUES (?,?,?,?,?,?,?,?,?,'queued',?,?)""",
            (jid, host['id'], host['generation'], iid, action, release, fingerprint, kind, binding, now, now))
        if batch_id:
            conn.execute('INSERT INTO wg_observer_batch_jobs(job_id,batch_id,ordinal) VALUES (?,?,?)',
                         (jid, batch_id, position))
        jobs.append(_job_public(conn.execute('SELECT * FROM wg_observer_jobs WHERE id=?', (jid,)).fetchone()))
    conn.execute('UPDATE wg_observer_hosts SET version=version+1,updated=? WHERE id=?', (now, host['id']))
    result = {'host': _host_public(conn, _host(conn, host['id']), _Bindings(conn), now), 'jobs': jobs}
    if batch_id:
        result['batch'] = batch_snapshot(conn, host['id'], batch_id)
    return result


def preflight(conn, action, payload, actor):
    from . import wg_observer_host_plan as plans
    return plans.preflight(conn, action, payload, actor)


def execute(conn, action, payload, *, actor=None, release_check=None):
    """Management authorization and request UUID receipts belong to the caller."""
    if not isinstance(action, str) or action not in ACTIONS:
        _reject('invalid', 422)
    if action == 'observer_host_plan':
        from . import wg_observer_host_plan as plans
        return plans.build(conn, payload, actor, release_check)
    with _atomic(conn):
        now = int(time.time())
        if action == 'observer_host_enroll':
            return _enroll(conn, payload, now)
        required = {'id', 'version'} | ({'items'} if action == 'observer_host_jobs'
                                       else {'batch_id', 'batch_version'} if action == 'observer_host_batch_cancel'
                                       else {'job_id'} if action == 'observer_host_cancel' else set())
        _fields(payload, required, {'plan_token'} if action == 'observer_host_jobs' else ())
        reviewed = action == 'observer_host_jobs' and 'plan_token' in payload
        if reviewed:
            from . import wg_observer_host_plan as plans
            plans.verify(conn, payload, actor, release_check)
        host = _checked_host(conn, payload, active=action != 'observer_host_revoke')
        if action == 'observer_host_jobs':
            return _queue(conn, host, payload['items'], now, reviewed=reviewed, release_check=release_check)
        if action == 'observer_host_batch_cancel':
            return _cancel_batch(conn, host, payload, now)
        if action == 'observer_host_revoke':
            _invalidate_jobs(conn, host['id'], now)
            conn.execute('UPDATE wg_observer_installations SET owner_key=NULL WHERE host_id=?', (host['id'],))
            if host['status'] != 'revoked':
                conn.execute("""UPDATE wg_observer_hosts SET status='revoked',version=version+1,updated=?
                    WHERE id=?""", (now, host['id']))
            return {'host': _host_public(conn, _host(conn, host['id']), _Bindings(conn), now)}
        jid = _uuid(payload['job_id'])
        row = conn.execute('SELECT * FROM wg_observer_jobs WHERE id=? AND host_id=?',
                           (jid, host['id'])).fetchone()
        if row is None:
            _reject('job_missing', 404)
        if row['state'] != 'cancelled':
            if row['state'] != 'queued':
                _reject('already_delivered')
            conn.execute("UPDATE wg_observer_jobs SET state='cancelled',updated=? WHERE id=?", (now, jid))
            _job_batch_changed(conn, jid, now)
            conn.execute('UPDATE wg_observer_hosts SET version=version+1,updated=? WHERE id=?', (now, host['id']))
        return {'host': _host_public(conn, _host(conn, host['id']), _Bindings(conn), now),
                'job': _job_public(conn.execute('SELECT * FROM wg_observer_jobs WHERE id=?', (jid,)).fetchone())}


def replay_enrollment(conn, result):
    """Only a still-current encrypted receipt may reveal its original token."""
    try:
        if not isinstance(result, dict) or set(result) != {'host', 'host_enrollment', 'host_setup'}:
            raise ValueError()
        enrollment = result['host_enrollment']
        if (not isinstance(enrollment, dict) or set(enrollment) != {'host_id', 'generation', 'token'}
                or type(enrollment['generation']) is not int
                or not isinstance(enrollment['token'], str)
                or re.fullmatch('[A-Za-z0-9_-]{64}', enrollment['token']) is None):
            raise ValueError()
        row = conn.execute('SELECT * FROM wg_observer_hosts WHERE id=?', (enrollment['host_id'],)).fetchone()
        if (not row or row['status'] != 'active' or row['generation'] != enrollment['generation']
                or result['host']['id'] != row['id']
                or not hmac.compare_digest(row['token_hash'], hashlib.sha256(enrollment['token'].encode()).hexdigest())):
            raise ValueError()
    except (ValueError, KeyError, TypeError):
        _reject('receipt_unavailable')
    return {'host': _host_public(conn, row, _Bindings(conn), int(time.time())),
            'host_enrollment': dict(enrollment), 'host_setup': _setup(row)}


def _report(item):
    _fields(item, INSTALLATION_FIELDS)
    iid = _installation_id(item['id'])
    if item['kind'] not in ('server', 'endpoint'):
        _reject('invalid', 422)
    if not isinstance(item['name'], str) or re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,31}', item['name']) is None:
        _reject('invalid', 422)
    binding = item['binding']
    _fields(binding, BASE_BINDING if item['kind'] == 'server' else ENDPOINT_BINDING)
    for key in ('server_id', 'probe_id'):
        _identity(binding[key])
    for key in ('server_version', 'generation'):
        _integer(binding[key])
    if item['kind'] == 'endpoint':
        _identity(binding['endpoint_id'])
        _integer(binding['endpoint_version'])
    _digest(item['fingerprint'])
    if not isinstance(item['status'], str) or item['status'] not in INSTALLATION_STATES:
        _reject('invalid', 422)
    if item['release'] is not None:
        _release(item['release'])
    if any(item[key] is not None and type(item[key]) is not bool for key in ('timer_enabled', 'timer_active')):
        _reject('invalid', 422)
    if item['error_code'] is not None and (not isinstance(item['error_code'], str) or item['error_code'] not in RESULT_ERRORS):
        _reject('invalid', 422)
    return {**item, 'id': iid, 'binding': dict(binding)}


def _body(body):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError()
            value[key] = item
        return value
    def invalid_constant(_):
        raise ValueError()
    try:
        raw = _json(body).encode() if isinstance(body, dict) else body
        if not isinstance(raw, bytes) or not 1 <= len(raw) <= MAX_BODY_BYTES:
            _reject('invalid', 413 if isinstance(raw, bytes) and len(raw) > MAX_BODY_BYTES else 422)
        value = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)
    except (ValueError, UnicodeError, TypeError, RecursionError):
        _reject('invalid', 422)
    _fields(value, {'schema_version', 'host_id', 'generation', 'sequence', 'installations', 'receipt'})
    if type(value['schema_version']) is not int or value['schema_version'] != 1:
        _reject('invalid', 422)
    _uuid(value['host_id'])
    _integer(value['generation'])
    _integer(value['sequence'])
    if not isinstance(value['installations'], list) or len(value['installations']) > MAX_INSTALLATIONS:
        _reject('invalid', 422)
    reports, seen, names = [], set(), set()
    for item in value['installations']:
        item = _report(item)
        name = (item['kind'], item['name'])
        if item['id'] in seen or name in names:
            _reject('invalid', 422)
        seen.add(item['id'])
        names.add(name)
        reports.append(item)
    receipt = value['receipt']
    if receipt is not None:
        _fields(receipt, {'job_id', 'state', 'error_code'})
        _uuid(receipt['job_id'])
        if not isinstance(receipt['state'], str) or receipt['state'] not in RESULT_STATES:
            _reject('invalid', 422)
        if receipt['error_code'] is not None and (
                not isinstance(receipt['error_code'], str) or receipt['error_code'] not in RESULT_ERRORS):
            _reject('invalid', 422)
        if receipt['state'] == 'succeeded' and receipt['error_code'] is not None:
            _reject('invalid', 422)
    return value, reports, hashlib.sha256(raw).hexdigest()


def _inventory(conn, host, reports, bindings, now):
    pending = []
    for item in reports:
        old = conn.execute('SELECT * FROM wg_observer_installations WHERE host_id=? AND id=?',
                           (host['id'], item['id'])).fetchone()
        status, _ = bindings.current(item['kind'], item['binding'])
        key = _owner_key(item['kind'], item['binding']) if status == 'current' else None
        if old and old['owner_key'] is not None and old['owner_key'] != key:
            if bindings.current(old['kind'], json.loads(old['binding']))[0] == 'current':
                _reject('ownership_conflict')
        if key is not None:
            owner = conn.execute('SELECT host_id,id FROM wg_observer_installations WHERE owner_key=?', (key,)).fetchone()
            if owner and (owner['host_id'], owner['id']) != (host['id'], item['id']):
                _reject('ownership_conflict')
        pending.append((item, key))
    conn.execute('UPDATE wg_observer_installations SET present=0 WHERE host_id=?', (host['id'],))
    for item, key in pending:
        try:
            conn.execute("""INSERT INTO wg_observer_installations
                (host_id,id,kind,name,binding,fingerprint,status,release,timer_enabled,timer_active,error_code,reported_at,present,owner_key)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1,?) ON CONFLICT(host_id,id) DO UPDATE SET
                    kind=excluded.kind,name=excluded.name,binding=excluded.binding,fingerprint=excluded.fingerprint,
                    status=excluded.status,release=excluded.release,timer_enabled=excluded.timer_enabled,
                    timer_active=excluded.timer_active,error_code=excluded.error_code,reported_at=excluded.reported_at,
                    present=1,owner_key=excluded.owner_key""",
                (host['id'], item['id'], item['kind'], item['name'], _json(item['binding']),
                 item['fingerprint'], item['status'], item['release'], item['timer_enabled'],
                 item['timer_active'], item['error_code'], now, key))
        except sqlite3.IntegrityError:
            _reject('ownership_conflict')


def _ack(conn, host, receipt, now):
    if receipt is None:
        return None
    row = conn.execute('SELECT * FROM wg_observer_jobs WHERE id=? AND host_id=?',
                       (receipt['job_id'], host['id'])).fetchone()
    if row is None:
        _reject('job_missing', 404)
    if row['generation'] != host['generation']:
        _reject('poll_rejected')
    if row['state'] in RESULT_STATES:
        if (row['state'], row['error_code']) != (receipt['state'], receipt['error_code']):
            _reject('request_conflict')
    elif row['state'] == 'delivered':
        conn.execute('UPDATE wg_observer_jobs SET state=?,error_code=?,updated=? WHERE id=?',
                     (receipt['state'], receipt['error_code'], now, row['id']))
        _job_batch_changed(conn, row['id'], now,
                           reason=receipt['state'] if receipt['state'] in ('failed', 'interrupted') else None)
    else:
        _reject('poll_rejected')
    return row['id']


def _deliver(conn, host, bindings, now):
    row = conn.execute("SELECT * FROM wg_observer_jobs WHERE host_id=? AND state='delivered'",
                       (host['id'],)).fetchone()
    if row:
        # The assignment sent for an authorized execution is immutable. A later
        # inventory, offline period, or metadata edit cannot cancel execution.
        return json.loads(row['delivery'])
    queued = conn.execute("""SELECT * FROM wg_observer_jobs WHERE host_id=? AND state='queued'
        ORDER BY created,rowid LIMIT ?""", (host['id'], MAX_JOBS)).fetchall()
    for job in queued:
        batch = conn.execute("""SELECT b.state FROM wg_observer_batches b
            JOIN wg_observer_batch_jobs m ON m.batch_id=b.id WHERE m.job_id=?""", (job['id'],)).fetchone()
        if batch and batch['state'] != 'active':
            continue
        item = conn.execute('SELECT * FROM wg_observer_installations WHERE host_id=? AND id=?',
                            (host['id'], job['installation_id'])).fetchone()
        error = None
        binding = json.loads(job['binding'])
        status, assignment = bindings.current(job['kind'], binding)
        if status != 'current' or job['generation'] != host['generation']:
            error = 'assignment_changed'
        elif (not item or not item['present'] or not _fresh(item['reported_at'], now)
                or item['status'] != ACTION_STATUS[job['action']] or item['fingerprint'] != job['fingerprint']
                or item['kind'] != job['kind'] or json.loads(item['binding']) != binding):
            error = 'installation_changed'
        if error:
            conn.execute("UPDATE wg_observer_jobs SET state='failed',error_code=?,updated=? WHERE id=?",
                         (error, now, job['id']))
            _job_batch_changed(conn, job['id'], now, reason='failed')
            continue
        delivery = _job_public(job) | {
            'state': 'delivered', 'updated': now, 'fingerprint': job['fingerprint'],
            'binding': binding, 'assignment': assignment, 'host_id': host['id'],
            'generation': host['generation'],
        }
        conn.execute("UPDATE wg_observer_jobs SET state='delivered',updated=?,delivery=? WHERE id=?",
                     (now, _json(delivery), job['id']))
        _job_batch_changed(conn, job['id'], now)
        return delivery
    return None


def poll(conn, token, body):
    """Authenticate, replay, inventory, receipt, and delivery in one transaction."""
    with _atomic(conn):
        if not isinstance(token, str) or re.fullmatch('[A-Za-z0-9_-]{64}', token) is None:
            _reject('inactive', 401)
        row = conn.execute('SELECT * FROM wg_observer_hosts WHERE token_hash=?',
                           (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
        if not row or row['status'] != 'active':
            _reject('inactive', 401)
        host = dict(row)
        data, reports, digest = _body(body)
        if data['host_id'] != host['id'] or data['generation'] != host['generation']:
            _reject('poll_rejected', 401)
        if data['sequence'] < host['last_sequence']:
            _reject('poll_rejected')
        if data['sequence'] == host['last_sequence']:
            if not hmac.compare_digest(host['request_hash'] or '', digest) or not host['response']:
                _reject('request_conflict')
            return json.loads(host['response'])
        now, bindings = int(time.time()), _Bindings(conn)
        _inventory(conn, host, reports, bindings, now)
        acknowledged = _ack(conn, host, data['receipt'], now)
        delivery = _deliver(conn, host, bindings, now)
        response = {'schema_version': 1, 'host_id': host['id'], 'generation': host['generation'],
                    'sequence': data['sequence'], 'ack_job_id': acknowledged, 'job': delivery}
        conn.execute("""UPDATE wg_observer_hosts SET last_seen=?,last_sequence=?,request_hash=?,response=?
            WHERE id=?""", (now, data['sequence'], digest, _json(response), host['id']))
        return response
