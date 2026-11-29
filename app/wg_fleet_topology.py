"""Operator-declared infrastructure separation for new standby placements.

Labels describe shared infrastructure, not measured reachability from a country
or carrier. Changing them never revokes a previously issued working credential.
"""
from itertools import chain, groupby
import time
import unicodedata

from cryptography.fernet import InvalidToken


SEPARATIONS = frozenset({'any', 'different_provider', 'different_failure_domain'})


def create_schema(conn):
    # Separate tables also cover legacy WGDashboard nodes without a managed DNS
    # row. They do not allocate a new node serial or change existing endpoints.
    conn.execute('''CREATE TABLE IF NOT EXISTS wg_fleet_topology (
        server_id TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
        provider TEXT NOT NULL DEFAULT '', failure_domain TEXT NOT NULL DEFAULT '',
        updated INTEGER NOT NULL)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS wg_fleet_resilience_policy (
        id INTEGER PRIMARY KEY CHECK(id=1),
        standby_separation TEXT NOT NULL DEFAULT 'any'
            CHECK(standby_separation IN ('any','different_provider','different_failure_domain')))''')
    conn.execute('INSERT OR IGNORE INTO wg_fleet_resilience_policy(id) VALUES(1)')


def label(value):
    if not isinstance(value, str) or len(value) > 80:
        raise ValueError('InvalidInfrastructureLabel')
    if any(unicodedata.category(char).startswith('C') for char in value):
        raise ValueError('InvalidInfrastructureLabel')
    return value.strip()


def _normalized(value):
    return ' '.join(unicodedata.normalize('NFKC', value).casefold().split())


def metadata(conn, sid):
    row = conn.execute('SELECT provider,failure_domain FROM wg_fleet_topology WHERE server_id=?',
                       (sid,)).fetchone()
    return dict(row) if row else {'provider': '', 'failure_domain': ''}


def update(conn, sid, *, provider=None, failure_domain=None, now=None):
    before = metadata(conn, sid)
    after = {key: before[key] if value is None else label(value)
             for key, value in (('provider', provider), ('failure_domain', failure_domain))}
    if after == before:
        return
    conn.execute('''INSERT INTO wg_fleet_topology(server_id,provider,failure_domain,updated)
        VALUES (?,?,?,?) ON CONFLICT(server_id) DO UPDATE SET
        provider=excluded.provider,failure_domain=excluded.failure_domain,updated=excluded.updated''',
        (sid, after['provider'], after['failure_domain'], int(time.time()) if now is None else now))


def policy(conn):
    row = conn.execute('SELECT standby_separation FROM wg_fleet_resilience_policy WHERE id=1').fetchone()
    return row['standby_separation']


def set_policy(conn, value):
    if not isinstance(value, str) or value not in SEPARATIONS:
        raise ValueError('InvalidStandbySeparation')
    conn.execute('UPDATE wg_fleet_resilience_policy SET standby_separation=? WHERE id=1', (value,))


def independent(source, target, mode):
    if mode == 'any':
        return True
    key = {'different_provider': 'provider', 'different_failure_domain': 'failure_domain'}.get(mode)
    if key is None:
        return False
    left, right = _normalized(source.get(key, '')), _normalized(target.get(key, ''))
    # Unknown groups are never proof of independence.
    return bool(left and right and left != right)


def selection_allowed(conn, source_id, target_id):
    return source_id != target_id and independent(metadata(conn, source_id),
                                                   metadata(conn, target_id), policy(conn))


def _credential_hash(row, *, device=False):
    """Read only a bounded credential ID, never the WireGuard configuration."""
    from . import service, wg_fleet
    credential = row['credential_id']
    if credential is not None and (not isinstance(credential, str) or len(credential) > 4096):
        return None
    try:
        value = {'id': row['id'], 'credential_id': credential}
        identity = service.device_identity(value) if device else service.primary_identity(value)
        if not isinstance(identity, str) or not identity:
            return None
        return wg_fleet._identity_hash(identity)
    except (InvalidToken, ValueError, TypeError, KeyError, UnicodeError):
        return None


def _devices_pending(conn, now):
    # One streaming query covers every relevant device. Rotation can complete
    # before the fleet worker replaces its old device mirrors and reserve key.
    rows = conn.execute('''SELECT d.id,d.subscription_id,d.state,d.credential_id,
            d.secret IS NOT NULL AS has_config,dp.identity_hash,
            mirror.identity_hash AS primary_identity_hash
        FROM devices d JOIN subscriptions sub ON sub.id=d.subscription_id
        JOIN wg_fleet_placements p ON p.subscription_id=sub.id
            AND p.role='standby' AND p.state IN ('active','pending')
        JOIN servers s ON s.id=p.server_id
        LEFT JOIN wg_fleet_placements mirror ON mirror.device_id=d.id
            AND mirror.role='device' AND mirror.state!='revoked'
        LEFT JOIN wg_fleet_placements dp ON dp.device_id=d.id AND dp.server_id=p.server_id
            AND dp.role='standby_device' AND dp.state='active'
            AND dp.secret IS NOT NULL AND dp.server_version=s.version
            AND dp.target_expires=MIN(d.expires,sub.expires)
        WHERE sub.protocol='wg' AND sub.state='active' AND sub.expires>?
            AND d.state IN ('active','rotating') AND d.expires>?
        ORDER BY d.id''', (now, now))
    pending = set()
    for _, group in groupby(rows, key=lambda row: row['id']):
        first = next(group)
        identity = _credential_hash(first, device=True)
        mirror_current, standby_current = True, False
        for row in chain((first,), group):
            mirror_current = mirror_current and row['primary_identity_hash'] in (None, identity)
            standby_current = standby_current or row['identity_hash'] == identity
        if (identity is None or first['state'] != 'active' or not first['has_config']
                or not mirror_current or not standby_current):
            pending.add(first['subscription_id'])
    return pending


def _summaries(conn, now):
    mode = policy(conn)
    devices_pending = _devices_pending(conn, now)
    result = {}
    rows = conn.execute('''SELECT sub.id,sub.server_id,sub.state,sub.expires,sub.credential_id,
            sub.primary_key_state,mirror.identity_hash AS primary_identity_hash,
            revocation.subscription_id IS NOT NULL AS revoking,
            p.id AS placement_id,p.state AS placement_state,p.server_id AS target_id,
            p.server_version,p.target_expires,p.secret IS NOT NULL AS has_config,
            s.version AS target_version,s.state AS target_state,COALESCE(n.archived,0) AS archived,
            COALESCE(src.provider,'') AS source_provider,
            COALESCE(src.failure_domain,'') AS source_failure_domain,
            COALESCE(dst.provider,'') AS target_provider,
            COALESCE(dst.failure_domain,'') AS target_failure_domain
        FROM subscriptions sub
        LEFT JOIN wg_fleet_placements mirror ON mirror.subscription_id=sub.id
            AND mirror.role='primary' AND mirror.state!='revoked'
        LEFT JOIN wg_fleet_revocations revocation ON revocation.subscription_id=sub.id
        LEFT JOIN wg_fleet_placements p ON p.subscription_id=sub.id
            AND p.role='standby' AND p.state!='revoked'
        LEFT JOIN servers s ON s.id=p.server_id
        LEFT JOIN wg_fleet_nodes n ON n.server_id=p.server_id
        LEFT JOIN wg_fleet_topology src ON src.server_id=sub.server_id
        LEFT JOIN wg_fleet_topology dst ON dst.server_id=p.server_id
        WHERE sub.protocol='wg' AND (sub.state='pending' OR (sub.state='active' AND sub.expires>?))''',
        (now,))
    for row in rows:
        counts = result.setdefault(row['server_id'], {
            'subscriptions': 0, 'standby_ready': 0, 'standby_pending': 0,
            'standby_missing': 0, 'standby_non_independent': 0})
        counts['subscriptions'] += 1
        if row['placement_state'] not in ('active', 'pending'):
            counts['standby_missing'] += 1
            continue
        identity = _credential_hash(row)
        ready = (row['state'] == 'active' and row['primary_key_state'] == 'active'
                 and not row['revoking'] and identity is not None
                 and row['primary_identity_hash'] in (None, identity)
                 and row['placement_state'] == 'active'
                 and row['has_config'] and row['server_version'] == row['target_version']
                 and row['target_expires'] == row['expires'] and row['target_state'] == 'active'
                 and not row['archived'] and row['id'] not in devices_pending)
        counts['standby_ready' if ready else 'standby_pending'] += 1
        if not independent(
                {'provider': row['source_provider'], 'failure_domain': row['source_failure_domain']},
                {'provider': row['target_provider'], 'failure_domain': row['target_failure_domain']}, mode):
            counts['standby_non_independent'] += 1
    return result


def summaries(conn, *, now=None):
    """Aggregate local readiness without exposing account or peer identities.

    Both metadata queries share a snapshot, including when the caller has not
    opened a transaction. Prepared configuration is not a reachability claim.
    """
    now = int(time.time()) if now is None else now
    owns_read = not conn.in_transaction
    if owns_read:
        conn.execute('BEGIN')
    try:
        return _summaries(conn, now)
    finally:
        if owns_read:
            conn.rollback()


def empty_summary():
    return {'subscriptions': 0, 'standby_ready': 0, 'standby_pending': 0,
            'standby_missing': 0, 'standby_non_independent': 0}
