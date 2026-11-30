"""Read-only, short-lived review of a WireGuard node evacuation.

The plan consumes no capacity and performs no provider calls. A signed/encrypted
review token binds the input and the observed decision state; execution must
verify it inside its write transaction immediately before starting the drain.
"""
from collections import Counter, defaultdict
from fractions import Fraction
import hashlib
import hmac
import json
import re
import time

from cryptography.fernet import InvalidToken
from fastapi import HTTPException

from . import config as c, servers, wg_fleet as fleet
from . import wg_fleet_health as health, wg_fleet_readiness as readiness

SCHEMA_VERSION = 1
TOKEN_TTL_SECONDS = 120
MAX_TOKEN_LENGTH = 4096
TOKEN_PURPOSE = 'pushok-wg-drain-plan-v1'


def _reject(code, status=409):
    raise HTTPException(status, code)


def _inputs(sid, version, deadline_hours, lost, now):
    if (not isinstance(sid, str) or not 1 <= len(sid) <= 100
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in sid)
            or type(version) is not int or version < 1
            or type(deadline_hours) is not int or not 1 <= deadline_hours <= 720
            or type(lost) is not bool or type(now) is not int or now < 1):
        _reject('wg_fleet_plan_invalid', 422)


def _hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                    ensure_ascii=True).encode()).hexdigest()


def _separated(conn, source, target):
    from . import wg_fleet_topology
    return wg_fleet_topology.selection_allowed(conn, source, target)


def _identity_hash(row, *, device=False):
    from . import service
    try:
        identity = service.device_identity(row) if device else service.primary_identity(row)
    except (InvalidToken, ValueError, TypeError, KeyError, UnicodeError):
        _reject('wg_fleet_plan_not_ready')
    return fleet._identity_hash(identity)


def _calculate(conn, sid, version, deadline_hours, lost, now):
    source_row = conn.execute("SELECT * FROM servers WHERE id=? AND protocol='wg'", (sid,)).fetchone()
    if not source_row:
        _reject('wg_fleet_node_missing', 404)
    source = dict(source_row)
    if source['version'] != version:
        _reject('wg_fleet_plan_changed')
    try:
        profile = servers.decode(source)
        detached = servers.connection_removed(profile) and source['state'] == 'disabled'
        if profile.get('api') != 'wgdashboard' and not (detached and lost):
            _reject('wg_fleet_node_missing', 404)
    except (ValueError, TypeError, KeyError, InvalidToken):
        _reject('wg_fleet_node_missing', 404)

    policy = fleet.policy(conn)
    blockers, warnings = Counter(), set()
    if detached:
        warnings.add('detached_source_revocation_unconfirmed')
    if not policy['enabled']:
        blockers['policy_disabled'] += 1
    meta = conn.execute('SELECT archived FROM wg_fleet_nodes WHERE server_id=?', (sid,)).fetchone()
    if meta and meta['archived']:
        blockers['source_archived'] += 1
    if conn.execute("SELECT 1 FROM wg_fleet_operations WHERE source_server_id=? AND state!='completed'", (sid,)).fetchone():
        blockers['operation_pending'] += 1

    # Configs can be large and contain private keys. A fleet review only needs
    # their presence, not their encrypted contents. Identity credentials are
    # loaded only for the accounts affected by this particular source.
    affected_query = """SELECT id FROM subscriptions WHERE protocol='wg' AND
        (server_id=? OR id IN (SELECT subscription_id FROM wg_fleet_placements
          WHERE server_id=? AND state!='revoked' AND role IN ('standby','standby_device')))"""
    subscriptions = {r['id']: dict(r) for r in conn.execute("""SELECT id,server_id,state,expires,
        primary_key_state,wg_configuration,credential_id,secret IS NOT NULL AS secret
        FROM subscriptions WHERE id IN (""" + affected_query + ') ORDER BY id', (sid, sid))}
    occupied = {row['server_id']: row['used'] for row in conn.execute("""
        SELECT server_id,count(*) AS used FROM (
          SELECT server_id,id AS subscription_id FROM subscriptions
            WHERE state='pending' OR (state='active' AND expires>?)
          UNION
          SELECT server_id,subscription_id FROM wg_fleet_placements WHERE state!='revoked'
        ) GROUP BY server_id""", (now,))}
    placements = [dict(r) for r in conn.execute("""SELECT id,subscription_id,server_id,device_id,
        identity_hash,role,state,target_expires,server_version,secret IS NOT NULL AS secret
        FROM wg_fleet_placements WHERE state!='revoked' AND (server_id=? OR subscription_id IN (""" +
        affected_query + ')) ORDER BY id', (sid, sid, sid))]
    by_sub = defaultdict(list)
    for placement in placements:
        by_sub[placement['subscription_id']].append(placement)
    devices = defaultdict(list)
    for row in conn.execute("""SELECT id,subscription_id,state,expires,credential_id,
        secret IS NOT NULL AS secret FROM devices WHERE subscription_id IN (""" + affected_query +
        ') ORDER BY id', (sid, sid)):
        devices[row['subscription_id']].append(dict(row))

    counts = dict.fromkeys(('primary_active', 'primary_pending', 'technical_devices',
                           'ready_standby', 'standby_preparing', 'busy_accounts',
                           'new_slots_needed', 'capacity_shortfall',
                           'standby_only_accounts', 'peers_to_revoke'), 0)
    affected = []
    source_keys = {p['identity_hash'] for p in placements if p['server_id'] == sid}
    for sub in subscriptions.values():
        if sub['server_id'] == sid:
            # Match the identities drain() adopts, including expired keys and
            # pending calls whose remote outcome may not have been observed.
            if sub['state'] == 'pending' or (sub['secret'] and sub['state'] != 'revoked'):
                source_keys.add(_identity_hash(sub))
                for device in devices[sub['id']]:
                    if ((sub['state'] == 'active' and device['state'] == 'active' and device['secret'])
                            or (sub['state'] != 'active' and device['state'] != 'revoked')):
                        source_keys.add(_identity_hash(device, device=True))
            if sub['state'] == 'pending' or (sub['state'] == 'active' and sub['expires'] > now):
                counts['primary_' + sub['state']] += 1
                affected.append((sub, False))
        elif sub['state'] == 'active' and sub['expires'] > now and any(
                p['server_id'] == sid and p['role'] in ('standby', 'standby_device')
                for p in by_sub[sub['id']]):
            counts['standby_only_accounts'] += 1
            affected.append((sub, True))
    counts['peers_to_revoke'] = len(source_keys)
    if source_keys:
        warnings.add('remote_revocation_required')
    if affected:
        warnings.add('client_receipt_unknown')
    if counts['standby_only_accounts']:
        warnings.add('standby_only_affected')
    if counts['primary_active'] or counts['primary_pending']:
        warnings.add('remaining_reserve_unconfirmed')

    # Read every candidate once, then update only this in-memory occupancy map.
    # Never free an old source or revoking placement during the review.
    nodes, eligible, usage, membership, signatures = {}, {}, {}, defaultdict(set), []
    for sub in subscriptions.values():
        if sub['state'] == 'pending' or (sub['state'] == 'active' and sub['expires'] > now):
            membership[sub['server_id']].add(sub['id'])
    for placement in placements:
        membership[placement['server_id']].add(placement['subscription_id'])
    for row in conn.execute("SELECT * FROM servers WHERE protocol='wg' ORDER BY id"):
        node = dict(row)
        node_id = node['id']
        nodes[node_id] = node
        usage[node_id] = occupied.get(node_id, 0)
        admission = readiness.evaluate(conn, node, now=now, include_policy=False)
        routing = conn.execute('SELECT accept_new FROM server_routing_nodes WHERE server_id=?', (node_id,)).fetchone()
        ranked_node = {**node, 'accept_new': bool(routing['accept_new']) if routing else True,
                       'occupied': usage[node_id], 'reserved': 0}
        details = health.candidate_details(conn, ranked_node, now=now)
        state = details['health'] or health.health_summary(conn, node_id, node['version'], now=now)
        if node_id != sid and admission['eligible_for_new']:
            eligible[node_id] = (admission['configuration_scope'], state)
        # Keep identities, terms and connection incarnations out of the public
        # response. Only their digest is placed in the encrypted review token.
        signatures.append((node_id, node['version'], node['state'], node['health'], node['capacity'], usage[node_id],
                           admission, str(details['score']), state['status']))

    targets = {}

    def target_row(target_id):
        if target_id not in targets:
            target = nodes[target_id]
            targets[target_id] = {'id': target_id, 'name': target['name'],
                'current_used': usage[target_id], 'capacity': target['capacity'],
                'existing_reservations': 0, 'new_reservations': 0, 'free_after': None}
        return targets[target_id]

    def select(sub, *, pending):
        excluded = {sid, sub['server_id']}
        if not pending:
            excluded.update(p['server_id'] for p in by_sub[sub['id']])
        scope = 'guest' if sub.get('wg_configuration') else 'standard'
        options = []
        for target_id, (target_scope, state) in eligible.items():
            node = nodes[target_id]
            if target_id in excluded or target_scope != scope:
                continue
            if not pending and not _separated(conn, sub['server_id'], target_id):
                continue
            used, capacity = usage[target_id], node['capacity']
            if capacity and used >= capacity:
                continue
            score = max(Fraction(str(state['cpu_percent'])) / 100,
                        Fraction(max(state['rx_bps'], state['tx_bps']), state['bandwidth_capacity_bps']),
                        Fraction(used, capacity) if capacity else Fraction(0))
            if score < 1:
                options.append((score, target_id))
        if not options:
            return None
        # Predictable review; the real allocator still randomizes exact ties.
        return min(options)[1]

    affected_signature = []
    for sub, standby_only in affected:
        active_devices = [d for d in devices[sub['id']] if d['state'] == 'active']
        counts['technical_devices'] += len(active_devices)
        primary = next((p for p in by_sub[sub['id']] if p['role'] == 'primary'), None)
        # Rotation completion and fleet reconciliation are separate durable
        # steps. drain() calls sync_primary(), which retires the old standby
        # when the current primary credential no longer matches its mirror.
        # Do not review that soon-to-be-retired credential as a ready reserve.
        primary_sync_pending = bool(sub['state'] == 'active' and sub['secret']
            and sub['primary_key_state'] == 'active' and primary
            and primary['identity_hash'] != _identity_hash(sub))
        busy = bool(fleet._busy(conn, sub) or primary_sync_pending)
        affected_signature.append((sub['id'], sub['server_id'], sub['state'], sub['expires'],
            sub['primary_key_state'], _hash(sub.get('credential_id') or sub['id']), bool(sub['secret']),
            busy, primary_sync_pending,
            [(p['id'], p['server_id'], p['role'], p['state'], p['server_version'], p['target_expires'],
              p['identity_hash'], bool(p['secret'])) for p in by_sub[sub['id']]],
            [(d['id'], d['state'], d['expires'], _hash(d.get('credential_id') or d['id']), bool(d['secret']))
             for d in devices[sub['id']]]))
        if busy:
            counts['busy_accounts'] += 1
            continue
        pending = sub['state'] == 'pending'
        existing = next((p for p in by_sub[sub['id']] if p['role'] == 'standby' and
                         (not standby_only or p['server_id'] != sid)), None) if not pending else None
        if existing:
            target_id = existing['server_id']
            target = nodes.get(target_id)
            target_state = health.health_summary(conn, target_id, target['version'], now=now) if target else None
            if (not target or target_id == sid or target['state'] != 'active'
                    or existing['state'] not in ('pending', 'active') or not target_state['healthy']
                    or existing['server_version'] != target['version']):
                blockers['existing_reserve_unavailable'] += 1
                continue
            target_row(target_id)['existing_reservations'] += 1
            if not _separated(conn, sub['server_id'], target_id):
                warnings.add('standby_separation_unconfirmed')
            device_ready = all(any(p['server_id'] == target_id and p['device_id'] == d['id'] and
                p['identity_hash'] == _identity_hash(d, device=True) and p['state'] == 'active' and
                p['target_expires'] == min(d['expires'], sub['expires']) and
                p['server_version'] == target['version'] and p['secret']
                for p in by_sub[sub['id']]) for d in active_devices)
            if (existing['state'] == 'active' and existing['target_expires'] == sub['expires']
                    and existing['secret'] and device_ready):
                counts['ready_standby'] += 1
            else:
                counts['standby_preparing'] += 1
                warnings.add('peer_preparation_required')
            continue

        target_id = select(sub, pending=pending)
        if target_id is None:
            counts['new_slots_needed'] += 1
            counts['capacity_shortfall'] += 1
            continue
        output = target_row(target_id)
        if sub['id'] in membership[target_id]:
            output['existing_reservations'] += 1
        else:
            counts['new_slots_needed'] += 1
            output['new_reservations'] += 1
            membership[target_id].add(sub['id'])
            usage[target_id] += 1
        warnings.add('peer_preparation_required')

    if counts['busy_accounts']:
        blockers['busy_accounts'] = counts['busy_accounts']
    if counts['capacity_shortfall']:
        blockers['capacity_shortfall'] = counts['capacity_shortfall']
    for target_id, row in targets.items():
        row['free_after'] = max(0, row['capacity'] - usage[target_id]) if row['capacity'] else None
    plan = {'schema_version': SCHEMA_VERSION, 'source_server_id': sid, 'source_version': version,
            'policy_version': policy['version'], 'generated_at': now,
            'expires_at': now + TOKEN_TTL_SECONDS, 'read_only': True, 'capacity_reserved': False,
            'mode': 'lost' if lost else 'planned', 'deadline': now if lost else now + deadline_hours * 3600,
            'can_start': not blockers, 'counts': counts,
            'targets': [targets[key] for key in sorted(targets)],
            'blockers': [{'code': code, 'count': count} for code, count in sorted(blockers.items())],
            'warnings': sorted(warnings)}
    semantic = {key: value for key, value in plan.items() if key not in ('generated_at', 'expires_at', 'deadline')}
    fingerprint = _hash([semantic, policy, signatures, affected_signature])
    return plan, fingerprint


def build(conn, sid, version, deadline_hours=24, lost=False, now=None):
    now = int(time.time()) if now is None else now
    _inputs(sid, version, deadline_hours, lost, now)
    owns_read = not conn.in_transaction
    if owns_read:
        conn.execute('BEGIN')
    try:
        plan, fingerprint = _calculate(conn, sid, version, deadline_hours, lost, now)
        receipt = {'purpose': TOKEN_PURPOSE, 'schema_version': SCHEMA_VERSION,
                   'source_server_id': sid, 'source_version': version,
                   'deadline_hours': deadline_hours, 'lost': lost, 'issued_at': now,
                   'expires_at': now + TOKEN_TTL_SECONDS, 'fingerprint': fingerprint}
        plan['plan_token'] = c.encrypt(json.dumps(receipt, sort_keys=True, separators=(',', ':')))
        return plan
    finally:
        if owns_read:
            conn.rollback()


def verify(conn, payload, now=None):
    """Validate immediately before drain, after idempotent receipt lookup.

    Requiring the caller's transaction prevents a review check followed by an
    unrelated writer changing capacity before the requested mutation.
    """
    now = int(time.time()) if now is None else now
    if not isinstance(payload, dict):
        _reject('wg_fleet_plan_invalid', 422)
    sid, version = payload.get('id'), payload.get('version')
    deadline_hours, lost = payload.get('deadline_hours', 24), payload.get('lost', False)
    _inputs(sid, version, deadline_hours, lost, now)
    if not conn.in_transaction:
        raise RuntimeError('FleetPlanVerificationRequiresTransaction')
    token = payload.get('plan_token')
    if (not isinstance(token, str) or not 1 <= len(token) <= MAX_TOKEN_LENGTH
            or re.fullmatch(r'[A-Za-z0-9_-]+={0,2}', token) is None):
        _reject('wg_fleet_plan_invalid', 422)
    try:
        receipt = json.loads(c.decrypt(token))
    except (InvalidToken, ValueError, UnicodeError, TypeError):
        _reject('wg_fleet_plan_invalid', 422)
    keys = {'purpose', 'schema_version', 'source_server_id', 'source_version', 'deadline_hours',
            'lost', 'issued_at', 'expires_at', 'fingerprint'}
    if (not isinstance(receipt, dict) or set(receipt) != keys
            or receipt['purpose'] != TOKEN_PURPOSE or type(receipt['schema_version']) is not int
            or receipt['schema_version'] != SCHEMA_VERSION
            or type(receipt['source_version']) is not int or receipt['source_version'] < 1
            or type(receipt['deadline_hours']) is not int or not 1 <= receipt['deadline_hours'] <= 720
            or type(receipt['lost']) is not bool
            or type(receipt['issued_at']) is not int or type(receipt['expires_at']) is not int
            or receipt['issued_at'] < 1 or receipt['issued_at'] > now
            or receipt['expires_at'] != receipt['issued_at'] + TOKEN_TTL_SECONDS
            or not isinstance(receipt['fingerprint'], str)
            or re.fullmatch('[0-9a-f]{64}', receipt['fingerprint']) is None):
        _reject('wg_fleet_plan_invalid', 422)
    if now >= receipt['expires_at']:
        _reject('wg_fleet_plan_expired')
    if (receipt['source_server_id'], receipt['source_version'], receipt['deadline_hours'], receipt['lost']) != (
            sid, version, deadline_hours, lost):
        _reject('wg_fleet_plan_changed')
    plan, fingerprint = _calculate(conn, sid, version, deadline_hours, lost, now)
    if not hmac.compare_digest(receipt['fingerprint'], fingerprint):
        _reject('wg_fleet_plan_changed')
    if not plan['can_start']:
        _reject('wg_fleet_plan_not_ready')
    return plan
