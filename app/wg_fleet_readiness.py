"""Safe readiness shared by fleet admission and both management interfaces."""
import time

from . import servers, wg_fleet_health as health


def _unique(values):
    return list(dict.fromkeys(values))


def evaluate(conn, original, *, now=None, include_policy=True):
    """Evaluate one node in its own standard/guest configuration class.

    Preparation is independent of the global allocation switch. Activation
    checks identity and fresh traffic; allocation also checks state, routing,
    capacity and load. Internal planners may omit the global switch: their
    existing callers distinguish new allocation from previously accepted work.
    This function performs no mutations or network calls.
    """
    from . import wg_fleet as fleet
    now = int(time.time()) if now is None else now
    row = dict(original)
    sid = row['id']
    meta = conn.execute('SELECT * FROM wg_fleet_nodes WHERE server_id=?', (sid,)).fetchone()
    routing = conn.execute('SELECT accept_new FROM server_routing_nodes WHERE server_id=?', (sid,)).fetchone()
    row['accept_new'] = bool(routing['accept_new']) if routing else True
    row.update(fleet.counts(conn, sid, now))
    blockers = []
    if meta and meta['archived']:
        blockers.append('archived')
    if conn.execute("SELECT 1 FROM wg_fleet_operations WHERE source_server_id=? AND state!='completed'", (sid,)).fetchone():
        blockers.append('operation_pending')
    scope = None
    try:
        profile = servers.decode(row)
        if (row.get('protocol') != 'wg' or profile.get('api') != 'wgdashboard'):
            raise ValueError('NotWgDashboard')
        scope = 'guest' if profile.get('configuration') == servers.GUEST_CONFIGURATION else 'standard'
        if not profile.get('schedule_expiry') or not profile.get('panel_timezone'):
            blockers.append('expiry_unconfigured')
        servers.validated('wg', profile)
    except Exception:
        # Never expose profile validation inputs or encrypted credentials.
        blockers.append('profile_invalid')
    if meta:
        if not meta['domain'] or not meta['endpoint_ip'] or meta['dns_state'] == 'unconfigured':
            blockers.append('dns_unconfigured')
        elif meta['dns_state'] != 'ready':
            blockers.append('dns_pending' if meta['dns_state'] == 'pending' else 'dns_failed')
    details = health.candidate_details(conn, row, now=now)
    allocation_only = {'node_inactive', 'assignments_disabled', 'capacity_full', 'load_full'}
    activation = _unique(blockers + [code for code in details['blockers'] if code not in allocation_only])
    allocation = _unique(blockers + details['blockers'] +
                         (['policy_disabled'] if include_policy and not fleet.enabled(conn) else []))
    return {
        'can_activate': not activation,
        'eligible_for_new': not allocation,
        'activation_blockers': activation,
        'allocation_blockers': allocation,
        'configuration_scope': scope,
    }


def observer(conn, sid, version, *, now=None):
    from . import wg_fleet as fleet
    now = int(time.time()) if now is None else now
    state = health.health_summary(conn, sid, version, now=now)
    expires = None
    if state['checked_at'] is not None:
        expires = state['checked_at'] + health.HEALTH_TTL_SECONDS
        if state['handshake_at']:
            expires = min(expires, state['handshake_at'] + health.HANDSHAKE_MAX_AGE_SECONDS)
    return {
        'registered': state['probe_id'] is not None and state['status'] != 'revoked',
        'probe_id': state['probe_id'], 'generation': state['generation'],
        'status': state['status'], 'failure_code': state['failure_code'],
        'failure_domain': state['failure_domain'],
        'traffic_verified': state['traffic_verified'], 'traffic_status': state['traffic_status'],
        'traffic_expires_at': state['traffic_expires_at'], 'metrics_status': state['metrics_status'],
        'recovery': fleet.recovery_decision(conn, sid, version, now=now),
        'checked_at': state['checked_at'], 'received_at': state['received_at'],
        'report_expires_at': expires,
    }
