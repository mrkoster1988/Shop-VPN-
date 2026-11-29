"""Version-bound evidence for one optional WireGuard endpoint.

This never writes the legacy node health or its failure/drain counters. A
successful IPv4 probe says nothing about inner IPv6; omitted tests stay unknown.
"""
import ipaddress
import json
import re
import secrets
import time

from . import wg_fleet_observation as observation


HEALTH_TTL_SECONDS = 180
HANDSHAKE_MAX_AGE_SECONDS = 180
REPORT_MAX_AGE_SECONDS = 90
MAX_PROBE_SECONDS = 60
CLOCK_SKEW_SECONDS = 5
MAX_INTEGER = 2**63 - 1
FAILURE_CODES = frozenset({
    'namespace_unavailable', 'interface_mismatch', 'peer_mismatch',
    'client_identity_mismatch', 'endpoint_mismatch', 'endpoint_changed',
    'route_mismatch', 'dns_failed', 'https_failed', 'handshake_missing',
    'handshake_stale', 'traffic_missing', 'probe_failed', 'deadline_exceeded',
    'https_service_unavailable',
})
REPORT_FIELDS = frozenset({
    'schema_version', 'server_id', 'server_version', 'endpoint_id',
    'endpoint_version', 'probe_id', 'generation', 'sequence', 'started_at',
    'finished_at', 'endpoint', 'endpoint_ok', 'server_public_key_sha256',
    'inner_ipv4', 'inner_ipv6', 'failure_code',
})
CELL_FIELDS = frozenset({
    'started_at', 'finished_at', 'handshake_at', 'rx_delta_bytes',
    'tx_delta_bytes', 'dns_ok', 'https_ok', 'failure_code',
})
BINDING_FIELDS = ('server_id', 'server_version', 'endpoint_id',
                  'endpoint_version', 'probe_id', 'generation')


class EndpointHealthError(ValueError):
    """Only bounded error codes, never config, credentials or remote output."""


def _integer(value, minimum=0):
    if type(value) is not int or not minimum <= value <= MAX_INTEGER:
        raise EndpointHealthError('InvalidEndpointProbeInteger')
    return value


def _identity(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', value):
        raise EndpointHealthError('InvalidEndpointProbeIdentity')
    return value


def _failure_code(value):
    if value is not None and (not isinstance(value, str) or value not in FAILURE_CODES):
        raise EndpointHealthError('InvalidEndpointProbeFailure')


def _one(conn, sql, parameters=()):
    cursor = conn.execute(sql, parameters)
    row = cursor.fetchone()
    return dict(zip((column[0] for column in cursor.description), row)) if row is not None else None


def target(conn, endpoint_id):
    return _one(conn, '''SELECT e.*,s.version AS server_version,s.protocol,
        COALESCE(n.archived,0) AS archived
        FROM wg_fleet_endpoint_alternates e JOIN servers s ON s.id=e.server_id
        LEFT JOIN wg_fleet_nodes n ON n.server_id=e.server_id
        WHERE e.id=?''', (endpoint_id,))


def create_schema(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS wg_fleet_endpoint_probes (
        endpoint_id TEXT PRIMARY KEY REFERENCES wg_fleet_endpoint_alternates(id),
        server_id TEXT NOT NULL REFERENCES servers(id),
        server_version INTEGER NOT NULL CHECK(server_version>0),
        endpoint_version INTEGER NOT NULL CHECK(endpoint_version>0),
        probe_id TEXT NOT NULL UNIQUE, generation INTEGER NOT NULL CHECK(generation>0),
        last_sequence INTEGER NOT NULL DEFAULT 0 CHECK(last_sequence>=0),
        last_finished_at INTEGER NOT NULL DEFAULT 0,
        registered_at INTEGER NOT NULL, revoked_at INTEGER)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS wg_fleet_endpoint_health (
        endpoint_id TEXT PRIMARY KEY REFERENCES wg_fleet_endpoint_probes(endpoint_id),
        report TEXT NOT NULL, received_at INTEGER NOT NULL)''')


def invalidate(conn, endpoint_id):
    """Keep enrollment/sequence history; changed target versions cannot replay."""
    conn.execute('DELETE FROM wg_fleet_endpoint_health WHERE endpoint_id=?', (endpoint_id,))


def register(conn, current, probe_id, generation, *, now=None):
    now = int(time.time()) if now is None else _integer(now, 1)
    _identity(probe_id)
    _integer(generation, 1)
    old = _one(conn, 'SELECT * FROM wg_fleet_endpoint_probes WHERE endpoint_id=?', (current['id'],))
    if old and generation <= old['generation']:
        raise EndpointHealthError('EndpointProbeGenerationRequired')
    invalidate(conn, current['id'])
    conn.execute('''INSERT INTO wg_fleet_endpoint_probes
        (endpoint_id,server_id,server_version,endpoint_version,probe_id,generation,
         last_sequence,last_finished_at,registered_at,revoked_at)
        VALUES (?,?,?,?,?,?,0,0,?,NULL) ON CONFLICT(endpoint_id) DO UPDATE SET
        server_id=excluded.server_id,server_version=excluded.server_version,
        endpoint_version=excluded.endpoint_version,probe_id=excluded.probe_id,
        generation=excluded.generation,last_sequence=0,last_finished_at=0,
        registered_at=excluded.registered_at,revoked_at=NULL''',
        (current['id'], current['server_id'], current['server_version'], current['version'],
         probe_id, generation, now))
    return {**{key: current[key] for key in ('server_id', 'server_version')},
            'endpoint_id': current['id'], 'endpoint_version': current['version'],
            'probe_id': probe_id, 'generation': generation}


def revoke(conn, endpoint_id, probe_id, generation, *, now=None):
    now = int(time.time()) if now is None else _integer(now, 1)
    current = _one(conn, 'SELECT * FROM wg_fleet_endpoint_probes WHERE endpoint_id=?', (endpoint_id,))
    if not current or current['probe_id'] != probe_id or current['generation'] != generation:
        raise EndpointHealthError('EndpointProbeIdentityChanged')
    conn.execute('UPDATE wg_fleet_endpoint_probes SET revoked_at=COALESCE(revoked_at,?) WHERE endpoint_id=?',
                 (now, endpoint_id))
    invalidate(conn, endpoint_id)


def validate_report(report, *, now=None):
    now = int(time.time()) if now is None else _integer(now, 1)
    if not isinstance(report, dict) or set(report) != REPORT_FIELDS:
        raise EndpointHealthError('InvalidEndpointProbeFields')
    data = dict(report)
    if type(data['schema_version']) is not int or data['schema_version'] != 2:
        raise EndpointHealthError('UnsupportedEndpointProbeVersion')
    for name in ('server_id', 'endpoint_id', 'probe_id'):
        _identity(data[name])
    for name in ('server_version', 'endpoint_version', 'generation', 'sequence', 'started_at', 'finished_at'):
        _integer(data[name], 1)
    if type(data['endpoint_ok']) is not bool:
        raise EndpointHealthError('InvalidEndpointProbeBoolean')
    if (not isinstance(data['server_public_key_sha256'], str)
            or not re.fullmatch(r'[0-9a-f]{64}', data['server_public_key_sha256'])):
        raise EndpointHealthError('InvalidEndpointProbeKeyDigest')
    endpoint = data['endpoint']
    if not isinstance(endpoint, dict) or set(endpoint) != {'family', 'address', 'port'}:
        raise EndpointHealthError('InvalidEndpointProbeTarget')
    try:
        address = ipaddress.ip_address(endpoint['address'])
    except (ValueError, TypeError):
        raise EndpointHealthError('InvalidEndpointProbeTarget') from None
    if (type(endpoint['family']) is not int or endpoint['family'] != address.version
            or str(address) != endpoint['address'] or not address.is_global
            or address.is_multicast or address.is_unspecified or address.is_reserved
            or getattr(address, 'ipv4_mapped', None) is not None
            or '%' in endpoint['address']
            or type(endpoint['port']) is not int or not 1 <= endpoint['port'] <= 65535):
        raise EndpointHealthError('InvalidEndpointProbeTarget')
    started, finished = data['started_at'], data['finished_at']
    if finished < started or finished - started > MAX_PROBE_SECONDS:
        raise EndpointHealthError('InvalidEndpointProbeDuration')
    if finished > now + CLOCK_SKEW_SECONDS or now - finished > REPORT_MAX_AGE_SECONDS:
        raise EndpointHealthError('StaleEndpointProbeReport')
    _failure_code(data['failure_code'])
    for name in ('inner_ipv4', 'inner_ipv6'):
        cell = data[name]
        if cell is None:
            continue
        if not isinstance(cell, dict) or set(cell) != CELL_FIELDS:
            raise EndpointHealthError('InvalidEndpointProbeCell')
        for key in ('started_at', 'finished_at'):
            _integer(cell[key], 1)
        for key in ('handshake_at', 'rx_delta_bytes', 'tx_delta_bytes'):
            _integer(cell[key])
        if not started <= cell['started_at'] <= cell['finished_at'] <= finished:
            raise EndpointHealthError('InvalidEndpointProbeCellTime')
        if cell['handshake_at'] > cell['finished_at'] + CLOCK_SKEW_SECONDS:
            raise EndpointHealthError('InvalidEndpointProbeHandshake')
        if any(type(cell[key]) is not bool for key in ('dns_ok', 'https_ok')):
            raise EndpointHealthError('InvalidEndpointProbeBoolean')
        _failure_code(cell['failure_code'])
    return data


def _registration_current(registration, current):
    return bool(current and current['protocol'] == 'wg' and current['enabled'] and not current['archived']
                and registration and registration['revoked_at'] is None
                and registration['server_id'] == current['server_id']
                and registration['server_version'] == current['server_version']
                and registration['endpoint_version'] == current['version'])


def ingest(conn, report, authenticated_probe_id, *, now=None):
    now = int(time.time()) if now is None else _integer(now, 1)
    data = validate_report(report, now=now)
    if not secrets.compare_digest(data['probe_id'], _identity(authenticated_probe_id)):
        raise EndpointHealthError('EndpointProbeAuthenticationMismatch')
    current = target(conn, data['endpoint_id'])
    registration = _one(conn, 'SELECT * FROM wg_fleet_endpoint_probes WHERE endpoint_id=?', (data['endpoint_id'],))
    if not _registration_current(registration, current):
        raise EndpointHealthError('EndpointProbeConfigurationChanged')
    if (any(data[key] != registration[key] for key in BINDING_FIELDS)
            or data['endpoint'] != {key: current[key] for key in ('family', 'address', 'port')}):
        raise EndpointHealthError('EndpointProbeConfigurationChanged')
    if (data['sequence'] <= registration['last_sequence']
            or data['finished_at'] < registration['last_finished_at']):
        raise EndpointHealthError('EndpointProbeReportReplay')
    changed = conn.execute('''UPDATE wg_fleet_endpoint_probes SET last_sequence=?,last_finished_at=?
        WHERE endpoint_id=? AND probe_id=? AND generation=? AND server_version=?
        AND endpoint_version=? AND revoked_at IS NULL AND last_sequence<? AND last_finished_at<=?''',
        (data['sequence'], data['finished_at'], data['endpoint_id'], data['probe_id'], data['generation'],
         data['server_version'], data['endpoint_version'], data['sequence'], data['finished_at'])).rowcount
    if changed != 1:
        raise EndpointHealthError('EndpointProbeReportReplay')
    conn.execute('''INSERT INTO wg_fleet_endpoint_health(endpoint_id,report,received_at) VALUES (?,?,?)
        ON CONFLICT(endpoint_id) DO UPDATE SET report=excluded.report,received_at=excluded.received_at''',
        (data['endpoint_id'], json.dumps(data, separators=(',', ':'), allow_nan=False), now))
    return summary(conn, data['endpoint_id'], now=now)


def _cell_summary(cell, now):
    result = {'healthy': False, 'status': 'unknown', 'failure_code': None,
              'checked_at': None, 'expires_at': None,
              **observation.unknown(metrics='not_requested')}
    if cell is None:
        return result
    measured = observation.assess(cell, require_metrics=False,
                                  handshake_max_age=HANDSHAKE_MAX_AGE_SECONDS)
    expiry = cell['finished_at'] + HEALTH_TTL_SECONDS
    if cell['handshake_at']:
        expiry = min(expiry, cell['handshake_at'] + HANDSHAKE_MAX_AGE_SECONDS)
    result.update(checked_at=cell['finished_at'], expires_at=expiry,
                  failure_code=measured.failure_code, failure_domain=measured.failure_domain)
    if now > expiry or now < cell['finished_at'] - CLOCK_SKEW_SECONDS:
        result.update(status='stale', traffic_status='stale')
    else:
        result.update(measured.public(), status='healthy' if measured.healthy else 'unhealthy')
    return result


def summary(conn, endpoint_id, *, now=None):
    """Safe UI state; individual families never inherit another family's success."""
    now = int(time.time()) if now is None else _integer(now, 1)
    current = target(conn, endpoint_id)
    registration = _one(conn, 'SELECT * FROM wg_fleet_endpoint_probes WHERE endpoint_id=?', (endpoint_id,))
    result = {'endpoint_id': endpoint_id, 'endpoint_version': current['version'] if current else None,
              'server_id': current['server_id'] if current else None,
              'server_version': current['server_version'] if current else None,
              'probe_id': registration['probe_id'] if registration else None,
              'generation': registration['generation'] if registration else None,
              'status': 'unregistered', 'outer_verified': False, 'failure_code': None,
              'failure_domain': None,
              'checked_at': None, 'received_at': None, 'expires_at': None,
              'inner_ipv4': _cell_summary(None, now), 'inner_ipv6': _cell_summary(None, now)}
    if not current:
        return {**result, 'status': 'disabled'}
    # Revocation is a credential lifecycle result even if the address is
    # disabled. Preserve its confirmation without granting traffic readiness.
    if registration and registration['revoked_at'] is not None:
        return {**result, 'status': 'revoked'}
    if not current['enabled'] or current['archived']:
        return {**result, 'status': 'disabled'}
    if not registration:
        return result
    if not _registration_current(registration, current):
        return {**result, 'status': 'configuration_changed'}
    saved = _one(conn, 'SELECT * FROM wg_fleet_endpoint_health WHERE endpoint_id=?', (endpoint_id,))
    if not saved:
        return {**result, 'status': 'never_reported'}
    data = json.loads(saved['report'])
    if any(data[key] != registration[key] for key in BINDING_FIELDS):
        return {**result, 'status': 'configuration_changed'}
    result.update(checked_at=data['finished_at'], received_at=saved['received_at'],
                  failure_code=data['failure_code'],
                  failure_domain=observation.failure_domain(data['failure_code']))
    if not -CLOCK_SKEW_SECONDS <= now - data['finished_at'] <= HEALTH_TTL_SECONDS:
        return {**result, 'status': 'stale'}
    if not data['endpoint_ok'] or data['failure_code']:
        code = data['failure_code'] or 'endpoint_mismatch'
        return {**result, 'status': 'unhealthy',
                'failure_code': code, 'failure_domain': observation.failure_domain(code)}
    for name in ('inner_ipv4', 'inner_ipv6'):
        result[name] = _cell_summary(data[name], now)
    healthy = [result[name] for name in ('inner_ipv4', 'inner_ipv6') if result[name]['healthy']]
    result.update(outer_verified=bool(healthy), status='healthy' if healthy else 'unhealthy',
                  expires_at=max((cell['expires_at'] for cell in healthy), default=None))
    if not healthy and any(result[name]['status'] == 'stale' for name in ('inner_ipv4', 'inner_ipv6')):
        result['status'] = 'stale'
    return result


def ready_families(conn, endpoint_id, required_families, *, server_public_key_sha256, now=None):
    """Feed gate: exact WG key, current endpoint and every required inner family."""
    if (not isinstance(server_public_key_sha256, str)
            or not re.fullmatch(r'[0-9a-f]{64}', server_public_key_sha256)):
        return False
    families = tuple(required_families)
    if not families or any(type(family) is not int or family not in (4, 6) for family in families):
        return False
    state = summary(conn, endpoint_id, now=now)
    if not state['outer_verified'] or not all(state[f'inner_ipv{family}']['healthy'] for family in families):
        return False
    saved = _one(conn, 'SELECT report FROM wg_fleet_endpoint_health WHERE endpoint_id=?', (endpoint_id,))
    return bool(saved and secrets.compare_digest(
        json.loads(saved['report'])['server_public_key_sha256'], server_public_key_sha256))


def ready_until(conn, endpoint_id, required_families, *, server_public_key_sha256, now=None):
    """Conservative feed lease: every required cell and outer report must remain fresh.

    The UI summary uses the longest healthy cell for display. A profile requiring
    two inner families instead expires at the earliest required cell/handshake.
    Callers hold the same transaction used for endpoint/key/ownership checks.
    """
    now = int(time.time()) if now is None else _integer(now, 1)
    families = tuple(required_families)
    if not ready_families(conn, endpoint_id, families,
                         server_public_key_sha256=server_public_key_sha256, now=now):
        return None
    state = summary(conn, endpoint_id, now=now)
    return min(state['checked_at'] + HEALTH_TTL_SECONDS,
               *(state[f'inner_ipv{family}']['expires_at'] for family in families))
