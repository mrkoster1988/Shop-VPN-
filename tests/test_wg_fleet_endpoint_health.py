"""Independent outer evidence, inner-family gates and incarnation fencing."""
from copy import deepcopy
import hashlib
import json
import sqlite3

import pytest

from app import wg_fleet_endpoint_health as health


NOW = 1_800_000_000
ENDPOINT = '77777777-7777-4777-8777-777777777777'
ADDRESS = '2606:4700:4700::1111'
DIGEST = hashlib.sha256(b'a' * 32).hexdigest()


def cell(now=NOW, **changes):
    return {'started_at': now - 3, 'finished_at': now, 'handshake_at': now - 10,
            'rx_delta_bytes': 2048, 'tx_delta_bytes': 1024, 'dns_ok': True,
            'https_ok': True, 'failure_code': None, **changes}


def report(now=NOW, **changes):
    return {'schema_version': 2, 'server_id': 'node-a', 'server_version': 1,
            'endpoint_id': ENDPOINT, 'endpoint_version': 1, 'probe_id': 'endpoint-probe-a',
            'generation': 1, 'sequence': 1, 'started_at': now - 5, 'finished_at': now,
            'endpoint': {'family': 6, 'address': ADDRESS, 'port': 51820},
            'server_public_key_sha256': DIGEST, 'endpoint_ok': True,
            'inner_ipv4': cell(now), 'inner_ipv6': None, 'failure_code': None, **changes}


@pytest.fixture
def conn():
    connection = sqlite3.connect(':memory:')
    connection.execute('PRAGMA foreign_keys=ON')
    connection.execute('CREATE TABLE servers (id TEXT PRIMARY KEY,protocol TEXT,version INTEGER)')
    connection.execute('CREATE TABLE wg_fleet_nodes (server_id TEXT PRIMARY KEY,archived INTEGER)')
    connection.execute('''CREATE TABLE wg_fleet_endpoint_alternates
        (id TEXT PRIMARY KEY,server_id TEXT,version INTEGER,family INTEGER,address TEXT,port INTEGER,enabled INTEGER)''')
    connection.execute("INSERT INTO servers VALUES ('node-a','wg',1)")
    connection.execute("INSERT INTO wg_fleet_nodes VALUES ('node-a',0)")
    connection.execute('INSERT INTO wg_fleet_endpoint_alternates VALUES (?, ?, 1, 6, ?, 51820, 1)',
                       (ENDPOINT, 'node-a', ADDRESS))
    health.create_schema(connection)
    health.register(connection, health.target(connection, ENDPOINT), 'endpoint-probe-a', 1, now=NOW)
    yield connection
    connection.close()


def ready(conn, families, *, digest=DIGEST, now=NOW):
    return health.ready_families(conn, ENDPOINT, families, server_public_key_sha256=digest, now=now)


def ingest(conn, data):
    return health.ingest(conn, data, data['probe_id'], now=NOW)


def test_ipv4_inside_outer_ipv6_does_not_certify_inner_ipv6(conn):
    state = ingest(conn, report())
    assert state['outer_verified'] is True
    assert state['inner_ipv4']['healthy'] is True
    assert state['inner_ipv6'] == {'healthy': False, 'status': 'unknown', 'failure_code': None,
        'checked_at': None, 'expires_at': None, 'failure_domain': None,
        'traffic_verified': False, 'traffic_status': 'unknown',
        'metrics_status': 'not_requested', 'failover_evidence': False}
    assert ready(conn, [4])
    assert not ready(conn, [6]) and not ready(conn, [4, 6])
    assert not ready(conn, [4], digest='b' * 64)
    assert not ready(conn, []) and not ready(conn, [True])
    assert ADDRESS not in json.dumps(state) and DIGEST not in json.dumps(state)


def test_each_inner_family_and_its_expiry_are_independent(conn):
    state = ingest(conn, report(inner_ipv4=cell(dns_ok=False), inner_ipv6=cell(handshake_at=NOW - 175)))
    assert state['outer_verified'] and not ready(conn, [4]) and ready(conn, [6])
    assert state['inner_ipv4']['failure_code'] == 'dns_failed'
    assert not ready(conn, [6], now=NOW + 6)
    assert health.summary(conn, ENDPOINT, now=NOW + 6)['status'] == 'stale'


def test_control_service_error_replaces_good_endpoint_proof_without_extending_lease(conn):
    ingest(conn, report(inner_ipv6=cell()))
    assert ready(conn, [4, 6])
    assert health.ready_until(conn, ENDPOINT, [4, 6], server_public_key_sha256=DIGEST, now=NOW)
    later = NOW + 30
    failed = cell(later, https_ok=False, failure_code='https_service_unavailable')
    data = report(later, sequence=2, inner_ipv4=failed, inner_ipv6=failed)
    state = health.ingest(conn, data, data['probe_id'], now=later)
    assert not state['outer_verified'] and state['expires_at'] is None
    for family in (4, 6):
        evidence = state[f'inner_ipv{family}']
        assert evidence['failure_domain'] == 'control_service'
        assert not evidence['healthy'] and not evidence['traffic_verified']
        assert not evidence['failover_evidence']
    assert not ready(conn, [4], now=later) and not ready(conn, [6], now=later)
    assert health.ready_until(conn, ENDPOINT, [4, 6], server_public_key_sha256=DIGEST, now=later) is None


def test_one_inner_service_error_does_not_inherit_other_family_success(conn):
    state = ingest(conn, report(inner_ipv4=cell(https_ok=False, failure_code='https_service_unavailable'),
                               inner_ipv6=cell()))
    assert state['outer_verified'] and ready(conn, [6])
    assert not ready(conn, [4]) and not ready(conn, [4, 6])
    assert state['inner_ipv4']['traffic_status'] == 'check_unavailable'


@pytest.mark.parametrize('changes', [
    {'endpoint_ok': False}, {'failure_code': 'endpoint_changed'},
    {'inner_ipv4': cell(https_ok=False)}, {'inner_ipv4': cell(handshake_at=0)},
    {'inner_ipv4': cell(rx_delta_bytes=0)}, {'inner_ipv4': cell(tx_delta_bytes=0)},
    {'inner_ipv4': cell(handshake_at=NOW - 181)}, {'inner_ipv4': None},
])
def test_incomplete_proofs_never_admit_endpoint(conn, changes):
    state = ingest(conn, report(**changes))
    assert not state['outer_verified'] and not ready(conn, [4])


@pytest.mark.parametrize('changes', [
    {'schema_version': True}, {'schema_version': 1}, {'endpoint_ok': 1},
    {'inner_ipv4': cell(dns_ok=1)}, {'inner_ipv4': cell(rx_delta_bytes=True)},
    {'inner_ipv4': cell(handshake_at=NOW + 6)}, {'inner_ipv4': cell(started_at=NOW - 6)},
    {'inner_ipv4': cell(failure_code='raw remote secret')},
    {'server_public_key_sha256': 'A' * 64}, {'server_public_key_sha256': None},
    {'endpoint': {'family': True, 'address': ADDRESS, 'port': 51820}},
    {'endpoint': {'family': 6, 'address': '::ffff:8.8.8.8', 'port': 51820}},
    {'endpoint': {'family': 6, 'address': ADDRESS, 'port': 0}},
    {'started_at': NOW - 61}, {'started_at': NOW + 1},
    {'finished_at': NOW - 91, 'started_at': NOW - 95},
    {'finished_at': NOW + 6}, {'sequence': 2**63}, {'extra': 'unrecognized'},
])
def test_malformed_data_does_not_consume_sequence_or_replace_good_evidence(conn, changes):
    ingest(conn, report())
    with pytest.raises(health.EndpointHealthError):
        ingest(conn, report(**{'sequence': 2, **changes}))
    assert ready(conn, [4])
    assert conn.execute('SELECT last_sequence FROM wg_fleet_endpoint_probes').fetchone()[0] == 1


@pytest.mark.parametrize('changes', [
    {'server_id': 'another-node'}, {'probe_id': 'another-probe'}, {'generation': 2},
    {'server_version': 2}, {'endpoint_version': 2},
    {'endpoint': {'family': 6, 'address': '2606:4700:4700::1001', 'port': 51820}},
    {'endpoint': {'family': 6, 'address': ADDRESS, 'port': 51821}},
])
def test_report_bound_to_enrolled_target_and_not_just_outer_family(conn, changes):
    with pytest.raises(health.EndpointHealthError):
        ingest(conn, report(**changes))
    assert conn.execute('SELECT last_sequence FROM wg_fleet_endpoint_probes').fetchone()[0] == 0


def test_replay_reenrollment_revocation_and_metadata_change_are_fenced(conn):
    ingest(conn, report(sequence=3))
    with pytest.raises(health.EndpointHealthError, match='Replay'):
        ingest(conn, report(sequence=2))
    health.revoke(conn, ENDPOINT, 'endpoint-probe-a', 1, now=NOW)
    assert health.summary(conn, ENDPOINT, now=NOW)['status'] == 'revoked'
    with pytest.raises(health.EndpointHealthError):
        ingest(conn, report(sequence=4))
    health.register(conn, health.target(conn, ENDPOINT), 'endpoint-probe-b', 2, now=NOW)
    assert not ready(conn, [4])
    ingest(conn, report(probe_id='endpoint-probe-b', generation=2))
    assert ready(conn, [4])
    conn.execute('UPDATE servers SET version=2')
    assert health.summary(conn, ENDPOINT, now=NOW)['status'] == 'configuration_changed'
    assert not ready(conn, [4])


@pytest.mark.parametrize('sql', [
    'UPDATE wg_fleet_endpoint_alternates SET version=2',
    'UPDATE wg_fleet_endpoint_alternates SET enabled=0',
    'UPDATE wg_fleet_nodes SET archived=1',
])
def test_disabled_archived_or_revised_endpoint_invalidates_proof(conn, sql):
    ingest(conn, report())
    conn.execute(sql)
    assert not ready(conn, [4])
    with pytest.raises(health.EndpointHealthError):
        ingest(conn, report(sequence=2))


def test_maximal_well_formed_report_fits_the_explicit_http_bound():
    data = report(inner_ipv6=cell())
    for key in ('server_id', 'endpoint_id', 'probe_id'):
        data[key] = 'x' * 128
    for key in ('server_version', 'endpoint_version', 'generation', 'sequence'):
        data[key] = 2**63 - 1
    for key in ('inner_ipv4', 'inner_ipv6'):
        data[key]['rx_delta_bytes'] = data[key]['tx_delta_bytes'] = 2**63 - 1
        data[key]['failure_code'] = 'client_identity_mismatch'
    assert len(json.dumps(data, separators=(',', ':')).encode()) < 4096
