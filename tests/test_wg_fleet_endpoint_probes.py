"""Endpoint API auth, encrypted receipt replay and independence from node health."""
import json
import time
import uuid

import pytest

from app import config as c, wg_fleet_endpoint_health as health
from app.db import db
from test_shop import client
from test_wg_fleet import command
from test_wg_fleet_endpoints import managed_node, change, legacy_state
from test_wg_fleet_endpoint_health import report, cell


PATH = '/api/admin/wg-fleet/endpoint-probes'


def prepared(monkeypatch):
    monkeypatch.setattr(c, 'SECURE_COOKIE', True)
    monkeypatch.setattr(c, 'PUBLIC_URL', 'https://shop.example/shop')
    managed_node()
    saved = change()
    return {'id': 'node-a', 'version': 1, 'endpoint_id': saved['id'], 'endpoint_version': saved['version']}


def enrolled(client, monkeypatch, *, request_id=None):
    payload = prepared(monkeypatch)
    response = command(client, 'endpoint_probe_enroll', payload, request_id)
    assert response.status_code == 200, response.text
    return payload, response.json()


def observation(enrollment, **changes):
    now = int(time.time())
    return report(now=now, **{key: value for key, value in enrollment.items() if key != 'token'}, **changes)


def test_enrollment_is_independent_and_its_receipt_is_encrypted(client, monkeypatch):
    rid = str(uuid.uuid4())
    payload, result = enrolled(client, monkeypatch, request_id=rid)
    enrollment = result['enrollment']
    assert result['endpoint_probe']['status'] == 'never_reported'
    assert result['setup']['config_template']['inner_ipv6'] is None
    with db() as conn:
        before = legacy_state(conn)
        receipt = conn.execute('SELECT response FROM wg_fleet_requests WHERE request_id=?', (rid,)).fetchone()[0]
        assert enrollment['token'] not in receipt
        assert conn.execute('SELECT token_hash FROM wg_fleet_endpoint_probe_tokens').fetchone()[0] != enrollment['token']
    repeated = command(client, 'endpoint_probe_enroll', payload, rid)
    assert repeated.status_code == 200
    assert repeated.json()['enrollment'] == enrollment
    with db() as conn:
        assert legacy_state(conn) == before


def test_assignment_exact_binding_and_v2_token_never_authenticates_v1(client, monkeypatch):
    _, result = enrolled(client, monkeypatch)
    enrollment = result['enrollment']
    headers = {'Authorization': 'Bearer ' + enrollment['token']}
    response = client.get(PATH + '/assignment', headers=headers)
    assert response.status_code == 200, response.text
    assignment = response.json()
    assert set(assignment) == {'schema_version', *health.BINDING_FIELDS, 'endpoint'}
    assert assignment['schema_version'] == 2 and assignment['endpoint']['family'] == 6
    assert 'no-store' in response.headers['cache-control']
    assert client.get('/api/admin/wg-fleet/probes/assignment', headers=headers).status_code == 401
    assert client.get(PATH + '/assignment').status_code == 401


def test_failed_optional_path_does_not_touch_node_health_or_failure_counter(client, monkeypatch):
    _, result = enrolled(client, monkeypatch)
    enrollment = result['enrollment']
    headers = {'Authorization': 'Bearer ' + enrollment['token']}
    with db() as conn:
        before = legacy_state(conn)
    for sequence in (1, 2):
        response = client.post(PATH + '/report', headers=headers,
            json=observation(enrollment, sequence=sequence, endpoint_ok=False, failure_code='endpoint_mismatch'))
        assert response.status_code == 200, response.text
        assert response.json()['endpoint_health']['outer_verified'] is False
    with db() as conn:
        assert legacy_state(conn) == before
    assert client.post(PATH + '/report', headers=headers,
                       json=observation(enrollment, sequence=2)).status_code == 422


def test_revoke_rotation_and_old_enrollment_receipt_cannot_restore_access(client, monkeypatch):
    rid = str(uuid.uuid4())
    payload, result = enrolled(client, monkeypatch, request_id=rid)
    enrollment = result['enrollment']
    headers = {'Authorization': 'Bearer ' + enrollment['token']}
    response = command(client, 'endpoint_probe_revoke', {**payload,
        'probe_id': enrollment['probe_id'], 'generation': enrollment['generation']})
    assert response.status_code == 200, response.text
    assert client.get(PATH + '/assignment', headers=headers).status_code == 401
    assert command(client, 'endpoint_probe_enroll', payload, rid).status_code == 409
    newer = command(client, 'endpoint_probe_enroll', payload).json()['enrollment']
    assert newer['generation'] == enrollment['generation'] + 1
    assert client.post(PATH + '/report', headers=headers, json=observation(enrollment)).status_code == 401


def test_disabled_endpoint_can_revoke_old_enrollment_and_confirm_receipt(client, monkeypatch):
    payload, result = enrolled(client, monkeypatch)
    enrollment = result['enrollment']
    changed = change(endpoint_version=1, enabled=False)
    rid = str(uuid.uuid4())
    request = {**payload, 'endpoint_version': changed['version'],
               'probe_id': enrollment['probe_id'], 'generation': enrollment['generation']}
    for _ in range(2):
        response = command(client, 'endpoint_probe_revoke', request, rid)
        assert response.status_code == 200, response.text
        state = response.json()['endpoint_probe']
        assert state['status'] == 'revoked' and state['outer_verified'] is False
        assert state['endpoint_version'] == changed['version']
    assert client.get(PATH + '/assignment',
        headers={'Authorization': 'Bearer ' + enrollment['token']}).status_code == 401


@pytest.mark.parametrize('mutation', ['endpoint', 'metadata', 'archive'])
def test_changed_assignment_requires_explicit_reenrollment(client, monkeypatch, mutation):
    payload, result = enrolled(client, monkeypatch)
    headers = {'Authorization': 'Bearer ' + result['enrollment']['token']}
    if mutation == 'endpoint':
        change(endpoint_version=1, address='2606:4700:4700::1001')
    else:
        with db() as conn:
            conn.execute('UPDATE servers SET version=2' if mutation == 'metadata' else 'UPDATE wg_fleet_nodes SET archived=1')
    assert client.get(PATH + '/assignment', headers=headers).status_code == 409
    assert client.post(PATH + '/report', headers=headers,
                       json=observation(result['enrollment'])).status_code == 409


@pytest.mark.parametrize('body,status', [
    (b'x' * 4097, 413), (b'\xff', 422), (b'{"schema_version":2,"schema_version":2}', 422),
    (b'{"x":NaN}', 422), (b'{"x":{"duplicate":1,"duplicate":2}}', 422),
])
def test_bad_bodies_are_bounded_strict_and_do_not_consume_sequence(client, monkeypatch, body, status):
    _, result = enrolled(client, monkeypatch)
    response = client.post(PATH + '/report', content=body,
        headers={'Authorization': 'Bearer ' + result['enrollment']['token'], 'Content-Type': 'application/json'})
    assert response.status_code == status
    with db() as conn:
        assert conn.execute('SELECT last_sequence FROM wg_fleet_endpoint_probes').fetchone()[0] == 0
