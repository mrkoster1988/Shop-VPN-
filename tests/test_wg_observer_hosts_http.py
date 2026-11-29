"""HTTP admission, privilege separation and encrypted host enrollment receipts."""
import hashlib
import hmac
import json
import time
import uuid

import pytest

from app import config as c, wg_fleet_management as management
from app.db import db, one
from app.security import digest
from test_shop import client, admin_headers
from test_wg_fleet import command, node
from test_wg_fleet_endpoints import managed_node, change, legacy_state
from test_wg_observer_hosts import body, report


PATH = '/api/admin/wg-fleet'
POLL = PATH + '/observer-hosts/poll'
MAX_BODY = 512 * 1024


@pytest.fixture
def secure(client, monkeypatch):
    monkeypatch.setattr(c, 'SECURE_COOKIE', True)
    monkeypatch.setattr(c, 'PUBLIC_URL', 'https://shop.example')
    return client


def enroll(client, payload=None, rid=None):
    response = command(client, 'observer_host_enroll', payload or {'name': 'Observer'}, rid)
    assert response.status_code == 200, response.text
    assert 'no-store' in response.headers['cache-control']
    return response.json()


def headers(enrolled):
    return {'Authorization': 'Bearer ' + enrolled['host_enrollment']['token'],
            'Content-Type': 'application/json'}


def poll(client, enrolled, sequence=1, installations=None, receipt=None, raw=None):
    raw = json.dumps(body(enrolled, sequence, installations, receipt)).encode() if raw is None else raw
    return client.post(POLL, content=raw, headers=headers(enrolled))


def bridge(client, monkeypatch, *, action='snapshot', payload=None, role='admin', actor=None,
           rid=None, domain=b'pushok-wg-fleet-management-v1:'):
    monkeypatch.setenv('WG_FLEET_MANAGEMENT_ENABLED', 'true')
    monkeypatch.setenv('FLOW_SHOP_BRIDGE_SECRET', 'ab' * 32)
    raw = json.dumps({'action': action, 'payload': payload or {}, 'actor_role': role,
                      'actor': actor or str(uuid.uuid4()), 'request_id': rid or str(uuid.uuid4())}).encode()
    stamp = str(int(time.time()))
    signature = hmac.new(bytes.fromhex('ab' * 32), domain + stamp.encode() + b':' + raw, hashlib.sha256).hexdigest()
    return client.post(PATH + '/bridge', content=raw,
                       headers={'Content-Type': 'application/json', 'X-Pushok-Management': stamp + ':' + signature})


def test_http_enrollment_receipt_is_encrypted_and_uuid_replay_has_no_second_host(secure):
    rid = str(uuid.uuid4())
    first = enroll(secure, rid=rid)
    token = first['host_enrollment']['token']
    with db() as conn:
        stored = conn.execute('SELECT response FROM wg_fleet_requests WHERE request_id=?', (rid,)).fetchone()[0]
        receipt = json.loads(stored)
        assert receipt['receipt_format'] == management.ENROLLMENT_RECEIPT
        assert json.loads(c.decrypt(receipt['ciphertext'])) == first
        assert token not in '\n'.join(conn.iterdump())
        assert conn.execute('SELECT count(*) FROM wg_observer_hosts').fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM wg_fleet_audit WHERE action='observer_host_enroll'").fetchone()[0] == 1
    assert enroll(secure, rid=rid) == first
    conflict = command(secure, 'observer_host_enroll', {'name': 'Different request'}, rid)
    assert conflict.status_code == 409 and token not in conflict.text
    projected = secure.get(PATH, headers=admin_headers())
    assert projected.status_code == 200
    assert projected.json()['capabilities']['observer_hosts'] is True
    assert projected.json()['observer_hosts'] == [first['host']]
    assert token not in projected.text and 'token_hash' not in projected.text


def test_replay_updates_current_host_but_never_reveals_a_rotated_or_revoked_token(secure):
    original_rid = str(uuid.uuid4())
    first = enroll(secure, rid=original_rid)
    assert poll(secure, first).status_code == 200
    repeated = enroll(secure, rid=original_rid)
    assert repeated['host_enrollment'] == first['host_enrollment']
    assert repeated['host']['last_seen'] is not None and repeated['host']['online'] is True
    rotation = {'id': first['host']['id'], 'version': 1, 'name': 'Rotated'}
    rotation_rid = str(uuid.uuid4())
    current = enroll(secure, rotation, rotation_rid)
    assert current['host']['generation'] == 2
    stale = command(secure, 'observer_host_enroll', {'name': 'Observer'}, original_rid)
    assert stale.status_code == 409 and stale.json()['detail'] == 'wg_observer_host_receipt_unavailable'
    assert poll(secure, first).status_code == 401
    assert poll(secure, current).status_code == 200
    revoked = command(secure, 'observer_host_revoke', {'id': first['host']['id'], 'version': 2})
    assert revoked.status_code == 200 and revoked.json()['host']['status'] == 'revoked'
    assert command(secure, 'observer_host_enroll', rotation, rotation_rid).status_code == 409
    assert poll(secure, current, 2).status_code == 401


def test_corrupted_encrypted_receipt_returns_safe_error_without_secret_or_mutation(secure):
    rid = str(uuid.uuid4())
    first = enroll(secure, rid=rid)
    with db() as conn:
        conn.execute('UPDATE wg_fleet_requests SET response=? WHERE request_id=?',
                     (json.dumps({'receipt_format': management.ENROLLMENT_RECEIPT, 'ciphertext': 'PRIVATE-CORRUPTION'}), rid))
    result = command(secure, 'observer_host_enroll', {'name': 'Observer'}, rid)
    assert result.status_code == 409
    assert result.json()['detail'] == 'wg_observer_host_receipt_unavailable'
    assert 'PRIVATE-CORRUPTION' not in result.text and first['host_enrollment']['token'] not in result.text
    assert one('SELECT count(*) n FROM wg_observer_hosts')['n'] == 1


@pytest.mark.parametrize('secure_cookie,public_url', [(False, 'https://shop.example'), (True, 'http://shop.example')])
def test_tls_configuration_required_for_enrollment_replay_and_poll(secure, monkeypatch, secure_cookie, public_url):
    rid = str(uuid.uuid4())
    existing = enroll(secure, rid=rid)
    monkeypatch.setattr(c, 'SECURE_COOKIE', secure_cookie)
    monkeypatch.setattr(c, 'PUBLIC_URL', public_url)
    assert command(secure, 'observer_host_enroll', {'name': 'New'}).status_code == 409
    assert command(secure, 'observer_host_enroll', {'name': 'Observer'}, rid).status_code == 409
    assert poll(secure, existing).status_code == 409
    assert one('SELECT count(*) n FROM wg_observer_hosts')['n'] == 1
    assert one('SELECT last_sequence FROM wg_observer_hosts')['last_sequence'] == 0


def test_host_probe_endpoint_and_admin_bearers_are_not_interchangeable(secure):
    managed_node()
    endpoint = change()
    base = command(secure, 'probe_enroll', {'id': 'node-a', 'version': 1}).json()['enrollment']
    alternate = command(secure, 'endpoint_probe_enroll', {
        'id': 'node-a', 'version': 1, 'endpoint_id': endpoint['id'], 'endpoint_version': 1}).json()['enrollment']
    enrolled = enroll(secure)
    for token in (base['token'], alternate['token'], c.ADMIN_TOKEN):
        response = secure.post(POLL, json=body(enrolled), headers={'Authorization': 'Bearer ' + token})
        assert response.status_code == 401
    assert secure.post(POLL, json=body(enrolled)).status_code == 401
    for prefix in ('/probes', '/endpoint-probes'):
        assert secure.get(PATH + prefix + '/assignment', headers=headers(enrolled)).status_code == 401
        assert secure.post(PATH + prefix + '/report', json={}, headers=headers(enrolled)).status_code == 401
    assert secure.get(PATH, headers=headers(enrolled)).status_code == 401
    assert secure.post(PATH + '/commands', headers=headers(enrolled), json={
        'action': 'observer_host_enroll', 'payload': {'name': 'Unauthorized'}, 'request_id': str(uuid.uuid4())}).status_code == 401
    assert poll(secure, enrolled).status_code == 200


def test_shop_administrator_can_read_redacted_inventory_but_cannot_control_hosts(secure):
    enrolled = enroll(secure)
    raw_session = 'test-administrator-observer-session'
    now = int(time.time())
    with db() as conn:
        sid = conn.execute("""INSERT INTO staff_users(email,password,role,enabled,created,updated)
            VALUES ('observer-admin@example.invalid','unused-test-hash','support',0,?,?)""", (now, now)).lastrowid
        conn.execute("INSERT INTO staff_role_assignments(staff_id,role,enabled) VALUES (?,'administrator',1)", (sid,))
        conn.execute('INSERT INTO staff_sessions(token_hash,staff_id,created,expires) VALUES (?,?,?,?)',
                     (digest(raw_session), sid, now, now + 600))
    cookie = {'Cookie': 'staff_session=' + raw_session}
    response = secure.get(PATH, headers=cookie)
    assert response.status_code == 200 and response.json()['observer_hosts'][0]['id'] == enrolled['host']['id']
    assert enrolled['host_enrollment']['token'] not in response.text
    for action in management.HOST_MUTATIONS:
        result = secure.post(PATH + '/commands', headers=cookie, json={
            'action': action, 'payload': {}, 'request_id': str(uuid.uuid4())})
        assert result.status_code == 403
    assert one('SELECT version FROM wg_observer_hosts')['version'] == 1


def test_mini_bridge_roles_domain_and_actor_receipts_are_enforced(secure, monkeypatch):
    actor, rid = str(uuid.uuid4()), str(uuid.uuid4())
    result = bridge(secure, monkeypatch, action='observer_host_enroll', role='developer',
                    payload={'name': 'Mini host'}, actor=actor, rid=rid)
    assert result.status_code == 200
    enrolled = result.json()
    repeated = bridge(secure, monkeypatch, action='observer_host_enroll', role='developer',
                      payload={'name': 'Mini host'}, actor=actor, rid=rid)
    assert repeated.json()['host_enrollment'] == enrolled['host_enrollment']
    read = bridge(secure, monkeypatch)
    assert read.status_code == 200 and read.json()['observer_hosts'][0]['id'] == enrolled['host']['id']
    assert enrolled['host_enrollment']['token'] not in read.text
    for action in management.HOST_MUTATIONS:
        assert bridge(secure, monkeypatch, action=action).status_code == 403
    assert bridge(secure, monkeypatch, role='owner').status_code == 401
    assert bridge(secure, monkeypatch, domain=b'wrong-domain:').status_code == 401
    assert one('SELECT count(*) n FROM wg_observer_hosts')['n'] == 1


def test_management_requires_request_id_and_replay_cannot_regress_delivered_host_state(secure):
    missing = secure.post(PATH + '/commands', headers=admin_headers(), json={
        'action': 'observer_host_enroll', 'payload': {'name': 'Missing receipt'}})
    assert missing.status_code == 422
    assert one('SELECT count(*) n FROM wg_observer_hosts')['n'] == 0
    node('node-a')
    enrolled, installation = enroll(secure), report()
    assert poll(secure, enrolled, installations=[installation]).status_code == 200
    rid = str(uuid.uuid4())
    payload = {'id': enrolled['host']['id'], 'version': 1, 'items': [
        {'installation_id': installation['id'], 'fingerprint': installation['fingerprint'],
         'action': 'install', 'release': 'v2.035'}]}
    queued = command(secure, 'observer_host_jobs', payload, rid)
    assert queued.status_code == 200
    delivery = poll(secure, enrolled, 2, [installation]).json()['job']
    repeated = command(secure, 'observer_host_jobs', payload, rid)
    assert repeated.status_code == 200
    assert repeated.json()['host']['jobs'][0]['state'] == 'delivered'
    assert repeated.json()['host']['jobs'][0]['id'] == delivery['id']
    assert one('SELECT count(*) n FROM wg_observer_jobs')['n'] == 1
    denied = command(secure, 'observer_host_cancel', {'id': enrolled['host']['id'], 'version': 2, 'job_id': delivery['id']})
    assert denied.status_code == 409 and denied.json()['detail'] == 'wg_observer_host_already_delivered'


def test_poll_preserves_raw_bytes_for_replay_and_accepts_real_inventory_above_old_limit(secure):
    enrolled = enroll(secure)
    inventory = [report('missing-' + str(index)) for index in range(80)]
    raw = json.dumps(body(enrolled, installations=inventory)).encode()
    assert len(raw) > 16_384
    first = poll(secure, enrolled, raw=raw)
    assert first.status_code == 200
    assert poll(secure, enrolled, raw=raw).json() == first.json()
    changed_bytes = poll(secure, enrolled, raw=raw + b' ')
    assert changed_bytes.status_code == 409 and changed_bytes.json()['detail'] == 'wg_observer_host_request_conflict'
    assert one('SELECT count(*) n FROM wg_observer_installations')['n'] == 80


def test_poll_exact_512kib_limit_and_streamed_oversize_never_advance_sequence(secure):
    enrolled = enroll(secure)
    raw = json.dumps(body(enrolled)).encode()
    exact = raw + b' ' * (MAX_BODY - len(raw))
    accepted = poll(secure, enrolled, raw=exact)
    assert accepted.status_code == 200
    oversized = json.dumps(body(enrolled, 2)).encode()
    oversized += b' ' * (MAX_BODY + 1 - len(oversized))
    result = secure.post(POLL, content=iter([oversized[:100_000], oversized[100_000:]]),
                         headers={**headers(enrolled), 'Content-Length': '0'})
    assert result.status_code == 413 and result.content == b''
    assert one('SELECT last_sequence FROM wg_observer_hosts')['last_sequence'] == 1


@pytest.mark.parametrize('method,path', [('PUT', POLL), ('POST', PATH + '/commands'),
                                         ('POST', PATH + '/observer-hosts/poll/'), ('POST', PATH + '/probes/report')])
def test_larger_body_budget_is_not_inherited_by_other_method_or_route(secure, method, path):
    enrolled = enroll(secure)
    response = secure.request(method, path, content=iter([b' ' * 9000, b' ' * 9000]),
                              headers={**headers(enrolled), 'Content-Length': '0'}, follow_redirects=False)
    assert response.status_code == 413 and response.content == b''
    assert one('SELECT last_sequence FROM wg_observer_hosts')['last_sequence'] == 0


@pytest.mark.parametrize('raw', [b'{"schema_version":1,"schema_version":1}', b'{"private":NaN}',
                                  b'{"private":"DO-NOT-ECHO-LOCAL-CONFIG"}'])
def test_poll_json_rejection_is_safe_and_does_not_consume_sequence(secure, raw):
    enrolled = enroll(secure)
    response = poll(secure, enrolled, raw=raw)
    assert response.status_code == 422
    assert response.json() == {'detail': 'wg_observer_host_invalid'}
    assert 'DO-NOT-ECHO' not in response.text
    assert one('SELECT last_sequence FROM wg_observer_hosts')['last_sequence'] == 0


def test_host_poll_rate_budget_is_separate_for_other_host_on_same_nat(secure):
    first, second = enroll(secure), enroll(secure, {'name': 'Second'})
    for sequence in range(1, 31):
        assert poll(secure, first, sequence).status_code == 200
    denied = poll(secure, first, 31)
    assert denied.status_code == 429 and 'retry-after' in denied.headers
    assert poll(secure, second).status_code == 200
    assert one('SELECT last_sequence FROM wg_observer_hosts WHERE id=?', (first['host']['id'],))['last_sequence'] == 30


def test_http_successful_installation_receipt_does_not_touch_traffic_health(secure):
    node('node-a')
    enrolled, installation = enroll(secure), report()
    with db() as conn:
        conn.execute("DELETE FROM wg_fleet_health WHERE server_id='node-a'")
        before = legacy_state(conn)
    assert poll(secure, enrolled, installations=[installation]).status_code == 200
    queued = command(secure, 'observer_host_jobs', {'id': enrolled['host']['id'], 'version': 1, 'items': [
        {'installation_id': installation['id'], 'fingerprint': installation['fingerprint'],
         'action': 'install', 'release': 'v2.035'}]})
    assert queued.status_code == 200
    job = poll(secure, enrolled, 2, [installation]).json()['job']
    installed = installation | {'status': 'installed', 'timer_enabled': True, 'timer_active': True, 'release': 'v2.035'}
    completed = poll(secure, enrolled, 3, [installed], {'job_id': job['id'], 'state': 'succeeded', 'error_code': None})
    assert completed.status_code == 200 and completed.json()['ack_job_id'] == job['id']
    with db() as conn:
        assert legacy_state(conn) == before
    projected = secure.get(PATH, headers=admin_headers()).json()
    assert next(row for row in projected['nodes'] if row['id'] == 'node-a')['traffic_verified'] is False
