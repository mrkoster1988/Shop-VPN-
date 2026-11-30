"""Deploy registration through the existing Fleet management API."""
import json
import uuid

import pytest

from app import config as c, servers, wg_fleet as fleet
from app.db import db, one
from app.main import app
from app.security import admin
from test_shop import client, admin_headers
from test_wg_fleet import command, node

IP = '8.8.4.4'  # synthetic; no external connection
TOKEN = 'synthetic-WGDashboard-token-' + 'a' * 32
PAYLOAD = {'name': 'Deploy test', 'endpoint_ip': IP, 'confirm_ip': IP,
           'api_token': TOKEN, 'capacity': 100, 'location': 'Test'}


@pytest.fixture
def secure(client, monkeypatch):
    monkeypatch.setattr(c, 'SECURE_COOKIE', True)
    monkeypatch.setattr(c, 'PUBLIC_URL', 'https://shop.example/shop')
    monkeypatch.setenv('WG_FLEET_DOMAIN', 'pushok.shop')
    return client


def register(client, payload=None, rid=None):
    return command(client, 'deploy_register', PAYLOAD if payload is None else payload, rid)


def test_register_reserves_managed_domain_without_activation_or_secret_leak(secure):
    rid = str(uuid.uuid4())
    response = register(secure, rid=rid)
    assert response.status_code == 200, response.text
    assert 'no-store' in response.headers['cache-control']
    assert TOKEN not in response.text
    result = response.json()['node']
    sid = result['id']
    assert result['domain'] == 'wg1.pushok.shop'
    assert result['endpoint_ip'] == IP
    assert result['state'] == 'disabled'
    assert result['health'] == 'unknown'
    assert result['dns_state'] == 'pending'
    assert not result['readiness']['eligible_for_new']
    assert not result['readiness']['can_activate']
    with db() as conn:
        row = dict(conn.execute('SELECT * FROM servers WHERE id=?', (sid,)).fetchone())
        profile = servers.decode(row)
        assert profile == {'api': 'wgdashboard', 'url': 'https://wg1.pushok.shop',
                           'token': TOKEN, 'configuration': 'wg0',
                           'schedule_expiry': True, 'panel_timezone': 'Europe/Moscow'}
        assert conn.execute('SELECT accept_new FROM server_routing_nodes WHERE server_id=?',
                            (sid,)).fetchone()[0] == 0
        assert conn.execute('SELECT count(*) FROM wg_fleet_placements').fetchone()[0] == 0
        assert conn.execute('SELECT count(*) FROM subscriptions').fetchone()[0] == 0
        assert TOKEN not in '\n'.join(conn.iterdump())
        assert fleet.candidates(conn) == []
    assert register(secure, rid=rid).json()['node']['id'] == sid
    assert one('SELECT count(*) n FROM wg_fleet_nodes')['n'] == 1
    assert one("SELECT count(*) n FROM wg_fleet_audit WHERE action='deploy_register'")['n'] == 1
    # A fresh request cannot create another node with the same IP.
    assert register(secure).status_code == 409
    # No activation without DNS, API and independent traffic acceptance.
    assert command(secure, 'state', {'id': sid, 'version': 1, 'state': 'active'}).status_code == 409


def test_existing_allocator_shared_with_normal_create(secure):
    profile = {'api': 'wgdashboard', 'url': 'https://existing.example',
               'token': 'z'*32, 'configuration': 'wg0',
               'schedule_expiry': True, 'panel_timezone': 'Europe/Moscow'}
    old = command(secure, 'create', {'name': 'Old', 'endpoint_ip': '1.1.1.1', 'settings': profile})
    assert old.status_code == 200, old.text
    new = register(secure)
    assert new.status_code == 200, new.text
    assert old.json()['node']['domain'] == 'wg1.pushok.shop'
    assert new.json()['node']['domain'] == 'wg2.pushok.shop'


@pytest.mark.parametrize('patch', [
    {'endpoint_ip': '127.0.0.1', 'confirm_ip': '127.0.0.1'},
    {'endpoint_ip': '2606:4700:4700::1111', 'confirm_ip': '2606:4700:4700::1111'},
    {'confirm_ip': '1.1.1.1'},
    {'domain': 'auth.pushok.shop'},
    {'url': 'https://example.invalid'},
    {'state': 'active'},
    {'api_token': 'short'},
    {'api_token': 'a'*32 + '\n'},
])
def test_invalid_input_does_not_create_node_or_leak_token(secure, patch):
    result = register(secure, {**PAYLOAD, **patch})
    assert result.status_code == 422, result.text
    assert TOKEN not in result.text
    assert one('SELECT count(*) n FROM wg_fleet_nodes')['n'] == 0


def test_requires_owner_and_secure_shop_configuration(client, secure, monkeypatch):
    app.dependency_overrides[admin] = lambda: {'role': 'admin', 'id': 'employee'}
    try:
        assert register(secure).status_code == 403
    finally:
        app.dependency_overrides.pop(admin, None)
    monkeypatch.setattr(c, 'SECURE_COOKIE', False)
    assert register(secure).status_code == 409
    assert one('SELECT count(*) n FROM wg_fleet_nodes')['n'] == 0


def test_domain_configuration_conflict_is_not_silently_changed(secure, monkeypatch):
    monkeypatch.setenv('WG_FLEET_DOMAIN', 'another.example')
    assert register(secure).status_code == 409
    assert one('SELECT count(*) n FROM wg_fleet_nodes')['n'] == 0


def test_receipt_refuses_changed_profile_or_payload(secure):
    rid = str(uuid.uuid4())
    result = register(secure, rid=rid)
    assert result.status_code == 200, result.text
    sid = result.json()['node']['id']
    assert register(secure, {**PAYLOAD, 'capacity': 20}, rid).status_code == 409
    with db() as conn:
        row = dict(conn.execute('SELECT * FROM servers WHERE id=?', (sid,)).fetchone())
        profile = servers.decode(row)
        profile['token'] = 'rotated-token-' + 'z'*32
        conn.execute('UPDATE servers SET settings=?,version=version+1 WHERE id=?',
                     (c.encrypt(json.dumps(profile)), sid))
    replay = register(secure, rid=rid)
    assert replay.status_code == 409
    assert TOKEN not in replay.text
    assert one('SELECT count(*) n FROM wg_fleet_nodes')['n'] == 1


def test_disconnected_legacy_panel_does_not_block_new_deploy_ip(secure):
    """Owner's cleared historical settings cannot poison Deploy IP checks."""
    profile = {
        'api': 'wgdashboard', 'url': 'https://' + IP,
        'token': 'z'*40, 'configuration': 'wg-guest',
        'schedule_expiry': False,
    }
    with db() as conn:
        conn.execute(
            "UPDATE servers SET settings=?,state='active' WHERE id='test-wg'",
            (c.encrypt(json.dumps(profile)),),
        )
        version = conn.execute("SELECT version FROM servers WHERE id='test-wg'").fetchone()[0]
    detached = secure.post('/api/admin/servers/test-wg/disconnect', headers=admin_headers(),
                           json={'version': version, 'confirmation': 'DISCONNECT_WGDASHBOARD'})
    assert detached.status_code == 200, detached.text
    result = register(secure)
    assert result.status_code == 200, result.text
    assert result.json()['node']['endpoint_ip'] == IP
    with db() as conn:
        old = dict(conn.execute("SELECT * FROM servers WHERE id='test-wg'").fetchone())
        assert servers.connection_removed(servers.decode(old))
        assert old['state'] == 'disabled'


def test_deploy_still_refuses_corrupt_non_detached_profile(secure):
    with db() as conn:
        conn.execute(
            "UPDATE servers SET settings=? WHERE id='test-wg'",
            (c.encrypt('{"broken": true}'),),
        )
    denied = register(secure)
    assert denied.status_code == 409
    assert denied.json()['detail'] == 'deploy_existing_profile_unreadable'
    assert one("SELECT count(*) n FROM wg_fleet_nodes")['n'] == 0


def test_registration_refuses_known_numeric_panel_address(secure):
    node('legacy')
    with db() as conn:
        row = dict(conn.execute("SELECT * FROM servers WHERE id='legacy'").fetchone())
        profile = servers.decode(row)
        profile['url'] = 'https://' + IP
        conn.execute("UPDATE servers SET settings=? WHERE id='legacy'",
                     (c.encrypt(json.dumps(profile)),))
    assert register(secure).status_code == 409
    assert one('SELECT count(*) n FROM wg_fleet_nodes')['n'] == 0


def test_registration_refuses_an_existing_alternate_address(secure):
    profile = {'api': 'wgdashboard', 'url': 'https://existing.example',
               'token': 'z'*32, 'configuration': 'wg0',
               'schedule_expiry': True, 'panel_timezone': 'Europe/Moscow'}
    result = command(secure, 'create', {'name': 'Old',
        'endpoint_ip': '2606:4700:4700::1111', 'settings': profile})
    assert result.status_code == 200, result.text
    sid = result.json()['node']['id']
    alt = command(secure, 'endpoint_update', {'id': sid, 'version': 1,
           'endpoint_version': 0, 'address': IP, 'port': 51820, 'enabled': True})
    assert alt.status_code == 200, alt.text
    assert register(secure).status_code == 409
    assert one('SELECT count(*) n FROM wg_fleet_nodes')['n'] == 1


SERVICE = 'b'*64
SERVICE_PATH = '/api/admin/wg-fleet/deploy'


@pytest.fixture
def deploy_service(secure,monkeypatch):
    monkeypatch.setenv('WG_DEPLOY_SERVICE_ENABLED','true')
    monkeypatch.setenv('WG_DEPLOY_SERVICE_TOKEN',SERVICE)
    return secure


def scoped(client, action, job, *, payload=None, rid=None, credential=SERVICE):
    body={'action':action,'job_id':job}
    if payload is not None:
        body['payload']=payload
    if rid is not None:
        body['request_id']=rid
    return client.post(SERVICE_PATH,json=body,headers={'Authorization':'Bearer '+credential})


def test_service_only_owns_its_job_and_cannot_activate(deploy_service,monkeypatch):
    from app import providers
    job=str(uuid.uuid4())
    first=scoped(deploy_service,'register',job,payload=PAYLOAD)
    assert first.status_code==200,first.text
    assert SERVICE not in first.text and TOKEN not in first.text
    sid=first.json()['node']['id']
    repeated=scoped(deploy_service,'register',job,payload=PAYLOAD)
    assert repeated.json()['node']['id']==sid
    assert scoped(deploy_service,'status',job).json()['node']['state']=='disabled'
    assert scoped(deploy_service,'status',str(uuid.uuid4())).status_code==404
    assert scoped(deploy_service,'state',job,payload={'state':'active'}).status_code==422
    assert scoped(deploy_service,'check',job,payload={'id':'test-wg'},rid=str(uuid.uuid4())).status_code==422
    assert deploy_service.get('/api/admin/overview',headers={'Authorization':'Bearer '+SERVICE}).status_code==401
    assert deploy_service.post('/api/admin/wg-fleet/commands',headers={'Authorization':'Bearer '+SERVICE},
        json={'action':'state','request_id':str(uuid.uuid4()),'payload':{'id':sid,'version':1,'state':'active'}}).status_code==401
    calls=[]
    async def probe(row):
        calls.append(row['id'])
    monkeypatch.setattr(providers,'probe_server',probe)
    checked=scoped(deploy_service,'check',job,rid=str(uuid.uuid4()))
    assert checked.status_code==200,checked.text
    assert checked.json()['node']['health']=='ok'
    assert checked.json()['node']['state']=='disabled'
    assert calls==[sid]
    with db() as conn:
        assert conn.execute('SELECT accept_new FROM server_routing_nodes WHERE server_id=?',(sid,)).fetchone()[0]==0
        assert TOKEN not in '\n'.join(conn.iterdump())
        assert SERVICE not in '\n'.join(conn.iterdump())


def test_scope_does_not_adopt_existing_owner_registration(deploy_service):
    job=str(uuid.uuid4())
    response=register(deploy_service,rid=job)
    assert response.status_code==200
    assert scoped(deploy_service,'status',job).status_code==404
    assert scoped(deploy_service,'register',job,payload=PAYLOAD).status_code==409


def test_scoped_service_rejects_changed_node_or_credential(deploy_service,monkeypatch):
    job=str(uuid.uuid4())
    result=scoped(deploy_service,'register',job,payload=PAYLOAD)
    assert result.status_code==200
    sid=result.json()['node']['id']
    assert scoped(deploy_service,'status',job,credential='c'*64).status_code==401
    assert scoped(deploy_service,'status',job,credential=c.ADMIN_TOKEN).status_code==401
    with db() as conn:
        conn.execute('UPDATE servers SET version=version+1 WHERE id=?',(sid,))
    assert scoped(deploy_service,'status',job).status_code==409
    assert scoped(deploy_service,'check',job,rid=str(uuid.uuid4())).status_code==409
    monkeypatch.setenv('WG_DEPLOY_SERVICE_ENABLED','false')
    assert scoped(deploy_service,'status',job).status_code==503


def test_service_body_bound_and_secret_reuse(deploy_service,monkeypatch):
    job=str(uuid.uuid4())
    assert deploy_service.post(SERVICE_PATH,headers={'Authorization':'Bearer '+SERVICE},
        content=b'x'*16385).status_code==413
    monkeypatch.setenv('FLOW_SHOP_BRIDGE_SECRET',SERVICE)
    assert scoped(deploy_service,'register',job,payload=PAYLOAD).status_code==503
    assert one('SELECT count(*) n FROM wg_fleet_nodes')['n']==0
