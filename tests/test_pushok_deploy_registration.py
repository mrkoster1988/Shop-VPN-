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
