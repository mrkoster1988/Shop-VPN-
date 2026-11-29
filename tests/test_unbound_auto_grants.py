"""Paid access must recover never-issued trials without guessing old peer bindings."""
import asyncio
import time

import pytest

from app import config as c, flow_auto_provision, providers, servers, service
from app.db import db, execute, one
from test_shop import client, register, confirm
from test_wg_fleet import CONFIG, node


def unbound_trial(client):
    execute('UPDATE wg_fleet_policy SET enabled=1')
    execute('UPDATE flow_auto_policy SET enabled=1,days=7')
    register(client)
    sub = one("SELECT * FROM subscriptions WHERE user_id=1 AND protocol='wg'")
    assert sub['server_id'] is None and sub['state'] == 'pending'
    execute('UPDATE flow_auto_policy SET enabled=0')
    return sub


@pytest.mark.parametrize('state', ['pending', 'expired', 'revoked'])
def test_paid_checkout_recovers_unissued_trial_when_free_policy_is_off(client, monkeypatch, state):
    sub = unbound_trial(client)
    if state != 'pending':
        execute('UPDATE subscriptions SET state=?,expires=1 WHERE id=?', (state, sub['id']))
        execute('UPDATE flow_auto_grants SET state=?', ('expired' if state == 'expired' else 'superseded',))
    node('healthy')
    monkeypatch.setattr(providers, 'available', servers.available)
    calls = []

    async def provision(remote):
        calls.append(dict(remote))
        return CONFIG

    monkeypatch.setattr(providers, 'provision', provision)
    response = client.post('/api/orders', json={'plan': 'month', 'protocol': 'wg'})
    assert response.status_code == 200, response.text
    oid = response.json()['id']
    assert one('SELECT server_id FROM subscriptions')['server_id'] is None
    assert confirm(client, oid).status_code == 200
    asyncio.run(service.fulfill(oid))
    asyncio.run(service.fulfill(oid))
    saved = one('SELECT * FROM subscriptions')
    assert saved['id'] == sub['id'] and saved['server_id'] == 'healthy'
    assert saved['state'] == 'active' and saved['expires'] > time.time() + 29 * 86400
    assert len(calls) == 1 and calls[0]['server_id'] == 'healthy'
    assert one('SELECT status FROM orders')['status'] == 'active'
    assert asyncio.run(flow_auto_provision.process_pending()) == 0


def test_paid_worker_pins_recovered_node_and_term_before_lost_reply(client, monkeypatch):
    sub = unbound_trial(client)
    node('healthy')
    execute("INSERT INTO orders(id,user_id,protocol,plan,days,amount,created,status) "
            "VALUES ('paid',1,'wg','month',30,199,?,'paid')", (int(time.time()),))
    calls = []

    async def provision(remote):
        calls.append(dict(remote))
        if len(calls) == 1:
            raise TimeoutError('lost acknowledgement')
        return CONFIG

    monkeypatch.setattr(providers, 'provision', provision)
    asyncio.run(service.fulfill('paid'))
    assert one('SELECT server_id FROM subscriptions')['server_id'] == 'healthy'
    assert len(calls) == 1
    node('less-loaded', load=0)
    execute('UPDATE orders SET next_attempt=0')
    asyncio.run(service.fulfill('paid'))
    assert len(calls) == 2
    assert (calls[0]['id'], calls[0]['expires'], calls[0]['server_id']) == (
        calls[1]['id'], calls[1]['expires'], calls[1]['server_id'])
    assert one('SELECT status FROM orders')['status'] == 'active'
    assert one('SELECT id FROM subscriptions')['id'] == sub['id']


@pytest.mark.parametrize('damaged', ['secret', 'credential_id', 'active', 'missing_grant'])
def test_existing_or_unproven_access_is_never_rebound(client, damaged):
    sub = unbound_trial(client)
    node('healthy')
    if damaged in ('secret', 'credential_id'):
        execute('UPDATE subscriptions SET '+damaged+'=?', (c.encrypt('existing'),))
    elif damaged == 'active':
        execute("UPDATE subscriptions SET state='active',expires=?", (int(time.time()) + 86400,))
    else:
        execute('DELETE FROM flow_auto_grants')
    assert not servers.available('wg', 1)
    assert one('SELECT server_id FROM subscriptions WHERE id=?', (sub['id'],))['server_id'] is None


def test_unissued_trial_waits_for_verified_capacity(client):
    unbound_trial(client)
    assert not servers.available('wg', 1)
    node('unhealthy')
    execute('DELETE FROM wg_fleet_health')
    assert not servers.available('wg', 1)
    assert one('SELECT server_id FROM subscriptions')['server_id'] is None
