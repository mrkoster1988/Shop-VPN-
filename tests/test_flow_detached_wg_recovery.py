"""Emergency migration after a WGDashboard control-plane record was detached.

No new entitlement or trial is granted, and the old remote peer is never
reported revoked without confirmation from the original VPS.
"""
import time

import pytest
from fastapi import HTTPException

from app import config as c, flow_identity_bridge, flow_wireguard, providers, servers
from app import wg_fleet as fleet, wg_fleet_management as management
from app import wg_fleet_plan as planner
from app.db import db, one
from test_shop import client
from test_wg_fleet import CONFIG, command, entitled, fake_provider, node, reconcile


def disconnected_pair(client):
    node('source', load=70)
    node('target', load=10)
    expiry = entitled(client, 'source')
    response = servers.disconnect_wgdashboard('source', 1)
    assert response['status'] == 'disconnected'
    assert response['bound_subscriptions'] == 1
    return expiry


def test_recovery_requires_lost_mode_signed_review_and_developer(client):
    disconnected_pair(client)
    with db() as conn:
        listing = management.snapshot(conn, developer=True)['nodes']
        assert next(row for row in listing if row['id'] == 'source')['connection_detached'] is True
        with pytest.raises(HTTPException):
            planner.build(conn, 'source', 2, lost=False)
        plan = planner.build(conn, 'source', 2, lost=True)
        assert plan['can_start']
        assert plan['mode'] == 'lost'
        assert 'detached_source_revocation_unconfirmed' in plan['warnings']
        assert plan['counts']['primary_active'] == 1
    assert command(client, 'drain', {'id': 'source', 'version': 2, 'lost': False}).status_code in (404, 409)
    assert command(client, 'drain', {'id': 'source', 'version': 2, 'lost': True}).status_code == 409
    assert one("SELECT server_id FROM subscriptions WHERE id='sub'")['server_id'] == 'source'
    with db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM wg_fleet_operations").fetchone()[0] == 0


def test_recovery_preserves_access_and_tracks_unconfirmed_old_peer(client, monkeypatch):
    expiry = disconnected_pair(client)
    link = client.put('/api/flow/wireguard/subscriptions/sub/link',
                      json={'action': 'enable', 'version': 0}).json()['url']
    assert flow_identity_bridge.subscription_reply(1, 'existing')['status'] == 'revoked'
    assert client.get(link).json()['state'] == 'revoked'

    created, revoked = fake_provider(monkeypatch)
    async def unreachable_old_peer(sub):
        if sub['server_id'] == 'source':
            raise TimeoutError('old panel unavailable')
        revoked.append(dict(sub))
    monkeypatch.setattr(providers, 'disable', unreachable_old_peer)

    with db() as conn:
        plan = planner.build(conn, 'source', 2, lost=True)
    response = command(client, 'drain', {
        'id': 'source', 'version': 2, 'lost': True, 'deadline_hours': 24,
        'plan_token': plan['plan_token'],
    })
    assert response.status_code == 200, response.text
    # A drain must not accidentally turn a tombstone into a publishable source.
    assert servers.detached_server('source')
    assert flow_wireguard.feed_for_owned_subscription(1, 'sub')['state'] == 'revoked'

    for _ in range(4):
        reconcile()
        if one("SELECT server_id FROM subscriptions WHERE id='sub'")['server_id'] == 'target':
            break
    current = one("SELECT server_id,user_id,state,expires FROM subscriptions WHERE id='sub'")
    assert current == {'server_id': 'target', 'user_id': 1, 'state': 'active', 'expires': expiry}
    assert one("SELECT count(*) n FROM subscriptions WHERE user_id=1")['n'] == 1
    assert one("SELECT count(*) n FROM flow_auto_grants")['n'] == 0
    assert flow_identity_bridge.subscription_reply(1, 'existing') == {
        'status': 'active', 'subscription_url': link,
    }
    feed = client.get(link).json()
    assert feed['state'] == 'active' and feed['expires_at'] == expiry
    assert 'target' in feed['profiles'][0]['config']
    assert created and created[0]['server_id'] == 'target'
    old = one("""SELECT role,state,secret,error FROM wg_fleet_placements
                 WHERE server_id='source' AND subscription_id='sub'""")
    assert old['role'] == 'retiring' and old['state'] == 'revoking'
    assert old['secret'] is not None
    assert old['error'] == 'RemoteRevokeUnconfirmed'
    assert not any(row['server_id'] == 'source' for row in revoked)
    assert one("SELECT settings FROM servers WHERE id='source'")['settings'] is not None


def test_newly_issued_ready_subscription_beats_old_revoked_server(client):
    disconnected_pair(client)
    with db() as conn:
        conn.execute("""INSERT INTO subscriptions
            (id,user_id,protocol,state,expires,server_id,secret,credential_id)
            VALUES ('zz-new',1,'wg','active',?,?,?,?)""",
            (int(time.time()) + 86400, 'target', c.encrypt(CONFIG), c.encrypt('fresh-key')))
    discovered = flow_wireguard.discover(1)['subscriptions']
    assert [row['state'] for row in discovered] == ['revoked', 'active']
    result = flow_identity_bridge.subscription_reply(1, 'existing')
    assert result['status'] == 'active' and result['subscription_url']
    assert flow_wireguard.feed_for_link(result['subscription_url'].rsplit('/', 1)[-1])['state'] == 'active'
