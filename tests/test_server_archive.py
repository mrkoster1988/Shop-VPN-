"""Owner-facing server archive preserves technical and financial references.

Archive is only a presentation switch, never a remote revoke or delete.
"""
import json

from app import config as c, servers, flow_wireguard, flow_wireguard_devices
from app.db import one
from test_shop import client
from test_server_disconnect import prepare


def auth():
    return {'Authorization': 'Bearer ' + c.ADMIN_TOKEN}


def toggle(client, version, hidden, *, confirmation=None, headers=None):
    return client.put('/api/admin/servers/test-wg/visibility',
        headers=auth() if headers is None else headers,
        json={'version': version, 'hidden': hidden,
              'confirmation': confirmation or ('ARCHIVE_SERVER' if hidden else 'RESTORE_SERVER')})


def test_archive_is_owner_only_and_cannot_hide_active_server(client):
    version = prepare(client)
    assert toggle(client, version, True).status_code == 409
    assert client.put('/api/admin/servers/test-wg/visibility', json={
        'version': version, 'hidden': True, 'confirmation': 'ARCHIVE_SERVER'
    }).status_code == 401
    assert toggle(client, version, True, confirmation='RESTORE_SERVER').status_code == 422
    assert toggle(client, version+1, True).status_code == 409
    assert one("SELECT count(*) n FROM server_changes WHERE action='owner_hidden'")['n'] == 0


def test_archive_detached_with_bound_subscriptions_and_restore(client):
    version = prepare(client)
    assert servers.disconnect_wgdashboard('test-wg', version)['status'] == 'disconnected'
    disabled = one("SELECT * FROM servers WHERE id='test-wg'")
    sid = disabled['version']
    assert client.delete('/api/admin/servers/test-wg', headers=auth()).status_code == 409
    before_sub = one("SELECT id,server_id,state,expires,secret FROM subscriptions LIMIT 1")
    before_orders = one("SELECT id,status,amount FROM orders WHERE id='paid-original'")
    before_key = one("SELECT settings FROM servers WHERE id='test-wg'")

    result = toggle(client,sid,True)
    assert result.status_code == 200, result.text
    assert result.json() == {'ok':True,'hidden':True,
                             'history_preserved':True,'remote_peers_revoked':False}
    rows = client.get('/api/admin/servers',headers=auth()).json()['servers']
    archived = next(x for x in rows if x['id']=='test-wg')
    assert archived['admin_hidden'] is True
    assert archived['connection_detached'] is True
    assert archived['bound_subscriptions'] == 1
    assert one("SELECT id,server_id,state,expires,secret FROM subscriptions LIMIT 1") == before_sub
    assert one("SELECT id,status,amount FROM orders WHERE id='paid-original'") == before_orders
    assert one("SELECT settings FROM servers WHERE id='test-wg'") == before_key
    assert one("SELECT version FROM servers WHERE id='test-wg'")['version'] == sid
    # Idempotency: a repeated tap cannot insert an unlimited number of events.
    assert toggle(client,sid,True).status_code == 200
    assert one("SELECT count(*) n FROM server_changes WHERE action='owner_hidden'")['n'] == 1

    assert toggle(client,sid,False).status_code == 200
    rows = client.get('/api/admin/servers',headers=auth()).json()['servers']
    assert next(x for x in rows if x['id']=='test-wg')['admin_hidden'] is False
    assert one("SELECT count(*) n FROM server_changes WHERE action='owner_unhidden'")['n'] == 1
    assert client.delete('/api/admin/servers/test-wg', headers=auth()).status_code == 409


def test_expired_on_detached_node_is_reported_as_expired_to_flow(client):
    version=prepare(client)
    assert servers.disconnect_wgdashboard('test-wg',version)['status']=='disconnected'
    from app.db import execute
    execute("UPDATE subscriptions SET expires=0,state='expired' WHERE id=?",('8b300651-e466-466b-9140-eac2296b6b62',))
    state=flow_wireguard.discover(1)['subscriptions'][0]
    assert state['state']=='expired' and state['ready'] is False
    feed=flow_wireguard.feed_for_owned_subscription(1,'8b300651-e466-466b-9140-eac2296b6b62')
    assert feed['state']=='expired' and feed['profiles']==[]
    d=flow_wireguard_devices.feed_for_user(1,'8b300651-e466-466b-9140-eac2296b6b63')
    assert d['state']=='expired' and d['profiles']==[]


def test_empty_disabled_wireguard_with_registered_observer_must_be_archived(client):
    from app.db import db
    from test_wg_fleet import node
    node('observed')
    with db() as conn:
        conn.execute("UPDATE servers SET state='disabled' WHERE id='observed'")
    record=next(x for x in client.get('/api/admin/servers',headers=auth()).json()['servers']
                if x['id']=='observed')
    assert record['bound_subscriptions']==0
    assert record['can_delete'] is False
    assert 'парк' in record['delete_blocker'].lower() or 'wireguard' in record['delete_blocker'].lower()
    response=client.delete('/api/admin/servers/observed',headers=auth())
    assert response.status_code==409
    assert one("SELECT id FROM servers WHERE id='observed'") is not None
    archived=toggle_observed(client,record['version'],True)
    assert archived.status_code==200


def toggle_observed(client, version, hidden):
    return client.put('/api/admin/servers/observed/visibility',
        headers=auth(), json={'version':version,'hidden':hidden,
            'confirmation':'ARCHIVE_SERVER' if hidden else 'RESTORE_SERVER'})
