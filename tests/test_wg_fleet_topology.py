"""Infrastructure constraints never change account rights or issued keys."""
import asyncio
import json
import time
import uuid

import pytest
from fastapi import HTTPException

from app import config as c, service, wg_fleet as fleet, wg_fleet_health as health, wg_fleet_management as management
from app import wg_fleet_topology as topology
from app.db import db, one
from test_shop import client, admin_headers
from test_wg_fleet import node, entitled, fake_provider, reconcile, command, observation, CONFIG


def labels(sid, provider='', group=''):
    with db() as conn:
        topology.update(conn,sid,provider=provider,failure_domain=group)


def separation(client, value, version=1):
    response = command(client,'policy',{'version':version,'enabled':True,'standby_count':1,
                                       'standby_separation':value})
    assert response.status_code == 200, response.text
    return response.json()['policy']


def test_separation_filters_before_strict_minimum_and_keeps_one_account(client,monkeypatch):
    node('node-a',load=60);node('node-b',load=5);node('node-c',load=40);node('node-d',load=15)
    expires = entitled(client)
    labels('node-a','Alpha','dc-one');labels('node-b',' alpha ','dc-two')
    labels('node-c','Beta','dc-three');labels('node-d','Gamma','dc-four')
    separation(client,'different_provider')
    created,_ = fake_provider(monkeypatch)
    reconcile()
    assert [entry['server_id'] for entry in created] == ['node-d']
    assert one('SELECT count(*) n FROM subscriptions')['n'] == 1
    assert one("SELECT expires FROM subscriptions WHERE id='sub'")['expires'] == expires
    with db() as conn:
        assert fleet.policy(conn)['standby_separation'] == 'different_provider'
        assert topology.selection_allowed(conn,'node-a','node-b') is False
        assert topology.selection_allowed(conn,'node-a','node-d') is True


@pytest.mark.parametrize('mode',['different_provider','different_failure_domain'])
def test_unknown_infrastructure_is_not_independent(client,monkeypatch,mode):
    node('node-a');node('node-b')
    entitled(client)
    labels('node-a','Alpha','site-a')
    separation(client,mode)
    created,revoked = fake_provider(monkeypatch)
    reconcile()
    assert not created and not revoked
    with db() as conn:
        assert topology.summaries(conn)['node-a']['standby_missing'] == 1


def test_same_failure_group_excluded_even_with_different_provider_labels(client,monkeypatch):
    node('node-a');node('node-b',load=5);node('node-c',load=20)
    entitled(client)
    labels('node-a','Alpha','Shared  DC')
    labels('node-b','Beta','shared dc')
    labels('node-c','Beta','Separate DC')
    separation(client,'different_failure_domain')
    created,_ = fake_provider(monkeypatch)
    reconcile()
    assert [entry['server_id'] for entry in created] == ['node-c']


def test_default_preserves_selection_without_infrastructure_labels(client,monkeypatch):
    node('node-a',load=60);node('node-b',load=10);node('node-c',load=40)
    entitled(client)
    created,_ = fake_provider(monkeypatch)
    reconcile()
    assert [entry['server_id'] for entry in created] == ['node-b']


def test_stricter_policy_preserves_working_reserve_and_reports_conflict(client,monkeypatch):
    node('node-a');node('node-b',load=5);node('node-c',load=40)
    entitled(client)
    labels('node-a','Alpha','site-a');labels('node-b','Alpha','site-a')
    labels('node-c','Beta','site-c')
    created,revoked = fake_provider(monkeypatch)
    reconcile()
    original = one("SELECT * FROM wg_fleet_placements WHERE role='standby'")
    separation(client,'different_provider')
    reconcile()
    current = one("SELECT * FROM wg_fleet_placements WHERE role='standby'")
    assert current['id'] == original['id'] and current['secret'] == original['secret']
    assert len(created) == 1 and not revoked
    snapshot = client.get('/api/admin/wg-fleet',headers=admin_headers()).json()
    summary = next(n for n in snapshot['nodes'] if n['id']=='node-a')['resilience']
    assert summary == {'subscriptions':1,'standby_ready':1,'standby_pending':0,
                       'standby_missing':0,'standby_non_independent':1}


def fail_datapath(sid):
    with db() as conn:
        for sequence in (2,3):
            report = observation(sid,sequence=sequence,handshake_at=0,
                rx_delta_bytes=0,tx_delta_bytes=0,dns_ok=False,https_ok=False,
                failure_code='handshake_missing')
            health.ingest(conn,report,report['probe_id'])
            fleet.record_failure(conn,report)
        assert fleet.confirmed_failure(conn,sid)


def test_automatic_drain_does_not_start_without_allowed_independent_target(client,monkeypatch):
    node('node-a');node('node-b')
    expiry = entitled(client)
    labels('node-a','Alpha');labels('node-b','Alpha')
    separation(client,'different_provider')
    created,revoked = fake_provider(monkeypatch)
    fail_datapath('node-a')
    reconcile()
    reconcile()
    assert one('SELECT count(*) n FROM wg_fleet_operations')['n'] == 0
    assert one("SELECT state FROM servers WHERE id='node-a'")['state'] == 'active'
    current = one("SELECT server_id,expires FROM subscriptions WHERE id='sub'")
    assert current['server_id'] == 'node-a' and current['expires'] == expiry
    assert not created and not revoked


def test_automatic_drain_uses_allowed_independent_target(client,monkeypatch):
    node('node-a');node('node-b')
    expiry = entitled(client)
    labels('node-a','Alpha');labels('node-b','Beta')
    separation(client,'different_provider')
    created,_ = fake_provider(monkeypatch)
    fail_datapath('node-a')
    reconcile()
    assert one('SELECT count(*) n FROM wg_fleet_operations')['n'] == 1
    current = one("SELECT server_id,expires FROM subscriptions WHERE id='sub'")
    assert current['server_id'] == 'node-b' and current['expires'] == expiry
    assert [entry['server_id'] for entry in created] == ['node-b']


def test_automatic_drain_preserves_healthy_existing_non_independent_reserve(client,monkeypatch):
    node('node-a');node('node-b',capacity=1)
    expiry = entitled(client)
    labels('node-a','Alpha');labels('node-b','Alpha')
    created,_ = fake_provider(monkeypatch)
    reconcile()
    original = one("SELECT * FROM wg_fleet_placements WHERE role='standby'")
    separation(client,'different_provider')
    fail_datapath('node-a')
    reconcile()
    assert one('SELECT count(*) n FROM wg_fleet_operations')['n'] == 1
    current = one("SELECT server_id,expires,credential_id,secret FROM subscriptions WHERE id='sub'")
    assert current['server_id'] == 'node-b' and current['expires'] == expiry
    assert current['credential_id'] == original['credential_id'] and current['secret'] == original['secret']
    assert len(created) == 1


def test_metadata_update_keeps_probe_and_peer_identity_and_old_clients_preserve_labels(client,monkeypatch):
    node('node-a');node('node-b')
    entitled(client)
    fake_provider(monkeypatch)
    reconcile()
    old_primary = one("SELECT * FROM wg_fleet_placements WHERE role='primary'")
    old_probe = one("SELECT * FROM wg_fleet_probes WHERE server_id='node-a'")
    old_health = one("SELECT * FROM wg_fleet_health WHERE server_id='node-a'")
    response = command(client,'update',{'id':'node-a','version':1,'name':'A','location':'NL',
        'capacity':20,'provider':'Alpha','failure_domain':'alpha:ams:one'})
    assert response.status_code == 200, response.text
    current = response.json()['node']
    assert current['topology'] == {'provider':'Alpha','failure_domain':'alpha:ams:one'}
    assert current['version'] == 2 and current['traffic_verified'] is True
    assert one("SELECT secret FROM wg_fleet_placements WHERE role='primary'")['secret'] == old_primary['secret']
    probe = one("SELECT * FROM wg_fleet_probes WHERE server_id='node-a'")
    assert probe['probe_id'] == old_probe['probe_id'] and probe['generation'] == old_probe['generation']
    assert one("SELECT * FROM wg_fleet_health WHERE server_id='node-a'")['sequence'] == old_health['sequence']
    # An older management client must not silently clear new fields.
    response = command(client,'update',{'id':'node-a','version':2,'name':'Renamed','location':'NL','capacity':20})
    assert response.status_code == 200
    assert response.json()['node']['topology'] == current['topology']
    with db() as conn:
        assert conn.execute("SELECT 1 FROM wg_fleet_nodes WHERE server_id='node-a'").fetchone() is None


def test_topology_label_edit_fences_optional_observer_but_keeps_base_probe_and_keys(client,monkeypatch):
    from test_wg_fleet_endpoints import managed_node, change
    from test_wg_fleet_endpoint_probes import observation as endpoint_observation

    managed_node();node('node-b')
    entitled(client)
    fake_provider(monkeypatch)
    reconcile()
    endpoint = change()
    monkeypatch.setattr(c,'SECURE_COOKIE',True)
    monkeypatch.setattr(c,'PUBLIC_URL','https://shop.example')
    payload = {'id':'node-a','version':1,'endpoint_id':endpoint['id'],
               'endpoint_version':endpoint['version']}
    enrolled = command(client,'endpoint_probe_enroll',payload)
    assert enrolled.status_code == 200, enrolled.text
    enrollment = enrolled.json()['enrollment']
    headers = {'Authorization':'Bearer '+enrollment['token']}
    path = '/api/admin/wg-fleet/endpoint-probes'
    report = endpoint_observation(enrollment)
    observed = client.post(path+'/report',headers=headers,json=report)
    assert observed.status_code == 200, observed.text
    assert observed.json()['endpoint_health']['outer_verified'] is True
    before_probe = one("SELECT * FROM wg_fleet_probes WHERE server_id='node-a'")
    before_health = one("SELECT * FROM wg_fleet_health WHERE server_id='node-a'")
    issued_sql = "SELECT server_id,expires,credential_id,secret FROM subscriptions WHERE id='sub'"
    issued = one(issued_sql)
    with db() as conn:
        peer_sql = ('SELECT id,credential_id,identity_hash,secret,state,role,target_expires '
                    'FROM wg_fleet_placements ORDER BY id')
        peers = [tuple(row) for row in conn.execute(peer_sql)]

    updated = command(client,'update',{'id':'node-a','version':1,'name':'node-a',
        'capacity':20,'provider':'Alpha','failure_domain':'alpha:site-one'})
    assert updated.status_code == 200, updated.text
    node_state = updated.json()['node']
    assert node_state['version'] == 2 and node_state['traffic_verified'] is True
    alternate = next(item for item in node_state['endpoints'] if item['id']==endpoint['id'])
    assert alternate['health']['status'] == 'configuration_changed'
    assert alternate['health']['outer_verified'] is False
    assert one("SELECT * FROM wg_fleet_probes WHERE server_id='node-a'") == {**before_probe,'server_version':2}
    assert one("SELECT * FROM wg_fleet_health WHERE server_id='node-a'") == {**before_health,'server_version':2}
    assert one(issued_sql) == issued
    with db() as conn:
        assert [tuple(row) for row in conn.execute(peer_sql)] == peers
    assert client.get(path+'/assignment',headers=headers).status_code == 409
    assert client.post(path+'/report',headers=headers,json={**report,'sequence':2}).status_code == 409

    # Topology labels do not loosen the optional observer's version binding.
    refreshed = command(client,'endpoint_probe_enroll',{**payload,'version':2})
    assert refreshed.status_code == 200, refreshed.text
    newer = refreshed.json()['enrollment']
    assert newer['generation'] == enrollment['generation']+1 and newer['server_version'] == 2
    assert refreshed.json()['endpoint_probe']['status'] == 'never_reported'
    assert client.get(path+'/assignment',headers=headers).status_code == 401
    assert client.get(path+'/assignment',headers={'Authorization':'Bearer '+newer['token']}).status_code == 200


def test_older_policy_client_preserves_new_policy(client):
    selected = separation(client,'different_failure_domain')
    response = command(client,'policy',{'version':selected['version'],'enabled':False,'standby_count':1})
    assert response.status_code == 200, response.text
    assert response.json()['policy']['standby_separation'] == 'different_failure_domain'


@pytest.mark.parametrize('value',['unknown',None,True,[],{}])
def test_invalid_policy_does_not_partially_update(client,value):
    with db() as conn:
        before = fleet.policy(conn)
    response = command(client,'policy',{'version':before['version'],'enabled':True,'standby_count':1,
                                       'standby_separation':value})
    assert response.status_code == 422
    with db() as conn:
        assert fleet.policy(conn) == before


@pytest.mark.parametrize('value',['x'*81,'bad\nname','spoof\u202ename',7,{}])
def test_invalid_metadata_does_not_change_node(client,value):
    node('node-a')
    response = command(client,'update',{'id':'node-a','version':1,'name':'A','capacity':20,'provider':value})
    assert response.status_code == 422
    assert one("SELECT version FROM servers WHERE id='node-a'")['version'] == 1
    with db() as conn:
        assert topology.metadata(conn,'node-a')['provider'] == ''


def test_pending_technical_key_does_not_count_as_complete_reserve(client,monkeypatch):
    node('node-a');node('node-b')
    expires = entitled(client)
    fake_provider(monkeypatch)
    with db() as conn:
        conn.execute("INSERT INTO devices(id,subscription_id,request_id,name,state,expires,secret,credential_id,created) VALUES ('phone','sub','req','Phone','active',?,?,?,0)",
                     (expires,c.encrypt(CONFIG),c.encrypt('device-key')))
    reconcile()
    with db() as conn:
        assert topology.summaries(conn)['node-a']['standby_ready'] == 1
        conn.execute("UPDATE wg_fleet_placements SET state='pending' WHERE role='standby_device'")
        summary = topology.summaries(conn)['node-a']
        assert summary['subscriptions'] == 1 and summary['standby_ready'] == 0 and summary['standby_pending'] == 1


def prepared_resilience(client,monkeypatch,*,device=False):
    node('node-a');node('node-b')
    expires = entitled(client)
    fake_provider(monkeypatch)
    if device:
        with db() as conn:
            conn.execute("INSERT INTO devices(id,subscription_id,request_id,name,state,expires,secret,credential_id,created) VALUES ('phone','sub','req','Phone','active',?,?,?,0)",
                         (expires,c.encrypt(CONFIG),c.encrypt('device-key')))
    reconcile()
    return expires


def resilience_state():
    with db() as conn:
        return topology.summaries(conn)['node-a']


def test_primary_rotation_is_not_ready_until_current_identity_is_mirrored(client,monkeypatch):
    prepared_resilience(client,monkeypatch)
    assert resilience_state()['standby_ready'] == 1
    request = client.post('/api/subscriptions/sub/rotate',json={'request_id':str(uuid.uuid4())})
    assert request.status_code == 201, request.text
    assert resilience_state()['standby_pending'] == 1
    asyncio.run(service.process_primary_rotations_locked())
    assert one('SELECT state FROM primary_rotations')['state'] == 'completed'
    current = resilience_state()
    assert current['standby_ready'] == 0 and current['standby_pending'] == 1
    reconcile()
    reconcile()
    assert resilience_state()['standby_ready'] == 1


def test_device_rotation_is_not_ready_with_an_old_device_reserve(client,monkeypatch):
    prepared_resilience(client,monkeypatch,device=True)
    assert resilience_state()['standby_ready'] == 1
    request = client.post('/api/devices/phone/rotate',json={'request_id':str(uuid.uuid4())})
    assert request.status_code == 201, request.text
    assert resilience_state()['standby_pending'] == 1
    asyncio.run(service.process_rotations_locked())
    assert one('SELECT state FROM device_rotations')['state'] == 'completed'
    current = resilience_state()
    assert current['standby_ready'] == 0 and current['standby_pending'] == 1
    reconcile()
    assert resilience_state()['standby_ready'] == 1


@pytest.mark.parametrize('flag',['revocation','revoked_primary'])
def test_access_lifecycle_flags_prevent_ready_reserve_count(client,monkeypatch,flag):
    prepared_resilience(client,monkeypatch)
    with db() as conn:
        if flag == 'revocation':
            conn.execute("INSERT INTO wg_fleet_revocations VALUES ('sub',?)",(int(time.time()),))
        else:
            conn.execute("UPDATE subscriptions SET primary_key_state='revoked' WHERE id='sub'")
    current = resilience_state()
    assert current['standby_ready'] == 0 and current['standby_pending'] == 1


@pytest.mark.parametrize('kind',['primary','device'])
@pytest.mark.parametrize('credential',['not-fernet','x'*4097])
def test_malformed_identity_is_safely_not_ready(client,monkeypatch,kind,credential):
    prepared_resilience(client,monkeypatch,device=True)
    with db() as conn:
        if kind == 'primary':
            conn.execute("UPDATE subscriptions SET credential_id=? WHERE id='sub'",(credential,))
        else:
            conn.execute("UPDATE devices SET credential_id=? WHERE id='phone'",(credential,))
        before = '\n'.join(conn.iterdump())
        current = topology.summaries(conn)['node-a']
        assert '\n'.join(conn.iterdump()) == before
    assert current['standby_ready'] == 0 and current['standby_pending'] == 1
    assert credential not in json.dumps(current)


def test_readiness_uses_batched_metadata_queries_without_decrypting_configurations(client,monkeypatch):
    expires = prepared_resilience(client,monkeypatch,device=True)
    with db() as conn:
        source = dict(conn.execute("SELECT * FROM servers WHERE id='node-a'").fetchone())
        target = dict(conn.execute("SELECT * FROM servers WHERE id='node-b'").fetchone())
        for index in range(12):
            sid, did = f'account-{index}', f'device-{index}'
            uid = conn.execute('INSERT INTO users(email,created) VALUES (?,0)',(sid+'@example.test',)).lastrowid
            conn.execute("""INSERT INTO subscriptions(id,user_id,protocol,state,expires,server_id,secret,credential_id)
                VALUES (?,?,'wg','active',?,'node-a',?,?)""",
                (sid,uid,expires,c.encrypt(CONFIG),c.encrypt(sid+'-key')))
            sub = dict(conn.execute('SELECT * FROM subscriptions WHERE id=?',(sid,)).fetchone())
            conn.execute("""INSERT INTO devices(id,subscription_id,request_id,name,state,expires,secret,credential_id,created)
                VALUES (?,?,?,'Phone','active',?,?,?,0)""",
                (did,sid,did,expires,c.encrypt(CONFIG),c.encrypt(did+'-key')))
            fleet._remember(conn,sub,source,sid+'-key','primary',c.encrypt(CONFIG),expires)
            fleet._remember(conn,sub,target,sid+'-reserve','standby',c.encrypt(CONFIG),expires)
            fleet._remember(conn,sub,source,did+'-key','device',c.encrypt(CONFIG),expires,device_id=did)
            fleet._remember(conn,sub,target,did+'-key','standby_device',c.encrypt(CONFIG),expires,device_id=did)
    original_decrypt = c.decrypt
    with db() as conn:
        identities = {row[0] for row in conn.execute('SELECT credential_id FROM subscriptions UNION SELECT credential_id FROM devices')}
        def decrypt_identity_only(value):
            assert value in identities, 'Readiness must not decrypt a configuration'
            return original_decrypt(value)
        monkeypatch.setattr(c,'decrypt',decrypt_identity_only)
        queries = []
        conn.set_trace_callback(queries.append)
        changed = conn.total_changes
        current = topology.summaries(conn)['node-a']
        conn.set_trace_callback(None)
        assert conn.total_changes == changed and not conn.in_transaction
    assert current['subscriptions'] == 13 and current['standby_ready'] == 13
    assert len([query for query in queries if query.lstrip().upper().startswith('SELECT')]) <= 3


def test_admin_cannot_change_infrastructure_policy_or_metadata(client):
    node('node-a')
    for action,payload in [('policy',{'version':1,'enabled':True,'standby_count':1,'standby_separation':'different_provider'}),
                           ('update',{'id':'node-a','version':1,'name':'A','capacity':20,'provider':'Alpha'})]:
        with pytest.raises(HTTPException) as failure:
            asyncio.run(management.command(management.Command(action=action,payload=payload),
                                           'admin',developer=False))
        assert failure.value.status_code == 403


def test_schema_upgrade_is_additive_and_idempotent(client):
    node('node-a')
    labels('node-a','Alpha','site-one')
    with db() as conn:
        topology.set_policy(conn,'different_provider')
        before = conn.execute('SELECT count(*) FROM servers').fetchone()[0]
        topology.create_schema(conn)
        topology.create_schema(conn)
        assert conn.execute('SELECT count(*) FROM servers').fetchone()[0] == before
        assert topology.policy(conn) == 'different_provider'
        assert topology.metadata(conn,'node-a') == {'provider':'Alpha','failure_domain':'site-one'}
