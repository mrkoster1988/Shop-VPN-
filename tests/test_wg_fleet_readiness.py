"""Admission, observer identity lifecycle and credential-safe management replay."""
import hashlib
import hmac
import json
import sqlite3
import time
import uuid

import pytest

from app import config as c, servers, wg_fleet as fleet, wg_fleet_health as health
from app import wg_fleet_management as management, wg_fleet_readiness as readiness
from app.db import db, one
from app.main import app
from app.security import admin
from test_shop import client, admin_headers
from test_wg_fleet import command, entitled, fake_provider, node, observation, reconcile


def secure(monkeypatch):
    monkeypatch.setattr(c,'SECURE_COOKIE',True)
    monkeypatch.setattr(c,'PUBLIC_URL','https://shop.example/shop')


def enroll(client, sid='node-a', *, version=1, rid=None):
    response = command(client,'probe_enroll',{'id':sid,'version':version},rid)
    assert response.status_code == 200, response.text
    assert 'no-store' in response.headers['cache-control'].split(', ')
    return response.json()


def published(conn, sid='node-a'):
    return next(row for row in management.snapshot(conn)['nodes'] if row['id'] == sid)


def set_profile(conn, sid='node-a', **changes):
    row = dict(conn.execute('SELECT * FROM servers WHERE id=?',(sid,)).fetchone())
    profile = servers.decode(row)
    profile.update(changes)
    conn.execute('UPDATE servers SET settings=? WHERE id=?',(c.encrypt(json.dumps(profile)),sid))


def test_policy_off_allows_preparation_without_enabling_issuance(client):
    node('node-a')
    with db() as conn:
        row = published(conn)
        assert management.snapshot(conn)['capabilities'] == {
            'drain_plan':True,'standby_separation':True,'topology':True,'observer_hosts':True,
            'observer_host_rollouts':True}
        assert row['readiness'] == {
            'can_activate':True,'eligible_for_new':False,'activation_blockers':[],
            'allocation_blockers':['policy_disabled'],'configuration_scope':'standard'}
        assert fleet.policy(conn) == {'enabled':False,'standby_count':1,'version':1,'standby_separation':'any'}
        # Internal candidates retain their technical meaning; callers own policy.
        assert [candidate['id'] for candidate in fleet.candidates(conn)] == ['node-a']
        conn.execute("UPDATE servers SET state='disabled' WHERE id='node-a'")
    result = command(client,'state',{'id':'node-a','version':1,'state':'active'})
    assert result.status_code == 200, result.text
    assert result.json()['node']['readiness']['allocation_blockers'] == ['policy_disabled']
    with db() as conn:
        assert fleet.policy(conn) == {'enabled':False,'standby_count':1,'version':1,'standby_separation':'any'}
        assert conn.execute('SELECT count(*) FROM wg_fleet_placements').fetchone()[0] == 0


@pytest.mark.parametrize('change,blocker,activation_blocked',[
    ('unknown_api','api_unchecked',True),('failed_api','api_failed',True),
    ('disabled','node_inactive',False),('routing','assignments_disabled',False),
    ('full','load_full',False),('expiry','expiry_unconfigured',True),
    ('profile','profile_invalid',True),('dns_empty','dns_unconfigured',True),
    ('dns_pending','dns_pending',True),('dns_error','dns_failed',True),
    ('archived','archived',True),('operation','operation_pending',True),
    ('unregistered','probe_unregistered',True),('unreported','probe_never_reported',True),
    ('stale','probe_stale',True),('changed','probe_configuration_changed',True),
    ('unhealthy','probe_unhealthy',True),('revoked','probe_revoked',True),
])
def test_ui_admission_matches_selector_and_activation(client,change,blocker,activation_blocked):
    node('node-a')
    with db() as conn:
        conn.execute('UPDATE wg_fleet_policy SET enabled=1')
        if change in ('unknown_api','failed_api'):
            conn.execute('UPDATE servers SET health=? WHERE id=?',('unknown' if change=='unknown_api' else 'error','node-a'))
        elif change == 'disabled':
            conn.execute("UPDATE servers SET state='disabled' WHERE id='node-a'")
        elif change == 'routing':
            conn.execute("INSERT INTO server_routing_nodes VALUES ('node-a',100,0,0,1,0)")
        elif change == 'full':
            report = observation('node-a',sequence=2,cpu_percent=100)
            health.ingest(conn,report,report['probe_id'])
        elif change == 'expiry':
            set_profile(conn,schedule_expiry=False)
        elif change == 'profile':
            set_profile(conn,configuration='invalid interface')
        elif change in ('dns_empty','dns_pending','dns_error','archived'):
            conn.execute('''INSERT INTO wg_fleet_nodes(server_id,domain,endpoint_ip,dns_state,archived,created)
                VALUES ('node-a','wg1.pushok.shop',?,?,?,0)''',
                (None if change=='dns_empty' else '8.8.8.8',
                 'pending' if change=='dns_pending' else 'error' if change=='dns_error' else 'ready',
                 int(change=='archived')))
        elif change == 'operation':
            conn.execute("INSERT INTO wg_fleet_operations(id,source_server_id,deadline,created,updated) VALUES ('op','node-a',0,0,0)")
        elif change in ('unregistered','unreported'):
            conn.execute("DELETE FROM wg_fleet_health WHERE server_id='node-a'")
            if change == 'unregistered':
                conn.execute("DELETE FROM wg_fleet_probes WHERE server_id='node-a'")
        elif change == 'stale':
            conn.execute('UPDATE wg_fleet_health SET finished_at=finished_at-600')
        elif change == 'changed':
            conn.execute("UPDATE servers SET version=version+1 WHERE id='node-a'")
        elif change == 'unhealthy':
            report = observation('node-a',sequence=2,dns_ok=False,failure_code='dns_failed')
            health.ingest(conn,report,report['probe_id'])
        elif change == 'revoked':
            health.revoke_probe(conn,'node-a','probe-node-a',1)
        row = published(conn)
        assert blocker in row['readiness']['allocation_blockers']
        assert row['readiness']['eligible_for_new'] is False
        assert row['readiness']['can_activate'] is not activation_blocked
        assert fleet.candidates(conn) == []
        raw = dict(conn.execute("SELECT * FROM servers WHERE id='node-a'").fetchone())
        if activation_blocked:
            with pytest.raises(management.HTTPException) as caught:
                management._activate(conn,raw)
            assert caught.value.status_code == 409
        else:
            management._activate(conn,raw)


def test_pending_standby_capacity_and_guest_class_are_shared_with_ui(client):
    node('node-a',load=90);node('node-b',load=5,capacity=1);node('guest',load=1)
    entitled(client)
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        set_profile(conn,'guest',configuration=servers.GUEST_CONFIGURATION)
        subscription = dict(conn.execute("SELECT * FROM subscriptions WHERE id='sub'").fetchone())
        reserve = fleet.reserve_standby(conn,subscription)
        assert reserve['server_id'] == 'node-b' and reserve['state'] == 'pending'
        status = published(conn,'node-b')
        assert status['occupied'] == 1 and status['standby_count'] == 1
        assert 'capacity_full' in status['readiness']['allocation_blockers']
        assert status['readiness']['can_activate'] is True
        assert [row['id'] for row in fleet.candidates(conn,guest=True)] == ['guest']
        assert [row['id'] for row in fleet.candidates(conn,guest=False)] == ['node-a']
        assert published(conn,'guest')['readiness']['configuration_scope'] == 'guest'


def test_enrollment_retry_is_encrypted_audited_and_expires_on_rotation(client,monkeypatch):
    node('node-a');secure(monkeypatch)
    rid = str(uuid.uuid4())
    first = enroll(client,rid=rid)
    credential = first['enrollment']
    assert enroll(client,rid=rid) == first
    assert credential['generation'] == 2
    assert first['node']['observer']['status'] == 'never_reported'
    assert not first['node']['readiness']['can_activate']
    with db() as conn:
        receipt = conn.execute('SELECT response FROM wg_fleet_requests').fetchone()[0]
        assert credential['token'] not in receipt
        assert json.loads(receipt)['receipt_format'] == management.ENROLLMENT_RECEIPT
        assert json.loads(c.decrypt(json.loads(receipt)['ciphertext']))['enrollment'] == credential
        assert conn.execute("SELECT count(*) FROM wg_fleet_audit WHERE action='probe_enroll'").fetchone()[0] == 1
        assert conn.execute('SELECT count(*) FROM wg_fleet_failures').fetchone()[0] == 0
        assert fleet.policy(conn) == {'enabled':False,'standby_count':1,'version':1,'standby_separation':'any'}
        assert credential['token'] not in json.dumps(management.snapshot(conn,developer=True))
    assert command(client,'probe_enroll',{'id':'node-a','version':2},rid).status_code == 409
    second = enroll(client)['enrollment']
    assert second['generation'] == credential['generation'] + 1
    assert second['token'] != credential['token'] and second['probe_id'] != credential['probe_id']
    stale = command(client,'probe_enroll',{'id':'node-a','version':1},rid)
    assert stale.status_code == 409 and stale.json()['detail'] == 'wg_fleet_observer_receipt_unavailable'
    assert credential['token'] not in stale.text
    assert client.get('/api/admin/wg-fleet/probes/assignment',headers={'Authorization':'Bearer '+credential['token']}).status_code == 401


def test_revoke_invalidates_bearer_and_health_preserves_lineage_and_replay_is_noop(client,monkeypatch):
    node('node-a');secure(monkeypatch)
    rid = str(uuid.uuid4())
    credential = enroll(client,rid=rid)['enrollment']
    headers = {'Authorization':'Bearer '+credential['token']}
    report = observation('node-a',sequence=7,probe_id=credential['probe_id'],generation=credential['generation'])
    assert client.post('/api/admin/wg-fleet/probes/report',headers=headers,json=report).status_code == 200
    payload = {'id':'node-a','version':1,'probe_id':credential['probe_id'],'generation':credential['generation']}
    revoke_rid = str(uuid.uuid4())
    revoked = command(client,'probe_revoke',payload,revoke_rid)
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()['node']['observer']['registered'] is False
    assert revoked.json()['node']['observer']['status'] == 'revoked'
    assert 'probe_revoked' in revoked.json()['node']['readiness']['activation_blockers']
    assert client.get('/api/admin/wg-fleet/probes/assignment',headers=headers).status_code == 401
    assert client.post('/api/admin/wg-fleet/probes/report',headers=headers,json={**report,'sequence':8}).status_code == 401
    assert command(client,'probe_enroll',{'id':'node-a','version':1},rid).status_code == 409
    with db() as conn:
        registration = dict(conn.execute("SELECT * FROM wg_fleet_probes WHERE server_id='node-a'").fetchone())
        assert registration['last_sequence'] == 7 and registration['last_finished_at'] == report['finished_at']
        assert registration['generation'] == credential['generation'] and registration['revoked_at']
        assert conn.execute('SELECT count(*) FROM wg_fleet_health').fetchone()[0] == 0
        assert conn.execute('SELECT count(*) FROM wg_fleet_failures').fetchone()[0] == 0
        assert conn.execute('SELECT count(*) FROM wg_fleet_probe_tokens').fetchone()[0] == 0
        with pytest.raises(health.HealthReportError,match='ProbeNotRegistered'):
            health.ingest(conn,{**report,'sequence':8},credential['probe_id'])
    newer = enroll(client)['enrollment']
    assert newer['generation'] == credential['generation'] + 1
    assert command(client,'probe_revoke',payload).status_code == 409
    replay = command(client,'probe_revoke',payload,revoke_rid)
    assert replay.status_code == 200 and replay.json()['node']['observer']['probe_id'] == newer['probe_id']
    assert client.get('/api/admin/wg-fleet/probes/assignment',headers={'Authorization':'Bearer '+newer['token']}).status_code == 200
    with db() as conn:
        assert conn.execute("SELECT count(*) FROM wg_fleet_audit WHERE action='probe_revoke'").fetchone()[0] == 1
        assert conn.execute('SELECT revoked_at FROM wg_fleet_probes').fetchone()[0] is None


def test_receipt_survives_metadata_but_not_configuration_change(client,monkeypatch):
    node('node-a');secure(monkeypatch)
    rid = str(uuid.uuid4())
    credential = enroll(client,rid=rid)['enrollment']
    assert command(client,'update',{'id':'node-a','version':1,'name':'Renamed','capacity':20}).status_code == 200
    replay = enroll(client,rid=rid)
    assert replay['enrollment'] == {**credential,'server_version':2}
    assert replay['setup']['config_template']['server_version'] == 2
    assert command(client,'update',{'id':'node-a','version':2,'name':'Renamed','capacity':20,'settings':{'token':'x'*64}}).status_code == 200
    assert command(client,'probe_enroll',{'id':'node-a','version':1},rid).status_code == 409
    assert command(client,'probe_setup',{'id':'node-a','version':3}).json()['detail'] == 'wg_fleet_observer_changed'


def test_setup_preserves_shop_prefix_contains_only_placeholders_and_has_no_side_effects(client,monkeypatch):
    node('node-a');secure(monkeypatch)
    result = enroll(client)
    setup = result['setup']
    assert setup['report_url'] == 'https://shop.example/shop/api/admin/wg-fleet/probes/report'
    assert setup['assignment_url'] == 'https://shop.example/shop/api/admin/wg-fleet/probes/assignment'
    assert result['enrollment']['token'] not in json.dumps(setup)
    assert 't'*32 not in json.dumps(setup) and 'https://node-a.example' not in json.dumps(setup)
    for path in setup['required_inputs']:
        value = setup['config_template']
        for key in path.split('.'):
            value = value[key]
        assert isinstance(value,str) and value.startswith('<') and value.endswith('>')
    before = one('SELECT * FROM wg_fleet_probes')
    count = one('SELECT count(*) n FROM wg_fleet_requests')['n']
    exported = command(client,'probe_setup',{'id':'node-a','version':1})
    assert exported.status_code == 200 and exported.json() == {'setup':setup}
    assert one('SELECT * FROM wg_fleet_probes') == before
    assert one('SELECT count(*) n FROM wg_fleet_requests')['n'] == count
    assert one('SELECT count(*) n FROM wg_fleet_placements')['n'] == 0
    credential = result['enrollment']
    assert command(client,'probe_revoke',{'id':'node-a','version':1,'probe_id':credential['probe_id'],'generation':credential['generation']}).status_code == 200
    assert command(client,'probe_setup',{'id':'node-a','version':1}).json()['detail'] == 'wg_fleet_observer_inactive'


def test_legacy_enrollment_uses_the_same_receipt_and_flat_contract(client,monkeypatch):
    node('node-a');secure(monkeypatch)
    rid = str(uuid.uuid4())
    data = {'id':'node-a','version':1,'request_id':rid}
    old_route = client.post('/api/admin/wg-fleet/probes/enroll',headers=admin_headers(),json=data)
    assert old_route.status_code == 200, old_route.text
    assert 'no-store' in old_route.headers['cache-control'].split(', ')
    assert set(old_route.json()) == {'server_id','server_version','probe_id','generation','token','setup'}
    common = enroll(client,rid=rid)
    assert old_route.json() == {**common['enrollment'],'setup':common['setup']}
    assert one('SELECT count(*) n FROM wg_fleet_requests')['n'] == 1


def test_probe_actions_require_developer_https_uuid_and_redact_validation(client,monkeypatch):
    node('node-a')
    assert command(client,'probe_enroll',{'id':'node-a','version':1}).status_code == 409
    secure(monkeypatch)
    no_id = client.post('/api/admin/wg-fleet/commands',headers=admin_headers(),json={'action':'probe_enroll','payload':{'id':'node-a','version':1}})
    assert no_id.status_code == 422
    invalid = command(client,'probe_enroll',{'id':'node-a','version':1,'secret':'DO-NOT-RETURN-THIS'})
    assert invalid.status_code == 422 and 'DO-NOT-RETURN-THIS' not in invalid.text
    app.dependency_overrides[admin] = lambda: {'role':'administrator','id':19}
    try:
        for action in ('probe_enroll','probe_revoke','probe_setup'):
            assert command(client,action,{'id':'node-a','version':1}).status_code == 403
        assert client.post('/api/admin/wg-fleet/probes/enroll',json={'id':'node-a','version':1}).status_code == 403
    finally:
        app.dependency_overrides.pop(admin,None)
    assert one('SELECT count(*) n FROM wg_fleet_probe_tokens')['n'] == 0


def test_signed_bridge_shares_role_enforcement_and_encrypted_retry(client,monkeypatch):
    node('node-a');secure(monkeypatch)
    monkeypatch.setenv('WG_FLEET_MANAGEMENT_ENABLED','true')
    monkeypatch.setenv('FLOW_SHOP_BRIDGE_SECRET','ab'*32)
    actor, rid = str(uuid.uuid4()), str(uuid.uuid4())
    def send(role, *, action='probe_enroll', payload=None, signature_ok=True):
        body = json.dumps({'action':action,'payload':payload or {'id':'node-a','version':1},
                           'request_id':rid,'actor':actor,'actor_role':role}).encode()
        stamp = str(int(time.time()))
        signature = hmac.new(bytes.fromhex('ab'*32),b'pushok-wg-fleet-management-v1:'+stamp.encode()+b':'+body,hashlib.sha256).hexdigest()
        return client.post('/api/admin/wg-fleet/bridge',content=body,
                           headers={'Content-Type':'application/json','X-Pushok-Management':stamp+':'+(signature if signature_ok else '0'*64)})
    assert send('developer',signature_ok=False).status_code == 401
    assert send('admin').status_code == 403
    assert send('admin',action='probe_setup').status_code == 403
    first = send('developer')
    assert first.status_code == 200, first.text
    assert send('developer').json() == first.json()
    assert 'no-store' in first.headers['cache-control'].split(', ')
    assert first.json()['enrollment']['token'] not in one('SELECT response FROM wg_fleet_requests')['response']
    assert one('SELECT actor FROM wg_fleet_audit')['actor'] == 'miniapp:'+actor


def test_previous_probe_schema_migrates_without_losing_identity_sequence_or_token():
    conn = sqlite3.connect(':memory:')
    conn.row_factory = sqlite3.Row
    conn.executescript('''
        CREATE TABLE servers(id TEXT PRIMARY KEY,protocol TEXT,version INTEGER);
        INSERT INTO servers VALUES ('old','wg',1);
        CREATE TABLE wg_fleet_probes(server_id TEXT PRIMARY KEY,server_version INTEGER NOT NULL,
            probe_id TEXT NOT NULL UNIQUE,generation INTEGER NOT NULL,last_sequence INTEGER NOT NULL DEFAULT 0,
            last_finished_at INTEGER NOT NULL DEFAULT 0,registered_at INTEGER NOT NULL);
        INSERT INTO wg_fleet_probes VALUES ('old',1,'old-probe',8,43,1800000000,1799990000);
        CREATE TABLE wg_fleet_probe_tokens(server_id TEXT PRIMARY KEY,probe_id TEXT,token_hash TEXT,created INTEGER);
        INSERT INTO wg_fleet_probe_tokens VALUES ('old','old-probe','original-hash',1799990000);
        CREATE TABLE wg_fleet_placements(server_id TEXT,server_version INTEGER);
    ''')
    original = dict(conn.execute('SELECT * FROM wg_fleet_probes').fetchone())
    token = dict(conn.execute('SELECT * FROM wg_fleet_probe_tokens').fetchone())
    health.create_schema(conn);health.create_schema(conn)
    assert dict(conn.execute('SELECT * FROM wg_fleet_probes').fetchone()) == {**original,'revoked_at':None}
    assert dict(conn.execute('SELECT * FROM wg_fleet_probe_tokens').fetchone()) == token
    health.revoke_probe(conn,'old','old-probe',8,now=1800000010)
    conn.execute('UPDATE servers SET version=2')
    fleet.carry_version(conn,'old',1,2)
    assert dict(conn.execute('SELECT * FROM wg_fleet_probes').fetchone()) == {**original,'server_version':2,'revoked_at':1800000010}
    assert health.health_summary(conn,'old',2,now=1800000011)['status'] == 'revoked'
    with pytest.raises(health.HealthReportError,match='ProbeGenerationRequired'):
        health.register_probe(conn,'old',2,'old-probe',8)
    health.register_probe(conn,'old',2,'new-probe',9)
    new = dict(conn.execute('SELECT * FROM wg_fleet_probes').fetchone())
    assert new['generation'] == 9 and new['revoked_at'] is None and new['last_sequence'] == 0
    conn.close()


def test_observer_revoke_preserves_prepared_access_and_expiry_still_reaches_all_peers(client,monkeypatch):
    node('node-a');node('node-b')
    entitled(client)
    _, revoked = fake_provider(monkeypatch)
    reconcile()
    secure(monkeypatch)
    credential = enroll(client,'node-b')['enrollment']
    response = command(client,'probe_revoke',{'id':'node-b','version':1,'probe_id':credential['probe_id'],'generation':credential['generation']})
    assert response.status_code == 200
    reconcile()
    assert not revoked
    assert len(client.get('/api/flow/wireguard/subscriptions/sub').json()['profiles']) == 2
    with db() as conn:
        assert [row['id'] for row in fleet.candidates(conn)] == ['node-a']
        assert conn.execute('SELECT count(*) FROM wg_fleet_operations').fetchone()[0] == 0
        conn.execute('UPDATE wg_fleet_policy SET enabled=0')
        conn.execute("UPDATE subscriptions SET expires=? WHERE id='sub'",(int(time.time())-1,))
    reconcile()
    assert {row['server_id'] for row in revoked} == {'node-a','node-b'}
    assert client.get('/api/flow/wireguard/subscriptions/sub').json()['profiles'] == []


def test_completed_move_finishes_remote_revocation_with_policy_disabled(client,monkeypatch):
    node('node-a');node('node-b')
    expires = entitled(client)
    created, revoked = fake_provider(monkeypatch)
    reconcile()
    started = command(client,'drain',{'id':'node-a','version':1,'deadline_hours':1})
    assert started.status_code == 200
    operation_id = started.json()['operation']['id']
    reconcile()
    assert one("SELECT server_id FROM subscriptions WHERE id='sub'")['server_id'] == 'node-b'
    assert not revoked
    with db() as conn:
        conn.execute('UPDATE wg_fleet_policy SET enabled=0')
        conn.execute("UPDATE wg_fleet_placements SET retire_after=0 WHERE server_id='node-a'")
    issued = len(created)
    reconcile()
    with db() as conn:
        assert fleet.operation(conn,operation_id)['state'] == 'completed'
        assert conn.execute("SELECT expires FROM subscriptions WHERE id='sub'").fetchone()[0] == expires
    assert any(row['server_id']=='node-a' for row in revoked)
    assert len(created) == issued
