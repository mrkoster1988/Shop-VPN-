"""Alternate address identity, independent CAS and preservation of legacy state."""
import asyncio
import json
import sqlite3
import uuid

import pytest
from fastapi import HTTPException

from app import wg_fleet as fleet, wg_fleet_endpoints as endpoints
from app import wg_fleet_management as management
from app.db import db, one
from test_shop import client
from test_wg_fleet import command, entitled, node


IPV6 = '2606:4700:4700::1111'


def managed_node(sid='node-a', primary='8.8.8.8'):
    node(sid)
    with db() as conn:
        serial = conn.execute('''INSERT INTO wg_fleet_nodes
            (server_id,endpoint_ip,dns_state,created) VALUES (?,?,'ready',10)''', (sid,primary)).lastrowid
        domain = f'wg{serial}.pushok.shop'
        conn.execute('UPDATE wg_fleet_nodes SET domain=? WHERE server_id=?',(domain,sid))
        conn.execute('''INSERT INTO wg_fleet_dns_records
            (server_id,domain,zone_id,owner_marker,record_id,record_type,content,last_verified)
            VALUES (?,?,?,?,?,?,?,100)''',
            (sid,domain,'a'*32,'pushok-fleet:'+uuid.uuid4().hex,uuid.uuid4().hex,
             'AAAA' if primary and ':' in primary else 'A',primary))


def payload(**changes):
    return {'id':'node-a','version':1,'endpoint_version':0,
            'address':IPV6,'port':51820,'enabled':True,**changes}


def change(*, now=100, **changes):
    data = payload(**changes)
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        return endpoints.update(conn,data['id'],server_version=data['version'],
                                endpoint_version=data['endpoint_version'],address=data['address'],
                                port=data['port'],enabled=data['enabled'],now=now)


def legacy_state(conn):
    tables = ('servers','wg_fleet_nodes','wg_fleet_dns_records','wg_fleet_policy',
              'wg_fleet_placements','wg_fleet_probes','wg_fleet_health','wg_fleet_failures',
              'subscriptions','devices')
    return {table:[tuple(row) for row in conn.execute('SELECT * FROM '+table+' ORDER BY rowid')]
            for table in tables}


def test_schema_is_additive_repeatable_and_preserves_migration_transaction(client):
    managed_node()
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        before = legacy_state(conn)
        endpoints.create_schema(conn)
        endpoints.create_schema(conn)
        assert conn.in_transaction
        assert legacy_state(conn) == before
        assert conn.execute('SELECT count(*) FROM wg_fleet_endpoint_alternates').fetchone()[0] == 0
        assert conn.execute('PRAGMA foreign_key_check').fetchall() == []
    conn = sqlite3.connect(':memory:')
    try:
        conn.execute('BEGIN IMMEDIATE')
        endpoints.create_schema(conn)
        assert conn.in_transaction
        conn.rollback()
        assert conn.execute("SELECT name FROM sqlite_master WHERE name='wg_fleet_endpoint_alternates'").fetchone() is None
    finally:
        conn.close()


def test_alternate_addition_preserves_occupied_node_dns_peers_and_disabled_policy(client):
    managed_node()
    entitled(client)
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        subscription = dict(conn.execute("SELECT * FROM subscriptions WHERE id='sub'").fetchone())
        fleet.sync_primary(conn,subscription)
        conn.execute('UPDATE wg_fleet_policy SET enabled=0')
        before = legacy_state(conn)
    saved = change(address='2606:4700:4700:0000:0000:0000:0000:1111')
    assert str(uuid.UUID(saved['id'])) == saved['id']
    assert saved == {'id':saved['id'],'server_id':'node-a','version':1,'family':6,
                     'address':IPV6,'port':51820,'enabled':True,'created':100,'updated':100}
    with db() as conn:
        assert legacy_state(conn) == before
        assert endpoints.inventory(conn,'node-a') == [
            {'id':'primary','server_id':'node-a','version':1,'family':4,
             'address':'8.8.8.8','port':None,'enabled':True,'is_default':True},
            {**saved,'is_default':False}]
        snapshot = next(item for item in management.snapshot(conn)['nodes'] if item['id']=='node-a')
        assert snapshot['endpoints'][0]['id'] == 'primary'
        assert 'health' not in snapshot['endpoints'][0]
        assert snapshot['endpoints'][1]['health']['outer_verified'] is False
        assert snapshot['state'] == 'active' and snapshot['version'] == 1
        assert 'policy_disabled' in snapshot['readiness']['allocation_blockers']
        assert snapshot['readiness']['can_activate'] is True
        assert 'token' not in json.dumps(snapshot)


def test_endpoint_cas_preserves_identity_and_only_changes_its_own_version(client):
    managed_node()
    first = change()
    assert change(endpoint_version=1,address='2606:4700:4700:0:0:0:0:1111',now=200) == first
    with pytest.raises(HTTPException) as stale:
        change(endpoint_version=0)
    assert stale.value.status_code == 409
    with db() as conn:
        baseline = legacy_state(conn)
    second = change(endpoint_version=1,address='2606:4700:4700::1001',now=201)
    third = change(endpoint_version=2,address=second['address'],port=443,now=202)
    disabled = change(endpoint_version=3,address=second['address'],port=443,enabled=False,now=203)
    enabled = change(endpoint_version=4,address=second['address'],port=443,now=204)
    assert [row['version'] for row in (first,second,third,disabled,enabled)] == [1,2,3,4,5]
    assert {row['id'] for row in (first,second,third,disabled,enabled)} == {first['id']}
    assert {row['created'] for row in (first,second,third,disabled,enabled)} == {100}
    assert [row['updated'] for row in (second,third,disabled,enabled)] == [201,202,203,204]
    assert disabled['enabled'] is False and enabled['enabled'] is True
    with pytest.raises(HTTPException) as stale:
        change(endpoint_version=4,address=second['address'],port=443)
    assert stale.value.status_code == 409
    with db() as conn:
        assert legacy_state(conn) == baseline
        assert endpoints.alternate(conn,'node-a') == enabled
        assert conn.execute('SELECT count(*) FROM wg_fleet_endpoint_alternates').fetchone()[0] == 1


def test_ipv6_default_accepts_only_an_ipv4_alternate(client):
    managed_node(primary=IPV6)
    saved = change(address='8.8.8.8')
    assert saved['family'] == 4
    with db() as conn:
        assert [item['family'] for item in endpoints.inventory(conn,'node-a')] == [6,4]


@pytest.mark.parametrize('address',[
    '127.0.0.1','10.0.0.1','192.168.1.1','169.254.1.1','0.0.0.0','224.0.0.1',
    '192.0.2.1','100.64.0.1','::','::1','fe80::1','fc00::1','ff02::1',
    '2001:db8::1','::ffff:8.8.8.8','2606:4700:4700::1111%eth0',
    '[2606:4700:4700::1111]','wg1.pushok.shop',' 2606:4700:4700::1111',
    '2606:4700:4700::1111\n','',None,123,
])
def test_only_public_unambiguous_numeric_addresses_are_accepted(client,address):
    managed_node()
    with pytest.raises(HTTPException) as error:
        change(address=address)
    assert error.value.status_code == 422
    assert one('SELECT count(*) n FROM wg_fleet_endpoint_alternates')['n'] == 0


@pytest.mark.parametrize('changes',[
    {'port':True},{'port':0},{'port':65536},{'port':'51820'},
    {'enabled':1},{'enabled':'true'},{'enabled':None},
    {'endpoint_version':True},{'endpoint_version':-1},{'endpoint_version':'0'},
    {'version':True},{'version':0},{'version':'1'},
])
def test_versions_port_and_enabled_are_strict(client,changes):
    managed_node()
    with pytest.raises(HTTPException) as error:
        change(**changes)
    assert error.value.status_code == 422
    assert one('SELECT count(*) n FROM wg_fleet_endpoint_alternates')['n'] == 0


@pytest.mark.parametrize('changes',[
    {'address':'8.8.4.4'}, {'version':2}, {'endpoint_version':1},
])
def test_same_family_and_stale_versions_are_conflicts(client,changes):
    managed_node()
    with pytest.raises(HTTPException) as error:
        change(**changes)
    assert error.value.status_code == 409
    assert one('SELECT count(*) n FROM wg_fleet_endpoint_alternates')['n'] == 0


@pytest.mark.parametrize('primary',[None,'','not-an-ip','10.0.0.1'])
def test_missing_or_invalid_legacy_endpoint_cannot_gain_an_alternate(client,primary):
    managed_node(primary=primary)
    with db() as conn:
        assert endpoints.inventory(conn,'node-a') == []
    with pytest.raises(HTTPException) as error:
        change()
    assert error.value.status_code == 409


def test_archived_unmanaged_and_missing_nodes_cannot_gain_an_alternate(client):
    node('unmanaged')
    managed_node()
    with db() as conn:
        conn.execute("UPDATE wg_fleet_nodes SET archived=1 WHERE server_id='node-a'")
    for sid,code in (('node-a',409),('unmanaged',404),('missing',404)):
        with pytest.raises(HTTPException) as error:
            change(id=sid)
        assert error.value.status_code == code
    with db() as conn:
        assert endpoints.inventory(conn,'missing') == []
        assert endpoints.alternate(conn,'unmanaged') is None


def test_update_requires_callers_transaction(client):
    managed_node()
    with db() as conn:
        with pytest.raises(RuntimeError,match='transaction'):
            endpoints.update(conn,'node-a',server_version=1,endpoint_version=0,
                             address=IPV6,port=51820,enabled=True)
        assert endpoints.alternate(conn,'node-a') is None


def test_command_receipt_and_audit_are_idempotent_and_do_not_bypass_cas(client):
    managed_node()
    rid = str(uuid.uuid4())
    first = command(client,'endpoint_update',payload(),rid)
    assert first.status_code == 200, first.text
    assert command(client,'endpoint_update',payload(),rid).json() == first.json()
    assert command(client,'endpoint_update',payload()).status_code == 409
    assert command(client,'endpoint_update',payload(port=443),rid).status_code == 409
    assert command(client,'endpoint_update',payload(endpoint_version=1)).status_code == 200
    with db() as conn:
        assert endpoints.alternate(conn,'node-a')['version'] == 1
        assert conn.execute("SELECT count(*) FROM wg_fleet_audit WHERE action='endpoint_update'").fetchone()[0] == 2
        assert conn.execute('SELECT version FROM servers WHERE id=?',('node-a',)).fetchone()[0] == 1
    with pytest.raises(HTTPException) as forbidden:
        asyncio.run(management.command(management.Command(action='endpoint_update',payload=payload(),
                                                          request_id=uuid.uuid4()),'reader',developer=False))
    assert forbidden.value.status_code == 403


def test_legacy_endpoint_cannot_be_changed_to_the_alternates_family(client):
    managed_node()
    saved = change(enabled=False)
    replacement = {'id':'node-a','version':1,'name':'node-a','capacity':20,
                   'endpoint_ip':'2606:4700:4700::1001'}
    response = command(client,'update',replacement)
    assert response.status_code == 409
    assert one("SELECT endpoint_ip FROM wg_fleet_nodes WHERE server_id='node-a'")['endpoint_ip'] == '8.8.8.8'
    response = command(client,'update',{**replacement,'endpoint_ip':'8.8.4.4'})
    assert response.status_code == 200, response.text
    assert response.json()['node']['version'] == 2
    with db() as conn:
        assert endpoints.alternate(conn,'node-a') == saved
