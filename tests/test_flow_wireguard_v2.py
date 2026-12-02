"""Negotiated endpoint choices preserve v1, ownership and independent revisions."""
import base64
import hashlib
import time
from urllib.parse import urlsplit

import pytest

from app import config as c, flow_wireguard_v2 as v2
from app import wg_fleet as fleet
from app import wg_fleet_endpoints as endpoints, wg_fleet_endpoint_health as health
from app.db import db, init_db
from test_shop import client, register
from test_wg_fleet import CONFIG, node, entitled
from test_flow_wireguard_devices import setup_devices, enable, path
from test_devices import issued


HEADERS = {v2.HEADER: '2'}
URL = '/api/flow/wireguard/subscriptions/sub'
KEY_HASH = hashlib.sha256(base64.b64decode('AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=')).hexdigest()


def setup_node(client, *, endpoint_ip='8.8.8.8', config=CONFIG):
    node('node-a')
    expiry = entitled(client)
    with db() as conn:
        conn.execute('''INSERT INTO wg_fleet_nodes
            (server_id,domain,endpoint_ip,dns_state,created) VALUES (?,?,?,'ready',?)''',
            ('node-a', 'wg1.pushok.test', endpoint_ip, int(time.time())))
        conn.execute('UPDATE subscriptions SET secret=? WHERE id=?', (c.encrypt(config), 'sub'))
        conn.execute('UPDATE wg_fleet_policy SET enabled=0 WHERE id=1')
    return expiry


def alternate(*, address='2606:4700:4700::1111', port=51820):
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        return endpoints.update(conn, 'node-a', server_version=1, endpoint_version=0,
                                address=address, port=port, enabled=True)


def report(endpoint, *, now=None, sequence=1, inner6=False, key_hash=KEY_HASH, **changes):
    now = int(time.time()) if now is None else now
    cell = {'started_at': now - 2, 'finished_at': now, 'handshake_at': now - 1,
            'rx_delta_bytes': 4096, 'tx_delta_bytes': 2048,
            'dns_ok': True, 'https_ok': True, 'failure_code': None}
    return {'schema_version': 2, 'server_id': 'node-a', 'server_version': 1,
            'endpoint_id': endpoint['id'], 'endpoint_version': endpoint['version'],
            'probe_id': 'endpoint-observer', 'generation': 1, 'sequence': sequence,
            'started_at': now - 2, 'finished_at': now,
            'endpoint': {key: endpoint[key] for key in ('family', 'address', 'port')},
            'endpoint_ok': True, 'server_public_key_sha256': key_hash,
            'inner_ipv4': cell, 'inner_ipv6': dict(cell) if inner6 else None,
            'failure_code': None, **changes}


def observe(endpoint, *, register_probe=True, **kwargs):
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        if register_probe:
            health.register(conn, health.target(conn, endpoint['id']), 'endpoint-observer', 1)
        value = report(endpoint, **kwargs)
        health.ingest(conn, value, 'endpoint-observer', now=kwargs.get('now'))
    return value


def feed(client):
    result = client.get(URL, headers=HEADERS)
    assert result.status_code == 200, result.text
    return result.json()


def test_opt_in_is_explicit_and_revisions_do_not_oscillate(client):
    setup_node(client)
    legacy = client.get(URL).json()
    first = feed(client)
    assert first['version'] == 2 and first['revision'] == 1
    assert first['profiles'] == [{**legacy['profiles'][0], 'endpoint_candidates': []}]
    for _ in range(3):
        assert client.get(URL).json() == legacy
        assert feed(client) == first
    assert client.get(URL, headers={v2.HEADER: '1'}).json() == legacy
    for value in ('0', '4', '2, 1', '02', ''):
        assert client.get(URL, headers={v2.HEADER: value}).status_code == 406
    assert client.get(URL, headers=[(v2.HEADER, '2'), (v2.HEADER, '2')]).status_code == 406
    response = client.get(URL, headers=HEADERS)
    assert response.headers['cache-control'] == 'no-store'
    assert response.headers['vary'] == v2.HEADER
    with db() as conn:
        assert conn.execute('SELECT revision FROM flow_wireguard_versions').fetchone()[0] == 1
        assert conn.execute('SELECT revision FROM flow_wireguard_v2_versions').fetchone()[0] == 1
        assert conn.execute('SELECT enabled FROM wg_fleet_policy').fetchone()[0] == 0
        assert conn.execute('SELECT count(*) FROM wg_fleet_placements').fetchone()[0] == 0


def test_only_endpoint_bound_proof_adds_choices_and_changes_only_v2_revision(client):
    setup_node(client)
    legacy = client.get(URL).json()
    empty = feed(client)
    endpoint = alternate()
    assert feed(client) == empty  # successful legacy observer is not outer IPv6 proof
    observe(endpoint)
    ready = feed(client)
    assert ready['revision'] == empty['revision'] + 1
    assert ready['profiles'][0]['config'] == CONFIG
    assert ready['profiles'][0]['endpoint_candidates'] == [
        {'id': 'primary', 'version': 1, 'family': 4, 'address': '8.8.8.8', 'port': 51820},
        {'id': endpoint['id'], 'version': 1, 'family': 6,
         'address': '2606:4700:4700::1111', 'port': 51820},
    ]
    assert client.get(URL).json() == legacy
    # A new successful report changes timestamps/counters, not feed contents.
    observe(endpoint, register_probe=False, sequence=2)
    assert feed(client) == ready
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        endpoints.update(conn, 'node-a', server_version=1, endpoint_version=1,
            address=endpoint['address'], port=endpoint['port'], enabled=False)
    withdrawn = feed(client)
    assert withdrawn['profiles'][0]['endpoint_candidates'] == []
    assert withdrawn['revision'] == ready['revision'] + 1
    assert client.get(URL).json() == legacy


def test_different_peer_port_and_stale_proof_cannot_authorize_alternate(client):
    setup_node(client)
    endpoint = alternate()
    observe(endpoint, key_hash='f' * 64)
    assert feed(client)['profiles'][0]['endpoint_candidates'] == []
    observe(endpoint, register_probe=False, sequence=2)
    assert len(feed(client)['profiles'][0]['endpoint_candidates']) == 2
    with db() as conn:
        conn.execute('UPDATE subscriptions SET secret=? WHERE id=?',
                     (c.encrypt(CONFIG.replace(':51820', ':51821')), 'sub'))
    assert feed(client)['profiles'][0]['endpoint_candidates'] == []
    with db() as conn:
        conn.execute('UPDATE subscriptions SET secret=? WHERE id=?', (c.encrypt(CONFIG), 'sub'))
        saved = health.target(conn, endpoint['id'])
        health.register(conn, saved, 'endpoint-observer', 2)
        old = report(endpoint, now=int(time.time()) - 181)
        old['generation'] = 2
        health.ingest(conn, old, 'endpoint-observer', now=old['finished_at'])
    assert feed(client)['profiles'][0]['endpoint_candidates'] == []


def test_required_inner_families_are_independent_and_never_inferred_from_outer(client):
    setup_node(client)
    endpoint = alternate()
    observe(endpoint)  # outer IPv6, inner IPv4 only; unused ::/0 is not inner proof
    assert len(feed(client)['profiles'][0]['endpoint_candidates']) == 2
    dual = CONFIG.replace('Address = 10.77.0.2/32', 'Address = 10.77.0.2/32, fd00::2/128')
    with db() as conn:
        conn.execute('UPDATE subscriptions SET secret=? WHERE id=?', (c.encrypt(dual), 'sub'))
    assert feed(client)['profiles'][0]['endpoint_candidates'] == []
    observe(endpoint, register_probe=False, sequence=2, inner6=True)
    assert len(feed(client)['profiles'][0]['endpoint_candidates']) == 2
    failed6 = report(endpoint, inner6=True)['inner_ipv6']
    failed6.update(https_ok=False, failure_code='https_failed')
    with db() as conn:
        before = tuple(conn.execute('SELECT * FROM wg_fleet_health').fetchone())
        failure_before = tuple(conn.execute('SELECT * FROM wg_fleet_failures').fetchone())
    observe(endpoint, register_probe=False, sequence=3, now=failed6['finished_at'], inner_ipv6=failed6)
    assert feed(client)['profiles'][0]['endpoint_candidates'] == []
    with db() as conn:
        assert tuple(conn.execute('SELECT * FROM wg_fleet_health').fetchone()) == before
        assert tuple(conn.execute('SELECT * FROM wg_fleet_failures').fetchone()) == failure_before
        conn.execute('UPDATE subscriptions SET secret=? WHERE id=?', (c.encrypt(CONFIG), 'sub'))
    assert len(feed(client)['profiles'][0]['endpoint_candidates']) == 2


@pytest.mark.parametrize('change', [
    lambda value: value.replace('8.8.8.8', '8.8.4.4'),
    lambda value: value.replace('[Peer]', '[Peer]\nEndpoint = 8.8.8.8:51820'),
    lambda value: value + '\n[Peer]\nEndpoint = 8.8.8.8:51820\n',
    lambda value: value.replace('Address = 10.77.0.2/32', 'Address = 10.77.0.2/32\nDNS = 2606:4700:4700::1111'),
])
def test_mismatched_or_ambiguous_config_retains_exact_legacy_profile_without_choices(client, change):
    config = change(CONFIG)
    setup_node(client, config=config)
    observe(alternate())
    profile = feed(client)['profiles'][0]
    assert profile['config'] == config and profile['endpoint_candidates'] == []


def test_managed_domain_and_custom_port_are_matched_without_rewriting_config(client):
    config = CONFIG.replace('8.8.8.8:51820', 'wg1.pushok.test:40000')
    setup_node(client, config=config)
    endpoint = alternate(port=40000)
    observe(endpoint)
    profile = feed(client)['profiles'][0]
    assert profile['config'] == config
    assert len(profile['endpoint_candidates']) == 2
    assert {value['port'] for value in profile['endpoint_candidates']} == {40000}


def test_endpoint_version_server_version_and_revocation_withdraw_old_proof(client):
    setup_node(client)
    endpoint = alternate()
    observe(endpoint)
    assert len(feed(client)['profiles'][0]['endpoint_candidates']) == 2
    with db() as conn:
        conn.execute('UPDATE servers SET version=version+1 WHERE id=?', ('node-a',))
    assert feed(client)['profiles'][0]['endpoint_candidates'] == []
    with db() as conn:
        conn.execute('UPDATE servers SET version=1 WHERE id=?', ('node-a',))
        health.revoke(conn, endpoint['id'], 'endpoint-observer', 1)
    assert feed(client)['profiles'][0]['endpoint_candidates'] == []


def test_personal_link_v2_expiry_and_owner_boundaries(client):
    setup_node(client)
    observe(alternate())
    enabled = client.put(URL + '/link', json={'action': 'enable', 'version': 0}).json()
    public = urlsplit(enabled['url']).path
    response = client.get(public, headers=HEADERS)
    assert response.json() == feed(client)
    assert response.headers['referrer-policy'] == 'no-referrer'
    client.post('/api/auth/logout')
    assert client.get(URL, headers=HEADERS).status_code == 401
    register(client, 'different@example.com')
    assert client.get(URL, headers=HEADERS).status_code == 404
    with db() as conn:
        conn.execute('UPDATE subscriptions SET expires=? WHERE id=?', (int(time.time()) - 5, 'sub'))
    expired = client.get(public, headers=HEADERS).json()
    assert expired['version'] == 2 and expired['state'] == 'expired' and expired['profiles'] == []


def test_device_v2_preserves_individual_key_and_independent_revision(setup_devices):
    client, issue, calls, subscription, first, second = setup_devices
    first_link, second_link = enable(client, first), enable(client, second)
    public = urlsplit(first_link['url']).path
    legacy = client.get(public).json()
    before = len(calls)
    modern = client.get(public, headers=HEADERS).json()
    assert modern['version'] == 2 and modern['revision'] == 1
    assert modern['profiles'] == [{**legacy['profiles'][0], 'endpoint_candidates': []}]
    assert client.get(path(first), headers=HEADERS).json() == modern
    assert client.get(public).json() == legacy
    other = client.get(urlsplit(second_link['url']).path, headers=HEADERS).json()
    assert modern['profiles'][0]['config'] != other['profiles'][0]['config']
    assert len(calls) == before
    init_db()
    assert client.get(public, headers=HEADERS).json() == modern
    client.post('/api/auth/logout')
    register(client, 'other-v2@example.com')
    assert client.get(path(first), headers=HEADERS).status_code == 404


def test_prepared_standby_uses_its_own_node_and_does_not_inherit_primary_proof(client):
    expiry = setup_node(client)
    primary_endpoint = alternate()
    observe(primary_endpoint)
    node('node-b')
    reserve_config = CONFIG.replace('8.8.8.8', '8.8.4.4')
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        conn.execute('''INSERT INTO wg_fleet_nodes
            (server_id,domain,endpoint_ip,dns_state,created)
            VALUES ('node-b','wg2.pushok.test','8.8.4.4','ready',?)''', (int(time.time()),))
        reserve_endpoint = endpoints.update(conn, 'node-b', server_version=1,
            endpoint_version=0, address='2606:4700:4700::1001', port=51820, enabled=True)
        sub = dict(conn.execute('SELECT * FROM subscriptions WHERE id=?', ('sub',)).fetchone())
        server = dict(conn.execute('SELECT * FROM servers WHERE id=?', ('node-b',)).fetchone())
        placement_id = fleet._remember(conn, sub, server, 'reserve-fixture-peer', 'standby',
                                       c.encrypt(reserve_config), expiry)
    first = feed(client)
    assert len(first['profiles']) == 2
    assert first['profiles'][1]['id'] == placement_id
    assert first['profiles'][1]['endpoint_candidates'] == []
    assert len(first['profiles'][0]['endpoint_candidates']) == 2
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        health.register(conn, health.target(conn, reserve_endpoint['id']), 'reserve-endpoint-observer', 1)
        value = report(reserve_endpoint, server_id='node-b', probe_id='reserve-endpoint-observer')
        health.ingest(conn, value, 'reserve-endpoint-observer')
    second = feed(client)
    assert [item['address'] for item in second['profiles'][1]['endpoint_candidates']] == [
        '8.8.4.4', '2606:4700:4700::1001']
    assert second['profiles'][1]['config'] == reserve_config
    with db() as conn:
        conn.execute("UPDATE wg_fleet_placements SET state='pending' WHERE id=?", (placement_id,))
    assert len(feed(client)['profiles']) == 1


def test_device_endpoint_proof_is_checked_against_its_own_peer_key(setup_devices):
    client, _, calls, subscription, first, second = setup_devices
    node('node-a')
    from test_flow_wireguard_devices import config as device_config
    first_config = device_config(first).replace('203.0.113.10', '8.8.8.8')
    second_config = device_config(second).replace('203.0.113.10', '8.8.8.8')
    with db() as conn:
        conn.execute('''INSERT INTO wg_fleet_nodes
            (server_id,domain,endpoint_ip,dns_state,created)
            VALUES ('node-a','wg1.pushok.test','8.8.8.8','ready',?)''', (int(time.time()),))
        conn.execute('UPDATE subscriptions SET server_id=? WHERE id=?', ('node-a', subscription['id']))
        conn.execute('UPDATE devices SET secret=? WHERE id=?', (c.encrypt(first_config), first))
        conn.execute('UPDATE devices SET secret=? WHERE id=?', (c.encrypt(second_config), second))
    endpoint = alternate()
    observe(endpoint)  # different server key from the per-device fixture
    assert client.get(path(first), headers=HEADERS).json()['profiles'][0]['endpoint_candidates'] == []
    before = len(calls)
    observe(endpoint, register_probe=False, sequence=2, key_hash=hashlib.sha256(bytes([7]) * 32).hexdigest())
    a = client.get(path(first), headers=HEADERS).json()['profiles'][0]
    b = client.get(path(second), headers=HEADERS).json()['profiles'][0]
    assert len(a['endpoint_candidates']) == len(b['endpoint_candidates']) == 2
    assert a['config'] == first_config and b['config'] == second_config and first_config != second_config
    assert len(calls) == before


@pytest.mark.parametrize('address', [
    '0.1.2.3', '10.0.0.1', '100.64.0.1', '127.0.0.1', '169.254.169.254',
    '172.16.0.1', '192.0.0.9', '192.0.2.1', '192.88.99.1', '192.168.1.1',
    '198.18.0.1', '198.51.100.1', '203.0.113.1', '224.0.0.1', '255.255.255.255',
    '::', '::1', '::ffff:8.8.8.8', 'fe80::1%eth0', 'fd00::1', '64:ff9b::808:808',
    '2001::1', '2001:db8::1', '2002:808:808::1', '3fff::1',
])
def test_candidate_policy_matches_conservative_android_ranges(address):
    with pytest.raises(ValueError):
        v2.candidate_address(address)


def test_candidate_ipv6_canonicalization():
    assert v2.candidate_address('2606:4700:4700:0:0:0:0:1111') == '2606:4700:4700::1111'
    assert v2.candidate_address('8.8.8.8') == '8.8.8.8'
