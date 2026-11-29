"""Negotiated freshness is independent of entitlement and semantic feed revisions."""
import time
from urllib.parse import urlsplit

from app import flow_wireguard_v2 as v2
from app.db import db, init_db
from test_shop import client, register
from test_flow_wireguard_v2 import setup_node, alternate, observe, report, KEY_HASH
from test_wg_fleet import CONFIG
from test_flow_wireguard_devices import setup_devices, enable, path
from test_devices import issued


URL = '/api/flow/wireguard/subscriptions/sub'
NONCE = 'a' * 32
HEADERS = {v2.HEADER: '3', v2.NONCE_HEADER: NONCE}


def feed(client, url=URL):
    response = client.get(url, headers=HEADERS)
    assert response.status_code == 200, response.text
    assert response.headers['cache-control'] == 'no-store'
    assert response.headers['vary'] == v2.HEADER + ', ' + v2.NONCE_HEADER
    return response.json()


def test_v3_nonce_binds_each_live_response_without_changing_revision(client, monkeypatch):
    setup_node(client)
    now = int(time.time())
    monkeypatch.setattr(time, 'time', lambda: now)
    first = feed(client)
    assert first['request_nonce'] == NONCE
    other = client.get(URL, headers={v2.HEADER: '3', v2.NONCE_HEADER: 'b' * 32}).json()
    assert other == {**first, 'request_nonce': 'b' * 32}
    assert client.get(URL, headers={v2.HEADER: '3'}).status_code == 400
    for nonce in ('', 'a' * 31, 'a' * 33, 'A' * 32, 'g' * 32, 'a,b'):
        assert client.get(URL, headers={v2.HEADER: '3', v2.NONCE_HEADER: nonce}).status_code == 400
    assert client.get(URL, headers=[(v2.HEADER, '3'), (v2.NONCE_HEADER, NONCE),
                                   (v2.NONCE_HEADER, NONCE)]).status_code == 400
    # A new request nonce never becomes a profile revision or entitlement change.
    assert feed(client)['revision'] == 1
    for version in ('1', '2'):
        plain = client.get(URL, headers={v2.HEADER: version})
        extra = client.get(URL, headers={v2.HEADER: version, v2.NONCE_HEADER: 'ignored'})
        assert extra.json() == plain.json() and 'request_nonce' not in extra.json()
        assert extra.headers['vary'] == v2.HEADER


def test_v3_is_explicit_and_clocks_do_not_change_v1_v2_or_v3_semantic_revisions(client, monkeypatch):
    setup_node(client)
    now = int(time.time())
    monkeypatch.setattr(time, 'time', lambda: now)
    endpoint = alternate()
    observe(endpoint)
    v1 = client.get(URL).json()
    v2_feed = client.get(URL, headers={v2.HEADER: '2'}).json()
    first = feed(client)
    assert set(first) == {'schema', 'version', 'revision', 'state', 'expires_at', 'profiles', 'generated_at', 'request_nonce'}
    assert first['version'] == 3 and first['revision'] == 1 and first['generated_at'] == now
    profile = first['profiles'][0]
    assert profile['endpoint_candidates'] == v2_feed['profiles'][0]['endpoint_candidates']
    assert profile['endpoint_candidates_valid_until'] == now + 179  # handshake is one second older
    assert profile['config'] == CONFIG
    now += 30
    aged = feed(client)
    assert aged['revision'] == first['revision'] and aged['generated_at'] == now
    assert aged['profiles'] == first['profiles']  # remaining lifetime is 30 seconds shorter
    observe(endpoint, register_probe=False, sequence=2)
    refreshed = feed(client)
    assert refreshed['revision'] == first['revision']
    assert refreshed['profiles'][0]['endpoint_candidates_valid_until'] == now + 179
    assert client.get(URL).json() == v1
    assert client.get(URL, headers={v2.HEADER: '2'}).json() == v2_feed
    init_db()
    assert feed(client) == refreshed
    with db() as conn:
        assert conn.execute('SELECT revision FROM flow_wireguard_v3_versions').fetchone()[0] == 1


def test_v3_expires_at_earliest_required_family_not_ui_max(client, monkeypatch):
    dual = CONFIG.replace('Address = 10.77.0.2/32', 'Address = 10.77.0.2/32, fd00::2/128')
    setup_node(client, config=dual)
    now = int(time.time())
    monkeypatch.setattr(time, 'time', lambda: now)
    endpoint = alternate()
    slower = report(endpoint, inner6=True)['inner_ipv6']
    slower['handshake_at'] = now - 90
    observe(endpoint, inner6=True, inner_ipv6=slower)
    ready = feed(client)
    assert ready['profiles'][0]['endpoint_candidates_valid_until'] == now + 90
    now += 90
    expired = feed(client)
    assert expired['profiles'][0]['endpoint_candidates'] == []
    assert expired['profiles'][0]['endpoint_candidates_valid_until'] is None
    assert expired['revision'] == ready['revision'] + 1
    assert expired['profiles'][0]['config'] == dual and expired['state'] == 'active'


def test_v3_no_old_proof_extension_and_subscription_expiry_is_a_ceiling(client, monkeypatch):
    setup_node(client)
    now = int(time.time())
    monkeypatch.setattr(time, 'time', lambda: now)
    endpoint = alternate()
    observe(endpoint, now=now - 170)
    aged = feed(client)
    assert aged['profiles'][0]['endpoint_candidates_valid_until'] == now + 9
    now += 10
    assert feed(client)['profiles'][0]['endpoint_candidates_valid_until'] is None
    observe(endpoint, register_probe=False, sequence=2)
    with db() as conn:
        conn.execute('UPDATE subscriptions SET expires=? WHERE id=?', (now + 15, 'sub'))
    assert feed(client)['profiles'][0]['endpoint_candidates_valid_until'] == now + 15
    now += 15
    expired = feed(client)
    assert expired['profiles'] == [] and expired['state'] == 'expired'


def test_v3_retains_key_version_owner_and_token_fences(client, monkeypatch):
    setup_node(client)
    now = int(time.time())
    monkeypatch.setattr(time, 'time', lambda: now)
    endpoint = alternate()
    observe(endpoint, key_hash='f' * 64)
    assert feed(client)['profiles'][0]['endpoint_candidates_valid_until'] is None
    observe(endpoint, register_probe=False, sequence=2, key_hash=KEY_HASH)
    ready = feed(client)
    enabled = client.put(URL + '/link', json={'action': 'enable', 'version': 0}).json()
    public = urlsplit(enabled['url']).path
    assert feed(client, public) == ready
    with db() as conn:
        conn.execute('UPDATE servers SET version=version+1 WHERE id=?', ('node-a',))
    withdrawn = feed(client)
    assert withdrawn['revision'] == ready['revision'] + 1
    assert withdrawn['profiles'][0]['endpoint_candidates_valid_until'] is None
    assert withdrawn['profiles'][0]['config'] == CONFIG
    client.post('/api/auth/logout')
    assert client.get(URL, headers=HEADERS).status_code == 401
    register(client, 'v3-other@example.com')
    assert client.get(URL, headers=HEADERS).status_code == 404


def test_v3_device_ledger_and_keys_remain_separate_without_new_provisioning(setup_devices):
    client, _, calls, _, first, second = setup_devices
    a_link, b_link = enable(client, first), enable(client, second)
    before = len(calls)
    a, b = feed(client, urlsplit(a_link['url']).path), feed(client, urlsplit(b_link['url']).path)
    assert a['version'] == b['version'] == 3 and a['revision'] == b['revision'] == 1
    assert a['profiles'][0]['config'] != b['profiles'][0]['config']
    assert a['profiles'][0]['endpoint_candidates_valid_until'] is None
    assert client.get(path(first), headers={v2.HEADER: '2'}).json()['revision'] == 1
    assert client.get(path(first)).json()['revision'] == 1
    assert len(calls) == before
    init_db()
    with db() as conn:
        assert conn.execute('SELECT count(*) FROM flow_wireguard_device_v3_versions').fetchone()[0] == 2
