import re
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi import HTTPException

from app import config as c, vpn_flow_handoff as handoff
from app.db import db, execute, one, init_db
from app.security import digest
from test_shop import client
from test_vpn_only_miniapp import enable, login, signed, vpn_user

ISSUE = '/api/vpn-miniapp/subscriptions/sub/flow/connect'
REDEEM = '/api/flow/miniapp/redeem'


def start(client, monkeypatch, protocol='wg'):
    enable(client, monkeypatch)
    assert login(client, signed()).is_success
    uid = vpn_user(client)['id']
    cfg = '[Interface]\nPrivateKey=test' if protocol == 'wg' else 'vless://test'
    execute('INSERT INTO subscriptions(id,user_id,protocol,state,expires,secret) VALUES (?,?,?,?,?,?)',
            ('sub', uid, protocol, 'active', int(time.time()) + 600, c.encrypt(cfg)))


def issue(client):
    result = client.post(ISSUE, json={})
    assert result.is_success, result.text
    assert result.headers['cache-control'] == 'no-store'
    data = result.json()
    assert int(time.time()) < data['expires_at'] <= int(time.time()) + 120
    return re.fullmatch(r'https://pushok\.shop/flow/connect#ticket=(pv1\.[A-Za-z0-9_-]{43})', data['url'])[1]


@pytest.mark.parametrize('protocol,table,path', [('wg', 'flow_wireguard_links', '/flow/wireguard/'),
                                                 ('xui', 'subscription_links', '/sub/')])
def test_scope_and_repeat_without_rotation(client, monkeypatch, protocol, table, path):
    start(client, monkeypatch, protocol)
    init_db()  # Existing installations can run the migration again.
    ticket = issue(client)
    assert not one(f'SELECT * FROM {table}')  # Preparing a button never issues a feed.
    row = one('SELECT * FROM vpn_flow_handoffs')
    assert row['ticket_hash'] == digest(ticket) and ticket not in str(dict(row))
    result = client.post(REDEEM, json={'ticket': ticket})
    assert result.is_success and result.headers['cache-control'] == 'no-store'
    url = result.json()['subscription_url']
    assert re.fullmatch(re.escape('https://testserver' + path) + '[A-Za-z0-9_-]{43}', url)
    assert client.post(REDEEM, json={'ticket': ticket}).status_code == 404
    assert client.post(REDEEM, json={'ticket': issue(client)}).json() == {'subscription_url': url}
    assert one(f'SELECT version FROM {table}')['version'] == 1


def test_only_live_owner_session_can_prepare(client, monkeypatch):
    start(client, monkeypatch)
    assert client.post(ISSUE, json={}, headers={'Origin': 'https://other.invalid'}).status_code == 403
    ticket = issue(client)
    assert client.post('/api/auth/vpn-miniapp/logout').is_success
    assert client.post(ISSUE).status_code == 401
    assert client.post(REDEEM, json={'ticket': ticket}).status_code == 404
    assert login(client, signed(tg_id=777777, query='other')).is_success
    assert client.post(ISSUE).status_code == 404


@pytest.mark.parametrize('change', ["expires=1", "state='revoked'", "primary_key_state='rotating'", 'secret=NULL',
                                    "protocol='vmess'", "protocol='xui',access_source='trial'"])
def test_rechecks_access_before_issuing_and_redeeming(client, monkeypatch, change):
    start(client, monkeypatch)
    ticket = issue(client)
    execute('UPDATE subscriptions SET ' + change + " WHERE id='sub'")
    assert client.post(REDEEM, json={'ticket': ticket}).status_code == 409
    assert client.post(ISSUE).status_code == 409
    assert not one('SELECT * FROM flow_wireguard_links')


def test_expired_rotated_or_malformed_ticket(client, monkeypatch):
    start(client, monkeypatch)
    ticket = issue(client)
    execute('UPDATE vpn_flow_handoffs SET expires=0')
    assert client.post(REDEEM, json={'ticket': ticket}).status_code == 404
    malformed = 'pv1.PRIVATE!'
    rejected = client.post(REDEEM, json={'ticket': malformed})
    assert rejected.status_code == 422 and malformed not in rejected.text
    assert rejected.headers['cache-control'] == 'no-store'
    unavailable = client.post(REDEEM, json={'ticket': ticket})
    assert unavailable.status_code == 404 and ticket not in unavailable.text
    assert unavailable.headers['cache-control'] == 'no-store'
    ticket = issue(client)
    for action, version in [('enable', 0), ('disable', 1)]:
        assert client.put('/api/vpn-miniapp/subscriptions/sub/flow', json={'action': action, 'version': version}).is_success
    assert client.post(REDEEM, json={'ticket': ticket}).status_code == 409
    assert one('SELECT enabled FROM flow_wireguard_links')['enabled'] == 0


def test_concurrent_redemption_succeeds_once(client, monkeypatch):
    start(client, monkeypatch)
    data = handoff.Redeem(ticket=issue(client))

    def redeem(_):
        try:
            return 200 if handoff.redeem(data)['subscription_url'] else 500
        except HTTPException as error:
            return error.status_code

    with ThreadPoolExecutor(2) as workers:
        assert sorted(workers.map(redeem, range(2))) == [200, 404]
    with db() as conn:
        assert conn.execute('SELECT count(*) FROM vpn_flow_handoffs').fetchone()[0] == 0
        assert conn.execute('SELECT count(*) FROM flow_wireguard_links').fetchone()[0] == 1


def test_fleet_revocation_withdraws_prepared_ticket(client, monkeypatch):
    start(client, monkeypatch)
    ticket = issue(client)
    execute('INSERT INTO wg_fleet_revocations VALUES (?,?)', ('sub', int(time.time())))
    assert client.post(ISSUE).status_code == 409
    assert client.post(REDEEM, json={'ticket': ticket}).status_code == 409
    assert not one('SELECT * FROM flow_wireguard_links')


def test_issuance_caps_recent_tickets_per_subscription_and_session(client, monkeypatch):
    start(client, monkeypatch)
    issued = [issue(client) for _ in range(handoff.PER_SUBSCRIPTION + 2)]
    assert one('SELECT count(*) AS n FROM vpn_flow_handoffs')['n'] == handoff.PER_SUBSCRIPTION
    assert client.post(REDEEM, json={'ticket': issued[0]}).status_code == 404
    # Exercise the separate cap across subscriptions without issuing 65 HTTP requests.
    monkeypatch.setattr(handoff, 'PER_SESSION', handoff.PER_SUBSCRIPTION + 1)
    execute('''INSERT INTO subscriptions(id,user_id,protocol,state,expires,secret)
        SELECT 'other',user_id,'xui',state,expires,? FROM subscriptions WHERE id='sub' ''', (c.encrypt('vless://test'),))
    for _ in range(3):
        assert client.post(ISSUE.replace('/sub/', '/other/')).is_success
    assert one('SELECT count(*) AS n FROM vpn_flow_handoffs')['n'] == handoff.PER_SESSION
    assert client.post(REDEEM, json={'ticket': issued[-1]}).is_success
