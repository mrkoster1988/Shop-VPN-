"""Authentication and account isolation for the dedicated VPN Mini App."""
import hmac
import json
import time
from urllib.parse import parse_qsl, urlencode

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from starlette.requests import Request

from app import config as c, flow_auto_provision, vpn_miniapp
from app.db import db, one, execute
from app.security import digest, session_user
from test_shop import client


def enable(client, monkeypatch):
    monkeypatch.setenv('VPN_MINIAPP_ENABLED', 'true')
    monkeypatch.setenv('VPN_MINIAPP_BOT_TOKEN', '123456:independent-test-token')
    monkeypatch.setenv('VPN_MINIAPP_BOT_USERNAME', 'pushok_vpn_test_bot')
    monkeypatch.setattr(c, 'SECURE_COOKIE', True)
    monkeypatch.setattr(c, 'PUBLIC_URL', 'https://testserver')
    monkeypatch.setattr(c, 'BOT_TOKEN', '987654:ordinary-shop-test-token')
    monkeypatch.setattr(flow_auto_provision, 'after_login', lambda uid: None)
    client.base_url = 'https://testserver'


def signed(tg_id=1234567, age=0, query='one', *, token=None, user=None, extra=None):
    data = {'auth_date': str(int(time.time())-age), 'query_id': query,
            'user': json.dumps({'id': tg_id, 'first_name': 'Test'} if user is None else user)}
    data.update(extra or {})
    check = '\n'.join(f'{k}={v}' for k, v in sorted(data.items()))
    key = hmac.digest(b'WebAppData', (vpn_miniapp.token() if token is None else token).encode(), 'sha256')
    data['hash'] = hmac.digest(key, check.encode(), 'sha256').hex()
    return urlencode(data)


def login(client, raw):
    return client.post('/api/auth/vpn-miniapp', json={'init_data': raw})


def vpn_user(client):
    raw = client.cookies.get(vpn_miniapp.COOKIE, '')
    with db() as conn:
        return session_user(conn, raw, vpn_scope=True)


def test_disabled_reserved_and_missing_separate_credentials(client, monkeypatch):
    monkeypatch.delenv('VPN_MINIAPP_ENABLED', raising=False)
    assert client.get('/vpn').status_code == 404
    enable(client, monkeypatch)
    for name in ('pushok_app', 'MTPROXY_PUSHOK_BOT', 'bad name', 'https://t.me/example_bot'):
        monkeypatch.setenv('VPN_MINIAPP_BOT_USERNAME', name)
        assert not vpn_miniapp.enabled()
        assert login(client, signed()).status_code == 404
    monkeypatch.setenv('VPN_MINIAPP_BOT_USERNAME', 'pushok_vpn_test_bot')
    monkeypatch.delenv('VPN_MINIAPP_BOT_TOKEN')
    assert not vpn_miniapp.enabled()  # Never inherit the ordinary Shop token.
    monkeypatch.setenv('VPN_MINIAPP_BOT_TOKEN', '987654:rotated-token-of-same-bot')
    assert not vpn_miniapp.enabled()
    monkeypatch.setenv('VPN_MINIAPP_BOT_TOKEN', '123456:independent-test-token')
    monkeypatch.setattr(c, 'PUBLIC_URL', 'http://testserver')
    assert not vpn_miniapp.enabled()


def test_standalone_page_and_normal_shop(client, monkeypatch):
    enable(client, monkeypatch)
    page = client.get('/vpn')
    assert page.status_code == 200
    assert 'vpn-miniapp.js' in page.text
    assert 'id="ads-dialog"' not in page.text and 'id="ads-open"' not in page.text
    assert '/legal/privacy' in page.text and '/legal/terms' in page.text
    assert 'id="ads-dialog"' in client.get('/').text


def test_existing_account_and_subscription_are_reused(client, monkeypatch):
    enable(client, monkeypatch)
    execute('INSERT INTO users(telegram_id,created) VALUES (?,?)', (1234567, 1))
    uid = one('SELECT id FROM users WHERE telegram_id=?', (1234567,))['id']
    execute("INSERT INTO subscriptions(id,user_id,protocol,expires,state,secret) VALUES (?,?,'wg',?,'active',?)",
            ('existing-subscription', uid, int(time.time())+86400, c.encrypt('existing-config')))
    reply = login(client, signed())
    assert reply.status_code == 200
    assert vpn_user(client)['id'] == uid
    assert one('SELECT count(*) AS n FROM users')['n'] == 1
    assert one('SELECT user_id FROM subscriptions WHERE id=?', ('existing-subscription',))['user_id'] == uid
    summary = client.get('/api/vpn-miniapp/me')
    assert summary.status_code == 200
    assert summary.json()['id'] == uid
    assert summary.json()['subscriptions'][0]['id'] == 'existing-subscription'
    assert 'existing-config' not in summary.text
    assert 'httponly' in reply.headers['set-cookie'].lower()
    assert 'secure' in reply.headers['set-cookie'].lower()
    assert 'samesite=lax' in reply.headers['set-cookie'].lower()
    assert client.cookies.get('session') is None
    assert client.get('/api/me').status_code == 401


def test_only_own_observed_traffic_is_exposed_in_subscription_card(client, monkeypatch):
    enable(client, monkeypatch)
    assert login(client, signed()).status_code == 200
    uid = vpn_user(client)['id']
    now = int(time.time())
    with db() as conn:
        other = conn.execute('INSERT INTO users(telegram_id,created) VALUES (?,?)', (999, now)).lastrowid
        for sid, owner in [('me', uid), ('other', other)]:
            conn.execute("INSERT INTO subscriptions(id,user_id,protocol,expires,state) VALUES (?,?,'wg',?,'active')",
                         (sid, owner, now + 3600))
        for sid, peer, rx in [('me', 'test-peer-a', 0), ('me', 'test-peer-b', 32), ('other', 'test-peer-c', 900)]:
            conn.execute("INSERT INTO wg_observed_peers(subscription_id,peer,total_rx,total_tx,seen,sampled) VALUES (?,?,?,NULL,?,?)",
                         (sid, peer, rx, now - 10, now))
    response = client.get('/api/vpn-miniapp/me')
    assert response.status_code == 200
    items = response.json()['subscriptions']
    assert len(items) == 1
    assert (items[0]['id'], items[0]['received'], items[0]['sent'], items[0]['last_seen']) == ('me', 32, None, now - 10)
    assert 'test-peer-' not in response.text


def test_subscription_dates_come_from_matching_owner_and_confirmed_records(client, monkeypatch):
    enable(client, monkeypatch)
    assert login(client, signed()).status_code == 200
    uid = vpn_user(client)['id']
    with db() as conn:
        other = conn.execute('INSERT INTO users(telegram_id,created) VALUES (?,?)', (999, 1)).lastrowid
        conn.execute("INSERT INTO subscriptions(id,user_id,protocol,expires,state) VALUES ('mine',?,'wg',0,'revoked')", (uid,))
        for owner, order_id, end in [(uid, 'own-order', 300), (other, 'other-order', 700)]:
            conn.execute("""INSERT INTO orders(id,user_id,protocol,plan,days,amount,status,created,target_expires)
                            VALUES (?,?,'wg','month',30,100,'active',1,?)""", (order_id, owner, end))
        conn.execute("""INSERT INTO flow_auto_grants(user_id,subscription_id,target_expires,policy_version,state,created,next_attempt)
                        VALUES (?,'mine',200,1,'superseded',1,1)""", (uid,))

    def card():
        response = client.get('/api/vpn-miniapp/me')
        assert response.status_code == 200
        item, = response.json()['subscriptions']
        return item

    legacy = card()
    assert (legacy['revoked_at'], legacy['last_order_expires_at'], legacy['grant_expires_at']) == (None, 300, 200)
    execute("""INSERT INTO admin_subscription_revocations(subscription_id,user_id,protocol,revoked_at)
               VALUES ('mine',?,'wg',400)""", (uid,))
    assert card()['revoked_at'] == 400
    execute("UPDATE subscriptions SET state='active' WHERE id='mine'")
    assert card()['revoked_at'] is None
    execute("UPDATE subscriptions SET state='revoked' WHERE id='mine'")
    execute("UPDATE admin_subscription_revocations SET user_id=? WHERE subscription_id='mine'", (other,))
    execute("UPDATE flow_auto_grants SET user_id=? WHERE subscription_id='mine'", (other,))
    mismatch = card()
    assert mismatch['revoked_at'] is None and mismatch['grant_expires_at'] is None


def test_reload_reordered_query_uppercase_hash_and_replay(client, monkeypatch):
    enable(client, monkeypatch)
    raw = signed()
    assert login(client, raw).status_code == 200
    cookie = client.cookies.get(vpn_miniapp.COOKIE)
    reordered = dict(reversed(parse_qsl(raw)))
    reordered['hash'] = reordered['hash'].upper()
    for launch in (raw, urlencode(reordered)):
        reply = login(client, launch)
        assert reply.status_code == 200
        assert 'set-cookie' not in reply.headers
        assert client.cookies.get(vpn_miniapp.COOKIE) == cookie
    assert one('SELECT count(*) AS n FROM vpn_miniapp_proofs')['n'] == 1
    client.cookies.clear()
    assert login(client, urlencode(reordered)).status_code == 409
    assert one('SELECT count(*) AS n FROM users')['n'] == 1


def test_old_launch_resumes_only_its_live_session(client, monkeypatch):
    enable(client, monkeypatch)
    now = int(time.time())
    monkeypatch.setattr(time, 'time', lambda: now)
    raw = signed()
    assert login(client, raw).status_code == 200
    cookie = client.cookies.get(vpn_miniapp.COOKIE)
    monkeypatch.setattr(time, 'time', lambda: now+601)
    assert login(client, raw).status_code == 200
    assert client.cookies.get(vpn_miniapp.COOKIE) == cookie
    assert login(client, signed(age=601, query='different')).status_code == 401
    execute('UPDATE sessions SET expires=? WHERE token=?', (now+600, digest(cookie)))
    assert login(client, raw).status_code == 409


def test_other_account_cookie_cannot_resume_old_launch(client, monkeypatch):
    enable(client, monkeypatch)
    first = signed()
    assert login(client, first).status_code == 200
    old_cookie = client.cookies.get(vpn_miniapp.COOKIE)
    second = signed(tg_id=7654321, query='different')
    assert login(client, second).status_code == 200
    assert vpn_user(client)['telegram_id'] == 7654321
    assert login(client, first).status_code == 409
    assert one('SELECT token FROM sessions WHERE token=?', (digest(old_cookie),)) is None


def test_logout_revokes_only_miniapp_and_keeps_replay_tombstone(client, monkeypatch):
    enable(client, monkeypatch)
    ordinary = signed(tg_id=3333, token=c.BOT_TOKEN)
    assert client.post('/api/auth/telegram', json={'init_data': ordinary}).status_code == 200
    shop_cookie = client.cookies.get('session')
    raw = signed()
    assert login(client, raw).status_code == 200
    assert client.cookies.get('session') == shop_cookie
    assert client.get('/api/me').json()['telegram_id'] == 3333
    assert vpn_user(client)['telegram_id'] == 1234567
    assert client.post('/api/auth/vpn-miniapp/logout', json={}).status_code == 200
    assert client.cookies.get(vpn_miniapp.COOKIE) is None
    assert client.get('/api/me').json()['telegram_id'] == 3333
    assert one('SELECT count(*) AS n FROM vpn_miniapp_proofs')['n'] == 1
    assert login(client, raw).status_code == 409
    assert login(client, signed(query='fresh-launch')).status_code == 200


def test_all_account_views_require_miniapp_scope_and_preserve_ownership(client, monkeypatch):
    enable(client, monkeypatch)
    ordinary = signed(tg_id=3333, token=c.BOT_TOKEN)
    assert client.post('/api/auth/telegram', json={'init_data': ordinary}).status_code == 200
    for path in ('me', 'catalog', 'profile', 'notifications', 'leaders'):
        assert client.get('/api/vpn-miniapp/'+path).status_code == 401
    assert login(client, signed()).status_code == 200
    uid = vpn_user(client)['id']
    execute("INSERT INTO subscriptions(id,user_id,protocol,expires,state,secret) VALUES (?,?,'wg',?,'active',?)",
            ('private-subscription', uid, int(time.time())+86400, c.encrypt('private-config')))
    assert login(client, signed(tg_id=7654321, query='other-user')).status_code == 200
    assert client.get('/api/vpn-miniapp/me').json()['subscriptions'] == []
    for suffix in ('config', 'download', 'qr', 'flow'):
        assert client.get('/api/vpn-miniapp/subscriptions/private-subscription/'+suffix).status_code == 404


def test_credentials_and_cookie_names_cannot_cross_scopes(client, monkeypatch):
    enable(client, monkeypatch)
    raw = signed()
    assert client.post('/api/auth/telegram', json={'init_data': raw}).status_code == 401
    assert login(client, signed(token=c.BOT_TOKEN)).status_code == 401
    assert login(client, raw).status_code == 200
    vpn_cookie = client.cookies.get(vpn_miniapp.COOKIE)
    client.cookies.clear()
    client.cookies.set('session', vpn_cookie)
    assert client.get('/api/me').status_code == 401
    client.cookies.clear()
    assert client.post('/api/auth/telegram', json={'init_data': signed(tg_id=3333, token=c.BOT_TOKEN)}).status_code == 200
    shop_cookie = client.cookies.get('session')
    with db() as conn:
        assert session_user(conn, shop_cookie, vpn_scope=True) is None
        assert session_user(conn, vpn_cookie) is None
    request = Request({'type': 'http', 'headers': [(b'cookie', ('vpn_session='+shop_cookie).encode())]})
    with pytest.raises(HTTPException) as error:
        vpn_miniapp.current_user(request)
    assert error.value.status_code == 401


@pytest.mark.parametrize('user', [None, [], 'string', {'id': True}, {'id': 0}, {'id': -1},
                                   {'id': 2**52}, {'id': '123'}, {'id': 1.5}, {}])
def test_malformed_telegram_users_rejected(client, monkeypatch, user):
    enable(client, monkeypatch)
    raw = signed(user=user) if user is not None else signed(extra={'user': 'null'})
    assert login(client, raw).status_code == 401
    assert one('SELECT count(*) AS n FROM users')['n'] == 0


def test_tampered_duplicate_future_stale_and_wrong_bot_rejected(client, monkeypatch):
    enable(client, monkeypatch)
    now = int(time.time())
    monkeypatch.setattr(time, 'time', lambda: now)
    raw = signed()
    invalid = (signed(age=301), signed(age=-31), raw.replace('1234567', '7654321'),
               raw+'&auth_date='+str(now), raw+'&%75ser=%7B%22id%22%3A1%7D',
               signed(token='111111:wrong-token'), signed(extra={'auth_date': ' 1'}),
               raw+'x', '%FF=bad&hash=not-a-hash')
    for data in invalid:
        assert login(client, data).status_code == 401
    assert one('SELECT count(*) AS n FROM users')['n'] == 0
    assert login(client, raw).status_code == 200
    assert vpn_user(client)['telegram_id'] == 1234567


def test_expired_proof_cleanup_cannot_turn_vpn_token_into_shop_session(client, monkeypatch):
    enable(client, monkeypatch)
    assert login(client, signed()).status_code == 200
    raw_cookie = client.cookies.get(vpn_miniapp.COOKIE)
    execute('UPDATE vpn_miniapp_proofs SET expires=0')
    assert login(client, signed(query='new-launch')).status_code == 200
    with db() as conn:
        assert session_user(conn, raw_cookie) is None
    assert one('SELECT token FROM sessions WHERE token=?', (digest(raw_cookie),)) is None


def test_mounted_shop_path_keeps_dedicated_cookie_and_assets(client, monkeypatch):
    from app.main import create_app
    enable(client, monkeypatch)
    monkeypatch.setattr(c, 'PUBLIC_URL', 'https://testserver/shop')
    monkeypatch.setattr(c, 'BASE_PATH', '/shop')
    monkeypatch.setattr(c, 'COOKIE_PATH', '/shop/')
    with TestClient(create_app('/shop'), base_url='https://testserver') as mounted:
        page = mounted.get('/shop/vpn')
        assert page.status_code == 200
        assert '/shop/static/vpn-miniapp.js' in page.text
        assert '__BASE_PATH__' not in page.text
        reply = mounted.post('/shop/api/auth/vpn-miniapp', json={'init_data': signed()})
        assert reply.status_code == 200
        assert 'Path=/shop/' in reply.headers['set-cookie']
        assert mounted.get('/shop/api/vpn-miniapp/me').json()['telegram_id'] == 1234567
        assert mounted.get('/shop/api/me').status_code == 401
        assert mounted.post('/shop/api/auth/vpn-miniapp/logout').status_code == 200
        assert mounted.get('/shop/api/vpn-miniapp/me').status_code == 401


def test_pending_invitation_defers_gift_without_implicitly_binding(client, monkeypatch):
    enable(client, monkeypatch)
    grants = []
    monkeypatch.setattr(flow_auto_provision, 'after_login', lambda uid: grants.append(uid))
    raw = signed(extra={'start_param': 'vpnref_'+'a'*24})
    reply = client.post('/api/auth/vpn-miniapp', json={'init_data': raw, 'defer_access': True})
    assert reply.status_code == 200
    assert grants == []
    assert one('SELECT count(*) AS n FROM referral_bindings')['n'] == 0
    # Reloading the consumed launch does not accidentally issue the deferred gift.
    assert login(client, raw).status_code == 200
    assert grants == []
    assert login(client, signed(tg_id=7654321, query='ordinary-new-launch')).status_code == 200
    assert grants == [vpn_user(client)['id']]
    for non_boolean in ('false', 0, 1):
        assert client.post('/api/auth/vpn-miniapp', json={
            'init_data': signed(query='invalid'), 'defer_access': non_boolean}).status_code == 422
