import hashlib
import hmac
import json
import time
from urllib.parse import urlencode

from app import config as c, flow_auto_provision, vpn_miniapp
from app.db import one, execute
from test_shop import client

def enable(client, monkeypatch):
    monkeypatch.setenv('VPN_MINIAPP_ENABLED', 'true')
    monkeypatch.setattr(c, 'SECURE_COOKIE', True)
    monkeypatch.setattr(c, 'PUBLIC_URL', 'https://testserver')
    monkeypatch.setattr(c, 'BOT_TOKEN', '123456:independent-test-token')
    monkeypatch.setattr(c, 'BOT_USERNAME', 'pushok_flow_test_bot')
    monkeypatch.setattr(flow_auto_provision, 'after_login', lambda uid: None)
    client.base_url = 'https://testserver'

def signed(tg_id=1234567, age=0, query='one'):
    data = {'auth_date': str(int(time.time())-age),
            'query_id': query, 'user': json.dumps({'id':tg_id,'first_name':'Test'})}
    check = '\n'.join(f'{k}={v}' for k,v in sorted(data.items()))
    key = hmac.digest(b'WebAppData', c.BOT_TOKEN.encode(), 'sha256')
    data['hash'] = hmac.digest(key, check.encode(), 'sha256').hex()
    return urlencode(data)

def test_disabled_and_reserved_bots(client, monkeypatch):
    monkeypatch.delenv('VPN_MINIAPP_ENABLED', raising=False)
    assert client.get('/vpn').status_code == 404
    enable(client, monkeypatch)
    for name in ('pushok_app', 'MTPROXY_PUSHOK_BOT'):
        monkeypatch.setattr(c,'BOT_USERNAME',name)
        assert client.get('/vpn').status_code == 404

def test_separate_page_and_normal_shop(client, monkeypatch):
    enable(client,monkeypatch)
    page = client.get('/vpn')
    assert page.status_code == 200
    assert 'data-vpn-miniapp="true"' in page.text
    assert 'id="ads-dialog"' not in page.text and 'id="ads-open"' not in page.text
    assert '/legal/privacy' in page.text and '/legal/terms' in page.text
    assert 'id="ads-dialog"' in client.get('/').text

def test_register_reuse_reload_and_replay(client, monkeypatch):
    enable(client,monkeypatch)
    execute('INSERT INTO users(telegram_id,created) VALUES (?,?)',(1234567,1))
    uid = one('SELECT id FROM users WHERE telegram_id=?',(1234567,))['id']
    raw = signed()
    payload = {'init_data':raw}
    assert client.post('/api/auth/vpn-miniapp',json=payload).status_code == 200
    assert client.get('/api/me').json()['id'] == uid
    assert one('SELECT count(*) AS n FROM users')['n'] == 1
    cookie = client.cookies.get('session')
    assert client.post('/api/auth/vpn-miniapp',json=payload).status_code == 200
    assert client.cookies.get('session') == cookie
    assert client.get('/api/ads/policy').status_code == 403
    assert client.get('/api/catalog').json()['currency'] == 'XTR'
    client.cookies.clear()
    assert client.post('/api/auth/vpn-miniapp',json=payload).status_code == 409
    assert client.post('/api/auth/vpn-miniapp',json={'init_data':signed(query='two')}).status_code == 200
    assert client.get('/api/me').json()['id'] == uid
    assert client.post('/api/auth/logout',json={}).status_code == 200
    assert client.post('/api/auth/vpn-miniapp',json={'init_data':signed(query='two')}).status_code == 409

def test_reject_tampered_stale_and_register_new(client, monkeypatch):
    enable(client,monkeypatch)
    assert client.post('/api/auth/vpn-miniapp',json={'init_data':signed(age=301)}).status_code == 401
    raw = signed()
    assert client.post('/api/auth/vpn-miniapp',json={'init_data':raw.replace('1234567','7654321')}).status_code == 401
    assert one('SELECT count(*) AS n FROM users')['n'] == 0
    assert client.post('/api/auth/vpn-miniapp',json={'init_data':raw}).status_code == 200
    assert client.get('/api/me').json()['telegram_id'] == 1234567
    assert one('SELECT count(*) AS n FROM users')['n'] == 1

def test_dedicated_bot_menu(client,monkeypatch):
    from app import bot_menu
    enable(client,monkeypatch)
    keyboard = bot_menu.keyboard(1,lambda _: 'https://unexpected.invalid')
    buttons = [b for row in keyboard['inline_keyboard'] for b in row]
    urls = [b['web_app']['url'] for b in buttons if 'web_app' in b]
    assert urls == ['https://testserver/vpn','https://testserver/vpn?view=account']
    assert not any('url' in b for b in buttons)
