"""Account/privacy boundaries for the dedicated VPN Mini App."""
import asyncio
import hashlib
import hmac
import json
import time
from datetime import datetime, timezone
from urllib.parse import urlencode

from app import config as c, flow_auto_provision, vpn_portal
from app.db import db, execute, one
from test_shop import client

TOKEN = '987654:dedicated-vpn-test-token'


def enter(client, monkeypatch, telegram_id=1001, query='one', **profile):
    monkeypatch.setenv('VPN_MINIAPP_ENABLED', 'true')
    monkeypatch.setenv('VPN_MINIAPP_BOT_TOKEN', TOKEN)
    monkeypatch.setenv('VPN_MINIAPP_BOT_USERNAME', 'pushok_vpn_test_bot')
    monkeypatch.setattr(c, 'PUBLIC_URL', 'https://testserver')
    monkeypatch.setattr(c, 'SECURE_COOKIE', True)
    monkeypatch.setattr(flow_auto_provision, 'after_login', lambda user_id: None)
    client.base_url = 'https://testserver'
    data = {'auth_date': str(int(time.time())), 'query_id': query,
            'user': json.dumps({'id': telegram_id, 'first_name': 'Анна', **profile})}
    check = '\n'.join(f'{k}={v}' for k, v in sorted(data.items()))
    key = hmac.digest(b'WebAppData', TOKEN.encode(), 'sha256')
    data['hash'] = hmac.digest(key, check.encode(), 'sha256').hex()
    response = client.post('/api/auth/vpn-miniapp', json={'init_data': urlencode(data)})
    assert response.status_code == 200, response.text
    return one('SELECT * FROM users WHERE telegram_id=?', (telegram_id,))


def test_profile_requires_dedicated_session_and_never_accepts_verification_claim(client, monkeypatch):
    user = enter(client, monkeypatch, last_name='Иванова', username='anna_test',
                 photo_url='https://t.me/i/userpic/320/avatar.jpg', is_verified=True)
    profile = client.get('/api/vpn-miniapp/profile').json()
    assert profile['display_name'] == 'Анна Иванова'
    assert profile['registered_at'] == user['created']
    assert profile['photo_url'] == 'https://t.me/i/userpic/320/avatar.jpg'
    assert profile['phone_verified'] is False
    assert profile['allow_public'] is False
    assert not {'password', 'email', 'phone_number'} & profile.keys()
    assert client.patch('/api/vpn-miniapp/profile', json={'phone_verified': True}).status_code == 422
    assert client.patch('/api/vpn-miniapp/profile', json={'allow_public': 'true'}).status_code == 422
    assert client.patch('/api/vpn-miniapp/profile', json={'display_name': ' \u202e '}).status_code == 422
    changed = client.patch('/api/vpn-miniapp/profile', json={'display_name': 'Моё имя', 'allow_public': True})
    assert changed.status_code == 200
    enter(client, monkeypatch, query='two', first_name='Другое имя', photo_url='https://evil.test/avatar')
    profile = client.get('/api/vpn-miniapp/profile').json()
    assert profile['id'] == user['id']
    assert profile['display_name'] == 'Моё имя' and profile['allow_public'] is True
    assert profile['photo_url'] == ''
    client.cookies.clear()
    assert client.get('/api/vpn-miniapp/profile').status_code == 401


def test_contact_requires_current_intent_owner_and_bot_message_date(client, monkeypatch):
    user = enter(client, monkeypatch)
    now = int(time.time())
    own_contact = {'user_id': 1001, 'phone_number': '+79991234567'}
    assert not vpn_portal.verify_contact(1001, own_contact, message_date=now)
    request = client.post('/api/vpn-miniapp/profile/verification/request', json={})
    assert request.status_code == 200
    assert request.json()['expires'] > now
    assert not vpn_portal.verify_contact(1001, {**own_contact, 'user_id': 1002}, message_date=now)
    assert not vpn_portal.verify_contact(1001, own_contact, message_date=now - 600)
    assert not vpn_portal.verify_contact(1001, own_contact, message_date=now + 600)
    assert not vpn_portal.verify_contact(1001, {**own_contact, 'phone_number': 'not-a-phone'}, message_date=now)
    assert not vpn_portal.verify_contact(1001, {**own_contact, 'user_id': True}, message_date=now)
    assert vpn_portal.verify_contact(1001, own_contact, message_date=int(time.time()))
    assert not vpn_portal.verify_contact(1001, own_contact, message_date=int(time.time()))
    profile = client.get('/api/vpn-miniapp/profile').json()
    assert profile['phone_verified'] is True and profile['verification_expires'] is None
    assert '+79991234567' not in json.dumps(profile)
    stored = one('SELECT * FROM vpn_miniapp_profiles WHERE user_id=?', (user['id'],))
    assert '+79991234567' not in json.dumps(stored)


def test_expired_verification_intent_cannot_be_replayed(client, monkeypatch):
    user = enter(client, monkeypatch)
    now = int(time.time())
    client.post('/api/vpn-miniapp/profile/verification/request', json={})
    execute('UPDATE vpn_miniapp_profiles SET verification_requested_at=?,verification_expires=? WHERE user_id=?',
            (now - 600, now - 300, user['id']))
    assert not vpn_portal.verify_contact(1001, {'user_id': 1001, 'phone_number': '79991234567'}, message_date=now - 400)
    assert client.get('/api/vpn-miniapp/profile').json()['phone_verified'] is False


def test_safe_avatar_origins_and_profile_controls():
    valid = 'https://t.me/i/userpic/320/abc.jpg'
    assert vpn_portal.safe_photo_url(valid) == valid
    for value in ('javascript:alert(1)', 'https://t.me.evil.test/i/userpic/x',
                  'https://t.me@evil.test/i/userpic/x', 'https://t.me/i/userpic/x#fragment',
                  'http://t.me/i/userpic/x', 'https://t.me:444/i/userpic/x',
                  'https://t.me/path', 'https://evil.test/avatar', 12):
        assert vpn_portal.safe_photo_url(value) == ''
    assert vpn_portal.clean_name('Анна\u202e  Иванова\x00') == 'Анна Иванова'


def add_user(conn, telegram_id, name, public=False):
    cur = conn.execute('INSERT INTO users(telegram_id,created) VALUES (?,?)', (telegram_id, 1))
    uid = cur.lastrowid
    vpn_portal.sync_telegram_profile(conn, uid, {'id': telegram_id, 'first_name': name})
    conn.execute('UPDATE vpn_miniapp_profiles SET allow_public=? WHERE user_id=?', (int(public), uid))
    return uid


def bind_invite(conn, inviter_id, telegram_id, created):
    invitee = add_user(conn, telegram_id, 'Приглашённый')
    conn.execute('INSERT INTO referral_bindings VALUES (?,?,?,?,?,?,?)',
                 (invitee, inviter_id, 7, 199, 150, 1, created))


def test_leaders_use_current_moscow_month_real_counts_and_opt_in(client, monkeypatch):
    user = enter(client, monkeypatch)
    month, start, end = vpn_portal.month_window()
    with db() as conn:
        public_id = add_user(conn, 1002, 'Открытый профиль', public=True)
        private_id = add_user(conn, 1003, 'Закрытый профиль')
        bind_invite(conn, user['id'], 2001, start + 1)
        bind_invite(conn, public_id, 2002, start + 2)
        bind_invite(conn, public_id, 2003, start + 3)
        bind_invite(conn, private_id, 2004, start + 4)
        bind_invite(conn, public_id, 2005, start - 1)
        bind_invite(conn, public_id, 2006, end)
    result = client.get('/api/vpn-miniapp/leaders').json()
    assert result['month'] == month and result['own_count'] == 1
    assert len(result['items']) == 1
    assert result['items'][0]['display_name'] == 'Открытый профиль'
    assert result['items'][0]['invited'] == 2
    assert result['items'][0]['phone_verified'] is False
    assert not {'telegram_id', 'user_id', 'phone', 'email', 'registered_at'} & result['items'][0].keys()
    client.patch('/api/vpn-miniapp/profile', json={'allow_public': True})
    result = client.get('/api/vpn-miniapp/leaders').json()
    assert [item['invited'] for item in result['items']] == [2, 1]
    assert [item['rank'] for item in result['items']] == [1, 2]
    client.patch('/api/vpn-miniapp/profile', json={'allow_public': False})
    assert len(client.get('/api/vpn-miniapp/leaders').json()['items']) == 1


def test_month_boundaries_are_moscow_not_host_timezone():
    nov30 = datetime(2026, 11, 30, 21, 0, tzinfo=timezone.utc).timestamp()
    month, start, end = vpn_portal.month_window(nov30)
    assert month == '2026-12' and start == nov30
    assert end == datetime(2026, 12, 31, 21, 0, tzinfo=timezone.utc).timestamp()
    assert vpn_portal.month_window(nov30 - 1)[0] == '2026-11'


def test_referrals_keep_policy_and_point_to_separate_sales_bot(client, monkeypatch):
    user = enter(client, monkeypatch)
    execute('UPDATE referral_policy SET enabled=1,days=9 WHERE id=1')
    execute("INSERT INTO subscriptions(id,user_id,protocol,expires,state,access_source) VALUES ('paid-sub',?,'wg',?,'active','purchase')",
            (user['id'], int(time.time()) + 86400))
    response = client.post('/api/vpn-miniapp/referrals/code', json={})
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['policy']['days'] == 9
    assert data['url'] == 'https://t.me/pushok_vpn_test_bot?start=vpnref_' + data['code']
    assert data['can_share'] is True
    assert client.get('/api/vpn-miniapp/referrals').json()['code'] == data['code']
    execute('UPDATE referral_policy SET enabled=0 WHERE id=1')
    assert client.get('/api/vpn-miniapp/referrals').json()['can_share'] is False
    assert client.post('/api/vpn-miniapp/referrals/code', json={}).status_code == 409


def test_notifications_are_account_scoped_and_new_states_become_unread(client, monkeypatch):
    user = enter(client, monkeypatch)
    with db() as conn:
        other = add_user(conn, 1002, 'Другой пользователь')
        for uid, oid in ((user['id'], 'my-order'), (other, 'other-order')):
            conn.execute("""INSERT INTO orders(id,user_id,protocol,plan,plan_name,days,amount,status,created,payment_url,error)
                VALUES (?,?,'wg','month','На месяц',30,150,'pending',?,'https://secret.invalid/payment','private provider error')""",
                (oid, uid, int(time.time())))
    first = client.get('/api/vpn-miniapp/notifications').json()
    assert first['unread'] == 1 and len(first['items']) == 1
    notice_id = first['items'][0]['id']
    assert first['items'][0]['title'] == 'Ожидает оплаты'
    assert first['items'][0]['created'] is None
    assert first['items'][0]['order_created'] == one("SELECT created FROM orders WHERE id='my-order'")['created']
    assert 'secret.invalid' not in json.dumps(first) and 'private provider' not in json.dumps(first)
    other_id = hashlib.sha256(b'order:other-order:pending:waiting_payment').hexdigest()
    assert client.post('/api/vpn-miniapp/notifications/read', json={'ids': [other_id]}).status_code == 404
    assert client.post('/api/vpn-miniapp/notifications/read', json={'ids': [notice_id]}).status_code == 200
    assert client.get('/api/vpn-miniapp/notifications').json()['unread'] == 0
    execute("UPDATE orders SET status='paid' WHERE id='my-order'")
    second = client.get('/api/vpn-miniapp/notifications').json()
    assert second['unread'] == 1 and second['items'][0]['id'] != notice_id
    assert second['items'][0]['title'] == 'Оплачено · готовим VPN'
    assert second['items'][0]['created'] is None
    assert client.post('/api/vpn-miniapp/notifications/read', json={'ids': ['invalid']}).status_code == 422


def test_visibility_policy_permissions_and_pending_verification(client, monkeypatch):
    from test_staff_roles import bootstrap, add_role, login as staff_login
    user = enter(client, monkeypatch)
    route = '/api/vpn-miniapp/management/settings'
    initial = {'version': 1, 'verification_enabled': True, 'connection_details_enabled': False,
               'qr_enabled': False}
    admin_route = '/api/admin/vpn-miniapp/settings'
    assert client.put(route, json=initial).status_code == 401
    assert client.get(admin_route).status_code == 401
    bootstrap(client)
    settings = client.get('/api/vpn-miniapp/management').json()['settings']
    assert {key: settings[key] for key in initial} == initial
    assert client.get(admin_route).json() == settings
    add_role(client, 'administrator')
    add_role(client, 'moderator')
    staff_login(client, 'moderator')
    assert client.get('/api/vpn-miniapp/management').json()['settings'] is None
    assert client.put(route, json=initial).status_code == 403
    assert client.get(admin_route).status_code == 403
    assert client.put(admin_route, json=initial).status_code == 403
    staff_login(client, 'administrator')
    assert client.post('/api/vpn-miniapp/profile/verification/request', json={}).status_code == 200
    assert client.put(route, json={**initial, 'qr_enabled': 'true'}).status_code == 422
    changed = client.put(admin_route, json={**initial, 'verification_enabled': False, 'qr_enabled': True})
    assert client.get('/api/vpn-miniapp/management').json()['settings'] == changed.json()
    assert changed.status_code == 200 and changed.json()['version'] == 2
    assert client.put(route, json=initial).status_code == 409
    assert client.post('/api/vpn-miniapp/profile/verification/request', json={}).status_code == 404
    profile = client.get('/api/vpn-miniapp/profile').json()
    assert profile['verification_enabled'] is False and profile['verification_expires'] is None
    assert client.put(route, json={**changed.json(), 'verification_enabled': True}).status_code == 200
    assert not vpn_portal.verify_contact(1001, {'user_id': 1001, 'phone_number': '79991234567'},
                                         message_date=int(time.time()))
    execute('UPDATE vpn_miniapp_profiles SET phone_verified_at=1 WHERE user_id=?', (user['id'],))
    assert client.get('/api/vpn-miniapp/profile').json()['phone_verified'] is True
    assert client.put(route, json={**initial, 'version': 3, 'verification_enabled': False}).status_code == 200
    profile = client.get('/api/vpn-miniapp/profile').json()
    assert profile['phone_verified'] is False and profile['phone_verified_at'] is None
    assert one('SELECT phone_verified_at FROM vpn_miniapp_profiles WHERE user_id=?', (user['id'],))['phone_verified_at'] == 1



def test_vpn_announcement_draft_publication_and_older_settings_clients(client, monkeypatch):
    enter(client, monkeypatch)
    with db() as conn:
        original = vpn_portal.visibility(conn)
    def save(settings):
        return vpn_portal.update_visibility(vpn_portal.VisibilitySettings(**settings))
    def public():
        return client.get('/api/vpn-miniapp/profile').json()['vpn_announcement_text']
    draft = save({**original, 'vpn_announcement_text': '  Обслуживание VPN  '})
    assert draft['vpn_announcement_text'] == 'Обслуживание VPN'
    assert public() == ''
    published = save({**draft, 'vpn_announcement_enabled': True})
    assert public() == 'Обслуживание VPN'
    older_client = {k: v for k, v in published.items() if not k.startswith('vpn_announcement_')}
    assert save(older_client) == published
    hidden = save({**published, 'vpn_announcement_enabled': False})
    assert public() == '' and hidden['vpn_announcement_text'] == draft['vpn_announcement_text']


def test_avatar_requires_vpn_session_and_uses_current_telegram_account(client, monkeypatch):
    fetched = []

    async def photo(telegram_id):
        fetched.append(telegram_id)
        return b'fixture-webp' if telegram_id == 7103 else None

    monkeypatch.setattr(vpn_portal, '_avatar_cache', vpn_portal.OrderedDict())
    monkeypatch.setattr(vpn_portal, '_telegram_profile_avatar', photo)
    path = '/api/vpn-miniapp/profile/avatar'
    enter(client, monkeypatch, telegram_id=7103)
    response = client.get(path)
    assert response.status_code == 200 and response.content == b'fixture-webp'
    assert response.headers['content-type'] == 'image/webp'
    assert response.headers['cache-control'] == 'no-store'
    assert client.get(path).status_code == 200 and fetched == [7103]
    enter(client, monkeypatch, query='other', telegram_id=7156)
    assert client.get(path).status_code == 404 and fetched == [7103, 7156]
    client.cookies.clear()
    assert client.get(path).status_code == 401
    assert fetched == [7103, 7156]


def test_parallel_avatar_requests_share_one_fetch_after_first_view_closes(monkeypatch):
    monkeypatch.setenv('VPN_MINIAPP_BOT_TOKEN', TOKEN)
    monkeypatch.setattr(vpn_portal, '_avatar_cache', vpn_portal.OrderedDict())
    monkeypatch.setattr(vpn_portal, '_avatar_pending', {})

    async def scenario():
        started = asyncio.Event()
        finish = asyncio.Event()
        fetched = []

        async def photo(telegram_id):
            fetched.append(telegram_id)
            started.set()
            await finish.wait()
            return b'fixture-webp'

        monkeypatch.setattr(vpn_portal, '_telegram_profile_avatar', photo)
        user = {'telegram_id': 7103}
        first = asyncio.create_task(vpn_portal.avatar(user))
        await started.wait()
        second = asyncio.create_task(vpn_portal.avatar(user))
        third = asyncio.create_task(vpn_portal.avatar(user))
        await asyncio.sleep(0)
        assert not second.done() and not third.done()
        first.cancel()
        await asyncio.gather(first, return_exceptions=True)
        finish.set()
        for response in await asyncio.gather(second, third):
            assert response.status_code == 200 and response.body == b'fixture-webp'
        assert (await vpn_portal.avatar(user)).body == b'fixture-webp'
        assert fetched == [7103] and not vpn_portal._avatar_pending

    asyncio.run(asyncio.wait_for(scenario(), timeout=3))
