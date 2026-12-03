"""Dedicated invoice issuer, payment truth, permissions and prefix regressions."""
import asyncio
import time

import pytest
from fastapi.testclient import TestClient

from app import config as c, providers, service, vpn_miniapp, vpn_sales
from app.db import execute, one
from app.main import create_app
from test_shop import client
from test_vpn_only_miniapp import enable, login, signed
from test_staff_roles import bootstrap, add_role, login as staff_login


def enter(client, monkeypatch):
    enable(client, monkeypatch)
    assert login(client, signed()).status_code == 200


def choice(client):
    catalog = client.get('/api/vpn-miniapp/catalog').json()
    plan = next(p for p in catalog['plans'] if p['id'] == 'month')
    return {'plan': plan['id'], 'protocol': 'wg', 'accept_terms': True,
            'plan_version': plan['version'], 'quoted_amount': plan['price'],
            'quote_currency': catalog['currency'], 'payment_policy_version': catalog['payment_policy_version']}


@pytest.mark.parametrize(
    'web_mode, inherited_mode, keys_ready, web_enabled, review, expected', [
        ('inherit', 'manual', False, True, False, 'pending'),
        ('manual', 'manual', True, True, False, 'pending'),
        ('platega', 'manual', False, True, False, 'pending'),
        ('inherit', 'platega', True, True, False, 'configured'),
        ('platega', 'manual', True, False, False, 'paused'),
        ('platega', 'manual', True, True, True, 'paused'),
    ],
)
def test_miniapp_shows_web_provider_separately_from_telegram_checkout(
        client, monkeypatch, web_mode, inherited_mode, keys_ready, web_enabled, review, expected):
    enter(client, monkeypatch)
    monkeypatch.setattr(c, 'PAYMENT_MODE', inherited_mode)
    monkeypatch.setattr('app.platega.configured', lambda: keys_ready)
    monkeypatch.setenv('BANK_REVIEW_MODE', 'true' if review else 'false')
    execute("INSERT OR REPLACE INTO shop_payment_policy "
            "(id,web_mode,web_enabled,stars_enabled,manual_text,version,updated) "
            "VALUES (1,?,?,1,'',1,0)", (web_mode, int(web_enabled)))

    response = client.get('/api/vpn-miniapp/catalog')
    assert response.status_code == 200
    catalog = response.json()
    assert catalog['web_platega_status'] == expected
    assert (catalog['payment_mode'], catalog['currency'], catalog['payment_available']) == ('stars', 'XTR', True)


def test_checkout_uses_dedicated_invoice_and_server_verified_receipt(client, monkeypatch):
    enter(client, monkeypatch)
    calls = []
    async def invoice(order):
        calls.append(dict(order))
        return 'https://t.me/$vpn-invoice'
    monkeypatch.setattr(vpn_sales, 'invoice', invoice)
    data = choice(client)
    first = client.post('/api/vpn-miniapp/orders', json=data)
    assert first.status_code == 200, first.text
    order = first.json()
    assert order['status'] == 'pending' and order['currency'] == 'XTR'
    assert client.post('/api/vpn-miniapp/orders', json=data).json()['id'] == order['id']
    assert len(calls) == 1
    assert vpn_sales.owns_invoice(order['id'])
    payment = {'invoice_payload': 'vpn:' + order['id'], 'currency': 'XTR',
               'total_amount': order['amount'], 'telegram_payment_charge_id': 'fixture-charge'}
    for wrong in ({**payment, 'total_amount': 1}, {**payment, 'currency': 'RUB'}):
        with pytest.raises(RuntimeError):
            vpn_sales.record_payment(1234567, wrong)
    with pytest.raises(RuntimeError):
        vpn_sales.record_payment(2345678, payment)
    with pytest.raises(ValueError):
        vpn_sales.record_payment(1234567, {**payment, 'invoice_payload': order['id']})
    assert one('SELECT status FROM orders')['status'] == 'pending'
    # A browser callback cannot mark a purchase paid.
    assert client.post('/api/vpn-miniapp/orders/' + order['id'], json={'status': 'paid'}).status_code == 405
    vpn_sales.record_payment(1234567, payment)
    vpn_sales.record_payment(1234567, payment)
    assert one('SELECT status FROM orders')['status'] == 'paid'
    async def provision(sub):
        return 'fixture-wireguard-config'
    monkeypatch.setattr(providers, 'provision', provision)
    asyncio.run(service.fulfill(order['id']))
    subscription = one('SELECT * FROM subscriptions')
    assert subscription['state'] == 'active'
    sid = subscription['id']
    for action in ('config', 'download', 'qr'):
        assert client.get(f'/api/vpn-miniapp/subscriptions/{sid}/{action}').status_code == 404
    bootstrap(client)
    settings = client.get('/api/vpn-miniapp/management').json()['settings']
    route = '/api/vpn-miniapp/management/settings'
    settings = client.put(route, json={**settings, 'qr_enabled': True}).json()
    assert client.get(f'/api/vpn-miniapp/subscriptions/{sid}/qr').headers['content-type'] == 'image/png'
    for action in ('config', 'download'):
        assert client.get(f'/api/vpn-miniapp/subscriptions/{sid}/{action}').status_code == 404
    assert client.get('/api/vpn-miniapp/subscriptions/not-owned/qr').status_code == 404
    settings = client.put(route, json={**settings, 'qr_enabled': False, 'connection_details_enabled': True}).json()
    assert client.get(f'/api/vpn-miniapp/subscriptions/{sid}/qr').status_code == 404
    assert client.get(f'/api/vpn-miniapp/subscriptions/{sid}/download').text == 'fixture-wireguard-config'
    assert client.put(route, json={**settings, 'qr_enabled': True}).status_code == 200
    assert client.get('/api/vpn-miniapp/subscriptions/' + sid + '/config').json()['config'] == 'fixture-wireguard-config'
    assert client.get('/api/vpn-miniapp/subscriptions/' + sid + '/download').text == 'fixture-wireguard-config'
    assert client.get('/api/vpn-miniapp/subscriptions/' + sid + '/qr').headers['content-type'] == 'image/png'
    # The entitlement belongs to the same Telegram account used by Flow.
    assert subscription['user_id'] == one('SELECT id FROM users WHERE telegram_id=1234567')['id']
    assert client.get('/api/vpn-miniapp/me').json()['orders'][0]['status'] == 'active'
    assert client.get('/api/vpn-miniapp/subscriptions/not-owned/config').status_code == 404


def test_price_terms_policy_and_invoice_failure_retry(client, monkeypatch):
    enter(client, monkeypatch)
    data = choice(client)
    assert client.post('/api/vpn-miniapp/orders', json={**data, 'accept_terms': False}).status_code == 422
    assert client.post('/api/vpn-miniapp/orders', json={**data, 'quoted_amount': 1}).status_code == 409
    assert client.post('/api/vpn-miniapp/orders', json={**data, 'plan_version': 100}).status_code == 409
    assert client.post('/api/vpn-miniapp/orders', json={**data, 'quote_currency': 'RUB'}).status_code == 409
    async def fails(order):
        raise TimeoutError('fixture')
    monkeypatch.setattr(vpn_sales, 'invoice', fails)
    assert client.post('/api/vpn-miniapp/orders', json=data).status_code == 502
    oid = one('SELECT id FROM orders')['id']
    assert one('SELECT count(*) AS n FROM orders')['n'] == 1
    async def succeeds(order):
        return 'https://t.me/$retry-invoice'
    monkeypatch.setattr(vpn_sales, 'invoice', succeeds)
    result = client.post('/api/vpn-miniapp/orders', json=data)
    assert result.status_code == 200 and result.json()['id'] == oid
    assert one('SELECT count(*) AS n FROM orders')['n'] == 1


def test_shop_and_vpn_pending_orders_have_separate_invoice_issuers(client, monkeypatch):
    enter(client, monkeypatch)
    async def vpn_invoice(order):
        return 'https://t.me/$vpn'
    async def shop_invoice(order):
        return 'https://t.me/$shop'
    monkeypatch.setattr(vpn_sales, 'invoice', vpn_invoice)
    monkeypatch.setattr(providers, 'stars_invoice', shop_invoice)
    data = choice(client)
    first = client.post('/api/vpn-miniapp/orders', json=data).json()
    assert client.post('/api/auth/telegram', json={'init_data': signed(token=c.BOT_TOKEN)}).status_code == 200
    second = client.post('/api/orders', json=data).json()
    assert second['id'] != first['id']
    assert second['payment_url'] == 'https://t.me/$shop'
    history = client.get('/api/vpn-miniapp/me').json()['orders']
    assert next(row for row in history if row['id'] == second['id'])['payment_url'] is None
    assert client.post('/api/vpn-miniapp/orders', json=data).json()['id'] == first['id']
    assert client.post('/api/orders', json=data).json()['id'] == second['id']


def test_new_dedicated_bot_does_not_reuse_previous_issuers_pending_order(client, monkeypatch):
    enter(client, monkeypatch)
    calls = []
    async def invoice(order):
        calls.append((vpn_sales.bot_id(), order['id']))
        return 'https://t.me/$invoice-' + vpn_sales.bot_id()
    monkeypatch.setattr(vpn_sales, 'invoice', invoice)
    data = choice(client)
    old = client.post('/api/vpn-miniapp/orders', json=data)
    assert old.status_code == 200, old.text
    old = old.json()
    old_issuer = vpn_sales.bot_id()
    # Configuration may move the separate sales entry to another bot. Account
    # history remains, but that bot cannot collect a previous issuer's invoice.
    monkeypatch.setenv('VPN_MINIAPP_BOT_TOKEN', '246810:replacement-dedicated-token')
    monkeypatch.setenv('VPN_MINIAPP_BOT_USERNAME', 'replacement_vpn_test_bot')
    replacement = client.post('/api/vpn-miniapp/orders', json=data)
    assert replacement.status_code == 200, replacement.text
    replacement = replacement.json()
    assert replacement['id'] != old['id']
    assert replacement['payment_url'] == 'https://t.me/$invoice-246810'
    assert client.post('/api/vpn-miniapp/orders', json=data).json()['id'] == replacement['id']
    assert calls == [(old_issuer, old['id']), ('246810', replacement['id'])]
    assert one('SELECT bot_id FROM vpn_miniapp_orders WHERE order_id=?', (old['id'],))['bot_id'] == old_issuer
    assert one('SELECT status FROM orders WHERE id=?', (old['id'],))['status'] == 'pending'
    assert client.get('/api/vpn-miniapp/orders/' + old['id']).json()['payment_url'] is None
    assert vpn_sales.normalize_payment({'invoice_payload': 'vpn:' + old['id']}) is None


def test_bot_precheckout_contact_and_wrong_issuer(client, monkeypatch):
    enter(client, monkeypatch)
    async def invoice(order):
        return 'https://t.me/$vpn'
    sent = []
    async def call(method, payload, **kwargs):
        sent.append((method, payload))
        return True
    monkeypatch.setattr(vpn_sales, 'invoice', invoice)
    monkeypatch.setattr(vpn_sales, 'call', call)
    order = client.post('/api/vpn-miniapp/orders', json=choice(client)).json()
    query = {'id': 'q1', 'invoice_payload': 'vpn:' + order['id'],
             'from': {'id': 1234567}, 'currency': 'XTR', 'total_amount': order['amount']}
    asyncio.run(vpn_sales.pre_checkout({**query, 'invoice_payload': order['id']}, None))
    assert sent[-1][1]['ok'] is False
    asyncio.run(vpn_sales.pre_checkout(query, None))
    assert sent[-1][1]['ok'] is True
    assert one('SELECT status FROM orders')['status'] == 'checkout'
    assert client.post('/api/vpn-miniapp/profile/verification/request', json={}).status_code == 200
    message = {'from': {'id': 1234567}, 'chat': {'id': 1234567, 'type': 'private'},
               'date': int(time.time()), 'contact': {'user_id': 1234567, 'phone_number': '+79991234567'}}
    for bad in ({**message, 'forward_origin': {'type': 'user'}},
                {**message, 'chat': {'id': 5, 'type': 'private'}},
                {**message, 'chat': {'id': 1234567, 'type': 'group'}}):
        asyncio.run(vpn_sales.process_message(bad, None))
    assert client.get('/api/vpn-miniapp/profile').json()['phone_verified'] is False
    asyncio.run(vpn_sales.process_message(message, None))
    assert client.get('/api/vpn-miniapp/profile').json()['phone_verified'] is True
    assert len(vpn_sales.keyboard('a' * 24)['inline_keyboard']) == 2
    assert vpn_sales.keyboard('a' * 24)['inline_keyboard'][0][0]['web_app']['url'].endswith('?ref=' + 'a' * 24)


def test_real_bot_identity_guard_does_not_modify_webhooks(client, monkeypatch):
    enter(client, monkeypatch)
    called = []
    async def call(method, payload, **kwargs):
        called.append(method)
        return {'id': 123456, 'username': 'pushok_app'} if method == 'getMe' else {'url': ''}
    monkeypatch.setattr(vpn_sales, 'call', call)
    with pytest.raises(service.BotOwnershipError):
        asyncio.run(vpn_sales.verify_bot())
    assert called == ['getMe']
    async def webhook(method, payload, **kwargs):
        return {'id': 123456, 'username': vpn_miniapp.bot_username()} if method == 'getMe' else {'url': 'https://owner.example/hook'}
    monkeypatch.setattr(vpn_sales, 'call', webhook)
    with pytest.raises(service.BotOwnershipError):
        asyncio.run(vpn_sales.verify_bot())


def test_management_uses_existing_live_roles_and_version_conflicts(client, monkeypatch):
    enter(client, monkeypatch)
    assert client.get('/api/vpn-miniapp/management').status_code == 401
    bootstrap(client)
    management = client.get('/api/vpn-miniapp/management').json()
    assert management['actor']['role_label'] == 'Разработчик'
    assert management['can_edit_plans'] and management['summary']['users'] == 1
    plan = next(p for p in management['plans'] if p['id'] == 'month')
    fields = ('name','days','price','stars','enabled','version','device_limit','free_activation_limit',
              'free_traffic_gb','free_auto_renew','free_max_renewals')
    patch = {key: plan[key] for key in fields}
    patch['name'] = 'Новый месяц'
    result = client.put('/api/vpn-miniapp/management/plans/month', json=patch)
    assert result.status_code == 200, result.text
    assert client.put('/api/vpn-miniapp/management/plans/month', json=patch).status_code == 409
    add_role(client, 'moderator')
    staff_login(client, 'moderator')
    limited = client.get('/api/vpn-miniapp/management').json()
    assert limited['summary'] is None and limited['plans'] == [] and not limited['can_edit_plans']
    assert client.put('/api/vpn-miniapp/management/plans/month', json=patch).status_code == 403
    assert one("SELECT count(*) AS n FROM admin_audit WHERE resource LIKE '/api/vpn-miniapp/management%'")['n'] > 0


def test_mounted_basepath_and_public_documents(client, monkeypatch):
    enable(client, monkeypatch)
    monkeypatch.setattr(c, 'BASE_PATH', '/shop')
    monkeypatch.setattr(c, 'COOKIE_PATH', '/shop/')
    monkeypatch.setattr(c, 'PUBLIC_URL', 'https://testserver/shop')
    mounted = TestClient(create_app('/shop'), base_url='https://testserver')
    page = mounted.get('/shop/vpn')
    assert page.status_code == 200
    assert '__BASE_PATH__' not in page.text
    assert '/shop/static/vpn-miniapp.js' in page.text
    assert mounted.post('/shop/api/auth/vpn-miniapp', json={'init_data': signed()}).status_code == 200
    assert mounted.get('/shop/api/vpn-miniapp/me').status_code == 200
    for document in ('terms', 'privacy', 'support'):
        reply = mounted.get('/shop/vpn/legal/' + document)
        assert reply.status_code == 200 and '/shop/vpn' in reply.text
        assert reply.headers['cache-control'] == 'no-store'
    assert mounted.get('/shop/api/vpn-miniapp/config').json()['bot_url'].startswith('https://t.me/')
