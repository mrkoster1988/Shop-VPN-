"""Browser and native grants have separate purposes and consume independent credentials."""
import hmac
from app import config as c
from app.db import one
from test_flow_identity_bridge import _ticket, KEY, ONE
from test_shop import client


def test_mtproxy_web_signin_binds_origin_browser_and_existing_telegram(client, monkeypatch):
    monkeypatch.setenv('FLOW_SHOP_BRIDGE_SECRET', KEY)
    monkeypatch.setenv('FLOW_TRIAL_MTPROXY_ONLY', 'true')
    monkeypatch.setattr(c, 'PUBLIC_URL', 'https://testserver/shop')
    monkeypatch.setattr(c, 'SECURE_COOKIE', True)
    client.base_url = 'https://testserver'
    route = '/api/auth/mtproxy'
    headers = {'Origin': 'https://testserver'}
    assert client.get('/api/catalog').json()['mtproxy_login']
    assert client.post(route+'/start', headers={'Origin':'https://other.example'}).status_code == 403
    assert client.post(route+'/start', headers=headers).status_code == 200
    challenge = client.get(route+'/challenge').json()['challenge']
    browser = hmac.digest(bytes.fromhex(KEY), b'pushok-shop-web-login-v1\0' + challenge.encode(), 'sha256')
    web_ticket = _ticket(sub=ONE, tg=12345, secret=browser.hex())
    assert client.post('/api/flow/bridge/exchange', json={'ticket':web_ticket}).status_code == 401
    assert client.post(route+'/finish', json={'ticket':_ticket()}, headers=headers).status_code == 401
    assert client.post(route+'/start', headers=headers).status_code == 200
    assert client.post(route+'/finish', json={'ticket':web_ticket}, headers=headers).status_code == 401
    challenge = client.get(route+'/challenge').json()['challenge']
    browser = hmac.digest(bytes.fromhex(KEY), b'pushok-shop-web-login-v1\0' + challenge.encode(), 'sha256')
    web_ticket = _ticket(sub=ONE, tg=12345, secret=browser.hex())
    assert client.post(route+'/finish', json={'ticket':web_ticket}, headers=headers).status_code == 200
    assert client.get('/api/me').json()['telegram_id'] == 12345
    assert client.get(route+'/challenge').status_code == 409
    assert client.post(route+'/finish', json={'ticket':web_ticket}, headers=headers).status_code == 409
    assert one('SELECT count(*) AS n FROM users')['n'] == 1
    assert one('SELECT count(*) AS n FROM orders')['n'] == 0


def test_mtproxy_web_login_supports_dedicated_root_domain(client, monkeypatch):
    from app.mtproxy_web_login import enabled
    monkeypatch.setenv('FLOW_SHOP_BRIDGE_SECRET', KEY)
    monkeypatch.setenv('FLOW_TRIAL_MTPROXY_ONLY', 'true')
    monkeypatch.setattr(c, 'PUBLIC_URL', 'https://shop.pushok.shop')
    monkeypatch.setattr(c, 'BASE_PATH', '')
    monkeypatch.setattr(c, 'COOKIE_PATH', '/')
    monkeypatch.setattr(c, 'SECURE_COOKIE', True)
    assert enabled()
    response = client.post('/api/auth/mtproxy/start',
                           headers={'Origin': 'https://shop.pushok.shop'})
    assert response.status_code == 200
    assert 'Path=/' in response.headers['set-cookie']
    assert client.post('/api/auth/mtproxy/start',
                       headers={'Origin': 'https://pushok.shop'}).status_code == 403


def test_shared_account_sbp_on_web_and_stars_in_vpn(client, monkeypatch):
    import asyncio
    import time
    from app import providers, service, vpn_sales
    from app.db import execute
    from test_runtime_settings import save
    from test_sbp_payments import external_payment, notify
    from test_vpn_only_miniapp import enable, login, signed

    enable(client, monkeypatch)
    monkeypatch.setenv('FLOW_TRIAL_MTPROXY_ONLY', 'true')
    monkeypatch.setenv('FLOW_SHOP_BRIDGE_SECRET', KEY)
    monkeypatch.setattr(c, 'PAYMENT_MODE', 'sbp')
    uid = 12345
    assert login(client, signed(uid)).status_code == 200
    vpn_id = client.get('/api/vpn-miniapp/me').json()['id']
    execute("UPDATE plans SET price=210,stars=132 WHERE id='month'")
    route = '/api/auth/mtproxy'
    headers = {'Origin': 'https://testserver'}
    assert client.post(route+'/start', headers=headers).status_code == 200
    challenge = client.get(route+'/challenge').json()['challenge']
    browser_key = hmac.digest(bytes.fromhex(KEY), b'pushok-shop-web-login-v1\0'+challenge.encode(), 'sha256')
    grant = _ticket(sub=ONE, tg=uid, secret=browser_key.hex())
    assert client.post(route+'/finish', json={'ticket':grant}, headers=headers).status_code == 200
    assert client.get('/api/me').json()['id'] == vpn_id
    plan = {'plan':'month','protocol':'wg','plan_version':1}
    telegram = {'X-Shop-Surface':'telegram'}
    for prefix, method, currency, amount, surface in [
        ('/api','sbp','RUB',210,{}),
        ('/api','stars','XTR',132,telegram),
        ('/api/vpn-miniapp','stars','XTR',132,{'X-Shop-Surface':'web'}),
    ]:
        catalog = client.get(prefix+'/catalog', headers=surface).json()
        month = next(p for p in catalog['plans'] if p['id']=='month')
        assert (catalog['payment_mode'],catalog['currency'],month['price']) == (method,currency,amount)
        quote = client.post(prefix+'/quote', json=plan, headers=surface)
        assert quote.status_code == 200, quote.text
        assert (quote.json()['amount'],quote.json()['currency']) == (amount,currency)

    save(client,'sales',web_sales=False)
    assert client.post('/api/quote',json=plan).status_code==409
    assert client.post('/api/vpn-miniapp/quote',json=plan).status_code==200
    save(client,'sales',web_sales=True)

    async def sbp_invoice(order, email):
        assert (order['user_id'], order['method'], order['currency'], order['amount']) == (vpn_id,'sbp','RUB',210)
        return {'id':'fixture-sbp','confirmation':{'confirmation_url':'https://example.test/bank'}}
    async def stars_invoice(order):
        assert (order['user_id'], order['method'], order['currency'], order['amount']) == (vpn_id,'stars','XTR',132)
        return 'https://t.me/$fixture'
    monkeypatch.setattr(providers, 'payment', sbp_invoice)
    monkeypatch.setattr(vpn_sales,'invoice',stars_invoice)
    web_order = dict(plan, quote_currency='RUB',quoted_amount=210,accept_terms=True)
    stars_order = dict(plan, quote_currency='XTR',quoted_amount=132,accept_terms=True)
    assert client.post('/api/orders',json=stars_order).status_code==409
    assert client.post('/api/vpn-miniapp/orders',json=web_order).status_code==409
    rub=client.post('/api/orders',json=web_order)
    assert rub.status_code==200,rub.text
    stars=client.post('/api/vpn-miniapp/orders',json=stars_order)
    assert stars.status_code==200,stars.text
    assert rub.json()['id']!=stars.json()['id']
    assert client.post('/api/orders',json=web_order).json()['id']==rub.json()['id']
    path='/api/orders/'+rub.json()['id']
    assert client.get(path).json()['payment_url']=='https://example.test/bank'
    assert client.get(path,headers=telegram).json()['payment_url'] is None
    assert client.get('/api/vpn-miniapp/orders/'+rub.json()['id']).json()['payment_url'] is None
    assert one('SELECT count(*) AS n FROM users')['n']==1

    # Both channels see the renewal of the same existing WireGuard subscription.
    expires = int(time.time()) + 86400
    execute("""INSERT INTO subscriptions(id,user_id,protocol,expires,state,server_id)
        VALUES ('shared-sub',?,'wg',?,'active','test-wg')""", (vpn_id, expires))
    async def confirmed(_):
        return external_payment(rub.json()['id'], amount='210.00') | {'id':'fixture-sbp'}
    async def provision(_):
        return 'fixture-config'
    monkeypatch.setattr(providers,'get_payment',confirmed)
    monkeypatch.setattr(providers,'provision',provision)
    assert notify(client,'fixture-sbp').status_code==200
    asyncio.run(service.fulfill(rub.json()['id']))
    for path in ('/api/me','/api/vpn-miniapp/me'):
        sub, = client.get(path).json()['subscriptions']
        assert (sub['id'],sub['expires'])==('shared-sub',expires + rub.json()['days']*86400)
