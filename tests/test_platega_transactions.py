import asyncio
import json
import time
from uuid import uuid4

import httpx
import pytest

from app import platega, promos, service
from app.db import db, execute, init_db, one
from app.main import Purchase
from test_platega import merchant
from test_shop import client


def saved_order(receipt_email=None):
    user = one('SELECT * FROM users ORDER BY id LIMIT 1')
    data = Purchase(plan='month', protocol='xui', accept_terms=True)
    return promos.make_order(data, user, 'platega', receipt_email, order_id=str(uuid4()))


def mock_gateway(monkeypatch, gateway):
    make_client = httpx.AsyncClient
    monkeypatch.setattr(platega.httpx, 'AsyncClient',
                        lambda **options: make_client(transport=httpx.MockTransport(gateway), **options))


def test_transaction_checkout_identity_and_canonical_payment(merchant, monkeypatch):
    execute('UPDATE users SET telegram_id=5512345678')
    # A linked Telegram account can use web payments after a browser login.
    execute('INSERT INTO shop_web_checkout_sessions SELECT token FROM sessions')
    tx_id = str(uuid4())
    payment = {'status': 'PENDING', 'paymentDetails': {'amount': '199.00', 'currency': 'RUB'}}
    posts = []

    def gateway(request):
        assert request.url.host == 'api.payplatform.cc'
        assert request.headers['X-Secret'] == 'synthetic-secret'
        if request.method == 'POST':
            assert request.url.path == '/v2/transaction/process'
            assert 'Idempotency-Key' not in request.headers
            body = json.loads(request.content)
            assert body['metadata'] == {'user_email': '5512345678@telegram.org', 'userId': '1'}
            assert body['paymentDetails'] == {'amount': 199, 'currency': 'RUB'}
            assert body['return'] == body['failedUrl'] == 'https://shop.example/shop/?payment=return'
            assert not {'id', 'paymentMethod', 'orderId'} & body.keys()
            assert one('SELECT state FROM platega_checkout_attempts')['state'] == 'attempted'
            posts.append(body)
            return httpx.Response(200, json={'transactionId': tx_id, 'url': 'https://pay.example/checkout'})
        assert request.url.path == '/transaction/' + tx_id
        return httpx.Response(200, json={'id': tx_id, 'payload': posts[0]['payload'], **payment})

    mock_gateway(monkeypatch, gateway)
    body = {'plan': 'month', 'protocol': 'xui', 'accept_terms': True,
            'receipt_email': 'other@example.com'}
    first = merchant.post('/api/orders', json=body)
    assert first.status_code == 200, first.text
    order_id = first.json()['id']
    assert first.json()['payment_url'] == 'https://pay.example/checkout'
    assert merchant.post('/api/orders', json=body).json()['id'] == order_id
    init_db()
    order = one('SELECT * FROM orders WHERE id=?', (order_id,))
    assert asyncio.run(platega.create(order)) == (tx_id, 'https://pay.example/checkout')
    assert len(posts) == 1
    assert one('SELECT api,state,user_email FROM platega_checkout_attempts') == {
        'api': 'transaction', 'state': 'ready', 'user_email': '5512345678@telegram.org'}
    asyncio.run(service.reconcile_payment(order))
    assert one('SELECT status FROM orders')['status'] == 'pending'
    payment['status'] = 'CONFIRMED'
    payment['paymentDetails']['amount'] = '1.00'
    with pytest.raises(platega.VerificationError):
        asyncio.run(service.reconcile_payment(order))
    payment['paymentDetails']['amount'] = '199.00'
    asyncio.run(service.reconcile_payment(order))
    asyncio.run(service.reconcile_payment(order))
    assert one('SELECT status FROM orders')['status'] == 'paid'
    assert one("SELECT count(*) AS n FROM order_milestones WHERE event='paid'")['n'] == 1


def test_lost_response_stays_unknown_across_restart_and_recovers_canonically(merchant, monkeypatch):
    order = saved_order()
    tx_id = str(uuid4())
    posted = []
    state = {'value': 'PENDING'}

    def gateway(request):
        if request.method == 'POST':
            posted.append(request)
            raise httpx.ReadTimeout('response lost')
        assert request.url.path == '/transaction/' + tx_id
        return httpx.Response(200, json={'id': tx_id, 'payload': order['id'], 'status': state['value'],
                                        'paymentDetails': {'amount': 199, 'currency': 'RUB'}})

    mock_gateway(monkeypatch, gateway)
    with pytest.raises(platega.CreationUncertain):
        asyncio.run(platega.create(order))
    assert one('SELECT state FROM platega_checkout_attempts')['state'] == 'unknown'
    assert one('SELECT payment_id FROM orders')['payment_id'] is None
    init_db()
    with pytest.raises(platega.CreationUncertain):
        asyncio.run(platega.create(order))
    assert len(posted) == 1
    event = {'id': tx_id, 'payload': order['id'], 'amount': 199, 'currency': 'RUB', 'status': 'CONFIRMED'}
    response = merchant.post('/api/payments/platega/notify', headers=platega.credentials(), json=event)
    assert response.status_code == 200
    recovered = one('SELECT * FROM orders')
    assert recovered['payment_id'] == tx_id and recovered['status'] == 'pending'
    assert one('SELECT state FROM platega_checkout_attempts')['state'] == 'recovered'
    asyncio.run(service.reconcile_payment(recovered))
    assert one('SELECT status FROM orders')['status'] == 'pending'
    state['value'] = 'CONFIRMED'
    asyncio.run(service.reconcile_payment(recovered))
    asyncio.run(service.reconcile_payment(recovered))
    assert one('SELECT status FROM orders')['status'] == 'paid'
    assert one("SELECT count(*) AS n FROM order_milestones WHERE event='paid'")['n'] == 1
    assert len(posted) == 1


@pytest.mark.parametrize('bad', ['event_payload', 'event_amount', 'event_id', 'canonical_payload',
                                 'canonical_amount', 'canonical_currency', 'canonical_id', 'link'])
def test_unrelated_callback_never_binds_an_unknown_attempt(merchant, monkeypatch, bad):
    order = saved_order()
    tx_id = str(uuid4())
    canonical = {'id': tx_id, 'payload': order['id'], 'status': 'CONFIRMED',
                 'paymentDetails': {'amount': 199, 'currency': 'RUB'}}
    event = {'id': tx_id, 'payload': order['id'], 'amount': 199, 'currency': 'RUB', 'status': 'CONFIRMED'}

    def gateway(request):
        if request.method == 'POST':
            raise httpx.ReadTimeout('response lost')
        return httpx.Response(200, json=canonical)

    mock_gateway(monkeypatch, gateway)
    with pytest.raises(platega.CreationUncertain):
        asyncio.run(platega.create(order))
    if bad == 'event_payload': event['payload'] = str(uuid4())
    if bad == 'event_amount': event['amount'] = 1
    if bad == 'event_id': event['id'] = 'not-a-uuid'
    if bad == 'canonical_payload': canonical['payload'] = str(uuid4())
    if bad == 'canonical_amount': canonical['paymentDetails']['amount'] = 'NaN'
    if bad == 'canonical_currency': canonical['paymentDetails']['currency'] = 'USD'
    if bad == 'canonical_id': canonical['id'] = str(uuid4())
    if bad == 'link': event['paymentLinkId'] = str(uuid4())
    response = merchant.post('/api/payments/platega/notify', headers=platega.credentials(), json=event)
    assert response.status_code == 200
    assert one('SELECT payment_id,status FROM orders') == {'payment_id': None, 'status': 'pending'}
    assert one('SELECT transaction_id,state FROM platega_checkout_attempts') == {
        'transaction_id': None, 'state': 'unknown'}


def test_concurrent_create_and_task_cancellation_do_not_allow_a_second_post(merchant, monkeypatch):
    order = saved_order()
    posts = []

    async def scenario():
        entered = asyncio.Event()
        hold = asyncio.Event()

        async def gateway(request):
            posts.append(request)
            entered.set()
            await hold.wait()
            raise AssertionError('Canceled HTTP call must not resume')

        mock_gateway(monkeypatch, gateway)
        first = asyncio.create_task(platega.create(order))
        await entered.wait()
        with pytest.raises(platega.CreationUncertain):
            await platega.create(order)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first

    asyncio.run(scenario())
    init_db()
    with pytest.raises(platega.CreationUncertain):
        asyncio.run(platega.create(order))
    assert len(posts) == 1
    assert one('SELECT state FROM platega_checkout_attempts')['state'] == 'unknown'


@pytest.mark.parametrize('field,value', [('amount', 0), ('amount', 10001), ('amount', 1.5),
                                        ('base_amount', 10001),
                                        ('currency', 'USD'), ('status', 'canceled'), ('method', 'manual')])
def test_invalid_stored_order_never_reaches_provider(merchant, monkeypatch, field, value):
    order = saved_order()
    execute(f'UPDATE orders SET {field}=? WHERE id=?', (value, order['id']))

    def gateway(request):
        raise AssertionError('Invalid order must not contact the provider')

    mock_gateway(monkeypatch, gateway)
    with pytest.raises(platega.VerificationError):
        asyncio.run(platega.create(order))
    assert one('SELECT order_id FROM platega_checkout_attempts') is None


def test_missing_identity_is_rejected_before_attempt_and_ten_thousand_is_allowed(merchant, monkeypatch):
    order = saved_order()
    def gateway(request):
        body = json.loads(request.content)
        assert body['paymentDetails'] == {'amount': 10000, 'currency': 'RUB'}
        assert body['metadata'] == {'user_email': 'customer@example.com', 'userId': '1'}
        return httpx.Response(200, json={'transactionId': str(uuid4()), 'redirect': 'https://pay.example/new'})

    mock_gateway(monkeypatch, gateway)
    execute('UPDATE users SET email=NULL,telegram_id=NULL')
    with pytest.raises(platega.InvalidCustomerEmail):
        asyncio.run(platega.create(order))
    assert one('SELECT order_id FROM platega_checkout_attempts') is None
    execute('UPDATE orders SET receipt_email=?,amount=10000,base_amount=10000 WHERE id=?',
            (' Customer@Example.com ', order['id']))
    assert asyncio.run(platega.create(order))[1] == 'https://pay.example/new'


@pytest.mark.parametrize('telegram_id', [True, False, 0, -1, 2 ** 52, '5512345678', '@username', None])
def test_only_verified_numeric_telegram_ids_are_usable(telegram_id):
    user = {'telegram_id': telegram_id, 'email': None}
    assert platega.requires_customer_email(user)
    with pytest.raises(platega.InvalidCustomerEmail):
        platega.customer_email(user, 'not-an-address')
    assert platega.customer_email(user, 'Real@Example.com') == 'real@example.com'


def test_identity_prefers_telegram_then_stored_mail_then_receipt():
    user = {'telegram_id': 2 ** 52 - 1, 'email': ' Account@Example.com '}
    assert not platega.requires_customer_email(user)
    assert platega.customer_email(user, 'receipt@example.com') == f'{2 ** 52 - 1}@telegram.org'
    user['telegram_id'] = None
    assert not platega.requires_customer_email(user)
    assert platega.customer_email(user, 'receipt@example.com') == 'account@example.com'
    user['email'] = 'invalid'
    assert platega.requires_customer_email(user)
    assert platega.customer_email(user, 'receipt@example.com') == 'receipt@example.com'


def test_anonymous_catalog_reports_missing_customer_identity(merchant):
    assert platega.requires_customer_email(None)
    merchant.cookies.clear()
    response = merchant.get('/api/catalog')
    assert response.status_code == 200, response.text
    assert response.json()['payment_email_required'] is True


def test_missing_email_stops_checkout_before_an_order_is_created(merchant, monkeypatch):
    execute('UPDATE users SET email=NULL,telegram_id=NULL')
    posts = []

    def gateway(request):
        body = json.loads(request.content)
        assert body['metadata'] == {'user_email': 'buyer@example.com', 'userId': '1'}
        posts.append(body)
        return httpx.Response(200, json={'transactionId': str(uuid4()), 'url': 'https://pay.example/pay'})

    mock_gateway(monkeypatch, gateway)
    body = {'plan': 'month', 'protocol': 'xui', 'accept_terms': True}
    assert merchant.post('/api/orders', json=body).status_code == 422
    assert one('SELECT id FROM orders') is None
    assert not posts
    response = merchant.post('/api/orders', json={**body, 'receipt_email': 'Buyer@Example.com'})
    assert response.status_code == 200, response.text
    assert len(posts) == 1


def test_unknown_checkout_blocks_changed_tariff_after_a_day(merchant, monkeypatch):
    posts = []

    def gateway(request):
        posts.append(request)
        raise httpx.ReadTimeout('response lost')

    mock_gateway(monkeypatch, gateway)
    body = {'plan': 'month', 'protocol': 'xui', 'accept_terms': True}
    assert merchant.post('/api/orders', json=body).status_code == 409
    order_id = one('SELECT id FROM orders')['id']
    execute('UPDATE orders SET created=?', (int(time.time()) - 90_000,))
    execute("UPDATE plans SET price=200,version=version+1 WHERE id='month'")
    init_db()
    assert merchant.post('/api/orders', json=body).status_code == 409
    assert one('SELECT count(*) AS n FROM orders')['n'] == 1
    assert one('SELECT id FROM orders')['id'] == order_id
    assert len(posts) == 1


def test_two_preexisting_orders_cannot_race_into_unknown_posts_for_one_customer(merchant, monkeypatch):
    first, second = saved_order(), saved_order()
    posts = []

    def gateway(request):
        posts.append(request)
        raise httpx.ReadTimeout('response lost')

    mock_gateway(monkeypatch, gateway)
    with pytest.raises(platega.CreationUncertain) as first_error:
        asyncio.run(platega.create(first))
    with pytest.raises(platega.CreationUncertain) as second_error:
        asyncio.run(platega.create(second))
    assert first_error.value.order_id == second_error.value.order_id == first['id']
    assert one('SELECT count(*) AS n FROM platega_checkout_attempts')['n'] == 1
    assert len(posts) == 1


@pytest.mark.parametrize('body', [
    {'transactionId': 'invalid', 'url': 'https://pay.example/checkout'},
    {'transactionId': str(uuid4()), 'url': 'http://pay.example/checkout'},
    {'transactionId': str(uuid4()), 'url': 'https://pay.example/a', 'redirect': 'https://pay.example/b'},
    {'transactionId': str(uuid4())},
])
def test_unusable_creation_reply_is_not_retried(merchant, monkeypatch, body):
    order = saved_order()
    posts = []

    def gateway(request):
        posts.append(request)
        return httpx.Response(200, json=body)

    mock_gateway(monkeypatch, gateway)
    for _ in range(2):
        with pytest.raises(platega.CreationUncertain):
            asyncio.run(platega.create(order))
    assert len(posts) == 1
    assert one('SELECT payment_id FROM orders')['payment_id'] is None


def test_migration_preserves_preexisting_interrupted_links_once(merchant):
    legacy = saved_order()
    with db() as conn:
        conn.execute("DELETE FROM meta WHERE key='platega_transactions_v1'")
        platega.install(conn)
    assert one('SELECT api,state FROM platega_checkout_attempts WHERE order_id=?', (legacy['id'],)) == {
        'api': 'link', 'state': 'legacy'}
    fresh = saved_order()
    init_db()
    assert one('SELECT order_id FROM platega_checkout_attempts WHERE order_id=?', (fresh['id'],)) is None


def test_legacy_discounted_link_keeps_old_base_price_and_idempotency_contract(merchant, monkeypatch):
    order = saved_order()
    execute('UPDATE orders SET base_amount=18000,amount=9000,discount=9000 WHERE id=?', (order['id'],))
    with db() as conn:
        conn.execute("DELETE FROM meta WHERE key='platega_transactions_v1'")
        platega.install(conn)
    link_id = str(uuid4())
    calls = []

    def gateway(request):
        assert request.url.path == '/v2/payment-links'
        body = json.loads(request.content)
        assert body['minAmount'] == body['maxAmount'] == '9000.00'
        assert request.headers['Idempotency-Key'] == body['payload'] == order['id']
        calls.append(body)
        if len(calls) == 1:
            raise httpx.ReadTimeout('old link response lost')
        return httpx.Response(200, json={'id': link_id, 'url': 'https://pay.example/legacy'})

    mock_gateway(monkeypatch, gateway)
    with pytest.raises(httpx.ReadTimeout):
        asyncio.run(platega.create(order))
    assert asyncio.run(platega.create(order)) == (link_id, 'https://pay.example/legacy')
    assert calls[0] == calls[1]


@pytest.mark.parametrize('status_code', [400, 401])
def test_documented_rejection_cancels_locally_without_automatic_retry(merchant, monkeypatch, status_code):
    posts = []

    def gateway(request):
        posts.append(json.loads(request.content))
        if len(posts) == 1:
            return httpx.Response(status_code, json={'message': 'Request rejected'})
        return httpx.Response(200, json={'transactionId': str(uuid4()), 'url': 'https://pay.example/retry'})

    mock_gateway(monkeypatch, gateway)
    body = {'plan': 'month', 'protocol': 'xui', 'accept_terms': True}
    response = merchant.post('/api/orders', json=body)
    assert response.status_code == 502, response.text
    old = one('SELECT * FROM orders')
    assert old['status'] == 'canceled' and old['payment_id'] is None
    assert one('SELECT state FROM platega_checkout_attempts')['state'] == 'rejected'
    assert len(posts) == 1
    with pytest.raises(platega.VerificationError):
        asyncio.run(platega.create(old))
    init_db()
    response = merchant.post('/api/orders', json=body)
    assert response.status_code == 200, response.text
    assert response.json()['id'] != old['id']
    assert one('SELECT count(*) AS n FROM orders')['n'] == 2
    assert len(posts) == 2


@pytest.mark.parametrize('status_code', [403, 429, 500, 502])
def test_other_error_responses_remain_unknown(merchant, monkeypatch, status_code):
    order = saved_order()
    posts = []

    def gateway(request):
        posts.append(request)
        return httpx.Response(status_code, json={'message': 'Unavailable'})

    mock_gateway(monkeypatch, gateway)
    for _ in range(2):
        with pytest.raises(platega.CreationUncertain):
            asyncio.run(platega.create(order))
    assert one('SELECT status FROM orders')['status'] == 'pending'
    assert one('SELECT state FROM platega_checkout_attempts')['state'] == 'unknown'
    assert len(posts) == 1


def test_rejection_does_not_cancel_a_transaction_already_recovered_by_callback(merchant, monkeypatch):
    order = saved_order()
    tx_id = str(uuid4())
    posts = []
    event = {'id': tx_id, 'payload': order['id'], 'amount': 199, 'currency': 'RUB', 'status': 'CONFIRMED'}

    async def gateway(request):
        if request.method == 'POST':
            posts.append(request)
            await platega.recover_transaction(event, platega.credentials())
            return httpx.Response(400, json={'message': 'Conflicting provider outcome'})
        return httpx.Response(200, json={'id': tx_id, 'payload': order['id'], 'status': 'CONFIRMED',
                                        'paymentDetails': {'amount': 199, 'currency': 'RUB'}})

    mock_gateway(monkeypatch, gateway)
    with pytest.raises(platega.CreationUncertain):
        asyncio.run(platega.create(order))
    recovered = one('SELECT * FROM orders')
    assert recovered['payment_id'] == tx_id and recovered['status'] == 'pending'
    assert one('SELECT state FROM platega_checkout_attempts')['state'] == 'recovered'
    asyncio.run(service.reconcile_payment(recovered))
    assert one('SELECT status FROM orders')['status'] == 'paid'
    assert len(posts) == 1


@pytest.mark.parametrize('api', ['link', 'transaction'])
def test_late_confirmation_reopens_canceled_orders_only_after_canonical_verification(merchant, monkeypatch, api):
    order = saved_order()
    tx_id, link_id = str(uuid4()), str(uuid4())
    payment = {'id': tx_id, 'payload': order['id'], 'status': 'CANCELED',
               'paymentDetails': {'amount': 199, 'currency': 'RUB'}}

    def gateway(request):
        if request.method == 'POST':
            assert api == 'transaction' and request.url.path == '/v2/transaction/process'
            return httpx.Response(200, json={'transactionId': tx_id, 'url': 'https://pay.example/new'})
        if request.url.path == '/v2/payment-links/' + link_id:
            return httpx.Response(200, json={'id': link_id, 'orderId': order['id'], 'usageMode': 1,
                                            'active': False, 'consumedTransactionId': tx_id})
        assert request.url.path == '/transaction/' + tx_id
        return httpx.Response(200, json=payment)

    mock_gateway(monkeypatch, gateway)
    if api == 'transaction':
        asyncio.run(platega.create(order))
    else:
        execute('UPDATE orders SET payment_id=?,payment_url=? WHERE id=?',
                (link_id, 'https://pay.example/legacy', order['id']))
    asyncio.run(service.reconcile_payment(one('SELECT * FROM orders')))
    assert one('SELECT status FROM orders')['status'] == 'canceled'
    event = {'id': tx_id, 'payload': order['id'], 'amount': 199, 'currency': 'RUB', 'status': 'CONFIRMED'}
    if api == 'link': event['paymentLinkId'] = link_id
    payment['status'] = 'PENDING'
    assert merchant.post('/api/payments/platega/notify', headers=platega.credentials(), json=event).status_code == 200
    assert one('SELECT status FROM orders')['status'] == 'canceled'
    payment['status'] = 'CONFIRMED'
    payment['paymentDetails']['amount'] = 1
    assert merchant.post('/api/payments/platega/notify', headers=platega.credentials(), json=event).status_code == 200
    assert one('SELECT status FROM orders')['status'] == 'canceled'
    payment['paymentDetails']['amount'] = 199
    assert merchant.post('/api/payments/platega/notify', headers=platega.credentials(), json=event).status_code == 200
    reopened = one('SELECT * FROM orders')
    assert reopened['status'] == 'pending' and reopened['next_attempt'] == 0
    asyncio.run(service.reconcile_payment(reopened))
    assert one('SELECT status FROM orders')['status'] == 'paid'
    assert merchant.post('/api/payments/platega/notify', headers=platega.credentials(), json=event).status_code == 200
    asyncio.run(service.reconcile_payment(reopened))
    assert one("SELECT count(*) AS n FROM order_milestones WHERE event='paid'")['n'] == 1
