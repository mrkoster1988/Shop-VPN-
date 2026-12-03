"""Approval surface and payment guards across the shared Shop integration."""
import asyncio
import time
from uuid import uuid4

import httpx
import pytest

from app import config as c, platega, service
from app.db import execute, one
from test_legal_documents import isolated_legal_environment, particulars
from test_platega import merchant
from test_platega_transactions import mock_gateway
from test_promos import coupon, quote, purchase
from test_shop import client, admin_headers, plan_edit, save_plan
from test_vpn_only_miniapp import enable


def test_public_documents_share_actual_operator_without_bot_login(client, monkeypatch, particulars):
    monkeypatch.setenv('VPN_MINIAPP_ENABLED', 'false')
    monkeypatch.setenv('BANK_REVIEW_CODE', 'ПЛАТЕГА')
    monkeypatch.setenv('LEGAL_ENTITY_NAME', 'Оператор <fixture>')
    for prefix in ('/legal/', '/vpn/legal/'):
        for document in ('terms', 'privacy', 'support'):
            response = client.get(prefix + document)
            assert response.status_code == 200
            assert 'support@operator.test' in response.text
            assert 'ПЛАТЕГА' in response.text
            assert response.headers['cache-control'] == 'no-store'
            if document != 'support':
                assert '2026-12-03' in response.text
                assert 'Оператор &lt;fixture&gt;' in response.text
                assert '<fixture>' not in response.text
            else:
                assert 'mailto:support@operator.test' in response.text
                assert '/#support-panel' in response.text
    assert 'Оператор <fixture>' in client.get('/api/catalog').json()['terms']


def test_partial_particulars_preserve_published_owner_documents(client, monkeypatch):
    monkeypatch.setenv('LEGAL_ENTITY_NAME', 'Incomplete fixture')
    monkeypatch.setenv('BANK_PRIVACY_TEXT', 'Existing published privacy <text>')
    execute("UPDATE store_settings SET terms_text='Existing published terms'")
    assert 'Existing published terms' in client.get('/legal/terms').text
    assert 'Existing published privacy &lt;text&gt;' in client.get('/vpn/legal/privacy').text
    assert 'Incomplete fixture' not in client.get('/legal/terms').text


def test_marker_is_temporary_escaped_and_does_not_enable_review_mode(client, monkeypatch):
    enable(client, monkeypatch)
    monkeypatch.setenv('BANK_REVIEW_MODE', 'false')
    monkeypatch.setenv('BANK_REVIEW_CODE', '<ПЛАТЕГА>')
    for path in ('/', '/vpn', '/legal/privacy'):
        reply = client.get(path)
        assert reply.status_code == 200, reply.text
        assert '&lt;ПЛАТЕГА&gt;' in reply.text and '<ПЛАТЕГА>' not in reply.text
        assert '__BANK_REVIEW_MARKER__' not in reply.text
    assert client.get('/api/catalog').json()['payment_available']
    monkeypatch.delenv('BANK_REVIEW_CODE')
    assert 'bank-review-marker' not in client.get('/').text
    monkeypatch.setenv('BANK_REVIEW_MODE', 'true')
    assert 'ПЛАТЕГА' in client.get('/').text
    assert not client.get('/api/catalog').json()['payment_available']


def test_public_prices_follow_database_without_creating_orders(client):
    execute("UPDATE plans SET price=321,days=37,name='<Actual plan>' WHERE id='month'")
    reply = client.get('/legal/prices')
    assert reply.status_code == 200
    assert '321 ₽' in reply.text and '37 дн.' in reply.text
    assert '&lt;Actual plan&gt;' in reply.text
    assert 'Stars' in reply.text
    assert one('SELECT count(*) AS n FROM orders')['n'] == 0


@pytest.mark.parametrize('review', [False, True])
def test_tariff_admin_limits_base_ruble_price(client, monkeypatch, review):
    if review:
        monkeypatch.setenv('BANK_REVIEW_MODE', 'true')
    else:
        monkeypatch.setattr(c, 'PAYMENT_MODE', 'platega')
    assert save_plan(client, plan_edit(client, price=10001)).status_code == 422
    assert save_plan(client, plan_edit(client, price=10000, stars=20000)).status_code == 200
    new = {'id': 'above', 'name': 'Above limit', 'price': 10001, 'stars': 150,
           'days': 30, 'enabled': True}
    assert client.post('/api/admin/plans', headers=admin_headers(), json=new).status_code == 422
    assert one("SELECT id FROM plans WHERE id='above'") is None


def test_platega_policy_rejects_existing_product_over_limit(merchant):
    execute("UPDATE plans SET price=10001 WHERE id='month'")
    result = merchant.put('/api/admin/payment-policy', headers=admin_headers(), json={
        'version': 0, 'web_mode': 'platega', 'web_enabled': True,
        'stars_enabled': True, 'manual_text': ''})
    assert result.status_code == 409
    assert '10 000' in result.text


def test_discount_cannot_hide_product_over_limit(merchant):
    execute("UPDATE plans SET price=12000 WHERE id='month'")
    coupon(merchant, percent=50)
    assert quote(merchant).status_code == 422
    assert one('SELECT count(*) AS n FROM orders')['n'] == 0


def test_invalid_email_is_rejected_before_order_and_can_be_corrected(merchant, monkeypatch):
    execute("UPDATE users SET email='.mistyped@operator.test'")
    posted = []
    def gateway(request):
        posted.append(request)
        assert b'correct@operator.test' in request.content
        return httpx.Response(200, json={'transactionId': str(uuid4()), 'url': 'https://pay.example/fixture'})
    mock_gateway(monkeypatch, gateway)
    body = {'plan': 'month', 'protocol': 'xui', 'accept_terms': True}
    assert merchant.post('/api/orders', json=body).status_code == 422
    assert one('SELECT count(*) AS n FROM orders')['n'] == 0
    assert merchant.post('/api/orders', json=body | {'receipt_email': 'correct@operator.test'}).status_code == 200
    assert len(posted) == 1


def test_unknown_payment_survives_expiry_changed_tariff_and_coupon(merchant, monkeypatch):
    calls = []
    def gateway(request):
        calls.append(request)
        raise httpx.ReadTimeout('synthetic lost response')
    mock_gateway(monkeypatch, gateway)
    body = {'plan': 'month', 'protocol': 'xui', 'accept_terms': True}
    first = merchant.post('/api/orders', json=body)
    assert first.status_code == 409
    pending = one('SELECT * FROM orders')
    execute('UPDATE orders SET created=? WHERE id=?', (int(time.time()) - 3*86400, pending['id']))
    asyncio.run(service.tick())
    assert one('SELECT status FROM orders')['status'] == 'pending'
    assert merchant.post('/api/orders', json=body).status_code == 409
    execute("UPDATE plans SET version=version+1 WHERE id='month'")
    changed = merchant.post('/api/orders', json=body | {'plan_version': 2})
    assert changed.status_code == 409 and pending['id'] in changed.text
    coupon(merchant)
    discounted = quote(merchant, plan_version=2).json()
    assert purchase(merchant, discounted).status_code == 409
    assert merchant.post('/api/orders', json=body | {'plan': 'year'}).status_code == 409
    assert one('SELECT count(*) AS n FROM orders')['n'] == 1
    assert one('SELECT count(*) AS n FROM coupon_uses')['n'] == 0
    assert len(calls) == 1
