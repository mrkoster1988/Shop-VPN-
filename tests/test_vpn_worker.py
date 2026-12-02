"""A bad/expired Telegram event cannot starve a later verified receipt."""
import asyncio
import time

import httpx
import pytest

from app import vpn_sales
from app.db import one
from test_shop import client
from test_vpn_sales import enter, choice


def test_worker_preserves_invalid_receipt_and_continues_after_terminal_errors(client, monkeypatch):
    enter(client, monkeypatch)
    class StubClient:
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            pass
    monkeypatch.setattr(vpn_sales.httpx, 'AsyncClient', lambda **kwargs: StubClient())
    async def invoice(order):
        return 'https://t.me/$fixture'
    monkeypatch.setattr(vpn_sales, 'invoice', invoice)
    order = client.post('/api/vpn-miniapp/orders', json=choice(client)).json()
    message = {'from': {'id': 1234567}, 'chat': {'type': 'private', 'id': 1234567},
               'date': int(time.time())}
    receipt = {'invoice_payload': 'vpn:' + order['id'], 'currency': 'XTR',
               'total_amount': order['amount'], 'telegram_payment_charge_id': 'valid-fixture-charge'}
    updates = [
        {'update_id': 11, 'message': {**message, 'successful_payment': {**receipt, 'total_amount': 1}}},
        {'update_id': 12, 'pre_checkout_query': {'id': 'expired-query', 'from': {'id': 1234567},
            'invoice_payload': 'vpn:missing', 'currency': 'XTR', 'total_amount': 1}},
        {'update_id': 13, 'message': {**message, 'text': '/start'}},
        {'update_id': 14, 'message': {**message, 'successful_payment': receipt}},
    ]
    async def verify(client=None):
        return None
    seen_offsets = []
    async def call(method, payload, **kwargs):
        if method == 'getUpdates':
            seen_offsets.append(payload['offset'])
            if len(seen_offsets) == 1:
                return updates
            raise asyncio.CancelledError()
        if method in ('answerPreCheckoutQuery', 'sendMessage'):
            status = 400 if method == 'answerPreCheckoutQuery' else 403
            request = httpx.Request('POST', 'https://fixture.invalid/telegram')
            response = httpx.Response(status, request=request)
            raise httpx.HTTPStatusError('terminal fixture error', request=request, response=response)
        raise AssertionError(method)
    monkeypatch.setattr(vpn_sales, 'verify_bot', verify)
    monkeypatch.setattr(vpn_sales, 'call', call)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(vpn_sales.worker())
    assert seen_offsets == [0, 15]
    assert one('SELECT status FROM orders WHERE id=?', (order['id'],))['status'] == 'paid'
    incident = one('SELECT * FROM vpn_miniapp_payment_incidents')
    assert incident['update_id'] == 11 and incident['reason'] == 'RuntimeError'
    assert one('SELECT count(*) AS n FROM vpn_miniapp_payment_incidents')['n'] == 1
    assert one("SELECT value FROM meta WHERE key='vpn_miniapp_bot_offset:123456'")['value'] == '15'
