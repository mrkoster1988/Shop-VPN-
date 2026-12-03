"""Platega transactions, with read/retry support for existing payment links."""
import asyncio
import hmac
import json
import os
import re
import sqlite3
import time
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from fastapi import HTTPException, Request, Response

from . import config as c
from .db import db, execute, one

API = 'https://api.payplatform.cc'
MIN_RUB = 1
MAX_RUB = 10_000
LINK_LIFETIME = timedelta(hours=24)


class VerificationError(RuntimeError):
    pass


class CreationUncertain(RuntimeError):
    """A transaction POST may have succeeded; sending it again is unsafe."""

    def __init__(self, message='Platega transaction creation is awaiting reconciliation', *, order_id=None):
        super().__init__(message)
        self.order_id = order_id


class InvalidCustomerEmail(ValueError):
    pass


class CreationRejected(RuntimeError):
    """The provider explicitly rejected the transaction creation request."""


def install(conn):
    # The migration marker and the legacy snapshot must commit together. An
    # old link creation with a lost response must not become a transaction POST.
    if not conn.in_transaction:
        conn.execute('BEGIN IMMEDIATE')
    conn.execute('''CREATE TABLE IF NOT EXISTS platega_checkout_attempts (
        order_id TEXT PRIMARY KEY REFERENCES orders(id) ON DELETE CASCADE,
        api TEXT NOT NULL CHECK(api IN ('link','transaction')),
        state TEXT NOT NULL CHECK(state IN ('legacy','attempted','unknown','ready','recovered','rejected')),
        user_email TEXT, transaction_id TEXT UNIQUE, payment_url TEXT,
        attempted_at INTEGER NOT NULL,
        CHECK((api='link' AND state='legacy') OR
              (api='transaction' AND state!='legacy' AND user_email IS NOT NULL)))''')
    migrated = conn.execute("SELECT 1 FROM meta WHERE key='platega_transactions_v1'").fetchone()
    if not migrated:
        conn.execute('''INSERT OR IGNORE INTO platega_checkout_attempts
            (order_id,api,state,attempted_at)
            SELECT id,'link','legacy',created FROM orders
            WHERE method='platega' AND status='pending' AND payment_id IS NULL''')
        conn.execute("INSERT INTO meta(key,value) VALUES ('platega_transactions_v1','1')")


def normalized_email(value):
    if not isinstance(value, str):
        return None
    value = value.strip().lower()
    if len(value) > 254 or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', value):
        return None
    if any(ord(ch) < 33 or ord(ch) == 127 or ch in '<>(),;:\\"[]' for ch in value):
        return None
    local, domain = value.rsplit('@', 1)
    if len(local) > 64 or local.startswith('.') or local.endswith('.') or '..' in local:
        return None
    try:
        labels = domain.encode('idna').decode('ascii').split('.')
    except UnicodeError:
        return None
    if not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in labels):
        return None
    return value


def customer_email(user, receipt_email=None):
    if not user:
        raise InvalidCustomerEmail('Укажите корректный email покупателя для оплаты')
    tg_id = user['telegram_id']
    if type(tg_id) is int and 0 < tg_id < 2 ** 52:
        return f'{tg_id}@telegram.org'
    email = normalized_email(user['email']) or normalized_email(receipt_email)
    if email is None:
        raise InvalidCustomerEmail('Укажите корректный email покупателя для оплаты')
    return email


def requires_customer_email(user):
    try:
        customer_email(user)
    except InvalidCustomerEmail:
        return True
    return False


def credentials():
    merchant = os.getenv('PLATEGA_MERCHANT_ID', '').strip()
    secret = os.getenv('PLATEGA_SECRET', '').strip()
    try:
        UUID(merchant)
        valid_secret = bool(secret) and all(33 <= ord(ch) < 127 for ch in secret)
    except ValueError:
        return None
    if not valid_secret:
        return None
    return {'X-MerchantId': merchant, 'X-Secret': secret}


def configured():
    return bool(c.SECURE_COOKIE and credentials())


def request_headers():
    headers = credentials()
    if headers is None:
        raise RuntimeError('Platega credentials unavailable')
    return headers


def verified(condition):
    if not condition:
        raise VerificationError('Platega payment verification mismatch')


def provider_id(value):
    try:
        return str(UUID(str(value)))
    except ValueError:
        raise VerificationError('Invalid Platega identifier') from None


def checkout_url(value):
    try:
        parts = urlsplit(value) if isinstance(value, str) else None
        verified(parts and parts.scheme == 'https' and parts.hostname and parts.username is None
                 and parts.password is None and not any(ch.isspace() or ch == '\\' for ch in value))
    except ValueError:
        raise VerificationError('Invalid Platega checkout URL') from None
    return value


async def request(client, method, path, headers, **kwargs):
    response = await client.request(method, API + path, headers=headers, **kwargs)
    response.raise_for_status()
    data = json.loads(response.content, parse_float=Decimal)
    verified(isinstance(data, dict))
    return data


def expires_at(order):
    return datetime.fromtimestamp(order['created'], timezone.utc) + LINK_LIFETIME


async def create(order):
    # The order and its customer identity are server-owned. Never use a caller's
    # amount or a Telegram username to build the provider request.
    headers = request_headers()
    verified(c.SECURE_COOKIE)
    return_url = checkout_url(c.PUBLIC_URL.rstrip('/') + '/?payment=return')
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        stored = conn.execute('SELECT * FROM orders WHERE id=?', (order['id'],)).fetchone()
        verified(stored is not None)
        order = dict(stored)
        verified(order['method'] == 'platega' and order['status'] == 'pending'
                 and order['currency'] == 'RUB' and type(order['amount']) is int
                 and MIN_RUB <= order['amount'] <= MAX_RUB)
        attempt = conn.execute('SELECT * FROM platega_checkout_attempts WHERE order_id=?',
                               (order['id'],)).fetchone()
        if attempt and attempt['api'] == 'transaction':
            if attempt['state'] == 'ready':
                verified(attempt['transaction_id'] == order['payment_id']
                         and attempt['payment_url'] == order['payment_url'])
                return provider_id(attempt['transaction_id']), checkout_url(attempt['payment_url'])
            raise CreationUncertain(order_id=order['id'])
        legacy = bool(attempt and attempt['api'] == 'link')
        if order['payment_id']:
            # Existing unmarked UUIDs always identify legacy payment links.
            return provider_id(order['payment_id']), checkout_url(order['payment_url'])
        if not legacy:
            verified(type(order['base_amount']) is int
                     and order['amount'] <= order['base_amount'] <= MAX_RUB)
            blocked = conn.execute('''SELECT o.id FROM orders o
                JOIN platega_checkout_attempts a ON a.order_id=o.id
                WHERE o.user_id=? AND o.id!=? AND o.method='platega' AND o.status='pending'
                AND o.payment_id IS NULL AND a.api='transaction' AND a.state IN ('attempted','unknown')
                ORDER BY a.attempted_at,o.id LIMIT 1''', (order['user_id'], order['id'])).fetchone()
            if blocked:
                raise CreationUncertain(order_id=blocked['id'])
            user = conn.execute('SELECT * FROM users WHERE id=?', (order['user_id'],)).fetchone()
            verified(user is not None and type(user['id']) is int and user['id'] > 0)
            email = customer_email(user, order['receipt_email'])
            conn.execute('''INSERT INTO platega_checkout_attempts
                (order_id,api,state,user_email,attempted_at)
                VALUES (?,'transaction','attempted',?,?)''', (order['id'], email, int(time.time())))
            metadata = {'user_email': email, 'userId': str(user['id'])}
    if legacy:
        return await create_link(order)
    body = {
        'paymentDetails': {'amount': order['amount'], 'currency': 'RUB'},
        'description': 'Подписка Pushok VPN',
        'return': return_url,
        'failedUrl': return_url,
        'payload': order['id'],
        'metadata': metadata,
    }
    try:
        # /v2/transaction/process has no documented idempotency contract. The
        # durable attempted row is committed before the only permitted POST.
        async with httpx.AsyncClient(timeout=10, follow_redirects=False, trust_env=False) as client:
            data = await request(client, 'POST', '/v2/transaction/process', headers, json=body)
        tx_id = provider_id(data.get('transactionId'))
        url, redirect = data.get('url'), data.get('redirect')
        verified(not (url is not None and redirect is not None and url != redirect))
        payment_url = checkout_url(url if url is not None else redirect)
        with db() as conn:
            conn.execute('BEGIN IMMEDIATE')
            current = conn.execute('SELECT * FROM orders WHERE id=?', (order['id'],)).fetchone()
            attempt = conn.execute('SELECT * FROM platega_checkout_attempts WHERE order_id=?',
                                   (order['id'],)).fetchone()
            verified(current is not None and attempt is not None and attempt['api'] == 'transaction'
                     and current['method'] == 'platega'
                     and current['amount'] == order['amount'] and current['currency'] == 'RUB'
                     and current['user_id'] == order['user_id']
                     and current['payment_id'] in (None, tx_id)
                     and attempt['transaction_id'] in (None, tx_id))
            conn.execute('''UPDATE platega_checkout_attempts
                SET state='ready',transaction_id=?,payment_url=? WHERE order_id=?''',
                (tx_id, payment_url, order['id']))
            conn.execute('UPDATE orders SET payment_id=?,payment_url=?,next_attempt=0 WHERE id=?',
                         (tx_id, payment_url, order['id']))
        return tx_id, payment_url
    except asyncio.CancelledError:
        mark_unknown(order['id'])
        raise
    except httpx.HTTPStatusError as exc:
        # These are the endpoint's documented rejection responses. There is no
        # automatic POST retry; a canceled order permits a new customer action.
        if exc.response.status_code in (400, 401) and mark_rejected(order['id']):
            raise CreationRejected('Platega rejected transaction creation') from None
        mark_unknown(order['id'])
        raise CreationUncertain(order_id=order['id']) from None
    except Exception:
        mark_unknown(order['id'])
        raise CreationUncertain(order_id=order['id']) from None


def mark_unknown(order_id):
    # A failed diagnostic write must not erase the already durable attempted row.
    with suppress(sqlite3.Error):
        execute("""UPDATE platega_checkout_attempts SET state='unknown'
            WHERE order_id=? AND api='transaction' AND state='attempted'""", (order_id,))


def mark_rejected(order_id):
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        order = conn.execute('SELECT status,payment_id FROM orders WHERE id=?', (order_id,)).fetchone()
        attempt = conn.execute('SELECT state,transaction_id FROM platega_checkout_attempts WHERE order_id=?',
                               (order_id,)).fetchone()
        if (not order or not attempt or order['status'] != 'pending' or order['payment_id']
                or attempt['transaction_id'] or attempt['state'] != 'attempted'):
            return False
        conn.execute("UPDATE platega_checkout_attempts SET state='rejected' WHERE order_id=?", (order_id,))
        conn.execute("UPDATE orders SET status='canceled',error=NULL,next_attempt=0 WHERE id=?", (order_id,))
    return True


async def create_link(order):
    """Resume pre-migration link orders using their original idempotency key."""
    order_id = order['id']
    verified(order['currency'] == 'RUB' and MIN_RUB <= order['amount'] <= MAX_RUB)
    amount = f"{order['amount']}.00"
    expiry = expires_at(order)
    return_url = c.PUBLIC_URL.rstrip('/') + '/?payment=return'
    body = {
        'usageMode': 1,
        'paymentMode': 0,
        'currency': 'RUB',
        'minAmount': amount,
        'maxAmount': amount,
        'orderId': order_id,
        'payload': order_id,
        'expiresAt': expiry.isoformat(),
        'description': 'Подписка Pushok VPN',
        'return': return_url,
        'failedUrl': return_url,
    }
    headers = request_headers() | {'Idempotency-Key': order_id}
    async with httpx.AsyncClient(timeout=10, follow_redirects=False, trust_env=False) as client:
        data = await request(client, 'POST', '/v2/payment-links', headers, json=body)
    return provider_id(data.get('id')), checkout_url(data.get('url'))


def transaction_state(data, transaction_id, order):
    details = data.get('paymentDetails')
    verified(data.get('id') == transaction_id and data.get('payload') == order['id']
             and isinstance(details, dict) and details.get('currency') == order['currency'] == 'RUB')
    verified_amount(details.get('amount'), order['amount'])
    state = data.get('status')
    if state == 'CONFIRMED':
        return 'paid'
    if state == 'CANCELED':
        return 'canceled'
    verified(state in ('PENDING', 'PARTIALLY_REFUNDED', 'DISPUTED', 'CHARGEBACKED'))
    return 'pending'


def verified_amount(value, expected):
    try:
        amount = Decimal(str(value))
        verified(amount.is_finite() and amount == Decimal(expected))
    except (InvalidOperation, ValueError, TypeError):
        raise VerificationError('Invalid Platega amount') from None


async def status(order):
    attempt = one('SELECT * FROM platega_checkout_attempts WHERE order_id=?', (order['id'],))
    if not attempt or attempt['api'] == 'link':
        return await link_status(order)
    tx_id = provider_id(order['payment_id'])
    verified(attempt['transaction_id'] == tx_id)
    async with httpx.AsyncClient(timeout=10, follow_redirects=False, trust_env=False) as client:
        data = await request(client, 'GET', '/transaction/' + tx_id, request_headers())
    return transaction_state(data, tx_id, order)


async def link_status(order):
    order_id = order['id']
    link_id = provider_id(order['payment_id'])
    headers = request_headers()
    async with httpx.AsyncClient(timeout=10, follow_redirects=False, trust_env=False) as client:
        link = await request(client, 'GET', '/v2/payment-links/' + link_id, headers)
        verified(link.get('id') == link_id and link.get('orderId') == order_id
                 and type(link.get('usageMode')) is int and link['usageMode'] == 1)
        transaction = link.get('consumedTransactionId')
        if transaction is None:
            verified(type(link.get('active')) is bool and not link.get('consumedAt')
                     and link.get('transactionsCount', 0) == 0)
            if not link['active'] and expires_at(order) <= datetime.now(timezone.utc):
                return 'canceled'
            return 'pending'
        transaction_id = provider_id(transaction)
        data = await request(client, 'GET', '/transaction/' + transaction_id, headers)
    return transaction_state(data, transaction_id, order)


async def recover_transaction(event, headers):
    order_id = event.get('payload')
    if not isinstance(order_id, str) or 'paymentLinkId' in event or 'subscriptionId' in event:
        return
    order = one('''SELECT o.* FROM orders o JOIN platega_checkout_attempts a ON a.order_id=o.id
        WHERE o.id=? AND o.method='platega' AND o.status IN ('pending','canceled')
        AND a.api='transaction' ''',
        (order_id,))
    if not order:
        return
    try:
        tx_id = provider_id(event.get('id'))
        verified(order['payment_id'] in (None, tx_id) and event.get('currency') == order['currency'])
        verified_amount(event.get('amount'), order['amount'])
        async with httpx.AsyncClient(timeout=10, follow_redirects=False, trust_env=False) as client:
            data = await request(client, 'GET', '/transaction/' + tx_id, headers)
        state = transaction_state(data, tx_id, order)
        with db() as conn:
            conn.execute('BEGIN IMMEDIATE')
            current = conn.execute('SELECT * FROM orders WHERE id=?', (order_id,)).fetchone()
            attempt = conn.execute('SELECT * FROM platega_checkout_attempts WHERE order_id=?',
                                   (order_id,)).fetchone()
            verified(current is not None and attempt is not None and current['method'] == 'platega'
                     and current['status'] in ('pending','canceled') and attempt['api'] == 'transaction'
                     and current['user_id'] == order['user_id']
                     and current['payment_id'] in (None, tx_id)
                     and attempt['transaction_id'] in (None, tx_id))
            transaction_state(data, tx_id, current)
            verified(not conn.execute('SELECT 1 FROM orders WHERE payment_id=? AND id!=?',
                                      (tx_id, order_id)).fetchone())
            verified(not conn.execute('''SELECT 1 FROM platega_checkout_attempts
                WHERE transaction_id=? AND order_id!=?''', (tx_id, order_id)).fetchone())
            conn.execute('''UPDATE platega_checkout_attempts SET transaction_id=?,
                state=CASE WHEN payment_url IS NULL THEN 'recovered' ELSE 'ready' END WHERE order_id=?''',
                (tx_id, order_id))
            # Recovery only attaches a verified provider ID and wakes the worker.
            # No financial status from the callback is applied to an order.
            # Platega can confirm a payment after reporting CANCELED. Reopen only
            # on canonical paid evidence; the worker independently checks again.
            status = 'pending' if current['status'] == 'canceled' and state == 'paid' else current['status']
            conn.execute('UPDATE orders SET payment_id=?,status=?,next_attempt=0 WHERE id=?',
                         (tx_id, status, order_id))
    except VerificationError:
        return


async def wake_link(order_id, link_id):
    order = one('''SELECT * FROM orders WHERE id=? AND method='platega' AND payment_id=?
        AND status IN ('pending','canceled') AND NOT EXISTS (
            SELECT 1 FROM platega_checkout_attempts a WHERE a.order_id=orders.id AND a.api='transaction')''',
        (order_id, link_id))
    if not order:
        return
    if order['status'] == 'canceled':
        try:
            if await link_status(order) != 'paid':
                return
        except VerificationError:
            return
        # Both the link and its consumed transaction were read from Platega.
        # Guard the snapshot in case another actor changed the local order.
        execute('''UPDATE orders SET status='pending',next_attempt=0 WHERE id=?
            AND method='platega' AND payment_id=? AND status='canceled'
            AND user_id=? AND amount=? AND currency=?''',
            (order_id, link_id, order['user_id'], order['amount'], order['currency']))
    else:
        execute("UPDATE orders SET next_attempt=0 WHERE id=? AND status='pending' AND payment_id=?",
                (order_id, link_id))


async def receive(request: Request):
    headers = credentials()
    if headers is None:
        raise HTTPException(503, 'Приём уведомлений Platega не настроен')
    if not all(hmac.compare_digest(request.headers.get(name, '').encode(), value.encode())
               for name, value in headers.items()):
        raise HTTPException(403, 'Неверные реквизиты отправителя')
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > 4096:
            raise HTTPException(413, 'Уведомление слишком большое')
    try:
        event = json.loads(body)
        if not isinstance(event, dict):
            raise ValueError()
    except ValueError:
        raise HTTPException(400, 'Некорректное уведомление') from None
    order_id, link_id = event.get('payload'), event.get('paymentLinkId')
    if isinstance(order_id, str) and isinstance(link_id, str):
        await wake_link(order_id, link_id)
    else:
        await recover_transaction(event, headers)
    return Response(status_code=200)
