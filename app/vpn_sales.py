"""Dedicated VPN bot, invoice issuer and checkout; shared Shop entitlement store."""
import asyncio
import json
import logging
import re
import time

import httpx
from fastapi import HTTPException

from . import payment_policy, premium, promos, providers, service, shop_settings, vpn_miniapp
from .db import db, execute, one

log = logging.getLogger(__name__)


def install(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS vpn_miniapp_orders (
        order_id TEXT PRIMARY KEY REFERENCES orders(id) ON DELETE CASCADE,
        bot_id TEXT NOT NULL)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS vpn_miniapp_payment_incidents (
        bot_id TEXT NOT NULL, update_id INTEGER NOT NULL, created INTEGER NOT NULL,
        telegram_id INTEGER, payment TEXT NOT NULL, reason TEXT NOT NULL,
        PRIMARY KEY(bot_id,update_id))''')


def bot_id():
    return vpn_miniapp.token().split(':', 1)[0]


def owns_invoice(order_id):
    return one('SELECT 1 AS ok FROM vpn_miniapp_orders WHERE order_id=? AND bot_id=?',
               (order_id, bot_id())) is not None


async def call(method, payload, *, client=None):
    if client is None:
        async with httpx.AsyncClient(timeout=15) as opened:
            return await call(method, payload, client=opened)
    response = await client.post('https://api.telegram.org/bot' + vpn_miniapp.token() + '/' + method,
                                 json=payload)
    if response.status_code == 409:
        raise service.BotOwnershipError('Dedicated bot has another update consumer')
    response.raise_for_status()
    result = response.json()
    if not isinstance(result, dict) or result.get('ok') is not True:
        raise RuntimeError('Dedicated Telegram request failed')
    return result.get('result')


async def verify_bot(client=None):
    me = await call('getMe', {}, client=client)
    username = me.get('username', '').casefold() if isinstance(me, dict) else ''
    if (not username or username in vpn_miniapp.RESERVED_BOTS
            or username != vpn_miniapp.bot_username().casefold()
            or str(me.get('id')) != bot_id()):
        raise service.BotOwnershipError('Dedicated VPN bot identity mismatch')
    hook = await call('getWebhookInfo', {}, client=client)
    if not isinstance(hook, dict) or hook.get('url') != '':
        raise service.BotOwnershipError('Dedicated VPN bot has a webhook')


async def invoice(order):
    # Verify the actual identity before using the configured payment issuer.
    await verify_bot()
    result = await call('createInvoiceLink', {
        'title': 'Pushok VPN',
        'description': f"{order['plan_name']} · {order['days']} дн.",
        'payload': 'vpn:' + order['id'], 'provider_token': '', 'currency': 'XTR',
        'prices': [{'label': 'VPN-подписка', 'amount': order['amount']}],
    })
    if not isinstance(result, str) or not result.startswith('https://t.me/$'):
        raise RuntimeError('Invalid Telegram invoice link')
    return result


async def checkout(data, user):
    vpn_miniapp.require_enabled()
    if not user.get('telegram_id'):
        raise HTTPException(401, 'Откройте приложение в Telegram')
    if not providers.available(data.protocol, user['id']):
        raise HTTPException(503, 'Этот способ подключения пока недоступен')
    async with service.lock:
        if data.protocol == 'wg' and premium.checkout_blocked(user['id']):
            raise HTTPException(409, 'Бессрочный Premium уже активен.')
        selected = one('SELECT is_free FROM plans WHERE id=? AND enabled=1', (data.plan,))
        free = bool(selected and selected['is_free'])
        if not shop_settings.terms_configured():
            raise HTTPException(503, 'Условия продажи пока не опубликованы')
        if not data.accept_terms:
            raise HTTPException(422, 'Подтвердите согласие с условиями продажи')
        order = promos.make_order(data, user, 'free' if free else 'stars', user.get('email'),
                                 channel='vpn')
        if not owns_invoice(order['id']):
            raise HTTPException(409, 'Этот заказ оформлен через другой кабинет')
        if order['method'] == 'stars' and order['status'] == 'pending' and not order['payment_url']:
            try:
                url = await invoice(order)
                execute('UPDATE orders SET payment_url=? WHERE id=?', (url, order['id']))
            except Exception as exc:
                # Never log an exception URL: Telegram URLs contain the bot secret.
                log.warning('VPN invoice order=%s error=%s', order['id'], type(exc).__name__)
                raise HTTPException(502, 'Счёт пока не создан. Заказ сохранён — повторите попытку.') from None
        return order['id']


def normalize_payment(payment):
    payload = payment.get('invoice_payload', '')
    if not isinstance(payload, str) or not payload.startswith('vpn:'):
        return None
    oid = payload[4:]
    if not owns_invoice(oid):
        return None
    return {**payment, 'invoice_payload': oid}


async def pre_checkout(query, client):
    payment = normalize_payment(query)
    valid = bool(payment and service.reserve_checkout(payment))
    await call('answerPreCheckoutQuery', {
        'pre_checkout_query_id': query['id'], 'ok': valid,
        **({} if valid else {'error_message': 'Заказ недоступен. Обновите тарифы в Mini App.'}),
    }, client=client)


def record_payment(tg_id, payment):
    normalized = normalize_payment(payment)
    if normalized is None:
        raise ValueError('Invoice belongs to another issuer')
    service.record_stars(tg_id, normalized)


def keyboard(referral=None):
    url = vpn_miniapp.url()
    if referral and re.fullmatch(r'[a-f0-9]{24}', referral):
        url += '?ref=' + referral
    return {'inline_keyboard': [
        [{'text': 'Открыть Pushok VPN', 'web_app': {'url': url}}],
        [{'text': 'Мои подписки', 'web_app': {'url': vpn_miniapp.url() + '?view=subscriptions'}}],
    ]}


async def process_message(message, client):
    sender = message.get('from', {})
    tg_id = sender.get('id')
    if (type(tg_id) is not int or not 0 < tg_id < 2**52 or sender.get('is_bot')
            or message.get('chat', {}).get('type') != 'private'
            or message.get('chat', {}).get('id') != tg_id):
        return
    if message.get('successful_payment'):
        record_payment(tg_id, message['successful_payment'])
        return
    contact = message.get('contact')
    if contact:
        from . import vpn_portal
        if not any(message.get(key) for key in ('forward_origin', 'forward_from', 'forward_sender_name',
                                               'forward_from_chat', 'forward_date')):
            vpn_portal.verify_contact(tg_id, contact, message_date=message.get('date'))
        return
    parts = str(message.get('text', '')).split(maxsplit=1)
    command = parts[0].split('@', 1)[0] if parts else ''
    if command in ('/start', '/buy', '/account'):
        referral = None
        if len(parts) == 2 and parts[1].startswith('vpnref_'):
            referral = parts[1][7:]
        await call('sendMessage', {'chat_id': tg_id,
            'text': 'Pushok VPN 🐾\nТарифы, подписки и подключение — в Mini App.',
            'reply_markup': keyboard(referral)}, client=client)
    elif command in ('/terms', '/paysupport', '/support', '/help'):
        settings = shop_settings.public()
        text = settings['terms' if command == '/terms' else 'support']
        await call('sendMessage', {'chat_id': tg_id, 'text': text[:4000]}, client=client)


async def worker():
    key = 'vpn_miniapp_bot_offset:' + bot_id()
    saved = one('SELECT value FROM meta WHERE key=?', (key,))
    offset = int(saved['value']) if saved else 0
    verified = False
    while vpn_miniapp.enabled():
        try:
            async with httpx.AsyncClient(timeout=40) as client:
                if not verified:
                    await verify_bot(client)
                    verified = True
                updates = await call('getUpdates', {'offset': offset, 'timeout': 25,
                    'allowed_updates': ['message', 'pre_checkout_query']}, client=client)
                for update in updates:
                    if 'pre_checkout_query' in update:
                        try:
                            await pre_checkout(update['pre_checkout_query'], client)
                        except httpx.HTTPStatusError as exc:
                            if exc.response.status_code != 400:
                                raise
                            # Telegram can deliver an already-expired query. It
                            # must not prevent processing the next valid receipt.
                            log.warning('Expired VPN checkout update=%s', update['update_id'])
                for update in updates:
                    if 'message' in update:
                        try:
                            await process_message(update['message'], client)
                        except (ValueError, RuntimeError) as exc:
                            payment = update['message'].get('successful_payment')
                            if not payment or isinstance(exc, service.BotOwnershipError):
                                raise
                            # Preserve rejected authenticated receipts for review
                            # while allowing later valid receipts to proceed.
                            fields = {key: payment.get(key) for key in (
                                'invoice_payload', 'currency', 'total_amount', 'telegram_payment_charge_id')}
                            execute('INSERT OR IGNORE INTO vpn_miniapp_payment_incidents VALUES (?,?,?,?,?,?)',
                                    (bot_id(), update['update_id'], int(time.time()),
                                     update['message'].get('from', {}).get('id'),
                                     json.dumps(fields), type(exc).__name__))
                            log.error('VPN payment requires review update=%s error=%s', update['update_id'], type(exc).__name__)
                        except httpx.HTTPStatusError as exc:
                            if exc.response.status_code not in (400, 403):
                                raise
                            log.warning('VPN bot reply unavailable update=%s', update['update_id'])
                    offset = update['update_id'] + 1
                    execute('INSERT OR REPLACE INTO meta(key,value) VALUES (?,?)', (key, str(offset)))
        except service.BotOwnershipError:
            log.error('Dedicated VPN bot stopped: check identity, webhook and competing consumer.')
            return
        except Exception as exc:
            log.warning('Dedicated VPN bot error=%s', type(exc).__name__)
            await asyncio.sleep(5)
