"""Separate VPN Mini App entry, using the existing Shop account and order store."""
import hashlib
import os
import re
import time
from urllib.parse import parse_qsl

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import config as c, flow_auto_provision, security
from .db import db, insert_user

router = APIRouter()
RESERVED_BOTS = frozenset(('pushok_app', 'mtproxy_pushok_bot'))

def enabled():
    return (os.getenv('VPN_MINIAPP_ENABLED', '').lower() == 'true'
            and c.SECURE_COOKIE and bool(c.BOT_TOKEN)
            and bool(c.BOT_USERNAME) and c.BOT_USERNAME.casefold() not in RESERVED_BOTS)

def url():
    return c.PUBLIC_URL + '/vpn'

def require_enabled():
    if not enabled():
        raise HTTPException(404, 'VPN Mini App пока не подключён')

class Login(BaseModel):
    model_config = {'extra': 'forbid'}
    init_data: str = Field(min_length=1, max_length=10000)

@router.post('/api/auth/vpn-miniapp')
def login(data: Login, request: Request):
    require_enabled()
    # The existing verifier checks HMAC, duplicates and Telegram auth date.
    tg = security.telegram_user(data.init_data, max_age=604800)
    if type(tg['id']) is not int or not 0 < tg['id'] < 2**52:
        raise HTTPException(401, 'Некорректный аккаунт Telegram')
    fields = dict(parse_qsl(data.init_data, keep_blank_values=True, strict_parsing=True))
    now = int(time.time())
    # Hash is canonical for the signed fields, independent of query parameter order.
    proof = hashlib.sha256((c.BOT_TOKEN.split(':', 1)[0] + ':' + fields['hash']).encode()).hexdigest()
    raw_session = request.cookies.get('session', '')
    session_hash = security.digest(raw_session)
    response = JSONResponse({'ok': True}, headers={'Cache-Control': 'private, no-store'})
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        conn.execute('DELETE FROM vpn_miniapp_proofs WHERE expires<=?', (now,))
        used = conn.execute('SELECT session_hash FROM vpn_miniapp_proofs WHERE proof_hash=?', (proof,)).fetchone()
        if used:
            current = security.session_user(conn, raw_session, now)
            if used['session_hash'] != session_hash or not current or current['telegram_id'] != tg['id']:
                raise HTTPException(409, 'Заново откройте приложение в Telegram')
            return response
        if now - int(fields['auth_date']) > 300:
            raise HTTPException(401, 'Срок входа истёк. Заново откройте приложение в Telegram.')
        if conn.execute('SELECT count(*) FROM vpn_miniapp_proofs').fetchone()[0] >= 50000:
            raise HTTPException(503, 'Повторите вход позже')
        row = conn.execute('SELECT id FROM users WHERE telegram_id=?', (tg['id'],)).fetchone()
        uid = row['id'] if row else insert_user(conn, telegram_id=tg['id'], created=now)
        # Never use an unrelated existing browser account as identity.
        # Keep the existing account, its subscriptions and its Flow identity links.
        new_session = security.session(response, uid, conn)
        conn.execute('INSERT INTO vpn_miniapp_proofs VALUES (?,?,?)',
                     (proof, new_session, now + 604800))
    flow_auto_provision.after_login(uid)
    return response

def scoped_session(request):
    raw = request.cookies.get('session', '')
    if not raw:
        return False
    with db() as conn:
        return conn.execute('SELECT 1 FROM vpn_miniapp_proofs WHERE session_hash=? AND expires>?',
                            (security.digest(raw), int(time.time()))).fetchone() is not None

def page_html(html):
    # The ordinary shop template stays unchanged. Do not emit ad controls in
    # the dedicated view, even when inspected outside the Telegram client.
    html = html.replace('<body class="shop-public-ui">', '<body class="shop-public-ui vpn-miniapp" data-vpn-miniapp="true">')
    html = html.replace('</head>', '<link rel="stylesheet" href="__BASE_PATH__/static/vpn-miniapp.css"></head>')
    html = html.replace('<main>', '<p class="wrap vpn-login-notice" id="vpn-login-notice" role="status">Откройте Pushok Flow из отдельного Telegram-бота.</p><main>')
    html = html.replace('<title>Pushok Shop — подключения без лишних шагов</title>', '<title>Pushok Flow — подписки</title>')
    html = html.replace('Pushok<span class="muted"> Shop</span>', 'Pushok<span class="muted"> Flow</span>')
    html = html.replace('✳ Pushok Shop</a>', '✳ Pushok Flow</a>')
    html = html.replace('href="__BASE_PATH__/">', 'href="__BASE_PATH__/vpn">')
    html = html.replace('Выбрать тариф</a>', 'Подключить</a>', 1)
    html = re.sub(r'<details id="account-extras">.*?</details>', '', html, flags=re.S)
    html = re.sub(r'<dialog id="ads-dialog".*?</dialog>', '', html, flags=re.S)
    html = html.replace('<a class="text-link" href="__BASE_PATH__/admin">Вход для сотрудников</a>', '')
    html = html.replace('__BANK_REVIEW_LINK__', '')
    return html
