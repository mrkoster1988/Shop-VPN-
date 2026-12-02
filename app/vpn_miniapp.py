"""Dedicated VPN Mini App identity; accounts and subscriptions remain in Shop."""
import hashlib
import os
import re
import time
from urllib.parse import parse_qsl, urlsplit

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import config as c, flow_auto_provision, security
from .db import db, insert_user

router = APIRouter()
RESERVED_BOTS = frozenset(('pushok_app', 'mtproxy_pushok_bot'))
COOKIE = 'vpn_session'
SESSION_TTL = 604800


def token():
    # Separate credentials ensure raw launch data cannot also authenticate at
    # the ordinary Shop endpoint. Never fall back to an existing bot token.
    return os.getenv('VPN_MINIAPP_BOT_TOKEN', '').strip()


def bot_username():
    return os.getenv('VPN_MINIAPP_BOT_USERNAME', '').strip().lstrip('@')


def enabled():
    name, secret = bot_username(), token()
    return (os.getenv('VPN_MINIAPP_ENABLED', '').lower() == 'true'
            and c.SECURE_COOKIE and urlsplit(c.PUBLIC_URL).scheme == 'https'
            and bool(secret) and bool(re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{4,31}', name))
            and name.casefold().endswith('bot') and name.casefold() not in RESERVED_BOTS
            and (not c.BOT_TOKEN or secret.split(':', 1)[0] != c.BOT_TOKEN.split(':', 1)[0]))


def url():
    return c.PUBLIC_URL + '/vpn'


def require_enabled():
    if not enabled():
        raise HTTPException(404, 'VPN Mini App пока не подключён')


class Login(BaseModel):
    model_config = {'extra': 'forbid'}
    init_data: str = Field(min_length=1, max_length=10000)
    # An invitation needs an explicit choice before a starter subscription is
    # reserved: the existing referral policy binds only before first access.
    defer_access: bool = Field(default=False, strict=True)


@router.post('/api/auth/vpn-miniapp')
def login(data: Login, request: Request):
    require_enabled()
    from . import vpn_portal

    bot_token = token()
    # Old signed data only resumes the exact live session which consumed it;
    # creating a new session always requires a launch from the last 5 minutes.
    tg = security.telegram_user(data.init_data, token=bot_token, max_age=SESSION_TTL)
    fields = dict(parse_qsl(data.init_data, keep_blank_values=True, strict_parsing=True,
                           errors='strict', max_num_fields=50))
    now = int(time.time())
    proof = hashlib.sha256(('vpn-miniapp:' + bot_token.split(':', 1)[0] + ':'
                            + fields['hash'].lower()).encode()).hexdigest()
    raw_session = request.cookies.get(COOKIE, '')
    session_hash = security.digest(raw_session)
    response = JSONResponse({'ok': True}, headers={'Cache-Control': 'private, no-store'})
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        # A scope marker must never disappear while its session still works.
        conn.execute('DELETE FROM sessions WHERE token IN ('
                     'SELECT session_hash FROM vpn_miniapp_proofs WHERE expires<=?)', (now,))
        conn.execute('DELETE FROM vpn_miniapp_proofs WHERE expires<=?', (now,))
        used = conn.execute('SELECT session_hash FROM vpn_miniapp_proofs WHERE proof_hash=?', (proof,)).fetchone()
        if used:
            current = security.session_user(conn, raw_session, now, vpn_scope=True)
            if used['session_hash'] != session_hash or not current or current['telegram_id'] != tg['id']:
                raise HTTPException(409, 'Заново откройте приложение в Telegram')
            vpn_portal.sync_telegram_profile(conn, current['id'], tg)
            return response
        if now - int(fields['auth_date']) > 300:
            raise HTTPException(401, 'Срок входа истёк. Заново откройте приложение в Telegram.')
        if conn.execute('SELECT count(*) FROM vpn_miniapp_proofs').fetchone()[0] >= 50000:
            raise HTTPException(503, 'Повторите вход позже')
        row = conn.execute('SELECT id FROM users WHERE telegram_id=?', (tg['id'],)).fetchone()
        uid = row['id'] if row else insert_user(conn, telegram_id=tg['id'], created=now)
        vpn_portal.sync_telegram_profile(conn, uid, tg)
        # An ordinary browser session never chooses the Telegram account here.
        # Reopening the Mini App rotates only its own cookie, preserving Shop.
        new_session = security.session(response, uid, conn, ttl=SESSION_TTL, cookie_name=COOKIE)
        conn.execute('INSERT INTO vpn_miniapp_proofs VALUES (?,?,?)',
                     (proof, new_session, now + SESSION_TTL))
        conn.execute('DELETE FROM sessions WHERE token=? AND EXISTS('
                     'SELECT 1 FROM vpn_miniapp_proofs WHERE session_hash=?)',
                     (session_hash, session_hash))
    if not data.defer_access:
        flow_auto_provision.after_login(uid)
    return response


def current_user(request: Request):
    require_enabled()
    with db() as conn:
        conn.execute('BEGIN')
        user = security.session_user(conn, request.cookies.get(COOKIE, ''), vpn_scope=True)
    if not user:
        raise HTTPException(401, 'Заново откройте приложение в Telegram')
    return user


def scoped_session(request):
    with db() as conn:
        return security.session_user(conn, request.cookies.get(COOKIE, ''), vpn_scope=True) is not None


@router.post('/api/auth/vpn-miniapp/logout')
def logout(request: Request):
    # Keep consumed launch proofs after logout, so the same initData cannot
    # recreate the revoked session. Never revoke an ordinary Shop cookie.
    session_hash = security.digest(request.cookies.get(COOKIE, ''))
    with db() as conn:
        conn.execute('DELETE FROM sessions WHERE token=? AND EXISTS('
                     'SELECT 1 FROM vpn_miniapp_proofs WHERE session_hash=?)',
                     (session_hash, session_hash))
    response = JSONResponse({'ok': True}, headers={'Cache-Control': 'private, no-store'})
    response.delete_cookie(COOKIE, path=c.COOKIE_PATH, secure=c.SECURE_COOKIE,
                           httponly=True, samesite='lax')
    return response
