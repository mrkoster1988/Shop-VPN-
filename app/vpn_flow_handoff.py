"""One-use handoff from an authenticated VPN Mini App to the installed Flow app."""
import secrets
import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from . import flow_wireguard, security, servers, vpn_miniapp, wg_fleet
from .db import db

router = APIRouter()
TTL = 120
PER_SUBSCRIPTION = 4
PER_SESSION = 64


class Redeem(BaseModel):
    model_config = {'extra': 'forbid'}
    ticket: str = Field(strict=True, min_length=47, max_length=47, pattern=r'^pv1\.[A-Za-z0-9_-]{43}$')


def _ready(conn, sid, uid, now):
    row = conn.execute('''SELECT protocol,state,expires,primary_key_state,server_id,
        secret IS NOT NULL AND secret!='' AS has_secret FROM subscriptions WHERE id=? AND user_id=?''',
        (sid, uid)).fetchone()
    if row is None:
        raise HTTPException(404, 'Подписка не найдена')
    if (row['protocol'] != 'wg' or row['state'] != 'active' or row['expires'] <= now
            or row['primary_key_state'] != 'active' or not row['has_secret']
            or servers.detached_server(row['server_id'], conn) or wg_fleet.revocation_requested(conn, sid)):
        raise HTTPException(409, 'Подписка не готова к подключению в Flow')


@router.post('/api/vpn-miniapp/subscriptions/{sid}/flow/connect')
def issue(sid: str, request: Request):
    vpn_miniapp.require_enabled()
    cookie = request.cookies.get(vpn_miniapp.COOKIE, '')
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        now = int(time.time())
        user = security.session_user(conn, cookie, now, vpn_scope=True)
        if not user:
            raise HTTPException(401, 'Заново откройте приложение в Telegram')
        _ready(conn, sid, user['id'], now)
        link = flow_wireguard.current_link(conn, sid)
        conn.execute('DELETE FROM vpn_flow_handoffs WHERE expires<=?', (now,))
        # Keep a few recent offers usable across overlapping page renders. Both
        # bounds are enforced under the same lock as insertion and redemption.
        session_hash = security.digest(cookie)
        conn.execute('''DELETE FROM vpn_flow_handoffs WHERE rowid IN (SELECT rowid FROM vpn_flow_handoffs
            WHERE session_hash=? AND subscription_id=? ORDER BY rowid DESC LIMIT -1 OFFSET ?)''',
            (session_hash, sid, PER_SUBSCRIPTION - 1))
        conn.execute('''DELETE FROM vpn_flow_handoffs WHERE rowid IN (SELECT rowid FROM vpn_flow_handoffs
            WHERE session_hash=? ORDER BY rowid DESC LIMIT -1 OFFSET ?)''',
            (session_hash, PER_SESSION - 1))
        ticket = 'pv1.' + secrets.token_urlsafe(32)
        expires = now + TTL
        conn.execute('''INSERT INTO vpn_flow_handoffs(ticket_hash,session_hash,user_id,subscription_id,link_version,expires)
            VALUES (?,?,?,?,?,?)''', (security.digest(ticket), session_hash, user['id'], sid,
                                       link['version'] if link else 0, expires))
    return {'url': 'https://pushok.shop/flow/connect#ticket=' + ticket, 'expires_at': expires}


@router.post('/api/flow/miniapp/redeem')
def redeem(data: Redeem):
    vpn_miniapp.require_enabled()
    hashed = security.digest(data.ticket)
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        now = int(time.time())
        record = conn.execute('''SELECT h.* FROM vpn_flow_handoffs h
            JOIN sessions s ON s.token=h.session_hash AND s.user_id=h.user_id
            JOIN vpn_miniapp_proofs p ON p.session_hash=s.token
            WHERE h.ticket_hash=? AND h.expires>? AND s.expires>? AND p.expires>?''',
            (hashed, now, now, now)).fetchone()
        if not record:
            raise HTTPException(404, 'Билет подключения недоступен. Откройте Mini App снова.')
        sid = record['subscription_id']
        _ready(conn, sid, record['user_id'], now)
        link = flow_wireguard.current_link(conn, sid)
        if (link['version'] if link else 0) != record['link_version']:
            raise HTTPException(409, 'Подписка изменилась. Откройте Mini App снова.')
        if not link or not link['enabled']:
            flow_wireguard.issue_link_locked(conn, sid)
            link = flow_wireguard.current_link(conn, sid)
        url = flow_wireguard.enabled_link_url(link)
        conn.execute('DELETE FROM vpn_flow_handoffs WHERE ticket_hash=?', (hashed,))
    return {'subscription_url': url}
