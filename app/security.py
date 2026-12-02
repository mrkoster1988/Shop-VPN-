import hashlib
import hmac
import json
import re
import secrets
import time
from urllib.parse import parse_qsl
from fastapi import HTTPException, Request
from . import config as c
from .db import one, execute, db


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()

def password_hash(password):
    salt = secrets.token_hex(16)
    return salt + ':' + hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 600000).hex()

def password_valid(password, encoded):
    if not encoded:
        return False
    salt, expected = encoded.split(':')
    actual = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 600000).hex()
    return hmac.compare_digest(actual, expected)

def session(response, user_id, conn=None, *, ttl=604800, cookie_name='session'):
    raw = secrets.token_urlsafe(32)
    if type(ttl) is not int or not 1<=ttl<=604800:raise ValueError('Invalid session lifetime')
    if cookie_name not in ('session', 'vpn_session'):raise ValueError('Invalid session cookie')
    values = (digest(raw), user_id, int(time.time()) + ttl)
    if conn is None:
        execute('INSERT INTO sessions VALUES (?,?,?)', values)
    else:
        conn.execute('INSERT INTO sessions VALUES (?,?,?)', values)
    response.set_cookie(cookie_name, raw, max_age=ttl, httponly=True,
                        secure=c.SECURE_COOKIE, samesite='lax', path=c.COOKIE_PATH)
    return values[0]

def browser_session(response, user_id, conn, *, ttl=604800):
    token = session(response, user_id, conn, ttl=ttl)
    conn.execute('INSERT INTO shop_web_checkout_sessions(session_hash) VALUES (?)', (token,))
    return token


def session_user(conn,raw,now=None, *, vpn_scope=False):
    now = int(time.time()) if now is None else now
    token = digest(raw)
    # Cookie names are not an authorization boundary: reject a VPN token copied
    # into the ordinary Shop cookie, and require a live proof in the Mini App.
    proof = conn.execute('SELECT expires FROM vpn_miniapp_proofs WHERE session_hash=?', (token,)).fetchone()
    if vpn_scope:
        if not proof or proof['expires'] <= now:return None
    elif proof:
        return None
    row=conn.execute("""SELECT u.*,b.config_hash AS id_config_hash,w.session_hash IS NOT NULL AS browser_checkout
        FROM users u JOIN sessions s ON s.user_id=u.id LEFT JOIN shop_id_sessions b ON b.session_hash=s.token
        LEFT JOIN shop_web_checkout_sessions w ON w.session_hash=s.token
        WHERE s.token=? AND s.expires>?""",(token,now)).fetchone()
    if not row:return None
    result=dict(row)
    fingerprint=result.pop('id_config_hash')
    if fingerprint is not None:
        from . import pushok_identity
        if not pushok_identity.session_valid(conn,fingerprint):return None
    if vpn_scope:
        result['browser_checkout'] = False
    return result


def current_user(request: Request):
    with db() as conn:
        conn.execute('BEGIN')
        user=session_user(conn,request.cookies.get('session',''))
    if not user:raise HTTPException(401,'Войдите в личный кабинет')
    if request.headers.get('X-Shop-Surface') == 'telegram':
        user['telegram_checkout'] = True
    return user


def admin(request: Request):
    from .staff import authorize
    return authorize(request)

def telegram_user(raw, *, max_age=3600, token=None):
    try:
        bot_token = c.BOT_TOKEN if token is None else token
        if not isinstance(raw, str) or not 1 <= len(raw) <= 10000:
            raise ValueError()
        pairs = parse_qsl(raw, keep_blank_values=True, strict_parsing=True,
                          errors='strict', max_num_fields=50)
        data = dict(pairs)
        if len(data) != len(pairs) or not bot_token:
            raise ValueError()
        received = data.pop('hash')
        if not re.fullmatch(r'[0-9a-fA-F]{64}', received):
            raise ValueError()
        check = '\n'.join(f'{k}={v}' for k, v in sorted(data.items()))
        key = hmac.new(b'WebAppData', bot_token.encode(), hashlib.sha256).digest()
        expected = hmac.new(key, check.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, received.lower()):
            raise ValueError()
        if not re.fullmatch(r'[0-9]{1,12}', data['auth_date']):
            raise ValueError()
        age = time.time() - int(data['auth_date'])
        if age < -30 or age > max_age:
            raise ValueError()
        user = json.loads(data['user'])
        if not isinstance(user, dict) or type(user.get('id')) is not int or not 0 < user['id'] < 2**52:
            raise ValueError()
        return user
    except (ValueError, KeyError, TypeError):
        raise HTTPException(401, 'Данные Telegram недействительны или устарели')
