"""Account features for the isolated VPN Mini App.

Only signed Telegram profile data is imported. Phone verification is completed by
the dedicated bot after an explicit, short-lived request in the Mini App. Public
leaderboard participation is opt-in and never discloses Telegram IDs or phones.
"""
import asyncio
from collections import OrderedDict
import hashlib
from io import BytesIO
import re
import time
import unicodedata
from datetime import datetime
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from PIL import Image, ImageOps
from pydantic import BaseModel, Field, field_validator, model_validator

from . import order_progress, premium, referrals, service
from .db import db

router = APIRouter(prefix='/api/vpn-miniapp')
MOSCOW = ZoneInfo('Europe/Moscow')


def current_user(request: Request):
    # Lazy import lets authentication synchronize a profile in its transaction.
    from . import vpn_miniapp
    return vpn_miniapp.current_user(request)


def install(conn):
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS vpn_miniapp_profiles (
          user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
          telegram_name TEXT NOT NULL DEFAULT '', username TEXT NOT NULL DEFAULT '',
          photo_url TEXT NOT NULL DEFAULT '', display_name TEXT NOT NULL DEFAULT '',
          allow_public INTEGER NOT NULL DEFAULT 0 CHECK(allow_public IN (0,1)),
          phone_verified_at INTEGER, verification_requested_at INTEGER,
          verification_expires INTEGER, created INTEGER NOT NULL, updated INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS vpn_miniapp_notice_reads (
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          notice_id TEXT NOT NULL, created INTEGER NOT NULL,
          PRIMARY KEY(user_id,notice_id));
        CREATE TABLE IF NOT EXISTS vpn_miniapp_settings (
          id INTEGER PRIMARY KEY CHECK(id=1), verification_enabled INTEGER NOT NULL,
          connection_details_enabled INTEGER NOT NULL, qr_enabled INTEGER NOT NULL,
          version INTEGER NOT NULL);
        INSERT OR IGNORE INTO vpn_miniapp_settings VALUES (1,1,0,0,1);
        CREATE TABLE IF NOT EXISTS vpn_miniapp_announcement (
          id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL DEFAULT 0,
          message TEXT NOT NULL DEFAULT '');
        INSERT OR IGNORE INTO vpn_miniapp_announcement (id) VALUES (1);
        CREATE INDEX IF NOT EXISTS vpn_miniapp_referral_month
          ON referral_bindings(inviter_id,created);
    """)


class VisibilitySettings(BaseModel):
    model_config = {'extra': 'forbid'}
    verification_enabled: bool = Field(strict=True)
    connection_details_enabled: bool = Field(strict=True)
    qr_enabled: bool = Field(strict=True)
    version: int = Field(strict=True, ge=1)
    vpn_announcement_enabled: bool | None = Field(default=None, strict=True)
    vpn_announcement_text: str | None = Field(default=None, max_length=600, strict=True)


def visibility(conn):
    row = conn.execute('''SELECT s.*, a.enabled AS announcement_enabled, a.message
        FROM vpn_miniapp_settings s JOIN vpn_miniapp_announcement a ON a.id=s.id WHERE s.id=1''').fetchone()
    return {'verification_enabled': bool(row['verification_enabled']),
            'connection_details_enabled': bool(row['connection_details_enabled']),
            'qr_enabled': bool(row['qr_enabled']), 'version': row['version'],
            'vpn_announcement_enabled': bool(row['announcement_enabled']),
            'vpn_announcement_text': row['message']}


def update_visibility(data):
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        current = visibility(conn)
        if current['version'] != data.version:
            raise HTTPException(409, 'Настройки уже изменились. Обновите раздел.')
        updated = {**current, **data.model_dump(exclude_none=True)}
        updated['vpn_announcement_text'] = updated['vpn_announcement_text'].strip()
        if updated['vpn_announcement_enabled'] and not updated['vpn_announcement_text']:
            raise HTTPException(422, 'Введите текст объявления для пользователей VPN')
        if current != updated:
            conn.execute("""UPDATE vpn_miniapp_settings SET verification_enabled=?,
                connection_details_enabled=?,qr_enabled=?,version=version+1 WHERE id=1""",
                (data.verification_enabled, data.connection_details_enabled, data.qr_enabled))
            conn.execute('UPDATE vpn_miniapp_announcement SET enabled=?, message=? WHERE id=1',
                         (updated['vpn_announcement_enabled'], updated['vpn_announcement_text']))
            if not data.verification_enabled:
                conn.execute("""UPDATE vpn_miniapp_profiles SET verification_expires=NULL,
                    verification_requested_at=NULL WHERE verification_expires IS NOT NULL""")
        return visibility(conn)


def require_connection_details(*, qr=False):
    with db() as conn:
        settings = visibility(conn)
    if not settings['qr_enabled' if qr else 'connection_details_enabled']:
        raise HTTPException(404, 'QR-код недоступен' if qr else 'Ручные настройки подключения недоступны')


def add_subscription_activity(subscriptions, uid):
    """Expose the owner's last observed WG activity, without querying panels on page load."""
    if not any(sub['protocol'] == 'wg' for sub in subscriptions):
        return
    with db() as conn:
        observations = {
            row['id']: row for row in conn.execute("""
                SELECT s.id, MAX(p.seen) AS last_seen, SUM(p.total_rx) AS received,
                       SUM(p.total_tx) AS sent
                FROM subscriptions s JOIN wg_observed_peers p ON p.subscription_id=s.id
                WHERE s.user_id=? AND s.protocol='wg' GROUP BY s.id
            """, (uid,))
        }
    for sub in subscriptions:
        row = observations.get(sub['id'])
        if row is not None:
            sub.update(last_seen=row['last_seen'] or None, received=row['received'], sent=row['sent'])


def clean_name(value):
    if not isinstance(value, str):
        return ''
    # Plain text only: remove controls (including bidi/zero-width controls), and
    # collapse whitespace. The frontend still renders every name with textContent.
    return ' '.join(''.join(c for c in value if not unicodedata.category(c).startswith('C')).split())[:64]


def safe_photo_url(value):
    if not isinstance(value, str) or len(value) > 2048:
        return ''
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or '').lower()
        trusted = (host == 't.me' and parsed.path.startswith('/i/userpic/')) or host == 'telegram.org' or host.endswith('.telegram.org')
        if (parsed.scheme != 'https' or not trusted or parsed.username or parsed.password
                or parsed.port not in (None, 443) or parsed.fragment
                or any(ord(c) < 33 for c in value)):
            return ''
    except ValueError:
        return ''
    return value


def sync_telegram_profile(conn, user_id, telegram_user):
    """Call only with server-verified Telegram initData, in the login transaction."""
    name = clean_name(' '.join(clean_name(telegram_user.get(k)) for k in ('first_name', 'last_name')))
    username = telegram_user.get('username', '')
    if not isinstance(username, str) or not re.fullmatch(r'[A-Za-z0-9_]{1,32}', username):
        username = ''
    now = int(time.time())
    conn.execute("""INSERT INTO vpn_miniapp_profiles
        (user_id,telegram_name,username,photo_url,created,updated) VALUES (?,?,?,?,?,?)
        ON CONFLICT(user_id) DO UPDATE SET telegram_name=excluded.telegram_name,
          username=excluded.username,photo_url=excluded.photo_url,updated=excluded.updated""",
        (user_id, name, username, safe_photo_url(telegram_user.get('photo_url')), now, now))


def profile_for(conn, user):
    row = conn.execute('SELECT * FROM vpn_miniapp_profiles WHERE user_id=?', (user['id'],)).fetchone()
    if row is None:
        raise HTTPException(401, 'Заново откройте приложение в Telegram')
    expires = row['verification_expires']
    settings = visibility(conn)
    verified_at = row['phone_verified_at'] if settings['verification_enabled'] else None
    return {
        'id': user['id'], 'telegram_id': user['telegram_id'], 'registered_at': user['created'],
        'display_name': row['display_name'] or row['telegram_name'] or 'Пользователь',
        'username': row['username'], 'photo_url': row['photo_url'], 'avatar_url': row['photo_url'],
        'allow_public': bool(row['allow_public']), 'phone_verified': verified_at is not None,
        'phone_verified_at': verified_at,
        'verification_enabled': settings['verification_enabled'],
        'connection_details_enabled': settings['connection_details_enabled'],
        'qr_enabled': settings['qr_enabled'],
        'vpn_announcement_enabled': settings['vpn_announcement_enabled'],
        'vpn_announcement_text': settings['vpn_announcement_text'] if settings['vpn_announcement_enabled'] else '',
        'verification_expires': expires if expires and expires > time.time() else None,
    }


@router.get('/profile')
def profile(user=Depends(current_user)):
    with db() as conn:
        return profile_for(conn, user)


AVATAR_BYTES_LIMIT = 256 * 1024
_avatar_cache = OrderedDict()
_avatar_pending = {}


async def _telegram_profile_avatar(telegram_id):
    from . import vpn_miniapp, vpn_sales

    async with httpx.AsyncClient(timeout=4, follow_redirects=False) as client:
        result = await vpn_sales.call('getUserProfilePhotos', {'user_id': telegram_id, 'limit': 1}, client=client)
        photos = result.get('photos') if isinstance(result, dict) else None
        if not isinstance(photos, list) or not photos or not isinstance(photos[0], list) or not photos[0]:
            return None
        photo = photos[0][0]
        if not isinstance(photo, dict) or not isinstance(photo.get('file_id'), str):
            return None
        info = await vpn_sales.call('getFile', {'file_id': photo['file_id']}, client=client)
        path = info.get('file_path', '') if isinstance(info, dict) else ''
        if not isinstance(path, str) or not re.fullmatch(r'photos/[A-Za-z0-9_-]+\.(?:jpg|jpeg|png|webp)', path):
            return None
        url = 'https://api.telegram.org/file/bot' + vpn_miniapp.token() + '/' + path
        raw = bytearray()
        async with client.stream('GET', url) as response:
            response.raise_for_status()
            async for chunk in response.aiter_bytes(chunk_size=8192):
                if len(raw) + len(chunk) > AVATAR_BYTES_LIMIT:
                    return None
                raw.extend(chunk)

    with Image.open(BytesIO(raw), formats=('JPEG', 'PNG', 'WEBP')) as photo:
        if photo.width * photo.height > 640 * 640:
            return None
        image = ImageOps.fit(photo.convert('RGB'), (128, 128))
        output = BytesIO()
        image.save(output, 'WEBP', quality=82)
        return output.getvalue()


async def _load_avatar(key, telegram_id):
    try:
        try:
            image = await _telegram_profile_avatar(telegram_id)
        except (httpx.HTTPError, RuntimeError, ValueError, TypeError, KeyError, OSError, Image.DecompressionBombError):
            image = None
        _avatar_cache[key] = (time.monotonic() + (900 if image else 60), image)
        _avatar_cache.move_to_end(key)
        while len(_avatar_cache) > 256:
            _avatar_cache.popitem(last=False)
        return image
    finally:
        _avatar_pending.pop(key, None)


@router.get('/profile/avatar')
async def avatar(user=Depends(current_user)):
    from . import vpn_miniapp

    # Only the current account may request a photo. Never expose a Telegram
    # credential, file URL, or upstream error to the browser or logs.
    telegram_id = user['telegram_id']
    key = (hashlib.sha256(vpn_miniapp.token().encode()).digest(), telegram_id)
    cached = _avatar_cache.get(key)
    if cached and cached[0] > time.monotonic():
        _avatar_cache.move_to_end(key)
        image = cached[1]
    else:
        pending = _avatar_pending.get(key)
        if pending is None:
            if len(_avatar_pending) >= 8:
                return Response(status_code=503)
            pending = _avatar_pending[key] = asyncio.create_task(_load_avatar(key, telegram_id))
        # Home, profile and subscription cards can ask for the same photo
        # together. Closing one of those views must not cancel the shared load.
        image = await asyncio.shield(pending)

    if image is None:
        return Response(status_code=404)
    return Response(image, media_type='image/webp')


class ProfileUpdate(BaseModel):
    model_config = {'extra': 'forbid'}
    display_name: str | None = Field(default=None, min_length=1, max_length=64, strict=True)
    allow_public: bool | None = Field(default=None, strict=True)

    @field_validator('display_name')
    @classmethod
    def validate_name(cls, value):
        if value is not None:
            value = clean_name(value)
            if not value:
                raise ValueError('Укажите имя')
        return value

    @model_validator(mode='after')
    def not_empty(self):
        if self.display_name is None and self.allow_public is None:
            raise ValueError('Укажите изменение профиля')
        return self


@router.patch('/profile')
def update_profile(data: ProfileUpdate, user=Depends(current_user)):
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        profile_for(conn, user)
        if data.display_name is not None:
            conn.execute('UPDATE vpn_miniapp_profiles SET display_name=?,updated=? WHERE user_id=?',
                         (data.display_name, int(time.time()), user['id']))
        if data.allow_public is not None:
            conn.execute('UPDATE vpn_miniapp_profiles SET allow_public=?,updated=? WHERE user_id=?',
                         (int(data.allow_public), int(time.time()), user['id']))
        return profile_for(conn, user)


@router.post('/profile/verification/request')
def request_verification(user=Depends(current_user)):
    now = int(time.time())
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        current = profile_for(conn, user)
        if not current['verification_enabled']:
            raise HTTPException(404, 'Верификация отключена')
        if current['phone_verified']:
            return {'ok': True, 'phone_verified': True, 'expires': None}
        expires = current['verification_expires']
        if not expires:
            expires = now + 300
            conn.execute('UPDATE vpn_miniapp_profiles SET verification_requested_at=?,verification_expires=? WHERE user_id=?',
                         (now, expires, user['id']))
        return {'ok': True, 'phone_verified': False, 'expires': expires}


def verify_contact(telegram_id, contact, *, message_date):
    """Accept only the dedicated bot's non-forwarded private contact update.

    The worker checks chat/sender provenance before this call. This helper also
    checks contact ownership and the message's date against the current intent.
    Raw phone numbers are validated transiently and are never stored.
    """
    now = int(time.time())
    if (type(telegram_id) is not int or not 0 < telegram_id < 2**52
            or not isinstance(contact, dict) or type(contact.get('user_id')) is not int
            or contact['user_id'] != telegram_id or type(message_date) is not int
            or message_date > now + 30):
        return False
    phone = contact.get('phone_number')
    if not isinstance(phone, str) or not re.fullmatch(r'\+?[0-9]{7,15}', phone):
        return False
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        changed = conn.execute("""UPDATE vpn_miniapp_profiles SET phone_verified_at=?,
            verification_requested_at=NULL,verification_expires=NULL,updated=?
            WHERE user_id=(SELECT id FROM users WHERE telegram_id=?)
              AND phone_verified_at IS NULL AND verification_requested_at<=?
              AND verification_expires>=? AND verification_expires>?
              AND EXISTS(SELECT 1 FROM vpn_miniapp_settings WHERE id=1 AND verification_enabled=1)""",
            (now, now, telegram_id, message_date, message_date, now)).rowcount
    return changed == 1


def month_window(now=None):
    stamp = time.time() if now is None else now
    local = datetime.fromtimestamp(stamp, MOSCOW)
    start = local.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    end = start.replace(year=start.year + 1, month=1) if start.month == 12 else start.replace(month=start.month + 1)
    return start.strftime('%Y-%m'), int(start.timestamp()), int(end.timestamp())


@router.get('/leaders')
def leaders(user=Depends(current_user)):
    month, start, end = month_window()
    with db() as conn:
        conn.execute('BEGIN')
        rows = conn.execute("""SELECT p.display_name,p.telegram_name,p.photo_url,p.phone_verified_at,
            count(*) AS invited FROM referral_bindings b
            JOIN vpn_miniapp_profiles p ON p.user_id=b.inviter_id
            WHERE p.allow_public=1 AND b.created>=? AND b.created<?
            GROUP BY b.inviter_id ORDER BY invited DESC,min(b.created),b.inviter_id LIMIT 10""",
            (start, end)).fetchall()
        verification_enabled = visibility(conn)['verification_enabled']
        own_count = conn.execute('SELECT count(*) FROM referral_bindings WHERE inviter_id=? AND created>=? AND created<?',
                                 (user['id'], start, end)).fetchone()[0]
    return {'month': month, 'own_count': own_count, 'items': [
        {'rank': rank, 'display_name': row['display_name'] or row['telegram_name'] or 'Пользователь',
         'photo_url': row['photo_url'], 'avatar_url': row['photo_url'],
         'phone_verified': verification_enabled and row['phone_verified_at'] is not None, 'invited': row['invited']}
        for rank, row in enumerate(rows, 1)]}


def referral_summary(user, value=None):
    from . import vpn_miniapp
    result = dict(referrals.summary(user) if value is None else value)
    # Bot /start creates a WebApp button with ?ref=...; opening an invitation
    # alone never binds it. The Mini App asks for the actual policy consent.
    result['url'] = ('https://t.me/' + vpn_miniapp.bot_username() + '?start=vpnref_' + result['code']) if result['code'] else None
    return result


@router.get('/referrals')
def get_referrals(user=Depends(current_user)):
    return referral_summary(user)


@router.post('/referrals/code')
async def create_referral(user=Depends(current_user)):
    async with service.lock:
        return referral_summary(user, referrals.code(user))


@router.post('/referrals/bind')
async def bind_referral(data: referrals.Bind, user=Depends(current_user)):
    async with service.lock:
        result = referral_summary(user, referrals.bind(user, data))
    from . import flow_auto_provision
    flow_auto_provision.after_login(user['id'])
    return result


def _notice_id(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _notices(conn, user_id):
    """Current account events, without provider errors, tokens or payment URLs."""
    items = []
    orders = conn.execute("""SELECT id,plan_name,status,kind,method,attempts,created
        FROM orders WHERE user_id=? ORDER BY created DESC,id DESC LIMIT 40""", (user_id,)).fetchall()
    for row in orders:
        order = dict(row)
        progress = order_progress.public(order)
        items.append({
            'id': _notice_id('order:' + row['id'] + ':' + row['status'] + ':' + progress['stage']),
            'title': progress['title'],
            'text': (row['plan_name'] + '. ' if row['plan_name'] else '') + progress['message'],
            # This is a current-status snapshot. The order's creation is not
            # the time of a later payment or activation notification.
            'created': None, 'order_created': row['created'], 'view': 'history',
        })
    for row in conn.execute('SELECT id,state,expires FROM subscriptions WHERE user_id=? ORDER BY id', (user_id,)):
        current_state = 'expired' if row['state'] == 'active' and row['expires'] <= time.time() else row['state']
        title = {'active': 'Подписка активна', 'expired': 'Срок подписки закончился',
                 'revoked': 'Подписка отозвана', 'pending': 'Готовим подключение'}.get(current_state, 'Состояние подписки')
        if current_state == 'active' and row['expires'] == premium.NO_EXPIRY:
            message = 'Бессрочный Premium активен. Продлевать подписку не нужно.'
        elif current_state == 'active':
            date = datetime.fromtimestamp(row['expires'], MOSCOW).strftime('%d.%m.%Y')
            message = 'Доступ действует до ' + date + '. Откройте подписку, чтобы подключиться.'
        elif current_state == 'expired':
            message = 'Выберите тариф, чтобы продлить доступ.'
        elif current_state == 'revoked':
            message = 'Прежний профиль подключения отключён. Поддержка поможет уточнить причину.'
        else:
            message = 'Проверьте состояние подключения в разделе подписок.'
        items.append({'id': _notice_id(f"sub:{row['id']}:{current_state}:{row['expires']}"),
                      'title': title, 'text': message, 'created': None, 'view': 'subscriptions'})
    read = {row[0] for row in conn.execute('SELECT notice_id FROM vpn_miniapp_notice_reads WHERE user_id=?', (user_id,))}
    for item in items:
        item['unread'] = item['id'] not in read
    return items


@router.get('/notifications')
def notifications(user=Depends(current_user)):
    with db() as conn:
        conn.execute('BEGIN')
        items = _notices(conn, user['id'])
    return {'items': items, 'unread': sum(item['unread'] for item in items)}


class ReadNotices(BaseModel):
    model_config = {'extra': 'forbid'}
    ids: list[str] = Field(min_length=1, max_length=100)

    @field_validator('ids')
    @classmethod
    def valid_ids(cls, values):
        if any(not re.fullmatch(r'[a-f0-9]{64}', value) for value in values):
            raise ValueError('Недопустимое уведомление')
        return list(dict.fromkeys(values))


@router.post('/notifications/read')
def mark_notifications(data: ReadNotices, user=Depends(current_user)):
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        available = {item['id'] for item in _notices(conn, user['id'])}
        if not set(data.ids) <= available:
            raise HTTPException(404, 'Уведомление не найдено. Обновите список.')
        now = int(time.time())
        conn.executemany('INSERT INTO vpn_miniapp_notice_reads(user_id,notice_id,created) VALUES (?,?,?) '
                         'ON CONFLICT(user_id,notice_id) DO UPDATE SET created=excluded.created',
                         ((user['id'], value, now) for value in data.ids))
        # Keep read history bounded. Older events may become unread if revisited
        # after this retention window; account history itself is unaffected.
        conn.execute('DELETE FROM vpn_miniapp_notice_reads WHERE user_id=? AND created<?',
                     (user['id'], now - 180 * 86400))
    return {'ok': True}
