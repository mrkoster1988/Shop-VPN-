"""Issue primary Flow feed credentials inside the caller's write transaction."""
import re
import secrets
import time

from fastapi import HTTPException

from . import config as c
from .security import digest


TABLE = {'wg': 'flow_wireguard_links', 'xui': 'subscription_links'}
PREFIX = {'wg': '/flow/wireguard/', 'xui': '/sub/'}


def current(conn, sid, protocol):
    return conn.execute(f'SELECT * FROM {TABLE[protocol]} WHERE subscription_id=?', (sid,)).fetchone()


def write_enabled(conn, sid, protocol, *, follow_rotation=False):
    """The caller checks ownership, entitlement and the expected link version first."""
    if not conn.in_transaction:
        raise RuntimeError('Issuance requires a transaction')
    raw = secrets.token_urlsafe(32)
    values = (sid, digest(raw), c.encrypt(raw))
    if protocol == 'wg':
        conn.execute('''INSERT INTO flow_wireguard_links(subscription_id,token_hash,token_secret,enabled,version)
            VALUES (?,?,?,1,1) ON CONFLICT(subscription_id) DO UPDATE SET
            token_hash=excluded.token_hash,token_secret=excluded.token_secret,enabled=1,version=version+1''', values)
    elif protocol == 'xui':
        conn.execute('''INSERT INTO subscription_links(subscription_id,token_hash,token_secret,enabled,version,follow_rotation,created)
            VALUES (?,?,?,1,1,?,?) ON CONFLICT(subscription_id) DO UPDATE SET token_hash=excluded.token_hash,
            token_secret=excluded.token_secret,enabled=1,version=version+1,follow_rotation=excluded.follow_rotation''',
            (*values, int(follow_rotation), int(time.time())))
    else:
        raise ValueError('Unsupported feed protocol')


def url(row, protocol):
    try:
        raw = c.decrypt(row['token_secret'])
        if not isinstance(raw, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', raw) or digest(raw) != row['token_hash']:
            raise ValueError('Invalid link')
    except Exception:
        raise HTTPException(503, 'Ссылка временно недоступна') from None
    return c.PUBLIC_URL.rstrip('/') + PREFIX[protocol] + raw
