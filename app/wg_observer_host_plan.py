"""Short-lived, actor-bound reviews of an observer host batch.

This module performs no network calls and stores no plan. Catalogue evidence is
an observation of a tag/commit, not an execution pin for the 2.036 host agent.
"""
from contextlib import contextmanager
import hashlib
import hmac
import json
import re
import time

from cryptography.fernet import InvalidToken
from fastapi import HTTPException

from . import config as c, wg_observer_hosts as hosts
from .updates import RELEASES_URL, version as release_version


SCHEMA_VERSION = 1
TOKEN_TTL_SECONDS = 180
EVIDENCE_FRESH_SECONDS = 180
MAX_TOKEN_LENGTH = 2048
TOKEN_PURPOSE = 'pushok-observer-host-plan-v1'


def _reject(code, status=409):
    hosts._reject('plan_' + code, status)


def _hash(value):
    return hashlib.sha256(hosts._json(value).encode()).hexdigest()


@contextmanager
def _read_snapshot(conn):
    owns = not conn.in_transaction
    if owns:
        conn.execute('BEGIN')
    try:
        yield
    finally:
        if owns:
            conn.rollback()


def _actor(actor):
    if not isinstance(actor, str) or re.fullmatch('[A-Za-z0-9:_-]{1,100}', actor) is None:
        _reject('invalid', 422)
    return actor


def _evidence(value, tag, now):
    if tag is None:
        if value is not None:
            _reject('not_ready')
        return None
    if (not isinstance(value, dict) or set(value) != {'tag', 'commit', 'published_at', 'checked_at', 'url'}
            or value.get('tag') != tag or not isinstance(value.get('commit'), str)
            or re.fullmatch('[0-9a-f]{40}', value['commit']) is None
            or type(value.get('published_at')) is not int or type(value.get('checked_at')) is not int
            or not 0 < value['published_at'] <= value['checked_at']
            or not 0 <= now - value['checked_at'] <= EVIDENCE_FRESH_SECONDS
            or value.get('url') != RELEASES_URL + '/tag/' + tag):
        _reject('not_ready')
    return dict(value)


def _release_identity(value):
    return None if value is None else {key: value[key] for key in ('tag', 'commit', 'published_at', 'url')}


def _calculate(conn, payload, now, *, token=False):
    hosts._fields(payload, {'id', 'version', 'items'}, {'plan_token'} if token else ())
    host = hosts._checked_host(conn, payload)
    prepared = hosts._prepare_queue(conn, host, payload['items'], now)
    variants = {(item[1], item[2]) for item in prepared}
    if len(variants) != 1:
        hosts._reject('invalid', 422)
    action, tag = next(iter(variants))
    signatures, bindings = [], hosts._Bindings(conn)
    for item in prepared:
        row = conn.execute("""SELECT id,kind,name,binding,fingerprint,status,release
            FROM wg_observer_installations WHERE host_id=? AND id=?""", (host['id'], item[0])).fetchone()
        known = row['release']
        if tag is not None and known is not None and release_version(tag) < release_version(known):
            _reject('not_ready')
        signature = dict(row)
        signature['binding'] = json.loads(signature['binding'])
        signature['assignment'] = bindings.current(row['kind'], signature['binding'])[1]
        signatures.append(signature)
    identity = {key: host[key] for key in ('id', 'version', 'generation', 'status')}
    # Counters, contact timestamps and timer activity may advance naturally
    # between review and confirmation. Current freshness is always rechecked.
    return host, tag, _hash([identity, signatures]), _hash(payload['items'])


def _token(payload, actor, now):
    _actor(actor)
    token = payload.get('plan_token') if isinstance(payload, dict) else None
    if (not isinstance(token, str) or not 1 <= len(token) <= MAX_TOKEN_LENGTH
            or re.fullmatch(r'[A-Za-z0-9_-]+={0,2}', token) is None):
        _reject('invalid', 422)
    try:
        receipt = json.loads(c.decrypt(token))
    except (InvalidToken, ValueError, TypeError, UnicodeError):
        _reject('invalid', 422)
    fields = {'purpose', 'schema_version', 'actor', 'host_id', 'host_version', 'host_generation',
              'items_hash', 'fingerprint', 'release_check', 'issued_at', 'expires_at'}
    if (not isinstance(receipt, dict) or set(receipt) != fields
            or receipt['purpose'] != TOKEN_PURPOSE or type(receipt['schema_version']) is not int
            or receipt['schema_version'] != SCHEMA_VERSION
            or not isinstance(receipt['actor'], str) or receipt['actor'] != actor
            or not isinstance(receipt['host_id'], str)
            or type(receipt['host_version']) is not int or not 1 <= receipt['host_version'] <= hosts.MAX_INTEGER
            or type(receipt['host_generation']) is not int or not 1 <= receipt['host_generation'] <= hosts.MAX_INTEGER
            or type(receipt['issued_at']) is not int or not 0 < receipt['issued_at'] <= now
            or type(receipt['expires_at']) is not int
            or receipt['expires_at'] != receipt['issued_at'] + TOKEN_TTL_SECONDS
            or not isinstance(receipt['items_hash'], str) or re.fullmatch('[0-9a-f]{64}', receipt['items_hash']) is None
            or not isinstance(receipt['fingerprint'], str) or re.fullmatch('[0-9a-f]{64}', receipt['fingerprint']) is None):
        _reject('invalid', 422)
    if now >= receipt['expires_at']:
        _reject('expired')
    return receipt


def _checked(conn, payload, actor, now):
    receipt = _token(payload, actor, now)
    try:
        host, tag, fingerprint, inputs_hash = _calculate(conn, payload, now, token=True)
    except HTTPException as error:
        if error.status_code in (404, 409):
            _reject('changed')
        raise
    if ((host['id'], host['version'], host['generation']) !=
            (receipt['host_id'], receipt['host_version'], receipt['host_generation'])
            or not hmac.compare_digest(inputs_hash, receipt['items_hash'])
            or not hmac.compare_digest(fingerprint, receipt['fingerprint'])):
        _reject('changed')
    _evidence(receipt['release_check'], tag, receipt['issued_at'])
    return receipt, tag


def preflight(conn, action, payload, actor):
    """Read-only fences before catalogue access; legacy actions remain local."""
    if action not in ('observer_host_plan', 'observer_host_batch_cancel', 'observer_host_jobs'):
        return None
    if action == 'observer_host_jobs' and (not isinstance(payload, dict) or 'plan_token' not in payload):
        return None
    with _read_snapshot(conn):
        now = int(time.time())
        if action == 'observer_host_batch_cancel':
            hosts._fields(payload, {'id', 'version', 'batch_id', 'batch_version'})
            hosts._checked_batch(conn, hosts._checked_host(conn, payload), payload)
            return None
        if action == 'observer_host_plan':
            _actor(actor)
            return _calculate(conn, payload, now)[1]
        return _checked(conn, payload, actor, now)[1]


def build(conn, payload, actor, release_check):
    _actor(actor)
    with _read_snapshot(conn):
        now = int(time.time())
        host, tag, fingerprint, inputs_hash = _calculate(conn, payload, now)
        evidence = _evidence(release_check, tag, now)
        receipt = {'purpose': TOKEN_PURPOSE, 'schema_version': SCHEMA_VERSION, 'actor': actor,
                   'host_id': host['id'], 'host_version': host['version'], 'host_generation': host['generation'],
                   'items_hash': inputs_hash, 'fingerprint': fingerprint, 'release_check': evidence,
                   'issued_at': now, 'expires_at': now + TOKEN_TTL_SECONDS}
        token = c.encrypt(hosts._json(receipt))
        if len(token) > MAX_TOKEN_LENGTH:
            _reject('invalid', 422)
        plan = {'schema_version': SCHEMA_VERSION, 'host_id': host['id'], 'host_version': host['version'],
                'host_generation': host['generation'], 'generated_at': now, 'expires_at': now + TOKEN_TTL_SECONDS,
                'read_only': True, 'stop_on_failure': True, 'can_start': True,
                'items': json.loads(hosts._json(payload['items'])), 'release_check': evidence,
                'commit_pinned': False, 'plan_token': token}
        return {'host': hosts._host_public(conn, host, hosts._Bindings(conn), now), 'plan': plan}


def verify(conn, payload, actor, release_check):
    if not conn.in_transaction:
        raise RuntimeError('ObserverPlanVerificationRequiresTransaction')
    now = int(time.time())
    receipt, tag = _checked(conn, payload, actor, now)
    current = _evidence(release_check, tag, now)
    if _release_identity(current) != _release_identity(receipt['release_check']):
        _reject('changed')
