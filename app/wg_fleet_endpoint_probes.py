"""Independent enrollment and authenticated reports for optional WG endpoints."""
import hashlib
import hmac
import json
import re
import secrets
import time
import uuid
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field

from . import config as c
from . import wg_fleet_endpoint_health as health
from .db import db


router = APIRouter(prefix='/api/admin/wg-fleet/endpoint-probes')
REPORT_SUFFIX = '/api/admin/wg-fleet/endpoint-probes/report'
MAX_REPORT_BYTES = 4096


class Target(BaseModel):
    model_config = {'extra': 'forbid'}
    id: str = Field(min_length=1, max_length=100)
    version: int = Field(ge=1, strict=True)
    endpoint_id: str = Field(min_length=1, max_length=100)
    endpoint_version: int = Field(ge=1, strict=True)


class Revoke(Target):
    probe_id: str = Field(min_length=1, max_length=100)
    generation: int = Field(ge=1, strict=True)


def create_schema(conn):
    health.create_schema(conn)
    conn.execute('''CREATE TABLE IF NOT EXISTS wg_fleet_endpoint_probe_tokens (
        endpoint_id TEXT PRIMARY KEY REFERENCES wg_fleet_endpoint_probes(endpoint_id),
        probe_id TEXT NOT NULL,token_hash TEXT NOT NULL UNIQUE,created INTEGER NOT NULL)''')


def _tls():
    if not c.SECURE_COOKIE or urlsplit(c.PUBLIC_URL).scheme != 'https':
        raise HTTPException(409, 'Передача ключа проверки требует HTTPS.')


def _target(conn, data, *, enabled=True):
    current = health.target(conn, data.endpoint_id)
    if not current or current['server_id'] != data.id or current['protocol'] != 'wg':
        raise HTTPException(404, 'Дополнительный адрес не найден.')
    if current['server_version'] != data.version or current['version'] != data.endpoint_version:
        raise HTTPException(409, 'Версия изменилась. Обновите список.')
    archived = conn.execute('SELECT archived FROM wg_fleet_nodes WHERE server_id=?', (data.id,)).fetchone()
    if enabled and (not current['enabled'] or (archived and archived[0])):
        raise HTTPException(409, 'wg_fleet_endpoint_observer_inactive')
    return current


def _binding_current(conn, endpoint_id):
    current = health.target(conn, endpoint_id)
    registration = health._one(conn, 'SELECT * FROM wg_fleet_endpoint_probes WHERE endpoint_id=?', (endpoint_id,))
    if not health._registration_current(registration, current):
        raise HTTPException(409, 'wg_fleet_endpoint_observer_changed')
    archived = conn.execute('SELECT archived FROM wg_fleet_nodes WHERE server_id=?', (current['server_id'],)).fetchone()
    if archived and archived[0]:
        raise HTTPException(409, 'wg_fleet_endpoint_observer_inactive')
    return current, registration


def _setup(conn, endpoint_id):
    _tls()
    current, registration = _binding_current(conn, endpoint_id)
    token = conn.execute('SELECT probe_id FROM wg_fleet_endpoint_probe_tokens WHERE endpoint_id=?', (endpoint_id,)).fetchone()
    if not token or token[0] != registration['probe_id']:
        raise HTTPException(409, 'wg_fleet_endpoint_observer_inactive')
    report_url = c.PUBLIC_URL.rstrip('/') + REPORT_SUFFIX
    return {
        'schema_version': 2, 'report_url': report_url,
        'assignment_url': report_url.removesuffix('/report') + '/assignment',
        'config_template': {
            'schema_version': 2,
            **{key: registration[key] for key in health.BINDING_FIELDS},
            'endpoint': {key: current[key] for key in ('family', 'address', 'port')},
            'namespace': '<EXISTING_DEDICATED_NAMESPACE>',
            'interface': '<EXISTING_WG_INTERFACE>',
            'server_public_key': '<WG_SERVER_PUBLIC_KEY>',
            'client_public_key': '<DEDICATED_TECHNICAL_PEER_PUBLIC_KEY>',
            'inner_ipv4': {'dns_server': '<IPV4_DNS_SERVER>',
                           'https_url': '<HTTPS_CONTROL_URL>', 'https_status': 200},
            'inner_ipv6': None,
            'report_url': report_url, 'token_file': '<PRIVATE_ENDPOINT_PROBE_TOKEN_FILE>',
            'state_file': '<SEPARATE_PERSISTENT_ENDPOINT_SEQUENCE_FILE>',
        },
        'instructions': [
            'Подготовьте отдельный технический peer и namespace для этого дополнительного адреса.',
            'Не используйте ключ платного пользователя или peer действующего наблюдателя основного адреса.',
            'Настройте указанный числовой endpoint заранее: runner не меняет WireGuard, интерфейсы и маршруты.',
            'Для проверки IPv6 внутри туннеля заполните inner_ipv6 отдельно; null означает неизвестный результат.',
            'Храните токен отдельно в файле 0600 и сохраняйте sequence при повторной установке.',
            'Сначала выполните --no-submit, затем установите периодический запуск по WG-FLEET-ENDPOINT-PROBE.md.',
        ],
    }


def execute(conn, action, payload):
    """Called only by the existing owner-authorized, transactional executor."""
    data = (Revoke if action == 'endpoint_probe_revoke' else Target).model_validate(payload)
    current = _target(conn, data, enabled=action != 'endpoint_probe_revoke')
    if action == 'endpoint_probe_setup':
        return {'setup': _setup(conn, current['id'])}
    if action == 'endpoint_probe_enroll':
        _tls()
        previous = conn.execute('SELECT generation FROM wg_fleet_endpoint_probes WHERE endpoint_id=?', (current['id'],)).fetchone()
        probe_id, token = str(uuid.uuid4()), secrets.token_urlsafe(48)
        enrollment = health.register(conn, current, probe_id, previous[0] + 1 if previous else 1)
        conn.execute('''INSERT INTO wg_fleet_endpoint_probe_tokens VALUES (?,?,?,?)
            ON CONFLICT(endpoint_id) DO UPDATE SET probe_id=excluded.probe_id,
            token_hash=excluded.token_hash,created=excluded.created''',
            (current['id'], probe_id, hashlib.sha256(token.encode()).hexdigest(), int(time.time())))
        return {'endpoint_probe': health.summary(conn, current['id']),
                'enrollment': {**enrollment, 'token': token}, 'setup': _setup(conn, current['id'])}
    if action == 'endpoint_probe_revoke':
        try:
            health.revoke(conn, current['id'], data.probe_id, data.generation)
        except health.EndpointHealthError:
            raise HTTPException(409, 'wg_fleet_endpoint_observer_changed') from None
        conn.execute('DELETE FROM wg_fleet_endpoint_probe_tokens WHERE endpoint_id=?', (current['id'],))
        return {'endpoint_probe': health.summary(conn, current['id'])}
    raise HTTPException(422, 'Неизвестное действие.')


def cached_response(conn, action, result):
    """Validate a decrypted enrollment receipt before returning its token again."""
    if action == 'endpoint_probe_revoke':
        return {'endpoint_probe': health.summary(conn, result['endpoint_probe']['endpoint_id'])}
    if action != 'endpoint_probe_enroll':
        raise HTTPException(409, 'wg_fleet_endpoint_observer_receipt_unavailable')
    _tls()
    try:
        enrollment = result['enrollment']
        current, registration = _binding_current(conn, enrollment['endpoint_id'])
        token = health._one(conn, 'SELECT * FROM wg_fleet_endpoint_probe_tokens WHERE endpoint_id=?', (current['id'],))
        if (any(enrollment[key] != registration[key] for key in health.BINDING_FIELDS)
                or not token or token['probe_id'] != registration['probe_id']
                or not hmac.compare_digest(token['token_hash'], hashlib.sha256(enrollment['token'].encode()).hexdigest())):
            raise ValueError()
    except (ValueError, KeyError, TypeError, HTTPException):
        raise HTTPException(409, 'wg_fleet_endpoint_observer_receipt_unavailable') from None
    return {**result, 'endpoint_probe': health.summary(conn, current['id']), 'setup': _setup(conn, current['id'])}


def _auth(conn, request):
    header = request.headers.get('authorization', '')
    if not header.startswith('Bearer ') or not re.fullmatch(r'[A-Za-z0-9_-]{32,200}', header[7:]):
        raise HTTPException(401, 'Недействительный ключ проверки.')
    row = health._one(conn, '''SELECT t.* FROM wg_fleet_endpoint_probe_tokens t
        JOIN wg_fleet_endpoint_probes p ON p.endpoint_id=t.endpoint_id AND p.probe_id=t.probe_id
        WHERE token_hash=? AND p.revoked_at IS NULL''', (hashlib.sha256(header[7:].encode()).hexdigest(),))
    if row is None:
        raise HTTPException(401, 'Недействительный ключ проверки.')
    return row


@router.get('/assignment')
async def assignment(request: Request, response: Response):
    response.headers['Cache-Control'] = 'private, no-store'
    with db() as conn:
        conn.execute('BEGIN')
        source = _auth(conn, request)
        current, registration = _binding_current(conn, source['endpoint_id'])
        return {'schema_version': 2,
                **{key: registration[key] for key in health.BINDING_FIELDS},
                'endpoint': {key: current[key] for key in ('family', 'address', 'port')}}


@router.post('/report')
async def report(request: Request, response: Response):
    response.headers['Cache-Control'] = 'private, no-store'
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > MAX_REPORT_BYTES:
            raise HTTPException(413, 'Слишком большой отчёт.')
        raw.extend(chunk)
    def unique_object(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError()
            value[key] = item
        return value
    def invalid_constant(value):
        raise ValueError()
    try:
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object,
                          parse_constant=invalid_constant)
    except (ValueError, UnicodeError):
        raise HTTPException(422, 'Недействительный или устаревший отчёт проверки.') from None
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        source = _auth(conn, request)
        _binding_current(conn, source['endpoint_id'])
        try:
            if not isinstance(data, dict) or data.get('endpoint_id') != source['endpoint_id']:
                raise ValueError()
            state = health.ingest(conn, data, source['probe_id'])
        except (ValueError, health.EndpointHealthError):
            raise HTTPException(422, 'Недействительный или устаревший отчёт проверки.') from None
        # Deliberately no legacy health.ingest or fleet.record_failure here.
        return {'accepted': True, 'endpoint_health': state}
