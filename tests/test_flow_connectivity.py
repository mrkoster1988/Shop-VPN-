"""The transport marker remains bounded and separate from business health."""
import asyncio
import importlib
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from app import config as c, flow_connectivity as probe
from test_shop import client


@pytest.fixture(autouse=True)
def fresh_probe_limiter(monkeypatch):
    monkeypatch.setattr(probe, '_limiter', probe.ProbeLimiter())


def test_exact_get_and_head_contract_with_no_personal_response(client):
    headers = {'Authorization': 'Bearer do-not-reflect',
               'Cookie': 'session=do-not-reflect', 'Origin': 'https://unrelated.test'}
    response = client.get(probe.PATH, headers=headers)
    assert response.status_code == 200
    assert response.content == b'pushok-flow-connectivity-v1\n'
    assert response.headers['content-length'] == '28'
    assert response.headers['content-type'] == 'text/plain; charset=utf-8'
    assert response.headers['x-pushok-connectivity'] == '1'
    assert response.headers['cache-control'] == 'no-store'
    assert response.headers['pragma'] == 'no-cache'
    assert response.headers['x-content-type-options'] == 'nosniff'
    assert 'set-cookie' not in response.headers
    assert 'do-not-reflect' not in str(response.headers)
    head = client.head(probe.PATH, headers=headers)
    assert head.status_code == 200 and head.content == b''
    for name in ('content-length', 'content-type', 'x-pushok-connectivity',
                 'cache-control', 'pragma', 'x-content-type-options'):
        assert head.headers[name] == response.headers[name]


def test_probe_never_accesses_database_or_external_http(client, monkeypatch):
    main = importlib.import_module('app.main')
    database = importlib.import_module('app.db')
    import httpx

    def forbidden(*args, **kwargs):
        raise AssertionError('Transport probe accessed business dependencies')

    monkeypatch.setattr(sqlite3, 'connect', forbidden)
    monkeypatch.setattr(database, 'db', forbidden)
    monkeypatch.setattr(main, 'one', forbidden)
    monkeypatch.setattr(httpx, 'AsyncClient', forbidden)
    assert client.get(probe.PATH).status_code == 200
    assert client.head(probe.PATH).status_code == 200


def test_only_exact_probe_path_survives_shop_maintenance(client, monkeypatch):
    monkeypatch.setenv('MAINTENANCE_MODE', 'true')
    assert client.get(probe.PATH).content == probe.BODY
    assert client.head(probe.PATH).status_code == 200
    for path in ('/api/version', '/', probe.PATH + '/', probe.PATH + '-other'):
        response = client.get(path, follow_redirects=False)
        assert response.status_code == 503
        assert response.headers.get('x-pushok-connectivity') is None


def test_health_keeps_database_readiness_semantics(client, monkeypatch):
    main = importlib.import_module('app.main')
    queries = []
    monkeypatch.setattr(main, 'one', lambda statement: queries.append(statement))
    assert client.get('/health').json() == {'status': 'ok'}
    assert queries == ['SELECT 1 AS ok']


def test_mounted_base_path_serves_only_its_own_marker(client, monkeypatch):
    main = importlib.import_module('app.main')
    monkeypatch.setattr(c, 'BASE_PATH', '/shop')
    monkeypatch.setenv('MAINTENANCE_MODE', 'true')
    mounted = TestClient(main.create_app('/shop'))
    response = mounted.get('/shop' + probe.PATH)
    assert response.status_code == 200 and response.content == probe.BODY
    assert mounted.get(probe.PATH).status_code == 404
    assert mounted.get('/shop/api/version').status_code == 503


@pytest.mark.parametrize('method', ['POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'TRACE'])
def test_unsupported_methods_never_return_marker(client, method):
    response = client.request(method, probe.PATH)
    assert response.status_code == 405
    assert set(response.headers['allow'].split(', ')) == {'GET', 'HEAD'}
    assert response.headers.get('x-pushok-connectivity') is None


@pytest.mark.parametrize('headers', [
    {'Content-Length': '1'}, {'Content-Length': '-1'}, {'Content-Length': 'no'},
    {'Content-Length': '00'}, {'Content-Length': '0, 0'},
    [('Content-Length', '0'), ('Content-Length', '0')],
    {'Transfer-Encoding': 'chunked'}, {'Transfer-Encoding': 'identity'},
])
def test_body_headers_are_strict_and_not_echoed(client, headers):
    response = client.request('GET', probe.PATH, headers=headers)
    assert response.status_code == 400
    assert response.content == b''
    assert response.headers['cache-control'] == 'no-store'
    assert response.headers.get('x-pushok-connectivity') is None


def test_body_query_and_header_limits(client):
    assert client.request('GET', probe.PATH, content=b'private-body').status_code == 400
    assert client.get(probe.PATH + '?url=https://private.test').status_code == 400
    assert client.get(probe.PATH, headers={'X-Large': 'x' * 8192}).status_code == 431
    assert client.get(probe.PATH, headers={f'X-{i}': 'a' for i in range(65)}).status_code == 431
    assert client.get(probe.PATH, headers={'Content-Length': '0'}).content == probe.BODY


def test_probe_quota_does_not_share_api_or_auth_bucket(client, monkeypatch):
    # A shared exit can already have a saturated API quota. Probe still works.
    for _ in range(180):
        assert client.get('/api/version').status_code == 200
    assert client.get('/api/version').status_code == 429
    assert client.get(probe.PATH).status_code == 200

    # Conversely a saturated probe quota cannot block a new auth request.
    monkeypatch.setattr(probe, '_limiter', probe.ProbeLimiter(rate=1, burst=1, clock=lambda: 0))
    assert client.get(probe.PATH).status_code == 200
    response = client.get(probe.PATH)
    assert response.status_code == 429 and response.content == b''
    assert response.headers['retry-after'] == '1'
    assert response.headers['cache-control'] == 'no-store'
    assert client.get('/api/auth/nonexistent').status_code == 404


def test_monotonic_limiter_refills_without_burst_growth_or_rollback_credit():
    clock = [10.0]
    limiter = probe.ProbeLimiter(rate=2, burst=3, clock=lambda: clock[0])
    assert [limiter.take() for _ in range(4)] == [True, True, True, False]
    clock[0] = 10.49
    assert not limiter.take()
    clock[0] = 10.5
    assert limiter.take() and not limiter.take()
    clock[0] = 9
    assert not limiter.take()
    clock[0] = 10.5
    assert not limiter.take()
    clock[0] = 100
    assert [limiter.take() for _ in range(4)] == [True, True, True, False]


def test_concurrent_probe_admission_cannot_overspend_tokens():
    limiter = probe.ProbeLimiter(rate=1, burst=7, clock=lambda: 0)
    with ThreadPoolExecutor(max_workers=16) as pool:
        assert sum(pool.map(lambda _: limiter.take(), range(64))) == 7


def _request(receive):
    return Request({'type': 'http', 'method': 'GET', 'path': probe.PATH,
                    'headers': [], 'query_string': b''}, receive)


@pytest.mark.parametrize('message', [
    {'type': 'http.request', 'body': b'body-without-content-length', 'more_body': False},
    {'type': 'http.request', 'body': b'', 'more_body': True},
    {'type': 'http.disconnect'},
])
def test_first_asgi_event_must_end_an_empty_request(message):
    calls = []

    async def receive():
        calls.append(True)
        if len(calls) > 1:
            raise AssertionError('Probe attempted to drain the body')
        return message

    result = asyncio.run(probe.connectivity(_request(receive)))
    assert result.status_code == 400 and result.body == b''
    assert calls == [True]


def test_stalled_body_is_cancelled_by_deadline(monkeypatch):
    cancelled = []
    monkeypatch.setattr(probe, 'BODY_DEADLINE_SECONDS', 0.01)

    async def receive():
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.append(True)

    result = asyncio.run(probe.connectivity(_request(receive)))
    assert result.status_code == 400 and cancelled == [True]


def test_rate_rejected_request_never_reads_body(monkeypatch):
    limiter = probe.ProbeLimiter(rate=1, burst=1, clock=lambda: 0)
    assert limiter.take()
    monkeypatch.setattr(probe, '_limiter', limiter)

    async def forbidden_receive():
        raise AssertionError('Rate-rejected request read its body')

    assert asyncio.run(probe.connectivity(_request(forbidden_receive))).status_code == 429


@pytest.mark.parametrize('headers', [
    [(b'Transfer-Encoding', b'chunked')],
    [(b'Content-Length', b'1')],
    [(b'content-length', b'0'), (b'Content-Length', b'0')],
])
def test_preserved_asgi_header_case_cannot_bypass_bodyless_contract(headers):
    async def forbidden_receive():
        raise AssertionError('Invalid headers reached body read')

    request = _request(forbidden_receive)
    request.scope['headers'] = headers
    assert asyncio.run(probe.connectivity(request)).status_code == 400
