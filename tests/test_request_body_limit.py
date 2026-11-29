"""Actual ASGI body size is enforced before mutations, not trusted headers."""
import asyncio
import json

import pytest

from app.db import one
from app.request_body_limit import RequestBodyDisconnectGuard, RequestBodyLimitMiddleware
from test_shop import client


def _scope(method='POST', headers=()):
    return {'type': 'http', 'method': method, 'headers': list(headers),
            'path': '/mutation', 'query_string': b''}


def _exercise(messages, *, scope=None, **options):
    sent, calls, received = [], [], []
    pending = iter(messages)

    async def receive():
        received.append(True)
        return next(pending)

    async def send(message):
        sent.append(message)

    async def target(actual_scope, actual_receive, actual_send):
        calls.append((actual_scope, await actual_receive()))
        await actual_send({'type': 'http.response.start', 'status': 200, 'headers': []})
        await actual_send({'type': 'http.response.body', 'body': b'ok'})

    middleware = RequestBodyDisconnectGuard(RequestBodyLimitMiddleware(target, **options))
    asyncio.run(middleware(scope or _scope(), receive, send))
    return calls, sent, received


@pytest.mark.parametrize('method', ['POST', 'PUT', 'PATCH', 'DELETE'])
def test_small_chunks_replay_exact_bytes_and_unmodified_scope(method):
    scope = _scope(method, [(b'content-type', b'application/json'), (b'authorization', b'opaque')])
    calls, sent, received = _exercise([
        {'type': 'http.request', 'body': b'{', 'more_body': True},
        {'type': 'http.request', 'body': b'', 'more_body': True},
        {'type': 'http.request', 'body': b'"ok":true}', 'more_body': False},
    ], scope=scope)
    assert calls == [(scope, {'type': 'http.request', 'body': b'{"ok":true}', 'more_body': False})]
    assert calls[0][0] is scope
    assert sent[0]['status'] == 200 and len(received) == 3


def test_empty_body_and_exact_cap_are_accepted():
    for event, expected in [({'type': 'http.request'}, b''),
                            ({'type': 'http.request', 'body': b'x' * 16_384}, b'x' * 16_384)]:
        calls, sent, _ = _exercise([event])
        assert calls[0][1]['body'] == expected
        assert sent[0]['status'] == 200


@pytest.mark.parametrize('headers', [[], [(b'transfer-encoding', b'chunked')],
                                    [(b'content-length', b'0')], [(b'content-length', b'1')]])
def test_oversize_body_never_reaches_route_regardless_of_declared_length(headers):
    calls, sent, received = _exercise([
        {'type': 'http.request', 'body': b'x' * 8192, 'more_body': True},
        {'type': 'http.request', 'body': b'y' * 8193, 'more_body': True},
        {'type': 'http.request', 'body': b'must-not-be-read'},
    ], scope=_scope(headers=headers))
    assert calls == [] and len(received) == 2
    assert sent[0]['status'] == 413 and sent[1]['body'] == b''
    assert (b'cache-control', b'no-store') in sent[0]['headers']


def test_single_oversize_event_is_not_copied_or_drained():
    calls, sent, received = _exercise([{'type': 'http.request', 'body': b'x' * 100_000,
                                       'more_body': True}])
    assert calls == [] and len(received) == 1 and sent[0]['status'] == 413


@pytest.mark.parametrize('events', [[{'type': 'http.disconnect'}], [
    {'type': 'http.request', 'body': b'partial', 'more_body': True},
    {'type': 'http.disconnect'},
]])
def test_disconnect_before_complete_body_does_not_mutate_or_send_response(events):
    calls, sent, _ = _exercise(events)
    assert calls == [] and sent == []


@pytest.mark.parametrize('event', [None, {'type': 'websocket.receive'},
                                 {'type': 'http.request', 'body': None},
                                 {'type': 'http.request', 'body': 'not-bytes'},
                                 {'type': 'http.request', 'more_body': 1}])
def test_malformed_asgi_events_fail_without_route_invocation(event):
    calls, sent, _ = _exercise([event])
    assert calls == [] and sent[0]['status'] == 400 and sent[1]['body'] == b''


def test_deadline_covers_whole_stream_instead_of_restarting_each_chunk():
    async def scenario():
        calls, sent, reads = [], [], []

        async def receive():
            reads.append(True)
            await asyncio.sleep(0.03)
            return {'type': 'http.request', 'body': b'x', 'more_body': len(reads) < 4}

        async def target(*args):
            calls.append(True)

        async def send(message):
            sent.append(message)

        await RequestBodyLimitMiddleware(target, timeout_seconds=0.05)(_scope(), receive, send)
        assert calls == [] and len(reads) < 4
        assert sent[0]['status'] == 408 and sent[1]['body'] == b''

    asyncio.run(scenario())


def test_immediate_empty_events_cannot_starve_deadline():
    async def scenario():
        sent = []

        async def receive():
            return {'type': 'http.request', 'body': b'', 'more_body': True}

        async def forbidden(*args):
            raise AssertionError('Incomplete body reached route')

        async def send(message):
            sent.append(message)

        await asyncio.wait_for(RequestBodyLimitMiddleware(forbidden, timeout_seconds=0.005)(
            _scope(), receive, send), timeout=1)
        assert sent[0]['status'] == 408

    asyncio.run(scenario())


def test_external_cancellation_propagates_without_fake_timeout_response():
    async def scenario():
        receiving, sent = asyncio.Event(), []

        async def receive():
            receiving.set()
            await asyncio.Event().wait()

        async def forbidden(*args):
            raise AssertionError('Cancelled request reached route')

        async def send(message):
            sent.append(message)

        task = asyncio.create_task(RequestBodyLimitMiddleware(forbidden)(_scope(), receive, send))
        await receiving.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert sent == []

    asyncio.run(scenario())


def test_slow_rejection_send_cannot_change_status_or_start_second_response():
    async def scenario():
        sent = []

        async def receive():
            return {'type': 'http.request', 'body': b'x' * 16_385}

        async def forbidden(*args):
            raise AssertionError('Oversize body reached route')

        async def send(message):
            sent.append(message)
            await asyncio.sleep(0.01)

        await RequestBodyLimitMiddleware(forbidden, timeout_seconds=0.005)(_scope(), receive, send)
        assert [event['status'] for event in sent if event['type'] == 'http.response.start'] == [413]
        assert sent[-1] == {'type': 'http.response.body', 'body': b''}

    asyncio.run(scenario())


def test_replay_preserves_subsequent_real_disconnect():
    async def scenario():
        messages = iter([{'type': 'http.request', 'body': b'complete'}, {'type': 'http.disconnect'}])
        observed = []

        async def receive():
            return next(messages)

        async def target(scope, receive, send):
            observed.extend([await receive(), await receive()])

        async def send(message):
            raise AssertionError('Unexpected response')

        await RequestBodyLimitMiddleware(target)(_scope(), receive, send)
        assert observed == [{'type': 'http.request', 'body': b'complete', 'more_body': False},
                            {'type': 'http.disconnect'}]

    asyncio.run(scenario())


@pytest.mark.parametrize('scope', [_scope('GET'), _scope('HEAD'), _scope('OPTIONS'),
                                  {'type': 'websocket'}, {'type': 'lifespan'}])
def test_non_mutation_surfaces_pass_through_without_reading(scope):
    async def scenario():
        calls = []

        async def receive():
            raise AssertionError('Passthrough consumed input')

        async def send(message):
            raise AssertionError('Passthrough sent a response')

        async def target(actual_scope, actual_receive, actual_send):
            calls.append((actual_scope is scope, actual_receive is receive, actual_send is send))

        await RequestBodyLimitMiddleware(target)(scope, receive, send)
        assert calls == [(True, True, True)]

    asyncio.run(scenario())


@pytest.mark.parametrize('headers', [{'Transfer-Encoding': 'chunked'}, {'Content-Length': '0'},
                                  {'Content-Length': '1'}])
def test_shop_rejects_actual_oversize_before_registration_mutates(client, headers):
    value = json.dumps({'email': 'body-limit@example.com', 'password': 'correct-horse-123',
                        'ignored': 'x' * 20_000}).encode()
    response = client.post('/api/auth/register', content=iter([value[:8000], value[8000:]]),
                           headers={'Content-Type': 'application/json', **headers})
    assert response.status_code == 413 and response.content == b''
    assert one('SELECT count(*) AS n FROM users')['n'] == 0


def test_shop_replays_small_json_and_allows_exact_cap(client):
    value = json.dumps({'email': 'body-limit@example.com', 'password': 'correct-horse-123'}).encode()
    response = client.post('/api/auth/register', content=iter([value[:10], value[10:]]),
                           headers={'Content-Type': 'application/json'})
    assert response.status_code == 200
    assert one('SELECT count(*) AS n FROM users')['n'] == 1
    padded = value + b' ' * (16_384 - len(value))
    assert client.post('/api/auth/login', content=padded,
                       headers={'Content-Type': 'application/json'}).status_code == 200


def test_shop_rate_rejection_precedes_any_body_read(client):
    for _ in range(20):
        assert client.get('/api/auth/nonexistent').status_code == 404
    consumed = []

    def body():
        consumed.append(True)
        yield b'{}'

    response = client.post('/api/auth/login', content=body(),
                           headers={'Content-Type': 'application/json'})
    assert response.status_code == 429
    assert consumed == []


def test_shop_disconnect_does_not_mutate_send_or_raise_base_middleware_error(client):
    from app import main

    async def scenario():
        sent = []
        events = iter([{'type': 'http.request', 'body': b'{"email":', 'more_body': True},
                       {'type': 'http.disconnect'}])
        scope = {'type': 'http', 'asgi': {'version': '3.0', 'spec_version': '2.4'},
                 'http_version': '1.1', 'method': 'POST', 'scheme': 'http',
                 'path': '/api/auth/register', 'raw_path': b'/api/auth/register',
                 'root_path': '', 'query_string': b'',
                 'headers': [(b'host', b'testserver'), (b'content-type', b'application/json')],
                 'client': ('disconnect-test', 1234), 'server': ('testserver', 80)}

        async def receive():
            return next(events)

        async def send(message):
            sent.append(message)

        await main.app(scope, receive, send)
        assert sent == []

    asyncio.run(scenario())
    assert one('SELECT count(*) AS n FROM users')['n'] == 0


@pytest.mark.parametrize('error', [RuntimeError('unrelated failure'), OSError('unrelated I/O failure')])
def test_disconnect_guard_does_not_swallow_unrelated_failures(error):
    async def scenario():
        async def target(*args):
            raise error

        async def unused(*args):
            raise AssertionError('Unexpected ASGI operation')

        with pytest.raises(type(error)) as raised:
            await RequestBodyDisconnectGuard(target)(_scope(), unused, unused)
        assert raised.value is error

    asyncio.run(scenario())


def test_post_override_replays_complete_exact_cap_stream_without_relaxing_scope():
    path = '/shop/api/admin/wg-fleet/observer-hosts/poll'
    maximum = 512 * 1024
    scope = _scope() | {'path': path, 'query_string': b'ignored=1'}
    chunks = [b'a' * 200_000, b'b' * (maximum - 200_000)]
    calls, sent, reads = _exercise([
        {'type': 'http.request', 'body': chunks[0], 'more_body': True},
        {'type': 'http.request', 'body': chunks[1]},
    ], scope=scope, post_limits={path: maximum})
    assert calls == [(scope, {'type': 'http.request', 'body': b''.join(chunks), 'more_body': False})]
    assert calls[0][0] is scope and sent[0]['status'] == 200 and len(reads) == 2


@pytest.mark.parametrize('method,path', [('PUT', '/poll'), ('PATCH', '/poll'), ('DELETE', '/poll'),
                                        ('POST', '/poll/'), ('POST', '/poll-other'), ('POST', '/other/poll')])
def test_post_override_is_exact_path_and_post_only(method, path):
    calls, sent, _ = _exercise([{'type': 'http.request', 'body': b'x' * 16_385}],
                               scope=_scope(method) | {'path': path}, post_limits={'/poll': 512 * 1024})
    assert calls == [] and sent[0]['status'] == 413


def test_override_stream_limit_rejects_before_final_chunk_or_route():
    maximum = 512 * 1024
    calls, sent, reads = _exercise([
        {'type': 'http.request', 'body': b'x' * maximum, 'more_body': True},
        {'type': 'http.request', 'body': b'x', 'more_body': True},
        {'type': 'http.request', 'body': b'must-not-be-read'},
    ], scope=_scope(headers=[(b'content-length', b'0')]) | {'path': '/poll'}, post_limits={'/poll': maximum})
    assert calls == [] and len(reads) == 2 and sent[0]['status'] == 413


@pytest.mark.parametrize('mapping', [[], [('path', 1)], {'poll': 1}, {'/poll?query': 1},
                                    {'/poll#fragment': 1}, {1: 1}, {'/poll': 0}, {'/poll': -1},
                                    {'/poll': True}, {'/poll': 1.0}, {'/poll': '524288'}])
def test_invalid_post_limit_overrides_fail_at_construction(mapping):
    async def unused(*args):
        raise AssertionError('Invalid middleware was invoked')
    with pytest.raises(ValueError, match='InvalidRequestBodyLimit'):
        RequestBodyLimitMiddleware(unused, post_limits=mapping)


def test_post_override_mapping_is_defensively_copied():
    async def unused(*args):
        raise AssertionError('Unexpected invocation')
    configured = {'/poll': 512 * 1024}
    middleware = RequestBodyLimitMiddleware(unused, post_limits=configured)
    configured['/poll'] = 2**30
    configured['/other'] = 2**30
    assert middleware.post_limits == {'/poll': 512 * 1024}
