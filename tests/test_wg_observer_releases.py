"""Availability preflight is bounded, fresh, and has no installer authority."""
import asyncio
from datetime import datetime

import httpx
import pytest
from fastapi import HTTPException

from app import wg_observer_releases as releases


TAG = 'v2.036'
COMMIT = 'a' * 40
NOW = int(datetime.fromisoformat('2026-11-29T17:00:00+00:00').timestamp())


def release(**changes):
    return {'tag_name': TAG, 'draft': False, 'prerelease': False,
            'published_at': '2026-11-29T16:58:24Z', **changes}


def ref(sha=COMMIT, kind='commit', **changes):
    return {'ref': 'refs/tags/' + TAG, 'object': {'sha': sha, 'type': kind}, **changes}


@pytest.fixture
def network(monkeypatch):
    original = httpx.AsyncClient
    calls, options = [], []
    replies = [httpx.Response(200, json=release()), httpx.Response(200, json=ref())]
    async def handle(request):
        calls.append(request)
        value = replies.pop(0)
        if isinstance(value, Exception):
            raise value
        if callable(value):
            return await value(request)
        return value
    def factory(**kwargs):
        options.append(kwargs)
        return original(**kwargs, transport=httpx.MockTransport(handle))
    monkeypatch.setattr(releases.httpx, 'AsyncClient', factory)
    monkeypatch.setattr(releases.time, 'time', lambda: NOW)
    return replies, calls, options


def check(tag=TAG):
    return asyncio.run(releases.check(tag))


def rejected(code, status=422, tag=TAG):
    with pytest.raises(HTTPException) as caught:
        check(tag)
    assert caught.value.status_code == status
    assert caught.value.detail == 'wg_observer_host_release_' + code
    assert 'private-upstream-secret' not in str(caught.value)
    return caught.value


def test_lightweight_release_returns_only_fixed_metadata(network):
    replies, calls, options = network
    replies[0] = httpx.Response(200, json=release(html_url='https://private-upstream-secret/',
        tarball_url='http://127.0.0.1/private-upstream-secret', body='private-upstream-secret'))
    result = check()
    assert result == {'tag': TAG, 'commit': COMMIT,
        'published_at': int(datetime.fromisoformat('2026-11-29T16:58:24+00:00').timestamp()),
        'checked_at': NOW, 'url': releases.RELEASE_URL + TAG}
    assert [str(request.url) for request in calls] == [releases.API + '/releases/tags/' + TAG,
                                                     releases.API + '/git/ref/tags/' + TAG]
    assert all(option['follow_redirects'] is False and option['trust_env'] is False for option in options)
    assert all('authorization' not in request.headers and request.headers['accept-encoding'] == 'identity'
               for request in calls)


def test_check_does_not_cache_success_or_claim_a_pinned_commit(network):
    replies, calls, _ = network
    replies.extend([httpx.Response(200, json=release()), httpx.Response(200, json=ref('b' * 40))])
    first, second = check(), check()
    assert first['commit'] == COMMIT and second['commit'] == 'b' * 40
    assert len(calls) == 4 and not replies
    assert set(first) == {'tag', 'commit', 'published_at', 'checked_at', 'url'}


@pytest.mark.parametrize('tag', [None, 2036, True, '', 'main', 'v02.036', 'v2.36', 'v2.036-beta',
                               'v1000000.036', '../v2.036', 'v2.036?token=private-upstream-secret',
                               'https://127.0.0.1/v2.036', 'v2.036\n'])
def test_invalid_tag_rejected_before_any_network(network, tag):
    _, calls, options = network
    rejected('invalid', tag=tag)
    assert calls == [] and options == []


@pytest.mark.parametrize('changes', [
    {'tag_name': 'v2.035'}, {'tag_name': None}, {'tag_name': 2036},
    {'draft': True}, {'draft': 0}, {'draft': 'false'},
    {'prerelease': True}, {'prerelease': 0}, {'prerelease': 'false'},
    {'published_at': None}, {'published_at': True}, {'published_at': 123},
    {'published_at': ''}, {'published_at': '2026-11-29'},
    {'published_at': '2026-11-29T16:58:24'}, {'published_at': '2026-02-30T16:58:24Z'},
    {'published_at': '2026-11-29T25:58:24Z'}, {'published_at': '2026-11-29T16:58:24+00:60'},
    {'published_at': '1970-01-01T00:00:00Z'}, {'published_at': '1969-12-31T23:59:59Z'},
    {'published_at': '2026-11-29T16:58:24Z private-upstream-secret'},
])
def test_unpublished_or_malformed_release_never_resolves_tag(network, changes):
    replies, calls, _ = network
    replies[0] = httpx.Response(200, json=release(**changes))
    rejected('invalid')
    assert len(calls) == 1


@pytest.mark.parametrize('published', ['2026-11-29T16:58:24.123Z', '2026-11-29T19:58:24+03:00'])
def test_publication_date_accepts_valid_aware_rfc3339(network, published):
    replies, _, _ = network
    replies[0] = httpx.Response(200, json=release(published_at=published))
    assert check()['published_at'] == int(datetime.fromisoformat(published.replace('Z', '+00:00')).timestamp())


@pytest.mark.parametrize('published', ['2026-11-29T17:00:01Z', '2030-01-01T00:00:00Z'])
def test_future_publication_cannot_be_returned_as_review_evidence(network, published):
    replies, _, _ = network
    replies[0] = httpx.Response(200, json=release(published_at=published))
    rejected('invalid')


@pytest.mark.parametrize('payload', [[], None, True, {'ref': 'refs/heads/main', 'object': {'sha': COMMIT, 'type': 'commit'}},
    ref(kind='tree'), ref(kind='blob'), ref(sha='a' * 39), ref(sha='A' * 40), ref(sha=True),
    ref(object=[]), ref(object=None), ref(object={'sha': COMMIT, 'type': ['commit']}),
    ref(object={'sha': 'https://private-upstream-secret', 'type': 'tag'})])
def test_malformed_ref_or_object_rejected(network, payload):
    replies, calls, _ = network
    replies[1] = httpx.Response(200, json=payload)
    rejected('invalid')
    assert len(calls) == 2


def annotation(sha, target, kind='commit'):
    return httpx.Response(200, json={'sha': sha, 'tag': 'descriptive-name',
        'object': {'type': kind, 'sha': target, 'url': 'http://127.0.0.1/private-upstream-secret'}})


@pytest.mark.parametrize('count', [1, releases.MAX_ANNOTATIONS])
def test_bounded_annotated_tag_chain_uses_constructed_official_urls(network, count):
    replies, calls, _ = network
    hashes = [str(number + 1) * 40 for number in range(count)]
    replies[1] = httpx.Response(200, json=ref(hashes[0], 'tag'))
    for index, sha in enumerate(hashes):
        replies.append(annotation(sha, hashes[index + 1] if index + 1 < count else COMMIT,
                                  'tag' if index + 1 < count else 'commit'))
    assert check()['commit'] == COMMIT
    assert [str(request.url) for request in calls[2:]] == [releases.API + '/git/tags/' + sha for sha in hashes]


@pytest.mark.parametrize('problem', ['cycle', 'too-deep', 'response-sha', 'non-object', 'commit-reuses-tag-sha'])
def test_annotated_tag_cycle_depth_and_identity_fail_closed(network, problem):
    replies, calls, _ = network
    sha = '1' * 40
    replies[1] = httpx.Response(200, json=ref(sha, 'tag'))
    if problem == 'cycle':
        replies.append(annotation(sha, sha, 'tag'))
    elif problem == 'commit-reuses-tag-sha':
        replies.append(annotation(sha, sha))
    elif problem == 'response-sha':
        replies.append(annotation('2' * 40, COMMIT))
    elif problem == 'non-object':
        replies.append(httpx.Response(200, json={'sha': sha, 'object': []}))
    else:
        for index in range(releases.MAX_ANNOTATIONS):
            replies.append(annotation(str(index + 1) * 40, str(index + 2) * 40, 'tag'))
    rejected('invalid')
    assert len(calls) <= 2 + releases.MAX_ANNOTATIONS


@pytest.mark.parametrize('status', [301, 302, 307, 308, 304, 404, 500, 503])
def test_http_failure_or_redirect_never_follows_upstream_location(network, status):
    replies, calls, _ = network
    replies[0] = httpx.Response(status, text='private-upstream-secret',
                              headers={'Location': 'http://127.0.0.1/private-upstream-secret'})
    rejected('unavailable', 503)
    assert len(calls) == 1


@pytest.mark.parametrize('status', [403, 429])
@pytest.mark.parametrize('retry,expected', [('120', '120'), ('9999999999', '86400'), ('0', '60'),
                                         ('private-upstream-secret', '60'), ('-1', '60')])
def test_rate_limits_are_redacted_and_have_a_bounded_retry_header(network, status, retry, expected):
    replies, calls, _ = network
    replies[0] = httpx.Response(status, text='private-upstream-secret', headers={'Retry-After': retry})
    assert rejected('rate_limited', 429).headers == {'Retry-After': expected}
    assert len(calls) == 1


@pytest.mark.parametrize('payload', [b'not json', b'\xff', b'[]', b'null', b'NaN',
    b'{"draft":false,"draft":true}', b'{"published_at":Infinity}', b'{"unused":{"x":1,"x":2}}',
    b'{"deep":' + b'[' * 2000 + b']' * 2000 + b'}'])
def test_malformed_or_ambiguous_json_is_redacted(network, payload):
    replies, _, _ = network
    replies[0] = httpx.Response(200, content=payload)
    rejected('invalid')


@pytest.mark.parametrize('target,limit', [(0, releases.MAX_RELEASE_BYTES), (1, releases.MAX_OBJECT_BYTES)])
def test_response_byte_limit_applies_to_release_and_tag_objects(network, target, limit):
    replies, calls, _ = network
    replies[target] = httpx.Response(200, content=b' ' * (limit + 1))
    rejected('invalid')
    assert len(calls) == target + 1


def test_unsolicited_compression_is_rejected_before_reading_body(network):
    replies, _, _ = network
    # MockTransport gives already decoded bytes; production must never attempt
    # decompression when the upstream ignores our explicit identity encoding.
    response = httpx.Response(200, json=release())
    response.headers['content-encoding'] = 'gzip'
    replies[0] = response
    rejected('invalid')


@pytest.mark.parametrize('error', [httpx.ConnectError('private-upstream-secret'),
    httpx.ReadTimeout('private-upstream-secret'), httpx.RemoteProtocolError('private-upstream-secret')])
def test_network_errors_return_only_safe_unavailable_code(network, error):
    replies, _, _ = network
    replies[0] = error
    rejected('unavailable', 503)


def test_total_deadline_bounds_all_requests_and_does_not_retry(network, monkeypatch):
    replies, calls, _ = network
    monkeypatch.setattr(releases, 'TOTAL_SECONDS', 0.02)
    async def slow(_):
        await asyncio.sleep(0.2)
        return httpx.Response(200, json=ref())
    replies[1] = slow
    rejected('unavailable', 503)
    assert len(calls) == 2


def test_total_deadline_also_bounds_a_slow_stream(network, monkeypatch):
    replies, calls, _ = network
    monkeypatch.setattr(releases, 'TOTAL_SECONDS', 0.02)
    class SlowStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b'{'
            await asyncio.sleep(0.2)
            yield b'}'
    replies[0] = httpx.Response(200, stream=SlowStream())
    rejected('unavailable', 503)
    assert len(calls) == 1

