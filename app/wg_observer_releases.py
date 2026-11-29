"""Fresh metadata availability for an official observer runtime release.

This does not download or verify runtime artifacts, pin a host job to a commit,
or attest CI/signatures. Callers perform network I/O before their database write
transaction and revalidate their reviewed state afterwards. Each call fetches
the published release and tag again; successful results are not cached here.
"""
import asyncio
from datetime import datetime
import json
import re
import time

import httpx
from fastapi import HTTPException


REPOSITORY = 'mrkoster1988/Shop-VPN-'
API = 'https://api.github.com/repos/' + REPOSITORY
RELEASE_URL = 'https://github.com/' + REPOSITORY + '/releases/tag/'
TAG = re.compile(r'v(0|[1-9][0-9]{0,5})\.[0-9]{3}')
SHA = re.compile(r'[0-9a-f]{40}')
DATE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}'
                  r'(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])')
MAX_RELEASE_BYTES = 256 * 1024
MAX_OBJECT_BYTES = 16 * 1024
TOTAL_SECONDS = 15
# The installed 2.036 resolver examines five objects, checking for a commit
# before following a tag: at most four annotated-tag dereferences can succeed.
MAX_ANNOTATIONS = 4


def _reject(code, status=422, *, retry_after=None):
    headers = {'Retry-After': str(retry_after)} if retry_after is not None else None
    raise HTTPException(status, 'wg_observer_host_release_' + code, headers=headers) from None


def _require(condition):
    if not condition:
        _reject('invalid')


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate_json_key')
        result[key] = value
    return result


def _constant(_):
    raise ValueError('non_finite_json_number')


def _retry_after(headers):
    # Never pass an upstream header or error body verbatim to the administrator.
    value = headers.get('retry-after', '')
    if re.fullmatch(r'[0-9]{1,10}', value):
        return min(86400, max(60, int(value)))
    return 60


async def _get(client, path, limit):
    async with client.stream('GET', API + path) as response:
        if response.status_code in (403, 429):
            _reject('rate_limited', 429, retry_after=_retry_after(response.headers))
        if response.status_code != 200:
            _reject('unavailable', 503)
        # Request identity encoding and refuse unsolicited compression before
        # parsing, so the JSON byte cap also bounds the decoded response.
        _require(response.headers.get('content-encoding', 'identity').strip().lower() in ('', 'identity'))
        raw = bytearray()
        async for part in response.aiter_bytes(chunk_size=16384):
            raw.extend(part)
            _require(len(raw) <= limit)
        value = json.loads(bytes(raw).decode('utf-8'), object_pairs_hook=_pairs, parse_constant=_constant)
        _require(isinstance(value, dict))
        return value


def _published(release, tag):
    _require(release.get('tag_name') == tag and release.get('draft') is False
             and release.get('prerelease') is False)
    value = release.get('published_at')
    _require(isinstance(value, str) and DATE.fullmatch(value) is not None)
    date = datetime.fromisoformat(value.replace('Z', '+00:00'))
    _require(date.tzinfo is not None)
    stamp = int(date.timestamp())
    _require(stamp > 0)
    return stamp


def _object(value):
    _require(isinstance(value, dict) and isinstance(value.get('sha'), str)
             and SHA.fullmatch(value['sha']) is not None and value.get('type') in ('commit', 'tag'))
    return value['type'], value['sha']


async def check(tag):
    """Return only tag/commit/publication/check time/fixed URL, or a safe error."""
    _require(isinstance(tag, str) and TAG.fullmatch(tag) is not None)
    try:
        async with asyncio.timeout(TOTAL_SECONDS):
            async with httpx.AsyncClient(timeout=httpx.Timeout(10, connect=5),
                    follow_redirects=False, trust_env=False,
                    headers={'Accept': 'application/vnd.github+json', 'Accept-Encoding': 'identity',
                             'Cache-Control': 'no-cache', 'X-GitHub-Api-Version': '2022-11-28',
                             'User-Agent': 'Pushok-Observer-Release-Check/1'}) as client:
                release = await _get(client, '/releases/tags/' + tag, MAX_RELEASE_BYTES)
                published_at = _published(release, tag)
                ref = await _get(client, '/git/ref/tags/' + tag, MAX_OBJECT_BYTES)
                _require(ref.get('ref') == 'refs/tags/' + tag)
                target, seen = ref.get('object'), set()
                for depth in range(MAX_ANNOTATIONS + 1):
                    kind, sha = _object(target)
                    _require(sha not in seen)
                    if kind == 'commit':
                        checked_at = int(time.time())
                        _require(0 < published_at <= checked_at)
                        return {'tag': tag, 'commit': sha, 'published_at': published_at,
                                'checked_at': checked_at, 'url': RELEASE_URL + tag}
                    _require(depth < MAX_ANNOTATIONS)
                    seen.add(sha)
                    annotation = await _get(client, '/git/tags/' + sha, MAX_OBJECT_BYTES)
                    _require(annotation.get('sha') == sha)
                    target = annotation.get('object')
                _reject('invalid')
    except HTTPException:
        raise
    except (httpx.HTTPError, TimeoutError):
        _reject('unavailable', 503)
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        _reject('invalid')

