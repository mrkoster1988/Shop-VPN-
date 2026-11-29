"""Small, account-independent HTTPS transport probe for Pushok Flow.

An exact response proves that this HTTP exchange reached the Shop process.
It does not assert database, payment, subscription, or general Internet health.
There is deliberately no per-client storage, authentication, database access,
outbound request, request-body accumulation, or deployment version in this route.
"""
import asyncio
import threading
import time

from fastapi import APIRouter, Request
from fastapi.responses import Response


PATH = '/.well-known/pushok-connectivity'
BODY = b'pushok-flow-connectivity-v1\n'
MAX_HEADERS = 64
MAX_HEADER_BYTES = 8192
BODY_DEADLINE_SECONDS = 0.1
HEADERS = {
    'Cache-Control': 'no-store',
    'Pragma': 'no-cache',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Robots-Tag': 'noindex, nofollow, noarchive',
}


class ProbeLimiter:
    """One monotonic token bucket per process, independent of API/auth quotas.

    Shared VPN exits must not exhaust a per-IP API bucket merely by checking
    connectivity. A global budget bounds probe work without remembering IPs,
    cookies, authorization headers, or other client-controlled keys.
    """
    __slots__ = ('_rate', '_burst', '_tokens', '_updated', '_clock', '_lock')

    def __init__(self, *, rate=100, burst=200, clock=time.monotonic):
        if type(rate) is not int or type(burst) is not int or rate <= 0 or burst <= 0:
            raise ValueError('InvalidConnectivityProbeLimit')
        self._rate = rate
        self._burst = burst
        self._tokens = float(burst)
        self._clock = clock
        self._updated = clock()
        self._lock = threading.Lock()

    def take(self):
        with self._lock:
            now = self._clock()
            elapsed = max(0.0, now - self._updated)
            self._tokens = min(self._burst, self._tokens + elapsed * self._rate)
            # A defensive rollback cannot mint tokens on the next request.
            self._updated = max(now, self._updated)
            if self._tokens < 1.0:
                return False
            self._tokens -= 1.0
            return True


_limiter = ProbeLimiter()
router = APIRouter()


def _empty(status, **headers):
    return Response(status_code=status, headers={**HEADERS, **headers})


def _valid_headers(request):
    count = size = 0
    lengths = []
    for name, value in request.scope.get('headers', ()):
        count += 1
        size += len(name) + len(value)
        if count > MAX_HEADERS or size > MAX_HEADER_BYTES:
            return 431
        name = name.lower()  # ASGI allows preserved request-header casing.
        if name == b'transfer-encoding':
            return 400
        if name == b'content-length':
            lengths.append(value)
    if lengths and lengths != [b'0']:
        return 400
    return None


@router.api_route(PATH, methods=['GET', 'HEAD'], include_in_schema=False)
async def connectivity(request: Request):
    # Admission precedes any await. Rejected work never waits for a body.
    if not _limiter.take():
        return _empty(429, **{'Retry-After': '1'})
    invalid = _valid_headers(request)
    if invalid is not None:
        return _empty(invalid)
    if request.scope.get('query_string'):
        return _empty(400)
    try:
        # HTTP/2 may carry a body without Content-Length. Inspect only the
        # first ASGI event and never concatenate, parse, drain, or echo it.
        message = await asyncio.wait_for(request.receive(), BODY_DEADLINE_SECONDS)
    except TimeoutError:
        return _empty(400)
    if (message.get('type') != 'http.request' or message.get('body', b'')
            or message.get('more_body', False)):
        return _empty(400)
    return Response(
        content=b'' if request.method == 'HEAD' else BODY,
        media_type='text/plain',
        headers={**HEADERS, 'X-Pushok-Connectivity': '1',
                 'Content-Length': str(len(BODY))},
    )
