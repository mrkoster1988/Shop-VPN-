"""Bound mutation bodies before routing, including chunked and HTTP/2 input.

Place the existing admission/security middleware outside this one: denied
requests must not consume the bounded body-read budget. This middleware uses
only ASGI messages and never reads Starlette Request private attributes.
"""
import asyncio
import math
import time

from starlette.types import ASGIApp, Receive, Scope, Send


MUTATION_METHODS = frozenset({'POST', 'PUT', 'PATCH', 'DELETE'})


class _BodyDisconnected(Exception):
    """Stop a partial body without turning it into an application failure."""


class RequestBodyDisconnectGuard:
    """Outer ASGI boundary for a disconnect seen by the inner body limiter.

    BaseHTTPMiddleware requires a response or exception from its inner app.
    Pass our explicit disconnect through it, then end without sending bytes
    to the closed client. Other failures and cancellation keep propagating.
    """

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await self.app(scope, receive, send)
        except _BodyDisconnected:
            return


async def _reject(send: Send, status: int) -> None:
    await send({'type': 'http.response.start', 'status': status, 'headers': [
        (b'content-length', b'0'),
        (b'cache-control', b'no-store'),
        (b'x-content-type-options', b'nosniff'),
        (b'referrer-policy', b'no-referrer'),
    ]})
    await send({'type': 'http.response.body', 'body': b''})


class RequestBodyLimitMiddleware:
    """Validate the complete body before any route or dependency can mutate.

    A single receive event may already contain a large server-owned byte
    string; check its length before copying. Our accumulated buffer never
    exceeds max_bytes. The deadline covers the complete stream, rather than
    restarting for each small chunk. Scope, headers and bytes remain intact.
    """

    def __init__(self, app: ASGIApp, *, max_bytes: int = 16_384,
                 timeout_seconds: float = 10.0, post_limits: dict[str, int] | None = None):
        if (type(max_bytes) is not int or max_bytes < 1
                or type(timeout_seconds) not in (int, float)
                or not math.isfinite(timeout_seconds) or timeout_seconds <= 0):
            raise ValueError('InvalidRequestBodyLimit')
        self.app = app
        self.max_bytes = max_bytes
        self.timeout_seconds = timeout_seconds
        post_limits = {} if post_limits is None else post_limits
        if (not isinstance(post_limits, dict) or any(
                not isinstance(path, str) or not path.startswith('/') or '?' in path or '#' in path
                or type(limit) is not int or limit < 1
                for path, limit in post_limits.items())):
            raise ValueError('InvalidRequestBodyLimit')
        self.post_limits = dict(post_limits)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope['type'] != 'http' or scope.get('method') not in MUTATION_METHODS:
            await self.app(scope, receive, send)
            return
        maximum = self.post_limits.get(scope.get('path'), self.max_bytes) if scope.get('method') == 'POST' else self.max_bytes
        body = bytearray()
        deadline = time.monotonic() + self.timeout_seconds
        rejection = None
        try:
            async with asyncio.timeout(self.timeout_seconds):
                while True:
                    if time.monotonic() >= deadline:
                        raise TimeoutError
                    message = await receive()
                    if time.monotonic() >= deadline:
                        raise TimeoutError
                    if not isinstance(message, dict):
                        rejection = 400
                        break
                    if message.get('type') == 'http.disconnect':
                        raise _BodyDisconnected
                    chunk = message.get('body', b'')
                    more = message.get('more_body', False)
                    if (message.get('type') != 'http.request'
                            or not isinstance(chunk, bytes) or type(more) is not bool):
                        rejection = 400
                        break
                    if len(chunk) > maximum - len(body):
                        rejection = 413
                        break
                    body.extend(chunk)
                    if not more:
                        break
                    # A source producing immediate empty/tiny events still
                    # yields to cancellation and the absolute deadline.
                    await asyncio.sleep(0)
        except TimeoutError:
            rejection = 408
        if rejection is not None:
            # Sending a rejection is outside the read deadline: a slow send
            # must not turn a partially sent 413/400 into a second response.
            await _reject(send, rejection)
            return

        complete_body = bytes(body)
        body.clear()
        replayed = False

        async def replay_receive():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {'type': 'http.request', 'body': complete_body, 'more_body': False}
            # Preserve real disconnect/cancellation semantics after replay;
            # do not synthesize an endless stream of empty request events.
            return await receive()

        await self.app(scope, replay_receive, send)
