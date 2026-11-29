"""Bounded per-process request history for the single-worker Shop server."""

import math
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Hashable
from threading import Lock


class SlidingWindowRateLimiter:
    """Keep active quotas intact when the identity table reaches capacity.

    New identities are rejected until an expired entry can be reclaimed;
    rotating identities cannot evict an existing authentication quota. Entries
    are ordered by their last admitted request, so expiry does not scan the
    entire table on every rejected request. Callers must use bounded keys.
    """

    def __init__(self, *, max_keys: int = 10_000, window: float = 60.0,
                 max_events: int = 180, clock: Callable[[], float] = time.monotonic):
        if max_keys < 1 or max_events < 1 or not math.isfinite(window) or window <= 0:
            raise ValueError('Invalid rate-limit bounds')
        self.max_keys = max_keys
        self.window = window
        self.max_events = max_events
        self._clock = clock
        self._entries: OrderedDict[Hashable, deque[float]] = OrderedDict()
        self._lock = Lock()
        self._last_now = float('-inf')

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._last_now = float('-inf')

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def admit(self, key: Hashable, limit: int) -> int | None:
        """Return None on admission, otherwise a positive Retry-After in seconds."""
        if not 1 <= limit <= self.max_events:
            raise ValueError('Invalid per-identity quota')
        with self._lock:
            observed = self._clock()
            if not math.isfinite(observed):
                return max(1, math.ceil(self.window))
            now = max(observed, self._last_now)
            self._last_now = now
            cutoff = now - self.window
            while self._entries:
                oldest = next(iter(self._entries.values()))
                if oldest[-1] > cutoff:
                    break
                self._entries.popitem(last=False)

            bucket = self._entries.get(key)
            if bucket is None:
                if len(self._entries) >= self.max_keys:
                    oldest = next(iter(self._entries.values()))
                    return max(1, math.ceil(oldest[-1] + self.window - now))
                bucket = deque()
                self._entries[key] = bucket
            else:
                while bucket and bucket[0] <= cutoff:
                    bucket.popleft()
                if len(bucket) >= limit:
                    # A stricter route may share a bucket with a larger quota.
                    # Wait until enough entries, not just the first, expire.
                    return max(1, math.ceil(bucket[len(bucket) - limit] + self.window - now))
            bucket.append(now)
            self._entries.move_to_end(key)
            return None
