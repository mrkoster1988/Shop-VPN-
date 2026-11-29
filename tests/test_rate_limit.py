"""Regression coverage for bounded history, quota preservation and HTTP admission."""

from concurrent.futures import ThreadPoolExecutor

import pytest

from app import main
from app.rate_limit import SlidingWindowRateLimiter
from test_shop import client


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_rotating_active_identities_cannot_grow_history_or_erase_quotas():
    clock = Clock()
    limiter = SlidingWindowRateLimiter(max_keys=32, clock=clock)
    for key in range(32):
        assert limiter.admit(key, 2) is None
        assert limiter.admit(key, 2) is None
    for key in range(32, 10_032):
        assert limiter.admit(key, 2) == 60
    assert len(limiter) == 32
    assert all(limiter.admit(key, 2) == 60 for key in range(32))


def test_capacity_denial_preserves_available_quota_for_existing_users():
    clock = Clock()
    limiter = SlidingWindowRateLimiter(max_keys=1, clock=clock)
    assert limiter.admit('existing', 3) is None
    assert limiter.admit('new', 3) == 60
    assert limiter.admit('existing', 3) is None
    assert limiter.admit('existing', 3) is None
    assert limiter.admit('existing', 3) == 60


def test_expired_identities_are_reclaimed_at_window_boundary():
    clock = Clock()
    limiter = SlidingWindowRateLimiter(max_keys=2, clock=clock)
    assert limiter.admit('first', 2) is None
    clock.now += 10
    assert limiter.admit('second', 2) is None
    clock.now += 49
    assert limiter.admit('new', 2) == 1
    clock.now += 1
    assert limiter.admit('new', 2) is None
    assert len(limiter) == 2
    assert limiter.admit('second', 2) is None
    assert limiter.admit('second', 2) == 10


def test_recent_admission_reorders_expiry_without_extending_rejected_requests():
    clock = Clock()
    limiter = SlidingWindowRateLimiter(max_keys=2, clock=clock)
    assert limiter.admit('first', 2) is None
    clock.now += 1
    assert limiter.admit('second', 1) is None
    clock.now += 1
    assert limiter.admit('first', 2) is None
    clock.now += 58
    assert limiter.admit('second', 1) == 1
    assert limiter.admit('new', 2) == 1
    clock.now += 1
    assert limiter.admit('new', 2) is None
    assert limiter.admit('first', 2) is None
    assert len(limiter) == 2


def test_retry_after_accounts_for_stricter_route_sharing_a_bucket():
    clock = Clock()
    limiter = SlidingWindowRateLimiter(clock=clock)
    for _ in range(4):
        assert limiter.admit('shared', 4) is None
        clock.now += 5
    assert limiter.admit('shared', 2) == 50
    clock.now += 49
    assert limiter.admit('shared', 2) == 1
    clock.now += 1
    assert limiter.admit('shared', 2) is None


def test_clock_rollback_does_not_reopen_quota_and_nonfinite_clock_fails_closed():
    clock = Clock()
    limiter = SlidingWindowRateLimiter(clock=clock)
    assert limiter.admit('auth', 1) is None
    clock.now -= 86400
    assert limiter.admit('auth', 1) == 60
    clock.now = float('nan')
    assert limiter.admit('new', 1) == 60
    assert len(limiter) == 1


def test_concurrent_requests_share_one_atomic_quota():
    clock = Clock()
    limiter = SlidingWindowRateLimiter(clock=clock)
    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(lambda _: limiter.admit('auth', 20), range(300)))
    assert results.count(None) == 20
    assert results.count(60) == 280
    assert len(limiter) == 1


def test_clear_releases_history_and_categories_stay_independent():
    limiter = SlidingWindowRateLimiter()
    assert limiter.admit(('same', 'api'), 1) is None
    assert limiter.admit(('same', 'auth'), 1) is None
    assert limiter.admit(('same', 'api'), 1) is not None
    limiter.clear()
    assert len(limiter) == 0
    assert limiter.admit(('same', 'api'), 1) is None


@pytest.mark.parametrize('limit', [0, -1, 181])
def test_quota_cannot_exceed_per_key_memory_bound(limit):
    limiter = SlidingWindowRateLimiter()
    with pytest.raises(ValueError):
        limiter.admit('key', limit)
    assert len(limiter) == 0


def test_http_capacity_returns_retry_after_without_evicting_active_api(client, monkeypatch):
    clock = Clock()
    limiter = SlidingWindowRateLimiter(max_keys=1, clock=clock)
    monkeypatch.setattr(main, 'hits', limiter)
    assert client.get('/api/version').status_code == 200
    blocked = client.get('/api/auth/nonexistent')
    assert blocked.status_code == 429
    assert blocked.headers['retry-after'] == '60'
    assert blocked.headers['cache-control'] == 'no-store'
    assert blocked.headers['x-content-type-options'] == 'nosniff'
    assert client.get('/api/version').status_code == 200
    assert len(limiter) == 1
    clock.now += 60
    assert client.get('/api/auth/nonexistent').status_code == 404
    assert len(limiter) == 1


def test_http_keeps_only_fixed_size_identity_digests(client, monkeypatch):
    keys = []

    class Capture:
        def admit(self, key, limit):
            keys.append(key)
            return None

    monkeypatch.setattr(main, 'hits', Capture())
    assert client.get('/api/version').status_code == 200
    response = client.get('/api/admin/wg-fleet/probes/assignment',
                          headers={'Authorization': 'Bearer private-test-credential'})
    assert response.status_code in (401, 403)
    assert [key[1] for key in keys] == ['api', 'wg_probe']
    assert all(isinstance(key[0], bytes) and len(key[0]) == 32 for key in keys)


@pytest.mark.parametrize('value', ['', '-1', '+2', '2, 2', 'unknown'])
def test_invalid_content_length_returns_client_error_instead_of_server_error(client, value):
    response = client.post('/api/auth/login', content=b'{}',
                           headers={'Content-Length': value})
    assert response.status_code == 400


def test_duplicate_and_excessively_long_content_length_are_bounded(client):
    duplicated = client.post('/api/auth/login', content=b'{}',
                             headers=[('Content-Length', '2'), ('Content-Length', '2')])
    assert duplicated.status_code == 400
    huge = client.post('/api/auth/login', content=b'{}',
                       headers={'Content-Length': '9' * 5000})
    assert huge.status_code == 413
