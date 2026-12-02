"""Accepted observations must justify admission and recovery independently."""
import time

import pytest

from app import wg_fleet as fleet, wg_fleet_health as health
from app import wg_fleet_management as management
from app.db import db, one
from test_shop import client
from test_wg_fleet import entitled, fake_provider, node, observation, reconcile


def accept(sid, sequence, **changes):
    data = observation(sid, sequence=sequence, **changes)
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        state = health.ingest(conn, data, data['probe_id'])
        fleet.record_failure(conn, data)
        decision = fleet.recovery_decision(conn, sid, data['server_version'])
    return state, decision


def placements():
    with db() as conn:
        return [dict(row) for row in conn.execute(
            'SELECT id,subscription_id,server_id,credential_id,identity_hash,role,state,'
            'target_expires,server_version FROM wg_fleet_placements ORDER BY id')]


def setup_fleet(client, monkeypatch):
    node('node-a', load=10)
    node('node-b', load=20)
    node('node-c', load=30)
    expiry = entitled(client)
    created, revoked = fake_provider(monkeypatch)
    reconcile()
    assert len(created) == 1 and created[0]['server_id'] == 'node-b'
    return expiry, created, revoked


@pytest.mark.parametrize('sid', ['node-a', 'node-b'])
def test_two_service_errors_never_move_primary_or_retire_standby(client, monkeypatch, sid):
    expiry, created, revoked = setup_fleet(client, monkeypatch)
    before = placements()
    feed = client.get('/api/flow/wireguard/subscriptions/sub').json()
    # This is the authenticated collector's classification of a valid 503 (or
    # any unexpected HTTP status). Handshake and bytes may still be fresh.
    for sequence in (2, 3):
        state, decision = accept(sid, sequence, https_ok=False,
                                 failure_code='https_service_unavailable')
        assert state['failure_domain'] == 'control_service'
        assert not state['healthy'] and not state['traffic_verified']
        assert not state['failover_evidence'] and state['traffic_expires_at'] is None
        assert decision == {'confirmed': False, 'reason': 'control_service_unavailable',
                            'consecutive_failures': 0, 'required_failures': 2}
        reconcile()
        assert placements() == before
        assert not revoked and len(created) == 1
        assert one('SELECT count(*) n FROM wg_fleet_operations')['n'] == 0
        assert one('SELECT count(*) n FROM wg_fleet_moves')['n'] == 0
        assert one("SELECT server_id,expires FROM subscriptions WHERE id='sub'") == {
            'server_id': 'node-a', 'expires': expiry}
    assert client.get('/api/flow/wireguard/subscriptions/sub').json() == feed
    with db() as conn:
        assert not fleet.confirmed_failure(conn, sid)
        assert sid not in {item['id'] for item in fleet.candidates(conn)}
        assert 'node-c' in {item['id'] for item in fleet.candidates(conn)}
        assert conn.execute('SELECT consecutive FROM wg_fleet_failures WHERE server_id=?',
                            (sid,)).fetchone()[0] == 0
    # A new complete report restores admission. The failed control-service
    # report never preserves an earlier success or extends its traffic lease.
    state, _ = accept(sid, 4)
    assert state['healthy'] and state['traffic_verified']
    assert state['traffic_expires_at'] <= state['checked_at'] + health.HEALTH_TTL_SECONDS


@pytest.mark.parametrize('neutral', [
    {'https_ok': False, 'failure_code': 'https_service_unavailable'},
    {'dns_ok': False, 'https_ok': False, 'handshake_at': 0,
     'rx_delta_bytes': 0, 'tx_delta_bytes': 0, 'failure_code': 'namespace_unavailable'},
    {'cpu_percent': None, 'failure_code': 'metrics_failed'},
])
def test_unknown_observation_breaks_streak_but_true_failures_still_recover(
        client, monkeypatch, neutral):
    expiry, created, revoked = setup_fleet(client, monkeypatch)
    before = placements()
    for sequence, changes, expected_count in (
        (2, {'https_ok': False, 'failure_code': 'https_failed'}, 1),
        (3, neutral, 0),
        (4, {'https_ok': False, 'failure_code': 'https_failed'}, 1),
    ):
        _, decision = accept('node-a', sequence, **changes)
        assert decision['consecutive_failures'] == expected_count
        assert not decision['confirmed']
        reconcile()
        assert placements() == before
        assert not revoked and len(created) == 1
        assert one('SELECT count(*) n FROM wg_fleet_operations')['n'] == 0
    _, decision = accept('node-a', 5, https_ok=False, failure_code='https_failed')
    assert decision['confirmed'] and decision['reason'] == 'confirmed_datapath_failure'
    # Scheduling an emergency migration can cross a wall-clock second.
    clock = int(time.time())
    monkeypatch.setattr(time, 'time', lambda: clock)
    original_drain = fleet.drain

    def drain_after_tick(*args, **kwargs):
        nonlocal clock
        clock += 1
        return original_drain(*args, **kwargs)

    monkeypatch.setattr(fleet, 'drain', drain_after_tick)
    reconcile()
    assert one("SELECT server_id,expires FROM subscriptions WHERE id='sub'") == {
        'server_id': 'node-b', 'expires': expiry}
    assert one('SELECT count(*) n FROM wg_fleet_operations')['n'] == 1
    assert any(peer['server_id'] == 'node-a' for peer in revoked)


@pytest.mark.parametrize('changes,code', [
    ({'dns_ok': False}, 'dns_failed'),
    ({'https_ok': False}, 'https_failed'),
    ({'handshake_at': 0}, 'handshake_missing'),
    ({'handshake_at': -181}, 'handshake_stale'),
    ({'rx_delta_bytes': 0}, 'traffic_missing'),
])
def test_legacy_implicit_failure_has_one_health_and_recovery_interpretation(client, changes, code):
    node('node-a')
    if changes.get('handshake_at') == -181:
        changes = {**changes, 'handshake_at': int(time.time()) - 181}
    for sequence in (2, 3):
        state, decision = accept('node-a', sequence, **changes)
        assert state['failure_code'] == code and state['failure_domain'] == 'datapath'
        assert not state['traffic_verified'] and state['failover_evidence']
        assert decision['consecutive_failures'] == sequence - 1
    assert decision['confirmed']


@pytest.mark.parametrize('explicit_code', [None, 'metrics_failed'])
def test_missing_capacity_metrics_preserves_only_current_traffic_proof(client, explicit_code):
    node('node-a')
    now = int(time.time())
    state, decision = accept('node-a', 2, handshake_at=now - 175,
        cpu_percent=None, rx_bps=None, tx_bps=None, bandwidth_capacity_bps=None,
        failure_code=explicit_code)
    assert state['traffic_verified'] and state['traffic_status'] == 'verified'
    assert state['metrics_status'] == 'unavailable' and state['failure_code'] == 'metrics_failed'
    assert not state['healthy'] and not state['failover_evidence']
    assert not decision['confirmed'] and decision['reason'] == 'traffic_verified'
    with db() as conn:
        row = management.snapshot(conn)['nodes'][0]
        assert row['traffic_verified'] and row['load_score'] is None
        assert row['observer']['traffic_verified'] and row['observer']['metrics_status'] == 'unavailable'
        assert not row['readiness']['can_activate'] and not row['readiness']['eligible_for_new']
        assert 'probe_unhealthy' in row['readiness']['allocation_blockers']
        assert fleet.candidates(conn) == []
        expired = health.health_summary(conn, 'node-a', 1, now=now + 6)
        assert expired['status'] == 'stale' and not expired['traffic_verified']
        assert not expired['failover_evidence'] and expired['traffic_expires_at'] is None


def test_stale_metrics_do_not_look_like_current_admin_load(client, monkeypatch):
    node('node-a', load=40)
    now = int(time.time())
    with db() as conn:
        assert management.snapshot(conn)['nodes'][0]['load_score'] == .4
        monkeypatch.setattr(time, 'time', lambda: now + 181)
        row = management.snapshot(conn)['nodes'][0]
        assert row['load_score'] is None and row['metrics_status'] == 'stale'
        assert not row['traffic_verified'] and row['traffic_status'] == 'stale'
        assert row['observer']['recovery']['reason'] == 'observation_stale'


@pytest.mark.parametrize('change', ['stale', 'revoked', 'version_changed'])
def test_counter_cannot_override_evidence_freshness_or_source_lifecycle(client, change):
    node('node-a')
    for sequence in (2, 3):
        accept('node-a', sequence, https_ok=False, failure_code='https_failed')
    with db() as conn:
        assert fleet.confirmed_failure(conn, 'node-a')
        now = int(time.time())
        if change == 'stale':
            now += 181
        elif change == 'revoked':
            health.revoke_probe(conn, 'node-a', 'probe-node-a', 1)
        else:
            conn.execute("UPDATE servers SET version=2 WHERE id='node-a'")
        assert not fleet.confirmed_failure(conn, 'node-a', now)
        # The decision guard, not a counter deletion, rejects obsolete proof.
        assert conn.execute("SELECT consecutive FROM wg_fleet_failures WHERE server_id='node-a'").fetchone()[0] == 2
