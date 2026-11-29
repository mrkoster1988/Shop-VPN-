"""A migration review cannot allocate, hide stranded peers or outlive its facts."""
import asyncio
import json
import time
import uuid

import pytest
from fastapi import HTTPException

from app import config as c, service, wg_fleet as fleet, wg_fleet_health as health
from app import wg_fleet_plan as planner, wg_fleet_topology as topology
from app.db import db, one
from app.main import app
from app.security import admin
from test_shop import client, admin_headers
from test_wg_fleet import CONFIG, entitled, fake_provider, node, observation, reconcile


def setup_pair(client, *, capacity=20):
    node('source', load=50)
    node('target', load=10, capacity=capacity)
    return entitled(client, 'source')


def plan(sid='source', **kwargs):
    with db() as conn:
        return planner.build(conn, sid, 1, **kwargs)


def add_subscription(conn, sid='other', server='source', *, state='active', expires=None):
    uid = conn.execute('INSERT INTO users(email,created) VALUES (?,0)', (sid + '@example.test',)).lastrowid
    conn.execute('''INSERT INTO subscriptions(id,user_id,protocol,state,expires,server_id,secret,credential_id)
        VALUES (?,?,'wg',?,?,?,?,?)''',
        (sid, uid, state, expires or int(time.time()) + 86400, server, c.encrypt(CONFIG), c.encrypt(sid + '-key')))


def reserve(conn, sub_id='sub', target='target', *, state='active', role='standby', expires=None):
    sub = dict(conn.execute('SELECT * FROM subscriptions WHERE id=?', (sub_id,)).fetchone())
    target_node = dict(conn.execute('SELECT * FROM servers WHERE id=?', (target,)).fetchone())
    return fleet._remember(conn, sub, target_node, sub_id + '-backup-key', role,
                           c.encrypt(CONFIG) if state == 'active' else None,
                           expires or sub['expires'], state=state)


def verify(result, **changes):
    payload = {'id': result['source_server_id'], 'version': result['source_version'],
               'deadline_hours': 24, 'lost': result['mode'] == 'lost', 'plan_token': result['plan_token'], **changes}
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        return planner.verify(conn, payload)


def reject(code, fn):
    with pytest.raises(HTTPException) as error:
        fn()
    assert error.value.detail == code


def test_review_is_read_only_and_has_no_account_or_configuration_data(client, monkeypatch):
    expiry = setup_pair(client)
    with db() as conn:
        before = '\n'.join(conn.iterdump())
        result = planner.build(conn, 'source', 1)
        assert '\n'.join(conn.iterdump()) == before
        assert not conn.in_transaction
    assert result['can_start'] and result['read_only'] and not result['capacity_reserved']
    assert result['counts']['primary_active'] == 1
    assert result['counts']['new_slots_needed'] == 1
    assert result['counts']['peers_to_revoke'] == 1
    assert result['targets'] == [{'id': 'target', 'name': 'target', 'current_used': 0,
        'capacity': 20, 'existing_reservations': 0, 'new_reservations': 1, 'free_after': 19}]
    assert result['expires_at'] - result['generated_at'] == 120
    assert len(result['plan_token']) <= planner.MAX_TOKEN_LENGTH
    public = json.dumps(result)
    for private in ('original-key', 'PrivateKey', 'credential_id', 'user@example.com', 'subscription_id'):
        assert private not in public
    assert one("SELECT expires FROM subscriptions WHERE id='sub'")['expires'] == expiry
    assert verify(result)['counts'] == result['counts']


def test_existing_reserve_on_full_node_with_new_assignments_disabled_is_usable(client):
    setup_pair(client, capacity=1)
    with db() as conn:
        reserve(conn)
        conn.execute("INSERT INTO server_routing_nodes VALUES ('target',100,0,0,1,0)")
    result = plan()
    assert result['can_start']
    assert result['counts']['ready_standby'] == 1
    assert result['counts']['new_slots_needed'] == 0
    assert result['targets'][0]['existing_reservations'] == 1
    assert result['targets'][0]['free_after'] == 0


def test_completed_primary_rotation_waits_for_mirror_sync_before_reviewing_reserve(client,monkeypatch):
    setup_pair(client)
    fake_provider(monkeypatch)
    reconcile()
    original = plan()
    assert original['can_start'] and original['counts']['ready_standby'] == 1
    request = client.post('/api/subscriptions/sub/rotate',json={'request_id':str(uuid.uuid4())})
    assert request.status_code == 201, request.text
    asyncio.run(service.process_primary_rotations_locked())
    assert one('SELECT state FROM primary_rotations')['state'] == 'completed'
    assert one("SELECT primary_key_state FROM subscriptions WHERE id='sub'")['primary_key_state'] == 'active'
    # No fleet reconciliation ran between rotation completion and this review.
    with db() as conn:
        before = '\n'.join(conn.iterdump())
        blocked = planner.build(conn,'source',1)
        assert '\n'.join(conn.iterdump()) == before
    assert not blocked['can_start'] and blocked['counts']['ready_standby'] == 0
    assert blocked['counts']['busy_accounts'] == 1
    assert {'code':'busy_accounts','count':1} in blocked['blockers']
    reject('wg_fleet_plan_changed',lambda:verify(original))
    reject('wg_fleet_plan_not_ready',lambda:verify(blocked))
    # Normal reconciliation retires the stale reserve and prepares a new one;
    # the review itself neither creates nor revokes a remote peer.
    reconcile()
    reconcile()
    ready = plan()
    assert ready['can_start'] and ready['counts']['busy_accounts'] == 0
    assert ready['counts']['ready_standby'] == 1


def test_shared_last_slot_cannot_cover_two_accounts(client):
    setup_pair(client, capacity=1)
    with db() as conn:
        add_subscription(conn)
    result = plan()
    assert not result['can_start']
    assert result['counts']['primary_active'] == 2
    assert result['counts']['new_slots_needed'] == 2
    assert result['counts']['capacity_shortfall'] == 1
    assert result['targets'][0]['new_reservations'] == 1
    assert {'code': 'capacity_shortfall', 'count': 1} in result['blockers']


def test_many_accounts_share_capacity_without_reloading_their_configs(client):
    setup_pair(client, capacity=40)
    node('target-c', load=10, capacity=40)
    with db() as conn:
        for index in range(100):
            add_subscription(conn, sid='account-' + str(index))
        # An unrelated config is neither parsed nor decrypted by the review.
        add_subscription(conn, sid='unrelated', server='target-c')
        conn.execute("UPDATE subscriptions SET secret='not-a-config',credential_id='not-a-credential' WHERE id='unrelated'")
        before = conn.total_changes
        result = planner.build(conn, 'source', 1)
        assert conn.total_changes == before
    assert result['counts']['primary_active'] == 101
    assert result['counts']['capacity_shortfall'] == 22
    assert sum(target['new_reservations'] for target in result['targets']) == 79
    assert all(target['free_after'] == 0 for target in result['targets'])


@pytest.mark.parametrize('state', ['pending', 'active', 'revoking'])
def test_retiring_or_revoking_placement_keeps_its_slot(client, state):
    setup_pair(client, capacity=1)
    node('elsewhere')
    with db() as conn:
        add_subscription(conn, server='elsewhere')
        reserve(conn, 'other', role='retiring', state=state)
    result = plan()
    assert result['counts']['capacity_shortfall'] == 0  # elsewhere still has a free slot
    assert [row['id'] for row in result['targets']] == ['elsewhere']
    with db() as conn:
        conn.execute("UPDATE servers SET state='disabled' WHERE id='elsewhere'")
    assert plan()['counts']['capacity_shortfall'] == 1


def test_device_profiles_share_slot_but_readiness_waits_for_device_peer(client):
    expires = setup_pair(client, capacity=1)
    with db() as conn:
        reserve(conn)
        conn.execute('''INSERT INTO devices(id,subscription_id,request_id,name,state,expires,secret,credential_id,created)
            VALUES ('phone','sub','phone-request','Phone','active',?,?,?,0)''',
            (expires, c.encrypt(CONFIG), c.encrypt('phone-key')))
    pending = plan()
    assert pending['can_start'] and pending['counts']['technical_devices'] == 1
    assert pending['counts']['ready_standby'] == 0
    assert pending['counts']['standby_preparing'] == 1
    with db() as conn:
        sub = dict(conn.execute("SELECT * FROM subscriptions WHERE id='sub'").fetchone())
        target = dict(conn.execute("SELECT * FROM servers WHERE id='target'").fetchone())
        fleet._remember(conn, sub, target, 'phone-key', 'standby_device', c.encrypt(CONFIG), expires, device_id='phone')
    ready = plan()
    assert ready['counts']['ready_standby'] == 1
    assert ready['targets'][0]['current_used'] == 1
    assert ready['counts']['peers_to_revoke'] == 2


def test_pending_issuance_counts_potential_remote_key_and_preserves_expiry(client):
    expires = setup_pair(client)
    with db() as conn:
        conn.execute("UPDATE subscriptions SET state='pending',secret=NULL WHERE id='sub'")
    result = plan()
    assert result['counts']['primary_pending'] == 1 and result['counts']['primary_active'] == 0
    assert result['counts']['peers_to_revoke'] == 1
    assert result['counts']['new_slots_needed'] == 1
    assert one("SELECT expires FROM subscriptions WHERE id='sub'")['expires'] == expires


def test_standby_only_node_includes_affected_accounts_and_replacement(client):
    setup_pair(client)
    node('third', load=20)
    with db() as conn:
        reserve(conn)
    result = plan('target')
    assert result['counts']['primary_active'] == 0
    assert result['counts']['standby_only_accounts'] == 1
    assert result['counts']['new_slots_needed'] == 1
    assert result['counts']['peers_to_revoke'] == 1
    assert result['targets'][0]['id'] == 'third'
    assert 'standby_only_affected' in result['warnings']


def test_busy_account_is_not_misreported_as_capacity_failure(client):
    setup_pair(client)
    with db() as conn:
        conn.execute("INSERT INTO wg_fleet_revocations VALUES ('sub',?)", (int(time.time()),))
    result = plan()
    assert not result['can_start']
    assert result['counts']['busy_accounts'] == 1
    assert result['counts']['capacity_shortfall'] == 0
    assert {'code': 'busy_accounts', 'count': 1} in result['blockers']


def test_pending_reserve_is_distinct_from_unavailable_existing_reserve(client):
    setup_pair(client)
    with db() as conn:
        reserve(conn, state='pending')
    result = plan()
    assert result['can_start'] and result['counts']['standby_preparing'] == 1
    assert 'peer_preparation_required' in result['warnings']
    with db() as conn:
        conn.execute("UPDATE servers SET state='maintenance' WHERE id='target'")
    result = plan()
    assert not result['can_start']
    assert {'code': 'existing_reserve_unavailable', 'count': 1} in result['blockers']


def test_unknown_or_same_provider_is_not_independent_but_existing_reserve_survives(client):
    setup_pair(client)
    with db() as conn:
        topology.set_policy(conn, 'different_provider')
        topology.update(conn, 'source', provider='Provider A')
    assert plan()['counts']['capacity_shortfall'] == 1
    with db() as conn:
        topology.update(conn, 'target', provider='provider a')
    assert plan()['counts']['capacity_shortfall'] == 1
    with db() as conn:
        reserve(conn)
    result = plan()
    assert result['can_start'] and result['counts']['ready_standby'] == 1
    assert 'standby_separation_unconfirmed' in result['warnings']


def test_separation_filters_before_minimum_load_and_preview_ties_are_stable(client):
    setup_pair(client)
    node('target-c', load=20)
    node('target-b', load=20)
    with db() as conn:
        topology.set_policy(conn, 'different_provider')
        for sid, label in [('source', 'one'), ('target', 'one'), ('target-b', 'two'), ('target-c', 'three')]:
            topology.update(conn, sid, provider=label)
    assert plan()['targets'][0]['id'] == 'target-b'
    assert plan()['targets'][0]['id'] == 'target-b'


def test_guest_subscriptions_do_not_cross_into_standard_pool(client):
    setup_pair(client)
    with db() as conn:
        conn.execute("UPDATE subscriptions SET wg_configuration='wg-guest' WHERE id='sub'")
    assert plan()['counts']['capacity_shortfall'] == 1


def test_policy_off_archived_and_existing_operation_block_review(client):
    setup_pair(client)
    with db() as conn:
        conn.execute('UPDATE wg_fleet_policy SET enabled=0')
        conn.execute("INSERT INTO wg_fleet_nodes(server_id,archived,created) VALUES ('source',1,0)")
        conn.execute("INSERT INTO wg_fleet_operations(id,source_server_id,deadline,created,updated) VALUES ('op','source',1,1,1)")
    result = plan()
    assert not result['can_start']
    assert {item['code'] for item in result['blockers']} >= {'policy_disabled', 'source_archived', 'operation_pending'}
    reject('wg_fleet_plan_not_ready', lambda: verify(result))


def test_token_rejects_new_capacity_reservation_before_drain(client):
    setup_pair(client, capacity=1)
    reviewed = plan()
    with db() as conn:
        add_subscription(conn, server='target')
    reject('wg_fleet_plan_changed', lambda: verify(reviewed))
    assert one('SELECT count(*) AS n FROM wg_fleet_operations')['n'] == 0


@pytest.mark.parametrize('change', [
    {'lost': True}, {'deadline_hours': 1}, {'id': 'target'}, {'version': 2},
])
def test_token_is_bound_to_the_reviewed_operation(client, change):
    setup_pair(client)
    result = plan()
    reject('wg_fleet_plan_changed', lambda: verify(result, **change))


def test_token_expiry_tampering_and_wrong_purpose_are_rejected(client):
    setup_pair(client)
    result = plan()
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        payload = {'id': 'source', 'version': 1, 'plan_token': result['plan_token']}
        reject('wg_fleet_plan_expired', lambda: planner.verify(conn, payload, now=result['expires_at']))
        changed = result['plan_token'][:20] + ('a' if result['plan_token'][20] != 'a' else 'b') + result['plan_token'][21:]
        reject('wg_fleet_plan_invalid', lambda: planner.verify(conn, {**payload, 'plan_token': changed}))
        receipt = json.loads(c.decrypt(result['plan_token']))
        receipt['purpose'] = 'another-operation'
        reject('wg_fleet_plan_invalid', lambda: planner.verify(conn, {**payload, 'plan_token': c.encrypt(json.dumps(receipt))}))


def test_fresh_health_is_rechecked_at_execution(client):
    setup_pair(client)
    result = plan()
    report = observation('target', sequence=2, https_ok=False, failure_code='https_failed')
    with db() as conn:
        health.ingest(conn, report, report['probe_id'])
    reject('wg_fleet_plan_changed', lambda: verify(result))


def test_equivalent_health_refresh_does_not_invalidate_same_decision(client):
    setup_pair(client)
    result = plan()
    report = observation('target', sequence=2)
    with db() as conn:
        health.ingest(conn, report, report['probe_id'])
        conn.execute('BEGIN IMMEDIATE') if not conn.in_transaction else None
        verified = planner.verify(conn, {'id': 'source', 'version': 1, 'plan_token': result['plan_token']},
                                  now=result['generated_at'] + 1)
    assert verified['can_start']


def test_token_observes_account_change_even_if_aggregate_counts_stay_equal(client):
    setup_pair(client)
    result = plan()
    with db() as conn:
        conn.execute("UPDATE subscriptions SET expires=expires+3600 WHERE id='sub'")
    reject('wg_fleet_plan_changed', lambda: verify(result))


def test_corrupt_remote_identity_fails_with_safe_error(client):
    setup_pair(client)
    with db() as conn:
        conn.execute("UPDATE subscriptions SET credential_id='damaged-ciphertext' WHERE id='sub'")
    reject('wg_fleet_plan_not_ready', plan)


@pytest.mark.parametrize('kwargs', [
    {'version': True}, {'version': 0}, {'deadline_hours': True}, {'deadline_hours': 0},
    {'deadline_hours': 721}, {'lost': 1}, {'sid': ''}, {'sid': 'source\n'},
])
def test_inputs_use_strict_types_and_bounds(client, kwargs):
    setup_pair(client)
    args = {'sid': 'source', 'version': 1, **kwargs}
    with db() as conn:
        reject('wg_fleet_plan_invalid', lambda: planner.build(conn, **args))


def test_source_version_and_verification_transaction_are_required(client):
    setup_pair(client)
    result = plan()
    with db() as conn:
        reject('wg_fleet_plan_changed', lambda: planner.build(conn, 'source', 2))
        with pytest.raises(RuntimeError, match='RequiresTransaction'):
            planner.verify(conn, {'id': 'source', 'version': 1, 'plan_token': result['plan_token']})


def test_unlimited_capacity_is_not_rendered_as_zero_free_slots(client):
    setup_pair(client, capacity=0)
    result = plan(lost=True)
    assert result['targets'][0]['free_after'] is None
    assert result['mode'] == 'lost' and result['deadline'] == result['generated_at']
    assert verify(result)['can_start']


def test_administrator_can_review_without_receipt_but_cannot_drain(client):
    setup_pair(client)
    app.dependency_overrides[admin] = lambda: {'id': 'reviewer', 'role': 'admin'}
    try:
        result = client.post('/api/admin/wg-fleet/commands', json={
            'action': 'drain_plan', 'payload': {'id': 'source', 'version': 1}})
        assert result.status_code == 200, result.text
        assert 'no-store' in result.headers['cache-control']
        assert one('SELECT count(*) AS n FROM wg_fleet_requests')['n'] == 0
        assert one('SELECT count(*) AS n FROM wg_fleet_audit')['n'] == 0
        denied = client.post('/api/admin/wg-fleet/commands', json={
            'action': 'drain', 'request_id': str(uuid.uuid4()),
            'payload': {'id': 'source', 'version': 1, 'plan_token': result.json()['plan']['plan_token']}})
        assert denied.status_code == 403
        assert one('SELECT count(*) AS n FROM wg_fleet_operations')['n'] == 0
    finally:
        app.dependency_overrides.pop(admin, None)


def test_confirmed_drain_replay_survives_review_expiry(client, monkeypatch):
    setup_pair(client)
    result = plan()
    command = {'action': 'drain', 'request_id': str(uuid.uuid4()),
               'payload': {'id': 'source', 'version': 1, 'plan_token': result['plan_token']}}
    initial = client.post('/api/admin/wg-fleet/commands', headers=admin_headers(), json=command)
    assert initial.status_code == 200, initial.text
    monkeypatch.setattr(planner.time, 'time', lambda: result['expires_at'] + 1)
    repeat = client.post('/api/admin/wg-fleet/commands', headers=admin_headers(), json=command)
    assert repeat.status_code == 200, repeat.text
    assert repeat.json() == initial.json()
    assert one('SELECT count(*) AS n FROM wg_fleet_operations')['n'] == 1


def test_stale_capacity_rejects_actual_drain_before_any_mutation(client):
    setup_pair(client, capacity=1)
    result = plan()
    with db() as conn:
        add_subscription(conn, server='target')
    denied = client.post('/api/admin/wg-fleet/commands', headers=admin_headers(), json={
        'action': 'drain', 'request_id': str(uuid.uuid4()),
        'payload': {'id': 'source', 'version': 1, 'plan_token': result['plan_token']}})
    assert denied.status_code == 409 and denied.json()['detail'] == 'wg_fleet_plan_changed'
    assert one("SELECT state,version FROM servers WHERE id='source'") == {'state': 'active', 'version': 1}
    assert one('SELECT count(*) AS n FROM wg_fleet_operations')['n'] == 0
    assert one('SELECT count(*) AS n FROM wg_fleet_requests')['n'] == 0
