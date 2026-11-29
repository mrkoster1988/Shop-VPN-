"""Review tokens and batch stops preserve the 2.036 host delivery protocol."""
import copy
import json
import uuid

import pytest

from app import config as c, wg_observer_hosts as hosts, wg_observer_host_plan as plans
from app.db import db, one
from test_shop import client
from test_wg_fleet import node
from test_wg_observer_hosts import (context, enroll, report, poll, body, snapshot, queue,
                                   receipt, assert_error, execute as legacy_execute)


ACTOR = 'shop:None'


@pytest.fixture
def rollout(context, monkeypatch):
    monkeypatch.setattr(plans, 'time', hosts.time)
    return context


def evidence(tag='v2.036', **changes):
    now = int(plans.time.time())
    return {'tag': tag, 'commit': 'a' * 40, 'published_at': now - 3600,
            'checked_at': now, 'url': plans.RELEASES_URL + '/tag/' + tag, **changes}


def request(enrolled, inventory, action='install', tag='v2.036'):
    current = snapshot(enrolled)
    return {'id': current['id'], 'version': current['version'], 'items': [
        {'installation_id': item['id'], 'fingerprint': item['fingerprint'], 'action': action,
         **({'release': tag} if action != 'recover' else {})} for item in inventory]}


def reviewed(enrolled, inventory, action='install', tag='v2.036', *, actor=ACTOR):
    payload = request(enrolled, inventory, action, tag)
    with db() as conn:
        assert hosts.preflight(conn, 'observer_host_plan', payload, actor) == (None if action == 'recover' else tag)
        return hosts.execute(conn, 'observer_host_plan', payload, actor=actor,
                             release_check=None if action == 'recover' else evidence(tag))


def payload_for(review):
    plan = review['plan']
    return {'id': plan['host_id'], 'version': plan['host_version'], 'items': copy.deepcopy(plan['items']),
            'plan_token': plan['plan_token']}


def start(review, *, actor=ACTOR, check=None, payload=None):
    plan = review['plan']
    check = check if check is not None else (None if plan['release_check'] is None else
                                           plan['release_check'] | {'checked_at': int(plans.time.time())})
    with db() as conn:
        return hosts.execute(conn, 'observer_host_jobs', payload or payload_for(review), actor=actor, release_check=check)


def batch(enrolled, batch_id):
    with db() as conn:
        return hosts.batch_snapshot(conn, enrolled['host']['id'], batch_id)


def cancel_batch(enrolled, batch_id):
    current, current_batch = snapshot(enrolled), batch(enrolled, batch_id)
    payload = {'id': current['id'], 'version': current['version'],
               'batch_id': batch_id, 'batch_version': current_batch['version']}
    with db() as conn:
        assert hosts.preflight(conn, 'observer_host_batch_cancel', payload, ACTOR) is None
        return hosts.execute(conn, 'observer_host_batch_cancel', payload, actor=ACTOR)


def prepared(count=2, *, long_ids=False):
    inventory = []
    for index in range(count):
        sid = 'node-' + str(index)
        node(sid)
        inventory.append(report(sid, id=str(index).zfill(64) if long_ids else sid))
    enrolled = enroll()
    poll(enrolled, installations=inventory)
    return enrolled, inventory


def durable():
    with db() as conn:
        return list(conn.iterdump())


def test_plan_and_preflight_are_read_only_bounded_and_actor_bound(rollout, monkeypatch):
    enrolled, inventory = prepared()
    payload = request(enrolled, inventory)
    before = durable()
    with db() as conn, monkeypatch.context() as patch:
        patch.setattr(plans.c, 'encrypt', lambda *_: pytest.fail('Preflight must not create tokens'))
        assert hosts.preflight(conn, 'observer_host_plan', payload, ACTOR) == 'v2.036'
        assert conn.total_changes == 0 and not conn.in_transaction
    review = reviewed(enrolled, inventory)
    plan = review['plan']
    assert set(review) == {'host', 'plan'} and review['host'] == snapshot(enrolled)
    assert set(plan) == {'schema_version', 'host_id', 'host_version', 'host_generation', 'generated_at',
                         'expires_at', 'read_only', 'stop_on_failure', 'can_start', 'items',
                         'release_check', 'commit_pinned', 'plan_token'}
    assert plan['read_only'] is plan['stop_on_failure'] is plan['can_start'] is True
    assert plan['commit_pinned'] is False and plan['expires_at'] - plan['generated_at'] == 180
    assert plan['items'] == payload['items'] and len(plan['plan_token']) <= 2048
    token = json.loads(c.decrypt(plan['plan_token']))
    assert token['actor'] == ACTOR and 'items' not in token
    assert durable() == before
    with db() as conn:
        assert hosts.preflight(conn, 'observer_host_jobs', payload_for(review), ACTOR) == 'v2.036'
    assert_error('plan_invalid', lambda: start(review, actor='miniapp:' + str(uuid.uuid4())), 422)
    assert durable() == before


def test_review_does_not_commit_the_callers_transaction(rollout):
    enrolled, inventory = prepared()
    payload = request(enrolled, inventory)
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        conn.execute('UPDATE wg_observer_hosts SET name=?', ('Uncommitted',))
        hosts.execute(conn, 'observer_host_plan', payload, actor=ACTOR, release_check=evidence())
        assert conn.in_transaction
        conn.rollback()
    assert snapshot(enrolled)['name'] == 'Observer host'


def test_uniform_batch_and_legacy_direct_jobs_remain_independent(rollout):
    enrolled, inventory = prepared(3)
    review = reviewed(enrolled, inventory[:2])
    saved = start(review)
    assert set(saved) == {'host', 'jobs', 'batch'}
    row = saved['batch']
    assert row['state'] == 'active' and row['version'] == 1 and row['commit_pinned'] is False
    assert row['job_ids'] == [job['id'] for job in saved['jobs']]
    assert row['counts'] == {'queued': 2, 'delivered': 0, 'succeeded': 0, 'failed': 0,
                             'interrupted': 0, 'cancelled': 0, 'unconfirmed': 0}
    payload = request(enrolled, inventory[2:])
    with db() as conn:
        assert hosts.preflight(conn, 'observer_host_jobs', payload, ACTOR) is None
        direct = hosts.execute(conn, 'observer_host_jobs', payload)
    assert set(direct) == {'host', 'jobs'} and len(direct['host']['batches']) == 1
    with db() as conn:
        assert conn.execute('SELECT count(*) FROM wg_observer_batch_jobs').fetchone()[0] == 2
        assert conn.execute('PRAGMA foreign_key_check').fetchall() == []


@pytest.mark.parametrize('variant', ['order', 'release', 'fingerprint', 'generation', 'status', 'binding'])
def test_plan_invalidates_material_changes_before_any_job_or_batch_write(rollout, variant):
    enrolled, inventory = prepared()
    review, payload = reviewed(enrolled, inventory), None
    payload = payload_for(review)
    if variant == 'order':
        payload['items'].reverse()
    elif variant == 'release':
        for item in payload['items']:
            item['release'] = 'v2.035'
    elif variant == 'fingerprint':
        inventory[0]['fingerprint'] = 'd' * 64
        poll(enrolled, 2, inventory)
    else:
        with db() as conn:
            if variant == 'generation':
                conn.execute('UPDATE wg_observer_hosts SET generation=generation+1')
            elif variant == 'status':
                conn.execute("UPDATE wg_observer_installations SET status='installed'")
            else:
                conn.execute('UPDATE wg_fleet_probes SET generation=generation+1')
    before = durable()
    assert_error('plan_changed', lambda: start(review, payload=payload))
    assert durable() == before


def test_ordinary_inventory_refresh_does_not_invalidate_review(rollout):
    enrolled, inventory = prepared()
    review = reviewed(enrolled, inventory)
    rollout[0] += 60
    refreshed = [item | {'timer_active': True, 'timer_enabled': True} for item in inventory]
    poll(enrolled, 2, refreshed)
    saved = start(review)
    assert saved['batch']['release_check']['checked_at'] == rollout[0]
    assert saved['batch']['counts']['queued'] == 2


@pytest.mark.parametrize('variant', ['expired', 'tampered', 'purpose', 'future'])
def test_plan_token_expiry_tampering_purpose_and_future_time(rollout, variant):
    enrolled, inventory = prepared()
    review = reviewed(enrolled, inventory)
    payload = payload_for(review)
    code, status = 'plan_invalid', 422
    if variant == 'expired':
        rollout[0] += plans.TOKEN_TTL_SECONDS
        code, status = 'plan_expired', 409
    elif variant == 'tampered':
        token = payload['plan_token']
        payload['plan_token'] = token[:20] + ('a' if token[20] != 'a' else 'b') + token[21:]
    else:
        token = json.loads(c.decrypt(payload['plan_token']))
        if variant == 'purpose':
            token['purpose'] = 'pushok-wg-drain-plan-v1'
        else:
            token['issued_at'] += 1
            token['expires_at'] += 1
        payload['plan_token'] = c.encrypt(json.dumps(token))
    before = durable()
    assert_error(code, lambda: start(review, payload=payload), status)
    assert durable() == before


@pytest.mark.parametrize('change', [{'commit': 'b' * 40}, {'published_at': 1}])
def test_fresh_release_check_must_match_reviewed_publication_identity(rollout, change):
    enrolled, inventory = prepared()
    review = reviewed(enrolled, inventory)
    before = durable()
    assert_error('plan_changed', lambda: start(review, check=evidence(**change)))
    assert durable() == before


@pytest.mark.parametrize('change', [{'commit': 'not-a-sha'}, {'tag': 'v2.035'},
                                    {'url': 'https://private.example/download'}, {'checked_at': 1},
                                    {'commit_pinned': True}, {'published_at': True}])
def test_invalid_release_evidence_never_issues_a_plan(rollout, change):
    enrolled, inventory = prepared()
    with db() as conn:
        assert_error('plan_not_ready', lambda: hosts.execute(conn, 'observer_host_plan',
            request(enrolled, inventory), actor=ACTOR, release_check=evidence(**change)))
    assert one('SELECT count(*) n FROM wg_observer_batches')['n'] == 0


def test_recover_review_requires_no_release_catalogue_and_known_downgrade_is_blocked(rollout):
    enrolled, inventory = prepared()
    inventory[0] |= {'status': 'recovery_required', 'fingerprint': '9' * 64}
    inventory[1] |= {'status': 'installed', 'release': 'v2.040', 'fingerprint': '8' * 64}
    poll(enrolled, 2, inventory)
    review = reviewed(enrolled, inventory[:1], action='recover')
    assert review['plan']['release_check'] is None
    with db() as conn:
        assert hosts.preflight(conn, 'observer_host_jobs', payload_for(review), ACTOR) is None
    assert start(review)['batch']['release'] is None
    assert_error('plan_not_ready', lambda: reviewed(enrolled, inventory[1:], action='upgrade', tag='v2.039'))


def test_review_rejects_mixed_actions_or_tags_atomically(rollout):
    enrolled, inventory = prepared()
    payload = request(enrolled, inventory)
    payload['items'][1]['release'] = 'v2.035'
    with db() as conn:
        assert_error('invalid', lambda: hosts.preflight(conn, 'observer_host_plan', payload, ACTOR), 422)
    inventory[1]['status'] = 'installed'
    poll(enrolled, 2, inventory)
    payload['items'][1].update(action='upgrade', release='v2.036')
    with db() as conn:
        assert_error('invalid', lambda: hosts.preflight(conn, 'observer_host_plan', payload, ACTOR), 422)


@pytest.mark.parametrize('failure,error', [('failed', 'upgrade_failed'), ('interrupted', 'operation_interrupted')])
def test_failed_ack_stops_own_batch_but_allows_other_batch_and_explicit_recover(rollout, failure, error):
    enrolled, inventory = prepared(4)
    first = start(reviewed(enrolled, inventory[:3]))
    second = start(reviewed(enrolled, inventory[3:]))
    delivered = poll(enrolled, 2, inventory)['job']
    assert delivered['id'] == first['jobs'][0]['id']
    inventory[0] |= {'status': 'recovery_required', 'fingerprint': '6' * 64}
    failed_receipt = receipt(delivered, failure, error)
    response = poll(enrolled, 3, inventory, failed_receipt)
    assert response['ack_job_id'] == delivered['id']
    assert response['job']['id'] == second['jobs'][0]['id']
    stopped = batch(enrolled, first['batch']['id'])
    assert stopped['state'] == 'paused' and stopped['stop_reason'] == failure
    assert stopped['stop_job_id'] == delivered['id'] and stopped['counts']['queued'] == 2
    assert stopped['counts']['delivered'] == 0
    recovery = start(reviewed(enrolled, inventory[:1], action='recover'))
    next_job = poll(enrolled, 4, inventory, receipt(response['job']))['job']
    assert next_job['id'] == recovery['jobs'][0]['id'] and next_job['action'] == 'recover'
    assert batch(enrolled, first['batch']['id']) == stopped
    poll(enrolled, 5, inventory, failed_receipt)
    assert batch(enrolled, first['batch']['id']) == stopped  # Duplicate ACK must not update/pause again.
    inventory[0] |= {'status': 'installed', 'fingerprint': '7' * 64}
    assert poll(enrolled, 6, inventory, receipt(next_job))['job'] is None
    assert batch(enrolled, recovery['batch']['id'])['state'] == 'finished'
    cancelled = cancel_batch(enrolled, first['batch']['id'])['batch']
    assert cancelled['state'] == 'finished' and cancelled['counts']['cancelled'] == 2
    assert cancelled['stop_reason'] == failure and cancelled['stop_job_id'] == delivered['id']


@pytest.mark.parametrize('variant,code', [('fingerprint', 'installation_changed'),
                                        ('status', 'installation_changed'), ('binding', 'assignment_changed')])
def test_pre_dispatch_failure_pauses_rest_of_batch_and_dispatches_legacy_job(rollout, variant, code):
    enrolled, inventory = prepared(3)
    saved = start(reviewed(enrolled, inventory[:2]))
    direct = queue(enrolled, inventory[2:])
    if variant == 'fingerprint':
        inventory[0]['fingerprint'] = '5' * 64
    elif variant == 'status':
        inventory[0]['status'] = 'installed'
    else:
        with db() as conn:
            conn.execute('UPDATE wg_fleet_probes SET generation=2 WHERE server_id=?', (inventory[0]['id'],))
    response = poll(enrolled, 2, inventory)
    assert response['job']['id'] == direct['jobs'][0]['id']
    stopped = batch(enrolled, saved['batch']['id'])
    assert stopped['state'] == 'paused' and stopped['counts']['queued'] == 1 and stopped['counts']['failed'] == 1
    assert one('SELECT error_code FROM wg_observer_jobs WHERE id=?', (saved['jobs'][0]['id'],))['error_code'] == code


def test_cancel_remaining_preserves_delivered_bytes_and_exact_poll_replay(rollout):
    from test_wg_observer_host import agent
    enrolled, inventory = prepared(3)
    saved = start(reviewed(enrolled, inventory))
    raw = json.dumps(body(enrolled, 2, inventory), separators=(',', ':')).encode()
    response = poll(enrolled, raw=raw)
    assert set(response) == {'schema_version', 'host_id', 'generation', 'sequence', 'ack_job_id', 'job'}
    assert set(response['job']) == agent.JOB_FIELDS
    assert set(saved['jobs'][0]) == set(hosts.JOB_PUBLIC)
    with db() as conn:
        previous = conn.execute('SELECT response FROM wg_observer_hosts').fetchone()[0]
        delivery = conn.execute("SELECT delivery FROM wg_observer_jobs WHERE state='delivered'").fetchone()[0]
    result = cancel_batch(enrolled, saved['batch']['id'])['batch']
    assert result['state'] == 'active' and result['stop_reason'] == 'cancelled'
    assert result['counts']['delivered'] == 1 and result['counts']['cancelled'] == 2
    assert poll(enrolled, raw=raw) == response
    with db() as conn:
        assert conn.execute('SELECT response FROM wg_observer_hosts').fetchone()[0] == previous
        assert conn.execute("SELECT delivery FROM wg_observer_jobs WHERE state='delivered'").fetchone()[0] == delivery
    assert poll(enrolled, 3, inventory)['job'] == response['job']
    assert batch(enrolled, saved['batch']['id']) == result
    assert poll(enrolled, 4, inventory, receipt(response['job']))['job'] is None
    completed = batch(enrolled, saved['batch']['id'])
    assert completed['state'] == 'finished' and completed['counts']['succeeded'] == 1
    assert completed['version'] > result['version']


@pytest.mark.parametrize('operation,reason', [('revoke', 'host_revoked'), ('enroll', 'generation_changed')])
def test_revoke_and_rotation_close_old_batch_without_replaying_old_generation(rollout, operation, reason):
    enrolled, inventory = prepared()
    saved = start(reviewed(enrolled, inventory))
    delivered = poll(enrolled, 2, inventory)['job']
    payload = {'id': enrolled['host']['id'], 'version': snapshot(enrolled)['version']}
    if operation == 'enroll':
        payload['name'] = 'New generation'
    current = legacy_execute(operation, payload)
    finished = batch(enrolled, saved['batch']['id'])
    assert finished['state'] == 'finished' and finished['stop_reason'] == reason
    assert finished['counts']['unconfirmed'] == finished['counts']['cancelled'] == 1
    assert_error('inactive', lambda: poll(enrolled, 3, inventory, receipt(delivered)), 401)
    if operation == 'enroll':
        assert_error('poll_rejected', lambda: poll(current, receipt=receipt(delivered)))


def test_batch_cancel_cas_and_individual_cancel_refresh_counts_without_resume(rollout):
    enrolled, inventory = prepared()
    saved = start(reviewed(enrolled, inventory))
    delivered = poll(enrolled, 2, inventory)['job']
    stale = {'id': enrolled['host']['id'], 'version': snapshot(enrolled)['version'],
             'batch_id': saved['batch']['id'], 'batch_version': saved['batch']['version']}
    with db() as conn:
        assert_error('batch_changed', lambda: hosts.execute(conn, 'observer_host_batch_cancel', stale))
    poll(enrolled, 3, inventory, receipt(delivered, 'failed', 'install_failed'))
    stopped = batch(enrolled, saved['batch']['id'])
    legacy_execute('cancel', {'id': enrolled['host']['id'], 'version': snapshot(enrolled)['version'],
                              'job_id': saved['jobs'][1]['id']})
    finished = batch(enrolled, saved['batch']['id'])
    assert finished['state'] == 'finished' and finished['version'] > stopped['version']
    assert finished['counts']['cancelled'] == 1 and finished['stop_reason'] == 'failed'
    assert_error('invalid', lambda: legacy_execute('batch_resume', stale), 422)


def test_snapshot_keeps_active_batches_ahead_of_finished_history_and_individual_lookup_is_unbounded(rollout):
    enrolled, inventory = prepared(2)
    active = start(reviewed(enrolled, inventory[:1]))
    with db() as conn:
        template = dict(conn.execute('SELECT * FROM wg_observer_batches').fetchone())
        old_id = None
        for index in range(105):
            bid = str(uuid.uuid4())
            old_id = old_id or bid
            row = template | {'id': bid, 'state': 'finished', 'created': rollout[0] + index + 1,
                              'stop_reason': 'cancelled'}
            keys = list(row)
            conn.execute('INSERT INTO wg_observer_batches(' + ','.join(keys) + ') VALUES (' + ','.join('?' for _ in keys) + ')',
                         [row[key] for key in keys])
            job = dict(conn.execute('SELECT * FROM wg_observer_jobs LIMIT 1').fetchone()) | {
                'id': str(uuid.uuid4()), 'state': 'cancelled'}
            keys = list(job)
            conn.execute('INSERT INTO wg_observer_jobs(' + ','.join(keys) + ') VALUES (' + ','.join('?' for _ in keys) + ')',
                         [job[key] for key in keys])
            conn.execute('INSERT INTO wg_observer_batch_jobs VALUES (?,?,0)', (job['id'], bid))
    projected = snapshot(enrolled)['batches']
    assert len(projected) == 100 and projected[0]['id'] == active['batch']['id']
    assert old_id not in {item['id'] for item in projected}
    assert batch(enrolled, old_id)['counts']['cancelled'] == 1


def test_maximum_review_still_fits_the_existing_management_body_limit(rollout):
    enrolled, inventory = prepared(64, long_ids=True)
    review = reviewed(enrolled, inventory)
    envelope = {'action': 'observer_host_jobs', 'payload': payload_for(review),
                'actor': str(uuid.uuid4()), 'actor_role': 'developer', 'request_id': str(uuid.uuid4())}
    assert len(json.dumps(envelope, separators=(',', ':')).encode()) < 16_384
    assert len(start(review)['jobs']) == 64
