"""Durable observer-host control stays separate from tunnel health evidence."""
import hashlib
import json
import sqlite3
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app import config as c, wg_fleet_endpoint_health as endpoint_health
from app import wg_observer_hosts as hosts
from app.db import db, one
from test_shop import client
from test_wg_fleet import node
from test_wg_fleet_endpoints import managed_node, change, legacy_state


@pytest.fixture
def context(client, monkeypatch):
    clock = [int(time.time())]
    monkeypatch.setattr(hosts, 'time', SimpleNamespace(time=lambda: clock[0]))
    monkeypatch.setattr(c, 'SECURE_COOKIE', True)
    monkeypatch.setattr(c, 'PUBLIC_URL', 'https://shop.example/shop')
    with db() as conn:
        hosts.create_schema(conn)
    return clock


def execute(action, payload):
    with db() as conn:
        return hosts.execute(conn, 'observer_host_' + action, payload)


def enroll(name='Observer host', **extra):
    return execute('enroll', {'name': name, **extra})


def report(sid='node-a', **changes):
    return {
        'id': sid, 'kind': 'server', 'name': sid,
        'binding': {'server_id': sid, 'server_version': 1, 'probe_id': 'probe-' + sid,
                    'generation': 1},
        'fingerprint': hashlib.sha256(sid.encode()).hexdigest(), 'status': 'prepared',
        'release': None, 'timer_enabled': None, 'timer_active': None, 'error_code': None,
        **changes,
    }


def body(enrolled, sequence=1, installations=None, receipt=None):
    identity = enrolled['host_enrollment']
    return {'schema_version': 1, 'host_id': identity['host_id'],
            'generation': identity['generation'], 'sequence': sequence,
            'installations': [] if installations is None else installations, 'receipt': receipt}


def poll(enrolled, sequence=1, installations=None, receipt=None, raw=None):
    with db() as conn:
        return hosts.poll(conn, enrolled['host_enrollment']['token'],
                          body(enrolled, sequence, installations, receipt) if raw is None else raw)


def snapshot(enrolled):
    with db() as conn:
        return next(host for host in hosts.snapshot(conn) if host['id'] == enrolled['host']['id'])


def queue(enrolled, installations, action='install', release='v2.035'):
    items = [{'installation_id': item['id'], 'fingerprint': item['fingerprint'], 'action': action,
              **({'release': release} if action != 'recover' else {})} for item in installations]
    host = snapshot(enrolled)
    return execute('jobs', {'id': host['id'], 'version': host['version'], 'items': items})


def receipt(job, state='succeeded', error=None):
    return {'job_id': job['id'], 'state': state, 'error_code': error}


def host_rows():
    with db() as conn:
        return {table: [tuple(row) for row in conn.execute('SELECT * FROM ' + table + ' ORDER BY rowid')]
                for table in ('wg_observer_hosts', 'wg_observer_installations', 'wg_observer_jobs')}


def assert_error(code, call, status=409):
    with pytest.raises(HTTPException) as error:
        call()
    assert (error.value.status_code, error.value.detail) == (status, 'wg_observer_host_' + code)


def test_schema_is_additive_repeatable_and_preserves_callers_transaction(context):
    node('node-a')
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        before = legacy_state(conn)
        hosts.create_schema(conn)
        hosts.create_schema(conn)
        assert conn.in_transaction and legacy_state(conn) == before
        assert conn.execute('PRAGMA foreign_key_check').fetchall() == []
    conn = sqlite3.connect(':memory:')
    try:
        conn.execute('BEGIN IMMEDIATE')
        hosts.create_schema(conn)
        assert conn.in_transaction
        conn.rollback()
        assert conn.execute("SELECT 1 FROM sqlite_master WHERE name='wg_observer_hosts'").fetchone() is None
    finally:
        conn.close()


def test_enrollment_is_hash_only_and_replay_is_current_generation_only(context):
    enrolled = enroll('Наблюдатель')
    token = enrolled['host_enrollment']['token']
    assert len(token) == 64
    row = one('SELECT * FROM wg_observer_hosts')
    assert row['token_hash'] == hashlib.sha256(token.encode()).hexdigest()
    assert token not in json.dumps(host_rows())
    assert enrolled['host']['version'] == enrolled['host']['generation'] == 1
    assert enrolled['host']['online'] is False
    setup = enrolled['host_setup']
    assert setup['poll_url'] == 'https://shop.example/shop' + hosts.POLL_SUFFIX
    assert setup['config_template'] == {
        'schema_version': 1, 'host_id': enrolled['host']['id'], 'generation': 1,
        'poll_url': setup['poll_url'], 'token_file': '<PRIVATE_HOST_TOKEN_FILE>',
        'state_file': '<PERSISTENT_HOST_STATE_FILE>', 'installations': [],
    }
    assert setup['required_inputs'] == ['token_file', 'state_file', 'installations']
    with db() as conn:
        assert hosts.replay_enrollment(conn, enrolled) == enrolled
    newer = enroll('Renamed', id=row['id'], version=1)
    assert newer['host']['generation'] == newer['host']['version'] == 2
    assert newer['host_enrollment']['token'] != token
    assert_error('inactive', lambda: poll(enrolled), 401)
    with db() as conn:
        assert_error('receipt_unavailable', lambda: hosts.replay_enrollment(conn, enrolled))
    execute('revoke', {'id': newer['host']['id'], 'version': 2})
    with db() as conn:
        assert_error('receipt_unavailable', lambda: hosts.replay_enrollment(conn, newer))


@pytest.mark.parametrize('url', ['http://shop.example', 'https://user:secret@shop.example',
                                  'https://shop.example/path/../bad', 'https://shop.example/?token=secret'])
def test_bad_public_url_rolls_back_enrollment(context, monkeypatch, url):
    monkeypatch.setattr(c, 'PUBLIC_URL', url)
    assert_error('inactive', enroll)
    assert one('SELECT count(*) n FROM wg_observer_hosts')['n'] == 0


def test_module_transaction_never_commits_outer_management_work(context):
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        hosts.execute(conn, 'observer_host_enroll', {'name': 'Pending'})
        assert conn.in_transaction
        conn.rollback()
    assert one('SELECT count(*) n FROM wg_observer_hosts')['n'] == 0


def test_exact_poll_replay_no_freshness_refresh_and_authentication_precedes_replay(context):
    enrolled = enroll()
    raw = json.dumps(body(enrolled)).encode()
    response = poll(enrolled, raw=raw)
    assert response == {'schema_version': 1, 'host_id': enrolled['host']['id'], 'generation': 1,
                        'sequence': 1, 'ack_job_id': None, 'job': None}
    initial = host_rows()
    context[0] += 181
    assert poll(enrolled, raw=raw) == response
    assert host_rows() == initial
    assert snapshot(enrolled)['online'] is False
    assert_error('request_conflict', lambda: poll(enrolled, raw=raw + b' '))
    poll(enrolled, sequence=3)
    assert snapshot(enrolled)['version'] == 1
    assert_error('poll_rejected', lambda: poll(enrolled, sequence=2))
    invalid = body(enrolled, 3)
    invalid['generation'] = 2
    assert_error('poll_rejected', lambda: poll(enrolled, raw=invalid), 401)
    invalid['host_id'] = str(uuid.uuid4())
    assert_error('poll_rejected', lambda: poll(enrolled, raw=invalid), 401)
    with db() as conn:
        assert_error('inactive', lambda: hosts.poll(conn, 'x' * 64, raw), 401)


@pytest.mark.parametrize('bad', [
    b'{"schema_version":1,"schema_version":1}', b'{"value":NaN}', b'{"value":Infinity}',
    b'[]', b'null', b'\xff', b'', b'{} ' + b' ' * hosts.MAX_BODY_BYTES,
])
def test_poll_json_is_strict_bounded_and_rejection_atomic(context, bad):
    enrolled = enroll()
    before = host_rows()
    assert_error('invalid', lambda: poll(enrolled, raw=bad), 413 if len(bad) > hosts.MAX_BODY_BYTES else 422)
    assert host_rows() == before


@pytest.mark.parametrize('change', [
    {'schema_version': True}, {'generation': 1.0}, {'sequence': True}, {'sequence': -1},
    {'sequence': 2**63}, {'host_id': 'not-uuid'}, {'installations': {}},
    {'token_file': '/root/private/token'}, {'installations': [{}] * 257},
])
def test_poll_field_schema_rejects_unknown_and_ambiguous_values(context, change):
    enrolled = enroll()
    invalid = body(enrolled) | change
    assert_error('invalid', lambda: poll(enrolled, raw=invalid), 422)
    assert snapshot(enrolled)['last_seen'] is None


@pytest.mark.parametrize('change', [
    {'id': '../private'}, {'id': 'a' * 65}, {'id': 'slot.with.dot'}, {'kind': 'shell'}, {'name': 'UPPER'},
    {'fingerprint': 'x' * 64}, {'status': 'healthy'}, {'timer_active': 1},
    {'release': 'https://private/release'}, {'error_code': '/root/private/error'},
    {'token': 'private'}, {'binding': {'server_id': 'node-a'}},
])
def test_inventory_reports_have_no_secret_or_command_fields(context, change):
    enrolled = enroll()
    assert_error('invalid', lambda: poll(enrolled, installations=[report(**change)]), 422)


@pytest.mark.parametrize('slot_id', [str(uuid.uuid4()), 'A' + '_' * 62 + '9'])
def test_opaque_uuid_and_maximum_length_slot_are_valid(context, slot_id):
    node('node-a')
    enrolled, installation = enroll(), report(id=slot_id)
    poll(enrolled, installations=[installation])
    assert queue(enrolled, [installation])['jobs'][0]['installation_id'] == slot_id


def test_inventory_freshness_presence_and_health_remain_independent(context):
    node('node-a')
    enrolled = enroll()
    installation = report(status='installed', release='v2.035', timer_enabled=True, timer_active=True)
    with db() as conn:
        before = legacy_state(conn)
    poll(enrolled, installations=[installation])
    seen = snapshot(enrolled)
    assert seen['online'] and seen['version'] == 1
    assert seen['installations'] == [installation | {'reported_at': context[0], 'binding_status': 'current'}]
    with db() as conn:
        assert legacy_state(conn) == before
    context[0] += 181
    assert not snapshot(enrolled)['online']
    assert_error('stale', lambda: queue(enrolled, [installation]))
    poll(enrolled, sequence=2)
    assert snapshot(enrolled)['installations'] == []
    assert one('SELECT present FROM wg_observer_installations')['present'] == 0
    assert_error('stale', lambda: queue(enrolled, [installation]))


def test_queue_atomic_batch_deliver_serial_and_repeated_receipt_ack(context):
    node('node-a'); node('node-b')
    enrolled, inventory = enroll(), [report(), report('node-b')]
    poll(enrolled, installations=inventory)
    before = host_rows()
    assert_error('changed', lambda: queue(enrolled, [inventory[0], inventory[1] | {'fingerprint': '1' * 64}]))
    assert host_rows() == before
    queued = queue(enrolled, inventory)
    assert queued['host']['version'] == 2 and len(queued['jobs']) == 2
    assert_error('busy', lambda: queue(enrolled, [inventory[1]]))
    first = poll(enrolled, sequence=2, installations=inventory)
    assert first['job']['id'] == queued['jobs'][0]['id']
    assert set(first['job']) == set(hosts.JOB_PUBLIC) | {'fingerprint', 'binding', 'assignment', 'host_id', 'generation'}
    assert first['job']['assignment'] == inventory[0]['binding']
    assert poll(enrolled, sequence=3, installations=inventory)['job'] == first['job']
    second = poll(enrolled, sequence=4, installations=inventory, receipt=receipt(first['job']))
    assert second['ack_job_id'] == first['job']['id']
    assert second['job']['id'] == queued['jobs'][1]['id']
    again = poll(enrolled, sequence=5, installations=inventory, receipt=receipt(first['job']))
    assert again['ack_job_id'] == first['job']['id'] and again['job'] == second['job']
    bad = receipt(first['job'], 'failed', 'install_failed')
    before = host_rows()
    assert_error('request_conflict', lambda: poll(enrolled, sequence=6, installations=[], receipt=bad))
    assert host_rows() == before
    last = poll(enrolled, sequence=6, installations=inventory, receipt=receipt(second['job'], 'interrupted', 'operation_interrupted'))
    assert last['job'] is None and last['ack_job_id'] == second['job']['id']
    statuses = {job['id']: job['state'] for job in snapshot(enrolled)['jobs']}
    assert statuses == {first['job']['id']: 'succeeded', second['job']['id']: 'interrupted'}


def test_lost_poll_response_returns_same_delivery_after_queued_configuration_changed(context):
    node('node-a')
    enrolled, installation = enroll(), report()
    poll(enrolled, installations=[installation])
    queue(enrolled, [installation])
    raw = json.dumps(body(enrolled, 2, [installation]), separators=(',', ':')).encode()
    delivered = poll(enrolled, raw=raw)
    with db() as conn:
        conn.execute("UPDATE wg_fleet_probes SET revoked_at=? WHERE server_id='node-a'", (context[0],))
    before = host_rows()
    assert poll(enrolled, raw=raw) == delivered
    assert host_rows() == before
    assert poll(enrolled, sequence=3, installations=[])['job'] == delivered['job']
    public = snapshot(enrolled)
    assert public['installations'][0]['status'] == 'invalid'
    assert public['installations'][0]['error_code'] == 'installation_changed'
    assert public['installations'][0]['reported_at'] == context[0]
    assert public['installations'][0]['binding_status'] == 'revoked'
    assert public['jobs'][0]['state'] == 'delivered'
    assert poll(enrolled, sequence=4, receipt=receipt(delivered['job']))['job'] is None


def test_concurrent_exact_polls_serialize_to_one_durable_delivery(context):
    node('node-a'); node('node-b')
    enrolled, inventory = enroll(), [report(), report('node-b')]
    poll(enrolled, installations=inventory)
    queue(enrolled, inventory)
    raw = json.dumps(body(enrolled, 2, inventory), separators=(',', ':')).encode()
    with ThreadPoolExecutor(max_workers=2) as workers:
        responses = list(workers.map(lambda _: poll(enrolled, raw=raw), range(2)))
    assert responses[0] == responses[1]
    with db() as conn:
        states = [row[0] for row in conn.execute('SELECT state FROM wg_observer_jobs ORDER BY rowid')]
        assert states == ['delivered', 'queued']


def test_successful_job_and_active_timer_do_not_fill_missing_traffic_evidence(context):
    node('node-a')
    enrolled, installation = enroll(), report()
    with db() as conn:
        conn.execute("DELETE FROM wg_fleet_health WHERE server_id='node-a'")
        baseline = legacy_state(conn)
    poll(enrolled, installations=[installation])
    queue(enrolled, [installation])
    job = poll(enrolled, sequence=2, installations=[installation])['job']
    installed = installation | {'status': 'installed', 'release': 'v2.035',
                                'timer_enabled': True, 'timer_active': True, 'fingerprint': '8' * 64}
    poll(enrolled, sequence=3, installations=[installed], receipt=receipt(job))
    assert snapshot(enrolled)['jobs'][0]['state'] == 'succeeded'
    with db() as conn:
        assert legacy_state(conn) == baseline
        assert conn.execute("SELECT 1 FROM wg_fleet_health WHERE server_id='node-a'").fetchone() is None


@pytest.mark.parametrize('change,code', [
    ({'fingerprint': '0' * 64}, 'installation_changed'),
    ({'status': 'invalid'}, 'installation_changed'),
    ({'status': 'installed'}, 'installation_changed'),
    (None, 'installation_changed'),
])
def test_queued_job_not_dispatched_after_local_installation_change(context, change, code):
    node('node-a')
    enrolled, installation = enroll(), report()
    poll(enrolled, installations=[installation])
    queue(enrolled, [installation])
    changed = [] if change is None else [installation | change]
    assert poll(enrolled, sequence=2, installations=changed)['job'] is None
    job = snapshot(enrolled)['jobs'][0]
    assert (job['state'], job['error_code']) == ('failed', code)


def test_cancel_only_queued_receipts_cannot_ack_undelivered_or_other_host(context):
    node('node-a'); node('node-b')
    enrolled, inventory = enroll(), [report(), report('node-b')]
    poll(enrolled, installations=inventory)
    queued = queue(enrolled, inventory)
    assert_error('poll_rejected', lambda: poll(enrolled, sequence=2, installations=inventory, receipt=receipt(queued['jobs'][0])))
    other = enroll('Other')
    assert_error('job_missing', lambda: poll(other, receipt=receipt(queued['jobs'][0])), 404)
    delivered = poll(enrolled, sequence=2, installations=inventory)['job']
    assert_error('already_delivered', lambda: execute('cancel', {'id': enrolled['host']['id'], 'version': 2, 'job_id': delivered['id']}))
    cancelled = execute('cancel', {'id': enrolled['host']['id'], 'version': 2, 'job_id': queued['jobs'][1]['id']})
    assert cancelled['job']['state'] == 'cancelled' and cancelled['host']['version'] == 3
    repeat = execute('cancel', {'id': enrolled['host']['id'], 'version': 3, 'job_id': queued['jobs'][1]['id']})
    assert repeat['host']['version'] == 3


@pytest.mark.parametrize('action', ['revoke', 'enroll'])
def test_control_revoke_or_rotation_fences_results_without_probe_revocation(context, action):
    node('node-a'); node('node-b')
    enrolled, inventory = enroll(), [report(), report('node-b')]
    poll(enrolled, installations=inventory)
    queue(enrolled, inventory)
    delivered = poll(enrolled, sequence=2, installations=inventory)['job']
    with db() as conn:
        health_before = legacy_state(conn)
    payload = {'id': enrolled['host']['id'], 'version': 2}
    if action == 'enroll':
        payload['name'] = 'Rotated'
    changed = execute(action, payload)
    states = {job['installation_id']: (job['state'], job['error_code']) for job in changed['host']['jobs']}
    assert states == {'node-a': ('unconfirmed', 'result_unconfirmed'), 'node-b': ('cancelled', None)}
    assert_error('inactive', lambda: poll(enrolled, sequence=3, receipt=receipt(delivered)), 401)
    if action == 'enroll':
        assert_error('poll_rejected', lambda: poll(changed, receipt=receipt(delivered)))
    with db() as conn:
        assert legacy_state(conn) == health_before


def test_binding_ownership_survives_missing_inventory_and_requires_explicit_handoff(context):
    node('node-a')
    first, second, installation = enroll('First'), enroll('Second'), report()
    poll(first, installations=[installation])
    assert_error('ownership_conflict', lambda: poll(second, installations=[installation]))
    poll(first, sequence=2, installations=[])
    assert_error('ownership_conflict', lambda: poll(second, installations=[installation]))
    alias = installation | {'id': 'new-slot', 'name': 'new-name'}
    assert_error('ownership_conflict', lambda: poll(first, sequence=3, installations=[alias]))
    execute('revoke', {'id': first['host']['id'], 'version': 1})
    poll(second, installations=[installation])
    assert snapshot(second)['installations'][0]['binding_status'] == 'current'
    assert one('SELECT count(*) n FROM wg_observer_installations')['n'] == 2


def test_base_carry_version_dispatches_current_assignment_without_rewriting_local_binding(context):
    node('node-a')
    enrolled, installation = enroll(), report()
    poll(enrolled, installations=[installation])
    queue(enrolled, [installation])
    with db() as conn:
        conn.execute("UPDATE servers SET version=2 WHERE id='node-a'")
        conn.execute("UPDATE wg_fleet_probes SET server_version=2 WHERE server_id='node-a'")
    response = poll(enrolled, sequence=2, installations=[installation])
    assert response['job']['binding']['server_version'] == 1
    assert response['job']['assignment'] == installation['binding'] | {'server_version': 2}
    assert snapshot(enrolled)['installations'][0]['binding_status'] == 'current'


@pytest.mark.parametrize('changed', ['version', 'probe', 'revoked'])
def test_changed_base_assignment_fails_queued_job_instead_of_mutation(context, changed):
    node('node-a')
    enrolled, installation = enroll(), report()
    poll(enrolled, installations=[installation])
    queue(enrolled, [installation])
    with db() as conn:
        if changed == 'version':
            conn.execute("UPDATE servers SET version=2 WHERE id='node-a'")
        elif changed == 'probe':
            conn.execute("UPDATE wg_fleet_probes SET generation=2,probe_id='new-probe' WHERE server_id='node-a'")
        else:
            conn.execute("UPDATE wg_fleet_probes SET revoked_at=? WHERE server_id='node-a'", (context[0],))
    assert poll(enrolled, sequence=2, installations=[installation])['job'] is None
    job = snapshot(enrolled)['jobs'][0]
    assert (job['state'], job['error_code']) == ('failed', 'assignment_changed')
    assert_error('binding_changed', lambda: queue(enrolled, [installation]))


def endpoint_report():
    managed_node()
    endpoint = change()
    with db() as conn:
        binding = endpoint_health.register(conn, endpoint_health.target(conn, endpoint['id']), 'endpoint-probe', 1)
    return report(id='alternate', kind='endpoint', name='alternate', binding=binding), endpoint


def test_endpoint_assignment_exact_shape_and_metadata_version_is_strict(context):
    installation, endpoint = endpoint_report()
    enrolled = enroll()
    poll(enrolled, installations=[installation])
    queue(enrolled, [installation])
    delivered = poll(enrolled, sequence=2, installations=[installation])['job']
    assert delivered['assignment'] == installation['binding'] | {
        'schema_version': 2, 'endpoint': {key: endpoint[key] for key in ('family', 'address', 'port')}}
    installation |= {'status': 'installed', 'release': 'v2.035', 'fingerprint': '3' * 64}
    poll(enrolled, sequence=3, installations=[installation], receipt=receipt(delivered))
    queue(enrolled, [installation], action='upgrade')
    with db() as conn:
        conn.execute("UPDATE servers SET version=2 WHERE id='node-a'")
        conn.execute("UPDATE wg_fleet_probes SET server_version=2 WHERE server_id='node-a'")
    assert poll(enrolled, sequence=4, installations=[installation])['job'] is None
    assert snapshot(enrolled)['installations'][0]['binding_status'] == 'changed'
    assert snapshot(enrolled)['jobs'][0]['error_code'] == 'assignment_changed'


@pytest.mark.parametrize('change', [{'release': None}, {'release': 'main'}, {'release': 'v2.035;id'},
                                    {'action': 'shell'}, {'config_file': '/root/wg.json'}])
def test_queue_rejects_unreviewed_release_actions_and_local_paths(context, change):
    node('node-a')
    enrolled, installation = enroll(), report()
    poll(enrolled, installations=[installation])
    item = {'installation_id': installation['id'], 'fingerprint': installation['fingerprint'],
            'action': 'install', 'release': 'v2.035'} | change
    before = host_rows()
    assert_error('invalid', lambda: execute('jobs', {'id': enrolled['host']['id'], 'version': 1, 'items': [item]}), 422)
    assert host_rows() == before


def test_explicit_recover_omits_release_and_is_allowed_after_interrupted_result(context):
    node('node-a')
    enrolled, installation = enroll(), report()
    poll(enrolled, installations=[installation])
    queue(enrolled, [installation])
    delivered = poll(enrolled, sequence=2, installations=[installation])['job']
    installation |= {'status': 'recovery_required', 'fingerprint': '9' * 64}
    poll(enrolled, sequence=3, installations=[installation], receipt=receipt(delivered, 'interrupted', 'operation_interrupted'))
    version = snapshot(enrolled)['version']
    bad = {'installation_id': installation['id'], 'fingerprint': installation['fingerprint'], 'action': 'recover', 'release': None}
    assert_error('invalid', lambda: execute('jobs', {'id': enrolled['host']['id'], 'version': version, 'items': [bad]}), 422)
    queued = queue(enrolled, [installation], action='recover')
    assert queued['jobs'][0]['release'] is None and queued['jobs'][0]['action'] == 'recover'


@pytest.mark.parametrize('action,status', [
    ('install', 'installed'), ('install', 'recovery_required'),
    ('upgrade', 'prepared'), ('upgrade', 'recovery_required'),
    ('recover', 'prepared'), ('recover', 'installed'),
])
def test_action_status_mismatch_rejects_the_whole_reviewed_batch(context, action, status):
    node('node-a'); node('node-b')
    enrolled = enroll()
    valid = report(status=hosts.ACTION_STATUS[action])
    invalid = report('node-b', status=status)
    poll(enrolled, installations=[valid, invalid])
    before = host_rows()
    assert_error('changed', lambda: queue(enrolled, [valid, invalid], action=action))
    assert host_rows() == before


def test_backpressure_preserves_all_outstanding_jobs_in_bounded_snapshot(context):
    # Every slot targets a distinct current registration; capacity is an agent
    # operation bound, unrelated to subscription or server pricing limits.
    inventory = []
    for index in range(101):
        sid = f'node-{index}'
        node(sid)
        inventory.append(report(sid))
    enrolled = enroll()
    poll(enrolled, installations=inventory)
    queue(enrolled, inventory[:64])
    queue(enrolled, inventory[64:100])
    assert_error('busy', lambda: queue(enrolled, inventory[100:]))
    with db() as conn:
        template = dict(conn.execute('SELECT * FROM wg_observer_jobs LIMIT 1').fetchone())
        for index in range(110):
            row = template | {'id': str(uuid.uuid4()), 'state': 'succeeded', 'created': context[0] + index + 1}
            keys = list(row)
            conn.execute('INSERT INTO wg_observer_jobs(' + ','.join(keys) + ') VALUES(' + ','.join('?' for _ in keys) + ')',
                         [row[key] for key in keys])
    projected = snapshot(enrolled)
    assert len(projected['jobs']) == 100
    assert all(job['state'] == 'queued' for job in projected['jobs'])
    assert len(projected['installations']) == 101


def test_snapshot_retains_missing_outstanding_above_inventory_request_bound(context):
    enrolled = enroll()
    node('node-a')
    installation = report()
    poll(enrolled, installations=[installation])
    queue(enrolled, [installation])
    poll(enrolled, sequence=2, installations=[installation])
    inventory = [report('missing-' + str(index)) for index in range(256)]
    poll(enrolled, sequence=3, installations=inventory)
    projected = snapshot(enrolled)
    assert len(projected['installations']) == 257
    assert next(item for item in projected['installations'] if item['id'] == 'node-a')['status'] == 'invalid'
    assert projected['jobs'][0]['state'] == 'delivered'
