"""HTTP review/start boundaries, catalogue waits and idempotent rollout writes."""
import asyncio
from copy import deepcopy
import time
from types import SimpleNamespace
import uuid

import httpx
import pytest
from fastapi import HTTPException

from app import config as c, service, wg_fleet_management as management
from app import wg_observer_hosts as hosts, wg_observer_releases as releases
from app.db import db
from app.security import digest
from test_shop import client, admin_headers
from test_wg_fleet import command, node
from test_wg_observer_hosts import body, report
from test_wg_observer_hosts_http import secure, enroll, poll, bridge, PATH


@pytest.fixture
def prepared(secure, monkeypatch):
    for sid in ('node-a', 'node-b'):
        node(sid)
    enrolled = enroll(secure)
    reports = [report('node-a'), report('node-b')]
    assert poll(secure, enrolled, installations=reports).status_code == 200
    state = SimpleNamespace(client=secure, enrolled=enrolled, reports=reports, calls=[],
                            published=int(time.time()) - 3600)
    async def catalogue(tag):
        state.calls.append(tag)
        # A separate writer must be able to acquire SQLite immediately while
        # catalogue I/O is in progress. Do not allow a busy timeout to mask it.
        assert not service.lock.locked()
        async with service.lock:
            pass
        with db() as conn:
            conn.execute('PRAGMA busy_timeout=25')
            conn.execute('BEGIN IMMEDIATE')
            conn.rollback()
        await asyncio.sleep(0)
        return evidence(state, tag)
    state.catalogue = catalogue
    monkeypatch.setattr(management.observer_releases, 'check', catalogue)
    return state


def evidence(prepared, tag='v2.036'):
    return {'tag': tag, 'commit': 'a' * 40, 'published_at': prepared.published,
            'checked_at': int(time.time()), 'url': releases.RELEASE_URL + tag}


def payload(prepared, action='install', reports=None):
    selected = prepared.reports if reports is None else reports
    return {'id': prepared.enrolled['host']['id'], 'version': 1, 'items': [
        {'installation_id': item['id'], 'fingerprint': item['fingerprint'], 'action': action,
         **({'release': 'v2.036'} if action != 'recover' else {})}
        for item in selected]}


def plan(prepared, data=None):
    # Read-only review does not require a mutation request UUID.
    result = prepared.client.post(PATH + '/commands', headers=admin_headers(), json={
        'action': 'observer_host_plan', 'payload': data or payload(prepared)})
    assert result.status_code == 200, result.text
    return result.json()


def reviewed(prepared):
    data = payload(prepared)
    return {**data, 'plan_token': plan(prepared, data)['plan']['plan_token']}


def database():
    # HTTP access auditing is intentionally preserved. A read-only plan or
    # receipt replay changes no domain state, request receipt, or fleet audit.
    with db() as conn:
        return [statement for statement in conn.iterdump()
                if not statement.startswith('INSERT INTO "admin_audit" ')]


def writes():
    with db() as conn:
        return {
            'jobs': conn.execute('SELECT count(*) FROM wg_observer_jobs').fetchone()[0],
            'batches': conn.execute('SELECT count(*) FROM wg_observer_batches').fetchone()[0],
            'receipts': conn.execute("SELECT count(*) FROM wg_fleet_requests WHERE response LIKE '%\"batch\"%'").fetchone()[0],
            'audit': conn.execute("SELECT count(*) FROM wg_fleet_audit WHERE action='observer_host_jobs'").fetchone()[0],
        }


def staff_administrator():
    raw = 'synthetic-rollout-administrator-session'
    now = int(time.time())
    with db() as conn:
        sid = conn.execute("""INSERT INTO staff_users(email,password,role,enabled,created,updated)
            VALUES ('rollout-admin@example.invalid','unused-test-hash','support',0,?,?)""", (now, now)).lastrowid
        conn.execute("INSERT INTO staff_role_assignments(staff_id,role,enabled) VALUES (?,'administrator',1)", (sid,))
        conn.execute('INSERT INTO staff_sessions(token_hash,staff_id,created,expires) VALUES (?,?,?,?)',
                     (digest(raw), sid, now, now + 600))
    return {'Cookie': 'staff_session=' + raw}


def test_plan_is_read_only_and_catalogue_wait_holds_no_database_or_fleet_lock(prepared):
    before = database()
    result = plan(prepared)
    assert database() == before
    assert set(result) == {'host', 'plan'}
    reviewed_plan = result['plan']
    assert reviewed_plan['read_only'] is True and reviewed_plan['can_start'] is True
    assert reviewed_plan['stop_on_failure'] is True and reviewed_plan['commit_pinned'] is False
    assert reviewed_plan['items'] == payload(prepared)['items']
    expected = evidence(prepared)
    expected['checked_at'] = reviewed_plan['release_check']['checked_at']
    assert reviewed_plan['release_check'] == expected
    assert 0 <= int(time.time()) - expected['checked_at'] <= 180
    assert len(reviewed_plan['plan_token']) <= 2048
    assert prepared.calls == ['v2.036']
    assert writes() == {'jobs': 0, 'batches': 0, 'receipts': 0, 'audit': 0}
    with db() as conn:
        assert conn.execute("SELECT count(*) FROM admin_audit WHERE resource=? AND status=200",
                            (PATH + '/commands',)).fetchone()[0] == 2  # enroll + read-only review


def test_local_administrator_may_plan_but_only_owner_may_start_or_cancel(prepared):
    cookie = staff_administrator()
    response = prepared.client.post(PATH + '/observer-host-plan', headers=cookie,
                                    json={'payload': payload(prepared)})
    assert response.status_code == 200, response.text
    assert response.json()['plan']['read_only'] is True
    for action in ('observer_host_jobs', 'observer_host_batch_cancel'):
        denied = prepared.client.post(PATH + '/commands', headers=cookie, json={
            'action': action, 'payload': {}, 'request_id': str(uuid.uuid4())})
        assert denied.status_code == 403
    assert writes()['jobs'] == writes()['batches'] == 0 and prepared.calls == ['v2.036']


@pytest.mark.parametrize('path', ['/observer-host-plan', '/drain-plan'])
def test_dedicated_readonly_plan_route_rejects_forged_mutation_action(prepared, path):
    cookie = staff_administrator()
    before = database()
    response = prepared.client.post(PATH + path, headers=cookie, json={
        'action': 'observer_host_jobs', 'payload': payload(prepared), 'request_id': str(uuid.uuid4())})
    assert response.status_code == 422
    assert database() == before and prepared.calls == []
    assert writes()['jobs'] == writes()['batches'] == 0


def test_administrator_can_read_existing_drain_plan_without_access_to_mutation_commands(prepared):
    cookie = staff_administrator()
    before = database()
    response = prepared.client.post(PATH + '/drain-plan', headers=cookie, json={
        'payload': {'id': 'node-a', 'version': 1, 'deadline_hours': 24, 'lost': False}})
    assert response.status_code == 200, response.text
    assert 'no-store' in response.headers['cache-control']
    assert response.json()['plan']['read_only'] is True
    assert response.json()['plan']['source_server_id'] == 'node-a'
    assert database() == before and prepared.calls == []
    for action in ('drain', 'state', 'policy'):
        denied = prepared.client.post(PATH + '/commands', headers=cookie, json={
            'action': action, 'payload': {}, 'request_id': str(uuid.uuid4())})
        assert denied.status_code == 403
    assert database() == before


@pytest.mark.parametrize('path', ['/observer-host-plan', '/drain-plan'])
def test_readonly_plan_routes_require_servers_read_permission(prepared, path):
    cookie = staff_administrator()
    with db() as conn:
        conn.execute("INSERT INTO staff_role_policies(role,permissions,version,updated) VALUES ('administrator','[]',1,0)")
    response = prepared.client.post(PATH + path, headers=cookie, json={'payload': {}})
    assert response.status_code == 403 and prepared.calls == []


def test_bridge_plan_actor_and_write_privilege_are_server_bound(prepared, monkeypatch):
    actor = str(uuid.uuid4())
    data = payload(prepared)
    response = bridge(prepared.client, monkeypatch, action='observer_host_plan', payload=data, role='admin', actor=actor)
    assert response.status_code == 200, response.text
    data['plan_token'] = response.json()['plan']['plan_token']
    assert bridge(prepared.client, monkeypatch, action='observer_host_jobs', payload=data,
                  role='admin', actor=actor).status_code == 403
    other = bridge(prepared.client, monkeypatch, action='observer_host_jobs', payload=data,
                   role='developer', actor=str(uuid.uuid4()))
    assert other.status_code in (409, 422) and 'plan_' in other.json()['detail']
    assert writes()['jobs'] == 0 and prepared.calls == ['v2.036']
    result = bridge(prepared.client, monkeypatch, action='observer_host_jobs', payload=data,
                    role='developer', actor=actor)
    assert result.status_code == 200, result.text
    assert result.json()['batch']['commit_pinned'] is False and len(result.json()['jobs']) == 2
    assert prepared.calls == ['v2.036', 'v2.036']


def test_start_requires_request_uuid_before_catalogue_or_writes(prepared):
    data = reviewed(prepared)
    before = database()
    response = prepared.client.post(PATH + '/commands', headers=admin_headers(),
        json={'action': 'observer_host_jobs', 'payload': data})
    assert response.status_code == 422 and database() == before
    assert prepared.calls == ['v2.036']


@pytest.mark.parametrize('surface', ['shop', 'bridge'])
def test_successful_receipt_replays_after_plan_expiry_and_catalogue_failure(prepared, monkeypatch, surface):
    from app import wg_observer_host_plan as plans
    actor, rid = str(uuid.uuid4()), str(uuid.uuid4())
    data = payload(prepared)
    def send(action, value, request_id=None):
        if surface == 'shop':
            return command(prepared.client, action, value, request_id)
        return bridge(prepared.client, monkeypatch, action=action, payload=value, role='developer',
                      actor=actor, rid=request_id)
    proposal = send('observer_host_plan', data)
    assert proposal.status_code == 200, proposal.text
    data['plan_token'] = proposal.json()['plan']['plan_token']
    first = send('observer_host_jobs', data, rid)
    assert first.status_code == 200, first.text
    batch_id = first.json()['batch']['id']
    job = poll(prepared.client, prepared.enrolled, 2, prepared.reports).json()['job']
    failed = poll(prepared.client, prepared.enrolled, 3, prepared.reports,
                  {'job_id': job['id'], 'state': 'failed', 'error_code': 'install_failed'})
    assert failed.status_code == 200 and failed.json()['job'] is None
    before = database()
    async def offline(_):
        pytest.fail('a stored request UUID receipt must not need the catalogue')
    monkeypatch.setattr(management.observer_releases, 'check', offline)
    expired = proposal.json()['plan']['expires_at'] + 1
    monkeypatch.setattr(plans, 'time', SimpleNamespace(time=lambda: expired))
    repeated = send('observer_host_jobs', data, rid)
    assert repeated.status_code == 200, repeated.text
    assert repeated.json()['batch']['id'] == batch_id and repeated.json()['batch']['state'] == 'paused'
    assert repeated.json()['batch']['counts']['queued'] == 1 and repeated.json()['batch']['counts']['failed'] == 1
    assert database() == before and writes() == {'jobs': 2, 'batches': 1, 'receipts': 1, 'audit': 1}


@pytest.mark.parametrize('race', ['generation', 'fingerprint'])
def test_changes_during_catalogue_await_fence_start_without_queueing(prepared, monkeypatch, race):
    data = reviewed(prepared)
    async def changed(tag):
        checked = await prepared.catalogue(tag)
        with db() as conn:
            if race == 'generation':
                hosts.execute(conn, 'observer_host_enroll',
                              {'id': prepared.enrolled['host']['id'], 'version': 1, 'name': 'Rotated while checking'})
            else:
                changed_reports = deepcopy(prepared.reports)
                changed_reports[0]['fingerprint'] = 'f' * 64
                hosts.poll(conn, prepared.enrolled['host_enrollment']['token'],
                           body(prepared.enrolled, 2, changed_reports))
        return checked
    monkeypatch.setattr(management.observer_releases, 'check', changed)
    response = command(prepared.client, 'observer_host_jobs', data)
    assert response.status_code == 409, response.text
    assert response.json()['detail'] in ('wg_observer_host_plan_changed', 'wg_observer_host_changed')
    assert writes() == {'jobs': 0, 'batches': 0, 'receipts': 0, 'audit': 0}
    assert prepared.calls == ['v2.036', 'v2.036']


@pytest.mark.parametrize('catalogue_fails', [False, True])
def test_receipt_committed_by_other_worker_during_catalogue_await_wins(prepared, monkeypatch, catalogue_fails):
    actor, rid = str(uuid.uuid4()), str(uuid.uuid4())
    data = payload(prepared)
    proposal = bridge(prepared.client, monkeypatch, action='observer_host_plan', payload=data,
                      role='developer', actor=actor)
    assert proposal.status_code == 200, proposal.text
    data['plan_token'] = proposal.json()['plan']['plan_token']
    entered, sibling = [], []
    async def overlapping(tag):
        checked = await prepared.catalogue(tag)
        if not entered:
            entered.append(True)
            sibling.append(await management.command(management.Command(action='observer_host_jobs',
                payload=data, request_id=uuid.UUID(rid)), 'miniapp:' + actor, developer=True))
            if catalogue_fails:
                raise HTTPException(503, 'wg_observer_host_release_unavailable')
        return checked
    monkeypatch.setattr(management.observer_releases, 'check', overlapping)
    response = bridge(prepared.client, monkeypatch, action='observer_host_jobs', payload=data,
                      role='developer', actor=actor, rid=rid)
    assert response.status_code == 200, response.text
    assert response.json()['batch']['id'] == sibling[0]['batch']['id']
    assert writes() == {'jobs': 2, 'batches': 1, 'receipts': 1, 'audit': 1}


@pytest.mark.parametrize('changed', ['commit', 'published_at'])
def test_release_identity_change_between_plan_and_start_requires_new_review(prepared, monkeypatch, changed):
    data = reviewed(prepared)
    async def moved(tag):
        checked = await prepared.catalogue(tag)
        checked[changed] = 'b' * 40 if changed == 'commit' else checked['published_at'] - 1
        return checked
    monkeypatch.setattr(management.observer_releases, 'check', moved)
    before = database()
    response = command(prepared.client, 'observer_host_jobs', data)
    assert response.status_code == 409 and response.json()['detail'] == 'wg_observer_host_plan_changed'
    assert database() == before and writes()['jobs'] == 0


@pytest.mark.parametrize('change', ['duplicate', 'mixed-action', 'mixed-tag', 'url-release', 'extra-key'])
def test_bad_review_inputs_fail_before_catalogue_and_do_not_echo_them(prepared, change):
    data = payload(prepared)
    if change == 'duplicate':
        data['items'][1] = deepcopy(data['items'][0])
    elif change == 'mixed-action':
        data['items'][1]['action'] = 'upgrade'
    elif change == 'mixed-tag':
        data['items'][1]['release'] = 'v2.035'
    elif change == 'url-release':
        data['items'][0]['release'] = 'https://private-upstream-secret/'
    else:
        data['private-upstream-secret'] = 'unexpected'
    before = database()
    response = command(prepared.client, 'observer_host_plan', data)
    assert response.status_code in (409, 422)
    assert 'private-upstream-secret' not in response.text
    assert database() == before and prepared.calls == []


@pytest.mark.parametrize('surface', ['shop', 'bridge'])
@pytest.mark.parametrize('problem,status,code', [('upstream', 503, 'unavailable'), ('rate', 429, 'rate_limited'),
                                               ('malformed', 422, 'invalid')])
def test_real_catalogue_errors_remain_safe_at_management_and_bridge(prepared, monkeypatch, surface, problem, status, code):
    # Exercise the real helper here, replacing only its HTTP transport.
    original = httpx.AsyncClient
    async def transport(_):
        if problem == 'upstream':
            return httpx.Response(500, text='private-upstream-secret')
        if problem == 'rate':
            return httpx.Response(429, text='private-upstream-secret')
        return httpx.Response(200, json={'private-upstream-secret': 'invalid release'})
    def factory(**options):
        return original(**options, transport=httpx.MockTransport(transport))
    # prepared replaces the module function, so retain the real implementation
    # separately in this test module before fixture patching.
    monkeypatch.setattr(management.observer_releases, 'check', REAL_RELEASE_CHECK)
    monkeypatch.setattr(releases.httpx, 'AsyncClient', factory)
    before = database()
    data = payload(prepared)
    response = (command(prepared.client, 'observer_host_plan', data) if surface == 'shop'
                else bridge(prepared.client, monkeypatch, action='observer_host_plan', payload=data, role='admin'))
    assert response.status_code == status, response.text
    assert response.json()['detail'] == 'wg_observer_host_release_' + code
    assert 'private-upstream-secret' not in response.text
    assert database() == before


REAL_RELEASE_CHECK = releases.check


def test_legacy_queue_and_planned_recovery_do_not_contact_catalogue(prepared, monkeypatch):
    async def forbidden(_):
        pytest.fail('legacy jobs and recovery need no release catalogue')
    monkeypatch.setattr(management.observer_releases, 'check', forbidden)
    legacy = command(prepared.client, 'observer_host_jobs', payload(prepared, reports=[prepared.reports[0]]))
    assert legacy.status_code == 200 and 'batch' not in legacy.json()
    changed_reports = deepcopy(prepared.reports)
    changed_reports[1]['status'] = 'recovery_required'
    response = poll(prepared.client, prepared.enrolled, 2, changed_reports)
    assert response.status_code == 200
    data = payload(prepared, action='recover', reports=[changed_reports[1]])
    data['version'] = legacy.json()['host']['version']
    proposal = command(prepared.client, 'observer_host_plan', data)
    assert proposal.status_code == 200, proposal.text
    assert proposal.json()['plan']['release_check'] is None
    data['plan_token'] = proposal.json()['plan']['plan_token']
    recovery = command(prepared.client, 'observer_host_jobs', data)
    assert recovery.status_code == 200, recovery.text
    assert recovery.json()['batch']['release_check'] is None
    assert recovery.json()['batch']['action'] == 'recover'


def test_rollout_capability_is_advertised_on_shop_and_authenticated_bridge(prepared, monkeypatch):
    local = prepared.client.get(PATH, headers=admin_headers())
    remote = bridge(prepared.client, monkeypatch, action='snapshot', role='admin')
    assert local.status_code == remote.status_code == 200
    assert local.json()['capabilities']['observer_host_rollouts'] is True
    assert remote.json()['capabilities']['observer_host_rollouts'] is True
    assert all(host['batches'] == [] for host in local.json()['observer_hosts'])
    assert prepared.enrolled['host_enrollment']['token'] not in local.text + remote.text

