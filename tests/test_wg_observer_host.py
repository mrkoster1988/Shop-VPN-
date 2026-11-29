"""Host jobs preserve exact replay, local authority and observer identity."""
from copy import deepcopy
import json
import os
from pathlib import Path
import uuid

import pytest

from test_wg_fleet_probe_service import host, service, private, supplied_files, mutations
import wg_observer_host as agent


@pytest.fixture
def managed(host, monkeypatch):
    settings, state = host.root / 'host-settings', host.root / 'host-state'
    settings.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    token = private(settings / 'host-token', b'synthetic-host-token-' + b'z' * 40)
    config = {'schema_version': 1, 'host_id': str(uuid.uuid4()), 'generation': 1,
        'poll_url': 'https://shop.example.invalid/shop' + agent.POLL_SUFFIX,
        'token_file': str(token), 'state_file': str(state / 'state.json'),
        'installations': [{'id': 'prepared-node', 'kind': 'server', 'name': 'wg1', 'config_file': str(host.config_path)}]}
    config_path = private(settings / 'host.json', agent.canonical(config))
    monkeypatch.setattr(agent, 'guards', service)
    monkeypatch.setattr(agent, 'implementation', lambda kind: service)
    monkeypatch.setattr(service.probe, 'refresh_assignment', lambda config: None)
    host.host_config, host.host_config_path, host.host_token = config, config_path, token
    host.cache_calls = []
    def resolve(tag):
        return 'a' * 40
    def fetch(tag, work):
        host.cache_calls.append(tag)
        source = work / 'unpacked' / 'source'
        scripts = source / 'scripts'
        scripts.mkdir(parents=True, mode=0o700)
        # The actual runtime is trusted release data; malicious installer code
        # beside it must never be imported or executed by the host manager.
        for name in agent.RUNTIME_FILES:
            private(scripts / name, ('# runtime fixture from ' + tag + '\n').encode())
        private(scripts / 'wg_fleet_probe_service.py', b'raise AssertionError("downloaded installer ran")\n')
        return source, 'a' * 40
    monkeypatch.setattr(agent.update_source, 'resolve', resolve)
    monkeypatch.setattr(agent.update_source, 'fetch', fetch)
    return host


def initialized(managed):
    assert agent.initialize(managed.host_config_path)['state'] == 'initialized'
    return agent._load_state(managed.host_config_path, managed.host_config)


def local_state(managed):
    return agent._load_state(managed.host_config_path, agent.load_config(managed.host_config_path))


def save_config(managed):
    private(managed.host_config_path, agent.canonical(managed.host_config))


def job_for(managed, report, *, action='install', release='v2.036'):
    return {'id': str(uuid.uuid4()), 'installation_id': report['id'], 'action': action,
        'release': release if action != 'recover' else None, 'state': 'delivered', 'error_code': None,
        'created': 1, 'updated': 1, 'fingerprint': report['fingerprint'], 'binding': report['binding'],
        'assignment': dict(report['binding']), 'host_id': managed.host_config['host_id'], 'generation': 1}


class Controller:
    def __init__(self, managed, *, action='install', release='v2.036', lose=()):
        self.managed, self.action, self.lose = managed, action, set(lose)
        self.release = release
        self.requests, self.replies, self.receipts = [], {}, []
        self.job, self.done = None, False

    def __call__(self, config, raw):
        self.requests.append(raw)
        request = json.loads(raw)
        seq = request['sequence']
        if seq in self.replies:
            old, response = self.replies[seq]
            assert old == raw
            return deepcopy(response)
        assert seq > max(self.replies, default=0)
        receipt = request['receipt']
        if receipt:
            assert self.job and receipt['job_id'] == self.job['id']
            self.receipts.append(receipt)
            self.done = True
        if not self.done and self.job is None and self.action:
            self.job = job_for(self.managed, request['installations'][0], action=self.action, release=self.release)
        response = {'schema_version': 1, 'host_id': config['host_id'], 'generation': config['generation'],
                    'sequence': seq, 'ack_job_id': receipt['job_id'] if receipt else None,
                    'job': None if self.done else self.job}
        self.replies[seq] = (raw, deepcopy(response))
        if seq in self.lose:
            self.lose.remove(seq)
            raise agent.AgentError('agent_error')
        return response


def test_plan_reads_only_and_init_supports_empty_allowlist(managed):
    managed.host_config['installations'] = []
    save_config(managed)
    state_path = Path(managed.host_config['state_file'])
    assert agent.status(managed.host_config_path)['state'] == 'initialization_required'
    assert not state_path.exists() and mutations(managed) == []
    initialized(managed)
    before = state_path.read_bytes()
    assert agent.initialize(managed.host_config_path)['state'] == 'already_initialized'
    assert state_path.read_bytes() == before
    assert agent.status(managed.host_config_path)['installations'] == []


@pytest.mark.parametrize('missing', ['state', 'marker', 'both'])
def test_run_never_initializes_missing_state_or_marker(managed, monkeypatch, missing):
    initialized(managed)
    if missing in ('state', 'both'):
        Path(managed.host_config['state_file']).unlink()
    if missing in ('marker', 'both'):
        agent.marker_path(managed.host_config_path, managed.host_config).unlink()
    monkeypatch.setattr(agent, '_post', lambda *args: pytest.fail('must not contact Shop'))
    with pytest.raises((agent.AgentError, OSError)):
        agent.run(managed.host_config_path)
    assert mutations(managed) == []


def test_init_refuses_lost_counter_but_finishes_unstarted_sequence_zero(managed):
    state = initialized(managed)
    marker = agent.marker_path(managed.host_config_path, managed.host_config)
    Path(managed.host_config['state_file']).unlink()
    with pytest.raises(OSError):
        agent.initialize(managed.host_config_path)
    assert not Path(managed.host_config['state_file']).exists()
    marker.unlink()
    agent._save(managed.host_config, state)
    assert agent.initialize(managed.host_config_path)['state'] == 'initialized'
    marker.unlink()
    state['sequence'] = 1
    agent._save(managed.host_config, state)
    with pytest.raises(agent.AgentError):
        agent.initialize(managed.host_config_path)


def test_new_generation_requires_new_explicit_binding_and_old_receipts_remain(managed):
    initialized(managed)
    original = Path(managed.host_config['state_file']).read_bytes()
    old_path = managed.host_config['state_file']
    managed.host_config['generation'] += 1
    save_config(managed)
    with pytest.raises(agent.AgentError):
        agent.initialize(managed.host_config_path)
    managed.host_config['state_file'] = str(Path(old_path).with_name('generation2.json'))
    save_config(managed)
    assert agent.initialize(managed.host_config_path)['generation'] == 2
    assert Path(old_path).read_bytes() == original


def test_allowlist_edits_do_not_reset_host_sequence(managed):
    state = initialized(managed)
    state['sequence'] = 17
    agent._save(managed.host_config, state)
    managed.host_config['installations'] = []
    save_config(managed)
    assert agent.initialize(managed.host_config_path)['state'] == 'already_initialized'
    assert agent.status(managed.host_config_path)['sequence'] == 17


def test_fingerprint_ignores_counter_and_timer_activity_but_binds_credentials(managed):
    state = initialized(managed)
    service.install('wg1', managed.config_path)
    first = agent.inventory(managed.host_config, state)[0][0]
    service.probe.next_sequence(managed.config)
    managed.active = False
    second = agent.inventory(managed.host_config, state)[0][0]
    assert first['fingerprint'] == second['fingerprint']
    assert second['timer_active'] is False
    private(managed.token, b'another-probe-token-' + b'y' * 40)
    assert agent.inventory(managed.host_config, state)[0][0]['fingerprint'] != first['fingerprint']


def test_duplicate_registration_or_sequence_blocks_whole_inventory(managed):
    state = initialized(managed)
    other = private(managed.settings / 'other.json', managed.config_path.read_bytes())
    managed.host_config['installations'].append({'id': 'other', 'kind': 'server', 'name': 'wg2', 'config_file': str(other)})
    with pytest.raises(agent.OverlappingInstallations):
        agent.inventory(managed.host_config, state)


def second_slot(managed, state_path=None):
    settings = managed.root / 'second-settings'
    settings.mkdir(mode=0o700)
    sequence = Path(state_path) if state_path else managed.root / 'second-sequence' / 'counter.json'
    sequence.parent.mkdir(mode=0o700, exist_ok=True)
    config = deepcopy(managed.config)
    config.update(server_id='node-b', probe_id='probe-b', namespace='pushok-probe-wg2', interface='wgcheck2',
                  state_file=str(sequence), token_file=str(private(settings / 'token', b'other-probe-token-' + b'b' * 40)))
    path = private(settings / 'config.json', agent.canonical(config))
    service.probe.next_sequence(config)
    managed.host_config['installations'].append({'id': 'other', 'kind': 'server', 'name': 'wg2', 'config_file': str(path)})
    save_config(managed)
    return config, path


@pytest.mark.parametrize('collision', ['same-directory', 'nested-directory', 'state-lock-path', 'state-lock-inode', 'writable-key'])
def test_cross_slot_writable_directory_and_lock_collisions_rejected_before_init(managed, collision):
    if collision == 'state-lock-path':
        # A later observer's counter must not replace an earlier observer's
        # flock inode, even though their counters have different names/bindings.
        state = Path(managed.config['state_file'] + '.lock')
        state.unlink(missing_ok=True)
        second, path = second_slot(managed, state)
        service.probe.next_sequence(managed.config)
    elif collision == 'same-directory':
        second, path = second_slot(managed, managed.state / 'other.json')
    elif collision == 'nested-directory':
        second, path = second_slot(managed, managed.state / 'nested' / 'counter.json')
    else:
        second, path = second_slot(managed)
        if collision == 'state-lock-inode':
            lock = Path(managed.config['state_file'] + '.lock')
            lock.unlink(missing_ok=True)
            os.link(second['state_file'], lock)
        else:
            key = private(managed.state / 'other-metrics.key', managed.key.read_bytes())
            second['metrics_ssh']['private_key_file'] = str(key)
            private(path, agent.canonical(second))
    original = supplied_files(managed)
    other_counter = Path(second['state_file']).read_bytes()
    with pytest.raises(agent.OverlappingInstallations):
        agent.initialize(managed.host_config_path)
    assert not Path(managed.host_config['state_file']).exists()
    assert not agent.marker_path(managed.host_config_path, managed.host_config).exists()
    assert not (Path(managed.host_config['state_file']).parent / '.observer-host.lock').exists()
    assert supplied_files(managed) == original and Path(second['state_file']).read_bytes() == other_counter
    assert mutations(managed) == []


def test_distinct_sequence_directories_may_share_readonly_metrics_files(managed):
    second_slot(managed)
    state = initialized(managed)
    reports, _, invalid = agent.inventory(managed.host_config, state)
    assert len(reports) == 2 and invalid == []


@pytest.mark.parametrize('overlap', ['inside-bundle', 'ancestor-of-bundle'])
def test_host_state_never_writes_into_or_around_installed_probe_bundle(managed, monkeypatch, overlap):
    if overlap == 'ancestor-of-bundle':
        parent = managed.root / 'managed-parent'
        parent.mkdir(mode=0o700)
        monkeypatch.setattr(service, 'WORK_ROOT', parent / 'observer-bundles')
    service.install('wg1', managed.config_path)
    work, paths = service._locations('wg1')
    if overlap == 'inside-bundle':
        managed.host_config['state_file'] = str(work / 'host-state.json')
    else:
        managed.host_config['state_file'] = str(service.WORK_ROOT.parent / 'host-state.json')
    save_config(managed)
    before = {key: path.read_bytes() for key, path in paths.items()}
    listing, calls = set(work.iterdir()), list(mutations(managed))
    with pytest.raises(agent.AgentError):
        agent.initialize(managed.host_config_path)
    assert set(work.iterdir()) == listing and {key: path.read_bytes() for key, path in paths.items()} == before
    assert mutations(managed) == calls and service.status('wg1')['state'] == 'installed'
    assert not Path(managed.host_config['state_file']).exists()


def test_host_config_and_marker_cannot_live_in_observer_writable_directory(managed):
    unsafe = private(managed.state / 'host.json', managed.host_config_path.read_bytes())
    with pytest.raises(agent.AgentError):
        agent.initialize(unsafe)
    assert not Path(managed.host_config['state_file']).exists()
    assert not agent.marker_path(unsafe, managed.host_config).exists()
    assert mutations(managed) == []


def test_invalid_slot_is_omitted_without_paths_or_secret_output(managed):
    state = initialized(managed)
    private(managed.config_path, b'not a JSON file with synthetic secret')
    reports, contexts, invalid = agent.inventory(managed.host_config, state)
    assert reports == [] and contexts == {}
    assert invalid == [{'id': 'prepared-node', 'error_code': 'local_configuration_invalid'}]
    assert 'secret' not in json.dumps(agent.status(managed.host_config_path))


@pytest.mark.parametrize('lost_sequence', [1, 2])
def test_lost_poll_or_result_ack_replays_exact_request_without_second_install(managed, monkeypatch, lost_sequence):
    initialized(managed)
    before = supplied_files(managed)
    controller = Controller(managed, lose={lost_sequence})
    monkeypatch.setattr(agent, '_post', controller)
    with pytest.raises(agent.AgentError):
        agent.run(managed.host_config_path)
    pending = local_state(managed)['pending'].encode()
    agent.run(managed.host_config_path)
    assert controller.requests.count(pending) == 2
    assert controller.receipts == [{'job_id': controller.job['id'], 'state': 'succeeded', 'error_code': None}]
    assert sum(call[0] == 'enable' for call in mutations(managed)) == 1
    assert supplied_files(managed) == before
    assert local_state(managed)['receipt'] is None and local_state(managed)['pending'] is None
    assert managed.cache_calls == ['v2.036']


class PowerLoss(BaseException):
    pass


@pytest.mark.parametrize('after_mutation', [False, True])
def test_interrupted_intent_is_reported_and_never_executed_again(managed, monkeypatch, after_mutation):
    initialized(managed)
    controller = Controller(managed)
    monkeypatch.setattr(agent, '_post', controller)
    execute = agent.execute_job
    def stop(config, state, job):
        if after_mutation:
            execute(config, state, job)
        raise PowerLoss()
    with monkeypatch.context() as patch:
        patch.setattr(agent, 'execute_job', stop)
        with pytest.raises(PowerLoss):
            agent.run(managed.host_config_path)
    assert local_state(managed)['intent']['id'] == controller.job['id']
    calls = list(mutations(managed))
    agent.run(managed.host_config_path)
    assert mutations(managed) == calls
    assert controller.receipts[-1]['state'] == 'interrupted'
    assert controller.receipts[-1]['error_code'] == 'operation_interrupted'
    assert sum(call[0] == 'enable' for call in calls) == int(after_mutation)


def test_second_delivered_job_waits_until_next_run(managed, monkeypatch):
    initialized(managed)
    controller = Controller(managed)
    next_job = None
    def poll(config, raw):
        nonlocal next_job
        response = controller(config, raw)
        if response['ack_job_id']:
            request = json.loads(raw)
            next_job = job_for(managed, request['installations'][0], action='upgrade')
            response['job'] = next_job
        return response
    monkeypatch.setattr(agent, '_post', poll)
    agent.run(managed.host_config_path)
    state = local_state(managed)
    assert state['delivery'] == next_job and state['intent'] is None
    assert len(state['results']) == 1


def test_interrupted_bundle_upgrade_requires_explicit_recover_and_preserves_identity(managed, monkeypatch):
    initialized(managed)
    original = supplied_files(managed)
    controller = Controller(managed)
    monkeypatch.setattr(agent, '_post', controller)
    agent.run(managed.host_config_path)
    _, paths = service._locations('wg1')
    old_bundle = {key: paths[key].read_bytes() for key in ('runner', 'transport', 'manifest', 'service', 'timer')}
    upgrade = Controller(managed, action='upgrade', release='v2.037')
    monkeypatch.setattr(agent, '_post', upgrade)
    replace = service._replace_owned
    def interrupted(path, *args):
        replace(path, *args)
        if path == paths['runner']:
            raise PowerLoss()
    with monkeypatch.context() as patch:
        patch.setattr(service, '_replace_owned', interrupted)
        with pytest.raises(PowerLoss):
            agent.run(managed.host_config_path)
    assert service.status('wg1')['state'] == 'upgrade_recovery_required'
    assert local_state(managed)['intent']['id'] == upgrade.job['id']
    calls = list(mutations(managed))
    agent.run(managed.host_config_path)
    assert mutations(managed) == calls
    assert upgrade.receipts == [{'job_id': upgrade.job['id'], 'state': 'interrupted',
                                 'error_code': 'operation_interrupted'}]
    report = agent.inventory(managed.host_config, local_state(managed))[0][0]
    assert report['status'] == 'recovery_required' and report['release'] is None
    recover = Controller(managed, action='recover', release=None)
    monkeypatch.setattr(agent, '_post', recover)
    agent.run(managed.host_config_path)
    assert recover.receipts[-1]['state'] == 'succeeded'
    assert {key: paths[key].read_bytes() for key in old_bundle} == old_bundle
    report = agent.inventory(managed.host_config, local_state(managed))[0][0]
    assert report['status'] == 'installed' and report['release'] == 'v2.036'
    assert report['timer_enabled'] is True and report['timer_active'] is True
    assert supplied_files(managed) == original
    # A new explicit job can now upgrade the restored installation normally.
    upgrade = Controller(managed, action='upgrade', release='v2.037')
    monkeypatch.setattr(agent, '_post', upgrade)
    agent.run(managed.host_config_path)
    assert upgrade.receipts[-1]['state'] == 'succeeded'
    assert agent.inventory(managed.host_config, local_state(managed))[0][0]['release'] == 'v2.037'
    assert supplied_files(managed) == original
    assert paths['service'].read_bytes() == old_bundle['service'] and paths['timer'].read_bytes() == old_bundle['timer']


@pytest.mark.parametrize('field,value', [('sequence', 999), ('generation', True), ('host_id', str(uuid.uuid4())),
                                         ('schema_version', True), ('ack_job_id', str(uuid.uuid4()))])
def test_malformed_poll_response_never_clears_durable_request(managed, monkeypatch, field, value):
    initialized(managed)
    controller = Controller(managed)
    def poll(config, raw):
        result = controller(config, raw)
        result[field] = value
        return result
    monkeypatch.setattr(agent, '_post', poll)
    with pytest.raises(agent.AgentError):
        agent.run(managed.host_config_path)
    assert local_state(managed)['pending'] is not None
    assert mutations(managed) == []


@pytest.mark.parametrize('problem,expected', [('unknown-slot', 'local_configuration_invalid'),
    ('fingerprint', 'installation_changed'), ('binding', 'installation_changed'), ('assignment', 'assignment_changed')])
def test_changed_or_unassigned_installation_fails_without_mutation(managed, monkeypatch, problem, expected):
    state = initialized(managed)
    report = agent.inventory(managed.host_config, state)[0][0]
    job = job_for(managed, report)
    if problem == 'unknown-slot':
        job['installation_id'] = 'not-allowed'
    elif problem == 'fingerprint':
        job['fingerprint'] = '0' * 64
    elif problem == 'binding':
        job['binding'] = {**job['binding'], 'generation': 2}
    else:
        job['assignment']['generation'] = 2
    with pytest.raises(agent.AgentError, match=expected):
        agent.execute_job(managed.host_config, state, job)
    assert mutations(managed) == []


def test_base_metadata_version_carry_is_checked_without_rewriting_config(managed, monkeypatch):
    state = initialized(managed)
    report = agent.inventory(managed.host_config, state)[0][0]
    job = job_for(managed, report)
    job['assignment']['server_version'] = 3
    monkeypatch.setattr(service.probe, 'refresh_assignment', lambda config: config.update(server_version=3))
    before = supplied_files(managed)
    agent.execute_job(managed.host_config, state, job)
    assert supplied_files(managed) == before


def test_release_cache_validates_runtime_and_never_imports_installer(managed):
    initialized(managed)
    directory, receipt = agent.runtime_release(managed.host_config, 'v2.036')
    assert receipt['commit'] == 'a' * 40
    assert set(path.name for path in directory.iterdir()) == {'release.json', *agent.RUNTIME_FILES}
    assert not (directory / '__pycache__').exists()
    assert agent.runtime_release(managed.host_config, 'v2.036') == (directory, receipt)
    assert managed.cache_calls == ['v2.036']
    private(directory / 'wg_fleet_probe_transport.py', b'# changed local helper\n')
    with pytest.raises(agent.AgentError, match='release_invalid'):
        agent.runtime_release(managed.host_config, 'v2.036')


def test_repointed_release_tag_is_rejected(managed, monkeypatch):
    initialized(managed)
    agent.runtime_release(managed.host_config, 'v2.036')
    monkeypatch.setattr(agent.update_source, 'resolve', lambda tag: 'b' * 40)
    with pytest.raises(agent.AgentError, match='release_invalid'):
        agent.runtime_release(managed.host_config, 'v2.036')


def test_recorded_matching_release_prevents_downgrade(managed):
    state = initialized(managed)
    report = agent.inventory(managed.host_config, state)[0][0]
    agent.execute_job(managed.host_config, state, job_for(managed, report))
    report = agent.inventory(managed.host_config, state)[0][0]
    assert report['release'] == 'v2.036'
    calls = list(mutations(managed))
    with pytest.raises(agent.AgentError, match='downgrade_refused'):
        agent.execute_job(managed.host_config, state, job_for(managed, report, action='upgrade', release='v2.035'))
    assert mutations(managed) == calls and managed.cache_calls == ['v2.036']


def test_host_process_lock_blocks_parallel_poll(managed, monkeypatch):
    initialized(managed)
    monkeypatch.setattr(agent, '_post', lambda *args: pytest.fail('parallel poll'))
    with agent.process_lock(managed.host_config):
        with pytest.raises(agent.AgentError):
            agent.run(managed.host_config_path)


@pytest.mark.parametrize('change', ['url-query', 'url-credentials', 'duplicate-id', 'wrong-name', 'state-in-settings', 'token-mode'])
def test_untrusted_config_is_rejected_before_poll(managed, monkeypatch, change):
    config = managed.host_config
    if change == 'url-query':
        config['poll_url'] += '?token=secret'
    elif change == 'url-credentials':
        config['poll_url'] = config['poll_url'].replace('https://', 'https://user:password@')
    elif change == 'duplicate-id':
        config['installations'].append(dict(config['installations'][0]))
    elif change == 'wrong-name':
        config['installations'][0]['name'] = 'wg1; arbitrary-command'
    elif change == 'state-in-settings':
        config['state_file'] = str(managed.host_config_path.parent / 'state.json')
    else:
        managed.host_token.chmod(0o644)
    save_config(managed)
    with pytest.raises((agent.AgentError, service.Rejected, service.probe.ProbeFailure)):
        agent.load_config(managed.host_config_path)


def test_endpoint_uses_matching_cached_runtime_and_exact_assignment(managed, monkeypatch):
    from test_wg_fleet_endpoint_probe_runner import config as endpoint_config
    endpoint = agent.endpoint_service.implementation()
    for key in ('UNIT_DIR', 'SEARCH_DIRS', 'PRIVATE_TMP_ROOTS', '_root', '_systemctl'):
        setattr(endpoint, key, getattr(service, key))
    endpoint.WORK_ROOT = managed.root / 'endpoint-managed'
    settings, state_dir = managed.root / 'endpoint-settings', managed.root / 'endpoint-state'
    settings.mkdir(mode=0o700)
    state_dir.mkdir(mode=0o700)
    data = endpoint_config(managed.root)
    data['token_file'] = str(private(settings / 'token', b'endpoint-token-' + b'e' * 40))
    data['state_file'] = str(state_dir / 'state.json')
    data['report_url'] = 'https://shop.example.invalid/shop/api/admin/wg-fleet/endpoint-probes/report'
    path = private(settings / 'config.json', agent.canonical(data))
    endpoint.probe.next_sequence(data)
    managed.host_config['installations'] = [{'id': 'endpoint-slot', 'kind': 'endpoint', 'name': 'wg1-v6', 'config_file': str(path)}]
    save_config(managed)
    monkeypatch.setattr(agent, 'implementation', lambda kind: endpoint)
    monkeypatch.setattr(endpoint.probe, 'refresh_assignment', lambda config, deadline: None)
    state = initialized(managed)
    report = agent.inventory(managed.host_config, state)[0][0]
    job = job_for(managed, report)
    job['assignment'] = {'schema_version': 2, **report['binding'], 'endpoint': data['endpoint']}
    before = Path(data['state_file']).read_bytes()
    agent.execute_job(managed.host_config, state, job)
    _, paths = endpoint._locations('wg1-v6')
    assert paths['runner'].read_bytes() == (Path(managed.host_config['state_file']).parent / 'release-cache' / 'v2.036' / 'wg_fleet_endpoint_probe.py').read_bytes()
    assert Path(data['state_file']).read_bytes() == before
    assert not service._locations('wg1')[0].exists()
