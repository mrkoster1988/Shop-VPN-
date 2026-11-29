"""The local host bootstrap owns only its own code and timer."""
from contextlib import contextmanager
from pathlib import Path

import pytest

from test_wg_fleet_probe_service import host, service, mutations, supplied_files
from test_wg_observer_host import managed, agent
import wg_observer_host_service as installer


@pytest.fixture
def bootstrap(managed, monkeypatch):
    monkeypatch.setattr(installer, 'guards', service)
    monkeypatch.setattr(installer, 'WORK_ROOT', managed.root / 'agent-code')
    monkeypatch.setattr(agent, 'HOST_WORK_ROOT', installer.WORK_ROOT)
    trusted = managed.root / 'trusted-bootstrap'
    trusted.mkdir(mode=0o700)
    for name in installer.FILES:
        target = trusted / name
        target.write_bytes((installer.SOURCE_ROOT / name).read_bytes())
        target.chmod(0o600)
    monkeypatch.setattr(installer, 'SOURCE_ROOT', trusted)
    return managed


def test_plan_install_repeat_disable_preserve_observers_and_host_counter(bootstrap):
    before = supplied_files(bootstrap)
    path = bootstrap.host_config_path
    assert installer.plan(path)[0]['state'] == 'planned'
    assert not Path(bootstrap.host_config['state_file']).exists()
    assert not installer.WORK_ROOT.exists() and mutations(bootstrap) == []
    result = installer.install(path)
    assert result['state'] == 'installed' and result['health'] == 'not_verified_by_host_agent'
    assert set(p.name for p in installer.WORK_ROOT.iterdir()) == {'manifest.json', *installer.FILES}
    assert not (installer.WORK_ROOT / '__pycache__').exists()
    unit = installer.locations()['service'].read_text()
    assert '/usr/bin/python3 -B ' in unit and ' run --config ' in unit
    assert bootstrap.host_token.read_text() not in unit and bootstrap.token.read_text() not in unit
    assert supplied_files(bootstrap) == before
    state_path = Path(bootstrap.host_config['state_file'])
    saved = state_path.read_bytes()
    calls = list(mutations(bootstrap))
    assert installer.install(path)['state'] == 'already_installed'
    assert mutations(bootstrap) == calls and state_path.read_bytes() == saved
    assert installer.status()['timer_active'] is True
    assert installer.disable()['state'] == 'disabled'
    assert installer.status()['timer_active'] is False
    assert installer.status()['host']['sequence'] == 0
    assert supplied_files(bootstrap) == before and state_path.read_bytes() == saved
    assert all(path.exists() for path in installer.locations().values())


def test_repeated_install_after_allowlist_edit_never_restarts_or_resets(bootstrap):
    installer.install(bootstrap.host_config_path)
    state = agent._load_state(bootstrap.host_config_path, bootstrap.host_config)
    state['sequence'] = 9
    agent._save(bootstrap.host_config, state)
    bootstrap.host_config['installations'] = []
    agent._write(bootstrap.host_config_path, bootstrap.host_config)
    bootstrap.active = False
    calls = list(mutations(bootstrap))
    assert installer.install(bootstrap.host_config_path)['state'] == 'already_installed'
    assert mutations(bootstrap) == calls
    assert installer.status()['host']['sequence'] == 9 and not bootstrap.active


def test_explicit_enable_resumes_verified_timer_without_resetting_state(bootstrap):
    installer.install(bootstrap.host_config_path)
    installer.disable()
    state = agent._load_state(bootstrap.host_config_path, bootstrap.host_config)
    state['sequence'] = 11
    agent._save(bootstrap.host_config, state)
    before = Path(bootstrap.host_config['state_file']).read_bytes()
    assert installer.enable()['state'] == 'enabled'
    assert installer.status()['timer_active'] is True
    assert Path(bootstrap.host_config['state_file']).read_bytes() == before
    installer.disable()
    Path(bootstrap.host_config['state_file']).unlink()
    calls = list(mutations(bootstrap))
    with pytest.raises(OSError):
        installer.enable()
    assert mutations(bootstrap) == calls and not bootstrap.active


@pytest.mark.parametrize('foreign', ['unit', 'dropin', 'masked'])
def test_foreign_host_units_rejected_before_initializing_state(bootstrap, foreign):
    paths = installer.locations()
    if foreign == 'unit':
        paths['service'].write_text('foreign unit\n')
    elif foreign == 'dropin':
        Path(str(paths['timer']) + '.d').mkdir()
    else:
        bootstrap.overrides['UnitFileState'] = 'masked'
    with pytest.raises(service.Rejected):
        installer.install(bootstrap.host_config_path)
    assert mutations(bootstrap) == []
    assert not Path(bootstrap.host_config['state_file']).exists() and not installer.WORK_ROOT.exists()


def test_start_failure_removes_only_new_agent_files_and_retains_init_marker(bootstrap):
    before = supplied_files(bootstrap)
    bootstrap.fail_enable = True
    with pytest.raises(agent.AgentError, match='install_failed'):
        installer.install(bootstrap.host_config_path)
    assert not installer.WORK_ROOT.exists()
    assert supplied_files(bootstrap) == before
    assert agent.status(bootstrap.host_config_path)['sequence'] == 0
    assert agent.marker_path(bootstrap.host_config_path, bootstrap.host_config).is_file()


@pytest.mark.parametrize('kind', ['wg_observer_host.py', 'service'])
def test_changed_agent_code_or_unit_blocks_disable_and_reinstallation(bootstrap, kind):
    installer.install(bootstrap.host_config_path)
    paths = installer.locations()
    paths[kind].write_bytes(b'foreign changed file\n')
    calls = list(mutations(bootstrap))
    for operation in (installer.disable, lambda: installer.install(bootstrap.host_config_path)):
        with pytest.raises(service.Rejected, match='ManagedFileChanged'):
            operation()
    assert mutations(bootstrap) == calls and paths[kind].read_bytes() == b'foreign changed file\n'


@pytest.mark.parametrize('marker_missing', [False, True])
def test_initialized_state_loss_does_not_repair_itself_on_bootstrap_repeat(bootstrap, marker_missing):
    installer.install(bootstrap.host_config_path)
    state_path = Path(bootstrap.host_config['state_file'])
    state_path.unlink()
    if marker_missing:
        agent.marker_path(bootstrap.host_config_path, bootstrap.host_config).unlink()
    calls = list(mutations(bootstrap))
    with pytest.raises(OSError):
        installer.install(bootstrap.host_config_path)
    assert not state_path.exists() and mutations(bootstrap) == calls


def test_host_state_and_observer_inputs_cannot_enter_owned_agent_bundle(bootstrap):
    installer.install(bootstrap.host_config_path)
    before = {key: path.read_bytes() for key, path in installer.locations().items()}
    calls = list(mutations(bootstrap))
    old_state = bootstrap.host_config['state_file']
    bootstrap.host_config['state_file'] = str(installer.WORK_ROOT / 'state.json')
    agent._write(bootstrap.host_config_path, bootstrap.host_config)
    with pytest.raises(agent.AgentError):
        agent.initialize(bootstrap.host_config_path)
    assert {key: path.read_bytes() for key, path in installer.locations().items()} == before
    assert not (installer.WORK_ROOT / 'state.json').exists() and mutations(bootstrap) == calls
    assert installer.owned()[0] is not None
    bootstrap.host_config['state_file'] = old_state
    agent._write(bootstrap.host_config_path, bootstrap.host_config)
    bootstrap.config['metrics_ssh']['private_key_file'] = str(installer.locations()['wg_observer_host.py'])
    agent._write(bootstrap.config_path, bootstrap.config)
    with pytest.raises(agent.OverlappingInstallations):
        agent.initialize(bootstrap.host_config_path)
    assert {key: path.read_bytes() for key, path in installer.locations().items()} == before
    assert mutations(bootstrap) == calls


def test_installer_global_lock_prevents_parallel_bootstrap(bootstrap):
    with installer.lock():
        with pytest.raises(service.Rejected, match='InstallerAlreadyRunning'):
            installer.install(bootstrap.host_config_path)
    assert mutations(bootstrap) == [] and not installer.WORK_ROOT.exists()


def test_real_systemd_staging_fixture_passes_actual_readonly_preflight(bootstrap, monkeypatch):
    import wg_observer_host_staging as staging
    directory = bootstrap.root / 'disposable-preflight'
    directory.mkdir(mode=0o700)
    @contextmanager
    def offline_shop(root, shop):
        yield 'https://127.0.0.1:44443', root / 'localhost.crt'
    monkeypatch.setattr(staging, 'local_shop', offline_shop)
    class PreflightComplete(BaseException):
        pass
    checked = []
    def preflight(path):
        result = installer.plan(path)[0]
        assert result['state'] == 'planned'
        config = agent.load_config(path)
        reports, _, invalid = agent.inventory(config, agent.initial_state(config))
        assert invalid == [] and len(reports) == 1
        assert reports[0]['status'] == 'prepared'
        assert reports[0]['binding']['server_id'] == 'sandbox-node'
        assert not Path(config['state_file']).exists()
        checked.append(True)
        raise PreflightComplete()
    monkeypatch.setattr(installer, 'install', preflight)
    with pytest.raises(PreflightComplete):
        staging.exercise(agent, installer, directory)
    assert checked == [True] and mutations(bootstrap) == []
