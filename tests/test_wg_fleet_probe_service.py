"""Periodic probe installation preserves credentials, counters and foreign units."""
import base64
from copy import deepcopy
import hashlib
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from types import SimpleNamespace

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location('wg_fleet_probe_service_test', SCRIPTS / 'wg_fleet_probe_service.py')
service = importlib.util.module_from_spec(spec)
spec.loader.exec_module(service)
probe = service.probe


def private(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)
    return path


@pytest.fixture
def host(tmp_path, monkeypatch):
    settings = tmp_path / 'settings'
    settings.mkdir(mode=0o700)
    state = tmp_path / 'sequence'
    state.mkdir(mode=0o700)
    units = tmp_path / 'units'
    units.mkdir(mode=0o755)
    source = private(tmp_path / 'source.py', (SCRIPTS / 'wg_fleet_probe.py').read_bytes())
    helper = private(tmp_path / 'transport.py', (SCRIPTS / 'wg_fleet_probe_transport.py').read_bytes())
    token = private(settings / 'token', b'synthetic-probe-token-' + b'a' * 32)
    key = private(settings / 'metrics.key', b'fixture private key, not real\n')
    known = private(settings / 'known_hosts', b'fixture pinned host key\n')
    config = {'schema_version': 1, 'server_id': 'node-a', 'server_version': 1, 'generation': 1,
              'probe_id': 'probe-a', 'namespace': 'pushok-probe-wg1', 'interface': 'wgcheck1',
              'server_public_key': base64.b64encode(b'a' * 32).decode(), 'dns_server': '9.9.9.9',
              'https_url': 'https://monitor.example.invalid/health', 'https_status': 204,
              'bandwidth_capacity_bps': 1000000000,
              'metrics_ssh': {'host': 'wg.example.invalid', 'port': 22, 'user': 'probe',
                              'private_key_file': str(key), 'known_hosts_file': str(known), 'interface': 'ens3'},
              'report_url': 'https://shop.example.invalid/shop/api/admin/wg-fleet/probes/report',
              'token_file': str(token), 'state_file': str(state / 'counter.json')}
    config_path = private(settings / 'config.json', json.dumps(config).encode())
    probe.next_sequence(config)  # Equivalent to the first local --no-submit initialization.
    monkeypatch.setattr(service, 'UNIT_DIR', units)
    monkeypatch.setattr(service, 'SEARCH_DIRS', [units])
    monkeypatch.setattr(service, 'WORK_ROOT', tmp_path / 'managed')
    # Model PrivateTmp's hidden roots without placing fixtures outside pytest's
    # own temporary directory, which is normally itself below /tmp.
    monkeypatch.setattr(service, 'PRIVATE_TMP_ROOTS', (tmp_path / 'hidden-tmp', tmp_path / 'hidden-var-tmp'))
    monkeypatch.setattr(service, 'SOURCE', source)
    monkeypatch.setattr(service, 'HELPER_SOURCE', helper)
    monkeypatch.setattr(service, '_root', lambda: None)
    h = SimpleNamespace(root=tmp_path, settings=settings, state=state, units=units, config=config,
                        config_path=config_path, token=token, key=key, known=known, calls=[],
                        enabled=False, active=False, fail_enable=False, start_failures=0, overrides={}, last={})

    def systemctl(args):
        h.calls.append(list(args))
        if args[0] == 'show':
            path = units / args[1]
            found = path.is_file()
            info = {'LoadState': 'loaded' if found else 'not-found', 'FragmentPath': str(path) if found else '',
                    'DropInPaths': '', 'UnitFileState': 'enabled' if h.enabled else 'disabled' if found else '',
                    'ActiveState': 'active' if args[1].endswith('.timer') and h.active else 'inactive',
                    'Result': 'success', 'ExecMainStatus': '0', 'ExecMainStartTimestamp': '',
                    'MainPID': '0', 'ControlPID': '0'}
            if args[1].endswith('.service'):
                info.update(h.last)
            info.update(h.overrides)
            return '\n'.join(key + '=' + value for key, value in info.items())
        if args[0] == 'enable':
            h.enabled = h.active = True
            if h.fail_enable:
                raise service.Rejected('SystemdCommandFailed')
        elif args[0] == 'disable':
            h.enabled = h.active = False
        elif args[0] == 'start':
            assert args[1].endswith('.timer')
            if h.start_failures:
                h.start_failures -= 1
                raise service.Rejected('SystemdCommandFailed')
            h.active = True
        elif args[0] == 'stop':
            if args[1].endswith('.timer'):
                h.active = False
            else:
                h.last.update(ActiveState='inactive', MainPID='0', ControlPID='0')
        else:
            assert args[0] == 'daemon-reload'
        return ''

    monkeypatch.setattr(service, '_systemctl', systemctl)
    return h


def supplied_files(host):
    return {str(path): (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
            for path in (host.config_path, host.token, host.key, host.known, Path(host.config['state_file']))}


def mutations(host):
    return [call for call in host.calls if call[0] != 'show']


def test_private_tmp_roots_and_path_boundaries():
    assert service.PRIVATE_TMP_ROOTS == (Path('/tmp'), Path('/var/tmp'))
    for path in ('/tmp/config.json', '/var/tmp/token', '/tmp', '/var/tmp'):
        with pytest.raises(service.Rejected, match='PrivateTmpPathUnsupported'):
            service._operator_path(path)
    for path in ('/tmp-safe/config.json', '/var/tmp-safe/token', '/etc/pushok/config.json', '/var/lib/pushok/sequence.json'):
        assert service._operator_path(path) == Path(path)


@pytest.mark.parametrize('hidden_root', [0, 1], ids=['tmp', 'var-tmp'])
@pytest.mark.parametrize('kind', ['config', 'token', 'state', 'private_key', 'known_hosts'])
def test_private_tmp_operator_files_rejected_before_install(host, hidden_root, kind):
    paths = {'config': host.config_path, 'token': host.token,
             'state': Path(host.config['state_file']), 'private_key': host.key, 'known_hosts': host.known}
    hidden = service.PRIVATE_TMP_ROOTS[hidden_root]
    hidden.mkdir(mode=0o700)
    blocked = private(hidden / paths[kind].name, paths[kind].read_bytes())
    if kind == 'config':
        config_path = blocked
    else:
        config_path = host.config_path
        if kind in ('token', 'state'):
            host.config[kind + '_file'] = str(blocked)
        else:
            host.config['metrics_ssh'][kind + '_file'] = str(blocked)
        private(config_path, json.dumps(host.config).encode())
    files = [*paths.values(), blocked]
    before = {path: (path.read_bytes(), stat.S_IMODE(path.stat().st_mode)) for path in files}
    with pytest.raises(service.Rejected, match='PrivateTmpPathUnsupported'):
        service.install('wg1', config_path)
    assert host.calls == []
    assert not service.WORK_ROOT.exists() and list(host.units.iterdir()) == []
    assert {path: (path.read_bytes(), stat.S_IMODE(path.stat().st_mode)) for path in files} == before


def test_plan_is_read_only_and_install_repeat_remove_preserve_operator_files(host):
    before = supplied_files(host)
    assert service.plan('wg1', host.config_path)[0]['state'] == 'planned'
    assert not service.WORK_ROOT.exists()
    assert mutations(host) == []
    result = service.install('wg1', host.config_path)
    assert result['state'] == 'installed'
    assert result['health'] == 'not_verified_by_installer'
    assert supplied_files(host) == before
    work, paths = service._locations('wg1')
    assert work.stat().st_mode & 0o777 == 0o700
    assert paths['runner'].stat().st_mode & 0o777 == 0o700
    assert paths['transport'].stat().st_mode & 0o777 == 0o700
    assert paths['manifest'].stat().st_mode & 0o777 == 0o600
    assert '--require-state' in paths['service'].read_text()
    assert '--no-submit' not in paths['service'].read_text()
    assert 'TimeoutStartSec=90' in paths['service'].read_text()
    assert 'OnUnitInactiveSec=60s' in paths['timer'].read_text()
    assert all(text not in paths['service'].read_text() for text in ('RemainAfterExit', 'PrivateNetwork', 'RestrictNamespaces', 'EnvironmentFile', host.token.read_text()))
    count = len(mutations(host))
    assert service.install('wg1', host.config_path)['state'] == 'already_installed'
    assert len(mutations(host)) == count
    assert service.remove('wg1')['configuration_and_sequence'] == 'preserved'
    assert not work.exists() and not paths['service'].exists() and not paths['timer'].exists()
    assert supplied_files(host) == before
    assert service.remove('wg1')['state'] == 'not_installed'


def assert_copied_bundle_runs(service, paths, cwd):
    """Run with no checkout import path, exactly as an independent installation."""
    result = subprocess.run([sys.executable, str(paths['runner']), '--help'], cwd=cwd,
                            env={'PATH': '/usr/bin:/bin'}, capture_output=True, text=True, timeout=5)
    assert result.returncode == 0 and '--require-state' in result.stdout and result.stderr == ''
    # Exercise the copied helper's real CLI; a private destination is rejected
    # before any socket is created and the helper prints no raw target details.
    result = subprocess.run([sys.executable, str(paths['transport']), '--https',
        'control.example', '443', '/health', 'wgcheck', '4', '127.0.0.1', '0'],
        cwd=cwd, env={'PATH': '/usr/bin:/bin'}, capture_output=True, text=True, timeout=5)
    assert result.returncode == 2 and result.stdout == result.stderr == ''
    assert not (paths['runner'].parent / '__pycache__').exists()
    assert service._owned('wg1')[0]['schema_version'] == 2


def test_installed_bundle_runs_without_checkout_and_detects_helper_tampering(host):
    service.install('wg1', host.config_path)
    _, paths = service._locations('wg1')
    assert_copied_bundle_runs(service, paths, host.root)
    before = supplied_files(host)
    paths['transport'].write_bytes(b'changed helper\n')
    with pytest.raises(service.Rejected, match='ManagedFileChanged'):
        service.remove('wg1')
    assert supplied_files(host) == before and paths['runner'].exists()


def assert_legacy_manifest_can_be_removed(service, config_path):
    """Model a previous single-file install, retaining its original manifest."""
    service.install('wg1', config_path)
    _, paths = service._locations('wg1')
    paths['transport'].unlink()
    legacy_runner = b'#!/usr/bin/env python3\n# Earlier self-contained observer.\n'
    paths['runner'].write_bytes(legacy_runner)
    manifest = json.loads(paths['manifest'].read_bytes())
    manifest['schema_version'] = 1
    manifest['hashes'].pop('transport')
    manifest['hashes']['runner'] = hashlib.sha256(legacy_runner).hexdigest()
    paths['manifest'].write_text(json.dumps(manifest))
    assert service.status('wg1')['state'] == 'installed'
    with pytest.raises(service.Rejected, match='ManagedInstallationChangedRemoveThenInstall'):
        service.plan('wg1', config_path)
    assert paths['runner'].read_bytes() == legacy_runner and not paths['transport'].exists()
    assert service.remove('wg1')['configuration_and_sequence'] == 'preserved'
    assert not paths['manifest'].parent.exists()


def test_original_single_file_manifest_remains_manageable_without_silent_upgrade(host):
    before = supplied_files(host)
    assert_legacy_manifest_can_be_removed(service, host.config_path)
    assert supplied_files(host) == before


@pytest.mark.parametrize('last, expected', [({}, 'not_run'),
    ({'ActiveState': 'activating'}, 'running'),
    ({'ExecMainStartTimestamp': 'now', 'ExecMainStatus': '0', 'Result': 'success'}, 'healthy'),
    ({'ExecMainStartTimestamp': 'now', 'ExecMainStatus': '1', 'Result': 'exit-code'}, 'unhealthy'),
    ({'ExecMainStartTimestamp': 'now', 'ExecMainStatus': '2', 'Result': 'exit-code'}, 'error')])
def test_status_separates_installed_from_last_probe(host, last, expected):
    service.install('wg1', host.config_path)
    host.last = last
    result = service.status('wg1')
    assert result['state'] == 'installed' and result['last_probe'] == expected
    assert result['timer_enabled'] is True


@pytest.mark.parametrize('problem', ['unit-file', 'dropin-directory', 'resolved-fragment', 'resolved-dropin', 'masked', 'vendor-unit'])
def test_foreign_units_refused_without_any_mutation(host, problem):
    _, paths = service._locations('wg1')
    if problem == 'unit-file':
        paths['service'].write_text('# foreign\n')
    elif problem == 'dropin-directory':
        Path(str(paths['timer']) + '.d').mkdir()
    elif problem == 'resolved-fragment':
        host.overrides = {'FragmentPath': '/run/systemd/transient/foreign.service', 'LoadState': 'loaded'}
    elif problem == 'resolved-dropin':
        host.overrides = {'DropInPaths': '/etc/systemd/system/service.d/foreign.conf'}
    elif problem == 'masked':
        host.overrides = {'UnitFileState': 'masked'}
    else:
        vendor = host.root / 'vendor'
        vendor.mkdir()
        (vendor / paths['timer'].name).write_text('# vendor\n')
        service.SEARCH_DIRS.append(vendor)
    before = supplied_files(host)
    with pytest.raises(service.Rejected, match='Foreign'):
        service.install('wg1', host.config_path)
    assert supplied_files(host) == before and mutations(host) == []
    assert not service.WORK_ROOT.exists()


@pytest.mark.parametrize('problem', ['missing-state', 'wrong-binding', 'token-mode', 'known-hosts-mode', 'symlink-token', 'symlink-parent', 'writable-parent'])
def test_unsafe_config_and_state_rejected_before_install(host, problem):
    path = Path(host.config['state_file'])
    if problem == 'missing-state':
        path.unlink()
    elif problem == 'wrong-binding':
        value = json.loads(path.read_text())
        value['binding'][1] = 2
        private(path, json.dumps(value).encode())
    elif problem == 'token-mode':
        host.token.chmod(0o644)
    elif problem == 'known-hosts-mode':
        host.known.chmod(0o644)
    elif problem == 'symlink-token':
        target = host.settings / 'token.target'
        host.token.rename(target)
        host.token.symlink_to(target)
    elif problem == 'symlink-parent':
        target = host.root / 'settings.target'
        host.settings.rename(target)
        host.settings.symlink_to(target, target_is_directory=True)
    else:
        host.settings.chmod(0o777)
    with pytest.raises((service.Rejected, probe.ProbeFailure, OSError)):
        service.install('wg1', host.config_path)
    assert mutations(host) == [] and not service.WORK_ROOT.exists()


def test_managed_marker_alone_does_not_authorize_overwrite_or_remove(host):
    service.install('wg1', host.config_path)
    _, paths = service._locations('wg1')
    paths['service'].write_text(service.MARK + '\n[Service]\nExecStart=/usr/bin/false\n')
    edited = paths['service'].read_bytes()
    before = len(mutations(host))
    for action in (lambda: service.install('wg1', host.config_path), lambda: service.remove('wg1')):
        with pytest.raises(service.Rejected, match='ManagedFileChanged'):
            action()
    assert len(mutations(host)) == before and paths['service'].read_bytes() == edited


def test_enable_failure_rolls_back_only_owned_artifacts(host):
    before = supplied_files(host)
    host.fail_enable = True
    with pytest.raises(service.Rejected, match='InstallationFailedRolledBack'):
        service.install('wg1', host.config_path)
    work, paths = service._locations('wg1')
    assert not work.exists() and not paths['service'].exists() and not paths['timer'].exists()
    assert not host.enabled and not host.active
    assert supplied_files(host) == before
    assert any(call[0] == 'stop' for call in mutations(host))


def test_busy_installer_lock_refuses_and_does_not_change_files(host):
    before = supplied_files(host)
    with service._lock():
        with pytest.raises(service.Rejected, match='InstallerAlreadyRunning'):
            service.install('wg1', host.config_path)
    assert supplied_files(host) == before and mutations(host) == []


def upgrade_candidate(host):
    service.install('wg1', host.config_path)
    service.SOURCE.write_bytes(service.SOURCE.read_bytes() + b'\n# updated runner fixture\n')
    service.HELPER_SOURCE.write_bytes(service.HELPER_SOURCE.read_bytes() + b'\n# updated transport fixture\n')
    return service._locations('wg1')[1]


def legacy_bundle(paths):
    """An installed pre-helper bundle, including its actual standalone runner."""
    manifest = json.loads(paths['manifest'].read_bytes())
    manifest['schema_version'] = 1
    manifest['hashes'].pop('transport')
    paths['transport'].unlink()
    paths['runner'].write_bytes(b'# trusted legacy standalone observer fixture\n')
    manifest['hashes']['runner'] = hashlib.sha256(paths['runner'].read_bytes()).hexdigest()
    private(paths['manifest'], (json.dumps(manifest, sort_keys=True) + '\n').encode())


def managed_files(paths):
    return {kind: path.read_bytes() if path.exists() else None for kind, path in paths.items()}


def test_runner_upgrade_plan_is_readonly_and_repeats_preserve_operator_files(host, capsys):
    paths = upgrade_candidate(host)
    before = supplied_files(host)
    original = {kind: path.read_bytes() for kind, path in paths.items()}
    calls = list(mutations(host))
    planned = service.upgrade_plan('wg1')
    assert planned['state'] == 'upgrade_available'
    assert planned['installed_sha256'] != planned['candidate_sha256']
    assert mutations(host) == calls and not service._upgrade_pending('wg1')
    assert {kind: path.read_bytes() for kind, path in paths.items()} == original
    result = service.upgrade('wg1')
    assert result['state'] == 'upgraded' and host.enabled and host.active
    assert paths['runner'].read_bytes() == service.SOURCE.read_bytes()
    assert paths['transport'].read_bytes() == service.HELPER_SOURCE.read_bytes()
    assert result['installed_hashes'] == planned['candidate_hashes']
    assert stat.S_IMODE(paths['runner'].stat().st_mode) == 0o700
    assert supplied_files(host) == before
    assert all(paths[kind].read_bytes() == original[kind] for kind in ('service', 'timer'))
    assert not service._upgrade_pending('wg1')
    assert not any(call[0] in ('enable', 'disable', 'daemon-reload') for call in mutations(host)[len(calls):])
    after = list(mutations(host))
    assert service.upgrade('wg1')['state'] == 'up_to_date'
    assert mutations(host) == after
    assert service.main(['upgrade-plan', '--name', 'wg1']) == 0
    assert host.token.read_text() not in capsys.readouterr().out


def test_helper_only_upgrade_is_detected_and_committed(host):
    service.install('wg1', host.config_path)
    _, paths = service._locations('wg1')
    original_runner = paths['runner'].read_bytes()
    original = supplied_files(host)
    service.HELPER_SOURCE.write_bytes(service.HELPER_SOURCE.read_bytes() + b'\n# transport-only fix\n')
    plan = service.upgrade_plan('wg1')
    assert plan['state'] == 'upgrade_available'
    assert plan['installed_sha256'] == plan['candidate_sha256']
    assert plan['installed_hashes']['transport'] != plan['candidate_hashes']['transport']
    assert service.upgrade('wg1')['state'] == 'upgraded'
    assert paths['runner'].read_bytes() == original_runner
    assert paths['transport'].read_bytes() == service.HELPER_SOURCE.read_bytes()
    assert supplied_files(host) == original
    assert service.upgrade('wg1')['state'] == 'up_to_date'


@pytest.mark.parametrize('enabled, active', [(True, True), (True, False), (False, False), (False, True)])
def test_schema1_upgrade_adds_helper_and_preserves_timer_and_registration(host, enabled, active):
    service.install('wg1', host.config_path)
    _, paths = service._locations('wg1')
    legacy_bundle(paths)
    host.enabled, host.active = enabled, active
    original = supplied_files(host)
    units = {kind: paths[kind].read_bytes() for kind in ('service', 'timer')}
    assert service.status('wg1')['state'] == 'installed'
    plan = service.upgrade_plan('wg1')
    assert plan['installed_schema_version'] == 1 and plan['candidate_schema_version'] == 2
    assert set(plan['installed_hashes']) == {'runner'}
    assert not paths['transport'].exists()
    result = service.upgrade('wg1')
    assert result['state'] == 'upgraded' and result['installed_schema_version'] == 2
    assert paths['transport'].read_bytes() == service.HELPER_SOURCE.read_bytes()
    assert paths['transport'].stat().st_mode & 0o777 == 0o700
    assert paths['runner'].read_bytes() == service.SOURCE.read_bytes()
    assert json.loads(paths['manifest'].read_bytes())['schema_version'] == 2
    assert supplied_files(host) == original
    assert {kind: paths[kind].read_bytes() for kind in units} == units
    assert (host.enabled, host.active) == (enabled, active)
    assert service.upgrade('wg1')['state'] == 'up_to_date'
    if enabled and active:
        assert_copied_bundle_runs(service, paths, host.root)
    assert service.remove('wg1')['state'] == 'removed'
    assert not paths['transport'].exists()


@pytest.mark.parametrize('foreign', ['file', 'symlink'])
def test_schema1_upgrade_never_overwrites_unowned_helper(host, foreign):
    service.install('wg1', host.config_path)
    _, paths = service._locations('wg1')
    legacy_bundle(paths)
    if foreign == 'file':
        private(paths['transport'], b'operator helper\n')
    else:
        paths['transport'].symlink_to(service.HELPER_SOURCE)
    before = managed_files(paths)
    calls = list(mutations(host))
    with pytest.raises(service.Rejected, match='UnknownManagedDirectory'):
        service.upgrade('wg1')
    assert managed_files(paths) == before and mutations(host) == calls
    assert not service._upgrade_pending('wg1')


@pytest.mark.parametrize('enabled, active', [(False, False), (True, False), (False, True)])
def test_upgrade_preserves_timer_enablement_and_activity_independently(host, enabled, active):
    upgrade_candidate(host)
    host.enabled, host.active = enabled, active
    start = len(mutations(host))
    result = service.upgrade('wg1')
    assert (host.enabled, host.active) == (enabled, active)
    assert (result['timer_enabled'], result['timer_active']) == (enabled, active)
    calls = mutations(host)[start:]
    assert not any(call[0] in ('enable', 'disable') for call in calls)
    assert any(call[0] == 'start' for call in calls) is active


@pytest.mark.parametrize('problem', ['missing-state', 'different-binding', 'config-changed',
                                     'invalid-source', 'invalid-helper', 'foreign-dropin', 'modified-runner', 'modified-helper'])
def test_upgrade_refuses_changed_identity_and_foreign_files_before_mutation(host, problem):
    paths = upgrade_candidate(host)
    if problem == 'missing-state':
        Path(host.config['state_file']).unlink()
    elif problem == 'different-binding':
        data = json.loads(Path(host.config['state_file']).read_text())
        data['binding'][1] += 1
        private(Path(host.config['state_file']), json.dumps(data).encode())
    elif problem == 'config-changed':
        host.config['https_url'] = 'https://different.example.invalid/health'
        private(host.config_path, json.dumps(host.config).encode())
    elif problem == 'invalid-source':
        service.SOURCE.write_text('def invalid source(\n')
    elif problem == 'invalid-helper':
        service.HELPER_SOURCE.write_text('def invalid source(\n')
    elif problem == 'foreign-dropin':
        Path(str(paths['service']) + '.d').mkdir()
    elif problem == 'modified-runner':
        paths['runner'].write_text('operator change\n')
    else:
        paths['transport'].write_text('operator change\n')
    original = {kind: path.read_bytes() for kind, path in paths.items()}
    calls = list(mutations(host))
    with pytest.raises((service.Rejected, probe.ProbeFailure, OSError)):
        service.upgrade('wg1')
    assert mutations(host) == calls and not service._upgrade_pending('wg1')
    assert {kind: path.read_bytes() for kind, path in paths.items()} == original


@pytest.mark.parametrize('failed_kind', ['transport', 'runner', 'manifest'])
def test_upgrade_write_failure_restores_original_runner_and_manifest(host, monkeypatch, failed_kind):
    paths = upgrade_candidate(host)
    original = {kind: path.read_bytes() for kind, path in paths.items()}
    operator = supplied_files(host)
    replace = service._replace_owned
    failed = False
    def fail_once(path, *args):
        nonlocal failed
        if path == paths[failed_kind] and not failed:
            failed = True
            raise OSError('synthetic write failure')
        return replace(path, *args)
    monkeypatch.setattr(service, '_replace_owned', fail_once)
    with pytest.raises(service.Rejected, match='UpgradeFailedRolledBack'):
        service.upgrade('wg1')
    assert {kind: path.read_bytes() for kind, path in paths.items()} == original
    assert supplied_files(host) == operator and host.enabled and host.active
    assert not service._upgrade_pending('wg1')


@pytest.mark.parametrize('failures', [1, 2])
def test_upgrade_timer_failure_rolls_back_or_retains_recoverable_journal(host, failures):
    paths = upgrade_candidate(host)
    original = paths['runner'].read_bytes(), paths['manifest'].read_bytes()
    host.start_failures = failures
    with pytest.raises(service.Rejected, match='UpgradeFailedRolledBack' if failures == 1 else 'UpgradeRecoveryRequired'):
        service.upgrade('wg1')
    assert (paths['runner'].read_bytes(), paths['manifest'].read_bytes()) == original
    if failures == 2:
        assert service.status('wg1')['state'] == 'upgrade_recovery_required'
        assert service.recover('wg1')['state'] == 'recovered'
    assert host.enabled and host.active and not service._upgrade_pending('wg1')


class PowerLoss(BaseException):
    """Do not run the normal Exception rollback, as with an interrupted process."""


def interrupt_upgrade(host, monkeypatch, point):
    original_create, original_replace, original_systemctl = service._create, service._replace_owned, service._systemctl
    paths = service._locations('wg1')[1]
    def create(path, *args):
        original_create(path, *args)
        if point == 'journal' and path == service._upgrade_path('wg1'):
            raise PowerLoss()
    def replace(path, *args):
        original_replace(path, *args)
        if point in ('transport', 'runner', 'manifest') and path == paths[point]:
            raise PowerLoss()
    def systemctl(args):
        result = original_systemctl(args)
        if ((point == 'timer-stop' and args == ['stop', paths['timer'].name])
                or (point == 'service-stop' and args == ['stop', paths['service'].name])
                or (point == 'timer-start' and args == ['start', paths['timer'].name])):
            raise PowerLoss()
        return result
    with monkeypatch.context() as patch:
        patch.setattr(service, '_create', create)
        patch.setattr(service, '_replace_owned', replace)
        patch.setattr(service, '_systemctl', systemctl)
        with pytest.raises(PowerLoss):
            service.upgrade('wg1')


@pytest.mark.parametrize('point', ['journal', 'timer-stop', 'service-stop', 'transport', 'runner', 'manifest', 'timer-start'])
def test_interrupted_upgrade_recovers_old_runner_without_rewinding_sequence(host, monkeypatch, point):
    paths = upgrade_candidate(host)
    original = {kind: path.read_bytes() for kind, path in paths.items()}
    interrupt_upgrade(host, monkeypatch, point)
    assert service._upgrade_pending('wg1')
    assert stat.S_IMODE(service._upgrade_path('wg1').stat().st_mode) == 0o600
    assert service.status('wg1')['state'] == 'upgrade_recovery_required'
    for operation in (lambda: service.install('wg1', host.config_path), lambda: service.remove('wg1'),
                      lambda: service.upgrade_plan('wg1'), lambda: service.upgrade('wg1')):
        with pytest.raises(service.Rejected, match='UpgradeRecoveryRequired'):
            operation()
    # A run may have committed a new counter immediately before power loss.
    probe.next_sequence(host.config, require_existing=True)
    operator = supplied_files(host)
    assert service.recover('wg1')['state'] == 'recovered'
    assert {kind: path.read_bytes() for kind, path in paths.items()} == original
    assert supplied_files(host) == operator and host.enabled and host.active
    assert not service._upgrade_pending('wg1')
    assert service.recover('wg1')['state'] == 'no_upgrade_pending'


@pytest.mark.parametrize('point', ['journal', 'service-stop', 'transport', 'runner', 'manifest', 'timer-start'])
def test_interrupted_schema1_migration_recovers_original_bundle(host, monkeypatch, point):
    paths = upgrade_candidate(host)
    legacy_bundle(paths)
    original = managed_files(paths)
    interrupt_upgrade(host, monkeypatch, point)
    assert service.status('wg1')['state'] == 'upgrade_recovery_required'
    probe.next_sequence(host.config, require_existing=True)
    operator = supplied_files(host)
    result = service.recover('wg1')
    assert result['installed_schema_version'] == 1
    assert managed_files(paths) == original and not paths['transport'].exists()
    assert supplied_files(host) == operator and host.active and host.enabled
    assert service.status('wg1')['state'] == 'installed'
    assert service.upgrade_plan('wg1')['state'] == 'upgrade_available'


@pytest.mark.parametrize('old_schema', [1, 2])
def test_foreign_helper_during_recovery_is_never_overwritten_or_deleted(host, monkeypatch, old_schema):
    paths = upgrade_candidate(host)
    if old_schema == 1:
        legacy_bundle(paths)
    interrupt_upgrade(host, monkeypatch, 'transport')
    private(paths['transport'], b'operator replacement after interruption\n')
    before = managed_files(paths)
    calls = list(mutations(host))
    with pytest.raises(service.Rejected, match='UpgradeRecoveryRequired'):
        service.recover('wg1')
    assert managed_files(paths) == before and mutations(host) == calls
    assert service._upgrade_pending('wg1')


@pytest.mark.parametrize('old_schema', [1, 2])
def test_recovery_can_itself_resume_after_bundle_rollback_interruption(host, monkeypatch, old_schema):
    paths = upgrade_candidate(host)
    if old_schema == 1:
        legacy_bundle(paths)
    original = managed_files(paths)
    interrupt_upgrade(host, monkeypatch, 'manifest')
    original_replace, original_fsync = service._replace_owned, service._fsync_directory
    def replace(path, *args):
        original_replace(path, *args)
        if old_schema == 2 and path == paths['runner']:
            raise PowerLoss()
    def sync(path):
        original_fsync(path)
        if old_schema == 1 and path == paths['manifest'].parent and not paths['transport'].exists():
            raise PowerLoss()
    with monkeypatch.context() as patch:
        patch.setattr(service, '_replace_owned', replace)
        patch.setattr(service, '_fsync_directory', sync)
        with pytest.raises(PowerLoss):
            service.recover('wg1')
    assert service.status('wg1')['state'] == 'upgrade_recovery_required'
    probe.next_sequence(host.config, require_existing=True)
    operator = supplied_files(host)
    assert service.recover('wg1')['state'] == 'recovered'
    assert managed_files(paths) == original and supplied_files(host) == operator
    assert host.enabled and host.active


def test_pending_single_runner_journal_from_previous_installer_remains_recoverable(host):
    service.install('wg1', host.config_path)
    _, paths = service._locations('wg1')
    legacy_bundle(paths)
    original = managed_files(paths)
    _, record, _, _ = service._upgrade_prepare('wg1')
    legacy_candidate = b'# updated legacy standalone observer fixture\n'
    record['schema_version'] = 1
    record['old_runner'] = record.pop('old_payloads')['runner']
    record.pop('candidate_hashes')
    record['candidate_sha256'] = hashlib.sha256(legacy_candidate).hexdigest()
    service._create(service._upgrade_path('wg1'), (json.dumps(record, sort_keys=True) + '\n').encode(), 0o600)
    service._replace_owned(paths['runner'], paths['runner'].read_bytes(), legacy_candidate, 0o700)
    host.active = False
    operator = supplied_files(host)
    assert service.status('wg1')['state'] == 'upgrade_recovery_required'
    assert service.recover('wg1')['installed_schema_version'] == 1
    assert managed_files(paths) == original and supplied_files(host) == operator
    assert host.enabled and host.active and not service._upgrade_pending('wg1')


@pytest.mark.parametrize('problem', ['runner', 'transport', 'unit', 'token', 'configuration', 'sequence-missing',
                                     'sequence-rewound', 'timer-enablement', 'dropin', 'journal-symlink'])
def test_recovery_refuses_unexpected_changes_without_overwriting_them(host, monkeypatch, problem):
    probe.next_sequence(host.config)
    paths = upgrade_candidate(host)
    interrupt_upgrade(host, monkeypatch, 'runner')
    if problem == 'runner':
        paths['runner'].write_text('third party runner\n')
    elif problem == 'transport':
        paths['transport'].write_text('third party helper\n')
    elif problem == 'unit':
        paths['service'].write_text('third party service\n')
    elif problem == 'token':
        private(host.token, b'replacement-token-' + b'z' * 32)
    elif problem == 'configuration':
        host.config['https_url'] = 'https://changed.example.invalid/health'
        private(host.config_path, json.dumps(host.config).encode())
    elif problem == 'sequence-missing':
        Path(host.config['state_file']).unlink()
    elif problem == 'sequence-rewound':
        data = json.loads(Path(host.config['state_file']).read_text())
        data['sequence'] = 1
        private(Path(host.config['state_file']), json.dumps(data).encode())
    elif problem == 'timer-enablement':
        host.enabled = False
    elif problem == 'dropin':
        Path(str(paths['timer']) + '.d').mkdir()
    else:
        target = host.root / 'foreign-journal'
        service._upgrade_path('wg1').rename(target)
        service._upgrade_path('wg1').symlink_to(target)
    files = {path: path.read_bytes() for path in (*paths.values(), host.token, host.config_path)}
    calls = list(mutations(host))
    with pytest.raises(service.Rejected, match='UpgradeRecoveryRequired'):
        service.recover('wg1')
    assert mutations(host) == calls and service._upgrade_pending('wg1')
    assert {path: path.read_bytes() for path in files} == files


def test_running_manual_probe_blocks_upgrade_and_keeps_recovery_journal(host):
    paths = upgrade_candidate(host)
    old = paths['runner'].read_bytes()
    with service._sequence_lock(host.config):
        with pytest.raises(service.Rejected, match='UpgradeRecoveryRequired'):
            service.upgrade('wg1')
    assert paths['runner'].read_bytes() == old
    assert service.recover('wg1')['state'] == 'recovered'


def test_upgrade_uses_same_global_installer_lock(host):
    upgrade_candidate(host)
    calls = list(mutations(host))
    with service._lock():
        with pytest.raises(service.Rejected, match='InstallerAlreadyRunning'):
            service.upgrade('wg1')
    assert mutations(host) == calls and not service._upgrade_pending('wg1')


def test_journal_creation_failure_never_stops_or_replaces_installed_probe(host, monkeypatch):
    paths = upgrade_candidate(host)
    original = {kind: path.read_bytes() for kind, path in paths.items()}
    calls = list(mutations(host))
    create = service._create
    def unavailable(path, *args):
        if path == service._upgrade_path('wg1'):
            raise OSError('synthetic full filesystem')
        return create(path, *args)
    monkeypatch.setattr(service, '_create', unavailable)
    with pytest.raises(OSError):
        service.upgrade('wg1')
    assert mutations(host) == calls and not service._upgrade_pending('wg1')
    assert {kind: path.read_bytes() for kind, path in paths.items()} == original


@pytest.mark.parametrize('interruption', [PowerLoss, OSError])
def test_interruption_after_journal_unlink_leaves_a_consistent_committed_pair(host, monkeypatch, interruption):
    paths = upgrade_candidate(host)
    candidate = service.SOURCE.read_bytes()
    fsync = service._fsync_directory
    reached_journal = False
    def lose_power_after_commit(path):
        nonlocal reached_journal
        fsync(path)
        reached_journal = reached_journal or service._upgrade_pending('wg1')
        if reached_journal and path == service.WORK_ROOT and not service._upgrade_pending('wg1'):
            raise interruption()
    with monkeypatch.context() as patch:
        patch.setattr(service, '_fsync_directory', lose_power_after_commit)
        if interruption is PowerLoss:
            with pytest.raises(PowerLoss):
                service.upgrade('wg1')
        else:
            with pytest.raises(service.Rejected, match='UpgradeCommitUnconfirmed'):
                service.upgrade('wg1')
    assert paths['runner'].read_bytes() == candidate
    assert service.status('wg1')['state'] == 'installed'
    assert service.recover('wg1')['state'] == 'no_upgrade_pending'
    assert service.upgrade('wg1')['state'] == 'up_to_date'
    assert host.active and host.enabled


def test_nonzero_process_after_stop_prevents_runner_replacement(host):
    paths = upgrade_candidate(host)
    original = paths['runner'].read_bytes()
    host.overrides['MainPID'] = '17'
    with pytest.raises(service.Rejected, match='UpgradeRecoveryRequired'):
        service.upgrade('wg1')
    assert paths['runner'].read_bytes() == original and service._upgrade_pending('wg1')
    host.overrides.clear()
    assert service.recover('wg1')['state'] == 'recovered'


def upgrade_staging():
    spec = importlib.util.spec_from_file_location('upgrade_staging_test', Path(__file__).with_name('wg_fleet_probe_upgrade_staging.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_upgrade_staging_fixture_passes_real_install_preflight_without_systemd_mutation(host, monkeypatch):
    staging = upgrade_staging()
    root = host.root / 'upgrade-stage'
    root.mkdir(mode=0o700)
    class PreflightComplete(Exception):
        pass
    def preflight(name, config):
        result, _, _ = service.plan(name, config)
        assert result['state'] == 'planned'
        raise PreflightComplete()
    with monkeypatch.context() as patch:
        # exercise changes these production-source locations for its disposable
        # fixture. Keep those assignments isolated from other tests.
        for attribute in ('SOURCE', 'HELPER_SOURCE', 'WORK_ROOT'):
            patch.setattr(service, attribute, getattr(service, attribute))
        patch.setattr(service, 'install', preflight)
        with pytest.raises(PreflightComplete):
            staging.exercise(service, root, 'upgrade-fixture')
        assert not service.WORK_ROOT.exists()
    assert mutations(host) == []
    assert json.loads((root / 'sequence' / 'counter.json').read_bytes())['sequence'] == 10


def test_upgrade_staging_errors_reveal_only_known_codes_and_exception_type():
    staging = upgrade_staging()
    failure = staging.failure_report(probe.ProbeFailure('DedicatedNamespaceRequired'), service)
    assert failure == {'state': 'failed', 'error': 'DedicatedNamespaceRequired', 'error_type': 'ProbeFailure'}
    assert staging.failure_report(service.Rejected('SystemdCommandFailed'), service)['error'] == 'SystemdCommandFailed'
    secret = 'synthetic-secret-that-must-not-appear'
    for error in (RuntimeError(secret), ValueError(secret), service.Rejected(secret), probe.ProbeFailure(secret),
                  OSError(13, secret, '/' + secret)):
        reported = staging.failure_report(error, service)
        assert secret not in json.dumps(reported)
        assert reported['error_type'] == type(error).__name__
    assert staging.failure_report(OSError(13, secret), service)['errno'] == 13


@pytest.mark.parametrize('prefix', ['', '/shop', '/private/shop-vpn_2'])
def test_report_and_assignment_keep_canonical_deployment_prefix(host, monkeypatch, prefix):
    config = deepcopy(host.config)
    config['report_url'] = 'https://shop.example.invalid:8443' + prefix + probe.REPORT_SUFFIX
    calls = []

    class Response:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def read(self, maximum): return b'{}'

    class Opener:
        def open(self, request, timeout):
            calls.append(request)
            return Response()

    monkeypatch.setattr(probe.urllib.request, 'build_opener', lambda *args: Opener())
    probe._authorized_request(config)
    probe._authorized_request(config, report={'sequence': 2})
    assert calls[0].full_url == config['report_url'].removesuffix('/report') + '/assignment'
    assert calls[0].method == 'GET'
    assert calls[1].full_url == config['report_url'] and calls[1].method == 'POST'
    assert all(call.get_header('Authorization') == 'Bearer ' + host.token.read_text() for call in calls)


@pytest.mark.parametrize('path', ['/shop//api/admin/wg-fleet/probes/report',
    '/../api/admin/wg-fleet/probes/report', '/%2e%2e/api/admin/wg-fleet/probes/report',
    '/shop%2fapi/admin/wg-fleet/probes/report', '/shop/api/admin/wg-fleet/probes/report/',
    '/shop/api/admin/wg-fleet/probes/report?token=secret', '/shop/api/admin/wg-fleet/probes/report#fragment',
    '/shop/api/admin/wg-fleet/probes/assignment', '/shop\\evil/api/admin/wg-fleet/probes/report'])
def test_ambiguous_or_nonreport_paths_stay_forbidden(path):
    with pytest.raises(probe.ProbeFailure):
        probe._safe_url('https://shop.example.invalid' + path, report=True)


def test_periodic_sequence_never_restarts_when_lost_or_reenrolled(host):
    config = host.config
    state = Path(config['state_file'])
    original = state.read_bytes()
    changed = {**config, 'generation': 2}
    with pytest.raises(probe.ProbeFailure, match='SequenceStateRequired'):
        probe.next_sequence(changed, require_existing=True)
    assert state.read_bytes() == original
    state.unlink()
    with pytest.raises(probe.ProbeFailure, match='SequenceStateRequired'):
        probe.next_sequence(config, require_existing=True)
    assert not state.exists()


def test_periodic_main_retains_counter_after_report_failure_and_rebase(host, monkeypatch, capsys):
    config = host.config
    monkeypatch.setattr(probe.sys, 'argv', ['probe', '--config', str(host.config_path), '--require-state'])
    monkeypatch.setattr(probe, 'refresh_assignment', lambda config: config.update(server_version=2))
    monkeypatch.setattr(probe, 'collect', lambda config, sequence: {'sequence': sequence, 'failure_code': None})
    calls, syncs = [], []
    original_fsync = os.fsync

    def fsync(descriptor):
        syncs.append(stat.S_ISDIR(os.fstat(descriptor).st_mode))
        original_fsync(descriptor)

    def submit(config, report):
        calls.append(report['sequence'])
        assert syncs[-1] is True  # Renamed counter durable before a report can be accepted.
        if len(calls) == 1:
            raise probe.ProbeFailure('ProbeReportRejected')

    monkeypatch.setattr(probe.os, 'fsync', fsync)
    monkeypatch.setattr(probe, 'submit', submit)
    assert probe.main() == 2
    assert probe.main() == 0
    assert calls == [2, 3]
    assert json.loads(Path(config['state_file']).read_text())['sequence'] == 3
    output = capsys.readouterr()
    assert host.token.read_text() not in output.out + output.err


def test_root_and_unit_argument_guards(host, monkeypatch):
    with pytest.raises(service.Rejected, match='InvalidInstanceName'):
        service.plan('wg1\nExecStart=bad', host.config_path)
    with pytest.raises(service.Rejected, match='IntervalMustBe'):
        service.plan('wg1', host.config_path, 180)


def test_wrong_token_owner_refused_before_install(host, monkeypatch):
    original = Path.lstat

    def metadata(path, *args, **kwargs):
        value = original(path, *args, **kwargs)
        if path == host.token:
            fields = list(value)
            fields[4] = os.geteuid() + 10
            return os.stat_result(fields)
        return value

    monkeypatch.setattr(Path, 'lstat', metadata)
    with pytest.raises(service.Rejected, match='UnsafeFile'):
        service.install('wg1', host.config_path)
    assert mutations(host) == [] and not service.WORK_ROOT.exists()


def test_install_requires_root_before_reading_configuration(monkeypatch):
    monkeypatch.setattr(service.os, 'geteuid', lambda: 12345)
    with pytest.raises(service.Rejected, match='RootRequired'):
        service.install('wg1', '/missing/config.json')


def test_revoked_assignment_keeps_counter_and_does_not_collect(host, monkeypatch, capsys):
    before = Path(host.config['state_file']).read_bytes()
    monkeypatch.setattr(probe.sys, 'argv', ['probe', '--config', str(host.config_path), '--require-state'])

    def revoked(config):
        raise probe.ProbeFailure('ProbeReportRejected')

    called = []
    monkeypatch.setattr(probe, 'refresh_assignment', revoked)
    monkeypatch.setattr(probe, 'collect', lambda *args: called.append('collect'))
    monkeypatch.setattr(probe, 'submit', lambda *args: called.append('submit'))
    assert probe.main() == 2
    assert called == [] and Path(host.config['state_file']).read_bytes() == before
    assert 'ProbeReportRejected' in capsys.readouterr().err
