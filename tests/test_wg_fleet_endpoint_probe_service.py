"""Endpoint timer installation is independent from v1 and preserves identity."""
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from test_wg_fleet_endpoint_probe_runner import config, private
from test_wg_fleet_probe_service import (assert_copied_bundle_runs, assert_legacy_manifest_can_be_removed,
                                        legacy_bundle, managed_files)


SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
import wg_fleet_probe_service as legacy
import wg_fleet_endpoint_probe_service as wrapper


@pytest.fixture
def host(tmp_path, monkeypatch):
    service = wrapper.implementation()
    settings, state, units = [tmp_path / name for name in ('settings', 'state', 'units')]
    for folder in (settings, state, units):
        folder.mkdir(mode=0o700)
    token = private(settings / 'token', b'endpoint-observer-token-' + b'a' * 32)
    data = config(tmp_path)
    data.update(token_file=str(token), state_file=str(state / 'sequence.json'))
    config_path = private(settings / 'config.json', json.dumps(data).encode())
    source = private(tmp_path / 'source.py', (SCRIPTS / 'wg_fleet_endpoint_probe.py').read_bytes())
    helper = private(tmp_path / 'transport.py', (SCRIPTS / 'wg_fleet_probe_transport.py').read_bytes())
    service.probe.next_sequence(data)
    monkeypatch.setattr(service, 'UNIT_DIR', units)
    monkeypatch.setattr(service, 'SEARCH_DIRS', [units])
    monkeypatch.setattr(service, 'WORK_ROOT', tmp_path / 'endpoint-managed')
    monkeypatch.setattr(service, 'PRIVATE_TMP_ROOTS', (tmp_path / 'hidden',))
    monkeypatch.setattr(service, 'SOURCE', source)
    monkeypatch.setattr(service, 'HELPER_SOURCE', helper)
    monkeypatch.setattr(service, '_root', lambda: None)
    h = SimpleNamespace(service=service, config=data, config_path=config_path, token=token,
                        units=units, calls=[], enabled=False, active=False)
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
            return '\n'.join(key + '=' + value for key, value in info.items())
        if args[0] == 'enable':
            h.enabled = h.active = True
        elif args[0] == 'disable':
            h.enabled = h.active = False
        elif args[0] == 'start':
            assert args[1].endswith('.timer')
            h.active = True
        elif args[0] == 'stop':
            if args[1].endswith('.timer'):
                h.active = False
        else:
            assert args[0] == 'daemon-reload'
        return ''
    monkeypatch.setattr(service, '_systemctl', systemctl)
    return h


def operator_files(host):
    return {path: path.read_bytes() for path in (host.config_path, host.token, Path(host.config['state_file']))}


def test_private_implementation_does_not_mutate_imported_v1_service():
    before = legacy.WORK_ROOT, legacy.SOURCE, legacy.MARK, legacy.probe
    endpoint = wrapper.implementation()
    assert (legacy.WORK_ROOT, legacy.SOURCE, legacy.MARK, legacy.probe) == before
    assert endpoint.WORK_ROOT != legacy.WORK_ROOT
    assert endpoint._locations('same')[1]['service'] != legacy._locations('same')[1]['service']
    assert endpoint.probe is not legacy.probe


def test_install_repeat_and_remove_keep_v1_units_and_operator_state(host):
    service = host.service
    legacy_unit = host.units / 'pushok-wg-probe-wg1.service'
    private(legacy_unit, b'operator-owned legacy observer\n')
    old = operator_files(host)
    assert service.plan('wg1', host.config_path)[0]['state'] == 'planned'
    assert not service.WORK_ROOT.exists()
    assert all(call[0] == 'show' for call in host.calls)
    assert service.install('wg1', host.config_path)['health'] == 'not_verified_by_installer'
    work, paths = service._locations('wg1')
    assert paths['service'].name == 'pushok-wg-endpoint-probe-wg1.service'
    assert paths['runner'].read_bytes() == service.SOURCE.read_bytes()
    assert paths['transport'].read_bytes() == service.HELPER_SOURCE.read_bytes()
    assert_copied_bundle_runs(service, paths, host.config_path.parent)
    text = paths['service'].read_text()
    assert '--require-state' in text and 'ProtectSystem=strict' in text
    assert 'PrivateNetwork' not in text and host.token.read_text() not in text
    mutations = [call for call in host.calls if call[0] != 'show']
    assert service.install('wg1', host.config_path)['state'] == 'already_installed'
    assert [call for call in host.calls if call[0] != 'show'] == mutations
    assert service.remove('wg1')['configuration_and_sequence'] == 'preserved'
    assert not work.exists() and not paths['service'].exists()
    assert operator_files(host) == old
    assert legacy_unit.read_bytes() == b'operator-owned legacy observer\n'


def test_endpoint_single_file_manifest_can_be_retired_without_changing_identity(host):
    before = operator_files(host)
    assert_legacy_manifest_can_be_removed(host.service, host.config_path)
    assert operator_files(host) == before


def test_changed_binding_or_missing_sequence_cannot_install_or_reset(host):
    service = host.service
    counter = Path(host.config['state_file'])
    before = counter.read_bytes()
    host.config['generation'] += 1
    private(host.config_path, json.dumps(host.config).encode())
    with pytest.raises(service.Rejected, match='InitializeSequenceWithNoSubmitFirst'):
        service.install('wg1', host.config_path)
    assert counter.read_bytes() == before
    assert not service.WORK_ROOT.exists()
    counter.unlink()
    with pytest.raises((OSError, service.Rejected, service.probe.ProbeFailure)):
        service.install('wg1', host.config_path)
    assert not counter.exists()


def test_foreign_endpoint_service_and_modified_runner_fail_closed(host):
    service = host.service
    _, paths = service._locations('wg1')
    private(paths['service'], b'foreign service\n')
    with pytest.raises(service.Rejected):
        service.install('wg1', host.config_path)
    assert paths['service'].read_bytes() == b'foreign service\n'
    paths['service'].unlink()
    service.install('wg1', host.config_path)
    paths['runner'].write_text('changed runner\n')
    before = operator_files(host)
    with pytest.raises(service.Rejected):
        service.remove('wg1')
    assert operator_files(host) == before and paths['service'].exists()


@pytest.mark.parametrize('old_schema', [1, 2])
def test_endpoint_runner_upgrade_preserves_v1_and_registration(host, old_schema):
    service = host.service
    legacy_unit = host.units / 'pushok-wg-probe-wg1.service'
    private(legacy_unit, b'legacy observer must remain unchanged\n')
    service.install('wg1', host.config_path)
    _, paths = service._locations('wg1')
    if old_schema == 1:
        legacy_bundle(paths)
    original_units = {kind: paths[kind].read_bytes() for kind in ('service', 'timer')}
    operator = operator_files(host)
    source = service.SOURCE.read_bytes() + b'\n# endpoint update fixture\n'
    private(service.SOURCE, source)
    private(service.HELPER_SOURCE, service.HELPER_SOURCE.read_bytes() + b'\n# endpoint transport update fixture\n')
    calls = [call for call in host.calls if call[0] != 'show']
    assert service.upgrade_plan('wg1')['state'] == 'upgrade_available'
    assert [call for call in host.calls if call[0] != 'show'] == calls
    assert service.upgrade('wg1')['state'] == 'upgraded'
    assert paths['runner'].read_bytes() == source
    assert paths['transport'].read_bytes() == service.HELPER_SOURCE.read_bytes()
    assert {kind: paths[kind].read_bytes() for kind in original_units} == original_units
    assert operator_files(host) == operator
    assert legacy_unit.read_bytes() == b'legacy observer must remain unchanged\n'
    assert service.upgrade('wg1')['state'] == 'up_to_date'
    if old_schema == 1:
        assert_copied_bundle_runs(service, paths, host.units)
    assert host.enabled and host.active


@pytest.mark.parametrize('old_schema', [1, 2])
@pytest.mark.parametrize('interrupted_kind', ['transport', 'runner'])
def test_endpoint_interrupted_upgrade_recovers_without_endpoint_sequence_reset(host, monkeypatch,
                                                                               old_schema, interrupted_kind):
    service = host.service
    service.install('wg1', host.config_path)
    _, paths = service._locations('wg1')
    if old_schema == 1:
        legacy_bundle(paths)
    original = managed_files(paths)
    private(service.SOURCE, service.SOURCE.read_bytes() + b'\n# endpoint update fixture\n')
    private(service.HELPER_SOURCE, service.HELPER_SOURCE.read_bytes() + b'\n# endpoint transport update fixture\n')
    replace = service._replace_owned
    class Interrupted(BaseException):
        pass
    def interrupt(path, *args):
        replace(path, *args)
        if path == paths[interrupted_kind]:
            raise Interrupted()
    with monkeypatch.context() as patch:
        patch.setattr(service, '_replace_owned', interrupt)
        with pytest.raises(Interrupted):
            service.upgrade('wg1')
    assert service.status('wg1')['state'] == 'upgrade_recovery_required'
    service.probe.next_sequence(host.config, require_existing=True)
    operator = operator_files(host)
    assert service.recover('wg1')['state'] == 'recovered'
    assert managed_files(paths) == original
    assert operator_files(host) == operator
    assert host.enabled and host.active


def test_endpoint_upgrade_rejects_changed_registration_without_mutation(host):
    service = host.service
    service.install('wg1', host.config_path)
    private(service.SOURCE, service.SOURCE.read_bytes() + b'\n# endpoint update fixture\n')
    host.config['endpoint_version'] += 1
    private(host.config_path, json.dumps(host.config).encode())
    before = operator_files(host)
    calls = [call for call in host.calls if call[0] != 'show']
    with pytest.raises(service.Rejected, match='InitializeSequenceWithNoSubmitFirst'):
        service.upgrade('wg1')
    assert operator_files(host) == before
    assert [call for call in host.calls if call[0] != 'show'] == calls
    assert not service._upgrade_pending('wg1')
