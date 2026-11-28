"""Staging diagnostics reveal the failing operation without leaking key material."""
import importlib.util
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest


SOURCE = Path(__file__).with_name('wg_fleet_endpoint_probe_service_staging.py')
spec = importlib.util.spec_from_file_location('endpoint_probe_staging_test', SOURCE)
stage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)


@pytest.mark.parametrize('stderr,code', [
    ('Key is not the correct length or format: SECRET', 'invalid_key_format'),
    ('Address family for hostname not supported: PRIVATE-ENDPOINT', 'endpoint_family_unavailable'),
    ('Unable to modify interface: Operation not permitted', 'permission_denied'),
    ('/sensitive/path: No such file or directory', 'file_unavailable'),
    ('Unexpected SECRET information', 'command_failed'),
])
def test_only_allowlisted_category_reaches_failure_output(monkeypatch, stderr, code):
    monkeypatch.setattr(stage.subprocess, 'run', lambda *args, **kwargs:
                        SimpleNamespace(returncode=1, stdout='SECRET', stderr=stderr))
    with pytest.raises(RuntimeError) as error:
        stage.run('Synthetic operation', ['secret-bearing-command'])
    assert str(error.value) == 'Synthetic operation: exit 1 (' + code + ')'


def test_configuration_failures_identify_exact_stage_without_adding_network_routes(monkeypatch):
    calls = []
    @contextmanager
    def fixture(private_key):
        assert private_key == 'synthetic-private-key'
        yield Path('/etc/wireguard/owned-fixture/disposable.key')
    monkeypatch.setattr(stage, 'disposable_private_key', fixture)
    monkeypatch.setattr(stage, 'run', lambda label, arguments: calls.append((label, arguments)))
    stage.configure_identity('pushok-probe-fixture', 'synthetic-private-key', 'synthetic-public-key')
    assert [item[0] for item in calls] == [
        'Set disposable private key', 'Set disposable public peer', 'Set disposable IPv6 endpoint']
    assert calls[0][1][-2:] == ['private-key', '/etc/wireguard/owned-fixture/disposable.key']
    assert calls[1][1][-4:] == ['peer', 'synthetic-public-key', 'allowed-ips', '192.0.2.1/32']
    assert calls[2][1][-4:] == ['peer', 'synthetic-public-key', 'endpoint', '[2606:4700:4700::1111]:51820']
    assert not any('route' in args or 'sysctl' in args or 'persistent-keepalive' in args for _, args in calls)


@pytest.mark.parametrize('fail', [False, True])
def test_private_key_cleanup_preserves_existing_wireguard_files(tmp_path, fail):
    directory = tmp_path / 'wireguard'
    directory.mkdir(mode=0o755)
    existing = directory / 'existing.conf'
    existing.write_text('must remain untouched')
    original_mode = directory.stat().st_mode
    try:
        with stage.disposable_private_key('synthetic-private-key', directory) as key_file:
            assert key_file.parent.parent == directory
            assert key_file.parent.name.startswith('pushok-endpoint-stage-')
            assert key_file.parent.stat().st_mode & 0o777 == 0o700
            assert key_file.stat().st_mode & 0o777 == 0o600
            assert key_file.read_text() == 'synthetic-private-key\n'
            if fail:
                raise RuntimeError('synthetic setup failure')
    except RuntimeError as error:
        assert fail and str(error) == 'synthetic setup failure'
    assert not key_file.parent.exists()
    assert list(directory.iterdir()) == [existing]
    assert existing.read_text() == 'must remain untouched'
    assert directory.stat().st_mode == original_mode


def test_missing_wireguard_directory_is_private_and_removed(tmp_path):
    directory = tmp_path / 'wireguard'
    with stage.disposable_private_key('synthetic-private-key', directory):
        assert directory.stat().st_mode & 0o777 == 0o700
    assert not directory.exists()


def test_rejects_symlinked_wireguard_directory_without_writing(tmp_path):
    target = tmp_path / 'target'
    target.mkdir()
    directory = tmp_path / 'wireguard'
    directory.symlink_to(target, target_is_directory=True)
    with pytest.raises(RuntimeError, match='Unsafe WireGuard fixture directory'):
        with stage.disposable_private_key('synthetic-private-key', directory):
            pytest.fail('Symlinked directory accepted')
    assert not list(target.iterdir())
