"""Staging diagnostics reveal the failing operation without leaking key material."""
import importlib.util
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
    monkeypatch.setattr(stage, 'run', lambda label, arguments: calls.append((label, arguments)))
    stage.configure_identity('pushok-probe-fixture', Path('/run/disposable.key'), 'synthetic-public-key')
    assert [item[0] for item in calls] == [
        'Set disposable private key', 'Set disposable public peer', 'Set disposable IPv6 endpoint']
    assert calls[0][1][-2:] == ['private-key', '/run/disposable.key']
    assert calls[1][1][-4:] == ['peer', 'synthetic-public-key', 'allowed-ips', '192.0.2.1/32']
    assert calls[2][1][-4:] == ['peer', 'synthetic-public-key', 'endpoint', '[2606:4700:4700::1111]:51820']
    assert not any('route' in args or 'sysctl' in args or 'persistent-keepalive' in args for _, args in calls)
