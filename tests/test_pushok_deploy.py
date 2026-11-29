"""Pushok Deploy contract tests: no actual SSH, Docker, apt or VPS writes."""
import importlib.util
from pathlib import Path
import shlex
from types import SimpleNamespace

import pytest

spec = importlib.util.spec_from_file_location(
    'pushok_deploy', Path(__file__).resolve().parents[1] / 'scripts/pushok_deploy.py')
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)

IMAGE = 'ghcr.io/wgdashboard/wgdashboard@sha256:' + 'a' * 64
IP = '8.8.8.8'  # synthetic fixture; no traffic is sent
TARGET = {'ip': IP, 'image': IMAGE}


@pytest.mark.parametrize('address', ['127.0.0.1', '10.0.0.1', '192.0.2.1',
                                     '224.0.0.1', '::1', '8.8.8.8;id'])
def test_rejects_nonpublic_or_invalid_ipv4(address):
    with pytest.raises(deploy.DeployError, match='PublicIPv4Required'):
        deploy.target(address, IMAGE)


@pytest.mark.parametrize('image', ['ghcr.io/wgdashboard/wgdashboard:latest',
                                  'evil.example/wgdashboard@sha256:' + 'a' * 64,
                                  IMAGE + ';id', IMAGE[:-1]])
def test_only_official_digest_is_allowed(image):
    with pytest.raises(deploy.DeployError, match='OfficialImageDigestRequired'):
        deploy.target(IP, image)


def test_target_and_ssh_pinning():
    assert deploy.target(IP, IMAGE) == TARGET
    argv = deploy.ssh_args(TARGET, 'install', '/secure/key', '/secure/known_hosts', IP)
    assert argv[-2] == 'root@' + IP
    assert 'StrictHostKeyChecking=yes' in argv
    assert 'UserKnownHostsFile=/secure/known_hosts' in argv
    assert 'GlobalKnownHostsFile=/dev/null' in argv
    assert 'BatchMode=yes' in argv
    assert 'ForwardAgent=no' in argv
    assert shlex.split(argv[-1]) == ['python3', '-', 'install', '--on-vps',
                                     '--ip', IP, '--image', IMAGE, '--confirm-ip', IP]


def test_wrong_confirmation_stops_before_host_or_ssh(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail('must not perform host or SSH work')
    monkeypatch.setattr(deploy, 'check_host', forbidden)
    monkeypatch.setattr(deploy.subprocess, 'run', forbidden)
    with pytest.raises(deploy.DeployError, match='ExplicitTargetConfirmationRequired'):
        deploy.install(TARGET, '9.9.9.9')
    assert deploy.main(['install', '--ip', IP, '--image', IMAGE]) == 1


def test_docker_is_local_even_with_hostile_environment(monkeypatch):
    monkeypatch.setenv('DOCKER_HOST', 'tcp://example.invalid:2375')
    monkeypatch.setenv('DOCKER_CONTEXT', 'other')
    calls = []
    def fake(argv, **kwargs):
        calls.append((argv, kwargs))
        return SimpleNamespace(stdout=b'ok\n')
    monkeypatch.setattr(deploy.subprocess, 'run', fake)
    assert deploy.command(['docker', 'ps', '-aq'], capture=True) == 'ok'
    argv, kwargs = calls[0]
    assert argv == ['docker', '--host', 'unix:///var/run/docker.sock', 'ps', '-aq']
    assert 'DOCKER_HOST' not in kwargs['env']
    assert 'DOCKER_CONTEXT' not in kwargs['env']
    assert kwargs['check'] is True


def test_docker_run_only_exposes_udp_and_local_dashboard():
    argv = deploy.run_args({**TARGET, 'owner': 'owner-id'})
    assert argv[-1] == IMAGE
    assert '--privileged' not in argv
    assert '--network=host' not in argv
    assert '127.0.0.1:10086:10086/tcp' in argv
    assert IP + ':51820:51820/udp' in argv
    assert 'net.ipv4.ip_forward=1' in argv
    assert '--env-file' in argv
    assert all('password=' not in arg for arg in argv)


def test_wireguard_configuration_is_stable_and_has_nat():
    key = 'A' * 43 + '='
    config = deploy.config_text(key)
    assert 'PrivateKey = ' + key + '\n' in config
    assert 'ListenPort = 51820' in config
    assert 'MTU = 1420' in config
    assert 'iptables -t nat -A POSTROUTING -s 10.66.0.0/24' in config
    assert 'iptables -t nat -D POSTROUTING -s 10.66.0.0/24' in config
    with pytest.raises(deploy.DeployError, match='InvalidGeneratedWireGuardKey'):
        deploy.config_text('invalid\nPostUp = arbitrary')


@pytest.fixture
def clean_host(monkeypatch, tmp_path):
    monkeypatch.setattr(deploy, 'ROOT', tmp_path / 'deploy')
    monkeypatch.setattr(deploy, 'Path', lambda p: tmp_path / str(p).lstrip('/'))
    monkeypatch.setattr(deploy.shutil, 'which', lambda _: '/usr/bin/docker')
    answers = {'ip': '[]', 'ss': '', 'docker': ''}
    monkeypatch.setattr(deploy, 'command', lambda argv, **kw: answers[argv[0]])
    return answers


def test_clean_preflight_accepts_empty_synthetic_host(clean_host):
    deploy.check_clean()


@pytest.mark.parametrize('key, value, error', [
    ('docker', 'existing-id', 'ExistingDockerContainers'),
    ('ip', '[{"ifname":"wg0"}]', 'ExistingWireGuardInterface'),
    ('ss', 'tcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:*', 'ExistingServicePort'),
    ('ss', 'udp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*', 'ExistingServicePort'),
])
def test_preflight_refuses_existing_services(clean_host, key, value, error):
    clean_host[key] = value
    with pytest.raises(deploy.DeployError, match=error):
        deploy.check_clean()


def test_preflight_refuses_interrupted_state(clean_host):
    deploy.ROOT.mkdir()
    with pytest.raises(deploy.DeployError, match='ExistingOrInterruptedDeploy'):
        deploy.check_clean()


def test_preflight_refuses_existing_wireguard_files(clean_host, tmp_path):
    old = tmp_path / 'etc/wireguard'
    old.mkdir(parents=True)
    (old / 'wg0.conf').write_text('existing')
    with pytest.raises(deploy.DeployError, match='ExistingWireGuardConfiguration'):
        deploy.check_clean()


def test_status_does_not_report_data_plane_or_registration(monkeypatch):
    monkeypatch.setattr(deploy, 'check_host', lambda _: None)
    monkeypatch.setattr(deploy, 'read_state', lambda: {**TARGET, 'state': 'local_ready'})
    monkeypatch.setattr(deploy, 'verify', lambda _: None)
    out = deploy.status(TARGET)
    assert out['state'] == 'local_ready'
    assert out['data_plane_accepted'] is False
    assert out['shop_registered'] is False
    assert out['public_dashboard'] is False


def test_status_refuses_different_target(monkeypatch):
    monkeypatch.setattr(deploy, 'check_host', lambda _: None)
    monkeypatch.setattr(deploy, 'read_state', lambda: {**TARGET, 'state': 'local_ready'})
    with pytest.raises(deploy.DeployError, match='TargetMismatch'):
        deploy.status({**TARGET, 'ip': '9.9.9.9'})


def test_readiness_refuses_public_panel(monkeypatch):
    monkeypatch.setattr(deploy, 'container_info', lambda _: {
        'State': {'Running': True},
        'HostConfig': {'Privileged': False,
                       'PortBindings': {'10086/tcp': [{'HostIp': '0.0.0.0', 'HostPort': '10086'}]}}})
    with pytest.raises(deploy.DeployError, match='UnexpectedContainerExposure'):
        deploy.verify(TARGET)


def test_timeout_cannot_be_reported_as_ready(monkeypatch):
    def fail(_):
        raise deploy.DeployError('not ready')
    monkeypatch.setattr(deploy, 'verify', fail)
    with pytest.raises(deploy.DeployError, match='LocalReadinessNotConfirmed'):
        deploy.wait_ready(TARGET, seconds=0)


@pytest.mark.parametrize('override, error', [
    ({'totp': 'false'}, 'DashboardAuthenticationNotConfirmed'),
    ({'welcome': 'true'}, 'DashboardAuthenticationNotConfirmed'),
    ({'endpoint': '9.9.9.9'}, 'DashboardEndpointMismatch'),
])
def test_readiness_checks_panel_config_before_http(tmp_path, monkeypatch, override, error):
    values = {'totp': 'true', 'welcome': 'false', 'endpoint': IP, **override}
    monkeypatch.setattr(deploy, 'ROOT', tmp_path)
    (tmp_path / 'data').mkdir()
    (tmp_path / 'data' / 'wg-dashboard.ini').write_text(
        '[Server]\nauth_req = true\n'
        '[Account]\nusername = pushokadmin\npassword = $2b$synthetic\n'
        'enable_totp = ' + values['totp'] + '\n'
        '[Other]\nwelcome_session = ' + values['welcome'] + '\n'
        '[Peers]\nremote_endpoint = ' + values['endpoint'] + '\n'
    )
    monkeypatch.setattr(deploy, 'container_info', lambda _: {
        'State': {'Running': True}, 'HostConfig': {
            'Privileged': False, 'PortBindings': {
                '10086/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '10086'}],
                '51820/udp': [{'HostIp': IP, 'HostPort': '51820'}],
            },
        },
    })
    monkeypatch.setattr(deploy, 'command', lambda args, **kwargs:
                        '51820' if 'wg' in args else '1')
    monkeypatch.setattr(deploy.http.client, 'HTTPConnection',
                        lambda *_a, **_kw: pytest.fail('HTTP check must not be reached'))
    with pytest.raises(deploy.DeployError, match=error):
        deploy.verify(TARGET)
