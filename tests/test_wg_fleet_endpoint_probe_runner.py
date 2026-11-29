"""Execute real v2 orchestration with controlled OS results, never send traffic."""
import base64
from copy import deepcopy
import importlib.util
import ipaddress
import json
from pathlib import Path
import socket
import struct
import sys
import time
from types import SimpleNamespace

import pytest

from app import wg_fleet_endpoint_health as health


SOURCE = Path(__file__).resolve().parents[1] / 'scripts' / 'wg_fleet_endpoint_probe.py'
sys.path.insert(0, str(SOURCE.parent))
spec = importlib.util.spec_from_file_location('endpoint_probe_runner_test', SOURCE)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


def config(tmp_path):
    return {'schema_version': 2, 'server_id': 'node-a', 'server_version': 1,
        'endpoint_id': '77777777-7777-4777-8777-777777777777', 'endpoint_version': 1,
        'generation': 1, 'probe_id': 'endpoint-probe-a',
        'endpoint': {'family': 6, 'address': '2606:4700:4700::1111', 'port': 51820},
        'namespace': 'pushok-probe-alternate', 'interface': 'wgcheck',
        'server_public_key': base64.b64encode(b'a' * 32).decode(),
        'client_public_key': base64.b64encode(b'b' * 32).decode(),
        'inner_ipv4': {'dns_server': '9.9.9.9', 'https_url': 'https://control.example/health', 'https_status': 204},
        'inner_ipv6': {'dns_server': '2620:fe::fe', 'https_url': 'https://control.example/health', 'https_status': 204},
        'report_url': 'https://shop.example/shop/api/admin/wg-fleet/endpoint-probes/report',
        'token_file': str(tmp_path / 'token'), 'state_file': str(tmp_path / 'sequence.json')}


def private(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)
    return path


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    settings = config(tmp_path)
    state = SimpleNamespace(config=settings, calls=[], transfers=0, endpoint_reads=0,
        endpoint_change=False, extra_interface=False, wrong_client=False,
        dns_wrong_family=False, fail_ipv6=False, counter_reset=False, host_route=False,
        dns_answers={}, https_outcomes={})
    monkeypatch.setattr(probe, '_binary', lambda name: '/usr/bin/' + name)

    def run(argv, *, deadline, **kwargs):
        deadline.timeout(1)
        state.calls.append(list(argv))
        if 'link' in argv:
            links = [{'ifname': 'lo'}, {'ifname': settings['interface'], 'flags': ['UP'],
                      'linkinfo': {'info_kind': 'wireguard'}}]
            if state.extra_interface:
                links.append({'ifname': 'eth0'})
            return json.dumps(links)
        if 'route' in argv:
            return json.dumps([{'dev': 'eth0' if state.host_route else settings['interface']}])
        if '/usr/bin/wg' in argv:
            field = argv[-1]
            key = settings['server_public_key']
            if field == 'peers':
                return key
            if field == 'public-key':
                return key if state.wrong_client else settings['client_public_key']
            if field == 'endpoints':
                state.endpoint_reads += 1
                port = 51821 if state.endpoint_change and state.endpoint_reads > 1 else 51820
                return key + '\t[2606:4700:4700::1111]:' + str(port)
            if field == 'latest-handshakes':
                return key + '\t' + str(int(time.time()) - 1)
            if field == 'transfer':
                state.transfers += 1
                value = 1 if state.counter_reset and state.transfers > 1 else state.transfers * 1000
                return key + '\t' + str(value) + '\t' + str(value)
        if '--internal-dns' in argv:
            if argv[-1] == '6' and state.fail_ipv6:
                raise probe.ProbeFailure('probe_failed')
            if argv[-1] in state.dns_answers:
                return json.dumps(state.dns_answers[argv[-1]])
            return json.dumps(['8.8.8.8' if argv[-1] == '4' or state.dns_wrong_family else '2606:4700:4700::1001'])
        if '--https' in argv:
            outcome = state.https_outcomes.get(argv[-2], '204')
            if isinstance(outcome, Exception):
                raise outcome
            return outcome
        raise AssertionError('Unexpected command')

    monkeypatch.setattr(probe, '_run', run)
    return state


def test_complete_dual_inner_report_pins_exact_outer_endpoint_and_https_identity(runtime):
    data = probe.collect(runtime.config, 1)
    health.validate_report(data)
    assert data['endpoint_ok'] and data['failure_code'] is None
    assert all(data[f'inner_ipv{family}']['failure_code'] is None for family in (4, 6))
    assert runtime.endpoint_reads >= 3  # Before, after family traffic, and final.
    requests = [args for args in runtime.calls if '--https' in args]
    assert len(requests) == 2
    for args, family, address in zip(requests, ('4', '6'), ('8.8.8.8', '2606:4700:4700::1001')):
        assert args[:4] == ['/usr/bin/ip', 'netns', 'exec', runtime.config['namespace']]
        assert args[args.index('--https') + 1:args.index('--https') + 3] == ['control.example', '443']
        assert args[-4:-1] == ['wgcheck', family, address]
        assert args[-5].startswith('/health?pushok_probe_nonce=')
        assert str(SOURCE.with_name('wg_fleet_probe_transport.py')) in args
    assert not any('set' in args or 'setconf' in args or 'dump' in args for args in runtime.calls)
    assert len(json.dumps(data).encode()) < 4096


@pytest.mark.parametrize('flag,code', [
    ('endpoint_change', 'endpoint_changed'), ('extra_interface', 'interface_mismatch'),
    ('wrong_client', 'client_identity_mismatch'),
])
def test_changed_endpoint_or_namespace_identity_discards_all_success(runtime, flag, code):
    setattr(runtime, flag, True)
    data = probe.collect(runtime.config, 1)
    assert data['endpoint_ok'] is False and data['failure_code'] == code
    if flag == 'endpoint_change':
        assert data['inner_ipv4']['https_ok']  # Earlier HTTP success must not override endpoint change.
        assert data['inner_ipv6'] is None


def test_ipv6_failure_does_not_overwrite_successful_ipv4_or_trigger_other_family(runtime):
    runtime.fail_ipv6 = True
    data = probe.collect(runtime.config, 1)
    assert data['endpoint_ok'] and data['failure_code'] is None
    assert data['inner_ipv4']['failure_code'] is None
    assert data['inner_ipv6']['failure_code'] == 'dns_failed'
    assert len([args for args in runtime.calls if '--https' in args]) == 1


def test_ipv4_dns_result_cannot_satisfy_ipv6_probe(runtime):
    runtime.dns_wrong_family = True
    data = probe.collect(runtime.config, 1)
    assert data['inner_ipv6']['failure_code'] == 'dns_failed'
    assert not any('--https' in args and args[-3] == '6' for args in runtime.calls)


def test_unconfigured_family_stays_null_and_does_not_run(runtime):
    runtime.config['inner_ipv6'] = None
    data = probe.collect(runtime.config, 1)
    assert data['inner_ipv6'] is None
    assert not any(args[-1] == '6' and '--internal-dns' in args for args in runtime.calls)


def test_direct_route_is_rejected_before_dns_or_https(runtime):
    runtime.host_route = True
    data = probe.collect(runtime.config, 1)
    assert data['inner_ipv4']['failure_code'] == data['inner_ipv6']['failure_code'] == 'route_mismatch'
    assert not any('--internal-dns' in args or '--https' in args for args in runtime.calls)


def test_counter_reset_is_failure_not_invented_positive_transfer(runtime):
    runtime.counter_reset = True
    data = probe.collect(runtime.config, 1)
    assert data['inner_ipv4']['failure_code'] == 'traffic_missing'
    assert data['inner_ipv4']['rx_delta_bytes'] == data['inner_ipv4']['tx_delta_bytes'] == 0


@pytest.mark.parametrize('status', ['301', '429', '503'])
def test_authenticated_service_status_is_not_path_failure_or_retry(runtime, status):
    runtime.config['inner_ipv6'] = None
    runtime.dns_answers['4'] = ['8.8.8.8', '1.1.1.1']
    runtime.https_outcomes['8.8.8.8'] = status
    data = probe.collect(runtime.config, 1)
    health.validate_report(data)
    assert data['endpoint_ok'] and data['failure_code'] is None
    cell = data['inner_ipv4']
    assert cell['failure_code'] == 'https_service_unavailable' and not cell['https_ok']
    assert cell['dns_ok'] and cell['rx_delta_bytes'] > 0 and cell['tx_delta_bytes'] > 0
    assert [args[-2] for args in runtime.calls if '--https' in args] == ['8.8.8.8']


def test_another_same_family_address_can_recover_transport_failure(runtime):
    runtime.config['inner_ipv6'] = None
    runtime.dns_answers['4'] = ['8.8.8.8', '8.8.8.8', '1.1.1.1']
    runtime.https_outcomes['8.8.8.8'] = probe.ProbeFailure('probe_failed')
    data = probe.collect(runtime.config, 1)
    assert data['inner_ipv4']['failure_code'] is None
    assert [args[-2] for args in runtime.calls if '--https' in args] == ['8.8.8.8', '1.1.1.1']
    assert [args[-1] for args in runtime.calls if 'route' in args] == ['9.9.9.9', '8.8.8.8', '1.1.1.1']


def test_shared_deadline_terminates_a_real_stuck_child_process():
    start = time.monotonic()
    with pytest.raises(probe.ProbeFailure, match='deadline_exceeded'):
        probe._run([sys.executable, '-c', 'import time; time.sleep(5)'],
                   deadline=probe.Deadline(0.05), timeout=3)
    assert time.monotonic() - start < 1


@pytest.mark.parametrize('family', [4, 6])
@pytest.mark.parametrize('bad', [None, 'wrong_type', 'transaction', 'truncated'])
def test_dns_wire_query_and_response_are_family_specific(monkeypatch, family, bad):
    calls = []
    chosen = '8.8.8.8' if family == 4 else '2606:4700:4700::1111'
    class Client:
        def __init__(self, af, socktype):
            calls.append(('socket', af, socktype))
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return None
        def setsockopt(self, *args):
            calls.append(('bind', *args))
        def settimeout(self, seconds):
            assert seconds == 3
        def connect(self, endpoint):
            calls.append(('connect', endpoint))
        def send(self, packet):
            self.packet = packet
        def recv(self, maximum):
            ident = struct.unpack('!H', self.packet[:2])[0]
            record_type = 1 if family == 4 else 28
            assert struct.unpack('!HH', self.packet[-4:]) == (record_type, 1)
            answer = ipaddress.ip_address(chosen).packed
            if bad == 'wrong_type':
                record_type = 28 if family == 4 else 1
            header = struct.pack('!6H', ident ^ 1 if bad == 'transaction' else ident,
                                 0x8380 if bad == 'truncated' else 0x8180, 1, 1, 0, 0)
            return header + self.packet[12:] + b'\xc0\x0c' + struct.pack('!HHIH', record_type, 1, 1, len(answer)) + answer
    monkeypatch.setattr(probe.socket, 'socket', Client)
    dns = '9.9.9.9' if family == 4 else '2620:fe::fe'
    if bad:
        with pytest.raises(probe.ProbeFailure, match='dns_failed'):
            probe.dns_query(dns, 'wgcheck', 'control.example', family)
    else:
        assert probe.dns_query(dns, 'wgcheck', 'control.example', family) == [chosen]
    assert calls[0] == ('socket', socket.AF_INET if family == 4 else socket.AF_INET6, socket.SOCK_DGRAM)
    assert ('bind', socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'wgcheck\0') in calls
    assert ('connect', (dns, 53)) in calls


@pytest.mark.parametrize('change', [
    {'schema_version': 1}, {'generation': True}, {'extra': 'ignored'},
    {'namespace': 'host'}, {'interface': 'lo'}, {'inner_ipv4': None, 'inner_ipv6': None},
    {'endpoint': {'family': 6, 'address': '::ffff:8.8.8.8', 'port': 51820}},
    {'endpoint': {'family': 6, 'address': 'fe80::1%eth0', 'port': 51820}},
    {'report_url': 'https://shop.example/shop/api/admin/wg-fleet/probes/report'},
    {'report_url': 'https://shop.example/%2e%2e/api/admin/wg-fleet/endpoint-probes/report'},
])
def test_protected_config_is_strict_v2_and_rejects_unsafe_target(tmp_path, change):
    path = private(tmp_path / 'config.json', json.dumps({**config(tmp_path), **change}).encode())
    with pytest.raises(probe.ProbeFailure):
        probe.load_config(path)


def test_assignment_and_sequence_never_follow_changed_target_silently(tmp_path, monkeypatch):
    settings = config(tmp_path)
    assert probe.next_sequence(settings) == 1
    assert probe.next_sequence(settings, require_existing=True) == 2
    state = Path(settings['state_file']).read_bytes()
    assigned = {'schema_version': 2, **{key: settings[key] for key in probe.BINDING_FIELDS},
                'endpoint': settings['endpoint']}
    monkeypatch.setattr(probe, '_authorized_request', lambda *args, **kwargs: json.dumps(assigned))
    probe.refresh_assignment(settings, probe.Deadline(1))
    assigned['endpoint_version'] = 2
    with pytest.raises(probe.ProbeFailure, match='ProbeEnrollmentChanged'):
        probe.refresh_assignment(settings, probe.Deadline(1))
    settings['endpoint_version'] = 2
    with pytest.raises(probe.ProbeFailure, match='SequenceStateRequired'):
        probe.next_sequence(settings, require_existing=True)
    assert Path(settings['state_file']).read_bytes() == state
    assert Path(settings['state_file']).stat().st_mode & 0o077 == 0


def test_api_subprocess_receives_no_bearer_in_argv_and_has_shared_deadline(tmp_path, monkeypatch):
    settings = config(tmp_path)
    calls = []
    def capture(argv, **kwargs):
        calls.append((argv, kwargs))
        return '{}'
    monkeypatch.setattr(probe, '_run', capture)
    deadline = probe.Deadline(10)
    probe._authorized_request(settings, deadline)
    argv, kwargs = calls[0]
    assert argv[-1] == '--internal-api'
    assert settings['token_file'] not in argv
    assert kwargs['deadline'] is deadline and kwargs['timeout'] == 10
    assert json.loads(kwargs['stdin']) == {key: settings[key] for key in ('token_file', 'report_url')}
