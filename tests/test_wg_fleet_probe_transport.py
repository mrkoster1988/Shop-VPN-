"""Address fallback, complete TLS status evidence and observer time budgets."""
from contextlib import contextmanager
import datetime
import json
from pathlib import Path
import socket
import ssl
import sys
import threading
import time
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import pytest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import wg_fleet_probe as legacy
import wg_fleet_probe_transport as transport


@pytest.fixture
def clock(monkeypatch):
    value = [100.0]
    monkeypatch.setattr(transport.time, 'monotonic', lambda: value[0])
    return value


def test_address_fallback_is_deduplicated_bounded_and_recovers_first_path_failure():
    addresses = ['8.8.8.8', '8.8.8.8', '1.1.1.1', '9.9.9.9', '8.8.4.4', '1.0.0.1']
    calls = []
    def fail(address, deadline):
        calls.append(address)
        raise transport.ProbeFailure('https_failed')
    with pytest.raises(transport.ProbeFailure, match='^https_failed$'):
        transport.probe_addresses(addresses, 4, 204, transport.Deadline(12), fail)
    assert calls == ['8.8.8.8', '1.1.1.1', '9.9.9.9', '8.8.4.4']
    calls.clear()
    def recover(address, deadline):
        if not calls:
            fail(address, deadline)
        calls.append(address)
        return '204'
    transport.probe_addresses(addresses, 4, 204, transport.Deadline(12), recover)
    assert calls == ['8.8.8.8', '1.1.1.1']


@pytest.mark.parametrize('status', ['100', '200', '301', '403', '429', '500', '503', '599'])
def test_valid_unexpected_status_stops_retries_without_healthy_proof(status):
    calls = []
    def attempt(address, deadline):
        calls.append(address)
        return status
    with pytest.raises(transport.ProbeFailure, match='^https_service_unavailable$'):
        transport.probe_addresses(['8.8.8.8', '1.1.1.1'], 4, 204, transport.Deadline(8), attempt)
    assert calls == ['8.8.8.8']


@pytest.mark.parametrize('addresses,family', [
    (['8.8.8.8', '::1'], 4), (['8.8.8.8', '10.0.0.1'], 4),
    (['8.8.8.8', '2606:4700:4700::1111'], 4),
    (['::ffff:8.8.8.8'], 6), (['fe80::1%wgcheck'], 6),
    (['8.8.8.8'] * 65, 4), ([True], 4), ([], 6),
])
def test_unapproved_answer_never_causes_any_connection(addresses, family):
    def forbidden(*args):
        pytest.fail('Unapproved answer reached the transport')
    with pytest.raises(transport.ProbeFailure, match='^dns_failed$'):
        transport.probe_addresses(addresses, family, 204, transport.Deadline(8), forbidden)


def test_retry_and_route_work_share_one_deadline_and_discard_late_success(clock):
    calls = []
    def attempt(address, deadline):
        calls.append((address, deadline.end))
        # Includes any route subprocess, launch, connect, TLS and status reads.
        clock[0] = deadline.end
        if len(calls) == 1:
            raise transport.ProbeFailure('deadline_exceeded')
        return '204'  # It arrived after the remaining shared budget.
    with pytest.raises(transport.ProbeFailure, match='^deadline_exceeded$'):
        transport.probe_addresses(['8.8.8.8', '1.1.1.1', '9.9.9.9'], 4, 204,
                                  transport.Deadline(6), attempt)
    assert calls == [('8.8.8.8', 104), ('1.1.1.1', 106)]
    assert clock[0] == 106


class BytesClient:
    def __init__(self, data, tick=None):
        self.data, self.tick, self.offset = data, tick, 0
    def settimeout(self, timeout):
        assert timeout > 0
    def recv(self, maximum):
        assert maximum == 1
        if self.tick:
            self.tick()
        result = self.data[self.offset:self.offset + maximum]
        self.offset += len(result)
        return result


@pytest.mark.parametrize('line', [b'HTTP/1.0 200 OK\r\n', b'HTTP/1.1 503 Busy\r\n', b'HTTP/1.1 204\r\n'])
def test_status_reader_never_consumes_response_headers_or_body(line):
    client = BytesClient(line + b'Location: https://unapproved.example/\r\n\r\nprivate body')
    assert transport._status_line(client, transport.Deadline(1)) == int(line[9:12])
    assert client.offset == len(line)


@pytest.mark.parametrize('line', [
    b'HTTP/2 200 OK\r\n', b'HTTP/1.1 000 Bad\r\n', b'HTTP/1.1 600 Bad\r\n',
    b'HTTP/1.1 2040 Bad\r\n', b'HTTP/1.1\t204 Bad\r\n', b'HTTP/1.1 204 OK\n',
    b'HTTP/1.1 204 O\x00K\r\n', b'HTTP/1.1 20', b'',
    b'HTTP/1.1 503 ' + b'x' * 1024 + b'\r\n',
])
def test_incomplete_malformed_or_oversized_status_is_never_a_service_response(line):
    client = BytesClient(line)
    with pytest.raises(transport.ProbeFailure, match='^https_failed$'):
        transport._status_line(client, transport.Deadline(1))
    assert client.offset <= 1024


def test_dribbling_status_cannot_renew_deadline_per_byte(clock):
    def tick():
        clock[0] += 0.2
    client = BytesClient(b'HTTP/1.1 204 No Content\r\n', tick)
    with pytest.raises(transport.ProbeFailure, match='^deadline_exceeded$'):
        transport._status_line(client, transport.Deadline(0.5))
    assert client.offset == 3


@pytest.fixture
def tls_fixture(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'control.example')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName('control.example')]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(key, hashes.SHA256()))
    pem, private = tmp_path / 'ca.pem', tmp_path / 'key.pem'
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    private.chmod(0o600)

    @contextmanager
    def serve(response):
        events = SimpleNamespace(request=b'', sni=[], closed=False, errors=[])
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pem, private)
        context.set_servername_callback(lambda client, name, initial: events.sni.append(name))
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(2)
        port = listener.getsockname()[1]
        def run():
            try:
                raw, _ = listener.accept()
                with raw:
                    raw.settimeout(2)
                    with context.wrap_socket(raw, server_side=True) as client:
                        while b'\r\n\r\n' not in events.request and len(events.request) < 4096:
                            part = client.recv(4096 - len(events.request))
                            if not part:
                                break
                            events.request += part
                        client.sendall(response)
                        # No headers/body follow: the observer must finish on
                        # the complete status, or close on malformed/timeout.
                        events.closed = client.recv(1) == b''
            except (OSError, ssl.SSLError) as error:
                events.errors.append(type(error).__name__)
            finally:
                listener.close()
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        try:
            yield port, events
        finally:
            thread.join(timeout=3)
            assert not thread.is_alive()
    return pem, serve


def map_public_destination_to_fixture(monkeypatch, port):
    """Only the test's socket routes to loopback; TLS is entirely real."""
    calls = []
    class LocalSocket(socket.socket):
        def __init__(self, family, kind):
            calls.append(('socket', family, kind))
            super().__init__(family, kind)
        def setsockopt(self, level, option, value):
            if option == socket.SO_BINDTODEVICE:
                calls.append(('bind', value))
            else:
                super().setsockopt(level, option, value)
        def connect(self, target):
            calls.append(('connect', target))
            assert target == ('8.8.8.8', port)
            super().connect(('127.0.0.1', port))
    monkeypatch.setattr(transport, 'socket', SimpleNamespace(socket=LocalSocket,
        AF_INET=socket.AF_INET, AF_INET6=socket.AF_INET6, SOCK_STREAM=socket.SOCK_STREAM,
        SOL_SOCKET=socket.SOL_SOCKET, SO_BINDTODEVICE=socket.SO_BINDTODEVICE))
    return calls


@pytest.mark.parametrize('status', [204, 429, 503])
def test_real_tls_preserves_sni_pinned_ip_binding_and_closes_before_body(tls_fixture, monkeypatch, status):
    pem, serve = tls_fixture
    trusted = ssl.create_default_context(cafile=str(pem))
    monkeypatch.setattr(transport.ssl, 'create_default_context', lambda: trusted)
    with serve(f'HTTP/1.1 {status} Response\r\n'.encode()) as (port, events):
        calls = map_public_destination_to_fixture(monkeypatch, port)
        observed = transport.https_status('control.example', port, '/health?pushok_probe_nonce=test',
            'wgcheck', 4, '8.8.8.8', transport.Deadline(1))
        assert observed == status
    assert events.sni == ['control.example'] and events.closed
    assert events.request.startswith(b'GET /health?pushok_probe_nonce=test HTTP/1.1\r\n')
    assert f'Host: control.example:{port}\r\n'.encode() in events.request
    assert b'Cache-Control: no-cache\r\n' in events.request
    assert calls == [('socket', socket.AF_INET, socket.SOCK_STREAM), ('bind', b'wgcheck\0'),
                     ('connect', ('8.8.8.8', port))]
    assert trusted.verify_mode == ssl.CERT_REQUIRED and trusted.check_hostname
    assert trusted.minimum_version == ssl.TLSVersion.TLSv1_2


@pytest.mark.parametrize('wrong_name', [False, True])
def test_real_tls_rejects_unknown_ca_and_wrong_hostname_before_http(tls_fixture, monkeypatch, wrong_name):
    pem, serve = tls_fixture
    if wrong_name:
        trusted = ssl.create_default_context(cafile=str(pem))
        monkeypatch.setattr(transport.ssl, 'create_default_context', lambda: trusted)
    with serve(b'HTTP/1.1 503 Unavailable\r\n') as (port, events):
        map_public_destination_to_fixture(monkeypatch, port)
        with pytest.raises(transport.ProbeFailure, match='^https_failed$'):
            transport.https_status('wrong.example' if wrong_name else 'control.example', port,
                '/health', 'wgcheck', 4, '8.8.8.8', transport.Deadline(1))
    assert events.request == b''


def test_real_tls_slow_incomplete_status_closes_within_shared_budget(tls_fixture, monkeypatch):
    pem, serve = tls_fixture
    trusted = ssl.create_default_context(cafile=str(pem))
    monkeypatch.setattr(transport.ssl, 'create_default_context', lambda: trusted)
    with serve(b'HTTP/1.1 20') as (port, events):
        map_public_destination_to_fixture(monkeypatch, port)
        start = time.monotonic()
        with pytest.raises(transport.ProbeFailure, match='^https_failed$'):
            transport.https_status('control.example', port, '/health', 'wgcheck', 4,
                                  '8.8.8.8', transport.Deadline(0.15))
        assert time.monotonic() - start < 1
    assert events.closed


@pytest.mark.parametrize('status,expected', [('204', None), ('429', 'https_service_unavailable'),
                                           ('503', 'https_service_unavailable')])
def test_legacy_report_preserves_service_classification_and_fallback(monkeypatch, status, expected):
    config = {'namespace': 'pushok-probe-fixture', 'interface': 'wgcheck', 'dns_server': '9.9.9.9',
              'server_public_key': 'synthetic-peer', 'https_url': 'https://control.example/health', 'https_status': 204}
    calls, transfer = [], [0]
    monkeypatch.setattr(legacy, '_binary', lambda name: '/usr/bin/' + name)
    def run(argv, **kwargs):
        kwargs['deadline'].timeout(1)
        calls.append(argv)
        if 'link' in argv:
            return json.dumps([{'flags': ['UP'], 'linkinfo': {'info_kind': 'wireguard'}}])
        if 'route' in argv:
            return json.dumps([{'dev': config['interface']}])
        if argv[-1] == 'peers':
            return config['server_public_key']
        if argv[-1] == 'latest-handshakes':
            return config['server_public_key'] + '\t' + str(int(time.time()) - 1)
        if argv[-1] == 'transfer':
            transfer[0] += 1000
            return config['server_public_key'] + f'\t{transfer[0]}\t{transfer[0]}'
        if '--internal-dns' in argv:
            return '["8.8.8.8","8.8.8.8","1.1.1.1","9.9.9.10"]'
        if '--https' in argv:
            if argv[-2] == '8.8.8.8':
                raise legacy.ProbeFailure('ProbeCommandFailed')
            return status
        pytest.fail('Unexpected command')
    monkeypatch.setattr(legacy, '_run', run)
    result = legacy.probe_traffic(config)
    assert result['failure_code'] == expected and result['https_ok'] == (expected is None)
    assert result['dns_ok'] and result['rx_delta_bytes'] == result['tx_delta_bytes'] == 1000
    requests = [argv for argv in calls if '--https' in argv]
    assert [argv[-2] for argv in requests] == ['8.8.8.8', '1.1.1.1']
    assert all(argv[:4] == ['/usr/bin/ip', 'netns', 'exec', config['namespace']] for argv in requests)
