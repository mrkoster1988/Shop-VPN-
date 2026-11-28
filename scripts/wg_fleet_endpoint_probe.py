#!/usr/bin/env python3
"""Check one preconfigured optional WG endpoint; never change networking.

Run on an independent monitoring host, with a separate synthetic client peer.
The installed runner is self-contained and uses only Python's standard library
plus ip, wg and curl. No keys, tokens or response bodies enter its diagnostics.
"""
import argparse
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


MAX_CONFIG_BYTES = 65536
MAX_REPORT_BYTES = 4096
SAFE_PATH = '/usr/sbin:/usr/bin:/sbin:/bin'
ENV = {'PATH': SAFE_PATH, 'LANG': 'C', 'LC_ALL': 'C'}
REPORT_SUFFIX = '/api/admin/wg-fleet/endpoint-probes/report'
BINDING_FIELDS = ('server_id', 'server_version', 'endpoint_id',
                  'endpoint_version', 'probe_id', 'generation')
FAILURE_CODES = frozenset({
    'namespace_unavailable', 'interface_mismatch', 'peer_mismatch',
    'client_identity_mismatch', 'endpoint_mismatch', 'endpoint_changed',
    'route_mismatch', 'dns_failed', 'https_failed', 'handshake_missing',
    'handshake_stale', 'traffic_missing', 'probe_failed', 'deadline_exceeded',
})


class ProbeFailure(Exception):
    pass


class Deadline:
    def __init__(self, seconds=60, *, end=None):
        self.end = time.monotonic() + seconds if end is None else end

    def timeout(self, maximum):
        remaining = self.end - time.monotonic()
        if remaining <= 0:
            raise ProbeFailure('deadline_exceeded')
        return min(maximum, remaining)

    def child(self, maximum, *, reserve=0):
        return Deadline(end=min(self.end - reserve, time.monotonic() + maximum))


def _protected_read(path, *, maximum=MAX_CONFIG_BYTES):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as file:
            metadata = os.fstat(file.fileno())
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077
                    or metadata.st_uid != os.geteuid()):
                raise ProbeFailure('UnsafeLocalFile')
            raw = file.read(maximum + 1)
            if len(raw) > maximum:
                raise ProbeFailure('LocalFileTooLarge')
            return raw
    except (OSError, ValueError):
        raise ProbeFailure('LocalFileUnavailable') from None


def _public_ip(value, family=None):
    try:
        address = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        raise ProbeFailure('InvalidProbeNetwork') from None
    if (not isinstance(value, str) or '%' in value or str(address) != value
            or (family is not None and address.version != family)
            or not address.is_global or address.is_multicast or address.is_reserved
            or getattr(address, 'ipv4_mapped', None) is not None):
        raise ProbeFailure('InvalidProbeNetwork')
    return address


def _safe_url(value, *, report=False):
    if not isinstance(value, str) or len(value) > 2048:
        raise ProbeFailure('InvalidHttpsUrl')
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port
    except ValueError:
        raise ProbeFailure('InvalidHttpsUrl') from None
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password
            or parsed.fragment or parsed.query or '\\' in value
            or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value)
            or (port is not None and not 1 <= port <= 65535)):
        raise ProbeFailure('InvalidHttpsUrl')
    if report and not re.fullmatch(r'(?:/[A-Za-z0-9_-]+)*' + re.escape(REPORT_SUFFIX), parsed.path):
        raise ProbeFailure('InvalidReportEndpoint')
    return parsed


def _public_key(value):
    try:
        decoded = base64.b64decode(value, validate=True)
        if len(decoded) != 32 or base64.b64encode(decoded).decode() != value:
            raise ValueError()
        return decoded
    except (TypeError, ValueError):
        raise ProbeFailure('InvalidProbePublicKey') from None


def load_config(path):
    try:
        data = json.loads(_protected_read(path))
    except (ValueError, UnicodeError):
        raise ProbeFailure('InvalidConfig') from None
    required = {'schema_version', *BINDING_FIELDS, 'endpoint', 'namespace', 'interface',
                'server_public_key', 'client_public_key', 'inner_ipv4', 'inner_ipv6',
                'report_url', 'token_file', 'state_file'}
    if (not isinstance(data, dict) or set(data) != required
            or type(data['schema_version']) is not int or data['schema_version'] != 2):
        raise ProbeFailure('InvalidConfigFields')
    for field in ('server_id', 'endpoint_id', 'probe_id'):
        if not isinstance(data[field], str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', data[field]):
            raise ProbeFailure('InvalidIdentity')
    for field in ('server_version', 'endpoint_version', 'generation'):
        if type(data[field]) is not int or not 1 <= data[field] <= 2**63 - 1:
            raise ProbeFailure('InvalidConfigInteger')
    endpoint = data['endpoint']
    if (not isinstance(endpoint, dict) or set(endpoint) != {'family', 'address', 'port'}
            or type(endpoint['family']) is not int or endpoint['family'] not in (4, 6)
            or type(endpoint['port']) is not int or not 1 <= endpoint['port'] <= 65535):
        raise ProbeFailure('InvalidProbeEndpoint')
    _public_ip(endpoint['address'], endpoint['family'])
    if (not isinstance(data['namespace'], str)
            or not re.fullmatch(r'pushok-probe-[a-zA-Z0-9_-]{1,40}', data['namespace'])):
        raise ProbeFailure('DedicatedNamespaceRequired')
    if (not isinstance(data['interface'], str) or data['interface'] == 'lo'
            or not re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_.-]{0,14}', data['interface'])):
        raise ProbeFailure('InvalidProbeInterface')
    _public_key(data['server_public_key'])
    _public_key(data['client_public_key'])
    if data['server_public_key'] == data['client_public_key']:
        raise ProbeFailure('DedicatedClientPeerRequired')
    for family in (4, 6):
        cell = data[f'inner_ipv{family}']
        if cell is None:
            continue
        if not isinstance(cell, dict) or set(cell) != {'dns_server', 'https_url', 'https_status'}:
            raise ProbeFailure('InvalidInnerProbe')
        _public_ip(cell['dns_server'], family)
        hostname = _safe_url(cell['https_url']).hostname
        if (not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', hostname)
                or any(not part or len(part) > 63 for part in hostname.split('.'))):
            raise ProbeFailure('InvalidControlHostname')
        if type(cell['https_status']) is not int or cell['https_status'] not in (200, 204):
            raise ProbeFailure('InvalidProbeHttpStatus')
    if data['inner_ipv4'] is None and data['inner_ipv6'] is None:
        raise ProbeFailure('InnerProbeRequired')
    _safe_url(data['report_url'], report=True)
    for name in ('token_file', 'state_file'):
        value = data[name]
        if not isinstance(value, str) or not Path(value).is_absolute() or '\x00' in value:
            raise ProbeFailure('AbsoluteLocalPathRequired')
    return data


def _binary(name):
    result = shutil.which(name, path=SAFE_PATH)
    if not result:
        raise ProbeFailure('ProbeDependencyMissing')
    return result


def _run(argv, *, deadline, timeout=2, stdin=None):
    try:
        result = subprocess.run(argv, input=stdin, capture_output=True, text=True,
                                timeout=deadline.timeout(timeout), check=False, env=ENV)
    except subprocess.TimeoutExpired:
        # A command timeout may precede the shared deadline; neither permits
        # a subsequent successful observation based on incomplete output.
        deadline.timeout(1)
        raise ProbeFailure('probe_failed') from None
    except (OSError, subprocess.SubprocessError):
        raise ProbeFailure('probe_failed') from None
    deadline.timeout(1)
    if result.returncode or len(result.stdout) > MAX_CONFIG_BYTES:
        raise ProbeFailure('probe_failed')
    return result.stdout.strip()


def _in_namespace(config, arguments, *, deadline, timeout=2):
    return _run([_binary('ip'), 'netns', 'exec', config['namespace'], *arguments],
                deadline=deadline, timeout=timeout)


def _wg(config, field, deadline):
    return _in_namespace(config, [_binary('wg'), 'show', config['interface'], field],
                         deadline=deadline, timeout=1)


def verify_identity(config, deadline):
    try:
        links = json.loads(_run([_binary('ip'), '-n', config['namespace'], '-d', '-j',
                                'link', 'show'], deadline=deadline, timeout=1))
    except (ValueError, ProbeFailure) as error:
        if str(error) == 'deadline_exceeded':
            raise
        raise ProbeFailure('namespace_unavailable') from None
    selected = [link for link in links if link.get('ifname') == config['interface']]
    if (len(selected) != 1 or selected[0].get('linkinfo', {}).get('info_kind') != 'wireguard'
            or 'UP' not in selected[0].get('flags', [])
            or any(link.get('ifname') not in ('lo', config['interface']) for link in links)):
        raise ProbeFailure('interface_mismatch')
    if _wg(config, 'peers', deadline).splitlines() != [config['server_public_key']]:
        raise ProbeFailure('peer_mismatch')
    if _wg(config, 'public-key', deadline) != config['client_public_key']:
        raise ProbeFailure('client_identity_mismatch')
    rows = [row.split() for row in _wg(config, 'endpoints', deadline).splitlines()]
    if len(rows) != 1 or len(rows[0]) != 2 or rows[0][0] != config['server_public_key']:
        raise ProbeFailure('endpoint_mismatch')
    match = re.fullmatch(r'(?:\[([^\[\]\s]+)\]|([^:\s]+)):([0-9]{1,5})', rows[0][1])
    if not match:
        raise ProbeFailure('endpoint_mismatch')
    try:
        address = ipaddress.ip_address(match[1] or match[2])
    except ValueError:
        raise ProbeFailure('endpoint_mismatch') from None
    if ('%' in str(address) or getattr(address, 'ipv4_mapped', None) is not None
            or {'family': address.version, 'address': str(address), 'port': int(match[3])} != config['endpoint']):
        raise ProbeFailure('endpoint_mismatch')


def verify_route(config, address, family, deadline):
    try:
        _public_ip(address, family)
        rows = json.loads(_run([_binary('ip'), '-n', config['namespace'], f'-{family}', '-j',
                               'route', 'get', address], deadline=deadline, timeout=1))
    except (ValueError, ProbeFailure) as error:
        if str(error) == 'deadline_exceeded':
            raise
        raise ProbeFailure('route_mismatch') from None
    if (not isinstance(rows, list) or len(rows) != 1 or rows[0].get('dev') != config['interface']
            or rows[0].get('type', 'unicast') != 'unicast'):
        raise ProbeFailure('route_mismatch')


def wg_counters(config, deadline):
    values = []
    for field, count in (('latest-handshakes', 1), ('transfer', 2)):
        rows = [row.split() for row in _wg(config, field, deadline).splitlines()]
        if len(rows) != 1 or len(rows[0]) != count + 1 or rows[0][0] != config['server_public_key']:
            raise ProbeFailure('peer_mismatch')
        try:
            numbers = [int(value) for value in rows[0][1:]]
            if any(value < 0 or value > 2**63 - 1 for value in numbers):
                raise ValueError()
        except ValueError:
            raise ProbeFailure('probe_failed') from None
        values.extend(numbers)
    return {'handshake_at': values[0], 'rx': values[1], 'tx': values[2]}


def _skip_dns_name(message, offset):
    while True:
        if offset >= len(message):
            raise ProbeFailure('dns_failed')
        length = message[offset]
        if length & 0xc0 == 0xc0:
            if offset + 1 >= len(message):
                raise ProbeFailure('dns_failed')
            return offset + 2
        if length & 0xc0 or length > 63:
            raise ProbeFailure('dns_failed')
        offset += 1
        if length == 0:
            return offset
        offset += length


def dns_query(server, interface, hostname, family):
    """One family-specific DNS query, inside the dedicated namespace only."""
    _public_ip(server, family)
    if (not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', hostname)
            or any(not part or len(part) > 63 for part in hostname.split('.'))):
        raise ProbeFailure('dns_failed')
    transaction = secrets.randbelow(65536)
    kind = 1 if family == 4 else 28
    name = b''.join(bytes([len(part)]) + part.encode('ascii') for part in hostname.split('.')) + b'\0'
    question = name + struct.pack('!HH', kind, 1)
    packet = struct.pack('!6H', transaction, 0x0100, 1, 0, 0, 0) + question
    try:
        with socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, socket.SOCK_DGRAM) as client:
            client.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b'\0')
            client.settimeout(3)
            client.connect((server, 53))
            client.send(packet)
            response = client.recv(4096)
        if len(response) < 12:
            raise ValueError()
        ident, flags, questions, answers, _, _ = struct.unpack('!6H', response[:12])
        if ident != transaction or not flags & 0x8000 or flags & 0x020f or questions != 1 or not answers:
            raise ValueError()
        end_question = _skip_dns_name(response, 12) + 4
        if response[12:end_question] != question:
            raise ValueError()
        offset, addresses = end_question, []
        for _ in range(min(answers, 64)):
            offset = _skip_dns_name(response, offset)
            record_kind, klass, _, length = struct.unpack('!HHIH', response[offset:offset + 10])
            offset += 10
            value = response[offset:offset + length]
            if len(value) != length:
                raise ValueError()
            if record_kind == kind and klass == 1 and length == (4 if family == 4 else 16):
                address = str(ipaddress.ip_address(value))
                _public_ip(address, family)
                addresses.append(address)
            offset += length
        if not addresses:
            raise ValueError()
        return list(dict.fromkeys(addresses))
    except (OSError, ValueError, struct.error):
        raise ProbeFailure('dns_failed') from None


def probe_family(config, family, deadline):
    started = int(time.time())
    result = {'started_at': started, 'finished_at': started, 'handshake_at': 0,
              'rx_delta_bytes': 0, 'tx_delta_bytes': 0, 'dns_ok': False,
              'https_ok': False, 'failure_code': None}
    before = None
    try:
        cell = config[f'inner_ipv{family}']
        verify_route(config, cell['dns_server'], family, deadline)
        before = wg_counters(config, deadline)
        parsed = _safe_url(cell['https_url'])
        try:
            addresses = json.loads(_in_namespace(config, [sys.executable, str(Path(__file__).resolve()),
                '--internal-dns', cell['dns_server'], config['interface'], parsed.hostname, str(family)],
                deadline=deadline, timeout=4))
            if not isinstance(addresses, list) or not addresses:
                raise ValueError()
            address = str(_public_ip(addresses[0], family))
        except (ProbeFailure, ValueError) as error:
            if str(error) == 'deadline_exceeded':
                raise
            raise ProbeFailure('dns_failed') from None
        result['dns_ok'] = True
        verify_route(config, address, family, deadline)
        port = parsed.port or 443
        pinned = f'[{address}]' if family == 6 else address
        with tempfile.TemporaryDirectory(prefix='pushok-endpoint-probe-') as directory:
            try:
                status = _in_namespace(config, [_binary('curl'), '-q', '--silent', '--show-error',
                    '--noproxy', '*', '--proto', '=https', '--tlsv1.2', f'--ipv{family}',
                    '--interface', 'if!' + config['interface'], '--connect-timeout', '3', '--max-time', '8',
                    '--max-filesize', '65536', '--header', 'Cache-Control: no-cache',
                    '--resolve', f'{parsed.hostname}:{port}:{pinned}',
                    '--output', str(Path(directory) / 'body'), '--write-out', '%{http_code}',
                    cell['https_url'] + '?pushok_probe_nonce=' + secrets.token_hex(12)],
                    deadline=deadline, timeout=9)
            except ProbeFailure as error:
                if str(error) == 'deadline_exceeded':
                    raise
                raise ProbeFailure('https_failed') from None
            if status != str(cell['https_status']):
                raise ProbeFailure('https_failed')
        result['https_ok'] = True
    except ProbeFailure as error:
        result['failure_code'] = str(error) if str(error) in FAILURE_CODES else 'probe_failed'
    finally:
        if before is not None:
            try:
                after = wg_counters(config, deadline)
                result.update(handshake_at=after['handshake_at'],
                    rx_delta_bytes=max(0, after['rx'] - before['rx']),
                    tx_delta_bytes=max(0, after['tx'] - before['tx']))
                if after['rx'] < before['rx'] or after['tx'] < before['tx']:
                    result['failure_code'] = result['failure_code'] or 'traffic_missing'
            except ProbeFailure as error:
                result['failure_code'] = result['failure_code'] or (str(error) if str(error) in FAILURE_CODES else 'probe_failed')
    result['finished_at'] = int(time.time())
    if not result['failure_code']:
        if not result['handshake_at']:
            result['failure_code'] = 'handshake_missing'
        elif result['finished_at'] - result['handshake_at'] > 180:
            result['failure_code'] = 'handshake_stale'
        elif not result['rx_delta_bytes'] or not result['tx_delta_bytes']:
            result['failure_code'] = 'traffic_missing'
    return result


def collect(config, sequence, deadline=None):
    deadline = deadline or Deadline(50)
    started = int(time.time())
    report = {'schema_version': 2, **{key: config[key] for key in BINDING_FIELDS},
              'endpoint': dict(config['endpoint']), 'server_public_key_sha256': hashlib.sha256(
                  _public_key(config['server_public_key'])).hexdigest(),
              'sequence': sequence, 'started_at': started, 'finished_at': started,
              'endpoint_ok': False, 'inner_ipv4': None, 'inner_ipv6': None, 'failure_code': None}
    try:
        verify_identity(config, deadline)
        for family in (4, 6):
            if config[f'inner_ipv{family}'] is not None:
                report[f'inner_ipv{family}'] = probe_family(config, family, deadline.child(20, reserve=5))
                # A server/client key or endpoint change invalidates all evidence,
                # including an earlier successful family in this report.
                try:
                    verify_identity(config, deadline)
                except ProbeFailure as error:
                    raise ProbeFailure('endpoint_changed' if str(error) == 'endpoint_mismatch' else str(error)) from None
        verify_identity(config, deadline)
        report['endpoint_ok'] = True
    except ProbeFailure as error:
        report['failure_code'] = str(error) if str(error) in FAILURE_CODES else 'probe_failed'
    report['finished_at'] = int(time.time())
    if not 0 <= report['finished_at'] - started <= 60:
        raise ProbeFailure('ProbeDurationExceeded')
    if len(json.dumps(report, separators=(',', ':'), allow_nan=False).encode()) > MAX_REPORT_BYTES:
        raise ProbeFailure('ProbeReportTooLarge')
    return report


def _write_json(path, data):
    target = Path(path)
    fd, temporary = tempfile.mkstemp(prefix='.pushok-endpoint-probe-', dir=target.parent)
    try:
        with os.fdopen(fd, 'w') as file:
            json.dump(data, file, separators=(',', ':'), allow_nan=False)
            file.write('\n')
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, target)
        directory = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def state_binding(config):
    # Both descriptive server changes and endpoint changes require enrollment
    # again in this minimal version. Do not silently follow a different target.
    return [config[key] for key in BINDING_FIELDS]


def sequence_state(config):
    path = Path(config['state_file'])
    if not path.exists() and not path.is_symlink():
        return None
    try:
        previous = json.loads(_protected_read(path))
        if (not isinstance(previous, dict) or set(previous) != {'binding', 'sequence'}
                or type(previous['sequence']) is not int or not 1 <= previous['sequence'] < 2**63 - 1
                or not isinstance(previous['binding'], list) or len(previous['binding']) != len(BINDING_FIELDS)
                or any(type(previous['binding'][i]) is not int or previous['binding'][i] < 1 for i in (1, 3, 5))
                or any(not isinstance(previous['binding'][i], str) for i in (0, 2, 4))):
            raise ValueError()
        return previous
    except (ValueError, UnicodeError):
        raise ProbeFailure('InvalidSequenceState') from None


def next_sequence(config, *, require_existing=False):
    previous = sequence_state(config)
    binding = state_binding(config)
    if require_existing and (previous is None or previous['binding'] != binding):
        raise ProbeFailure('SequenceStateRequired')
    sequence = previous['sequence'] + 1 if previous and previous['binding'] == binding else 1
    _write_json(config['state_file'], {'binding': binding, 'sequence': sequence})
    return sequence


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _api_request(data):
    """Executed in a bounded subprocess so a slow HTTP body cannot defeat the deadline."""
    token = _protected_read(data['token_file'], maximum=4096).decode('ascii').strip()
    if not re.fullmatch(r'[A-Za-z0-9_-]{32,200}', token):
        raise ProbeFailure('InvalidProbeToken')
    parsed = _safe_url(data['report_url'], report=True)
    report = data.get('report')
    url = parsed.geturl() if report is not None else parsed._replace(
        path=parsed.path.removesuffix('/report') + '/assignment').geturl()
    payload = json.dumps(report, separators=(',', ':'), allow_nan=False).encode() if report is not None else None
    request = urllib.request.Request(url, data=payload, method='POST' if report is not None else 'GET',
        headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(request, timeout=8) as response:
            if not 200 <= response.status < 300:
                raise ProbeFailure('ProbeReportRejected')
            body = response.read(MAX_CONFIG_BYTES + 1)
            if len(body) > MAX_CONFIG_BYTES:
                raise ProbeFailure('ProbeReportRejected')
            return body.decode('utf-8')
    except (OSError, UnicodeError, urllib.error.URLError):
        raise ProbeFailure('ProbeReportRejected') from None


def _authorized_request(config, deadline, *, report=None):
    data = {key: config[key] for key in ('report_url', 'token_file')}
    if report is not None:
        data['report'] = report
    try:
        return _run([sys.executable, str(Path(__file__).resolve()), '--internal-api'],
                    stdin=json.dumps(data, separators=(',', ':'), allow_nan=False), deadline=deadline, timeout=10)
    except ProbeFailure as error:
        if str(error) == 'deadline_exceeded':
            raise
        raise ProbeFailure('ProbeReportRejected') from None


def refresh_assignment(config, deadline):
    try:
        assignment = json.loads(_authorized_request(config, deadline))
    except (ValueError, UnicodeError):
        raise ProbeFailure('InvalidProbeAssignment') from None
    expected = {'schema_version': 2, **{key: config[key] for key in BINDING_FIELDS},
                'endpoint': config['endpoint']}
    # Equality alone accepts True == 1. Validate integers before comparison.
    if (not isinstance(assignment, dict) or set(assignment) != set(expected)
            or any(type(assignment[key]) is not int for key in ('schema_version', 'server_version', 'endpoint_version', 'generation'))
            or not isinstance(assignment['endpoint'], dict)
            or type(assignment['endpoint'].get('family')) is not int
            or type(assignment['endpoint'].get('port')) is not int or assignment != expected):
        raise ProbeFailure('ProbeEnrollmentChanged')


def main():
    if len(sys.argv) == 6 and sys.argv[1] == '--internal-dns':
        try:
            print(json.dumps(dns_query(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]))))
            return 0
        except Exception:
            return 2
    if len(sys.argv) == 2 and sys.argv[1] == '--internal-api':
        try:
            raw = sys.stdin.buffer.read(MAX_CONFIG_BYTES + 1)
            if len(raw) > MAX_CONFIG_BYTES:
                return 2
            print(_api_request(json.loads(raw)))
            return 0
        except Exception:
            return 2
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True)
    parser.add_argument('--report-file')
    parser.add_argument('--no-submit', action='store_true')
    parser.add_argument('--require-state', action='store_true')
    args = parser.parse_args()
    try:
        deadline = Deadline(60)
        config = load_config(args.config)
        lock_path = config['state_file'] + '.lock'
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as lock:
            metadata = os.fstat(lock.fileno())
            if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077 or not stat.S_ISREG(metadata.st_mode):
                raise ProbeFailure('UnsafeSequenceLock')
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ProbeFailure('ProbeAlreadyRunning') from None
            if not args.no_submit:
                refresh_assignment(config, deadline)
            report = collect(config, next_sequence(config, require_existing=args.require_state),
                             deadline.child(45, reserve=11 if not args.no_submit else 0))
            if args.report_file:
                _write_json(args.report_file, report)
            if not args.no_submit:
                _authorized_request(config, deadline, report=report)
            healthy = report['endpoint_ok'] and report['failure_code'] is None and any(
                report[name] is not None and report[name]['failure_code'] is None
                for name in ('inner_ipv4', 'inner_ipv6'))
            print(json.dumps({'submitted': not args.no_submit, 'sequence': report['sequence'],
                              'outer_verified': healthy, 'failure_code': report['failure_code'],
                              'inner_ipv4': None if report['inner_ipv4'] is None else report['inner_ipv4']['failure_code'],
                              'inner_ipv6': None if report['inner_ipv6'] is None else report['inner_ipv6']['failure_code']}))
            return 0 if healthy else 1
    except ProbeFailure as failure:
        print(json.dumps({'error': str(failure)}), file=sys.stderr)
        return 2
    except Exception:
        print(json.dumps({'error': 'ProbeFailed'}), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
