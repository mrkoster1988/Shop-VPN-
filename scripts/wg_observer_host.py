#!/usr/bin/env python3
"""Pull fixed observer lifecycle jobs for an explicit local prepared allowlist.

No networking bootstrap, credential rotation, arbitrary commands or installer
downloads. Host telemetry never substitutes for accepted WireGuard reports.
"""
import argparse
from contextlib import contextmanager
from copy import deepcopy
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

sys.dont_write_bytecode = True
import update_source
import wg_fleet_probe_service as guards
import wg_fleet_endpoint_probe_service as endpoint_service

POLL_SUFFIX = '/api/admin/wg-fleet/observer-hosts/poll'
MAX_BODY = 512 * 1024
MAX_INTEGER = 2**63 - 1
HOST_WORK_ROOT = Path('/var/lib/pushok-wg-observer-host-service')
RUNTIME_FILES = ('wg_fleet_probe.py', 'wg_fleet_endpoint_probe.py', 'wg_fleet_probe_transport.py')
ERROR_CODES = frozenset(('local_configuration_invalid', 'installation_changed', 'assignment_changed',
    'release_unavailable', 'release_invalid', 'downgrade_refused', 'install_failed', 'upgrade_failed',
    'recovery_failed', 'operation_interrupted', 'result_unconfirmed', 'agent_error'))
JOB_FIELDS = frozenset(('id', 'installation_id', 'action', 'release', 'state', 'error_code', 'created',
    'updated', 'fingerprint', 'binding', 'assignment', 'host_id', 'generation'))


class AgentError(Exception):
    def __init__(self, code):
        super().__init__(code if code in ERROR_CODES else 'agent_error')


class OverlappingInstallations(AgentError):
    pass


def require(value, code='local_configuration_invalid'):
    if not value:
        raise AgentError(code)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def integer(value, minimum=1):
    return type(value) is int and minimum <= value <= MAX_INTEGER


def identity(value):
    return isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', value) is not None


def uuid_value(value):
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


def hash_value(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None


def _read(path, maximum=MAX_BODY):
    return guards._read(path, maximum=maximum)


def _write(path, value):
    path = Path(path)
    guards._directory(path.parent, private=True)
    if path.exists() or path.is_symlink():
        _read(path, maximum=8 * 1024 * 1024)
    descriptor, temporary = tempfile.mkstemp(prefix='.observer-host-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(canonical(value) + b'\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        guards._fsync_directory(path.parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def load_config(path):
    path = guards._operator_path(path)
    guards._directory(path.parent, private=True)
    data = json.loads(_read(path))
    require(isinstance(data, dict) and set(data) == {'schema_version', 'host_id', 'generation',
        'poll_url', 'token_file', 'state_file', 'installations'})
    require(type(data['schema_version']) is int and data['schema_version'] == 1
            and uuid_value(data['host_id']) and integer(data['generation']))
    url = data['poll_url']
    require(isinstance(url, str) and len(url) <= 2048)
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        raise AgentError('local_configuration_invalid') from None
    require(parsed.scheme == 'https' and parsed.hostname and not parsed.username and not parsed.password
            and not parsed.query and not parsed.fragment and '\\' not in url
            and not any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url)
            and (port is None or 1 <= port <= 65535)
            and re.fullmatch(r'(?:/[A-Za-z0-9_-]+)*' + re.escape(POLL_SUFFIX), parsed.path))
    token_path, state_path = (guards._operator_path(data[key]) for key in ('token_file', 'state_file'))
    for file in (token_path, state_path):
        guards._directory(file.parent, private=True)
    require(len({path, token_path, state_path}) == 3
            and not path.is_relative_to(state_path.parent) and not token_path.is_relative_to(state_path.parent))
    protected = managed_roots()
    # Host state also owns a lock and release cache below this directory. Its
    # files and initialization marker must never enter an installed code bundle
    # or make that bundle writable through a state directory.
    require(not any(file.is_relative_to(root) for file in (path, token_path, state_path) for root in protected)
            and not any(root.is_relative_to(state_path.parent) for root in protected))
    token = _read(token_path, 4096).decode('ascii').strip()
    require(re.fullmatch('[A-Za-z0-9_-]{32,200}', token) is not None)
    require(isinstance(data['installations'], list) and len(data['installations']) <= 256)
    ids, names, configs = set(), set(), set()
    for entry in data['installations']:
        require(isinstance(entry, dict) and set(entry) == {'id', 'kind', 'name', 'config_file'})
        require(isinstance(entry['id'], str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', entry['id'])
                and entry['kind'] in ('server', 'endpoint'))
        guards._name(entry['name'])
        local = guards._operator_path(entry['config_file'])
        require(entry['id'] not in ids and (entry['kind'], entry['name']) not in names and local not in configs
                and local not in (path, token_path, state_path) and not local.is_relative_to(state_path.parent)
                and not any(local.is_relative_to(root) for root in protected))
        ids.add(entry['id'])
        names.add((entry['kind'], entry['name']))
        configs.add(local)
    layout = new_layout()
    for entry in data['installations']:
        try:
            _, observer, _ = _checked_slot(entry, data, protected, check_origin=False)
        except OverlappingInstallations:
            raise
        except Exception:
            # Malformed or missing prepared files are omitted from inventory;
            # no binding is invented merely to keep an obsolete slot visible.
            continue
        sequence_parent = Path(observer['state_file']).parent
        require(not any(file.is_relative_to(sequence_parent) for file in (path, token_path, state_path)))
        claim_layout(entry, observer, layout)
    # Only this binding is immutable. Editing the prepared allowlist never
    # initializes or resets host sequence, receipts or observer credentials.
    return data


def host_binding(config):
    return {key: config[key] for key in ('host_id', 'generation', 'poll_url')}


def marker_path(config_path, config):
    # Keep the marker outside the writable state directory, keyed by its exact
    # path. Losing that directory cannot silently create a fresh host counter.
    key = digest(str(guards._path(config['state_file'])).encode())[:32]
    return Path(config_path).parent / ('.observer-host-init-' + key + '.json')


def initial_state(config):
    return {'schema_version': 1, 'binding': host_binding(config), 'sequence': 0,
            'pending': None, 'delivery': None, 'intent': None, 'receipt': None,
            'results': [], 'releases': {}}


def _load_state(config_path, config, *, marker_required=True):
    state = json.loads(_read(config['state_file'], 8 * 1024 * 1024))
    require(isinstance(state, dict) and set(state) == set(initial_state(config))
            and type(state['schema_version']) is int and state['schema_version'] == 1
            and state['binding'] == host_binding(config) and integer(state['sequence'], 0)
            and isinstance(state['results'], list) and len(state['results']) <= 100
            and isinstance(state['releases'], dict))
    if state['pending'] is not None:
        require(isinstance(state['pending'], str) and len(state['pending'].encode()) <= MAX_BODY)
        pending = json.loads(state['pending'])
        require(isinstance(pending, dict) and pending.get('host_id') == config['host_id']
                and pending.get('generation') == config['generation'] and pending.get('sequence') == state['sequence']
                and canonical(pending).decode() == state['pending'])
    for key in ('delivery', 'intent'):
        if state[key] is not None:
            _validate_job(state[key], config)
    for receipt in [state['receipt'], *(item.get('receipt') for item in state['results'] if isinstance(item, dict))]:
        if receipt is not None:
            _validate_receipt(receipt)
    require(all(isinstance(item, dict) and set(item) == {'job_id', 'job_hash', 'receipt'}
                and uuid_value(item['job_id']) and hash_value(item['job_hash'])
                and item['receipt']['job_id'] == item['job_id'] for item in state['results']))
    for value in state['releases'].values():
        require(isinstance(value, dict) and set(value) == {'tag', 'commit', 'hashes'}
                and isinstance(value['tag'], str) and update_source.TAG.fullmatch(value['tag'])
                and isinstance(value['commit'], str) and re.fullmatch('[0-9a-f]{40}', value['commit'])
                and isinstance(value['hashes'], dict) and set(value['hashes']) == {'runner', 'transport'}
                and all(hash_value(item) for item in value['hashes'].values()))
    if marker_required:
        marker = json.loads(_read(marker_path(config_path, config)))
        require(marker == {'schema_version': 1, 'binding': host_binding(config), 'state_file': config['state_file']})
    return state


@contextmanager
def process_lock(config):
    path = Path(config['state_file']).parent / '.observer-host.lock'
    guards._directory(path.parent, private=True)
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        meta = os.fstat(descriptor)
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid() and not meta.st_mode & 0o077)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise AgentError('agent_error') from None
        yield
    finally:
        os.close(descriptor)


def initialize(config_path):
    guards._root()
    config = load_config(config_path)
    with process_lock(config):
        state_path = Path(config['state_file'])
        marker = marker_path(config_path, config)
        if marker.exists() or marker.is_symlink():
            _load_state(config_path, config)  # A marker without state fails closed.
            return {'state': 'already_initialized', 'host_id': config['host_id'], 'generation': config['generation']}
        if state_path.exists() or state_path.is_symlink():
            require(_load_state(config_path, config, marker_required=False) == initial_state(config))
        else:
            _write(state_path, initial_state(config))
        guards._create(marker, canonical({'schema_version': 1, 'binding': host_binding(config),
                                          'state_file': config['state_file']}) + b'\n', 0o600)
        return {'state': 'initialized', 'host_id': config['host_id'], 'generation': config['generation']}


def implementation(kind):
    if kind == 'endpoint':
        return endpoint_service.implementation()
    require(kind == 'server')
    spec = importlib.util.spec_from_file_location('_pushok_host_local_service', Path(__file__).with_name('wg_fleet_probe_service.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def observer_binding(config, kind):
    fields = ('server_id', 'server_version', 'probe_id', 'generation')
    if kind == 'endpoint':
        fields += ('endpoint_id', 'endpoint_version')
    return {key: config[key] for key in fields}


def managed_roots():
    services = (guards, implementation('server'), implementation('endpoint'))
    return {HOST_WORK_ROOT, Path(__file__).parent,
            *(service.WORK_ROOT for service in services), *(service.UNIT_DIR for service in services)}


def operator_inputs(entry, observer):
    paths = [Path(entry['config_file']), Path(observer['token_file'])]
    if 'metrics_ssh' in observer:
        paths += [Path(observer['metrics_ssh'][key]) for key in ('private_key_file', 'known_hosts_file')]
    return paths


def new_layout():
    return {'paths': set(), 'inodes': set(), 'bindings': set(), 'interfaces': set(), 'directories': [], 'inputs': []}


def claim_layout(entry, observer, layout):
    sequence = Path(observer['state_file'])
    lock = Path(str(sequence) + '.lock')
    paths = {sequence, lock}
    inodes = {(path.stat().st_dev, path.stat().st_ino) for path in paths if path.exists()}
    binding = observer_binding(observer, entry['kind'])
    registration = canonical({key: binding[key] for key in binding if key not in ('server_version', 'endpoint_version')})
    interface = (observer['namespace'], observer['interface'])
    inputs = operator_inputs(entry, observer)
    directory = sequence.parent
    if (paths & layout['paths'] or inodes & layout['inodes'] or registration in layout['bindings']
            or interface in layout['interfaces']
            or any(directory.is_relative_to(other) or other.is_relative_to(directory) for other in layout['directories'])
            or any(path.is_relative_to(directory) for path in layout['inputs'])
            or any(path.is_relative_to(other) for path in inputs for other in layout['directories'])):
        raise OverlappingInstallations('local_configuration_invalid')
    layout['paths'].update(paths)
    layout['inodes'].update(inodes)
    layout['bindings'].add(registration)
    layout['interfaces'].add(interface)
    layout['directories'].append(directory)
    layout['inputs'].extend(inputs)


def _checked_slot(entry, host_config, protected=None, *, check_origin=True):
    service = implementation(entry['kind'])
    observer, config_hash = service._configuration(entry['config_file'])
    suffix = ('/api/admin/wg-fleet/probes/report' if entry['kind'] == 'server'
              else '/api/admin/wg-fleet/endpoint-probes/report')
    state_parent = Path(host_config['state_file']).parent
    sequence_parent = Path(observer['state_file']).parent
    paths = [*operator_inputs(entry, observer), Path(observer['state_file'])]
    protected = protected if protected is not None else managed_roots()
    if (any(path.is_relative_to(root) for path in paths for root in protected)
            or any(root.is_relative_to(sequence_parent) for root in protected)
            or any(path.is_relative_to(state_parent) for path in paths)
            or state_parent.is_relative_to(sequence_parent) or sequence_parent.is_relative_to(state_parent)
            or state_parent.is_relative_to(Path(entry['config_file']).parent)
            or Path(host_config['token_file']).is_relative_to(sequence_parent)):
        raise OverlappingInstallations('local_configuration_invalid')
    if check_origin:
        require(observer['report_url'] == host_config['poll_url'].removesuffix(POLL_SUFFIX) + suffix)
    return service, observer, config_hash


def inventory(config, state):
    reports, contexts, invalid = [], {}, []
    layout = new_layout()
    for entry in config['installations']:
        try:
            service, observer, config_hash = _checked_slot(entry, config)
            binding = observer_binding(observer, entry['kind'])
            claim_layout(entry, observer, layout)
            pending = service._upgrade_pending(entry['name'])
            if pending:
                service._read_upgrade(entry['name'])
                manifest, paths, infos = None, service._locations(entry['name'])[1], {}
                managed_hash = digest(_read(service._upgrade_path(entry['name']), 4 * 1024 * 1024))
                status = 'recovery_required'
            else:
                manifest, paths, infos = service._owned(entry['name'])
                managed_hash = digest(_read(paths['manifest'])) if manifest else None
                status = 'installed' if manifest else 'prepared'
            if manifest:
                require(manifest['config'] == entry['config_file'] and manifest['config_sha256'] == config_hash)
            operator_hashes = service._operator_hashes(entry['config_file'], observer)
            fingerprint = digest(canonical({'id': entry['id'], 'kind': entry['kind'], 'name': entry['name'],
                'binding': binding, 'config': config_hash, 'inputs': operator_hashes, 'managed': managed_hash}))
            saved = state['releases'].get(entry['id'])
            release = None
            if manifest and isinstance(saved, dict) and saved.get('hashes') == {
                    key: manifest['hashes'].get(key) for key in ('runner', 'transport')}:
                release = saved.get('tag')
            timer = infos.get('timer', {})
            report = {'id': entry['id'], 'kind': entry['kind'], 'name': entry['name'], 'binding': binding,
                'fingerprint': fingerprint, 'status': status, 'release': release,
                'timer_enabled': timer.get('UnitFileState') in ('enabled', 'enabled-runtime') if manifest else None,
                'timer_active': timer.get('ActiveState') == 'active' if manifest else None, 'error_code': None}
            reports.append(report)
            contexts[entry['id']] = (entry, service, observer, manifest, report)
        except OverlappingInstallations:
            raise
        except Exception:
            # An unreadable binding cannot be invented. Omission from this full
            # inventory preserves the server's old job and marks the slot absent.
            invalid.append({'id': entry['id'], 'error_code': 'local_configuration_invalid'})
    return reports, contexts, invalid


def _cache_receipt(directory, tag, commit=None):
    guards._directory(directory, private=True)
    require({p.name for p in directory.iterdir()} == {'release.json', *RUNTIME_FILES}, 'release_invalid')
    receipt = json.loads(_read(directory / 'release.json'))
    require(isinstance(receipt, dict) and set(receipt) == {'schema_version', 'tag', 'commit', 'hashes'}
            and type(receipt['schema_version']) is int and receipt['schema_version'] == 1
            and receipt['tag'] == tag and isinstance(receipt['commit'], str)
            and re.fullmatch('[0-9a-f]{40}', receipt['commit'])
            and (commit is None or receipt['commit'] == commit)
            and isinstance(receipt['hashes'], dict) and set(receipt['hashes']) == set(RUNTIME_FILES), 'release_invalid')
    for name in RUNTIME_FILES:
        raw = _read(directory / name, 1024 * 1024)
        require(hash_value(receipt['hashes'][name]) and digest(raw) == receipt['hashes'][name], 'release_invalid')
        try:
            compile(raw, name, 'exec', dont_inherit=True)
        except (ValueError, SyntaxError):
            raise AgentError('release_invalid') from None
    return receipt


def runtime_release(config, tag):
    try:
        update_source.version(tag)
        commit = update_source.resolve(tag)
    except AgentError:
        raise
    except ValueError:
        raise AgentError('release_invalid') from None
    except Exception:
        raise AgentError('release_unavailable') from None
    cache = Path(config['state_file']).parent / 'release-cache'
    if not cache.exists() and not cache.is_symlink():
        cache.mkdir(mode=0o700)
        guards._fsync_directory(cache.parent)
    guards._directory(cache, private=True)
    destination = cache / tag
    if destination.exists() or destination.is_symlink():
        try:
            return destination, _cache_receipt(destination, tag, commit)
        except Exception:
            raise AgentError('release_invalid') from None
    try:
        with tempfile.TemporaryDirectory(prefix='.download-', dir=cache) as temporary:
            temporary = Path(temporary)
            source, received_commit = update_source.fetch(tag, temporary / 'source')
            require(received_commit == commit, 'release_invalid')
            staged = temporary / 'runtime'
            staged.mkdir(mode=0o700)
            hashes = {}
            for name in RUNTIME_FILES:
                raw = guards._read(source / 'scripts' / name, private=False)
                compile(raw, name, 'exec', dont_inherit=True)
                guards._create(staged / name, raw, 0o600)
                hashes[name] = digest(raw)
            receipt = {'schema_version': 1, 'tag': tag, 'commit': commit, 'hashes': hashes}
            guards._create(staged / 'release.json', canonical(receipt) + b'\n', 0o600)
            _cache_receipt(staged, tag, commit)
            os.rename(staged, destination)
            guards._fsync_directory(cache)
        return destination, receipt
    except AgentError:
        raise
    except (ValueError, SyntaxError, FileNotFoundError):
        raise AgentError('release_invalid') from None
    except Exception:
        raise AgentError('release_unavailable') from None


def _validate_receipt(receipt):
    require(isinstance(receipt, dict) and set(receipt) == {'job_id', 'state', 'error_code'}
            and uuid_value(receipt['job_id']) and receipt['state'] in ('succeeded', 'failed', 'interrupted')
            and (receipt['error_code'] is None or receipt['error_code'] in ERROR_CODES), 'agent_error')


def _validate_job(job, config):
    require(isinstance(job, dict) and set(job) == JOB_FIELDS and uuid_value(job['id'])
            and isinstance(job['installation_id'], str)
            and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', job['installation_id'])
            and job['action'] in ('install', 'upgrade', 'recover') and job['state'] == 'delivered'
            and job['error_code'] is None and integer(job['created'], 0) and integer(job['updated'], 0)
            and job['host_id'] == config['host_id'] and type(job['generation']) is int
            and job['generation'] == config['generation'] and hash_value(job['fingerprint'])
            and isinstance(job['binding'], dict) and isinstance(job['assignment'], dict), 'agent_error')
    if job['action'] == 'recover':
        require(job['release'] is None, 'agent_error')
    else:
        try:
            update_source.version(job['release'])
        except Exception:
            raise AgentError('agent_error') from None
    binding = job['binding']
    basic = {'server_id', 'server_version', 'probe_id', 'generation'}
    require(set(binding) in (basic, basic | {'endpoint_id', 'endpoint_version'})
            and all(integer(value) if key.endswith('version') or key == 'generation' else identity(value)
                    for key, value in binding.items()), 'agent_error')


def _assignment(service, observer, kind, expected):
    config = deepcopy(observer)
    try:
        if kind == 'server':
            service.probe.refresh_assignment(config)
            actual = observer_binding(config, kind)
        else:
            service.probe.refresh_assignment(config, service.probe.Deadline(15))
            actual = {'schema_version': 2, **observer_binding(config, kind), 'endpoint': config['endpoint']}
        require(canonical(actual) == canonical(expected), 'assignment_changed')
    except Exception:
        raise AgentError('assignment_changed') from None


def execute_job(config, state, job):
    _, contexts, _ = inventory(config, state)
    context = contexts.get(job['installation_id'])
    require(context is not None, 'local_configuration_invalid')
    entry, service, observer, manifest, report = context
    require(report['fingerprint'] == job['fingerprint'] and report['binding'] == job['binding'], 'installation_changed')
    action = job['action']
    candidate = None
    if action in ('install', 'upgrade'):
        require(report['status'] == ('prepared' if action == 'install' else 'installed'), 'installation_changed')
        if report['release'] is not None:
            require(update_source.version(job['release']) >= update_source.version(report['release']), 'downgrade_refused')
        directory, candidate = runtime_release(config, job['release'])
        # The installed trusted service and its config parser remain in use.
        # Candidate source files are never imported by the host manager.
        service.SOURCE = directory / ('wg_fleet_probe.py' if entry['kind'] == 'server' else 'wg_fleet_endpoint_probe.py')
        service.HELPER_SOURCE = directory / 'wg_fleet_probe_transport.py'
    else:
        require(report['status'] == 'recovery_required', 'installation_changed')
    _, current_contexts, _ = inventory(config, state)
    current = current_contexts.get(entry['id'])
    require(current and current[4]['fingerprint'] == job['fingerprint'], 'installation_changed')
    _assignment(service, observer, entry['kind'], job['assignment'])
    try:
        if action == 'install':
            result = service.install(entry['name'], entry['config_file'])
        elif action == 'upgrade':
            result = service.upgrade(entry['name'])
        else:
            result = service.recover(entry['name'])
    except Exception:
        raise AgentError({'install': 'install_failed', 'upgrade': 'upgrade_failed', 'recover': 'recovery_failed'}[action]) from None
    if candidate:
        current_manifest, _, _ = service._owned(entry['name'])
        state['releases'][entry['id']] = {'tag': candidate['tag'], 'commit': candidate['commit'],
            'hashes': {key: current_manifest['hashes'][key] for key in ('runner', 'transport')}}
    return result


def _post(config, raw):
    token = _read(config['token_file'], 4096).decode('ascii').strip()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), update_source.NoRedirect())
    request = urllib.request.Request(config['poll_url'], data=raw, method='POST',
        headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
                 'User-Agent': 'Pushok-Observer-Host/1'})
    try:
        with opener.open(request, timeout=20) as response:
            require(response.status == 200, 'agent_error')
            started = time.monotonic()
            chunks, total = [], 0
            while True:
                part = response.read(65536)
                if not part:
                    break
                total += len(part)
                require(total <= MAX_BODY and time.monotonic() - started < 30, 'agent_error')
                chunks.append(part)
            return json.loads(b''.join(chunks))
    except Exception:
        raise AgentError('agent_error') from None


def _save(config, state):
    _write(config['state_file'], state)


def _finish_job(config, state, job, status, error_code):
    receipt = {'job_id': job['id'], 'state': status, 'error_code': error_code}
    state['receipt'] = receipt
    state['intent'] = None
    state['delivery'] = None
    record = {'job_id': job['id'], 'job_hash': digest(canonical(job)), 'receipt': receipt}
    state['results'] = [item for item in state['results'] if item['job_id'] != job['id']][-99:] + [record]
    _save(config, state)


def _poll(config, state):
    if state['pending'] is None:
        require(state['sequence'] < MAX_INTEGER, 'agent_error')
        reports, _, _ = inventory(config, state)
        state['sequence'] += 1
        request = {'schema_version': 1, 'host_id': config['host_id'], 'generation': config['generation'],
            'sequence': state['sequence'], 'installations': reports, 'receipt': state['receipt']}
        raw = canonical(request)
        require(len(raw) <= MAX_BODY, 'agent_error')
        state['pending'] = raw.decode()
        _save(config, state)  # Exact bytes and counter durable before HTTP.
    raw = state['pending'].encode()
    request = json.loads(raw)
    response = _post(config, raw)
    require(isinstance(response, dict) and set(response) == {'schema_version', 'host_id', 'generation',
        'sequence', 'ack_job_id', 'job'} and type(response['schema_version']) is int and response['schema_version'] == 1
        and response['host_id'] == config['host_id'] and type(response['generation']) is int
        and response['generation'] == config['generation'] and type(response['sequence']) is int
        and response['sequence'] == request['sequence'], 'agent_error')
    expected_ack = request['receipt']['job_id'] if request['receipt'] else None
    require(response['ack_job_id'] == expected_ack, 'agent_error')
    job = response['job']
    if job is not None:
        _validate_job(job, config)
        if state['delivery'] is not None:
            require(canonical(job) == canonical(state['delivery']), 'agent_error')
        known = next((item for item in state['results'] if item['job_id'] == job['id']), None)
        require(known is None or known['job_hash'] == digest(canonical(job)), 'agent_error')
    if expected_ack and state['receipt'] and state['receipt']['job_id'] == expected_ack:
        state['receipt'] = None
    state['pending'] = None
    state['delivery'] = job
    _save(config, state)
    return job


def run(config_path):
    guards._root()
    config = load_config(config_path)
    with process_lock(config):
        state = _load_state(config_path, config)
        if state['intent'] is not None:
            _finish_job(config, state, state['intent'], 'interrupted', 'operation_interrupted')
        job = _poll(config, state)
        if job is None:
            # A recovered intent may post its receipt only after replaying the
            # exact older request that was pending at the moment of interruption.
            if state['receipt'] is not None:
                _poll(config, state)
            return {'state': 'polled', 'host_id': config['host_id'], 'sequence': state['sequence']}
        cached = next((item for item in state['results'] if item['job_id'] == job['id']), None)
        if cached:
            state['receipt'] = cached['receipt']
            state['delivery'] = None
            _save(config, state)
        else:
            require(state['receipt'] is None, 'agent_error')
            state['intent'] = job
            state['delivery'] = None
            _save(config, state)  # Never execute again after an unacknowledged intent.
            try:
                execute_job(config, state, job)
            except AgentError as error:
                _finish_job(config, state, job, 'failed', str(error))
            except Exception:
                _finish_job(config, state, job, 'failed', 'agent_error')
            else:
                _finish_job(config, state, job, 'succeeded', None)
        receipt = dict(state['receipt'])
        _poll(config, state)  # ACK at most this job; a new delivery waits for next run.
        return {'state': 'reported', 'host_id': config['host_id'], 'sequence': state['sequence'], 'receipt': receipt}


def status(config_path):
    config = load_config(config_path)
    state_path = Path(config['state_file'])
    marker = marker_path(config_path, config)
    initialized = state_path.exists() or state_path.is_symlink() or marker.exists() or marker.is_symlink()
    state = _load_state(config_path, config) if initialized else initial_state(config)
    reports, _, invalid = inventory(config, state)
    return {'state': 'ready' if initialized else 'initialization_required', 'host_id': config['host_id'],
        'generation': config['generation'], 'sequence': state['sequence'], 'pending_request': state['pending'] is not None,
        'pending_job': (state['intent'] or state['delivery'] or {}).get('id'),
        'pending_receipt': state['receipt']['job_id'] if state['receipt'] else None,
        'installations': reports, 'invalid_installations': invalid, 'health': 'not_verified_by_host_agent'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('init', 'plan', 'run', 'status'))
    parser.add_argument('--config', required=True)
    args = parser.parse_args(argv)
    try:
        result = {'init': initialize, 'plan': status, 'run': run, 'status': status}[args.command](args.config)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except AgentError as error:
        code = str(error)
    except Exception:
        code = 'local_configuration_invalid'
    print(json.dumps({'state': 'failed', 'error_code': code}), file=sys.stderr)
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
