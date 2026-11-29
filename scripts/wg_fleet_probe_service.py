#!/usr/bin/env python3
"""Manage a periodic external WG probe on an already prepared monitoring host.

Never configures networking, enrolls peers, changes tokens or resets sequence.
Plan/status/upgrade-plan are read-only. Bundle upgrades retain the installation,
credentials and sequence, with a durable journal for interrupted replacements.
All operator-supplied files remain in place.
"""
import argparse
import base64
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

import wg_fleet_probe as probe

UNIT_DIR = Path('/etc/systemd/system')
SEARCH_DIRS = [UNIT_DIR, Path('/run/systemd/system'), Path('/usr/local/lib/systemd/system'),
               Path('/usr/lib/systemd/system'), Path('/lib/systemd/system')]
WORK_ROOT = Path('/var/lib/pushok-wg-probe-services')
PRIVATE_TMP_ROOTS = (Path('/tmp'), Path('/var/tmp'))
SOURCE = Path(__file__).with_name('wg_fleet_probe.py')
HELPER_SOURCE = Path(__file__).with_name('wg_fleet_probe_transport.py')
MARK = '# Managed by Pushok wg_fleet_probe_service.py'


class Rejected(Exception):
    pass


def require(value, code):
    if not value:
        raise Rejected(code)


def _root():
    require(os.geteuid() == 0, 'RootRequired')


def _path(value):
    value = str(value)
    require(bool(re.fullmatch(r'/[A-Za-z0-9_./-]+', value))
            and '..' not in Path(value).parts and '//' not in value, 'UnsafePath')
    return Path(value)


def _operator_path(value):
    path = _path(value)
    require(not any(path.is_relative_to(root) for root in PRIVATE_TMP_ROOTS), 'PrivateTmpPathUnsupported')
    return path


def _chain(path):
    """Reject symlinks and writable/untrusted ancestors, including source code."""
    path = _path(path)
    for folder in reversed((path, *path.parents)):
        metadata = folder.lstat()
        require(stat.S_ISDIR(metadata.st_mode) and not folder.is_symlink()
                and metadata.st_uid in (0, os.geteuid()), 'UnsafeDirectory')
        # A sticky global temp directory cannot replace a private owned child.
        require(not metadata.st_mode & 0o022 or bool(metadata.st_mode & stat.S_ISVTX), 'UnsafeDirectory')
    return path


def _directory(path, *, private=False):
    path = _chain(path)
    metadata = path.stat()
    if private:
        require(metadata.st_uid == os.geteuid() and stat.S_IMODE(metadata.st_mode) == 0o700, 'PrivateDirectoryRequired')
    return path


def _read(path, *, private=True, maximum=1024 * 1024):
    path = _path(path)
    _chain(path.parent)
    metadata = path.lstat()
    require(stat.S_ISREG(metadata.st_mode) and not path.is_symlink()
            and metadata.st_uid == os.geteuid() and not metadata.st_mode & 0o022, 'UnsafeFile')
    if private:
        return probe._protected_read(path, maximum=maximum)
    with path.open('rb') as file:
        raw = file.read(maximum + 1)
    require(len(raw) <= maximum, 'FileTooLarge')
    return raw


def _name(value):
    require(isinstance(value, str) and bool(re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,31}', value)), 'InvalidInstanceName')
    return value


def _locations(name):
    name = _name(name)
    stem = 'pushok-wg-probe-' + name
    work = WORK_ROOT / name
    return work, {'runner': work / 'wg_fleet_probe.py', 'manifest': work / 'manifest.json',
                  'transport': work / 'wg_fleet_probe_transport.py',
                  'service': UNIT_DIR / (stem + '.service'), 'timer': UNIT_DIR / (stem + '.timer')}


def _upgrade_path(name):
    return WORK_ROOT / ('.upgrade-' + _name(name) + '.json')


def _upgrade_pending(name):
    path = _upgrade_path(name)
    return path.exists() or path.is_symlink()


def _configuration(config_path):
    config_path = _operator_path(config_path)
    raw = _read(config_path)
    config = probe.load_config(config_path)
    paths = [config_path, _operator_path(config['token_file']), _operator_path(config['state_file']),
             _operator_path(config['metrics_ssh']['private_key_file']), _operator_path(config['metrics_ssh']['known_hosts_file'])]
    require(all(not path.is_relative_to(WORK_ROOT) for path in paths), 'OperatorFilesMustStayOutsideManagedDirectory')
    require(len(set(paths)) == len(paths), 'DistinctLocalFilesRequired')
    for path in paths:
        _directory(path.parent, private=True)
        _read(path)
    require(len({(path.stat().st_dev, path.stat().st_ino) for path in paths}) == len(paths), 'DistinctLocalFilesRequired')
    token = probe._protected_read(config['token_file'], maximum=4096).decode('ascii').strip()
    require(bool(re.fullmatch(r'[A-Za-z0-9_-]{32,512}', token)), 'InvalidProbeToken')
    state_parent = paths[2].parent
    require(all(not path.is_relative_to(state_parent) for path in (paths[0], *paths[3:], paths[1])), 'SeparateSequenceDirectoryRequired')
    require(not WORK_ROOT.is_relative_to(state_parent) and not UNIT_DIR.is_relative_to(state_parent),
            'SeparateSequenceDirectoryRequired')
    previous = probe.sequence_state(config)
    binding = [config[field] for field in ('server_id', 'generation', 'probe_id')]
    require(previous is not None and previous['binding'] == binding, 'InitializeSequenceWithNoSubmitFirst')
    lock = Path(config['state_file'] + '.lock')
    if lock.exists() or lock.is_symlink():
        _read(lock)
    return config, hashlib.sha256(raw).hexdigest()


def _units(name, config_path, state_file, interval):
    require(type(interval) is int and 30 <= interval <= 60, 'IntervalMustBe30To60Seconds')
    work, paths = _locations(name)
    service = '\n'.join([MARK, '[Unit]', 'Description=Pushok external WireGuard probe ' + name,
        'Wants=network-online.target', 'After=network-online.target', '[Service]', 'Type=oneshot',
        'User=root', 'Group=root', 'UMask=0077',
        'ExecStart=/usr/bin/python3 ' + str(paths['runner']) + ' --config ' + str(_path(config_path)) + ' --require-state',
        'TimeoutStartSec=90', 'KillMode=control-group', 'NoNewPrivileges=true', 'PrivateTmp=true',
        'ProtectSystem=strict', 'ReadWritePaths=' + str(_path(state_file).parent),
        'StandardOutput=journal', 'StandardError=journal', ''])
    timer = '\n'.join([MARK, '[Unit]', 'Description=Periodic Pushok WireGuard probe ' + name,
        '[Timer]', 'OnBootSec=30s', 'OnUnitInactiveSec=' + str(interval) + 's',
        'RandomizedDelaySec=5s', 'AccuracySec=1s', 'Unit=' + paths['service'].name,
        '[Install]', 'WantedBy=timers.target', ''])
    return {'service': service.encode(), 'timer': timer.encode()}


def _systemctl(arguments):
    try:
        result = subprocess.run(['/usr/bin/systemctl', *arguments], capture_output=True,
                                text=True, timeout=30, check=False, env=probe.ENV)
    except (OSError, subprocess.SubprocessError):
        raise Rejected('SystemdUnavailable') from None
    if result.returncode and not ('show' in arguments and 'LoadState=not-found' in result.stdout):
        raise Rejected('SystemdCommandFailed')
    require(len(result.stdout) < 65536, 'InvalidSystemdResponse')
    return result.stdout


def _info(unit):
    fields = ('LoadState,FragmentPath,DropInPaths,UnitFileState,ActiveState,Result,'
              'ExecMainStatus,ExecMainStartTimestamp,MainPID,ControlPID')
    return dict(line.split('=', 1) for line in _systemctl(['show', unit, '--property=' + fields]).splitlines() if '=' in line)


def _bundle_kinds(manifest):
    return ('runner',) + (('transport',) if manifest['schema_version'] == 2 else ())


def _manifest(name, raw):
    manifest = json.loads(raw)
    require(isinstance(manifest, dict) and set(manifest) == {
        'schema_version', 'name', 'config', 'config_sha256', 'state_file', 'interval_seconds', 'hashes'}
        and type(manifest['schema_version']) is int and manifest['schema_version'] in (1, 2)
        and manifest['name'] == name and isinstance(manifest['hashes'], dict)
        and set(manifest['hashes']) == {'service', 'timer', *_bundle_kinds(manifest)}
        and all(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value)
                for value in (manifest['config_sha256'], *manifest['hashes'].values())), 'InvalidManifest')
    _operator_path(manifest['config'])
    _operator_path(manifest['state_file'])
    _units(name, manifest['config'], manifest['state_file'], manifest['interval_seconds'])
    return manifest


def _unit_ownership(name, manifest, paths):
    """Check resolved units separately, also during interrupted bundle replacement."""
    infos = {}
    for kind in ('service', 'timer'):
        unit = paths[kind]
        for directory in SEARCH_DIRS:
            candidate = directory / unit.name
            if candidate != unit and (candidate.exists() or candidate.is_symlink()):
                raise Rejected('ForeignUnit')
            dropins = directory / (unit.name + '.d')
            require(not dropins.exists() and not dropins.is_symlink(), 'ForeignUnitDropIns')
        info = _info(unit.name)
        require(not info.get('DropInPaths'), 'ForeignUnitDropIns')
        require(info.get('UnitFileState') not in ('masked', 'masked-runtime', 'linked', 'linked-runtime', 'alias'), 'ForeignUnit')
        if manifest is None:
            require(not unit.exists() and not unit.is_symlink() and not info.get('FragmentPath')
                    and info.get('LoadState') == 'not-found', 'ForeignUnit')
        else:
            require(info.get('FragmentPath', '') in ('', str(unit)), 'ForeignUnit')
        infos[kind] = info
    return infos


def _owned(name, *, allow_upgrade=False):
    """Validate complete artifacts and systemd's resolved units, never a marker alone."""
    work, paths = _locations(name)
    require(allow_upgrade or not _upgrade_pending(name), 'UpgradeRecoveryRequired')
    _directory(UNIT_DIR)
    manifest = None
    if work.exists() or work.is_symlink():
        _directory(work, private=True)
        manifest = _manifest(name, _read(paths['manifest']))
        bundle = _bundle_kinds(manifest)
        require({path.name for path in work.iterdir()} == {'manifest.json', *(paths[kind].name for kind in bundle)},
                'UnknownManagedDirectory')
        expected_units = _units(name, manifest['config'], manifest['state_file'], manifest['interval_seconds'])
        for kind in (*bundle, 'service', 'timer'):
            raw = _read(paths[kind], private=kind in bundle)
            require(hashlib.sha256(raw).hexdigest() == manifest['hashes'][kind], 'ManagedFileChanged')
            if kind in expected_units:
                require(raw == expected_units[kind], 'ManagedUnitChanged')
    infos = _unit_ownership(name, manifest, paths)
    return manifest, paths, infos


def plan(name, config_path, interval=60):
    config, digest = _configuration(config_path)
    manifest, paths, _ = _owned(name)
    payloads = _units(name, config_path, config['state_file'], interval)
    payloads['runner'] = _read(SOURCE, private=False)
    payloads['transport'] = _read(HELPER_SOURCE, private=False)
    desired = {'schema_version': 2, 'name': name, 'config': str(_path(config_path)),
               'config_sha256': digest, 'state_file': config['state_file'], 'interval_seconds': interval,
               'hashes': {key: hashlib.sha256(value).hexdigest() for key, value in payloads.items()}}
    require(manifest is None or manifest == desired, 'ManagedInstallationChangedRemoveThenInstall')
    return {'state': 'already_installed' if manifest else 'planned', 'name': name,
            'service': paths['service'].name, 'timer': paths['timer'].name,
            'interval_seconds': interval, 'config': str(_path(config_path)),
            'state_file': config['state_file'], 'probe_started': False}, desired, payloads


def _fsync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _create(path, raw, mode):
    """Publish a completely written file without ever replacing an existing path."""
    descriptor, temporary = tempfile.mkstemp(prefix='.pushok-probe-install-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as output:
            os.fchmod(output.fileno(), mode)
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
        os.link(temporary, path, follow_symlinks=False)
        _fsync_directory(path.parent)
    finally:
        os.unlink(temporary)


@contextmanager
def _lock():
    if not WORK_ROOT.exists() and not WORK_ROOT.is_symlink():
        _chain(WORK_ROOT.parent)
        WORK_ROOT.mkdir(mode=0o700)
    _directory(WORK_ROOT, private=True)
    descriptor = os.open(WORK_ROOT / '.install.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        metadata = os.fstat(descriptor)
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid()
                and not metadata.st_mode & 0o077, 'UnsafeInstallLock')
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Rejected('InstallerAlreadyRunning') from None
        yield
    finally:
        os.close(descriptor)


def install(name, config_path, interval=60):
    _root()
    plan(name, config_path, interval)  # Reject foreign/config problems before writes.
    with _lock():
        result, manifest, payloads = plan(name, config_path, interval)
        if result['state'] == 'already_installed':
            return result  # Do not restart a running probe, rotate credentials or reset state.
        work, paths = _locations(name)
        work.mkdir(mode=0o700)
        created = []
        starting = False
        try:
            for kind in ('transport', 'runner', 'service', 'timer'):
                _create(paths[kind], payloads[kind], 0o700 if kind in ('runner', 'transport') else 0o644)
                created.append((paths[kind], payloads[kind]))
            raw_manifest = (json.dumps(manifest, sort_keys=True) + '\n').encode()
            _create(paths['manifest'], raw_manifest, 0o600)
            created.append((paths['manifest'], raw_manifest))
            _fsync_directory(work.parent)
            _systemctl(['daemon-reload'])
            _owned(name)  # Recheck resolved fragments/drop-ins before activating anything.
            _, digest = _configuration(config_path)
            require(digest == manifest['config_sha256'], 'ConfigurationChangedDuringInstall')
            starting = True
            _systemctl(['enable', '--now', paths['timer'].name])
        except Exception:
            # Only roll back files we created, still byte-identical and owned.
            try:
                for path, raw in created:
                    require(_read(path, private=path.parent == work) == raw, 'InstallationRecoveryRequired')
                if starting:
                    _owned(name)
                    _systemctl(['disable', '--now', paths['timer'].name])
                    _systemctl(['stop', paths['service'].name])
                for path, _ in reversed(created):
                    path.unlink()
                    _fsync_directory(path.parent)
                work.rmdir()
                _fsync_directory(WORK_ROOT)
                _systemctl(['daemon-reload'])
            except Exception:
                raise Rejected('InstallationRecoveryRequired') from None
            raise Rejected('InstallationFailedRolledBack') from None
        return {**result, 'state': 'installed', 'timer_enabled': True,
                'probe_started': 'scheduled', 'health': 'not_verified_by_installer'}


def _operator_hashes(config_path, config):
    paths = [config_path, config['token_file']]
    if 'metrics_ssh' in config:
        paths.extend(config['metrics_ssh'][key] for key in ('private_key_file', 'known_hosts_file'))
    return {str(path): hashlib.sha256(_read(path)).hexdigest() for path in paths}


def _timer_state(info):
    require(info.get('UnitFileState') in ('enabled', 'enabled-runtime', 'disabled')
            and info.get('ActiveState') in ('active', 'inactive'), 'TimerStateUnsupported')
    return {'unit_file_state': info['UnitFileState'], 'active': info['ActiveState'] == 'active'}


def _candidate_hashes(record):
    # A pending journal from the first, single-file implementation remains
    # recoverable after installing this newer service-management script.
    return ({'runner': record['candidate_sha256']} if record['schema_version'] == 1
            else record['candidate_hashes'])


def _candidate_manifest(manifest, candidates):
    changed = {**manifest, 'schema_version': 2 if 'transport' in candidates else 1,
               'hashes': {**manifest['hashes'], **candidates}}
    return (json.dumps(changed, sort_keys=True) + '\n').encode()


def _upgrade_prepare(name):
    manifest, paths, infos = _owned(name)
    require(manifest is not None, 'InstallationRequired')
    config, digest = _configuration(manifest['config'])
    require(digest == manifest['config_sha256'] and config['state_file'] == manifest['state_file'],
            'ConfigurationChangedRemoveThenInstall')
    payloads = {}
    for kind, source in (('transport', HELPER_SOURCE), ('runner', SOURCE)):
        payloads[kind] = _read(source, private=False)
        try:
            compile(payloads[kind], str(source), 'exec', dont_inherit=True)
        except (SyntaxError, ValueError):
            raise Rejected('InvalidRunnerSource' if kind == 'runner' else 'InvalidTransportSource') from None
    candidates = {kind: hashlib.sha256(raw).hexdigest() for kind, raw in payloads.items()}
    previous = probe.sequence_state(config)
    timer = _timer_state(infos['timer'])
    old_manifest = _read(paths['manifest'])
    old_payloads = {kind: _read(paths[kind]) for kind in _bundle_kinds(manifest)}
    new_manifest = _candidate_manifest(manifest, candidates)
    record = {'schema_version': 2, 'name': name,
              'old_manifest': base64.b64encode(old_manifest).decode(),
              'old_payloads': {kind: base64.b64encode(raw).decode() for kind, raw in old_payloads.items()},
              'candidate_hashes': candidates, 'timer': timer,
              'sequence_binding': previous['binding'], 'sequence_minimum': previous['sequence'],
              'operator_hashes': _operator_hashes(manifest['config'], config)}
    installed = {kind: manifest['hashes'][kind] for kind in _bundle_kinds(manifest)}
    result = {'state': 'up_to_date' if manifest['schema_version'] == 2 and installed == candidates else 'upgrade_available',
              'name': name, 'installed_sha256': manifest['hashes']['runner'],
              'candidate_sha256': candidates['runner'],
              'installed_schema_version': manifest['schema_version'], 'candidate_schema_version': 2,
              'installed_hashes': installed, 'candidate_hashes': candidates,
              'timer_enabled': timer['unit_file_state'] != 'disabled',
              'timer_active': timer['active'], 'configuration_and_sequence': 'preserved',
              'health': 'not_verified_by_installer'}
    return result, record, payloads, new_manifest


def upgrade_plan(name):
    return _upgrade_prepare(name)[0]


def _read_upgrade(name):
    _directory(WORK_ROOT, private=True)
    raw = _read(_upgrade_path(name), maximum=4 * 1024 * 1024)
    record = json.loads(raw)
    require(isinstance(record, dict) and type(record.get('schema_version')) is int
            and record['schema_version'] in (1, 2), 'InvalidUpgradeJournal')
    bundle_keys = {'old_runner', 'candidate_sha256'} if record['schema_version'] == 1 else {'old_payloads', 'candidate_hashes'}
    require(set(record) == {
        'schema_version', 'name', 'old_manifest', 'timer', 'sequence_binding',
        'sequence_minimum', 'operator_hashes', *bundle_keys}
        and record['name'] == name
        and isinstance(record['timer'], dict) and set(record['timer']) == {'unit_file_state', 'active'}
        and record['timer']['unit_file_state'] in ('enabled', 'enabled-runtime', 'disabled')
        and type(record['timer']['active']) is bool
        and isinstance(record['sequence_binding'], list)
        and type(record['sequence_minimum']) is int and 1 <= record['sequence_minimum'] < 2**63 - 1
        and isinstance(record['operator_hashes'], dict), 'InvalidUpgradeJournal')
    candidates = _candidate_hashes(record)
    require(isinstance(candidates, dict)
            and set(candidates) == ({'runner'} if record['schema_version'] == 1 else {'runner', 'transport'})
            and all(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value)
                    for value in candidates.values()), 'InvalidUpgradeJournal')
    encoded = {'runner': record['old_runner']} if record['schema_version'] == 1 else record['old_payloads']
    require(isinstance(encoded, dict) and set(encoded) in ({'runner'}, {'runner', 'transport'}), 'InvalidUpgradeJournal')
    try:
        old_payloads = {kind: base64.b64decode(value, validate=True) for kind, value in encoded.items()}
        old_manifest = base64.b64decode(record['old_manifest'], validate=True)
    except (TypeError, ValueError):
        raise Rejected('InvalidUpgradeJournal') from None
    require(all(len(raw) <= 1024 * 1024 for raw in (*old_payloads.values(), old_manifest)), 'InvalidUpgradeJournal')
    manifest = _manifest(name, old_manifest)
    require(set(old_payloads) == set(_bundle_kinds(manifest))
            and (record['schema_version'] != 1 or manifest['schema_version'] == 1)
            and all(hashlib.sha256(content).hexdigest() == manifest['hashes'][kind]
                    for kind, content in old_payloads.items()), 'InvalidUpgradeJournal')
    new_manifest = _candidate_manifest(manifest, candidates)
    return raw, record, manifest, old_payloads, old_manifest, new_manifest


def _upgrade_verify(name, record, manifest, old_manifest, new_manifest):
    """Accept only known bundle bytes, including interrupted schema1 migration."""
    work, paths = _locations(name)
    _directory(UNIT_DIR)
    _directory(work, private=True)
    candidates = _candidate_hashes(record)
    old_names = {'manifest.json', *(paths[kind].name for kind in _bundle_kinds(manifest))}
    new_names = {'manifest.json', *(paths[kind].name for kind in candidates)}
    present = {path.name for path in work.iterdir()}
    require(present in (old_names, new_names),
            'UnknownManagedDirectory')
    expected = _units(name, manifest['config'], manifest['state_file'], manifest['interval_seconds'])
    for kind in ('service', 'timer'):
        raw = _read(paths[kind], private=False)
        require(raw == expected[kind] and hashlib.sha256(raw).hexdigest() == manifest['hashes'][kind],
                'ManagedUnitChanged')
    for kind in candidates:
        if paths[kind].name in present:
            require(hashlib.sha256(_read(paths[kind])).hexdigest() in {
                manifest['hashes'].get(kind), candidates[kind]}, 'ManagedFileChanged')
    require(_read(paths['manifest']) in (old_manifest, new_manifest), 'ManagedFileChanged')
    infos = _unit_ownership(name, manifest, paths)
    require(infos['timer'].get('UnitFileState') == record['timer']['unit_file_state'], 'TimerStateChanged')
    config, digest = _configuration(manifest['config'])
    require(config['state_file'] == manifest['state_file'] and digest == manifest['config_sha256']
            and _operator_hashes(manifest['config'], config) == record['operator_hashes'],
            'ConfigurationChangedDuringUpgrade')
    state = probe.sequence_state(config)
    require(state is not None and state['binding'] == record['sequence_binding']
            and state['sequence'] >= record['sequence_minimum'], 'SequenceChangedDuringUpgrade')
    return paths, infos, config


@contextmanager
def _sequence_lock(config):
    # Share the runner's actual flock; no counter is written or reconstructed.
    path = _operator_path(config['state_file'] + '.lock')
    _directory(path.parent, private=True)
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        metadata = os.fstat(descriptor)
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid()
                and not metadata.st_mode & 0o077, 'UnsafeSequenceLock')
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Rejected('ProbeAlreadyRunning') from None
        yield
    finally:
        os.close(descriptor)


def _replace_owned(path, previous, content, mode):
    def unchanged():
        if previous is None:
            require(not path.exists() and not path.is_symlink(), 'ManagedFileChanged')
        else:
            require(_read(path) == previous, 'ManagedFileChanged')
    unchanged()
    # Stage outside the exact bundle directory. A power failure may
    # leave a private code-only temporary file, but cannot obstruct recovery.
    descriptor, temporary = tempfile.mkstemp(prefix='.pushok-probe-upgrade-', dir=WORK_ROOT)
    try:
        with os.fdopen(descriptor, 'wb') as output:
            os.fchmod(output.fileno(), mode)
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        unchanged()
        if previous is None:
            # A schema1 installation has no transport helper. link publishes
            # complete bytes without overwriting a concurrently created path.
            os.link(temporary, path)
        else:
            os.replace(temporary, path)
        _fsync_directory(path.parent)
        _fsync_directory(WORK_ROOT)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _upgrade_stop(name, record, manifest, old_manifest, new_manifest):
    paths, _, _ = _upgrade_verify(name, record, manifest, old_manifest, new_manifest)
    _systemctl(['stop', paths['timer'].name])
    _systemctl(['stop', paths['service'].name])
    paths, infos, config = _upgrade_verify(name, record, manifest, old_manifest, new_manifest)
    require(infos['timer'].get('ActiveState') == 'inactive'
            and infos['service'].get('ActiveState') in ('inactive', 'failed')
            and infos['service'].get('MainPID') == '0' and infos['service'].get('ControlPID') == '0',
            'ProbeDidNotStop')
    return paths, config


def _upgrade_finish(name, journal_raw, record, manifest, old_manifest, new_manifest):
    paths, _, _ = _upgrade_verify(name, record, manifest, old_manifest, new_manifest)
    if record['timer']['active']:
        _systemctl(['start', paths['timer'].name])
    _, infos, _ = _upgrade_verify(name, record, manifest, old_manifest, new_manifest)
    require(infos['timer'].get('ActiveState') == ('active' if record['timer']['active'] else 'inactive'),
            'TimerStateNotRestored')
    require(_read(_upgrade_path(name), maximum=4 * 1024 * 1024) == journal_raw, 'UpgradeJournalChanged')
    _upgrade_path(name).unlink()
    _fsync_directory(WORK_ROOT)


def _recover_upgrade(name):
    journal_raw, record, manifest, old_payloads, old_manifest, new_manifest = _read_upgrade(name)
    paths, config = _upgrade_stop(name, record, manifest, old_manifest, new_manifest)
    with _sequence_lock(config):
        _upgrade_verify(name, record, manifest, old_manifest, new_manifest)
        for kind, content in old_payloads.items():
            current = _read(paths[kind])
            if current != content:
                _replace_owned(paths[kind], current, content, 0o700)
        for kind in set(_candidate_hashes(record)) - set(old_payloads):
            path = paths[kind]
            if path.exists() or path.is_symlink():
                require(hashlib.sha256(_read(path)).hexdigest() == _candidate_hashes(record)[kind], 'ManagedFileChanged')
                path.unlink()
                _fsync_directory(path.parent)
        current = _read(paths['manifest'])
        if current != old_manifest:
            _replace_owned(paths['manifest'], current, old_manifest, 0o600)
        _owned(name, allow_upgrade=True)
    _upgrade_finish(name, journal_raw, record, manifest, old_manifest, new_manifest)
    return {'state': 'recovered', 'name': name, 'installed_sha256': manifest['hashes']['runner'],
            'installed_schema_version': manifest['schema_version'],
            'installed_hashes': {kind: manifest['hashes'][kind] for kind in _bundle_kinds(manifest)},
            'timer_enabled': record['timer']['unit_file_state'] != 'disabled',
            'timer_active': record['timer']['active'], 'configuration_and_sequence': 'preserved',
            'health': 'not_verified_by_installer'}


def recover(name):
    _root()
    if not _upgrade_pending(name):
        _owned(name)
        return {'state': 'no_upgrade_pending', 'name': name}
    with _lock():
        try:
            return _recover_upgrade(name)
        except Exception:
            if not _upgrade_pending(name):
                raise Rejected('UpgradeCommitUnconfirmed') from None
            raise Rejected('UpgradeRecoveryRequired') from None


def upgrade(name):
    _root()
    _upgrade_prepare(name)  # Refuse unsafe/incompatible changes before writes.
    with _lock():
        result, record, payloads, new_manifest = _upgrade_prepare(name)
        if result['state'] == 'up_to_date':
            return result
        journal_raw = (json.dumps(record, sort_keys=True) + '\n').encode()
        _create(_upgrade_path(name), journal_raw, 0o600)
        try:
            _, saved, manifest, _, old_manifest, saved_new_manifest = _read_upgrade(name)
            require(saved == record and saved_new_manifest == new_manifest, 'UpgradeJournalChanged')
            paths, config = _upgrade_stop(name, record, manifest, old_manifest, new_manifest)
            with _sequence_lock(config):
                _upgrade_verify(name, record, manifest, old_manifest, new_manifest)
                for kind in ('transport', 'runner'):
                    previous = _read(paths[kind]) if kind in manifest['hashes'] else None
                    if previous != payloads[kind]:
                        _replace_owned(paths[kind], previous, payloads[kind], 0o700)
                _replace_owned(paths['manifest'], old_manifest, new_manifest, 0o600)
                _owned(name, allow_upgrade=True)
            _upgrade_finish(name, journal_raw, record, manifest, old_manifest, new_manifest)
        except Exception:
            # The journal unlink is the commit boundary. If its directory fsync
            # fails, the bundle is already consistent; do not invent a pending
            # rollback whose journal no longer exists. Status can inspect it.
            if not _upgrade_pending(name):
                raise Rejected('UpgradeCommitUnconfirmed') from None
            try:
                _recover_upgrade(name)
            except Exception:
                raise Rejected('UpgradeRecoveryRequired') from None
            raise Rejected('UpgradeFailedRolledBack') from None
        return {**result, 'state': 'upgraded', 'installed_sha256': record['candidate_hashes']['runner'],
                'installed_schema_version': 2, 'installed_hashes': record['candidate_hashes']}


def status(name):
    if _upgrade_pending(name):
        _read_upgrade(name)
        return {'state': 'upgrade_recovery_required', 'name': name,
                'next_action': 'recover', 'health': 'not_verified_by_installer'}
    manifest, paths, infos = _owned(name)
    if manifest is None:
        return {'state': 'not_installed', 'name': name}
    configuration = 'valid'
    try:
        _, digest = _configuration(manifest['config'])
        if digest != manifest['config_sha256']:
            configuration = 'changed'
    except (Rejected, probe.ProbeFailure, OSError, ValueError, KeyError, TypeError, UnicodeError):
        configuration = 'invalid'
    service = infos['service']
    last_probe = ('running' if service.get('ActiveState') in ('activating', 'active') else
                  'not_run' if not service.get('ExecMainStartTimestamp') else
                  'healthy' if service.get('Result') == 'success' and service.get('ExecMainStatus') == '0' else
                  'unhealthy' if service.get('ExecMainStatus') == '1' and service.get('Result') == 'exit-code' else 'error')
    return {'state': 'installed', 'name': name, 'configuration': configuration,
            'timer_enabled': infos['timer'].get('UnitFileState') == 'enabled',
            'timer_active': infos['timer'].get('ActiveState') == 'active',
            'last_probe': last_probe, 'service_result': service.get('Result', ''),
            'service_exit_status': service.get('ExecMainStatus', ''),
            'service': paths['service'].name, 'timer': paths['timer'].name}


def remove(name):
    _root()
    manifest, _, _ = _owned(name)
    if manifest is None:
        return {'state': 'not_installed', 'name': name}
    with _lock():
        manifest, paths, _ = _owned(name)
        require(manifest is not None, 'InstallationChanged')
        _systemctl(['disable', '--now', paths['timer'].name])
        _systemctl(['stop', paths['service'].name])
        _owned(name)
        kinds = ('timer', 'service', 'manifest', 'runner') + (('transport',) if manifest['schema_version'] == 2 else ())
        for kind in kinds:
            paths[kind].unlink()
            _fsync_directory(paths[kind].parent)
        paths['manifest'].parent.rmdir()
        _fsync_directory(WORK_ROOT)
        _systemctl(['daemon-reload'])
    return {'state': 'removed', 'name': name, 'configuration_and_sequence': 'preserved'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('plan', 'install', 'status', 'remove',
                                            'upgrade-plan', 'upgrade', 'recover'))
    parser.add_argument('--name', required=True)
    parser.add_argument('--config')
    parser.add_argument('--interval', type=int, default=60)
    args = parser.parse_args(argv)
    if args.command in ('plan', 'install') and not args.config:
        parser.error('--config is required for plan/install')
    if args.command not in ('plan', 'install') and (args.config or args.interval != 60):
        parser.error('This command uses the recorded installation, not new settings')
    try:
        if args.command == 'plan':
            result = plan(args.name, args.config, args.interval)[0]
        elif args.command == 'install':
            result = install(args.name, args.config, args.interval)
        else:
            operation = {'status': status, 'remove': remove, 'upgrade-plan': upgrade_plan,
                         'upgrade': upgrade, 'recover': recover}[args.command]
            result = operation(args.name)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except (Rejected, probe.ProbeFailure) as error:
        print(json.dumps({'error': str(error)}), file=sys.stderr)
    except Exception:
        print(json.dumps({'error': 'ProbeServiceOperationFailed'}), file=sys.stderr)
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
