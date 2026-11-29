#!/usr/bin/env python3
"""Manage a periodic external WG probe on an already prepared monitoring host.

Never configures networking, enrolls peers, changes tokens or resets sequence.
Plan/status are read-only. Install/remove touch only this instance's own units
and protected runner bundle; all operator-supplied files remain in place.
"""
import argparse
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
    fields = 'LoadState,FragmentPath,DropInPaths,UnitFileState,ActiveState,Result,ExecMainStatus,ExecMainStartTimestamp'
    return dict(line.split('=', 1) for line in _systemctl(['show', unit, '--property=' + fields]).splitlines() if '=' in line)


def _owned(name):
    """Validate complete artifacts and systemd's resolved units, never a marker alone."""
    work, paths = _locations(name)
    _directory(UNIT_DIR)
    manifest = None
    if work.exists() or work.is_symlink():
        _directory(work, private=True)
        manifest = json.loads(_read(paths['manifest']))
        require(isinstance(manifest, dict) and set(manifest) == {
            'schema_version', 'name', 'config', 'config_sha256', 'state_file', 'interval_seconds', 'hashes'}
            and type(manifest['schema_version']) is int and manifest['schema_version'] in (1, 2)
            and manifest['name'] == name and isinstance(manifest['hashes'], dict), 'InvalidManifest')
        kinds = ('runner', 'service', 'timer') + (('transport',) if manifest['schema_version'] == 2 else ())
        require(set(manifest['hashes']) == set(kinds), 'InvalidManifest')
        require({p.name for p in work.iterdir()} == {'manifest.json', *(paths[kind].name for kind in kinds
                if kind in ('runner', 'transport'))}, 'UnknownManagedDirectory')
        expected_units = _units(name, manifest['config'], manifest['state_file'], manifest['interval_seconds'])
        for kind in kinds:
            raw = _read(paths[kind], private=kind in ('runner', 'transport'))
            require(hashlib.sha256(raw).hexdigest() == manifest['hashes'][kind], 'ManagedFileChanged')
            if kind in expected_units:
                require(raw == expected_units[kind], 'ManagedUnitChanged')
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


def status(name):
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
    parser.add_argument('command', choices=('plan', 'install', 'status', 'remove'))
    parser.add_argument('--name', required=True)
    parser.add_argument('--config')
    parser.add_argument('--interval', type=int, default=60)
    args = parser.parse_args(argv)
    if args.command in ('plan', 'install') and not args.config:
        parser.error('--config is required for plan/install')
    if args.command in ('status', 'remove') and (args.config or args.interval != 60):
        parser.error('status/remove use the recorded installation, not new settings')
    try:
        if args.command == 'plan':
            result = plan(args.name, args.config, args.interval)[0]
        elif args.command == 'install':
            result = install(args.name, args.config, args.interval)
        else:
            result = (status if args.command == 'status' else remove)(args.name)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except (Rejected, probe.ProbeFailure) as error:
        print(json.dumps({'error': str(error)}), file=sys.stderr)
    except Exception:
        print(json.dumps({'error': 'ProbeServiceOperationFailed'}), file=sys.stderr)
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
