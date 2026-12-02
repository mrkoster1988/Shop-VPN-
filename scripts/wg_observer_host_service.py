#!/usr/bin/env python3
"""Install the locally trusted observer host agent; never change WG networking."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

sys.dont_write_bytecode = True
import wg_observer_host as agent

guards = agent.guards
SOURCE_ROOT = Path(__file__).parent
WORK_ROOT = agent.HOST_WORK_ROOT
FILES = ('wg_observer_host.py', 'wg_observer_host_service.py', 'update_source.py', 'release_numbers.py',
         'wg_fleet_probe_service.py', 'wg_fleet_endpoint_probe_service.py',
         'wg_fleet_probe.py', 'wg_fleet_endpoint_probe.py', 'wg_fleet_probe_transport.py')
MARK = '# Managed by Pushok wg_observer_host_service.py'


def locations():
    return {'service': guards.UNIT_DIR / 'pushok-wg-observer-host.service',
            'timer': guards.UNIT_DIR / 'pushok-wg-observer-host.timer',
            'manifest': WORK_ROOT / 'manifest.json', **{name: WORK_ROOT / name for name in FILES}}


def units(config_path, interval):
    guards.require(type(interval) is int and 30 <= interval <= 60, 'IntervalMustBe30To60Seconds')
    config_path = guards._operator_path(config_path)
    paths = locations()
    # This manager must write its own observer units and operator-selected
    # counter lock directories. Observer processes retain their stricter existing
    # sandbox. Fixed operations and exact ownership checks constrain all writes.
    service = '\n'.join([MARK, '[Unit]', 'Description=Pushok observer host manager',
        'Wants=network-online.target', 'After=network-online.target', '[Service]', 'Type=oneshot',
        'User=root', 'Group=root', 'UMask=0077', 'NoNewPrivileges=true', 'PrivateTmp=true',
        'ExecStart=/usr/bin/python3 -B ' + str(paths['wg_observer_host.py']) + ' run --config ' + str(config_path),
        'TimeoutStartSec=420', 'KillMode=control-group', 'StandardOutput=journal', 'StandardError=journal', ''])
    timer = '\n'.join([MARK, '[Unit]', 'Description=Poll Pushok observer host jobs', '[Timer]',
        'OnBootSec=30s', 'OnUnitInactiveSec=' + str(interval) + 's', 'RandomizedDelaySec=5s',
        'AccuracySec=1s', 'Unit=' + paths['service'].name, '[Install]', 'WantedBy=timers.target', ''])
    return {'service': service.encode(), 'timer': timer.encode()}


def owned():
    paths = locations()
    guards._directory(guards.UNIT_DIR)
    manifest = None
    if WORK_ROOT.exists() or WORK_ROOT.is_symlink():
        guards._directory(WORK_ROOT, private=True)
        guards.require({p.name for p in WORK_ROOT.iterdir()} == {'manifest.json', *FILES}, 'UnknownManagedDirectory')
        manifest = json.loads(guards._read(paths['manifest']))
        guards.require(isinstance(manifest, dict) and set(manifest) == {'schema_version', 'config', 'interval', 'hashes'}
            and type(manifest['schema_version']) is int and manifest['schema_version'] == 1
            and isinstance(manifest['hashes'], dict) and set(manifest['hashes']) == {'service', 'timer', *FILES},
            'InvalidManifest')
        expected_units = units(manifest['config'], manifest['interval'])
        for kind, expected_hash in manifest['hashes'].items():
            raw = guards._read(paths[kind], private=kind in FILES)
            guards.require(agent.hash_value(expected_hash) and agent.digest(raw) == expected_hash, 'ManagedFileChanged')
            if kind in expected_units:
                guards.require(raw == expected_units[kind], 'ManagedUnitChanged')
    infos = guards._unit_ownership('observer-host', manifest, paths)
    return manifest, paths, infos


def plan(config_path, interval=60):
    config = agent.load_config(config_path)
    paths = locations()
    for path in (config_path, config['token_file'], config['state_file']):
        guards.require(not Path(path).is_relative_to(WORK_ROOT), 'OperatorFilesMustStayOutsideManagedDirectory')
    manifest, _, _ = owned()
    payloads = units(config_path, interval)
    for name in FILES:
        payloads[name] = guards._read(SOURCE_ROOT / name, private=False)
        compile(payloads[name], name, 'exec', dont_inherit=True)
    desired = {'schema_version': 1, 'config': str(guards._operator_path(config_path)), 'interval': interval,
               'hashes': {key: hashlib.sha256(value).hexdigest() for key, value in payloads.items()}}
    guards.require(manifest is None or manifest == desired, 'ManagedInstallationChangedRemoveThenInstall')
    return {'state': 'already_installed' if manifest else 'planned', 'host_id': config['host_id'],
            'generation': config['generation'], 'service': paths['service'].name, 'timer': paths['timer'].name,
            'interval_seconds': interval, 'health': 'not_verified_by_host_agent'}, desired, payloads


@contextmanager
def lock():
    guards._chain(WORK_ROOT.parent)
    path = WORK_ROOT.parent / '.pushok-observer-host-install.lock'
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        meta = os.fstat(descriptor)
        guards.require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid() and not meta.st_mode & 0o077,
                       'UnsafeInstallLock')
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise guards.Rejected('InstallerAlreadyRunning') from None
        yield
    finally:
        os.close(descriptor)


def install(config_path, interval=60):
    guards._root()
    plan(config_path, interval)
    with lock():
        result, manifest, payloads = plan(config_path, interval)
        if result['state'] == 'already_installed':
            agent._load_state(config_path, agent.load_config(config_path))
            return result
        agent.initialize(config_path)
        guards._chain(WORK_ROOT.parent)
        WORK_ROOT.mkdir(mode=0o700)
        paths, created = locations(), []
        starting = False
        try:
            for key in (*FILES, 'service', 'timer'):
                guards._create(paths[key], payloads[key], 0o600 if key in FILES else 0o644)
                created.append((paths[key], payloads[key]))
            raw = agent.canonical(manifest) + b'\n'
            guards._create(paths['manifest'], raw, 0o600)
            created.append((paths['manifest'], raw))
            guards._fsync_directory(WORK_ROOT.parent)
            guards._systemctl(['daemon-reload'])
            owned()
            starting = True
            guards._systemctl(['enable', '--now', paths['timer'].name])
        except Exception:
            try:
                for path, raw in created:
                    guards.require(guards._read(path, private=path.parent == WORK_ROOT) == raw,
                                   'InstallationRecoveryRequired')
                if starting:
                    owned()
                    guards._systemctl(['disable', '--now', paths['timer'].name])
                    guards._systemctl(['stop', paths['service'].name])
                for path, _ in reversed(created):
                    path.unlink()
                    guards._fsync_directory(path.parent)
                WORK_ROOT.rmdir()
                guards._fsync_directory(WORK_ROOT.parent)
                guards._systemctl(['daemon-reload'])
            except Exception:
                raise agent.AgentError('result_unconfirmed') from None
            raise agent.AgentError('install_failed') from None
        return {**result, 'state': 'installed', 'timer_enabled': True, 'timer_active': True}


def status():
    manifest, _, infos = owned()
    if manifest is None:
        return {'state': 'not_installed'}
    return {'state': 'installed', 'timer_enabled': infos['timer'].get('UnitFileState') in ('enabled', 'enabled-runtime'),
            'timer_active': infos['timer'].get('ActiveState') == 'active',
            'host': agent.status(manifest['config']), 'health': 'not_verified_by_host_agent'}


def disable():
    guards._root()
    with lock():
        manifest, paths, _ = owned()
        if manifest is None:
            return {'state': 'not_installed'}
        guards._systemctl(['disable', '--now', paths['timer'].name])
        guards._systemctl(['stop', paths['service'].name])
        _, _, infos = owned()
        guards.require(infos['timer'].get('ActiveState') == 'inactive'
                       and infos['service'].get('ActiveState') in ('inactive', 'failed')
                       and infos['service'].get('MainPID') == '0' and infos['service'].get('ControlPID') == '0',
                       'ProbeDidNotStop')
        return {'state': 'disabled', 'configuration_and_sequence': 'preserved', 'observers': 'unchanged'}


def enable():
    guards._root()
    with lock():
        manifest, paths, _ = owned()
        guards.require(manifest is not None, 'InstallationRequired')
        config = agent.load_config(manifest['config'])
        # Resume an established registration; do not repair or recreate state.
        agent._load_state(manifest['config'], config)
        guards._systemctl(['enable', '--now', paths['timer'].name])
        _, _, infos = owned()
        guards.require(infos['timer'].get('UnitFileState') == 'enabled'
                       and infos['timer'].get('ActiveState') == 'active', 'TimerStateNotRestored')
        return {'state': 'enabled', 'host_id': config['host_id'], 'generation': config['generation'],
                'timer_enabled': True, 'timer_active': True, 'observers': 'unchanged'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('plan', 'install', 'status', 'disable', 'enable'))
    parser.add_argument('--config')
    parser.add_argument('--interval', type=int, default=60)
    args = parser.parse_args(argv)
    if args.command in ('plan', 'install') and not args.config:
        parser.error('--config is required for plan/install')
    if args.command in ('status', 'disable', 'enable') and (args.config or args.interval != 60):
        parser.error('status/disable/enable use the recorded installation')
    try:
        if args.command == 'plan':
            result = plan(args.config, args.interval)[0]
        elif args.command == 'install':
            result = install(args.config, args.interval)
        else:
            result = {'status': status, 'disable': disable, 'enable': enable}[args.command]()
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except agent.AgentError as error:
        code = str(error)
    except Exception:
        code = 'local_configuration_invalid'
    print(json.dumps({'state': 'failed', 'error_code': code}), file=sys.stderr)
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
