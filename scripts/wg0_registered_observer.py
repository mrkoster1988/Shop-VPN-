#!/usr/bin/env python3
"""Install or run the registered external WG0 check on the Shop VPS.

The dedicated peer is exported once, before the node accepts subscriptions.
Only the root-owned local profile is used by the timer. Missing operator
capacity stays null and cannot make the node eligible for new assignments.
"""
import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
import wg0_external_smoke as wg0
import wg_fleet_probe as probe

CONFIG = Path('/etc/pushok/wg-probes/wg0')
STATE = Path('/var/lib/pushok-wg-probe-state/wg0')
RUNTIME = Path('/opt/pushok-wg0-observer')
UNIT_DIR = Path('/etc/systemd/system')
SERVICE = 'pushok-wg0-observer.service'
TIMER = 'pushok-wg0-observer.timer'
FILES = ('wg0_registered_observer.py', 'wg0_external_smoke.py',
         'wg_fleet_probe.py', 'wg_fleet_probe_transport.py')
IDENTITY = ('server_id', 'probe_id', 'generation')
REPORT = 'https://shop.pushok.shop/api/admin/wg-fleet/probes/report'


class SetupError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise SetupError(message)


def secure_dir(path, create=False):
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    for folder in (path, *path.parents):
        meta = folder.lstat()
        require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.geteuid()
                and not meta.st_mode & 0o022, 'UnsafeDirectory')
    require(stat.S_IMODE(path.stat().st_mode) == 0o700, 'PrivateDirectoryRequired')


def publish(path, data, mode):
    """Create without replacing an existing operator file or truncated content."""
    def matches():
        meta = path.lstat()
        return (stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid()
                and stat.S_IMODE(meta.st_mode) == mode and path.read_bytes() == data)
    if path.exists() or path.is_symlink():
        require(matches(), 'ExistingFileDiffers:' + path.name)
        return
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fchmod(tmp.fileno(), mode)
        os.fsync(tmp.fileno())
        try:
            os.link(tmp.name, path)
        except FileExistsError:
            require(matches(), 'ExistingFileDiffers:' + path.name)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def locked():
    fd = os.open(STATE / 'sequence.json.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'rb+') as lock:
        meta = os.fstat(fd)
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid() and not meta.st_mode & 0o077,
                'UnsafeSequenceLock')
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield


def base_config():
    return dict(token_file=str(CONFIG / 'probe.token'), report_url=REPORT,
                state_file=str(STATE / 'sequence.json'))


def assignment(config, expected):
    assigned = json.loads(probe._authorized_request(config))
    require(isinstance(assigned, dict) and assigned.get('server_id') == expected
            and set(assigned) == {*IDENTITY, 'server_version'}
            and isinstance(assigned['probe_id'], str) and assigned['probe_id']
            and all(type(assigned[k]) is int and assigned[k] >= 1 for k in ('generation', 'server_version')),
            'WrongProbeAssignment')
    return assigned


def read_profile():
    return json.loads(probe._protected_read(CONFIG / 'observer-peer.json'))


def prepare(expected, capacity_mbps):
    require(re.fullmatch(r'46c38c06-[a-f0-9-]{27}', expected), 'WrongShopNode')
    for name in ('metrics.key', 'known_hosts', 'probe.token'):
        require(probe._protected_read(CONFIG / name), 'MissingOperatorFile')
    config = base_config()
    enrolled = assignment(config, expected)
    config.update(enrolled)
    profile_path = CONFIG / 'observer-peer.json'
    binding = [config['server_id'], config['generation'], config['probe_id']]
    state = probe.sequence_state(config)
    if profile_path.exists() or profile_path.is_symlink():
        profile = read_profile()
        require(all(profile['assignment'][k] == enrolled[k] for k in IDENTITY), 'EnrollmentChanged')
        require(state and state['binding'] == binding, 'ExistingSequenceRequired')
    else:
        require(state is None or state['binding'] == binding, 'ExistingSequenceBelongsToAnotherProbe')
        peer = wg0.existing_peer()
        if state is None:
            probe.next_sequence(config)
        probe._write_json(profile_path, {'assignment': enrolled, 'peer': peer})
    if capacity_mbps is not None:
        require(1 <= capacity_mbps <= (2**63 - 1) // 1_000_000, 'InvalidCapacity')
        probe._write_json(CONFIG / 'bandwidth-bps.json', capacity_mbps * 1_000_000)


def run():
    secure_dir(CONFIG)
    secure_dir(STATE)
    with locked():
        profile = read_profile()
        config = {**base_config(), **profile['assignment']}
        probe.refresh_assignment(config)
        ns = 'pushok-probe-wg0-' + secrets.token_hex(4)
        iface = 'pwg0' + secrets.token_hex(4)
        capacity = None
        capacity_path = CONFIG / 'bandwidth-bps.json'
        if capacity_path.exists() or capacity_path.is_symlink():
            capacity = json.loads(probe._protected_read(capacity_path))
            require(type(capacity) is int and 0 < capacity < 2**63, 'InvalidCapacity')
        config.update(namespace=ns, interface=iface, server_public_key=profile['peer']['public'],
                      dns_server='1.1.1.1', https_url='https://shop.pushok.shop/health', https_status=200,
                      bandwidth_capacity_bps=capacity,
                      metrics_ssh=dict(host=wg0.SERVER_IP, port=22, user='pushok-wg0-mon', interface='ens3',
                                       private_key_file=str(CONFIG / 'metrics.key'),
                                       known_hosts_file=str(CONFIG / 'known_hosts')))
        sequence = probe.next_sequence(config, require_existing=True)
        with wg0.isolated_peer(profile['peer'], ns, iface):
            report = probe.collect(config, sequence)
        if capacity is None and report['failure_code'] is None:
            report['failure_code'] = 'metrics_failed'
        response = json.loads(probe._authorized_request(config, report=report))
        health = response.get('health', {})
        require(response.get('accepted') is True
                and all(health.get(k) == config[k] for k in IDENTITY)
                and health.get('checked_at') == report['finished_at'], 'ReportReceiptMismatch')
        summary = {k: health[k] for k in ('traffic_verified', 'healthy', 'failure_code')}
        summary.update(accepted=True, sequence=sequence, capacity_known=capacity is not None,
                       ssh_metrics_received=all(report[k] is not None for k in ('cpu_percent','rx_bps','tx_bps')))
        probe._write_json(STATE / 'receipt.json', summary)
        return summary


def systemctl(*args, check=True):
    return subprocess.run(['/usr/bin/systemctl', *args], env=probe.ENV, check=check,
                          text=True, capture_output=True, timeout=110)


def unit_contents():
    service = f"""[Unit]
Description=Registered external Pushok WG0 traffic check
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
User=root
UMask=0077
LimitCORE=0
NoNewPrivileges=yes
PrivateTmp=yes
TemporaryFileSystem=/run/netns:rw,mode=0755
TimeoutStartSec=100
ExecStart=/usr/bin/python3 -EsB {RUNTIME / FILES[0]} run
"""
    timer = f"""[Unit]
Description=Run the registered Pushok WG0 check every minute
[Timer]
OnBootSec=45s
OnUnitInactiveSec=60s
AccuracySec=1s
Unit={SERVICE}
[Install]
WantedBy=timers.target
"""
    return {SERVICE: service.encode(), TIMER: timer.encode()}


def install(expected, capacity_mbps):
    secure_dir(CONFIG)
    secure_dir(STATE, create=True)
    secure_dir(RUNTIME, create=True)
    with locked():
        units = unit_contents()
        for name in units:
            props = systemctl('show', '--all', name, '-p', 'FragmentPath', '-p', 'DropInPaths',
                              '-p', 'LoadState', check=False)
            values = dict(line.split('=', 1) for line in props.stdout.splitlines() if '=' in line)
            require(values.get('LoadState') in ('loaded', 'not-found')
                    and values.get('DropInPaths') == ''
                    and values.get('FragmentPath') in ('', str(UNIT_DIR / name)), 'ForeignSystemdUnit:' + name)
        for name in FILES:
            publish(RUNTIME / name, Path(__file__).with_name(name).read_bytes(), 0o600)
        prepare(expected, capacity_mbps)
        for name, data in units.items():
            publish(UNIT_DIR / name, data, 0o644)
        previous = probe.sequence_state(base_config())['sequence']
    systemctl('daemon-reload')
    systemctl('enable', '--now', TIMER)
    systemctl('start', SERVICE)
    receipt = json.loads(probe._protected_read(STATE / 'receipt.json'))
    require(receipt.get('accepted') is True and receipt.get('sequence', 0) > previous,
            'NoNewAcceptedReport')
    require(systemctl('is-active', TIMER).stdout.strip() == 'active'
            and systemctl('is-enabled', TIMER).stdout.strip() == 'enabled', 'TimerNotRunning')
    return {**receipt, 'timer_active': True, 'timer_enabled': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    setup = commands.add_parser('install')
    setup.add_argument('--server-id', required=True)
    setup.add_argument('--capacity-mbps', type=int, help='Known external link capacity in decimal Mbit/s')
    commands.add_parser('run')
    args = parser.parse_args()
    require(os.geteuid() == 0, 'RootRequired')
    os.umask(0o077)
    result = install(args.server_id, args.capacity_mbps) if args.command == 'install' else run()
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    try:
        main()
    except (SetupError, probe.ProbeFailure, wg0.SmokeFailure) as error:
        sys.exit(str(error))
    except subprocess.CalledProcessError:
        sys.exit('SystemdOperationFailed: journalctl -u pushok-wg0-observer.service -n 8 --no-pager -o cat')
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        sys.exit('ObserverSetupFailed:' + type(error).__name__)
