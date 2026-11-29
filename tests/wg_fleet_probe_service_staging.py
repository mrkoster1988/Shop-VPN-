#!/usr/bin/env python3
"""Disposable CI check of the real probe's systemd/netns sandbox; no traffic test."""
import argparse
import errno
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'


def run(label, arguments, *, allowed=(0,), timeout=30):
    try:
        result = subprocess.run(arguments, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError(label + ': unavailable or timed out') from None
    if result.returncode not in allowed:
        raise RuntimeError(label + ': exit ' + str(result.returncode))
    return result.stdout.strip()


def child(namespace, public_key, state_file, outside):
    # The staging parent copies the actual runner beside this script.
    import wg_fleet_probe as probe
    probe.verify_probe_interface({'namespace': namespace, 'interface': 'wgcheck', 'server_public_key': public_key})
    sequence = probe.next_sequence({'state_file': state_file, 'server_id': 'sandbox',
                                   'generation': 1, 'probe_id': 'sandbox'}, require_existing=True)
    try:
        Path(outside).write_text('sandbox must reject this write')
    except OSError as error:
        if error.errno not in (errno.EROFS, errno.EACCES):
            raise
    else:
        raise RuntimeError('Sandbox allowed writing outside ReadWritePaths')
    result = {'namespace_peer_read': True, 'sequence': sequence, 'outside_write_denied': True,
              'external_traffic_tested': False}
    probe._write_json(Path(state_file).parent / 'result.json', result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disposable', action='store_true')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if not args.disposable or os.geteuid() != 0:
        parser.error('Requires root and an explicitly --disposable Linux CI host')
    for binary in ('ip', 'wg', 'systemctl', 'systemd-run', 'python3'):
        if not shutil.which(binary):
            raise RuntimeError('Missing staging dependency: ' + binary)
    sys.path.insert(0, str(SCRIPTS))
    import wg_fleet_probe_service as service
    probe = service.probe
    nonce = secrets.token_hex(8)
    namespace = 'pushok-probe-stage-' + nonce
    unit = 'pushok-wg-probe-sandbox-' + nonce + '.service'
    description = 'Pushok disposable WG probe sandbox ' + nonce
    created_namespace, namespace_inode = False, None
    routes = run('Read host routes', ['ip', '-j', 'route', 'show', 'table', 'main'])
    result = None
    with tempfile.TemporaryDirectory(prefix='pushok-wg-sandbox-', dir='/run') as temporary:
        root = Path(temporary)
        code, state = root / 'code', root / 'state'
        code.mkdir(mode=0o700)
        state.mkdir(mode=0o700)
        shutil.copyfile(SCRIPTS / 'wg_fleet_probe.py', code / 'wg_fleet_probe.py')
        shutil.copyfile(SCRIPTS / 'wg_fleet_probe_transport.py', code / 'wg_fleet_probe_transport.py')
        shutil.copyfile(__file__, code / 'check.py')
        for path in code.iterdir():
            path.chmod(0o600)
        counter = state / 'sequence.json'
        probe._write_json(counter, {'binding': ['sandbox', 1, 'sandbox'], 'sequence': 1})
        # A synthetic public peer only: no private key, address, endpoint or route.
        import base64
        public_key = base64.b64encode(secrets.token_bytes(32)).decode()
        try:
            existing = run('Check transient unit', ['systemctl', 'show', unit, '--property=LoadState'], allowed=(0, 4))
            if existing != 'LoadState=not-found':
                raise RuntimeError('Refusing an existing transient unit')
            run('Create disposable namespace', ['ip', 'netns', 'add', namespace])
            created_namespace = True
            metadata = Path('/run/netns', namespace).stat()
            namespace_inode = (metadata.st_dev, metadata.st_ino)
            run('Create synthetic WireGuard interface', ['ip', '-n', namespace, 'link', 'add', 'wgcheck', 'type', 'wireguard'])
            run('Set synthetic public peer', ['ip', 'netns', 'exec', namespace, 'wg', 'set', 'wgcheck',
                                             'peer', public_key, 'allowed-ips', '192.0.2.1/32'])
            run('Enable synthetic interface', ['ip', '-n', namespace, 'link', 'set', 'wgcheck', 'up'])
            # Take EVERY production Service directive except ExecStart. Only the
            # command changes to a local, no-network inspection/counter check.
            content = service._units('sandbox-' + nonce, code / 'unused-config.json', counter, 60)['service'].decode()
            section = content.split('[Service]\n', 1)[1]
            properties = [line for line in section.splitlines() if line and not line.startswith('ExecStart=')]
            command = ['systemd-run', '--quiet', '--wait', '--collect', '--unit=' + unit,
                       '--property=Description=' + description]
            command += ['--property=' + prop for prop in properties]
            command += ['/usr/bin/python3', str(code / 'check.py'), '--child', namespace,
                        public_key, str(counter), str(code / 'forbidden-write')]
            run('Run actual systemd sandbox', command, timeout=105)
            result = json.loads((state / 'result.json').read_text())
            if result != {'namespace_peer_read': True, 'sequence': 2, 'outside_write_denied': True,
                          'external_traffic_tested': False}:
                raise RuntimeError('Unexpected sandbox result')
            if stat_mode(counter) != 0o600:
                raise RuntimeError('Counter lost private permissions')
        finally:
            # Never delete/stop a pre-existing resource or a replaced namespace.
            info = run('Inspect sandbox cleanup', ['systemctl', 'show', unit, '--property=Description'], allowed=(0, 4))
            if info == 'Description=' + description:
                run('Stop sandbox unit', ['systemctl', 'stop', unit])
            if created_namespace:
                metadata = Path('/run/netns', namespace).stat()
                if (metadata.st_dev, metadata.st_ino) != namespace_inode:
                    raise RuntimeError('Namespace ownership changed; refusing cleanup')
                run('Remove disposable namespace', ['ip', 'netns', 'delete', namespace])
            if run('Recheck host routes', ['ip', '-j', 'route', 'show', 'table', 'main']) != routes:
                raise RuntimeError('Host routing changed during sandbox check')
    if args.report:
        probe._write_json(args.report, result)
    print(json.dumps({'state': 'passed', **result}))


def stat_mode(path):
    return path.stat().st_mode & 0o777


if __name__ == '__main__':
    try:
        if len(sys.argv) == 6 and sys.argv[1] == '--child':
            child(*sys.argv[2:])
        else:
            main()
    except Exception as error:
        # Do not print commands or subprocess output; all data is disposable.
        print(json.dumps({'state': 'failed', 'error': str(error) if isinstance(error, RuntimeError) else 'SandboxCheckFailed'}), file=sys.stderr)
        raise SystemExit(1)
