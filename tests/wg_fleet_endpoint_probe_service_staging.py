#!/usr/bin/env python3
"""Disposable real systemd/netns check; never an external connectivity claim."""
import argparse
import base64
from contextlib import contextmanager
import errno
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile


SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'


def failure_kind(stderr):
    """Expose a bounded category, never commands, keys or raw subprocess text."""
    sample = stderr[:4096].lower()
    for phrase, code in (
        ('key is not the correct length or format', 'invalid_key_format'),
        ('address family for hostname not supported', 'endpoint_family_unavailable'),
        ('address family not supported by protocol', 'endpoint_family_unavailable'),
        ('no address associated with hostname', 'endpoint_resolution_failed'),
        ('name or service not known', 'endpoint_resolution_failed'),
        ('temporary failure in name resolution', 'endpoint_resolution_failed'),
        ('operation not permitted', 'permission_denied'),
        ('permission denied', 'permission_denied'),
        ('no such file or directory', 'file_unavailable'),
        ('no such device', 'interface_unavailable'),
        ('protocol not supported', 'protocol_unavailable'),
        ('invalid argument', 'invalid_argument'),
    ):
        if phrase in sample:
            return code
    return 'command_failed'


def run(label, arguments, *, allowed=(0,), timeout=30, stdin=None):
    try:
        result = subprocess.run(arguments, input=stdin, capture_output=True,
                                text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError(label + ': unavailable or timed out') from None
    if result.returncode not in allowed:
        raise RuntimeError(label + ': exit ' + str(result.returncode) + ' (' + failure_kind(result.stderr) + ')')
    return result.stdout.strip()


@contextmanager
def disposable_private_key(private_key, directory=Path('/etc/wireguard')):
    # Ubuntu's wg AppArmor profile admits key files only below /etc/wireguard.
    # Keep its enforcement intact, and touch no pre-existing configuration.
    created_directory = False
    try:
        directory.mkdir(mode=0o700)
        created_directory = True
    except FileExistsError:
        pass
    metadata = directory.lstat()
    if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid()
            or metadata.st_mode & 0o022):
        raise RuntimeError('Unsafe WireGuard fixture directory')
    try:
        with tempfile.TemporaryDirectory(prefix='pushok-endpoint-stage-', dir=directory) as temporary:
            key_file = Path(temporary) / 'disposable.key'
            descriptor = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, 'w') as output:
                output.write(private_key + '\n')
            yield key_file
    finally:
        if created_directory:
            current = directory.lstat()
            if (current.st_dev, current.st_ino) != (metadata.st_dev, metadata.st_ino):
                raise RuntimeError('WireGuard fixture directory ownership changed')
            try:
                directory.rmdir()
            except OSError as error:
                if error.errno != errno.ENOTEMPTY:
                    raise


def configure_identity(namespace, private_key, peer_key):
    # Distinct labels identify the failed setup operation. No diagnostic
    # contains the private key, raw command or any unfiltered stderr.
    base = ['ip', 'netns', 'exec', namespace, 'wg', 'set', 'wgcheck']
    with disposable_private_key(private_key) as key_file:
        run('Set disposable private key', [*base, 'private-key', str(key_file)])
    run('Set disposable public peer', [*base, 'peer', peer_key, 'allowed-ips', '192.0.2.1/32'])
    run('Set disposable IPv6 endpoint', [*base, 'peer', peer_key, 'endpoint', '[2606:4700:4700::1111]:51820'])


def child(config_file, outside):
    import wg_fleet_endpoint_probe as probe
    config = probe.load_config(config_file)
    probe.verify_identity(config, probe.Deadline(10))
    changed = {**config, 'endpoint': {**config['endpoint'], 'port': config['endpoint']['port'] + 1}}
    try:
        probe.verify_identity(changed, probe.Deadline(10))
    except probe.ProbeFailure as error:
        if str(error) != 'endpoint_mismatch':
            raise
    else:
        raise RuntimeError('Wrong endpoint port was accepted')
    sequence = probe.next_sequence(config, require_existing=True)
    report = probe.collect(config, sequence)
    if (not report['endpoint_ok'] or report['failure_code'] is not None
            or any(report[f'inner_ipv{family}']['failure_code'] != 'route_mismatch' for family in (4, 6))):
        raise RuntimeError('Route-less namespace did not produce an isolated failure')
    try:
        Path(outside).write_text('sandbox must reject this write')
    except OSError as error:
        if error.errno not in (errno.EROFS, errno.EACCES):
            raise
    else:
        raise RuntimeError('Sandbox allowed writing outside ReadWritePaths')
    result = {'namespace_identity_read': True, 'exact_endpoint_checked': True,
              'wrong_endpoint_rejected': True, 'inner_ipv4': 'route_mismatch',
              'inner_ipv6': 'route_mismatch', 'sequence': sequence,
              'outside_write_denied': True, 'external_traffic_tested': False}
    probe._write_json(Path(config['state_file']).parent / 'result.json', result)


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
    import wg_fleet_endpoint_probe_service as wrapper
    service = wrapper.implementation()
    probe = service.probe
    nonce = secrets.token_hex(8)
    namespace = 'pushok-probe-stage-' + nonce
    unit = 'pushok-wg-endpoint-sandbox-' + nonce + '.service'
    description = 'Pushok disposable endpoint sandbox ' + nonce
    created_namespace, namespace_inode = False, None
    routes = {family: run('Read host routes', ['ip', f'-{family}', '-j', 'route', 'show', 'table', 'main'])
              for family in (4, 6)}
    result = None
    with tempfile.TemporaryDirectory(prefix='pushok-endpoint-sandbox-', dir='/run') as temporary:
        root = Path(temporary)
        code, state = root / 'code', root / 'state'
        code.mkdir(mode=0o700)
        state.mkdir(mode=0o700)
        shutil.copyfile(SCRIPTS / 'wg_fleet_endpoint_probe.py', code / 'wg_fleet_endpoint_probe.py')
        shutil.copyfile(SCRIPTS / 'wg_fleet_probe_transport.py', code / 'wg_fleet_probe_transport.py')
        shutil.copyfile(__file__, code / 'check.py')
        private_key = run('Generate disposable key', ['wg', 'genkey'])
        client_key = run('Derive disposable public key', ['wg', 'pubkey'], stdin=private_key + '\n')
        peer_key = base64.b64encode(secrets.token_bytes(32)).decode()
        config = {'schema_version': 2, 'server_id': 'sandbox', 'server_version': 1,
                  'endpoint_id': 'sandbox-alternate', 'endpoint_version': 1,
                  'probe_id': 'sandbox', 'generation': 1,
                  'endpoint': {'family': 6, 'address': '2606:4700:4700::1111', 'port': 51820},
                  'namespace': namespace, 'interface': 'wgcheck',
                  'server_public_key': peer_key, 'client_public_key': client_key,
                  'inner_ipv4': {'dns_server': '9.9.9.9', 'https_url': 'https://control.example/health', 'https_status': 204},
                  'inner_ipv6': {'dns_server': '2620:fe::fe', 'https_url': 'https://control.example/health', 'https_status': 204},
                  'report_url': 'https://shop.example/api/admin/wg-fleet/endpoint-probes/report',
                  'token_file': str(code / 'unused.token'), 'state_file': str(state / 'sequence.json')}
        config_file = code / 'config.json'
        config_file.write_text(json.dumps(config))
        for path in code.iterdir():
            path.chmod(0o600)
        probe._write_json(config['state_file'], {'binding': probe.state_binding(config), 'sequence': 1})
        try:
            existing = run('Check transient unit', ['systemctl', 'show', unit, '--property=LoadState'], allowed=(0, 4))
            if existing != 'LoadState=not-found':
                raise RuntimeError('Refusing an existing transient unit')
            run('Create disposable namespace', ['ip', 'netns', 'add', namespace])
            created_namespace = True
            metadata = Path('/run/netns', namespace).stat()
            namespace_inode = metadata.st_dev, metadata.st_ino
            run('Create synthetic interface', ['ip', '-n', namespace, 'link', 'add', 'wgcheck', 'type', 'wireguard'])
            # Deliberately no IP addresses, routes or persistent keepalive.
            # Setting this fixture's endpoint creates no traffic; both route
            # checks fail before any DNS/HTTPS packet can be attempted.
            configure_identity(namespace, private_key, peer_key)
            run('Enable synthetic interface', ['ip', '-n', namespace, 'link', 'set', 'wgcheck', 'up'])
            content = service._units('sandbox-' + nonce, config_file, config['state_file'], 60)['service'].decode()
            section = content.split('[Service]\n', 1)[1]
            properties = [line for line in section.splitlines() if line and not line.startswith('ExecStart=')]
            command = ['systemd-run', '--quiet', '--wait', '--collect', '--unit=' + unit,
                       '--property=Description=' + description]
            command += ['--property=' + value for value in properties]
            command += ['/usr/bin/python3', str(code / 'check.py'), '--child', str(config_file), str(code / 'forbidden-write')]
            run('Run actual endpoint sandbox', command, timeout=105)
            result = json.loads((state / 'result.json').read_text())
            if (result.get('sequence') != 2 or result.get('external_traffic_tested') is not False
                    or result.get('wrong_endpoint_rejected') is not True):
                raise RuntimeError('Unexpected endpoint sandbox result')
            if Path(config['state_file']).stat().st_mode & 0o777 != 0o600:
                raise RuntimeError('Counter lost private permissions')
        finally:
            info = run('Inspect sandbox cleanup', ['systemctl', 'show', unit, '--property=Description'], allowed=(0, 4))
            if info == 'Description=' + description:
                run('Stop sandbox unit', ['systemctl', 'stop', unit])
            if created_namespace:
                metadata = Path('/run/netns', namespace).stat()
                if (metadata.st_dev, metadata.st_ino) != namespace_inode:
                    raise RuntimeError('Namespace ownership changed; refusing cleanup')
                run('Remove disposable namespace', ['ip', 'netns', 'delete', namespace])
            for family in (4, 6):
                if run('Recheck host routes', ['ip', f'-{family}', '-j', 'route', 'show', 'table', 'main']) != routes[family]:
                    raise RuntimeError('Host routing changed during endpoint sandbox check')
    if args.report:
        probe._write_json(args.report, result)
    print(json.dumps({'state': 'passed', **result}))


if __name__ == '__main__':
    try:
        if len(sys.argv) == 4 and sys.argv[1] == '--child':
            child(*sys.argv[2:])
        else:
            main()
    except Exception as error:
        print(json.dumps({'state': 'failed', 'error': str(error) if isinstance(error, RuntimeError) else 'EndpointSandboxCheckFailed'}), file=sys.stderr)
        raise SystemExit(1)
