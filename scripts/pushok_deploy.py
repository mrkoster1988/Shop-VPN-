#!/usr/bin/env python3
"""Pushok Deploy: explicit, fail-closed bootstrap of a new dedicated WG VPS.

No Shop writes, DNS mutations, public dashboard, peer creation or auto-upgrade.
Run locally on the VPS or via pinned OpenSSH identity from a trusted controller.
Only an explicitly selected official image digest is accepted.
"""
import argparse
import configparser
import fcntl
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import time

ROOT = Path('/var/lib/pushok-deploy')
LOCK = Path('/run/lock/pushok-deploy.lock')
NAME = 'pushok-deploy-wgdashboard'
IMAGE = r'ghcr\.io/wgdashboard/wgdashboard@sha256:[0-9a-f]{64}'
LABEL = 'io.pushok.deploy.owner'
NETWORK = '10.66.0.0/24'
WG_PORT = 51820
PANEL_PORT = 10086


class DeployError(Exception):
    pass


def require(value, code):
    if not value:
        raise DeployError(code)


def target(ip, image):
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        raise DeployError('PublicIPv4Required') from None
    require(addr.is_global and not addr.is_multicast and not addr.is_reserved,
            'PublicIPv4Required')
    require(re.fullmatch(IMAGE, image), 'OfficialImageDigestRequired')
    return {'ip': str(addr), 'image': image}


def command(args, *, timeout=30, capture=False):
    try:
        # Do not inherit a controller's DOCKER_HOST, Docker context or shell PATH.
        argv = [args[0], '--host', 'unix:///var/run/docker.sock', *args[1:]] if args[0] == 'docker' else args
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, check=True, timeout=timeout,
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/root',
                                     'LC_ALL': 'C', 'DEBIAN_FRONTEND': 'noninteractive'})
        return result.stdout.decode().strip() if capture else None
    except (OSError, subprocess.SubprocessError, UnicodeError):
        # Output may contain secrets or host information. Never echo it here.
        raise DeployError('CommandFailed:' + Path(args[0]).name) from None


def write_new(path, content):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as out:
        out.write(content)
        out.flush()
        os.fsync(out.fileno())


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def private_dir(path):
    s = path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0
            and not s.st_mode & 0o077, 'UnsafeStateDirectory')


def private_file(path):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
            and not s.st_mode & 0o077, 'UnsafeStateFile')


def read_state():
    private_dir(ROOT)
    path = ROOT / 'state.json'
    private_file(path)
    return json.loads(path.read_text())


def save_state(state):
    tmp = ROOT / ('.state-' + secrets.token_hex(8))
    write_new(tmp, json.dumps(state, sort_keys=True) + '\n')
    os.replace(tmp, ROOT / 'state.json')
    sync_directory(ROOT)


def check_host(spec):
    require(os.geteuid() == 0, 'RootRequiredOnVPS')
    require(sys.platform == 'linux', 'LinuxRequired')
    info = dict(line.split('=', 1) for line in Path('/etc/os-release').read_text().splitlines()
                if '=' in line and not line.startswith('#'))
    require(info.get('ID', '').strip('"') == 'ubuntu'
            and info.get('VERSION_ID', '').strip('"') == '24.04',
            'Ubuntu2404Required')
    addresses = json.loads(command(['ip', '-j', '-4', 'addr', 'show'], capture=True))
    require(any(a.get('local') == spec['ip'] for link in addresses
                for a in link.get('addr_info', [])), 'TargetIPv4NotOnHost')
    require(shutil.disk_usage('/var/lib').free >= 2 * 1024**3, 'InsufficientDisk')
    memory = re.search(r'^MemTotal:\s+(\d+)\s+kB', Path('/proc/meminfo').read_text(), re.M)
    require(memory and int(memory.group(1)) >= 512 * 1024, 'InsufficientMemory')


def check_clean():
    require(not os.path.lexists(ROOT), 'ExistingOrInterruptedDeploy')
    for base in ('/etc/wireguard', '/etc/amnezia/amneziawg'):
        path = Path(base)
        require(not os.path.lexists(path) or
                (path.is_dir() and not path.is_symlink() and not any(path.iterdir())),
                'ExistingWireGuardConfiguration')
    require(not json.loads(command(['ip', '-j', 'link', 'show', 'type', 'wireguard'],
                                   capture=True)), 'ExistingWireGuardInterface')
    sockets = command(['ss', '-H', '-lntu'], capture=True)
    for line in sockets.splitlines():
        fields = line.split()
        require(len(fields) >= 5, 'UnexpectedSocketListing')
        port = fields[4].rsplit(':', 1)[-1]
        require(port not in {'80', '443', str(PANEL_PORT), str(WG_PORT)},
                'ExistingServicePort')
    if shutil.which('docker'):
        require(not command(['docker', 'ps', '-aq'], capture=True),
                'ExistingDockerContainers')
    require(not Path('/etc/caddy/Caddyfile').exists()
            and not Path('/etc/nginx/nginx.conf').exists(), 'ExistingWebServer')


def container_info(state):
    data = json.loads(command(['docker', 'inspect', NAME], capture=True))
    require(isinstance(data, list) and len(data) == 1, 'ContainerMissing')
    info = data[0]
    require(info['Config']['Labels'].get(LABEL) == state['owner']
            and info['Config']['Image'] == state['image'],
            'ContainerOwnershipMismatch')
    return info


def verify(state):
    info = container_info(state)
    require(info['State']['Running'], 'ContainerNotRunning')
    expected = {
        '10086/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '10086'}],
        '51820/udp': [{'HostIp': state['ip'], 'HostPort': '51820'}],
    }
    require(info['HostConfig']['PortBindings'] == expected
            and not info['HostConfig']['Privileged'], 'UnexpectedContainerExposure')
    require(command(['docker', 'exec', NAME, 'wg', 'show', 'wg0', 'listen-port'],
                    capture=True) == str(WG_PORT), 'WireGuardNotListening')
    require(command(['docker', 'exec', NAME, 'sysctl', '-n', 'net.ipv4.ip_forward'],
                    capture=True) == '1', 'ContainerForwardingDisabled')
    command(['docker', 'exec', NAME, 'iptables', '-t', 'nat', '-C', 'POSTROUTING',
             '-s', NETWORK, '-o', 'eth0', '-j', 'MASQUERADE'])
    ini = configparser.ConfigParser(interpolation=None)
    path = ROOT / 'data' / 'wg-dashboard.ini'
    require(path.is_file() and not path.is_symlink(), 'DashboardSettingsMissing')
    ini.read(path)
    require(ini.getboolean('Server', 'auth_req', fallback=False)
            and ini.get('Account', 'username', fallback='') == 'pushokadmin'
            and ini.getboolean('Account', 'enable_totp', fallback=False)
            and ini.getboolean('Other', 'welcome_session', fallback=True) is False
            and ini.get('Account', 'password', fallback='').startswith(tuple(chr(36) + prefix + chr(36) for prefix in ('2a', '2b', '2y'))),
            'DashboardAuthenticationNotConfirmed')
    require(ini.get('Peers', 'remote_endpoint', fallback='') == state['ip'],
            'DashboardEndpointMismatch')
    conn = http.client.HTTPConnection('127.0.0.1', PANEL_PORT, timeout=5)
    try:
        conn.request('HEAD', '/')
        result = conn.getresponse()
        require(result.status == 200, 'DashboardHTTPNotReady')
    finally:
        conn.close()


def wait_ready(state, seconds=180):
    deadline = time.monotonic() + seconds
    while True:
        try:
            verify(state)
            return
        except (DeployError, OSError, ValueError, KeyError, http.client.HTTPException,
                configparser.Error):
            if time.monotonic() >= deadline:
                raise DeployError('LocalReadinessNotConfirmed') from None
            time.sleep(3)


def config_text(key):
    require(re.fullmatch(r'[A-Za-z0-9+/]{43}=', key), 'InvalidGeneratedWireGuardKey')
    return (
        '[Interface]\nAddress = 10.66.0.1/24\nListenPort = 51820\n'
        'PrivateKey = ' + key + '\nMTU = 1420\n'
        'PostUp = iptables -A FORWARD -i %i -o eth0 -j ACCEPT; '
        'iptables -A FORWARD -i eth0 -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; '
        'iptables -t nat -A POSTROUTING -s 10.66.0.0/24 -o eth0 -j MASQUERADE\n'
        'PostDown = iptables -D FORWARD -i %i -o eth0 -j ACCEPT; '
        'iptables -D FORWARD -i eth0 -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; '
        'iptables -t nat -D POSTROUTING -s 10.66.0.0/24 -o eth0 -j MASQUERADE\n'
    )


def run_args(state):
    args = ['docker', 'run', '-d', '--pull=never', '--name', NAME,
            '--label', LABEL + '=' + state['owner'], '--restart', 'unless-stopped',
            '--cap-add', 'NET_ADMIN', '--sysctl', 'net.ipv4.ip_forward=1',
            '--publish', '127.0.0.1:10086:10086/tcp',
            '--publish', state['ip'] + ':51820:51820/udp',
            '--env-file', str(ROOT / 'dashboard.env')]
    for local, remote in (('wireguard', '/etc/wireguard'),
                          ('amnezia', '/etc/amnezia/amneziawg'), ('data', '/data')):
        args += ['--mount', 'type=bind,source=' + str(ROOT / local) + ',target=' + remote]
    return args + [state['image']]


def report(state):
    return {'state': state['state'], 'ip': state['ip'], 'image': state['image'],
            'dashboard': 'http://127.0.0.1:10086', 'wireguard_port': WG_PORT,
            'credential_file_on_vps': str(ROOT / 'dashboard.env'),
            'public_dashboard': False, 'data_plane_accepted': False,
            'shop_registered': False}


def install(spec, confirmation):
    require(confirmation == spec['ip'], 'ExplicitTargetConfirmationRequired')
    check_host(spec)
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
                and not s.st_mode & 0o077, 'UnsafeLock')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise DeployError('DeploymentAlreadyRunning') from None
        if os.path.lexists(ROOT):
            state = read_state()
            require(all(state.get(k) == v for k, v in spec.items())
                    and state.get('state') == 'local_ready', 'ExistingOrInterruptedDeploy')
            verify(state)
            return report(state)
        check_clean()
        ROOT.mkdir(mode=0o700)
        state = {**spec, 'owner': secrets.token_hex(16), 'state': 'installing'}
        save_state(state)
        try:
            command(['apt-get', 'update'], timeout=300)
            packages = ['wireguard-tools', 'kmod']
            if not shutil.which('docker'):
                packages.append('docker.io')
            command(['apt-get', 'install', '-y', '--no-install-recommends'] + packages,
                    timeout=600)
            command(['modprobe', 'wireguard'])
            command(['systemctl', 'enable', '--now', 'docker'], timeout=60)
            require(not command(['docker', 'ps', '-aq'], capture=True),
                    'ExistingDockerContainers')
            command(['docker', 'pull', spec['image']], timeout=600)
            for directory in ('wireguard', 'amnezia', 'data'):
                (ROOT / directory).mkdir(mode=0o700)
            write_new(ROOT / 'wireguard' / 'wg0.conf',
                      config_text(command(['wg', 'genkey'], capture=True)))
            write_new(ROOT / 'dashboard.env', '\n'.join([
                'username=pushokadmin', 'password=' + secrets.token_urlsafe(36),
                'enable_totp=true', 'welcome_session=false',
                'dynamic_config=false', 'wg_autostart=wg0',
                'public_ip=' + spec['ip'], 'tz=Europe/Moscow',
                'global_dns=9.9.9.9', 'wgd_port=10086', ''
            ]))
            command(run_args(state), timeout=120)
            wait_ready(state)
            state['state'] = 'local_ready'
            save_state(state)
            return report(state)
        except Exception:
            # Stop only a container proven to belong to this deployment.
            # Keep keys, state, logs, packages and all files for recovery.
            try:
                info = container_info(state)
                if info['State']['Running']:
                    command(['docker', 'stop', NAME], timeout=60)
            except Exception:
                pass
            state['state'] = 'needs_recovery'
            save_state(state)
            raise DeployError('InstallationNeedsRecovery') from None
    finally:
        os.close(fd)


def status(spec):
    check_host(spec)
    state = read_state()
    require(all(state.get(k) == v for k, v in spec.items()), 'TargetMismatch')
    if state.get('state') == 'local_ready':
        verify(state)
    return report(state)


def ssh_args(spec, mode, identity, known_hosts, confirmation=None):
    remote = ['python3', '-', mode, '--on-vps', '--ip', spec['ip'],
              '--image', spec['image']]
    if confirmation is not None:
        remote += ['--confirm-ip', confirmation]
    return ['ssh', '-F', '/dev/null', '-T', '-o', 'BatchMode=yes',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', 'UserKnownHostsFile=' + str(known_hosts), '-o', 'IdentitiesOnly=yes',
            '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes',
            '-o', 'ConnectTimeout=10', '-i', str(identity),
            'root@' + spec['ip'], shlex.join(remote)]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['plan', 'install', 'status'])
    parser.add_argument('--ip', required=True)
    parser.add_argument('--image', required=True)
    parser.add_argument('--confirm-ip')
    parser.add_argument('--on-vps', action='store_true')
    parser.add_argument('--identity', type=Path)
    parser.add_argument('--known-hosts', type=Path)
    args = parser.parse_args(argv)
    try:
        spec = target(args.ip, args.image)
        if args.mode == 'install':
            require(args.confirm_ip == spec['ip'], 'ExplicitTargetConfirmationRequired')
        if not args.on_vps:
            require(args.identity and args.known_hosts, 'SSHIdentityAndKnownHostsRequired')
            identity, hosts = args.identity.expanduser().absolute(), args.known_hosts.expanduser().absolute()
            require(identity.is_file() and hosts.is_file(), 'SSHFilesMissing')
            require(not identity.stat().st_mode & 0o077, 'SSHIdentityPermissions')
            result = subprocess.run(ssh_args(spec, args.mode, identity, hosts, args.confirm_ip),
                                    input=Path(__file__).read_bytes(), timeout=2100)
            return result.returncode
        require(not args.identity and not args.known_hosts, 'UnexpectedLocalSSHOptions')
        if args.mode == 'plan':
            check_host(spec)
            check_clean()
            result = {'state': 'preflight_ok', **spec, 'mutations': False}
        elif args.mode == 'install':
            result = install(spec, args.confirm_ip)
        else:
            result = status(spec)
        print(json.dumps(result, sort_keys=True))
        return 0 if result['state'] in ('preflight_ok', 'local_ready') else 1
    except DeployError as exc:
        print(json.dumps({'state': 'blocked', 'error': str(exc)}))
        return 1
    except (OSError, ValueError, KeyError, subprocess.SubprocessError,
            configparser.Error, http.client.HTTPException):
        print(json.dumps({'state': 'blocked', 'error': 'LocalOrSSHOperationFailed'}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
, '$2b
            'DashboardAuthenticationNotConfirmed')
    conn = http.client.HTTPConnection('127.0.0.1', PANEL_PORT, timeout=5)
    try:
        conn.request('HEAD', '/')
        result = conn.getresponse()
        require(result.status == 200, 'DashboardHTTPNotReady')
    finally:
        conn.close()


def wait_ready(state, seconds=180):
    deadline = time.monotonic() + seconds
    while True:
        try:
            verify(state)
            return
        except (DeployError, OSError, ValueError, KeyError, http.client.HTTPException,
                configparser.Error):
            if time.monotonic() >= deadline:
                raise DeployError('LocalReadinessNotConfirmed') from None
            time.sleep(3)


def config_text(key):
    require(re.fullmatch(r'[A-Za-z0-9+/]{43}=', key), 'InvalidGeneratedWireGuardKey')
    return (
        '[Interface]\nAddress = 10.66.0.1/24\nListenPort = 51820\n'
        'PrivateKey = ' + key + '\nMTU = 1420\n'
        'PostUp = iptables -A FORWARD -i %i -o eth0 -j ACCEPT; '
        'iptables -A FORWARD -i eth0 -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; '
        'iptables -t nat -A POSTROUTING -s 10.66.0.0/24 -o eth0 -j MASQUERADE\n'
        'PostDown = iptables -D FORWARD -i %i -o eth0 -j ACCEPT; '
        'iptables -D FORWARD -i eth0 -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; '
        'iptables -t nat -D POSTROUTING -s 10.66.0.0/24 -o eth0 -j MASQUERADE\n'
    )


def run_args(state):
    args = ['docker', 'run', '-d', '--pull=never', '--name', NAME,
            '--label', LABEL + '=' + state['owner'], '--restart', 'unless-stopped',
            '--cap-add', 'NET_ADMIN', '--sysctl', 'net.ipv4.ip_forward=1',
            '--publish', '127.0.0.1:10086:10086/tcp',
            '--publish', state['ip'] + ':51820:51820/udp',
            '--env-file', str(ROOT / 'dashboard.env')]
    for local, remote in (('wireguard', '/etc/wireguard'),
                          ('amnezia', '/etc/amnezia/amneziawg'), ('data', '/data')):
        args += ['--mount', 'type=bind,source=' + str(ROOT / local) + ',target=' + remote]
    return args + [state['image']]


def report(state):
    return {'state': state['state'], 'ip': state['ip'], 'image': state['image'],
            'dashboard': 'http://127.0.0.1:10086', 'wireguard_port': WG_PORT,
            'credential_file_on_vps': str(ROOT / 'dashboard.env'),
            'public_dashboard': False, 'data_plane_accepted': False,
            'shop_registered': False}


def install(spec, confirmation):
    require(confirmation == spec['ip'], 'ExplicitTargetConfirmationRequired')
    check_host(spec)
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
                and not s.st_mode & 0o077, 'UnsafeLock')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise DeployError('DeploymentAlreadyRunning') from None
        if os.path.lexists(ROOT):
            state = read_state()
            require(all(state.get(k) == v for k, v in spec.items())
                    and state.get('state') == 'local_ready', 'ExistingOrInterruptedDeploy')
            verify(state)
            return report(state)
        check_clean()
        ROOT.mkdir(mode=0o700)
        state = {**spec, 'owner': secrets.token_hex(16), 'state': 'installing'}
        save_state(state)
        try:
            command(['apt-get', 'update'], timeout=300)
            packages = ['wireguard-tools', 'kmod']
            if not shutil.which('docker'):
                packages.append('docker.io')
            command(['apt-get', 'install', '-y', '--no-install-recommends'] + packages,
                    timeout=600)
            command(['modprobe', 'wireguard'])
            command(['systemctl', 'enable', '--now', 'docker'], timeout=60)
            require(not command(['docker', 'ps', '-aq'], capture=True),
                    'ExistingDockerContainers')
            command(['docker', 'pull', spec['image']], timeout=600)
            for directory in ('wireguard', 'amnezia', 'data'):
                (ROOT / directory).mkdir(mode=0o700)
            write_new(ROOT / 'wireguard' / 'wg0.conf',
                      config_text(command(['wg', 'genkey'], capture=True)))
            write_new(ROOT / 'dashboard.env', '\n'.join([
                'username=pushokadmin', 'password=' + secrets.token_urlsafe(36),
                'enable_totp=true', 'dynamic_config=false', 'wg_autostart=wg0',
                'public_ip=' + spec['ip'], 'tz=Europe/Moscow',
                'global_dns=9.9.9.9', 'wgd_port=10086', ''
            ]))
            command(run_args(state), timeout=120)
            wait_ready(state)
            state['state'] = 'local_ready'
            save_state(state)
            return report(state)
        except Exception:
            # Stop only a container proven to belong to this deployment.
            # Keep keys, state, logs, packages and all files for recovery.
            try:
                info = container_info(state)
                if info['State']['Running']:
                    command(['docker', 'stop', NAME], timeout=60)
            except Exception:
                pass
            state['state'] = 'needs_recovery'
            save_state(state)
            raise DeployError('InstallationNeedsRecovery') from None
    finally:
        os.close(fd)


def status(spec):
    check_host(spec)
    state = read_state()
    require(all(state.get(k) == v for k, v in spec.items()), 'TargetMismatch')
    if state.get('state') == 'local_ready':
        verify(state)
    return report(state)


def ssh_args(spec, mode, identity, known_hosts, confirmation=None):
    remote = ['python3', '-', mode, '--on-vps', '--ip', spec['ip'],
              '--image', spec['image']]
    if confirmation is not None:
        remote += ['--confirm-ip', confirmation]
    return ['ssh', '-F', '/dev/null', '-T', '-o', 'BatchMode=yes',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', 'UserKnownHostsFile=' + str(known_hosts), '-o', 'IdentitiesOnly=yes',
            '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes',
            '-o', 'ConnectTimeout=10', '-i', str(identity),
            'root@' + spec['ip'], shlex.join(remote)]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['plan', 'install', 'status'])
    parser.add_argument('--ip', required=True)
    parser.add_argument('--image', required=True)
    parser.add_argument('--confirm-ip')
    parser.add_argument('--on-vps', action='store_true')
    parser.add_argument('--identity', type=Path)
    parser.add_argument('--known-hosts', type=Path)
    args = parser.parse_args(argv)
    try:
        spec = target(args.ip, args.image)
        if args.mode == 'install':
            require(args.confirm_ip == spec['ip'], 'ExplicitTargetConfirmationRequired')
        if not args.on_vps:
            require(args.identity and args.known_hosts, 'SSHIdentityAndKnownHostsRequired')
            identity, hosts = args.identity.expanduser().absolute(), args.known_hosts.expanduser().absolute()
            require(identity.is_file() and hosts.is_file(), 'SSHFilesMissing')
            require(not identity.stat().st_mode & 0o077, 'SSHIdentityPermissions')
            result = subprocess.run(ssh_args(spec, args.mode, identity, hosts, args.confirm_ip),
                                    input=Path(__file__).read_bytes(), timeout=2100)
            return result.returncode
        require(not args.identity and not args.known_hosts, 'UnexpectedLocalSSHOptions')
        if args.mode == 'plan':
            check_host(spec)
            check_clean()
            result = {'state': 'preflight_ok', **spec, 'mutations': False}
        elif args.mode == 'install':
            result = install(spec, args.confirm_ip)
        else:
            result = status(spec)
        print(json.dumps(result, sort_keys=True))
        return 0 if result['state'] in ('preflight_ok', 'local_ready') else 1
    except DeployError as exc:
        print(json.dumps({'state': 'blocked', 'error': str(exc)}))
        return 1
    except (OSError, ValueError, KeyError, subprocess.SubprocessError,
            configparser.Error, http.client.HTTPException):
        print(json.dumps({'state': 'blocked', 'error': 'LocalOrSSHOperationFailed'}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
, '$2y
            'DashboardAuthenticationNotConfirmed')
    conn = http.client.HTTPConnection('127.0.0.1', PANEL_PORT, timeout=5)
    try:
        conn.request('HEAD', '/')
        result = conn.getresponse()
        require(result.status == 200, 'DashboardHTTPNotReady')
    finally:
        conn.close()


def wait_ready(state, seconds=180):
    deadline = time.monotonic() + seconds
    while True:
        try:
            verify(state)
            return
        except (DeployError, OSError, ValueError, KeyError, http.client.HTTPException,
                configparser.Error):
            if time.monotonic() >= deadline:
                raise DeployError('LocalReadinessNotConfirmed') from None
            time.sleep(3)


def config_text(key):
    require(re.fullmatch(r'[A-Za-z0-9+/]{43}=', key), 'InvalidGeneratedWireGuardKey')
    return (
        '[Interface]\nAddress = 10.66.0.1/24\nListenPort = 51820\n'
        'PrivateKey = ' + key + '\nMTU = 1420\n'
        'PostUp = iptables -A FORWARD -i %i -o eth0 -j ACCEPT; '
        'iptables -A FORWARD -i eth0 -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; '
        'iptables -t nat -A POSTROUTING -s 10.66.0.0/24 -o eth0 -j MASQUERADE\n'
        'PostDown = iptables -D FORWARD -i %i -o eth0 -j ACCEPT; '
        'iptables -D FORWARD -i eth0 -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; '
        'iptables -t nat -D POSTROUTING -s 10.66.0.0/24 -o eth0 -j MASQUERADE\n'
    )


def run_args(state):
    args = ['docker', 'run', '-d', '--pull=never', '--name', NAME,
            '--label', LABEL + '=' + state['owner'], '--restart', 'unless-stopped',
            '--cap-add', 'NET_ADMIN', '--sysctl', 'net.ipv4.ip_forward=1',
            '--publish', '127.0.0.1:10086:10086/tcp',
            '--publish', state['ip'] + ':51820:51820/udp',
            '--env-file', str(ROOT / 'dashboard.env')]
    for local, remote in (('wireguard', '/etc/wireguard'),
                          ('amnezia', '/etc/amnezia/amneziawg'), ('data', '/data')):
        args += ['--mount', 'type=bind,source=' + str(ROOT / local) + ',target=' + remote]
    return args + [state['image']]


def report(state):
    return {'state': state['state'], 'ip': state['ip'], 'image': state['image'],
            'dashboard': 'http://127.0.0.1:10086', 'wireguard_port': WG_PORT,
            'credential_file_on_vps': str(ROOT / 'dashboard.env'),
            'public_dashboard': False, 'data_plane_accepted': False,
            'shop_registered': False}


def install(spec, confirmation):
    require(confirmation == spec['ip'], 'ExplicitTargetConfirmationRequired')
    check_host(spec)
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
                and not s.st_mode & 0o077, 'UnsafeLock')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise DeployError('DeploymentAlreadyRunning') from None
        if os.path.lexists(ROOT):
            state = read_state()
            require(all(state.get(k) == v for k, v in spec.items())
                    and state.get('state') == 'local_ready', 'ExistingOrInterruptedDeploy')
            verify(state)
            return report(state)
        check_clean()
        ROOT.mkdir(mode=0o700)
        state = {**spec, 'owner': secrets.token_hex(16), 'state': 'installing'}
        save_state(state)
        try:
            command(['apt-get', 'update'], timeout=300)
            packages = ['wireguard-tools', 'kmod']
            if not shutil.which('docker'):
                packages.append('docker.io')
            command(['apt-get', 'install', '-y', '--no-install-recommends'] + packages,
                    timeout=600)
            command(['modprobe', 'wireguard'])
            command(['systemctl', 'enable', '--now', 'docker'], timeout=60)
            require(not command(['docker', 'ps', '-aq'], capture=True),
                    'ExistingDockerContainers')
            command(['docker', 'pull', spec['image']], timeout=600)
            for directory in ('wireguard', 'amnezia', 'data'):
                (ROOT / directory).mkdir(mode=0o700)
            write_new(ROOT / 'wireguard' / 'wg0.conf',
                      config_text(command(['wg', 'genkey'], capture=True)))
            write_new(ROOT / 'dashboard.env', '\n'.join([
                'username=pushokadmin', 'password=' + secrets.token_urlsafe(36),
                'enable_totp=true', 'dynamic_config=false', 'wg_autostart=wg0',
                'public_ip=' + spec['ip'], 'tz=Europe/Moscow',
                'global_dns=9.9.9.9', 'wgd_port=10086', ''
            ]))
            command(run_args(state), timeout=120)
            wait_ready(state)
            state['state'] = 'local_ready'
            save_state(state)
            return report(state)
        except Exception:
            # Stop only a container proven to belong to this deployment.
            # Keep keys, state, logs, packages and all files for recovery.
            try:
                info = container_info(state)
                if info['State']['Running']:
                    command(['docker', 'stop', NAME], timeout=60)
            except Exception:
                pass
            state['state'] = 'needs_recovery'
            save_state(state)
            raise DeployError('InstallationNeedsRecovery') from None
    finally:
        os.close(fd)


def status(spec):
    check_host(spec)
    state = read_state()
    require(all(state.get(k) == v for k, v in spec.items()), 'TargetMismatch')
    if state.get('state') == 'local_ready':
        verify(state)
    return report(state)


def ssh_args(spec, mode, identity, known_hosts, confirmation=None):
    remote = ['python3', '-', mode, '--on-vps', '--ip', spec['ip'],
              '--image', spec['image']]
    if confirmation is not None:
        remote += ['--confirm-ip', confirmation]
    return ['ssh', '-F', '/dev/null', '-T', '-o', 'BatchMode=yes',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', 'UserKnownHostsFile=' + str(known_hosts), '-o', 'IdentitiesOnly=yes',
            '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes',
            '-o', 'ConnectTimeout=10', '-i', str(identity),
            'root@' + spec['ip'], shlex.join(remote)]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['plan', 'install', 'status'])
    parser.add_argument('--ip', required=True)
    parser.add_argument('--image', required=True)
    parser.add_argument('--confirm-ip')
    parser.add_argument('--on-vps', action='store_true')
    parser.add_argument('--identity', type=Path)
    parser.add_argument('--known-hosts', type=Path)
    args = parser.parse_args(argv)
    try:
        spec = target(args.ip, args.image)
        if args.mode == 'install':
            require(args.confirm_ip == spec['ip'], 'ExplicitTargetConfirmationRequired')
        if not args.on_vps:
            require(args.identity and args.known_hosts, 'SSHIdentityAndKnownHostsRequired')
            identity, hosts = args.identity.expanduser().absolute(), args.known_hosts.expanduser().absolute()
            require(identity.is_file() and hosts.is_file(), 'SSHFilesMissing')
            require(not identity.stat().st_mode & 0o077, 'SSHIdentityPermissions')
            result = subprocess.run(ssh_args(spec, args.mode, identity, hosts, args.confirm_ip),
                                    input=Path(__file__).read_bytes(), timeout=2100)
            return result.returncode
        require(not args.identity and not args.known_hosts, 'UnexpectedLocalSSHOptions')
        if args.mode == 'plan':
            check_host(spec)
            check_clean()
            result = {'state': 'preflight_ok', **spec, 'mutations': False}
        elif args.mode == 'install':
            result = install(spec, args.confirm_ip)
        else:
            result = status(spec)
        print(json.dumps(result, sort_keys=True))
        return 0 if result['state'] in ('preflight_ok', 'local_ready') else 1
    except DeployError as exc:
        print(json.dumps({'state': 'blocked', 'error': str(exc)}))
        return 1
    except (OSError, ValueError, KeyError, subprocess.SubprocessError,
            configparser.Error, http.client.HTTPException):
        print(json.dumps({'state': 'blocked', 'error': 'LocalOrSSHOperationFailed'}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
)),
            'DashboardAuthenticationNotConfirmed')
    conn = http.client.HTTPConnection('127.0.0.1', PANEL_PORT, timeout=5)
    try:
        conn.request('HEAD', '/')
        result = conn.getresponse()
        require(result.status == 200, 'DashboardHTTPNotReady')
    finally:
        conn.close()


def wait_ready(state, seconds=180):
    deadline = time.monotonic() + seconds
    while True:
        try:
            verify(state)
            return
        except (DeployError, OSError, ValueError, KeyError, http.client.HTTPException,
                configparser.Error):
            if time.monotonic() >= deadline:
                raise DeployError('LocalReadinessNotConfirmed') from None
            time.sleep(3)


def config_text(key):
    require(re.fullmatch(r'[A-Za-z0-9+/]{43}=', key), 'InvalidGeneratedWireGuardKey')
    return (
        '[Interface]\nAddress = 10.66.0.1/24\nListenPort = 51820\n'
        'PrivateKey = ' + key + '\nMTU = 1420\n'
        'PostUp = iptables -A FORWARD -i %i -o eth0 -j ACCEPT; '
        'iptables -A FORWARD -i eth0 -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; '
        'iptables -t nat -A POSTROUTING -s 10.66.0.0/24 -o eth0 -j MASQUERADE\n'
        'PostDown = iptables -D FORWARD -i %i -o eth0 -j ACCEPT; '
        'iptables -D FORWARD -i eth0 -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; '
        'iptables -t nat -D POSTROUTING -s 10.66.0.0/24 -o eth0 -j MASQUERADE\n'
    )


def run_args(state):
    args = ['docker', 'run', '-d', '--pull=never', '--name', NAME,
            '--label', LABEL + '=' + state['owner'], '--restart', 'unless-stopped',
            '--cap-add', 'NET_ADMIN', '--sysctl', 'net.ipv4.ip_forward=1',
            '--publish', '127.0.0.1:10086:10086/tcp',
            '--publish', state['ip'] + ':51820:51820/udp',
            '--env-file', str(ROOT / 'dashboard.env')]
    for local, remote in (('wireguard', '/etc/wireguard'),
                          ('amnezia', '/etc/amnezia/amneziawg'), ('data', '/data')):
        args += ['--mount', 'type=bind,source=' + str(ROOT / local) + ',target=' + remote]
    return args + [state['image']]


def report(state):
    return {'state': state['state'], 'ip': state['ip'], 'image': state['image'],
            'dashboard': 'http://127.0.0.1:10086', 'wireguard_port': WG_PORT,
            'credential_file_on_vps': str(ROOT / 'dashboard.env'),
            'public_dashboard': False, 'data_plane_accepted': False,
            'shop_registered': False}


def install(spec, confirmation):
    require(confirmation == spec['ip'], 'ExplicitTargetConfirmationRequired')
    check_host(spec)
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
                and not s.st_mode & 0o077, 'UnsafeLock')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise DeployError('DeploymentAlreadyRunning') from None
        if os.path.lexists(ROOT):
            state = read_state()
            require(all(state.get(k) == v for k, v in spec.items())
                    and state.get('state') == 'local_ready', 'ExistingOrInterruptedDeploy')
            verify(state)
            return report(state)
        check_clean()
        ROOT.mkdir(mode=0o700)
        state = {**spec, 'owner': secrets.token_hex(16), 'state': 'installing'}
        save_state(state)
        try:
            command(['apt-get', 'update'], timeout=300)
            packages = ['wireguard-tools', 'kmod']
            if not shutil.which('docker'):
                packages.append('docker.io')
            command(['apt-get', 'install', '-y', '--no-install-recommends'] + packages,
                    timeout=600)
            command(['modprobe', 'wireguard'])
            command(['systemctl', 'enable', '--now', 'docker'], timeout=60)
            require(not command(['docker', 'ps', '-aq'], capture=True),
                    'ExistingDockerContainers')
            command(['docker', 'pull', spec['image']], timeout=600)
            for directory in ('wireguard', 'amnezia', 'data'):
                (ROOT / directory).mkdir(mode=0o700)
            write_new(ROOT / 'wireguard' / 'wg0.conf',
                      config_text(command(['wg', 'genkey'], capture=True)))
            write_new(ROOT / 'dashboard.env', '\n'.join([
                'username=pushokadmin', 'password=' + secrets.token_urlsafe(36),
                'enable_totp=true', 'dynamic_config=false', 'wg_autostart=wg0',
                'public_ip=' + spec['ip'], 'tz=Europe/Moscow',
                'global_dns=9.9.9.9', 'wgd_port=10086', ''
            ]))
            command(run_args(state), timeout=120)
            wait_ready(state)
            state['state'] = 'local_ready'
            save_state(state)
            return report(state)
        except Exception:
            # Stop only a container proven to belong to this deployment.
            # Keep keys, state, logs, packages and all files for recovery.
            try:
                info = container_info(state)
                if info['State']['Running']:
                    command(['docker', 'stop', NAME], timeout=60)
            except Exception:
                pass
            state['state'] = 'needs_recovery'
            save_state(state)
            raise DeployError('InstallationNeedsRecovery') from None
    finally:
        os.close(fd)


def status(spec):
    check_host(spec)
    state = read_state()
    require(all(state.get(k) == v for k, v in spec.items()), 'TargetMismatch')
    if state.get('state') == 'local_ready':
        verify(state)
    return report(state)


def ssh_args(spec, mode, identity, known_hosts, confirmation=None):
    remote = ['python3', '-', mode, '--on-vps', '--ip', spec['ip'],
              '--image', spec['image']]
    if confirmation is not None:
        remote += ['--confirm-ip', confirmation]
    return ['ssh', '-F', '/dev/null', '-T', '-o', 'BatchMode=yes',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', 'UserKnownHostsFile=' + str(known_hosts), '-o', 'IdentitiesOnly=yes',
            '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes',
            '-o', 'ConnectTimeout=10', '-i', str(identity),
            'root@' + spec['ip'], shlex.join(remote)]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['plan', 'install', 'status'])
    parser.add_argument('--ip', required=True)
    parser.add_argument('--image', required=True)
    parser.add_argument('--confirm-ip')
    parser.add_argument('--on-vps', action='store_true')
    parser.add_argument('--identity', type=Path)
    parser.add_argument('--known-hosts', type=Path)
    args = parser.parse_args(argv)
    try:
        spec = target(args.ip, args.image)
        if args.mode == 'install':
            require(args.confirm_ip == spec['ip'], 'ExplicitTargetConfirmationRequired')
        if not args.on_vps:
            require(args.identity and args.known_hosts, 'SSHIdentityAndKnownHostsRequired')
            identity, hosts = args.identity.expanduser().absolute(), args.known_hosts.expanduser().absolute()
            require(identity.is_file() and hosts.is_file(), 'SSHFilesMissing')
            require(not identity.stat().st_mode & 0o077, 'SSHIdentityPermissions')
            result = subprocess.run(ssh_args(spec, args.mode, identity, hosts, args.confirm_ip),
                                    input=Path(__file__).read_bytes(), timeout=2100)
            return result.returncode
        require(not args.identity and not args.known_hosts, 'UnexpectedLocalSSHOptions')
        if args.mode == 'plan':
            check_host(spec)
            check_clean()
            result = {'state': 'preflight_ok', **spec, 'mutations': False}
        elif args.mode == 'install':
            result = install(spec, args.confirm_ip)
        else:
            result = status(spec)
        print(json.dumps(result, sort_keys=True))
        return 0 if result['state'] in ('preflight_ok', 'local_ready') else 1
    except DeployError as exc:
        print(json.dumps({'state': 'blocked', 'error': str(exc)}))
        return 1
    except (OSError, ValueError, KeyError, subprocess.SubprocessError,
            configparser.Error, http.client.HTTPException):
        print(json.dumps({'state': 'blocked', 'error': 'LocalOrSSHOperationFailed'}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
