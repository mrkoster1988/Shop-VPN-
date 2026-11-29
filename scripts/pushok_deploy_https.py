#!/usr/bin/env python3
"""Publish a locally accepted Pushok Deploy node behind a restricted HTTPS proxy.

The existing Shop WG Fleet is the only DNS writer. No Shop changes, token
generation, firewall changes, or access allocation are performed here.
Only fresh bootstrap-owned VPS installations are supported.
"""
import argparse
import contextlib
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import urllib.parse
import urllib.request

import pushok_deploy as boot

NAME = 'pushok-deploy-caddy'
LABEL = 'io.pushok.deploy.https-owner'
CADDY_IMAGE = r'docker\.io/library/caddy@sha256:[0-9a-f]{64}'
DOMAIN = r'wg[1-9][0-9]{0,8}\.pushok\.shop'
RESOLVERS = (
    'https://dns.google/resolve',
    'https://cloudflare-dns.com/dns-query',
)
MAX_REPLY = 65536


class HTTPSFailure(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise HTTPSFailure(reason)


def public_v4(value):
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise HTTPSFailure('PublicIPv4Required') from None
    require(ip.is_global and not ip.is_multicast and not ip.is_reserved,
            'PublicIPv4Required')
    return str(ip)


def parameters(ip, image, domain, caddy_image, allow):
    node = boot.target(ip, image)
    require(re.fullmatch(DOMAIN, domain), 'ManagedFleetDomainRequired')
    require(re.fullmatch(CADDY_IMAGE, caddy_image), 'PinnedOfficialCaddyImageRequired')
    require(1 <= len(allow) <= 8, 'ExplicitAccessAllowlistRequired')
    addresses = sorted(set(public_v4(addr) for addr in allow))
    require(len(addresses) == len(allow) and node['ip'] not in addresses,
            'DistinctExternalAccessAddressesRequired')
    return {**node, 'domain': domain, 'caddy_image': caddy_image, 'allow': addresses}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPSFailure('DNSRedirectRefused')


def query(resolver, domain, kind):
    require(resolver in RESOLVERS and kind in ('A', 'AAAA'), 'InvalidDNSQuery')
    require(re.fullmatch(DOMAIN, domain), 'ManagedFleetDomainRequired')
    url = resolver + '?' + urllib.parse.urlencode({'name': domain, 'type': kind})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                        urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    req = urllib.request.Request(url, headers={'Accept': 'application/dns-json'})
    try:
        with opener.open(req, timeout=8) as response:
            require(response.status == 200, 'PublicDNSUnavailable')
            raw = response.read(MAX_REPLY + 1)
        require(len(raw) <= MAX_REPLY, 'PublicDNSResponseTooLarge')
        body = json.loads(raw)
    except (OSError, ValueError):
        raise HTTPSFailure('PublicDNSUnavailable') from None
    require(isinstance(body, dict) and type(body.get('Status')) is int
            and body['Status'] == 0 and not body.get('TC'), 'PublicDNSNotReady')
    question = body.get('Question')
    qtype = 1 if kind == 'A' else 28
    require(isinstance(question, list) and len(question) == 1
            and isinstance(question[0], dict)
            and str(question[0].get('name', '')).lower().rstrip('.') == domain
            and question[0].get('type') == qtype, 'InvalidPublicDNSResponse')
    answer = body.get('Answer', [])
    require(isinstance(answer, list) and len(answer) <= 16, 'InvalidPublicDNSResponse')
    values = []
    for row in answer:
        # No aliases or additional addresses; Cloudflare must remain DNS only.
        require(isinstance(row, dict) and row.get('type') == qtype
                and str(row.get('name', '')).lower().rstrip('.') == domain
                and isinstance(row.get('data'), str), 'UnexpectedDNSRecord')
        try:
            addr = ipaddress.ip_address(row['data'])
        except ValueError:
            raise HTTPSFailure('InvalidPublicDNSResponse') from None
        require(addr.version == (4 if kind == 'A' else 6), 'UnexpectedDNSRecord')
        values.append(str(addr))
    return values


def check_dns(spec, lookup=None):
    lookup = lookup or query
    for resolver in RESOLVERS:
        require(lookup(resolver, spec['domain'], 'A') == [spec['ip']],
                'PublicAMismatch')
        # This installer is IPv4-only. An unexpected AAAA could misroute ACME.
        require(lookup(resolver, spec['domain'], 'AAAA') == [], 'UnexpectedAAAA')


def root():
    return boot.ROOT / 'https'


def caddyfile(spec):
    allow = ' '.join(['127.0.0.1', *spec['allow']])
    return (
        '{\n'
        '    admin off\n'
        '    servers {\n'
        '        protocols h1 h2\n'
        '        strict_sni_host on\n'
        '    }\n'
        '}\n'
        + spec['domain'] + ' {\n'
        '    bind 127.0.0.1 ' + spec['ip'] + '\n'
        '    @allowed remote_ip ' + allow + '\n'
        '    handle @allowed {\n'
        '        reverse_proxy 127.0.0.1:10086\n'
        '    }\n'
        '    handle {\n'
        '        respond 403\n'
        '    }\n'
        '}\n'
    )


def validate_spec(spec):
    require(parameters(spec['ip'], spec['image'], spec['domain'], spec['caddy_image'],
                       spec['allow']) == spec, 'InvalidPublicationSpec')


def local_bootstrap(spec):
    validate_spec(spec)
    boot.check_host(spec)
    state = boot.read_state()
    require(state.get('state') == 'local_ready'
            and all(state.get(k) == spec[k] for k in ('ip', 'image')),
            'MatchingLocalBootstrapRequired')
    boot.verify(state)
    return state


@contextlib.contextmanager
def exclusive():
    require(os.geteuid() == 0, 'RootRequiredOnVPS')
    fd = os.open(boot.LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
                and not s.st_mode & 0o077, 'UnsafeLock')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise HTTPSFailure('DeploymentAlreadyRunning') from None
        yield
    finally:
        os.close(fd)


def clean_ports():
    require(not os.path.lexists(root()), 'ExistingOrInterruptedHTTPSPublication')
    require(not any(os.path.lexists(p) for p in (
        '/etc/caddy/Caddyfile', '/etc/nginx/nginx.conf')),
        'ExistingWebServer')
    sockets = boot.command(['ss', '-H', '-lntu'], capture=True)
    for line in sockets.splitlines():
        fields = line.split()
        require(len(fields) >= 5, 'UnexpectedSocketListing')
        require(fields[4].rsplit(':', 1)[-1] not in ('80', '443'),
                'ExistingWebServicePort')
    # Docker published ports can exist even with no listening userland proxy.
    ids = boot.command(['docker', 'ps', '-aq'], capture=True).splitlines()
    require(len(ids) == 1, 'UnexpectedContainersOnDedicatedHost')
    info = json.loads(boot.command(['docker', 'inspect', ids[0]], capture=True))
    require(len(info) == 1 and info[0].get('Name') == '/' + boot.NAME,
            'UnexpectedContainersOnDedicatedHost')


def plan(spec):
    local_bootstrap(spec)
    clean_ports()
    check_dns(spec)
    return output(spec, 'dns_ready')


def output(spec, state):
    return {'state': state, 'ip': spec['ip'], 'domain': spec['domain'],
            'dashboard_url': 'https://' + spec['domain'],
            'access_allowlist': spec['allow'], 'data_plane_accepted': False,
            'shop_registered': False, 'allocation_allowed': False}


def state_path():
    return root() / 'state.json'


def save(state):
    # A single immutable publication intent; no overwrite or automatic replay.
    boot.write_new(state_path(), json.dumps(state, sort_keys=True) + '\n')
    boot.sync_directory(root())
    boot.sync_directory(boot.ROOT)


def load(spec, node):
    boot.private_dir(root())
    boot.private_file(state_path())
    state = json.loads(state_path().read_text())
    require(state.get('spec') == spec and state.get('owner') == node['owner'],
            'HTTPSPublicationOwnershipMismatch')
    return state


def mount_args():
    result = []
    for local, remote, ro in (('conf', '/etc/caddy', True), ('data', '/data', False),
                               ('config', '/config', False)):
        result += ['--mount', 'type=bind,source=' + str(root() / local)
                   + ',target=' + remote + (',readonly' if ro else '')]
    return result


def security_args():
    return ['--cap-drop=ALL', '--cap-add=NET_BIND_SERVICE', '--read-only',
            '--security-opt=no-new-privileges:true', '--tmpfs', '/tmp:rw,noexec,nosuid,size=16m']


def start_args(spec, owner):
    return ['docker', 'run', '-d', '--pull=never', '--name', NAME,
            '--label', LABEL + '=' + owner, '--network=host',
            '--restart', 'unless-stopped', *security_args(), *mount_args(),
            '--entrypoint', 'caddy', spec['caddy_image'], 'run',
            '--config', '/etc/caddy/Caddyfile', '--adapter', 'caddyfile']


def owned_container(spec, owner):
    info = json.loads(boot.command(['docker', 'inspect', NAME], capture=True))
    require(isinstance(info, list) and len(info) == 1, 'HTTPSContainerMissing')
    row = info[0]
    require(row['Config']['Labels'].get(LABEL) == owner
            and row['Config']['Image'] == spec['caddy_image'],
            'HTTPSContainerOwnershipMismatch')
    return row


def verify_container(spec, owner):
    row = owned_container(spec, owner)
    host = row['HostConfig']
    require(row['State']['Running'] and host['NetworkMode'] == 'host'
            and not host['Privileged'] and host['ReadonlyRootfs']
            and {str(x).upper() for x in host['CapDrop']} == {'ALL'}
            and {str(x).upper().removeprefix('CAP_') for x in host['CapAdd']} == {'NET_BIND_SERVICE'},
            'UnexpectedHTTPSContainerConfiguration')
    require(any(x in ('no-new-privileges', 'no-new-privileges:true')
                for x in host.get('SecurityOpt', [])), 'UnexpectedHTTPSContainerConfiguration')
    expected = {('/etc/caddy', str(root() / 'conf'), False),
                ('/data', str(root() / 'data'), True),
                ('/config', str(root() / 'config'), True)}
    actual = {(m['Destination'], m['Source'], m['RW']) for m in row['Mounts']}
    require(actual == expected, 'UnexpectedHTTPSContainerMounts')
    for name in ('conf', 'data', 'config'):
        boot.private_dir(root() / name)
    path = root() / 'conf' / 'Caddyfile'
    boot.private_file(path)
    require(path.read_text() == caddyfile(spec), 'HTTPSConfigurationChanged')
    require(row['Config'].get('Entrypoint') == ['caddy']
            and row['Config'].get('Cmd') == ['run', '--config', '/etc/caddy/Caddyfile',
                                            '--adapter', 'caddyfile'],
            'HTTPSContainerCommandChanged')


def publish(spec, confirm_ip, confirm_domain):
    require(confirm_ip == spec['ip'] and confirm_domain == spec['domain'],
            'ExplicitIPAndDomainConfirmationRequired')
    with exclusive():
        node = local_bootstrap(spec)
        clean_ports()
        check_dns(spec)
        root().mkdir(mode=0o700)
        save({'spec': spec, 'owner': node['owner'], 'config_sha256':
              hashlib.sha256(caddyfile(spec).encode()).hexdigest()})
        try:
            for name in ('conf', 'data', 'config'):
                (root() / name).mkdir(mode=0o700)
            boot.write_new(root() / 'conf' / 'Caddyfile', caddyfile(spec))
            boot.sync_directory(root() / 'conf')
            boot.command(['docker', 'pull', spec['caddy_image']], timeout=600)
            boot.command(['docker', 'run', '--rm', '--pull=never', '--network=none',
                          *security_args(), *mount_args(), '--entrypoint', 'caddy',
                          spec['caddy_image'], 'validate', '--config',
                          '/etc/caddy/Caddyfile', '--adapter', 'caddyfile'], timeout=60)
            # Recheck DNS immediately before starting public listeners.
            check_dns(spec)
            boot.command(start_args(spec, node['owner']), timeout=120)
            verify_container(spec, node['owner'])
        except Exception:
            # Never stop another service; preserve intent and certificate storage.
            try:
                row = owned_container(spec, node['owner'])
                if row['State']['Running']:
                    boot.command(['docker', 'stop', NAME], timeout=60)
            except Exception:
                pass
            raise HTTPSFailure('HTTPSPublicationNeedsReview') from None
        return output(spec, 'tls_pending')


def local_tls(spec):
    # Validate the real publicly trusted certificate with the domain as SNI;
    # connect only to the local owned proxy, not an arbitrary resolved IP.
    try:
        with socket.create_connection(('127.0.0.1', 443), timeout=8) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=spec['domain']) as tls:
                request = ('HEAD / HTTP/1.1\r\nHost: ' + spec['domain']
                           + '\r\nConnection: close\r\n\r\n').encode('ascii')
                tls.sendall(request)
                response = http.client.HTTPResponse(tls, method='HEAD')
                try:
                    response.begin()
                    require(response.status == 200, 'HTTPSPanelNotReady')
                finally:
                    response.close()
    except (OSError, http.client.HTTPException):
        raise HTTPSFailure('TLSOrHTTPSNotReady') from None


def status(spec):
    node = local_bootstrap(spec)
    load(spec, node)
    verify_container(spec, node['owner'])
    check_dns(spec)
    try:
        local_tls(spec)
    except HTTPSFailure:
        return output(spec, 'tls_pending')
    return output(spec, 'local_https_ready')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('plan', 'publish', 'status'))
    parser.add_argument('--ip', required=True)
    parser.add_argument('--image', required=True)
    parser.add_argument('--domain', required=True)
    parser.add_argument('--caddy-image', required=True)
    parser.add_argument('--allow-ip', action='append', default=[])
    parser.add_argument('--confirm-ip')
    parser.add_argument('--confirm-domain')
    args = parser.parse_args(argv)
    try:
        spec = parameters(args.ip, args.image, args.domain, args.caddy_image, args.allow_ip)
        if args.action == 'plan':
            result = plan(spec)
        elif args.action == 'publish':
            result = publish(spec, args.confirm_ip, args.confirm_domain)
        else:
            result = status(spec)
        print(json.dumps(result, sort_keys=True))
        return 0 if result['state'] in ('dns_ready', 'local_https_ready') else 3
    except (HTTPSFailure, boot.DeployError) as exc:
        print(json.dumps({'state': 'blocked', 'error': str(exc)}))
        return 1
    except (OSError, ValueError, KeyError, TypeError):
        print(json.dumps({'state': 'blocked', 'error': 'HTTPSOperationFailed'}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
