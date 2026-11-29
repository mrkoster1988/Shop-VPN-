"""Opt-in Flow v2 metadata for alternate outer WireGuard endpoints.

The original config remains the authority for the peer, port and inner routes.
No feed read creates peers, changes DNS, or treats legacy node health as proof
of a particular outer address family.
"""
import base64
import configparser
import hashlib
import ipaddress
import re
import time

from fastapi import HTTPException


HEADER = 'X-Pushok-Flow-Feed-Version'
NONCE_HEADER = 'X-Pushok-Flow-Request-Nonce'
MAX_REVISION = 9007199254740991
_IPV4_EXCLUDED = tuple(ipaddress.ip_network(value) for value in (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
    '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24',
    '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15',
    '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/3',
))
_IPV6_GLOBAL = ipaddress.ip_network('2000::/3')
_IPV6_EXCLUDED = tuple(ipaddress.ip_network(value) for value in (
    '2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20',
))


def requested_version(request):
    """An absent header keeps the existing wire format byte-for-byte in meaning."""
    values = request.headers.getlist(HEADER)
    if not values:
        return 1
    if len(values) == 1 and values[0] in ('1', '2', '3'):
        return int(values[0])
    raise HTTPException(406, 'Версия формата подключения не поддерживается')


def require_nonce(version, value):
    """A v3 response must be bound to this live HTTPS fetch, not a cached body."""
    if version != 3:
        return None
    if not isinstance(value, str) or re.fullmatch(r'[0-9a-f]{32}', value) is None:
        raise HTTPException(400, 'Некорректная отметка запроса подключения')
    return value


def requested_nonce(request):
    version = requested_version(request)
    if version != 3:
        return None
    values = request.headers.getlist(NONCE_HEADER)
    return require_nonce(version, values[0] if len(values) == 1 else None)


def response_vary(request):
    return HEADER + (', ' + NONCE_HEADER if requested_version(request) == 3 else '')


def ledger_table(version, *, device=False):
    if type(version) is not int or version not in (1, 2, 3):
        raise ValueError('Unsupported Flow feed version')
    base = 'flow_wireguard_device' if device else 'flow_wireguard'
    return f'{base}{"" if version == 1 else "_v" + str(version)}_versions'


def revision_profiles(values):
    """Proof clocks can refresh at the same semantic revision; no other field can."""
    return [{key: value for key, value in profile.items()
             if key != 'endpoint_candidates_valid_until'} for profile in values]


def candidate_address(value):
    """Conservative public subset shared with the Android v2 parser.

    This policy only restricts new metadata; it never rewrites or rejects an
    existing profile's legacy endpoint. Unsupported metadata yields no choices.
    """
    from .wg_fleet_dns import validate_endpoint_ip
    canonical = validate_endpoint_ip(value)
    address = ipaddress.ip_address(canonical)
    if address.version == 4:
        if any(address in network for network in _IPV4_EXCLUDED):
            raise ValueError('Unsupported endpoint range')
    elif address not in _IPV6_GLOBAL or any(address in network for network in _IPV6_EXCLUDED):
        raise ValueError('Unsupported endpoint range')
    return canonical


def _scope(config):
    """Return non-secret matching facts, or None for an ambiguous profile.

    A catch-all IPv6 AllowedIPs route without an IPv6 Interface Address does
    not establish an inner IPv6 capability. Require every family actually
    provisioned and routed, plus the address families of explicit DNS servers.
    """
    if not isinstance(config, str) or len(config) > 65536 or '\x00' in config:
        return None
    parser = configparser.ConfigParser(interpolation=None, strict=True,
        delimiters=('=',), inline_comment_prefixes=('#',))
    parser.optionxform = str
    try:
        parser.read_string(config)
        if set(parser.sections()) != {'Interface', 'Peer'} or parser.defaults():
            return None
        interface, peer = parser['Interface'], parser['Peer']
        endpoint = re.fullmatch(r'(\[[^\]\s]+\]|[^\s:\[\]]+):([0-9]{1,5})', peer['Endpoint'])
        if not endpoint or not 1 <= int(endpoint[2]) <= 65535:
            return None
        host = endpoint[1]
        if host.startswith('['):
            host = str(ipaddress.IPv6Address(host[1:-1]))
        else:
            try:
                host = str(ipaddress.ip_address(host))
            except ValueError:
                host = host.lower()
        if '%' in host:
            return None
        key = base64.b64decode(peer['PublicKey'], validate=True)
        if len(key) != 32:
            return None
        sources = {ipaddress.ip_interface(value.strip()).version
                   for value in interface['Address'].split(',')}
        routed = {ipaddress.ip_network(value.strip(), strict=False).version
                  for value in peer['AllowedIPs'].split(',')}
        required = sources & routed
        if not required:
            return None
        for value in interface.get('DNS', '').split(','):
            value = value.strip()
            if not value:
                continue
            try:
                family = ipaddress.ip_address(value).version
            except ValueError:
                # WireGuard also accepts DNS search domains. They do not
                # establish another inner IP family.
                continue
            if family not in required:
                return None
        return host, int(endpoint[2]), required, hashlib.sha256(key).hexdigest()
    except (ValueError, KeyError, configparser.Error):
        return None


def _candidates(conn, server_id, config, *, now):
    from . import wg_fleet_endpoints as endpoints
    from . import wg_fleet_endpoint_health as health
    scope = _scope(config)
    if scope is None or not server_id:
        return []
    row = conn.execute('''SELECT s.version,s.state,n.endpoint_ip,n.domain,n.archived
        FROM servers s JOIN wg_fleet_nodes n ON n.server_id=s.id
        WHERE s.id=? AND s.protocol='wg' ''', (server_id,)).fetchone()
    if (not row or row['archived'] or row['state'] != 'active'
            or not 1 <= row['version'] <= MAX_REVISION):
        return []
    host, port, required, public_key_hash = scope
    try:
        primary_ip = candidate_address(row['endpoint_ip'])
    except ValueError:
        return []
    if host not in (primary_ip, (row['domain'] or '').lower()):
        return []
    alternate = endpoints.alternate(conn, server_id)
    if (not alternate or not alternate['enabled'] or alternate['port'] != port
            or not 1 <= alternate['version'] <= MAX_REVISION):
        return []
    try:
        alternate_ip = candidate_address(alternate['address'])
    except ValueError:
        return []
    primary_family = ipaddress.ip_address(primary_ip).version
    if (alternate['family'] == primary_family
            or alternate['family'] != ipaddress.ip_address(alternate_ip).version
            or not health.ready_families(conn, alternate['id'], required,
                server_public_key_sha256=public_key_hash, now=now)):
        return []
    # Default is the existing configured path, not a claim that a v1 observer
    # measured its outer family. Only the alternate has endpoint-bound proof.
    return [
        {'id': 'primary', 'version': row['version'], 'family': primary_family,
         'address': primary_ip, 'port': port},
        {'id': alternate['id'], 'version': alternate['version'],
         'family': alternate['family'], 'address': alternate_ip, 'port': port},
    ]


def profiles(conn, subscription_id, values, expires, *, device_id=None, now=None, version=2):
    """Enrich only already-owned, already-prepared profiles in one transaction."""
    if not conn.in_transaction:
        raise RuntimeError('Flow v2 metadata requires transaction')
    now = int(time.time()) if now is None else now
    primary = conn.execute('SELECT server_id FROM subscriptions WHERE id=?',
                           (subscription_id,)).fetchone()
    result = []
    for index, profile in enumerate(values):
        server_id = primary['server_id'] if primary and index == 0 else None
        if index > 0:
            placement = conn.execute('''SELECT p.server_id FROM wg_fleet_placements p
                JOIN servers s ON s.id=p.server_id WHERE p.id=? AND p.subscription_id=?
                AND p.device_id IS ? AND p.role=? AND p.state='active'
                AND p.target_expires=? AND p.server_version=s.version''',
                (profile['id'], subscription_id, device_id,
                 'standby_device' if device_id else 'standby', expires)).fetchone()
            if placement:
                server_id = placement['server_id']
        candidates = _candidates(conn, server_id, profile['config'], now=now)
        metadata = {'endpoint_candidates': candidates}
        if version == 3:
            from . import wg_fleet_endpoint_health as health
            valid_until = None
            if candidates:
                _, _, required, public_key_hash = _scope(profile['config'])
                valid_until = health.ready_until(conn, candidates[1]['id'], required,
                    server_public_key_sha256=public_key_hash, now=now)
                if valid_until is not None:
                    valid_until = min(valid_until, expires, now + health.HEALTH_TTL_SECONDS)
                # v2 retains its historical inclusive boundary; v3 needs a positive
                # lifetime and never invents a fresh 180-second lease for an old proof.
                if valid_until is None or valid_until <= now:
                    metadata['endpoint_candidates'] = []
                    valid_until = None
            metadata['endpoint_candidates_valid_until'] = valid_until
        result.append({**profile, **metadata})
    return result
