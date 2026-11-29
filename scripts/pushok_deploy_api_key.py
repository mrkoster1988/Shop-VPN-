#!/usr/bin/env python3
"""Initial Shop API credential on a fresh, bootstrap-owned WGDashboard v4.3.4.

Only the root controller can call ensure(). No standalone secret-printing CLI.
Use the panel's authenticated API, never edit its database or disable TOTP.
An ambiguous key creation is never repeated; preserve state for owner review.
"""
import base64
import configparser
import hashlib
import hmac
import http.cookiejar
import http.client
import json
import os
import re
import stat
import struct
import time
import urllib.error
import urllib.request

import pushok_deploy as boot

BASE = 'http://127.0.0.1:10086/api/'
VERSION = 'v4.3.4'
MAX_RESPONSE = 524288
KEY = re.compile(r'[A-Za-z0-9_-]{43}')


class KeyFailure(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise KeyFailure(reason)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise KeyFailure('PanelRedirectRefused')


def totp(seed, timestamp=None):
    require(isinstance(seed, str) and re.fullmatch(r'[A-Z2-7]{16,128}', seed),
            'InvalidTOTPSeed')
    try:
        key = base64.b32decode(seed + '=' * (-len(seed) % 8))
    except (ValueError, TypeError):
        raise KeyFailure('InvalidTOTPSeed') from None
    step = int(time.time() if timestamp is None else timestamp) // 30
    mac = hmac.new(key, struct.pack('>Q', step), hashlib.sha1).digest()
    offset = mac[-1] & 15
    return f"{(int.from_bytes(mac[offset:offset+4], 'big') & 0x7fffffff) % 1000000:06d}"


def opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def call(client, endpoint, *, body=None, token=None, unauthorized=False):
    require(endpoint in ('authenticate', 'getDashboardAPIKeys', 'newDashboardAPIKey',
                         'updateDashboardConfigurationItem', 'handshake',
                         'getWireguardConfigurations'), 'InvalidPanelOperation')
    headers = {'Accept': 'application/json'}
    if token is not None:
        require(KEY.fullmatch(token), 'InvalidPanelKey')
        headers['wg-dashboard-apikey'] = token
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(BASE + endpoint, data=data, headers=headers)
    try:
        with client.open(req, timeout=12) as response:
            require(response.status == 200 and not unauthorized, 'PanelAuthenticationNotConfirmed')
            raw = response.read(MAX_RESPONSE + 1)
        require(len(raw) <= MAX_RESPONSE, 'PanelResponseTooLarge')
        reply = json.loads(raw)
        require(isinstance(reply, dict) and reply.get('status') is True,
                'PanelOperationNotConfirmed')
        return reply.get('data')
    except urllib.error.HTTPError as exc:
        if unauthorized and exc.code == 401:
            exc.close()
            return None
        exc.close()
        raise KeyFailure('PanelOperationNotConfirmed') from None
    except (OSError, ValueError, http.client.HTTPException):
        raise KeyFailure('PanelOperationNotConfirmed') from None


def credentials():
    path = boot.ROOT / 'dashboard.env'
    boot.private_file(path)
    fields = {}
    for line in path.read_text().splitlines():
        if line:
            name, sep, value = line.partition('=')
            require(sep and name not in fields, 'InvalidBootstrapCredentials')
            fields[name] = value
    password = fields.get('password', '')
    require(fields.get('username') == 'pushokadmin'
            and re.fullmatch(r'[A-Za-z0-9_-]{48}', password), 'InvalidBootstrapCredentials')
    boot.private_dir(boot.ROOT / 'data')
    ini_path = boot.ROOT / 'data' / 'wg-dashboard.ini'
    s = ini_path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
            and not s.st_mode & 0o022 and 0 < s.st_size <= 65536, 'UnsafeDashboardConfig')
    ini = configparser.ConfigParser(interpolation=None)
    ini.read(ini_path)
    require(ini.get('Server', 'version', fallback='') == VERSION
            and ini.getboolean('Server', 'auth_req', fallback=False)
            and ini.getboolean('Account', 'enable_totp', fallback=False)
            and ini.get('Account', 'username', fallback='') == 'pushokadmin'
            and ini.get('Server', 'app_prefix', fallback='') == '',
            'UnsupportedDashboardAuthenticationContract')
    return password, ini.get('Account', 'totp_key', fallback='')


def keys(client):
    rows = call(client, 'getDashboardAPIKeys')
    require(isinstance(rows, list) and len(rows) <= 16, 'UnexpectedPanelKeyList')
    result = []
    for row in rows:
        require(isinstance(row, dict) and isinstance(row.get('Key'), str)
                and KEY.fullmatch(row['Key']), 'UnexpectedPanelKeyList')
        result.append(row['Key'])
    require(len(result) == len(set(result)), 'UnexpectedPanelKeyList')
    return result


def verify_key(key):
    # A fresh client without cookies confirms actual key authentication.
    client = opener()
    call(client, 'handshake', unauthorized=True)
    rows = call(client, 'getWireguardConfigurations', token=key)
    require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows),
            'UnexpectedPanelInterfaceList')
    match = [row for row in rows if row.get('Name') == 'wg0']
    require(len(match) == 1 and match[0].get('Protocol') == 'wg'
            and match[0].get('Status') is True, 'WireGuardAPIUnavailable')


def ensure(spec):
    # Serialize against the original installer and HTTPS publication.
    import fcntl
    require(os.geteuid() == 0, 'RootRequiredOnVPS')
    fd = os.open(boot.LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
                and not st.st_mode & 0o077, 'UnsafeLock')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise KeyFailure('DeploymentAlreadyRunning') from None
        return ensure_locked(spec)
    finally:
        os.close(fd)


def ensure_locked(spec):
    require(boot.target(spec['ip'], spec['image']) == spec, 'InvalidBootstrapSpec')
    boot.check_host(spec)
    state = boot.read_state()
    require(state.get('state') == 'local_ready'
            and all(state.get(k) == v for k, v in spec.items()), 'MatchingLocalBootstrapRequired')
    boot.verify(state)
    require(not os.path.lexists(boot.ROOT / 'https'), 'HTTPSAlreadyPublished')
    require(not boot.command(['docker', 'exec', boot.NAME, 'wg', 'show', 'wg0', 'peers'],
                             capture=True), 'ExistingWireGuardPeers')
    password, seed = credentials()
    client = opener()
    call(client, 'handshake', unauthorized=True)
    call(client, 'authenticate', body={'username': 'pushokadmin', 'password': password,
                                      'totp': totp(seed)})
    # Prove the admin session exists and then read the key inventory.
    existing = keys(client)
    intent = boot.ROOT / 'api-key-intent.json'
    saved = boot.ROOT / 'shop-api-token'
    if os.path.lexists(intent):
        boot.private_file(intent)
        require(json.loads(intent.read_text()) == {'owner': state['owner'], 'version': VERSION},
                'APIKeyIntentMismatch')
        require(os.path.lexists(saved), 'APIKeyCreationNeedsReview')
        boot.private_file(saved)
        key = saved.read_text().removesuffix('\n')
        require(KEY.fullmatch(key) and existing == [key], 'APIKeyInventoryChanged')
        verify_key(key)
        return key
    require(not os.path.lexists(saved) and not existing, 'ExistingAPIKeysRequireOwnerReview')
    # Persist intent before any setting change or key creation.
    boot.write_new(intent, json.dumps({'owner': state['owner'], 'version': VERSION}) + '\n')
    boot.sync_directory(boot.ROOT)
    enabled = call(client, 'updateDashboardConfigurationItem',
                   body={'section': 'Server', 'key': 'dashboard_api_key', 'value': True})
    require(enabled is True and not keys(client), 'APIKeyEnableNotConfirmed')
    # The API itself chooses the random key. A lost reply is ambiguous; never
    # call this endpoint again unless a separate owner recovery has resolved it.
    call(client, 'newDashboardAPIKey', body={'NeverExpire': True})
    inventory = keys(client)
    require(len(inventory) == 1, 'APIKeyCreationNeedsReview')
    key = inventory[0]
    boot.write_new(saved, key + '\n')
    boot.sync_directory(boot.ROOT)
    verify_key(key)
    return key
