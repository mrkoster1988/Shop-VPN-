#!/usr/bin/env python3
"""Handoff a locally verified Deploy job to the existing Shop WG Fleet API.

No DNS API credentials, public listener, peer creation or activation. The
operator supplies a real WGDashboard API token from a private local file.
The Shop owner credential is read from its own protected file, never saved.
"""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
import time
import urllib.error
import urllib.request
import uuid

import pushok_deploy as boot
import pushok_deploy_controller as ctrl

SHOP_URLS = ('https://pushok.shop', 'https://pushok.shop/shop', 'https://shop.pushok.shop')
MAX_RESPONSE = 262144
TOKEN = re.compile(r'[\x21-\x7e]{32,2048}')
DOMAIN = re.compile(r'wg[1-9][0-9]{0,8}\.pushok\.shop')


class HandoffError(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise HandoffError(reason)


def secret(path):
    path = ctrl.safe_file(path, size_limit=4096)
    raw = path.read_text(encoding='ascii')
    # Accept a single conventional final LF; do not silently trim other chars.
    value = raw.removesuffix('\n')
    require(TOKEN.fullmatch(value), 'InvalidCredentialFile')
    return value


def schema(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS deploy_registrations (
        job_id TEXT PRIMARY KEY REFERENCES jobs(id), shop_url TEXT NOT NULL,
        fingerprint TEXT NOT NULL, state TEXT NOT NULL
        CHECK(state IN ('pending','registered')),
        server_id TEXT UNIQUE, domain TEXT UNIQUE, version INTEGER, updated INTEGER NOT NULL
    )''')
    conn.commit()


def safe_label(value, *, optional=False):
    require(isinstance(value, str) and value == value.strip() and len(value) <= 80
            and (optional or value) and not any(ord(ch) < 32 or ord(ch) == 127 for ch in value),
            'InvalidRegistrationLabel')
    return value


def build_payload(job, name, location, capacity, api_token):
    require(type(capacity) is int and 0 <= capacity <= 1000000, 'InvalidCapacity')
    require(TOKEN.fullmatch(api_token), 'InvalidPanelCredential')
    return {'name': safe_label(name), 'location': safe_label(location, optional=True),
            'capacity': capacity, 'endpoint_ip': job['ip'], 'confirm_ip': job['ip'],
            'api_token': api_token}


def payload_fingerprint(payload):
    # The high-entropy panel key is part of the immutable request, but no
    # plaintext credential or request body is written to the local database.
    return hashlib.sha256(json.dumps(payload, sort_keys=True,
                                    separators=(',', ':')).encode()).hexdigest()


def registration(conn, job_id):
    row = conn.execute('SELECT * FROM deploy_registrations WHERE job_id=?', (job_id,)).fetchone()
    return dict(row) if row is not None else None


def intent(conn, job_id, shop_url, payload):
    require(shop_url in SHOP_URLS, 'ApprovedShopOriginRequired')
    fingerprint = payload_fingerprint(payload)
    row = registration(conn, job_id)
    if row:
        require(row['shop_url'] == shop_url and row['fingerprint'] == fingerprint,
                'RegistrationIntentChanged')
        return row
    conn.execute('''INSERT INTO deploy_registrations
        (job_id,shop_url,fingerprint,state,updated) VALUES (?,?,?,'pending',?)''',
        (job_id, shop_url, fingerprint, int(time.time())))
    conn.commit()
    return registration(conn, job_id)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HandoffError('ShopRedirectRefused')


def send(shop_url, job_id, payload, owner_token):
    require(shop_url in SHOP_URLS, 'ApprovedShopOriginRequired')
    require(str(uuid.UUID(job_id)) == job_id, 'InvalidJobID')
    require(TOKEN.fullmatch(owner_token), 'InvalidOwnerCredential')
    body = json.dumps({'action': 'deploy_register', 'request_id': job_id,
                       'payload': payload}).encode()
    req = urllib.request.Request(shop_url + '/api/admin/wg-fleet/commands', data=body,
                                 headers={'Authorization': 'Bearer ' + owner_token,
                                          'Content-Type': 'application/json',
                                          'Accept': 'application/json'}, method='POST')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                        urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(req, timeout=30) as response:
            require(response.status == 200, 'ShopRegistrationNotConfirmed')
            raw = response.read(MAX_RESPONSE + 1)
        require(len(raw) <= MAX_RESPONSE, 'UnexpectedShopResponse')
        reply = json.loads(raw)
    except (OSError, ValueError, http.client.HTTPException):
        raise HandoffError('ShopRegistrationNotConfirmed') from None
    return reply


def validate_reply(reply, job):
    require(isinstance(reply, dict) and isinstance(reply.get('node'), dict),
            'UnexpectedShopResponse')
    node = reply['node']
    sid, domain, version = (node.get(k) for k in ('id', 'domain', 'version'))
    try:
        require(isinstance(sid, str) and str(uuid.UUID(sid)) == sid,
                'UnexpectedShopServerID')
    except (ValueError, TypeError):
        raise HandoffError('UnexpectedShopServerID') from None
    require(isinstance(domain, str) and DOMAIN.fullmatch(domain),
            'UnexpectedShopDomain')
    require(type(version) is int and version >= 1, 'UnexpectedShopVersion')
    require(node.get('endpoint_ip') == job['ip'] and node.get('state') == 'disabled'
            and node.get('archived') is False, 'UnexpectedShopNodeState')
    readiness, profile = node.get('readiness'), node.get('settings')
    require(isinstance(readiness, dict) and readiness.get('eligible_for_new') is False,
            'ShopAllocationNotDisabled')
    require(isinstance(profile, dict) and profile.get('url') == 'https://' + domain
            and profile.get('api') == 'wgdashboard' and profile.get('configuration') == 'wg0'
            and profile.get('schedule_expiry') is True
            and profile.get('panel_timezone') == 'Europe/Moscow'
            and profile.get('token_configured') is True, 'UnexpectedShopProfile')
    return {'server_id': sid, 'domain': domain, 'version': version}


def public(row):
    return {k: row[k] for k in ('job_id', 'state', 'server_id', 'domain', 'version', 'updated')} | {
        'data_plane_accepted': False, 'allocation_allowed': False,
    }


def register(conn, job_id, shop_url, confirm_ip, name, location, capacity,
             api_token, owner_token, *, sender=None):
    job = ctrl.load(conn, job_id)
    require(confirm_ip == job['ip'], 'ExplicitTargetConfirmationRequired')
    require(shop_url in SHOP_URLS, 'ApprovedShopOriginRequired')
    require(job['state'] in ('local_ready', 'installing', 'needs_review'),
            'LocalBootstrapRequired')
    require(api_token != owner_token, 'DistinctCredentialsRequired')
    payload = build_payload(job, name, location, capacity, api_token)
    # First check any previous immutable handoff, then verify current VPS by
    # the already-pinned SSH identity. No network mutation until local_ready.
    prior = registration(conn, job_id)
    if prior:
        require(prior['shop_url'] == shop_url
                and prior['fingerprint'] == payload_fingerprint(payload),
                'RegistrationIntentChanged')
    checked = ctrl.reconcile(conn, job_id)
    require(checked['state'] == 'local_ready', 'LocalBootstrapNotConfirmed')
    row = intent(conn, job_id, shop_url, payload)
    # The job UUID is the existing Fleet idempotency key. A disconnect leaves
    # an intent; replay uses exactly the same UUID and body, never a new one.
    result = validate_reply((sender or send)(shop_url, job_id, payload, owner_token), job)
    if row['state'] == 'registered':
        require(row['server_id'] == result['server_id'] and row['domain'] == result['domain']
                and result['version'] >= row['version'], 'RegisteredNodeChanged')
    conn.execute('''UPDATE deploy_registrations SET state='registered',
        server_id=?,domain=?,version=?,updated=? WHERE job_id=?''',
        (result['server_id'], result['domain'], result['version'], int(time.time()), job_id))
    conn.commit()
    return public(registration(conn, job_id))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    add = sub.add_parser('register')
    add.add_argument('job_id')
    add.add_argument('--shop-url', choices=SHOP_URLS, required=True)
    add.add_argument('--confirm-ip', required=True)
    add.add_argument('--name', required=True)
    add.add_argument('--location', default='')
    add.add_argument('--capacity', type=int, default=0)
    add.add_argument('--panel-token-file', required=True, type=Path)
    add.add_argument('--owner-token-file', required=True, type=Path)
    show = sub.add_parser('show')
    show.add_argument('job_id')
    args = parser.parse_args(argv)
    try:
        with ctrl.locked() as conn:
            schema(conn)
            if args.action == 'show':
                row = registration(conn, args.job_id)
                require(row is not None, 'RegistrationNotFound')
                result = public(row)
            else:
                panel, owner = secret(args.panel_token_file), secret(args.owner_token_file)
                result = register(conn, args.job_id, args.shop_url, args.confirm_ip,
                                  args.name, args.location, args.capacity, panel, owner)
        print(json.dumps(result, sort_keys=True))
        return 0 if result['state'] == 'registered' else 3
    except (HandoffError, ctrl.ControllerError, boot.DeployError) as exc:
        print(json.dumps({'state': 'blocked', 'error': str(exc)}))
        return 1
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
        print(json.dumps({'state': 'blocked', 'error': 'RegistrationOperationFailed'}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
