#!/usr/bin/env python3
"""Advance a dedicated Deploy job from SSH bootstrap to Shop API acceptance.

Owner-controlled local CLI. The job may wait for DNS/TLS and resume safely.
No automatic peer creation, allocation, purchasing, or arbitrary remote command.
"""
import argparse
import base64
import hashlib
import http.client
import json
import re
from pathlib import Path
import shlex
import sqlite3
import ssl
import subprocess
import time
import urllib.request
import uuid

import pushok_deploy as boot
import pushok_deploy_controller as ctrl
import pushok_deploy_https as https
import pushok_deploy_register as handoff

HERE = Path(__file__).resolve().parent
FILES = {'pushok_deploy_api_key': HERE / 'pushok_deploy_api_key.py',
         'pushok_deploy_https': HERE / 'pushok_deploy_https.py'}
WAITABLE = frozenset(('dns_pending', 'public_dns_pending', 'tls_pending'))
MAX_SHOP_REPLY = 4 * 1024 * 1024


class CycleError(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise CycleError(reason)


def schema(conn):
    handoff.schema(conn)
    conn.execute('''CREATE TABLE IF NOT EXISTS deploy_cycles (
        job_id TEXT PRIMARY KEY REFERENCES jobs(id),
        config TEXT NOT NULL,
        publication TEXT NOT NULL CHECK(publication IN
            ('unstarted','publishing','tls_pending','local_https_ready','needs_review')),
        updated INTEGER NOT NULL
    )''')
    conn.commit()


def read_cycle(conn, job_id):
    row = conn.execute('SELECT * FROM deploy_cycles WHERE job_id=?', (job_id,)).fetchone()
    return dict(row) if row is not None else None


def module_sources():
    return {name: ctrl.safe_file(path, private=False, size_limit=524288).read_bytes()
            for name, path in FILES.items()}


def hashes(sources):
    return {name: hashlib.sha256(raw).hexdigest() for name, raw in sources.items()}


def settings(job, shop_url, name, location, capacity, caddy_image, allow, sources):
    require(shop_url in handoff.SHOP_URLS, 'ApprovedShopOriginRequired')
    require(type(capacity) is int and 0 <= capacity <= 1000000, 'InvalidCapacity')
    # Validate all future publication inputs before touching the host; the
    # actual domain must come from the existing Shop registration.
    publication = https.parameters(job['ip'], job['image'], 'wg1.pushok.shop',
                                   caddy_image, allow)
    return {'shop_url': shop_url, 'name': handoff.safe_label(name),
            'location': handoff.safe_label(location, optional=True), 'capacity': capacity,
            'caddy_image': publication['caddy_image'], 'allow': publication['allow'],
            'source_hashes': hashes(sources)}


def intent(conn, job_id, config):
    previous = read_cycle(conn, job_id)
    data = json.dumps(config, sort_keys=True, separators=(',', ':'))
    if previous is not None:
        require(previous['config'] == data, 'DeploymentCycleIntentChanged')
        return previous
    conn.execute('''INSERT INTO deploy_cycles(job_id,config,publication,updated)
        VALUES (?,?,'unstarted',?)''', (job_id, data, int(time.time())))
    conn.commit()
    return read_cycle(conn, job_id)


def publication_state(conn, job_id, old, new):
    require(new in ('publishing','tls_pending','local_https_ready','needs_review'),
            'InvalidPublicationState')
    require(conn.execute('''UPDATE deploy_cycles SET publication=?,updated=?
        WHERE job_id=? AND publication=?''', (new, int(time.time()), job_id, old)).rowcount == 1,
        'PublicationStateChanged')
    conn.commit()


# Fixed code, shipped only from root-controlled, pinned local modules. No
# shell expressions, caller-provided Python, secrets or arbitrary paths.
RUNNER = """
import sys, types, base64
def load_module(name):
    mod = types.ModuleType(name)
    mod.__file__ = '<pushok-deploy-bundle:' + name + '>'
    sys.modules[name] = mod
    exec(compile(base64.b64decode(bundle['modules'][name]), mod.__file__, 'exec'), mod.__dict__)
    return mod
try:
    boot = load_module('pushok_deploy')
    mode = bundle['mode']
    spec = bundle['spec']
    if mode == 'key':
        key = load_module('pushok_deploy_api_key').ensure(spec)
        result = {'state':'key_ready', 'ip':spec['ip'], 'key':key}
    elif mode in ('plan','publish','status'):
        module = load_module('pushok_deploy_https')
        if mode == 'publish':
            result = module.publish(spec, spec['ip'], spec['domain'])
        else:
            result = getattr(module, mode)(spec)
    else:
        raise ValueError()
    print(json.dumps(result, sort_keys=True))
except Exception:
    # Never serialize arbitrary remote errors or credentials.
    print(json.dumps({'state':'blocked','error':'RemoteStageNotConfirmed'}))
    raise SystemExit(1)
"""


def remote_bundle(job, config, sources, mode, spec):
    require(mode in ('key','plan','publish','status'), 'InvalidRemoteStage')
    require(hashes(sources) == config['source_hashes'], 'DeploymentStageSourceChanged')
    initial, bootstrap_source = ctrl.pinned(job)
    require(all(initial[k] == spec[k] for k in initial), 'RemoteTargetMismatch')
    if mode == 'key':
        require(spec == initial, 'InvalidKeyStageSpec')
        module = 'pushok_deploy_api_key'
    else:
        require(https.parameters(spec['ip'], spec['image'], spec['domain'],
                    spec['caddy_image'], spec['allow']) == spec, 'InvalidPublicationSpec')
        require(spec['caddy_image'] == config['caddy_image']
                and spec['allow'] == config['allow'], 'PublicationIntentChanged')
        module = 'pushok_deploy_https'
    encoded = {name: base64.b64encode(raw).decode('ascii')
               for name, raw in {'pushok_deploy':bootstrap_source, module:sources[module]}.items()}
    envelope = json.dumps({'mode':mode, 'spec':spec, 'modules':encoded}, sort_keys=True)
    source = ('import json\nbundle=json.loads(' + repr(envelope) + ')\n' + RUNNER).encode()
    argv = boot.ssh_args(initial, 'status', job['identity'], job['known_hosts'])
    argv[-1] = shlex.join(['python3', '-I', '-B', '-'])
    try:
        result = subprocess.run(argv, input=source, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL,
                                timeout=1100 if mode == 'publish' else 180,
                                env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin',
                                     'HOME':'/root','LC_ALL':'C'})
        require(result.returncode == 0 and len(result.stdout) <= 16384,
                'RemoteStageNotConfirmed')
        reply = json.loads(result.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise CycleError('RemoteStageNotConfirmed') from None
    require(isinstance(reply, dict) and reply.get('ip') == job['ip'], 'RemoteTargetMismatch')
    if mode == 'key':
        require(reply.get('state') == 'key_ready'
                and isinstance(reply.get('key'), str)
                and len(reply['key']) == 43
                and handoff.TOKEN.fullmatch(reply['key']), 'PanelKeyNotConfirmed')
        return reply['key']
    allowed = {'plan':('dns_ready',), 'publish':('tls_pending',),
               'status':('tls_pending','local_https_ready')}[mode]
    require(reply.get('state') in allowed and reply.get('domain') == spec['domain']
            and reply.get('access_allowlist') == spec['allow']
            and reply.get('allocation_allowed') is False
            and reply.get('data_plane_accepted') is False, 'UnexpectedPublicationResult')
    return reply['state']


def shop_request(shop_url, service_token, job_id, action, *, payload=None, request_id=None):
    require(shop_url in handoff.SHOP_URLS, 'ApprovedShopOriginRequired')
    require(re.fullmatch(r'[0-9a-f]{64}', service_token), 'InvalidServiceCredential')
    require(str(uuid.UUID(job_id)) == job_id and action in ('register','status','check','offer','poll','report'),
            'InvalidServiceOperation')
    require((action in ('register','offer','poll','report') and request_id is None and isinstance(payload,dict))
            or (action == 'status' and payload is None and request_id is None)
            or (action == 'check' and payload is None and request_id is not None),
            'InvalidServiceOperation')
    envelope = {'action':action,'job_id':job_id}
    if payload is not None:
        envelope['payload'] = payload
    if request_id is not None:
        envelope['request_id'] = request_id
    headers = {'Authorization':'Bearer ' + service_token, 'Accept':'application/json',
               'Content-Type':'application/json'}
    req = urllib.request.Request(shop_url + '/api/admin/wg-fleet/deploy',
                                 data=json.dumps(envelope).encode(), headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), handoff.NoRedirect(),
                                        urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(req, timeout=45) as response:
            require(response.status == 200, 'ShopStateNotConfirmed')
            raw = response.read(MAX_SHOP_REPLY + 1)
        require(len(raw) <= MAX_SHOP_REPLY, 'ShopResponseTooLarge')
        reply = json.loads(raw)
    except (OSError, ValueError, http.client.HTTPException, handoff.HandoffError):
        raise CycleError('ShopStateNotConfirmed') from None
    require(isinstance(reply, dict), 'UnexpectedShopResponse')
    return reply


def register_sender(shop_url, job_id, payload, service_token):
    return shop_request(shop_url, service_token, job_id, 'register', payload=payload)


def validate_node(node, job, registered):
    safe = handoff.validate_reply({'node':node}, job)
    require(all(safe[k] == registered[k] for k in ('server_id','domain','version')),
            'RegisteredNodeChanged')
    require(node.get('dns_state') in ('pending','ready','error','conflict','unconfigured'),
            'UnexpectedDNSState')
    return node


def current_node(job, registered, service_token):
    reply = shop_request(registered['shop_url'], service_token, registered['job_id'], 'status')
    return validate_node(reply.get('node'), job, registered)


def check_api(job, registered, service_token):
    reply = shop_request(registered['shop_url'], service_token, registered['job_id'], 'check',
                         request_id=str(uuid.uuid4()))
    node = validate_node(reply.get('node'), job, registered)
    return node.get('health') == 'ok'


def result(job_id, state, registered=None, **extra):
    # No token, password, raw API response, private SSH material or paths.
    output = {'job_id':job_id, 'state':state,
              'allocation_allowed':False, 'data_plane_accepted':False}
    if registered:
        output.update(server_id=registered['server_id'], domain=registered['domain'])
    return output | extra


def advance(conn, job_id, confirm_ip, service_token, config, sources):
    require(re.fullmatch(r'[0-9a-f]{64}', service_token), 'InvalidServiceCredential')
    job = ctrl.load(conn, job_id)
    require(confirm_ip == job['ip'], 'ExplicitTargetConfirmationRequired')
    require(hashes(sources) == config['source_hashes'], 'DeploymentStageSourceChanged')
    cycle = intent(conn, job_id, config)
    if job['state'] in ('queued','preflight_failed'):
        checked = ctrl.execute(conn, job_id, confirm_ip)
    else:
        checked = ctrl.reconcile(conn, job_id)
    if checked['state'] != 'local_ready':
        return result(job_id, 'bootstrap_needs_review')
    job = ctrl.load(conn, job_id)
    registered = handoff.registration(conn, job_id)
    if not registered or registered['state'] != 'registered':
        try:
            key = remote_bundle(job, config, sources, 'key',
                                {'ip':job['ip'],'image':job['image']})
        except CycleError:
            return result(job_id, 'api_key_needs_review')
        handoff.register(conn, job_id, config['shop_url'], confirm_ip, config['name'],
                         config['location'], config['capacity'], key, service_token, sender=register_sender)
        registered = handoff.registration(conn, job_id)
    require(registered['shop_url'] == config['shop_url'], 'RegistrationOriginChanged')
    # Re-read the actual registry, not just a stale registration receipt.
    node = current_node(job, registered, service_token)
    if node['dns_state'] != 'ready':
        return result(job_id, 'dns_pending' if node['dns_state'] == 'pending'
                      else 'dns_needs_review', registered)
    spec = https.parameters(job['ip'], job['image'], registered['domain'],
                            config['caddy_image'], config['allow'])
    try:
        https.check_dns(spec)
    except https.HTTPSFailure:
        return result(job_id, 'public_dns_pending', registered)
    old = cycle['publication']
    if old == 'unstarted':
        try:
            remote_bundle(job, config, sources, 'plan', spec)
        except CycleError:
            return result(job_id, 'https_preflight_needs_review', registered)
        # Check the current registry again immediately before opening listeners.
        fresh = current_node(job, registered, service_token)
        require(fresh['dns_state'] == 'ready', 'DNSChangedBeforePublication')
        publication_state(conn, job_id, old, 'publishing')
        try:
            remote_bundle(job, config, sources, 'publish', spec)
        except CycleError:
            publication_state(conn, job_id, 'publishing', 'needs_review')
            return result(job_id, 'https_needs_review', registered)
        publication_state(conn, job_id, 'publishing', 'tls_pending')
        old = 'tls_pending'
    # A crash after the persisted intent is never resolved by re-publishing.
    try:
        remote_state = remote_bundle(job, config, sources, 'status', spec)
    except CycleError:
        publication_state(conn, job_id, old, 'needs_review')
        return result(job_id, 'https_needs_review', registered)
    publication_state(conn, job_id, old, remote_state)
    if remote_state != 'local_https_ready':
        return result(job_id, 'tls_pending', registered)
    fresh = current_node(job, registered, service_token)
    require(fresh['dns_state'] == 'ready', 'DNSChangedBeforeAPICheck')
    if not check_api(job, registered, service_token):
        return result(job_id, 'shop_api_needs_review', registered)
    # Existing independent observation and owner activation are mandatory.
    return result(job_id, 'awaiting_independent_traffic_acceptance', registered,
                  shop_api_checked=True, local_https_ready=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('job_id')
    parser.add_argument('--confirm-ip', required=True)
    parser.add_argument('--shop-url', choices=handoff.SHOP_URLS, required=True)
    parser.add_argument('--name', required=True)
    parser.add_argument('--location', default='')
    parser.add_argument('--capacity', type=int, default=0)
    parser.add_argument('--caddy-image', required=True)
    parser.add_argument('--allow-ip', action='append', default=[])
    parser.add_argument('--service-token-file', type=Path, required=True)
    parser.add_argument('--wait-seconds', type=int, default=0)
    args = parser.parse_args(argv)
    try:
        require(0 <= args.wait_seconds <= 1800, 'InvalidWaitBudget')
        deadline = time.monotonic() + args.wait_seconds
        with ctrl.locked() as conn:
            schema(conn)
            job = ctrl.load(conn, args.job_id)
            require(args.confirm_ip == job['ip'], 'ExplicitTargetConfirmationRequired')
            sources = module_sources()
            config = settings(job, args.shop_url, args.name, args.location, args.capacity,
                              args.caddy_image, args.allow_ip, sources)
            service_token = handoff.secret(args.service_token_file)
        while True:
            with ctrl.locked() as conn:
                schema(conn)
                require(hashes(module_sources()) == config['source_hashes'],
                        'DeploymentStageSourceChanged')
                out = advance(conn, args.job_id, args.confirm_ip, service_token, config, sources)
            remaining = deadline - time.monotonic()
            if out['state'] not in WAITABLE or remaining <= 0:
                print(json.dumps(out, sort_keys=True))
                return 0 if out['state'] == 'awaiting_independent_traffic_acceptance' else 3
            time.sleep(min(20, remaining))
    except (CycleError, ctrl.ControllerError, boot.DeployError,
            handoff.HandoffError, https.HTTPSFailure) as exc:
        print(json.dumps({'state':'blocked','error':str(exc)}))
        return 1
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
        print(json.dumps({'state':'blocked','error':'DeploymentCycleFailed'}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
