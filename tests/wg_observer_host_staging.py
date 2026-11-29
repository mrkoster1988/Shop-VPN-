#!/usr/bin/env python3
"""Disposable root acceptance of host pull, replay and real systemd recovery.

Shop is a loopback HTTPS fixture with a temporary trusted CA. Runtime releases
and observer traffic are synthetic; no external requests or WG peers are used.
"""
import argparse
import base64
from contextlib import contextmanager
import http.server
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import uuid

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
PHASE = 'initialization'


class StagingFailure(RuntimeError):
    pass


def require(value, code):
    if not value:
        raise StagingFailure(code)


def private(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)
    return path


class PowerLoss(BaseException):
    pass


def synthetic_runner(version):
    spec = importlib.util.spec_from_file_location('upgrade_fixture', Path(__file__).with_name('wg_fleet_probe_upgrade_staging.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.runner(version), module.transport(version)


class Shop:
    def __init__(self, host_token, probe_token, binding):
        self.host_token, self.probe_token, self.binding = host_token, probe_token, binding
        self.responses, self.requests, self.receipts = {}, [], []
        self.next_action, self.current, self.lose_ack = None, None, False
        self.lock = threading.Lock()

    def poll(self, data, raw):
        with self.lock:
            self.requests.append(raw)
            sequence = data['sequence']
            if sequence in self.responses:
                old, response = self.responses[sequence]
                require(raw == old, 'PollReplayChanged')
                return response, False
            require(sequence > max(self.responses, default=0), 'PollSequenceRewound')
            receipt = data['receipt']
            if receipt:
                require(self.current and receipt['job_id'] == self.current['id'], 'UnexpectedReceipt')
                self.receipts.append(receipt)
                self.current = None
            if self.current is None and self.next_action:
                action, release = self.next_action
                self.next_action = None
                report = data['installations'][0]
                self.current = {'id': str(uuid.uuid4()), 'installation_id': report['id'], 'action': action,
                    'release': release, 'state': 'delivered', 'error_code': None, 'created': 1, 'updated': 1,
                    'fingerprint': report['fingerprint'], 'binding': report['binding'], 'assignment': self.binding,
                    'host_id': data['host_id'], 'generation': data['generation']}
            response = {'schema_version': 1, 'host_id': data['host_id'], 'generation': data['generation'],
                'sequence': sequence, 'ack_job_id': receipt['job_id'] if receipt else None, 'job': self.current}
            self.responses[sequence] = (raw, response)
            lose = bool(receipt and self.lose_ack)
            if lose:
                self.lose_ack = False
            return response, lose


@contextmanager
def local_shop(root, shop):
    cert, key = root / 'localhost.crt', root / 'localhost.key'
    result = subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', str(key), '-out', str(cert), '-days', '1', '-subj', '/CN=Pushok-disposable-test',
        '-addext', 'subjectAltName=IP:127.0.0.1'], capture_output=True, timeout=20, check=False)
    require(result.returncode == 0, 'LocalTlsCertificateFailed')
    cert.chmod(0o600)
    key.chmod(0o600)
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, value):
            raw = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if (self.path != '/shop/api/admin/wg-fleet/probes/assignment'
                    or self.headers.get('Authorization') != 'Bearer ' + shop.probe_token):
                self.send_error(403)
                return
            self.reply(shop.binding)

        def do_POST(self):
            if (self.path != '/shop/api/admin/wg-fleet/observer-hosts/poll'
                    or self.headers.get('Authorization') != 'Bearer ' + shop.host_token):
                self.send_error(403)
                return
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 512 * 1024:
                self.send_error(413)
                return
            raw = self.rfile.read(size)
            response, lose = shop.poll(json.loads(raw), raw)
            if lose:
                self.close_connection = True
                return
            self.reply(response)
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    previous = os.environ.get('SSL_CERT_FILE')
    os.environ['SSL_CERT_FILE'] = str(cert)
    try:
        yield 'https://127.0.0.1:' + str(server.server_port), cert
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        if previous is None:
            os.environ.pop('SSL_CERT_FILE', None)
        else:
            os.environ['SSL_CERT_FILE'] = previous


def exercise(agent, installer, root):
    global PHASE
    for name in ('settings', 'host-state', 'probe-settings', 'probe-state', 'trusted', 'releases'):
        (root / name).mkdir(mode=0o700)
    host_token = 'synthetic-host-' + secrets.token_urlsafe(32)
    probe_token = 'synthetic-probe-' + secrets.token_urlsafe(32)
    binding = {'server_id': 'sandbox-node', 'server_version': 1, 'probe_id': 'sandbox-probe', 'generation': 1}
    shop = Shop(host_token, probe_token, binding)
    with local_shop(root, shop) as (url, cert):
        config = {'schema_version': 1, **binding, 'namespace': 'pushok-probe-host-sandbox', 'interface': 'unused',
            'server_public_key': base64.b64encode(b'x' * 32).decode(), 'dns_server': '9.9.9.9',
            'https_url': 'https://control.example.invalid/health', 'https_status': 204, 'bandwidth_capacity_bps': 1000000000,
            'metrics_ssh': {'host': 'wg.example.invalid', 'port': 22, 'user': 'probe', 'interface': 'ens3',
                'private_key_file': str(root / 'probe-settings' / 'metrics.key'),
                'known_hosts_file': str(root / 'probe-settings' / 'known_hosts')},
            'report_url': url + '/shop/api/admin/wg-fleet/probes/report',
            'token_file': str(root / 'probe-settings' / 'token'), 'state_file': str(root / 'probe-state' / 'counter.json')}
        private(Path(config['token_file']), probe_token.encode())
        private(Path(config['metrics_ssh']['private_key_file']), b'synthetic unused key\n')
        private(Path(config['metrics_ssh']['known_hosts_file']), b'synthetic unused host key\n')
        private(Path(config['state_file']), agent.canonical({'binding': ['sandbox-node', 1, 'sandbox-probe'], 'sequence': 10}))
        probe_config = private(root / 'probe-settings' / 'config.json', agent.canonical(config))
        instance = 'host-stage-' + secrets.token_hex(5)
        host_config = {'schema_version': 1, 'host_id': str(uuid.uuid4()), 'generation': 1,
            'poll_url': url + '/shop' + agent.POLL_SUFFIX, 'token_file': str(root / 'settings' / 'host-token'),
            'state_file': str(root / 'host-state' / 'state.json'),
            'installations': [{'id': 'prepared-node', 'kind': 'server', 'name': instance, 'config_file': str(probe_config)}]}
        private(Path(host_config['token_file']), host_token.encode())
        host_path = private(root / 'settings' / 'host.json', agent.canonical(host_config))
        for name in installer.FILES:
            private(root / 'trusted' / name, (SCRIPTS / name).read_bytes())
        installer.SOURCE_ROOT = root / 'trusted'
        installer.WORK_ROOT = root / 'agent-code'
        old_locations = installer.locations
        def locations():
            paths = old_locations()
            paths['service'] = installer.guards.UNIT_DIR / (instance + '-agent.service')
            paths['timer'] = installer.guards.UNIT_DIR / (instance + '-agent.timer')
            return paths
        installer.locations = locations
        old_units = installer.units
        def units(path, interval):
            result = old_units(path, interval)
            # Preserve certificate verification while trusting only this test
            # CA for the loopback fixture; production units are unchanged.
            result['service'] = result['service'].replace(b'[Service]\n',
                ('[Service]\nEnvironment=SSL_CERT_FILE=' + str(cert) + '\n').encode())
            return result
        installer.units = units
        service = agent.implementation('server')
        service.WORK_ROOT = root / 'observer-code'
        original_implementation = agent.implementation
        agent.implementation = lambda kind: service
        previous_resolve, previous_fetch = agent.update_source.resolve, agent.update_source.fetch
        agent.update_source.resolve = lambda tag: ('a' if tag == 'v2.036' else 'b') * 40
        def fetch(tag, work):
            scripts = work / 'source' / 'scripts'
            scripts.mkdir(parents=True, mode=0o700)
            runner, transport = synthetic_runner(2 if tag == 'v2.036' else 3)
            for name, content in (('wg_fleet_probe.py', runner), ('wg_fleet_endpoint_probe.py', runner),
                                  ('wg_fleet_probe_transport.py', transport)):
                private(scripts / name, content)
            return scripts.parent, agent.update_source.resolve(tag)
        agent.update_source.fetch = fetch
        operator_paths = [host_path, probe_config, Path(host_config['token_file']), Path(config['token_file']),
                          *(Path(config['metrics_ssh'][key]) for key in ('private_key_file', 'known_hosts_file'))]
        operator = {path: path.read_bytes() for path in operator_paths}
        installed = False
        try:
            PHASE = 'host_service_bootstrap'
            installer.install(host_path)
            installed = True
            paths = installer.locations()
            installer.guards._systemctl(['start', paths['service'].name])
            require(agent.status(host_path)['sequence'] >= 1, 'InstalledHostDidNotPoll')
            require(shop.requests, 'NoAuthenticatedLocalHttpsPoll')
            installer.disable()
            PHASE = 'install_and_lost_ack'
            shop.next_action, shop.lose_ack = ('install', 'v2.036'), True
            try:
                agent.run(host_path)
            except agent.AgentError:
                pass
            else:
                raise StagingFailure('MissingLostAckFailure')
            pending = agent._load_state(host_path, host_config)['pending'].encode()
            agent.run(host_path)
            require(shop.requests.count(pending) == 2, 'LostAckWasNotReplayedExactly')
            require(shop.receipts[-1]['state'] == 'succeeded', 'InstallReceiptFailed')
            _, observer_paths = service._locations(instance)
            installer.guards._systemctl(['start', observer_paths['service'].name])
            require((root / 'probe-state' / 'synthetic-version').read_text() == '2:2', 'InstalledRuntimeNotExecuted')
            PHASE = 'interrupted_upgrade'
            shop.next_action = ('upgrade', 'v2.037')
            replace = service._replace_owned
            def interrupted(path, *args):
                replace(path, *args)
                if path == observer_paths['runner']:
                    raise PowerLoss()
            service._replace_owned = interrupted
            try:
                try:
                    agent.run(host_path)
                except PowerLoss:
                    pass
                else:
                    raise StagingFailure('UpgradeWasNotInterrupted')
            finally:
                service._replace_owned = replace
            agent.run(host_path)
            require(shop.receipts[-1]['state'] == 'interrupted', 'IntentWasExecutedAgain')
            require(service.status(instance)['state'] == 'upgrade_recovery_required', 'MissingObserverJournal')
            PHASE = 'explicit_recovery'
            shop.next_action = ('recover', None)
            agent.run(host_path)
            require(shop.receipts[-1]['state'] == 'succeeded', 'ExplicitRecoveryFailed')
            installer.guards._systemctl(['start', observer_paths['service'].name])
            require((root / 'probe-state' / 'synthetic-version').read_text() == '2:2', 'RecoveryDidNotRestoreRuntime')
            require({path: path.read_bytes() for path in operator_paths} == operator, 'OperatorFilesChanged')
            require(json.loads(Path(config['state_file']).read_bytes())['sequence'] > 10, 'CounterDidNotAdvance')
            require(installer.status()['timer_active'] is False, 'DisabledHostTimerRestarted')
            return {'state': 'passed', 'real_systemd_host_agent': True, 'authenticated_loopback_https': True,
                'exact_lost_ack_replay': True, 'interrupted_intent_not_reexecuted': True, 'explicit_recovery': True,
                'operator_files_preserved': True, 'sequence_preserved': True, 'synthetic_release_catalog': True,
                'synthetic_observer_traffic': True, 'external_traffic_tested': False}
        finally:
            failed_phase = PHASE
            had_error = sys.exc_info()[0] is not None
            PHASE = 'cleanup'
            agent.update_source.resolve, agent.update_source.fetch = previous_resolve, previous_fetch
            agent.implementation = original_implementation
            if service._upgrade_pending(instance):
                service.recover(instance)
            service.remove(instance)
            if installed:
                installer.disable()
                _, paths, _ = installer.owned()
                for path in paths.values():
                    path.unlink()
                installer.WORK_ROOT.rmdir()
                installer.guards._systemctl(['daemon-reload'])
            installer.locations, installer.units = old_locations, old_units
            PHASE = failed_phase if had_error else 'completed'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disposable', action='store_true')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if not args.disposable or os.geteuid() != 0:
        parser.error('Requires root and an explicitly --disposable Linux CI host')
    for binary in ('python3', 'systemctl', 'openssl'):
        require(shutil.which(binary) is not None, 'StagingDependencyMissing')
    sys.path.insert(0, str(SCRIPTS))
    import wg_observer_host as agent
    import wg_observer_host_service as installer
    with tempfile.TemporaryDirectory(prefix='pushok-host-stage-', dir='/run') as temporary:
        result = exercise(agent, installer, Path(temporary))
    if args.report:
        agent.guards.probe._write_json(args.report, result)
    print(json.dumps(result))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        # No raw URLs, headers, exception messages or systemctl logs.
        report = {'state': 'failed', 'phase': PHASE, 'error_type': type(error).__name__}
        if isinstance(error, StagingFailure):
            report['error_code'] = str(error)
        elif 'wg_observer_host' in sys.modules:
            agent = sys.modules['wg_observer_host']
            if isinstance(error, agent.AgentError) and str(error) in agent.ERROR_CODES:
                report['error_code'] = str(error)
        print(json.dumps(report), file=sys.stderr)
        raise SystemExit(1)
