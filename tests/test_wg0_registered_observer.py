"""Exercise first registration, retries, and honest partial reports using the Shop ingester."""
from contextlib import ExitStack, nullcontext
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from app import wg_fleet_health as health

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
import wg0_registered_observer as observer


class RegisteredObserverTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        for name in ('CONFIG', 'STATE', 'RUNTIME', 'UNIT_DIR'):
            path = root / name
            path.mkdir(mode=0o700)
            stack.enter_context(patch.object(observer, name, path))
        # Unit tests run as an unprivileged user under the OS temporary directory.
        stack.enter_context(patch.object(observer, 'secure_dir'))
        for name in ('probe.token', 'metrics.key', 'known_hosts'):
            path = observer.CONFIG / name
            path.write_text('fixture')
            path.chmod(0o600)
        self.node = '46c38c06-1111-2222-3333-444444444444'
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.execute('CREATE TABLE servers (id TEXT PRIMARY KEY, version INTEGER, protocol TEXT)')
        self.db.execute('INSERT INTO servers VALUES (?, 1, ?)', (self.node, 'wg'))
        health.create_schema(self.db)
        self.identity = health.register_probe(self.db, self.node, 1, 'fixture-probe', 1)
        self.export = stack.enter_context(patch.object(observer.wg0, 'existing_peer', return_value={
            'private':'test-only', 'public':'fixture', 'psk':None}))
        stack.enter_context(patch.object(observer.wg0, 'isolated_peer', side_effect=lambda *a: nullcontext()))
        self.api = stack.enter_context(patch.object(observer.probe, '_authorized_request', side_effect=self.api_request))
        now = int(time.time())
        traffic = dict(handshake_at=now, rx_delta_bytes=1450, tx_delta_bytes=610,
                       dns_ok=True, https_ok=True, failure_code=None)
        self.traffic = stack.enter_context(patch.object(observer.probe, 'probe_traffic',
                                                       side_effect=lambda *args: dict(traffic)))
        stack.enter_context(patch.object(observer.probe, 'collect_metrics', side_effect=lambda cfg, deadline:
            dict(cpu_percent=4.2, rx_bps=1000, tx_bps=2000, bandwidth_capacity_bps=cfg['bandwidth_capacity_bps'])))

    def api_request(self, config, *, report=None):
        if report is None:
            return json.dumps(self.identity)
        self.last_report = report
        result = health.ingest(self.db, report, self.identity['probe_id'])
        return json.dumps({'accepted':True,'health':result})

    def test_honest_report_then_add_known_capacity(self):
        observer.prepare(self.node, None)
        first = observer.run()
        self.assertTrue(first['accepted'] and first['traffic_verified'] and first['ssh_metrics_received'])
        self.assertFalse(first['healthy'] or first['capacity_known'])
        self.assertEqual(first['failure_code'], 'metrics_failed')
        self.assertIsNone(self.last_report['bandwidth_capacity_bps'])
        self.assertEqual(self.last_report['rx_bps'], 1000)
        observer.prepare(self.node, 250)
        second = observer.run()
        self.assertEqual(second['sequence'], first['sequence'] + 1)
        self.assertTrue(second['traffic_verified'] and second['healthy'])
        self.assertEqual(self.last_report['bandwidth_capacity_bps'], 250_000_000)
        self.export.assert_called_once()

    def test_failure_does_not_confirm_traffic(self):
        observer.prepare(self.node, None)
        self.traffic.side_effect = lambda *a: dict(handshake_at=0, rx_delta_bytes=0, tx_delta_bytes=0,
                                                  dns_ok=False, https_ok=False, failure_code='dns_failed')
        result = observer.run()
        self.assertFalse(result['traffic_verified'])
        self.assertEqual(result['failure_code'], 'dns_failed')

    def test_changed_assignment_and_lost_sequence_are_not_reinitialized(self):
        observer.prepare(self.node, None)
        self.identity['probe_id'] = 'another'
        with self.assertRaisesRegex(observer.probe.ProbeFailure, 'ProbeEnrollmentChanged'):
            observer.run()
        self.identity['probe_id'] = 'fixture-probe'
        (observer.STATE/'sequence.json').unlink()
        with self.assertRaisesRegex(observer.SetupError, 'ExistingSequenceRequired'):
            observer.prepare(self.node, None)
        with self.assertRaisesRegex(observer.probe.ProbeFailure, 'SequenceStateRequired'):
            observer.run()

    def test_an_existing_different_file_is_never_replaced(self):
        target = observer.UNIT_DIR / observer.SERVICE
        observer.publish(target, b'first', 0o644)
        observer.publish(target, b'first', 0o644)
        with self.assertRaisesRegex(observer.SetupError, 'ExistingFileDiffers'):
            observer.publish(target, b'different', 0o644)
        self.assertEqual(target.read_bytes(), b'first')

    def test_install_checks_a_new_receipt_and_timer(self):
        from subprocess import CompletedProcess
        def systemctl(*args, check=True):
            result = ''
            if args[0] == 'show':
                result = 'LoadState=not-found\nFragmentPath=\nDropInPaths=\n'
            if args[0] == 'start':
                observer.run()
            if args[0] == 'is-enabled':
                result = 'enabled'
            if args[0] == 'is-active':
                result = 'active'
            return CompletedProcess(args, 0, stdout=result, stderr='')
        with patch.object(observer, 'systemctl', side_effect=systemctl):
            first = observer.install(self.node, None)
            second = observer.install(self.node, None)
        self.assertTrue(second['timer_active'] and second['timer_enabled'])
        self.assertGreater(second['sequence'], first['sequence'])
        self.export.assert_called_once()
