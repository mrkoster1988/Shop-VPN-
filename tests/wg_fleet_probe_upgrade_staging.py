#!/usr/bin/env python3
"""Exercise real systemd runner upgrades on an explicitly disposable root host.

The runner is a local synthetic counter writer: no peers, DNS, SSH, HTTPS,
addresses or routes are created, and no real credentials are read.
"""
import argparse
import base64
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile


SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
SAFE_REJECTION_CODES = frozenset('''
DedicatedNamespaceRequired RootRequired UnsafePath UnsafeDirectory PrivateDirectoryRequired
UnsafeFile UnsafeLocalFile LocalFileUnavailable PrivateTmpPathUnsupported InvalidConfigFields
InvalidSequenceState InitializeSequenceWithNoSubmitFirst SeparateSequenceDirectoryRequired
OperatorFilesMustStayOutsideManagedDirectory DistinctLocalFilesRequired InvalidProbeToken
SystemdUnavailable SystemdCommandFailed InvalidSystemdResponse ForeignUnit ForeignUnitDropIns
UnknownManagedDirectory InvalidManifest ManagedFileChanged ManagedUnitChanged
ConfigurationChangedDuringInstall InstallationFailedRolledBack InstallationRecoveryRequired
TimerStateUnsupported TimerStateChanged TimerStateNotRestored ProbeDidNotStop ProbeAlreadyRunning
UpgradeRecoveryRequired UpgradeFailedRolledBack UpgradeCommitUnconfirmed InvalidUpgradeJournal
InvalidRunnerSource InvalidTransportSource ConfigurationChangedDuringUpgrade SequenceChangedDuringUpgrade
'''.split())


class StagingFailure(RuntimeError):
    """A fixed assertion message authored in this synthetic, no-secret gate."""


def failure_report(error, service=None):
    result = {'state': 'failed', 'error': 'ProbeUpgradeStagingFailed',
              'error_type': type(error).__name__}
    service = service or sys.modules.get('wg_fleet_probe_service')
    if isinstance(error, StagingFailure):
        result['error'] = str(error)
    elif (service is not None and isinstance(error, (service.Rejected, service.probe.ProbeFailure))
          and str(error) in SAFE_REJECTION_CODES):
        result['error'] = str(error)
    if isinstance(error, OSError) and isinstance(error.errno, int):
        result['errno'] = error.errno  # Never include filenames or raw systemctl output.
    return result


def require(value, message):
    if not value:
        raise StagingFailure(message)


def private(path, content):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, 'wb') as output:
        output.write(content)
    return path


def transport(version):
    return ('VERSION = ' + repr(str(version)) + '\n').encode()


def runner(version, *, standalone=False):
    imports = ('transport_version = "standalone"\n' if standalone else
               'from wg_fleet_probe_transport import VERSION as transport_version\n')
    return ('''import sys
sys.dont_write_bytecode = True
''' + imports + '''import argparse
import fcntl
import json
import os
from pathlib import Path
import tempfile

p = argparse.ArgumentParser()
p.add_argument('--config', required=True)
p.add_argument('--require-state', action='store_true')
args = p.parse_args()
config = json.loads(Path(args.config).read_text())
state = Path(config['state_file'])
fd = os.open(str(state) + '.lock', os.O_RDWR | os.O_CREAT, 0o600)
with os.fdopen(fd, 'w') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    previous = json.loads(state.read_text())
    previous['sequence'] += 1
    fd, temporary = tempfile.mkstemp(dir=state.parent)
    with os.fdopen(fd, 'w') as output:
        json.dump(previous, output)
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, state)
    (state.parent / 'synthetic-version').write_text(''' + repr(str(version) + ':') + ''' + transport_version)
print('synthetic local runner completed')
''').encode()


class Interrupted(BaseException):
    pass


def exercise(service, root, name):
    settings, sequence, code = (root / part for part in ('settings', 'sequence', 'code'))
    for folder in (settings, sequence, code):
        folder.mkdir(mode=0o700)
    token = private(settings / 'token', b'fixture-token-' + b'x' * 40)
    key = private(settings / 'metrics.key', b'synthetic unused fixture\n')
    known = private(settings / 'known_hosts', b'synthetic unused fixture\n')
    counter = sequence / 'counter.json'
    data = {'schema_version': 1, 'server_id': 'upgrade-sandbox', 'server_version': 1,
            'probe_id': 'upgrade-sandbox', 'generation': 1,
            'namespace': 'pushok-probe-upgrade-unused', 'interface': 'unused',
            'server_public_key': base64.b64encode(b'x' * 32).decode(),
            'dns_server': '9.9.9.9', 'https_url': 'https://control.example.invalid/health',
            'https_status': 204, 'bandwidth_capacity_bps': 1000000000,
            'metrics_ssh': {'host': 'wg.example.invalid', 'port': 22, 'user': 'probe',
                            'private_key_file': str(key), 'known_hosts_file': str(known), 'interface': 'ens3'},
            'report_url': 'https://shop.example.invalid/shop/api/admin/wg-fleet/probes/report',
            'token_file': str(token), 'state_file': str(counter)}
    config = private(settings / 'config.json', json.dumps(data).encode())
    private(counter, json.dumps({'binding': ['upgrade-sandbox', 1, 'upgrade-sandbox'], 'sequence': 10}).encode())
    service.SOURCE = private(code / 'runner.py', runner(1, standalone=True))
    service.HELPER_SOURCE = private(code / 'transport.py', transport(1))
    service.WORK_ROOT = root / 'managed'
    operator = {path: path.read_bytes() for path in (config, token, key, known)}
    initial_sequence = json.loads(counter.read_text())['sequence']
    installed = False
    matrix = []
    try:
        service.install(name, config)
        installed = True
        _, paths = service._locations(name)
        units = {kind: paths[kind].read_bytes() for kind in ('service', 'timer')}
        # Reproduce the exact installed layout of the former standalone runner.
        # The old process has stopped before constructing this disposable fixture.
        service._systemctl(['stop', paths['timer'].name])
        service._systemctl(['stop', paths['service'].name])
        manifest = json.loads(paths['manifest'].read_bytes())
        manifest['schema_version'] = 1
        manifest['hashes'].pop('transport')
        paths['transport'].unlink()
        private(paths['manifest'], (json.dumps(manifest, sort_keys=True) + '\n').encode())
        require(service.status(name)['state'] == 'installed', 'Legacy fixture is not a valid installation')
        version = 1
        for enabled, active in ((True, True), (True, False), (False, False), (False, True)):
            service._systemctl(['stop', paths['timer'].name])
            service._systemctl(['stop', paths['service'].name])
            service._systemctl(['enable' if enabled else 'disable', paths['timer'].name])
            if active:
                service._systemctl(['start', paths['timer'].name])
            version += 1
            private(service.SOURCE, runner(version))
            private(service.HELPER_SOURCE, transport(version))
            before = json.loads(counter.read_text())['sequence']
            old_schema = json.loads(paths['manifest'].read_bytes())['schema_version']
            require(service.upgrade_plan(name)['state'] == 'upgrade_available', 'Upgrade plan missing candidate')
            result = service.upgrade(name)
            require(result['state'] == 'upgraded', 'Upgrade did not commit')
            info = service._info(paths['timer'].name)
            require(info['UnitFileState'] == ('enabled' if enabled else 'disabled')
                    and info['ActiveState'] == ('active' if active else 'inactive'), 'Timer state changed')
            require({kind: paths[kind].read_bytes() for kind in units} == units, 'Unit content changed')
            require({path: path.read_bytes() for path in operator} == operator, 'Operator configuration changed')
            require(json.loads(counter.read_text())['sequence'] >= before, 'Sequence rewound')
            # Explicit start confirms the actual copied version, even for an
            # intentionally stopped/disabled timer. It does not enable it.
            service._systemctl(['start', paths['service'].name])
            require((sequence / 'synthetic-version').read_text() == str(version) + ':' + str(version),
                    'Wrong runner or transport executed')
            require(service.upgrade(name)['state'] == 'up_to_date', 'Repeat upgrade was not idempotent')
            matrix.append({'enabled': enabled, 'active': active, 'preserved': True,
                           'from_schema': old_schema, 'to_schema': result['installed_schema_version']})
        # Mixed helper/runner versions must never be launched during recovery.
        # An intentionally disabled timer must remain disabled after rollback.
        service._systemctl(['disable', '--now', paths['timer'].name])
        service._systemctl(['stop', paths['service'].name])
        old_bundle = {kind: paths[kind].read_bytes() for kind in ('runner', 'transport', 'manifest')}
        old_sequence = counter.read_bytes()
        private(service.SOURCE, runner(version + 1))
        private(service.HELPER_SOURCE, transport(version + 1))
        replace = service._replace_owned
        for interrupted_kind in ('transport', 'runner'):
            def interrupted(path, *args):
                replace(path, *args)
                if path == paths[interrupted_kind]:
                    raise Interrupted()
            service._replace_owned = interrupted
            try:
                try:
                    service.upgrade(name)
                except Interrupted:
                    pass
                else:
                    raise StagingFailure('Interrupted replacement was not exercised')
            finally:
                service._replace_owned = replace
            require(service.status(name)['state'] == 'upgrade_recovery_required', 'Missing durable recovery state')
            require(service.recover(name)['state'] == 'recovered', 'Recovery failed')
            require({kind: paths[kind].read_bytes() for kind in old_bundle} == old_bundle,
                    'Recovery did not restore the installed bundle')
            require(counter.read_bytes() == old_sequence, 'Recovery rewrote sequence')
        info = service._info(paths['timer'].name)
        require(info['UnitFileState'] == 'disabled' and info['ActiveState'] == 'inactive', 'Recovery started disabled timer')
        require({path: path.read_bytes() for path in operator} == operator, 'Recovery changed operator files')
        service._systemctl(['start', paths['service'].name])
        require((sequence / 'synthetic-version').read_text() == str(version) + ':' + str(version),
                'Recovered runner and transport are inconsistent')
        return {'state': 'passed', 'real_systemd_upgrade': True, 'timer_states': matrix,
                'schema1_migrated_to_bundle': matrix[0]['from_schema'] == 1 and matrix[0]['to_schema'] == 2,
                'copied_transport_executed': True,
                'interrupted_replacement_recovered': True,
                'configuration_and_sequence_preserved': True,
                'sequence_advanced': json.loads(counter.read_text())['sequence'] > initial_sequence,
                'synthetic_runner': True, 'external_traffic_tested': False}
    finally:
        if installed:
            if service._upgrade_pending(name):
                service.recover(name)
            service.remove(name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disposable', action='store_true')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if not args.disposable or os.geteuid() != 0:
        parser.error('Requires root and an explicitly --disposable Linux CI host')
    require(shutil.which('systemctl') is not None, 'systemctl is required')
    sys.path.insert(0, str(SCRIPTS))
    import wg_fleet_probe_service as service
    name = 'upgrade-stage-' + secrets.token_hex(6)
    with tempfile.TemporaryDirectory(prefix='pushok-probe-upgrade-', dir='/run') as temporary:
        result = exercise(service, Path(temporary), name)
    if args.report:
        service.probe._write_json(args.report, result)
    print(json.dumps(result))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print(json.dumps(failure_report(error)), file=sys.stderr)
        raise SystemExit(1)
