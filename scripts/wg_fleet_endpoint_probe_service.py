#!/usr/bin/env python3
"""Install a separate endpoint observer using the audited v1 service machinery.

Only a private module instance is customized. Existing v1 units, manifests,
strict configs and running services are not touched. The installed bundle has
only its runner and HTTPS helper; the service machinery is needed at install.
"""
import hashlib
import importlib.util
from pathlib import Path
import re

import wg_fleet_endpoint_probe as probe


def implementation():
    source = Path(__file__).with_name('wg_fleet_probe_service.py')
    spec = importlib.util.spec_from_file_location('_pushok_endpoint_service_impl', source)
    service = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(service)
    service.probe = probe
    service.SOURCE = Path(__file__).with_name('wg_fleet_endpoint_probe.py')
    service.WORK_ROOT = Path('/var/lib/pushok-wg-endpoint-probe-services')
    service.MARK = '# Managed by Pushok wg_fleet_endpoint_probe_service.py'

    def locations(name):
        name = service._name(name)
        stem = 'pushok-wg-endpoint-probe-' + name
        work = service.WORK_ROOT / name
        # Use the shared bundle manifest and its exact owned-file checks.
        return work, {'runner': work / 'wg_fleet_probe.py', 'manifest': work / 'manifest.json',
                      'transport': work / 'wg_fleet_probe_transport.py',
                      'service': service.UNIT_DIR / (stem + '.service'),
                      'timer': service.UNIT_DIR / (stem + '.timer')}

    def configuration(config_path):
        config_path = service._operator_path(config_path)
        raw = service._read(config_path)
        config = probe.load_config(config_path)
        paths = [config_path, service._operator_path(config['token_file']),
                 service._operator_path(config['state_file'])]
        service.require(all(not path.is_relative_to(service.WORK_ROOT) for path in paths),
                        'OperatorFilesMustStayOutsideManagedDirectory')
        service.require(len(set(paths)) == len(paths), 'DistinctLocalFilesRequired')
        for path in paths:
            service._directory(path.parent, private=True)
            service._read(path)
        service.require(len({(path.stat().st_dev, path.stat().st_ino) for path in paths}) == len(paths),
                        'DistinctLocalFilesRequired')
        token = probe._protected_read(config['token_file'], maximum=4096).decode('ascii').strip()
        service.require(bool(re.fullmatch(r'[A-Za-z0-9_-]{32,200}', token)), 'InvalidProbeToken')
        state_parent = paths[2].parent
        service.require(all(not path.is_relative_to(state_parent) for path in paths[:2]),
                        'SeparateSequenceDirectoryRequired')
        service.require(not service.WORK_ROOT.is_relative_to(state_parent)
                        and not service.UNIT_DIR.is_relative_to(state_parent), 'SeparateSequenceDirectoryRequired')
        previous = probe.sequence_state(config)
        service.require(previous is not None and previous['binding'] == probe.state_binding(config),
                        'InitializeSequenceWithNoSubmitFirst')
        lock = Path(config['state_file'] + '.lock')
        if lock.exists() or lock.is_symlink():
            service._read(lock)
        return config, hashlib.sha256(raw).hexdigest()

    service._locations = locations
    service._configuration = configuration
    return service


if __name__ == '__main__':
    raise SystemExit(implementation().main())
