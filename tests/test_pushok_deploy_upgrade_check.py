"""Upgrade rehearsal must not mutate or publish the original deployment."""
from pathlib import Path
import sys

import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
try:
    import pushok_deploy_upgrade_check as upgrade
finally:
    sys.path.pop(0)

OLD='ghcr.io/wgdashboard/wgdashboard@sha256:'+'a'*64
NEW='ghcr.io/wgdashboard/wgdashboard@sha256:'+'b'*64


def test_candidate_is_explicit_immutable_and_different():
    assert upgrade.candidate(NEW,OLD)==NEW
    for bad in (OLD,'latest','ghcr.io/wgdashboard/wgdashboard:latest',
                'other.example/wgdashboard@sha256:'+'b'*64):
        with pytest.raises(upgrade.RehearsalFailure):
            upgrade.candidate(bad,OLD)


def test_candidate_container_never_publishes_ports_or_mounts_host_docker():
    root=Path('/var/lib/test-copy')
    args=upgrade.docker_args('fixture','internal-net','owner',root,NEW)
    assert args[-1]==NEW
    assert '--publish' not in args and '-p' not in args
    assert '--privileged' not in args and 'host' not in args
    assert '--network' in args and args[args.index('--network')+1]=='internal-net'
    assert args.count('--mount')==3
    assert all(str(root) in value for value in args if value.startswith('type=bind,'))
    assert '/var/run/docker.sock' not in ' '.join(args)


def test_without_disposable_flag_no_docker_operation(monkeypatch,tmp_path):
    monkeypatch.setattr(upgrade.boot,'command',lambda *_a,**_kw:pytest.fail('unexpected Docker operation'))
    with pytest.raises(upgrade.RehearsalFailure,match='ExplicitDisposableRootHostRequired'):
        upgrade.rehearse(tmp_path,NEW,'8.8.4.4',False)


def test_readiness_rejects_published_candidate(monkeypatch):
    monkeypatch.setattr(upgrade,'inspect_owned',lambda *_:{
        'Config':{'Image':NEW},'HostConfig':{'Privileged':False,'NetworkMode':'internal',
        'PortBindings':{'10086/tcp':[{'HostIp':'0.0.0.0','HostPort':'10086'}]}},
        'State':{'Running':True}})
    with pytest.raises(upgrade.RehearsalFailure,match='UnsafeRehearsalContainer'):
        upgrade.wait_candidate('name','owner','public','private',NEW)
