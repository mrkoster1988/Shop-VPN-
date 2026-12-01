"""Backup contract tests: no live Docker mutation or real credentials."""
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tarfile

import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
try:
    import pushok_deploy_backup as backup
finally:
    sys.path.pop(0)

STATE={'ip':'8.8.4.4','image':'ghcr.io/wgdashboard/wgdashboard@sha256:'+'a'*64,
       'owner':'b'*32,'state':'local_ready'}


@pytest.fixture
def source(tmp_path,monkeypatch):
    root=tmp_path/'source'
    root.mkdir(mode=0o700)
    for name in ('wireguard','data','amnezia'):
        (root/name).mkdir(mode=0o700)
    (root/'state.json').write_text(json.dumps(STATE))
    (root/'dashboard.env').write_text('password=synthetic-test')
    (root/'wireguard/wg0.conf').write_text('[Interface]\nPrivateKey=synthetic-test')
    (root/'data/wg-dashboard.ini').write_text('[Server]\nauth_req=true')
    with sqlite3.connect(root/'data/wgdashboard.db') as conn:
        conn.execute('CREATE TABLE fixture(id INTEGER PRIMARY KEY,value TEXT)')
        conn.execute("INSERT INTO fixture VALUES(1,'kept')")
    for path in root.rglob('*'):
        path.chmod(0o700 if path.is_dir() else 0o600)
    # The CI test process is unprivileged; substitute only fixture ownership.
    monkeypatch.setattr(backup.boot,'private_dir',lambda path:None)
    original=backup.stat.S_ISDIR
    # Inventory ownership checks are real in the disposable root integration test.
    return root


def synthetic_inventory(root):
    entries={}
    for path in root.rglob('*'):
        name=path.relative_to(root).as_posix()
        if path.is_dir():
            entries[name]={'type':'directory'}
        else:
            import hashlib
            data=path.read_bytes()
            entries[name]={'type':'file','size':len(data),'sha256':hashlib.sha256(data).hexdigest()}
    return entries


def tar_bytes(root,entries):
    stream=io.BytesIO()
    # Avoid testing root ownership of fixture files here; the archive writer
    # has a separate root-only real-age integration test.
    raw=backup.manifest(STATE,entries)
    with tarfile.open(fileobj=stream,mode='w|') as arc:
        arc.addfile(backup.tar_header(backup.MANIFEST,len(raw)),io.BytesIO(raw))
        for name,meta in sorted(entries.items()):
            if meta['type']=='directory':
                arc.addfile(backup.tar_header(name,directory=True))
            else:
                arc.addfile(backup.tar_header(name,meta['size']),io.BytesIO((root/name).read_bytes()))
    stream.seek(0)
    return stream


def test_staging_preserves_config_and_checks_db(source,tmp_path,monkeypatch):
    entries=synthetic_inventory(source)
    dest=tmp_path/'staging'
    dest.mkdir(mode=0o700)
    value=backup.extract_tar(tar_bytes(source,entries),dest,STATE['ip'])
    assert synthetic_inventory(dest)==entries
    monkeypatch.setattr(backup,'inventory',synthetic_inventory)
    assert backup.verify_extracted(dest,value)==1
    assert (dest/'wireguard/wg0.conf').stat().st_mode&0o777==0o600
    assert (dest/'wireguard').stat().st_mode&0o777==0o700
    assert json.loads((dest/'state.json').read_text())==STATE


@pytest.mark.parametrize('name',['../state.json','/data/wg-dashboard.ini','data/../../state.json',
                                'data//file','data/./file','other/file','data/a\\b','data/x\n'])
def test_reject_path_escape(name):
    with pytest.raises(backup.BackupFailure):
        backup.check_relative(name)


def test_manifest_requires_directory_parents_and_bounds(source):
    entries=synthetic_inventory(source)
    for bad in (
        {**entries,'data/no-parent/file':{'type':'file','size':0,'sha256':'0'*64}},
        {**entries,'data/huge':{'type':'file','size':backup.MAX_BYTES+1,'sha256':'0'*64}},
        {**entries,'data/link':{'type':'symlink','target':'/etc/passwd'}},
        {k:v for k,v in entries.items() if k!='state.json'},
    ):
        with pytest.raises(backup.BackupFailure):
            backup.parse_manifest(backup.manifest(STATE,bad))


def test_tampered_payload_not_published(source,tmp_path):
    entries=synthetic_inventory(source)
    entries['dashboard.env']['sha256']='0'*64
    dest=tmp_path/'staging'
    dest.mkdir()
    with pytest.raises(backup.BackupFailure,match='ArchiveDigestMismatch'):
        backup.extract_tar(tar_bytes(source,entries),dest,STATE['ip'])


def test_wrong_ip_rejected_before_extraction(source,tmp_path):
    dest=tmp_path/'staging'
    dest.mkdir()
    with pytest.raises(backup.BackupFailure,match='RestoreTargetMismatch'):
        backup.extract_tar(tar_bytes(source,synthetic_inventory(source)),dest,'1.1.1.1')
    assert not list(dest.iterdir())


def test_untrusted_ciphertext_refused_before_decrypt(tmp_path,monkeypatch):
    path=tmp_path/'backup.age'
    path.write_bytes(b'not trusted')
    monkeypatch.setattr(backup,'protected_dir',lambda p:p)
    monkeypatch.setattr(backup.boot,'private_file',lambda p:None)
    monkeypatch.setattr(backup,'private_identity',lambda _:pytest.fail('must not read identity'))
    with pytest.raises(backup.BackupFailure,match='TrustedBackupDigestMismatch'):
        backup.stage(path,tmp_path/'key',tmp_path/'staged',STATE['ip'],'0'*64)


def test_running_owned_node_is_never_stopped(monkeypatch):
    monkeypatch.setattr(backup.boot,'read_state',lambda:STATE)
    monkeypatch.setattr(backup.boot,'check_host',lambda _:None)
    monkeypatch.setattr(backup.boot,'container_info',lambda _:{'State':{'Running':True}})
    monkeypatch.setattr(backup.boot,'command',lambda *_a,**_k:pytest.fail('must not mutate Docker'))
    with pytest.raises(backup.BackupFailure,match='StopOwnedNodeDuringMaintenanceFirst'):
        backup.inspect_owned_stopped()


def test_recovery_provenance_requires_exact_inventory_and_offline_format(source,monkeypatch):
    entries=synthetic_inventory(source)
    monkeypatch.setattr(backup,'protected_dir',lambda path:path)
    monkeypatch.setattr(backup.boot,'private_file',lambda _:None)
    receipt=backup.receipt_path(source)
    def write(version=backup.FORMAT,**changes):
        row={'schema_version':version,'ip':STATE['ip'],'image':STATE['image'],
             'owner':STATE['owner'],'ciphertext_sha256':'c'*64,
             'inventory_sha256':backup.inventory_digest(entries),'database_checks':1,
             'capture_mode':'offline' if version==backup.FORMAT else 'online_sqlite',
             'cross_database_atomic':version==backup.FORMAT,**changes}
        receipt.write_text(json.dumps(row))
    write()
    assert backup.verified_receipt(source,entries,STATE['ip'],offline_only=True)['capture_mode']=='offline'
    write(backup.ONLINE_FORMAT)
    assert backup.verified_receipt(source,entries,STATE['ip'])['capture_mode']=='online_sqlite'
    with pytest.raises(backup.BackupFailure,match='OfflineRecoveryRequiredForUpgrade'):
        backup.verified_receipt(source,entries,STATE['ip'],offline_only=True)
    write(inventory_sha256='0'*64)
    with pytest.raises(backup.BackupFailure,match='RecoveryReceiptMismatch'):
        backup.verified_receipt(source,entries,STATE['ip'])
    write(owner='0'*32)
    with pytest.raises(backup.BackupFailure,match='RecoveryReceiptMismatch'):
        backup.verified_receipt(source,entries,STATE['ip'])
