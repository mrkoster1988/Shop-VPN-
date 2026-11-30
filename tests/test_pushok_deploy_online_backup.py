"""Online backup contract. Real SQLite, synthetic node state, no live Docker."""
import json
import os
from pathlib import Path
import sqlite3
import sys
import time

import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
try:
    import pushok_deploy_online_backup as online
finally:
    sys.path.pop(0)

IP='8.8.4.4'
IMAGE='ghcr.io/wgdashboard/wgdashboard@sha256:'+'a'*64
STATE={'ip':IP,'image':IMAGE,'owner':'b'*32,'state':'local_ready'}


@pytest.fixture
def fixture(tmp_path,monkeypatch):
    root=tmp_path/'node'
    root.mkdir(mode=0o700)
    for name in ('data','data/db','wireguard','amnezia'):
        (root/name).mkdir(mode=0o700)
    for name,value in [('state.json',json.dumps(STATE)),('dashboard.env','password=synthetic'),
                       ('wireguard/wg0.conf','[Interface]\nPrivateKey=fixture'),
                       ('data/wg-dashboard.ini','[Server]\nversion=v4.3.4\n[Database]\ntype=sqlite\n')]:
        path=root/name
        path.write_text(value)
        path.chmod(0o600)
    monkeypatch.setattr(online.boot,'private_dir',lambda _:None)
    original=online.checked_stat
    # Tests run on unprivileged CI. Only the UID assertion is simulated;
    # all path/type and size checks still run against real fixture files.
    import stat
    def owned(path):
        s=path.lstat()
        online.require(stat.S_ISDIR(s.st_mode) or
            (stat.S_ISREG(s.st_mode) and s.st_nlink==1),'UnsafeOnlineSourceType')
        online.require(s.st_uid==os.geteuid() and not s.st_mode&0o022,'UnsafeOnlineSourceOwnership')
        return s
    monkeypatch.setattr(online,'checked_stat',owned)
    def inventory(path):
        result={}
        for p in path.rglob('*'):
            name=p.relative_to(path).as_posix()
            if p.is_dir():
                result[name]={'type':'directory'}
            else:
                result[name]=online.stable_read(p,1024**2,time.monotonic()+10)
        return result
    monkeypatch.setattr(online.backup,'inventory',inventory)
    return root


def test_online_sqlite_capture_includes_committed_uncheckpointed_wal(fixture,tmp_path):
    source=fixture/'data/db/wgdashboard.db'
    writer=sqlite3.connect(source)
    try:
        assert writer.execute('PRAGMA journal_mode=WAL').fetchone()[0]=='wal'
        writer.execute('PRAGMA wal_autocheckpoint=0')
        writer.execute('CREATE TABLE peers(id INTEGER PRIMARY KEY,name TEXT)')
        writer.commit()
        writer.execute("INSERT INTO peers VALUES(1,'committed')")
        writer.commit()
        assert (fixture/'data/db/wgdashboard.db-wal').stat().st_size>0
        target=tmp_path/'snapshot'
        target.mkdir(mode=0o700)
        entries,databases=online.capture(fixture,target,online.budget(16),time.monotonic()+20)
        assert databases==['data/db/wgdashboard.db']
        assert not any(n.endswith(('-wal','-shm','-journal')) for n in entries)
        with sqlite3.connect(target/'data/db/wgdashboard.db') as read:
            assert read.execute('SELECT * FROM peers').fetchall()==[(1,'committed')]
            assert read.execute('PRAGMA journal_mode').fetchone()[0]=='delete'
        assert (target/'dashboard.env').read_text()=='password=synthetic'
        writer.execute("INSERT INTO peers VALUES(2,'after backup')")
        writer.commit()
        with sqlite3.connect(target/'data/db/wgdashboard.db') as read:
            assert read.execute('SELECT count(*) FROM peers').fetchone()[0]==1
        capture={'mode':'online_sqlite','started':1,'finished':2,
                 'databases':databases,'cross_database_atomic':False}
        value=online.backup.parse_manifest(online.backup.manifest(STATE,entries,capture=capture))
        assert value['schema_version']==online.backup.ONLINE_FORMAT
        assert value['capture']['cross_database_atomic'] is False
        for bad in ({**capture,'cross_database_atomic':True},{**capture,'databases':[]},
                    {**capture,'finished':0},{**capture,'mode':'offline'}):
            with pytest.raises(online.backup.BackupFailure):
                online.backup.parse_manifest(online.backup.manifest(STATE,entries,capture=bad))
    finally:
        writer.close()


def test_source_config_change_rejects_capture(fixture,tmp_path,monkeypatch):
    source=fixture/'data/db/wgdashboard.db'
    with sqlite3.connect(source) as conn:
        conn.execute('CREATE TABLE x(id INTEGER)')
    target=tmp_path/'snapshot'
    target.mkdir(mode=0o700)
    original=online.snapshot_database
    def change(*args):
        n=original(*args)
        (fixture/'dashboard.env').write_text('password=changed')
        return n
    monkeypatch.setattr(online,'snapshot_database',change)
    with pytest.raises(online.OnlineFailure,match='OnlineSourceChanged'):
        online.capture(fixture,target,online.budget(16),time.monotonic()+20)


def test_scan_refuses_symlink_or_unrecognized_db(fixture,tmp_path):
    with sqlite3.connect(fixture/'data/db/wgdashboard.db') as conn:
        conn.execute('CREATE TABLE x(id INTEGER)')
    p=fixture/'data/link'
    p.symlink_to('/etc/passwd')
    with pytest.raises(online.OnlineFailure,match='UnsafeOnlineSourceType'):
        online.scan(fixture,online.budget(16),time.monotonic()+10)
    p.unlink()
    (fixture/'data/unexpected.db').write_bytes(b'unknown')
    with pytest.raises(online.OnlineFailure,match='UnsupportedSQLiteLayout'):
        online.scan(fixture,online.budget(16),time.monotonic()+10)


def test_budget_and_deadline():
    for value in (0,15,257,True,'128'):
        with pytest.raises(online.OnlineFailure):
            online.budget(value)
    with pytest.raises(online.OnlineFailure,match='OnlineCaptureDeadlineExceeded'):
        online.time_left(time.monotonic()-1)


def test_daily_no_overwrite_and_no_automatic_deletion(tmp_path,monkeypatch):
    import hashlib
    monkeypatch.setattr(online.backup,'protected_dir',lambda p:p)
    monkeypatch.setattr(online.boot,'private_file',lambda p:None)
    cfg={'directory':str(tmp_path),'recipient':'public-recipient-fixture',
         'confirm_ip':IP,'max_mib':16,'max_local_archives':1}
    calls=[]
    def create(path,to,ip,budget):
        calls.append(path)
        path.write_bytes(b'ciphertext')
        path.chmod(0o600)
        return {'status':'encrypted_online_snapshot','ip':ip,
                'ciphertext_sha256':hashlib.sha256(b'ciphertext').hexdigest()}
    monkeypatch.setattr(online,'create',create)
    assert online.daily(cfg,today='2026-11-30')['status']=='encrypted_online_snapshot'
    assert online.daily(cfg,today='2026-11-30')['status']=='daily_snapshot_already_exists'
    assert len(calls)==1
    with pytest.raises(online.OnlineFailure,match='LocalBackupLimitReachedTransferAndReview'):
        online.daily(cfg,today='2026-12-01')
    assert len(list(tmp_path.glob('*.age')))==1
    (tmp_path/'wg-online-2026-11-30.age').write_bytes(b'changed')
    with pytest.raises(online.OnlineFailure,match='DailyBackupReceiptMismatch'):
        online.daily(cfg,today='2026-11-30')


def test_incomplete_daily_archive_never_overwritten(tmp_path,monkeypatch):
    monkeypatch.setattr(online.backup,'protected_dir',lambda p:p)
    cfg={'directory':str(tmp_path),'recipient':'fixture','confirm_ip':IP,
         'max_mib':16,'max_local_archives':7}
    (tmp_path/'wg-online-2026-11-30.age').write_bytes(b'incomplete')
    monkeypatch.setattr(online,'create',lambda *_:pytest.fail('must not overwrite'))
    with pytest.raises(online.OnlineFailure,match='IncompleteDailyBackupNeedsReview'):
        online.daily(cfg,today='2026-11-30')
