#!/usr/bin/env python3
"""Bounded online SQLite backups for a dedicated Deploy-owned WGDashboard.

No Docker stop, pause, restart or remote API mutation. Each database is
captured using SQLite Backup API; there is no cross-database atomic snapshot.
The private temporary copy is kept on tmpfs, then encrypted with age.
"""
import argparse
import configparser
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import time

import pushok_deploy as boot
import pushok_deploy_backup as backup
import pushok_deploy_https as https

MIN_MIB=16
MAX_MIB=256
MAX_SECONDS=180
TMPFS=Path('/dev/shm')
DB_PATH=re.compile(r'data/db/[^/]+\.db')
SIDECAR=re.compile(r'(data/db/[^/]+\.db)-(wal|shm|journal)')
DAILY_NAME=re.compile(r'wg-online-[0-9]{4}-[0-9]{2}-[0-9]{2}\.age')


class OnlineFailure(Exception):
    pass


def require(ok,code):
    if not ok:
        raise OnlineFailure(code)


def time_left(deadline):
    remaining=deadline-time.monotonic()
    require(remaining>0,'OnlineCaptureDeadlineExceeded')
    return remaining


def budget(mib):
    require(type(mib) is int and MIN_MIB<=mib<=MAX_MIB,'InvalidCaptureBudget')
    return mib*1024**2


def checked_stat(path):
    s=path.lstat()
    require(s.st_uid==0 and not s.st_mode&0o022,'UnsafeOnlineSourceOwnership')
    require(stat.S_ISDIR(s.st_mode) or
            (stat.S_ISREG(s.st_mode) and s.st_nlink==1),'UnsafeOnlineSourceType')
    return s


def identity(s):
    return s.st_dev,s.st_ino


def stamp(s):
    return (*identity(s),s.st_size,s.st_mtime_ns,s.st_ctime_ns)


def stable_read(path,limit,deadline,destination=None):
    before=checked_stat(path)
    require(stat.S_ISREG(before.st_mode) and before.st_size<=limit,'OnlineCaptureSizeExceeded')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as src, contextlib.ExitStack() as stack:
        require(stamp(os.fstat(src.fileno()))==stamp(before),'OnlineSourceChanged')
        dest=None
        if destination is not None:
            outfd=os.open(destination,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
            dest=stack.enter_context(os.fdopen(outfd,'wb'))
        size=0
        h=hashlib.sha256()
        while True:
            time_left(deadline)
            data=src.read(1024**2)
            if not data:
                break
            size+=len(data)
            require(size<=limit,'OnlineCaptureSizeExceeded')
            h.update(data)
            if dest is not None:
                dest.write(data)
        require(stamp(os.fstat(src.fileno()))==stamp(before)
                and stamp(checked_stat(path))==stamp(before) and size==before.st_size,
                'OnlineSourceChanged')
        if dest is not None:
            dest.flush()
        return {'type':'file','size':size,'sha256':h.hexdigest()}


def scan(root,limit,deadline):
    """Fingerprint static files, record DB identities, skip only SQLite sidecars."""
    boot.private_dir(root)
    entries={}
    databases={}
    sidecars=[]
    total=0
    count=0
    def fail(_):
        raise OnlineFailure('OnlineSourceUnreadable')
    for folder,dirs,files in os.walk(root,followlinks=False,onerror=fail):
        time_left(deadline)
        folder=Path(folder)
        if folder==root:
            require(set(dirs)<=backup.TOP_DIRS and set(files)<=backup.TOP_FILES,
                    'UnexpectedDeploymentRootEntry')
        for name in sorted(dirs+files):
            count+=1
            require(count<=backup.MAX_FILES,'BackupFileCountExceeded')
            p=folder/name
            rel=p.relative_to(root).as_posix()
            backup.check_relative(rel)
            # WAL/SHM may appear or disappear between listing and lstat.
            m=SIDECAR.fullmatch(rel)
            if m:
                try:
                    s=checked_stat(p)
                    require(stat.S_ISREG(s.st_mode),'UnsafeSQLiteSidecar')
                except FileNotFoundError:
                    pass
                sidecars.append(m[1])
                continue
            s=checked_stat(p)
            if stat.S_ISDIR(s.st_mode):
                entries[rel]={'type':'directory'}
            elif DB_PATH.fullmatch(rel):
                # DB size/content may change. Device/inode must not.
                require(s.st_size<=limit,'OnlineCaptureSizeExceeded')
                databases[rel]=identity(s)
            else:
                require(not rel.endswith(('.db','-wal','-shm','-journal')),
                        'UnsupportedSQLiteLayout')
                value=stable_read(p,limit-total,deadline)
                entries[rel]=value
                total+=value['size']
    require(backup.REQUIRED_FILES<=set(entries) and databases,
            'OnlineCaptureRequiredFilesMissing')
    require(all(p in databases for p in sidecars),'UnexpectedSQLiteSidecar')
    return entries,databases,total


def inspect_running():
    state=boot.read_state()
    require(state.get('state')=='local_ready' and
            boot.target(state['ip'],state['image'])=={'ip':state['ip'],'image':state['image']},
            'OwnedBootstrapRequired')
    boot.check_host(state)
    boot.verify(state)
    info=boot.container_info(state)
    require(info['State']['Running'] is True and not info['State'].get('Paused')
            and info['HostConfig'].get('Privileged') is False,'RunningOwnedDashboardRequired')
    expected={('/etc/wireguard',str(boot.ROOT/'wireguard'),True),
              ('/etc/amnezia/amneziawg',str(boot.ROOT/'amnezia'),True),
              ('/data',str(boot.ROOT/'data'),True)}
    require({(m['Destination'],m['Source'],m['RW']) for m in info['Mounts']}==expected,
            'UnexpectedDashboardMounts')
    ini=configparser.ConfigParser(interpolation=None)
    require(ini.read(boot.ROOT/'data'/'wg-dashboard.ini') and
            ini.get('Server','version',fallback='')=='v4.3.4' and
            ini.get('Database','type',fallback='')=='sqlite',
            'UnsupportedOnlineDatabaseContract')
    proxy_id=None
    if os.path.lexists(https.root()):
        boot.private_file(https.state_path())
        pub=json.loads(https.state_path().read_text())
        spec=pub['spec']
        https.validate_spec(spec)
        https.load(spec,state)
        https.verify_container(spec,state['owner'])
        proxy=https.owned_container(spec,state['owner'])
        proxy_id=(proxy['Id'],proxy['RestartCount'],proxy['State']['StartedAt'])
    return state,(info['Id'],info['RestartCount'],info['State']['StartedAt'],proxy_id)


def snapshot_database(source,target,expected_identity,limit,deadline):
    require(identity(checked_stat(source))==expected_identity,'OnlineDatabaseReplaced')
    time_left(deadline)
    fd=os.open(target,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    os.close(fd)
    with contextlib.closing(sqlite3.connect(source.as_uri()+'?mode=ro',uri=True,timeout=2)) as src:
        with contextlib.closing(sqlite3.connect(target,timeout=2)) as dst:
            size=src.execute('PRAGMA page_size').fetchone()[0]
            require(type(size) is int and 512<=size<=65536,'UnsupportedSQLitePageSize')
            def progress(_status,_remaining,pages):
                time_left(deadline)
                require(pages*size<=limit,'OnlineCaptureSizeExceeded')
            progress(0,0,src.execute('PRAGMA page_count').fetchone()[0])
            src.backup(dst,pages=128,progress=progress,sleep=.05)
            require(dst.execute('PRAGMA journal_mode=DELETE').fetchone()[0]=='delete',
                    'OnlineSnapshotJournalModeFailed')
            def check_deadline():
                return int(time.monotonic()>=deadline)
            dst.set_progress_handler(check_deadline,10000)
            require(dst.execute('PRAGMA quick_check').fetchall()==[('ok',)],
                    'OnlineSnapshotIntegrityFailure')
    require(identity(checked_stat(source))==expected_identity,'OnlineDatabaseReplaced')
    actual=target.stat().st_size
    require(0<actual<=limit,'OnlineCaptureSizeExceeded')
    return actual


def tmpfs_ready(limit):
    s=TMPFS.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_mode&stat.S_ISVTX,
            'PrivateTmpfsRequired')
    require(boot.command(['findmnt','-n','-o','FSTYPE','--target',str(TMPFS)],
                         capture=True)=='tmpfs','PrivateTmpfsRequired')
    require(shutil.disk_usage(TMPFS).free>=limit+16*1024**2,'InsufficientTmpfsSpace')
    available=re.search(r'^MemAvailable:\s+(\d+)\s+kB',Path('/proc/meminfo').read_text(),re.M)
    require(available and int(available[1])*1024>=limit+64*1024**2,
            'InsufficientMemoryForOnlineBackup')


def capture(root,target,limit,deadline):
    entries,databases,total=scan(root,limit,deadline)
    for rel,meta in sorted(entries.items()):
        time_left(deadline)
        dst=target/rel
        if meta['type']=='directory':
            dst.mkdir(mode=0o700)
        else:
            require(stable_read(root/rel,meta['size'],deadline,dst)==meta,
                    'OnlineStaticFileChanged')
    used=total
    for rel,ident in sorted(databases.items()):
        used+=snapshot_database(root/rel,target/rel,ident,limit-used,deadline)
    # A new DB, replaced DB, changed static file or changed configuration
    # invalidates the capture. Writes within an existing DB are expected.
    require(scan(root,limit,deadline)==(entries,databases,total),'OnlineSourceChanged')
    final=backup.inventory(target)
    require(sum(v.get('size',0) for v in final.values())<=limit,'OnlineCaptureSizeExceeded')
    return final,sorted(databases)


def encrypt(output,to,root,raw,entries):
    # Publish only a complete encrypted stream; an interrupted process leaves
    # at most a private temporary ciphertext, never a successful receipt.
    fd,tmp=tempfile.mkstemp(prefix='.online-age-',dir=output.parent)
    path=Path(tmp)
    try:
        with os.fdopen(fd,'wb') as dest:
            with subprocess.Popen([backup.age_binary(),'-r',to],stdin=subprocess.PIPE,
                                  stdout=dest,stderr=subprocess.DEVNULL) as proc:
                try:
                    backup.write_tar(proc.stdin,root,raw,entries)
                    proc.stdin.close()
                    require(proc.wait(timeout=120)==0,'BackupEncryptionFailed')
                except BaseException:
                    proc.kill()
                    proc.wait()
                    raise
            dest.flush()
            os.fsync(dest.fileno())
        digest=backup.ciphertext_digest(path)
        # Hard link is an atomic no-overwrite publication on the same filesystem.
        os.link(path,output,follow_symlinks=False)
        path.unlink()
        boot.sync_directory(output.parent)
        return digest
    finally:
        path.unlink(missing_ok=True)


def create(output,to,confirm_ip,max_mib=128):
    output=backup.safe_destination(output)
    to=backup.recipient(to)
    require(boot.ROOT not in output.parents,'BackupMustBeOutsideDeploymentRoot')
    limit=budget(max_mib)
    with https.exclusive():
        state,instance=inspect_running()
        require(confirm_ip==state['ip'],'ExplicitTargetConfirmationRequired')
        tmpfs_ready(limit)
        started=int(time.time())
        deadline=time.monotonic()+MAX_SECONDS
        with tempfile.TemporaryDirectory(prefix='pushok-online-backup-',dir=TMPFS) as directory:
            root=Path(directory)
            entries,databases=capture(boot.ROOT,root,limit,deadline)
            require(inspect_running()==(state,instance),'OnlineContainerChanged')
            finished=int(time.time())
            raw=backup.manifest(state,entries,capture={
                'mode':'online_sqlite','started':started,'finished':finished,
                'databases':databases,'cross_database_atomic':False})
            # Validate the exact manifest before any ciphertext is published.
            backup.parse_manifest(raw)
            sha=encrypt(output,to,root,raw,entries)
    return {'status':'encrypted_online_snapshot','ip':state['ip'],'image':state['image'],
            'capture_mode':'online_sqlite','cross_database_atomic':False,
            'databases':len(databases),'files':len(entries),
            'ciphertext_bytes':output.stat().st_size,'ciphertext_sha256':sha,
            'verified_restore':False,'activation_allowed':False}


def config(path):
    path=Path(path)
    backup.protected_dir(path.parent)
    boot.private_file(path)
    require(0<path.stat().st_size<=16384,'InvalidOnlineBackupConfig')
    value=json.loads(path.read_text())
    require(isinstance(value,dict) and set(value)=={'directory','recipient','confirm_ip',
                'max_mib','max_local_archives'},'InvalidOnlineBackupConfig')
    require(isinstance(value['directory'],str) and isinstance(value['confirm_ip'],str),
            'InvalidOnlineBackupConfig')
    backup.recipient(value['recipient'])
    budget(value['max_mib'])
    require(type(value['max_local_archives']) is int and 1<=value['max_local_archives']<=60,
            'InvalidLocalArchiveLimit')
    return value


def daily(cfg,*,today=None):
    directory=backup.protected_dir(Path(cfg['directory']))
    today=today or time.strftime('%Y-%m-%d',time.gmtime())
    name='wg-online-'+today+'.age'
    require(DAILY_NAME.fullmatch(name),'InvalidBackupDay')
    output=directory/name
    receipt=directory/(name+'.json')
    if os.path.lexists(receipt) or os.path.lexists(output):
        require(os.path.lexists(receipt) and os.path.lexists(output),
                'IncompleteDailyBackupNeedsReview')
        boot.private_file(receipt)
        boot.private_file(output)
        require(receipt.stat().st_size<=16384,'InvalidBackupReceipt')
        saved=json.loads(receipt.read_text())
        require(isinstance(saved,dict) and saved.get('status')=='encrypted_online_snapshot'
                and saved.get('ip')==cfg['confirm_ip']
                and saved.get('recipient')==cfg['recipient']
                and saved.get('ciphertext_sha256')==backup.ciphertext_digest(output),
                'DailyBackupReceiptMismatch')
        return {'status':'daily_snapshot_already_exists','ip':saved['ip'],
                'ciphertext_sha256':saved['ciphertext_sha256'],'activation_allowed':False}
    count=sum(DAILY_NAME.fullmatch(p.name) is not None for p in directory.iterdir())
    # No automatic deletion or replacement of the only usable copy.
    require(count<cfg['max_local_archives'],'LocalBackupLimitReachedTransferAndReview')
    result=create(output,cfg['recipient'],cfg['confirm_ip'],cfg['max_mib'])
    boot.write_new(receipt,json.dumps({**result,'recipient':cfg['recipient']},sort_keys=True)+'\n')
    boot.sync_directory(directory)
    return result


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='action',required=True)
    create_cmd=sub.add_parser('create')
    create_cmd.add_argument('--output',type=Path,required=True)
    create_cmd.add_argument('--recipient',required=True)
    create_cmd.add_argument('--confirm-ip',required=True)
    create_cmd.add_argument('--max-mib',type=int,default=128)
    schedule=sub.add_parser('daily')
    schedule.add_argument('--config',type=Path,required=True)
    args=parser.parse_args(argv)
    try:
        require(os.geteuid()==0,'RootRequired')
        os.umask(0o077)
        result=(create(args.output,args.recipient,args.confirm_ip,args.max_mib)
                if args.action=='create' else daily(config(args.config)))
        print(json.dumps(result,sort_keys=True))
        return 0
    except (OnlineFailure,backup.BackupFailure,boot.DeployError,https.HTTPSFailure) as exc:
        print(json.dumps({'status':'blocked','error':str(exc),'activation_allowed':False}))
        return 1
    except (OSError,ValueError,TypeError,KeyError,configparser.Error,sqlite3.Error,
            subprocess.SubprocessError):
        print(json.dumps({'status':'blocked','error':'OnlineBackupFailed','activation_allowed':False}))
        return 1


if __name__=='__main__':
    raise SystemExit(main())
