#!/usr/bin/env python3
"""Encrypted, bounded offline snapshots of an owned Pushok Deploy WG node.

Never stop a service, overwrite an existing archive, start a recovered node,
or restore into a live deployment. Verification extracts to private staging.
Requires age (X25519 recipients); the decryption identity stays off the VPS.
"""
import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

import pushok_deploy as boot
import pushok_deploy_https as https

FORMAT = 1
ONLINE_FORMAT = 2
MAX_FILES = 20000
MAX_BYTES = 4 * 1024**3
MAX_MANIFEST = 8 * 1024**2
TOP_FILES = frozenset(('state.json','dashboard.env','api-key-intent.json','shop-api-token'))
TOP_DIRS = frozenset(('data','wireguard','amnezia','https'))
REQUIRED_FILES = frozenset(('state.json','dashboard.env','wireguard/wg0.conf','data/wg-dashboard.ini'))
MANIFEST = 'pushok-deploy-manifest.json'


class BackupFailure(Exception):
    pass


def require(ok, code):
    if not ok:
        raise BackupFailure(code)


def check_relative(name):
    require(isinstance(name,str) and 0 < len(name) <= 512 and
            not any(ord(ch)<32 or ord(ch)==127 for ch in name) and '\\' not in name,
            'UnsafeArchivePath')
    p=PurePosixPath(name)
    require(not p.is_absolute() and p.as_posix()==name
            and all(part not in ('','.','..') for part in p.parts),
            'UnsafeArchivePath')
    require(p.parts[0] in TOP_DIRS or (len(p.parts)==1 and p.parts[0] in TOP_FILES),
            'UnexpectedArchivePath')
    return p


def protected_dir(path):
    path=Path(path)
    require(path.is_absolute() and '..' not in path.parts,'ProtectedAbsolutePathRequired')
    for parent in reversed(path.parents):
        st=parent.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,
                'UnsafeBackupParent')
    boot.private_dir(path)
    return path


def safe_destination(path):
    path=Path(path)
    protected_dir(path.parent)
    require(not os.path.lexists(path),'DestinationAlreadyExists')
    return path


def recipient(value):
    require(isinstance(value,str) and re.fullmatch(r'age1[023456789acdefghjklmnpqrstuvwxyz]{58}',value),
            'AgeX25519RecipientRequired')
    return value


def private_identity(path):
    path=Path(path)
    protected_dir(path.parent)
    boot.private_file(path)
    require(0<path.stat().st_size<=65536,'UnsafeAgeIdentity')
    return path


def inspect_owned_stopped():
    state=boot.read_state()
    require(state.get('state')=='local_ready'
            and boot.target(state['ip'],state['image'])=={'ip':state['ip'],'image':state['image']},
            'OwnedBootstrapRequired')
    boot.check_host(state)
    info=boot.container_info(state)
    require(info['State']['Running'] is False,'StopOwnedNodeDuringMaintenanceFirst')
    require(info['HostConfig'].get('Privileged') is False,'UnexpectedContainer')
    expected_names={boot.NAME}
    if os.path.lexists(https.root()):
        expected_names.add(https.NAME)
    names=set(boot.command(['docker','ps','-a','--format','{{.Names}}'],capture=True).splitlines())
    require(names==expected_names,'UnexpectedContainersOnDedicatedHost')
    expected={('/etc/wireguard',str(boot.ROOT/'wireguard'),True),
              ('/etc/amnezia/amneziawg',str(boot.ROOT/'amnezia'),True),
              ('/data',str(boot.ROOT/'data'),True)}
    actual={(row['Destination'],row['Source'],row['RW']) for row in info['Mounts']}
    require(actual==expected,'UnexpectedDashboardMounts')
    if os.path.lexists(https.root()):
        boot.private_dir(https.root())
        boot.private_file(https.state_path())
        publication=json.loads(https.state_path().read_text())
        spec=publication.get('spec')
        require(isinstance(spec,dict),'InvalidHTTPSState')
        https.validate_spec(spec)
        https.load(spec,state)
        proxy=https.owned_container(spec,state['owner'])
        require(proxy['State']['Running'] is False,'StopOwnedProxyDuringMaintenanceFirst')
        require(spec['image']==state['image'] and spec['ip']==state['ip'],
                'HTTPSStateMismatch')
    return state


def digest_stream(stream, limit):
    h=hashlib.sha256()
    total=0
    while True:
        chunk=stream.read(1024*1024)
        if not chunk:
            break
        total+=len(chunk)
        require(total<=limit,'BackupSizeExceeded')
        h.update(chunk)
    return total,h.hexdigest()


def inventory(root):
    root=Path(root)
    boot.private_dir(root)
    found={}
    total=0
    for folder,dirs,files in os.walk(root,topdown=True,followlinks=False):
        folder=Path(folder)
        if folder==root:
            require(set(dirs)<=TOP_DIRS and set(files)<=TOP_FILES,'UnexpectedDeploymentRootEntry')
        for name in sorted(dirs+files):
            path=folder/name
            rel=path.relative_to(root).as_posix()
            check_relative(rel)
            st=path.lstat()
            require(st.st_uid==0 and not st.st_mode&0o022,'UnsafeBackupSourceOwnership')
            require(len(found)<MAX_FILES,'BackupFileCountExceeded')
            if stat.S_ISDIR(st.st_mode):
                found[rel]={'type':'directory'}
            elif stat.S_ISREG(st.st_mode):
                require(st.st_nlink==1,'UnsafeBackupHardlink')
                require(total+st.st_size<=MAX_BYTES,'BackupSizeExceeded')
                fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
                with os.fdopen(fd,'rb') as f:
                    size,sha=digest_stream(f,st.st_size)
                    require(size==st.st_size,'BackupSourceChanged')
                total+=size
                found[rel]={'type':'file','size':size,'sha256':sha}
            else:
                raise BackupFailure('UnsafeBackupFileType')
    require(REQUIRED_FILES<=set(found)
            and all(found[key]['type']=='file' for key in REQUIRED_FILES),
            'BackupRequiredFilesMissing')
    return found


def manifest(state, entries, *, capture=None):
    value={'schema_version':FORMAT if capture is None else ONLINE_FORMAT,
           'created':int(time.time()),'ip':state['ip'],
           'image':state['image'],'owner':state['owner'],'entries':entries}
    if capture is not None:
        value['capture']=capture
    raw=json.dumps(value,sort_keys=True,separators=(',',':')).encode()
    require(len(raw)<=MAX_MANIFEST,'ManifestTooLarge')
    return raw


def tar_header(name, size=0, directory=False):
    item=tarfile.TarInfo(name)
    item.mode=0o700 if directory else 0o600
    item.uid=item.gid=0
    item.type=tarfile.DIRTYPE if directory else tarfile.REGTYPE
    item.size=size
    return item


def write_tar(stream,root,raw,entries):
    with tarfile.open(fileobj=stream,mode='w|') as archive:
        archive.addfile(tar_header(MANIFEST,len(raw)),io.BytesIO(raw))
        for name,meta in sorted(entries.items()):
            path=root/name
            if meta['type']=='directory':
                require(stat.S_ISDIR(path.lstat().st_mode),'BackupSourceChanged')
                archive.addfile(tar_header(name,directory=True))
                continue
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
            with os.fdopen(fd,'rb') as source:
                st=os.fstat(source.fileno())
                require(stat.S_ISREG(st.st_mode) and st.st_size==meta['size']
                        and st.st_uid==0 and st.st_nlink==1,'BackupSourceChanged')
                archive.addfile(tar_header(name,meta['size']),source)


def age_binary():
    path=Path('/usr/bin/age')
    require(path.is_file() and os.access(path,os.X_OK),'InstallAgeFirst')
    return str(path)


def ciphertext_digest(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as stream:
        return digest_stream(stream,MAX_BYTES+MAX_MANIFEST+64*1024**2)[1]


def create(output,to,confirm_ip):
    to=recipient(to)
    output=safe_destination(output)
    require(boot.ROOT not in output.parents,'BackupMustBeOutsideDeploymentRoot')
    with https.exclusive():
        state=inspect_owned_stopped()
        require(confirm_ip==state['ip'],'ExplicitTargetConfirmationRequired')
        entries=inventory(boot.ROOT)
        raw=manifest(state,entries)
        fd=os.open(output,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        completed=False
        try:
            with os.fdopen(fd,'wb') as dest:
                with subprocess.Popen([age_binary(),'-r',to],stdin=subprocess.PIPE,stdout=dest,
                                      stderr=subprocess.DEVNULL) as process:
                    try:
                        write_tar(process.stdin,boot.ROOT,raw,entries)
                        process.stdin.close()
                        require(process.wait(timeout=120)==0,'BackupEncryptionFailed')
                    except BaseException:
                        process.kill()
                        process.wait()
                        raise
                dest.flush()
                os.fsync(dest.fileno())
            # Recheck sources and service state, including a race with manual
            # container start. An altered snapshot is not published as usable.
            require(inspect_owned_stopped()==state and inventory(boot.ROOT)==entries,
                    'BackupSourceChanged')
            boot.sync_directory(output.parent)
            completed=True
        finally:
            if not completed:
                output.unlink(missing_ok=True)
                boot.sync_directory(output.parent)
    return {'status':'encrypted_snapshot','ip':state['ip'],'image':state['image'],
            'files':len(entries),'ciphertext_bytes':output.stat().st_size,
            'ciphertext_sha256':ciphertext_digest(output),
            'verified_restore':False,'activation_allowed':False}


def parse_manifest(raw):
    require(len(raw)<=MAX_MANIFEST,'ManifestTooLarge')
    value=json.loads(raw)
    require(isinstance(value,dict),'InvalidManifest')
    fields={'schema_version','created','ip','image','owner','entries'}
    version=value.get('schema_version')
    require(type(version) is int and version in (FORMAT,ONLINE_FORMAT)
            and set(value)==(fields if version==FORMAT else fields|{'capture'})
            and type(value['created']) is int and value['created']>0
            and isinstance(value['owner'],str) and re.fullmatch(r'[0-9a-f]{32}',value['owner']),
            'InvalidManifest')
    boot.target(value['ip'],value['image'])
    entries=value['entries']
    require(isinstance(entries,dict) and len(entries)<=MAX_FILES
            and REQUIRED_FILES<=set(entries),'InvalidManifestEntries')
    total=0
    for name,meta in entries.items():
        path=check_relative(name)
        require(isinstance(meta,dict) and meta.get('type') in ('file','directory'),
                'InvalidManifestEntry')
        for parent in path.parents:
            if parent!=PurePosixPath('.'):
                require(entries.get(parent.as_posix())=={'type':'directory'},'MissingManifestParent')
        if meta['type']=='directory':
            require(set(meta)=={'type'},'InvalidManifestEntry')
        else:
            require(set(meta)=={'type','size','sha256'} and type(meta['size']) is int
                    and 0<=meta['size']<=MAX_BYTES and isinstance(meta['sha256'],str)
                    and re.fullmatch(r'[0-9a-f]{64}',meta['sha256']), 'InvalidManifestEntry')
            total+=meta['size']
            require(total<=MAX_BYTES,'BackupSizeExceeded')
    require(all(entries[name]['type']=='file' for name in REQUIRED_FILES),'BackupRequiredFilesMissing')
    if version==ONLINE_FORMAT:
        capture=value['capture']
        require(isinstance(capture,dict) and set(capture)=={
                    'mode','started','finished','databases','cross_database_atomic'}
                and capture['mode']=='online_sqlite'
                and capture['cross_database_atomic'] is False
                and type(capture['started']) is int and type(capture['finished']) is int
                and 0<capture['started']<=capture['finished']<=value['created']
                and isinstance(capture['databases'],list)
                and all(isinstance(name,str) for name in capture['databases']),
                'InvalidOnlineCapture')
        databases=sorted(name for name,meta in entries.items()
                         if meta['type']=='file' and name.startswith('data/db/') and name.endswith('.db'))
        require(bool(databases) and capture['databases']==databases
                and not any(name.startswith('data/db/') and name.endswith(('-wal','-shm','-journal'))
                            for name in entries),'InvalidOnlineCapture')
    return value


def extract_tar(stream,destination,expected_ip):
    with tarfile.open(fileobj=stream,mode='r|*') as archive:
        first=archive.next()
        require(first is not None and first.name==MANIFEST and first.isfile()
                and 0<first.size<=MAX_MANIFEST,'MissingManifest')
        value=parse_manifest(archive.extractfile(first).read(MAX_MANIFEST+1))
        require(value['ip']==expected_ip,'RestoreTargetMismatch')
        entries=value['entries']
        seen=set()
        while True:
            item=archive.next()
            if item is None:
                break
            name=item.name
            check_relative(name)
            require(name in entries and name not in seen,'UnexpectedArchiveMember')
            meta=entries[name]
            require((item.type==tarfile.DIRTYPE and meta['type']=='directory')
                    or (item.type==tarfile.REGTYPE and meta['type']=='file'
                        and item.size==meta['size']),'ArchiveMemberMismatch')
            path=destination/name
            if item.isdir():
                path.mkdir(mode=0o700)
            else:
                fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
                h=hashlib.sha256()
                remaining=meta['size']
                with os.fdopen(fd,'wb') as target, archive.extractfile(item) as source:
                    while remaining:
                        chunk=source.read(min(remaining,1024*1024))
                        require(chunk,'TruncatedArchiveMember')
                        target.write(chunk)
                        h.update(chunk)
                        remaining-=len(chunk)
                    require(h.hexdigest()==meta['sha256'],'ArchiveDigestMismatch')
                    target.flush()
                    os.fsync(target.fileno())
            seen.add(name)
        require(seen==set(entries),'MissingArchiveMembers')
    return value


def verify_extracted(root,value):
    require(inventory(root)==value['entries'],'ExtractedSnapshotMismatch')
    state=json.loads((root/'state.json').read_text())
    require(state.get('state')=='local_ready' and all(state.get(key)==value[key]
            for key in ('ip','image','owner')),'RestoredStateMismatch')
    count=0
    for path in (root/'data').rglob('*.db'):
        require(path.is_file() and not path.is_symlink(),'InvalidRestoredDatabase')
        # A read-only check in staging, never on the live deployment.
        conn=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=5)
        try:
            require(conn.execute('PRAGMA quick_check').fetchall()==[('ok',)],
                    'RestoredDatabaseIntegrityFailure')
        finally:
            conn.close()
        count+=1
    require(count>0,'RestoredDatabaseMissing')
    return count


def inventory_digest(entries):
    return hashlib.sha256(json.dumps(entries,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def receipt_path(root):
    root=Path(root)
    return root.with_name(root.name+'.recovery.json')


def verified_receipt(root,entries,expected_ip,*,offline_only=False):
    """Require local recovery provenance and exact unchanged staged contents."""
    root=protected_dir(root)
    path=receipt_path(root)
    boot.private_file(path)
    require(0<path.stat().st_size<=16384,'InvalidRecoveryReceipt')
    row=json.loads(path.read_text())
    require(isinstance(row,dict) and set(row)=={
        'schema_version','ip','image','owner','ciphertext_sha256','inventory_sha256',
        'database_checks','capture_mode','cross_database_atomic'},
        'InvalidRecoveryReceipt')
    require(type(row['schema_version']) is int and row['schema_version'] in (FORMAT,ONLINE_FORMAT)
            and row['ip']==expected_ip and isinstance(row['owner'],str)
            and re.fullmatch(r'[0-9a-f]{32}',row['owner'])
            and isinstance(row['ciphertext_sha256'],str)
            and re.fullmatch(r'[0-9a-f]{64}',row['ciphertext_sha256'])
            and type(row['database_checks']) is int and row['database_checks']>0
            and row['inventory_sha256']==inventory_digest(entries)
            and row['cross_database_atomic'] is (row['schema_version']==FORMAT)
            and row['capture_mode']==('offline' if row['schema_version']==FORMAT else 'online_sqlite'),
            'RecoveryReceiptMismatch')
    boot.target(row['ip'],row['image'])
    state=json.loads((root/'state.json').read_text())
    require(state.get('state')=='local_ready' and all(state.get(k)==row[k] for k in ('ip','image','owner')),
            'RecoveryReceiptMismatch')
    require(not offline_only or row['schema_version']==FORMAT,'OfflineRecoveryRequiredForUpgrade')
    return row


def stage(archive,identity,destination,expected_ip,expected_sha256):
    archive=Path(archive)
    protected_dir(archive.parent)
    boot.private_file(archive)
    require(0<archive.stat().st_size<=MAX_BYTES+MAX_MANIFEST+64*1024**2,'ArchiveSizeExceeded')
    require(isinstance(expected_sha256,str) and re.fullmatch(r'[0-9a-f]{64}',expected_sha256)
            and ciphertext_digest(archive)==expected_sha256,'TrustedBackupDigestMismatch')
    identity=private_identity(identity)
    destination=safe_destination(destination)
    receipt=safe_destination(receipt_path(destination))
    require(destination!=boot.ROOT and boot.ROOT not in destination.parents,
            'RestoreMustUseSeparateStagingDirectory')
    require(isinstance(expected_ip,str) and 7<=len(expected_ip)<=15,'ExplicitTargetConfirmationRequired')
    # Extract into a temporary sibling, never overwrite a live file or use
    # archive-supplied uid/gid/modes. Publish only after full age authentication.
    with tempfile.TemporaryDirectory(prefix='.deploy-restore-',dir=destination.parent) as tmp:
        root=Path(tmp)/'payload'
        root.mkdir(mode=0o700)
        with subprocess.Popen([age_binary(),'-d','-i',str(identity),str(archive)],
                              stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as process:
            try:
                value=extract_tar(process.stdout,root,expected_ip)
                # Consume the authenticated stream to EOF (tar may end early).
                tail=0
                while True:
                    block=process.stdout.read(65536)
                    if not block:
                        break
                    tail+=len(block)
                    require(tail<=65536 and not any(block),'UnexpectedArchiveTail')
                require(process.wait(timeout=120)==0,'BackupDecryptionFailed')
            except BaseException:
                process.kill()
                process.wait()
                raise
        require(ciphertext_digest(archive)==expected_sha256,'TrustedBackupDigestMismatch')
        databases=verify_extracted(root,value)
        require(inventory(root)==value['entries'],'VerifiedSnapshotChanged')
        require(not os.path.lexists(destination),'DestinationAlreadyExists')
        os.rename(root,destination)
        # A crash before this receipt is written leaves an unaccepted staged
        # directory, never a valid upgrade source. No plaintext secrets here.
        online=value['schema_version']==ONLINE_FORMAT
        boot.write_new(receipt,json.dumps({
            'schema_version':value['schema_version'],'ip':value['ip'],'image':value['image'],
            'owner':value['owner'],'ciphertext_sha256':expected_sha256,
            'inventory_sha256':inventory_digest(value['entries']),'database_checks':databases,
            'capture_mode':'online_sqlite' if online else 'offline',
            'cross_database_atomic':not online},sort_keys=True)+'\n')
        boot.sync_directory(destination.parent)
    online=value['schema_version']==ONLINE_FORMAT
    result={'status':'online_recovery_staged' if online else 'restoration_staged',
            'ip':value['ip'],'image':value['image'],'database_checks':databases,
            'files':len(value['entries']),'recovery_receipt':str(receipt),
            'activation_allowed':False}
    if online:
        result.update(capture_mode='online_sqlite',cross_database_atomic=False)
    return result


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='action',required=True)
    create_cmd=sub.add_parser('create')
    create_cmd.add_argument('--output',required=True,type=Path)
    create_cmd.add_argument('--recipient',required=True)
    create_cmd.add_argument('--confirm-ip',required=True)
    verify=sub.add_parser('stage')
    verify.add_argument('--archive',required=True,type=Path)
    verify.add_argument('--identity',required=True,type=Path)
    verify.add_argument('--destination',required=True,type=Path)
    verify.add_argument('--confirm-ip',required=True)
    verify.add_argument('--sha256',required=True,help='Ciphertext digest from a separate trusted backup catalog')
    args=parser.parse_args(argv)
    try:
        require(os.geteuid()==0,'RootRequired')
        os.umask(0o077)
        out=(create(args.output,args.recipient,args.confirm_ip) if args.action=='create'
             else stage(args.archive,args.identity,args.destination,args.confirm_ip,args.sha256))
        print(json.dumps(out,sort_keys=True))
        return 0
    except (BackupFailure,boot.DeployError,https.HTTPSFailure) as exc:
        print(json.dumps({'status':'blocked','error':str(exc)}))
        return 1
    except (OSError,ValueError,KeyError,TypeError,tarfile.TarError,sqlite3.Error,subprocess.SubprocessError):
        print(json.dumps({'status':'blocked','error':'BackupOperationFailed'}))
        return 1


if __name__=='__main__':
    raise SystemExit(main())
