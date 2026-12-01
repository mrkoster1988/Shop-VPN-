#!/usr/bin/env python3
"""Disposable WGDashboard upgrade rehearsal using a verified recovery snapshot.

Does not update the running node or publish a port. A candidate image can
mutate only a private copy of the recovered state on a dedicated test host.
No credentials or unfiltered panel responses are printed.
"""
import argparse
import configparser
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import time

import pushok_deploy as boot
import pushok_deploy_backup as backup

LABEL='io.pushok.deploy.rehearsal'
API_CHECK = """
import http.client,json,sys
key=sys.stdin.readline().strip()
def request(path,header):
    conn=http.client.HTTPConnection('127.0.0.1',10086,timeout=5)
    try:
        conn.request('GET',path,headers=header)
        reply=conn.getresponse()
        return reply.status,reply.read(524289)
    finally: conn.close()
status,_=request('/api/handshake',{})
if status!=401: raise SystemExit(2)
status,body=request('/api/getWireguardConfigurations',{'wg-dashboard-apikey':key})
if status!=200 or len(body)>524288: raise SystemExit(3)
data=json.loads(body)
rows=data.get('data')
if data.get('status') is not True or not isinstance(rows,list): raise SystemExit(4)
rows=[x for x in rows if isinstance(x,dict) and x.get('Name')=='wg0']
if len(rows)!=1 or rows[0].get('Protocol')!='wg' or rows[0].get('Status') is not True:
    raise SystemExit(5)
print('ok')
"""


class RehearsalFailure(Exception):
    pass


def require(ok,code):
    if not ok:
        raise RehearsalFailure(code)


def candidate(value,current):
    require(isinstance(value,str) and re.fullmatch(boot.IMAGE,value),
            'PinnedOfficialImageRequired')
    require(value!=current,'CandidateMustDifferFromCurrentImage')
    return value


def inspect_owned(kind,name,owner):
    rows=json.loads(boot.command(['docker',kind,'inspect',name],capture=True))
    require(isinstance(rows,list) and len(rows)==1,'RehearsalObjectMissing')
    item=rows[0]
    labels=(item.get('Config') or {}).get('Labels') if kind=='container' else item.get('Labels')
    require(isinstance(labels,dict) and labels.get(LABEL)==owner,'RehearsalOwnershipMismatch')
    return item


def docker_args(name,network,owner,root,image):
    args=['docker','run','-d','--pull=never','--name',name,'--label',LABEL+'='+owner,
          '--network',network,'--restart','no','--cap-add','NET_ADMIN',
          '--security-opt=no-new-privileges:true','--sysctl','net.ipv4.ip_forward=1',
          '--env-file',str(root/'dashboard.env')]
    for local,remote in (('wireguard','/etc/wireguard'),('amnezia','/etc/amnezia/amneziawg'),
                         ('data','/data')):
        args+=['--mount','type=bind,source='+str(root/local)+',target='+remote]
    return args+[image]


def protected_snapshot(root,expected_ip):
    root=backup.protected_dir(root)
    require(root!=boot.ROOT and boot.ROOT not in root.parents,'RecoveryCopyRequired')
    entries=backup.inventory(root)
    receipt=backup.verified_receipt(root,entries,expected_ip,offline_only=True)
    state=json.loads((root/'state.json').read_text())
    require(state.get('state')=='local_ready' and state.get('ip')==expected_ip,
            'SnapshotIdentityMismatch')
    boot.target(state['ip'],state['image'])
    require(re.fullmatch(r'[0-9a-f]{32}',state.get('owner','')),'SnapshotIdentityMismatch')
    token=root/'shop-api-token'
    boot.private_file(token)
    require(re.fullmatch(r'[A-Za-z0-9_-]{43}',token.read_text().removesuffix('\n')),
            'SnapshotAPICredentialMissing')
    return state,entries,receipt


def server_identity(root):
    parser=configparser.ConfigParser(interpolation=None)
    parser.read(root/'wireguard'/'wg0.conf')
    key=parser.get('Interface','PrivateKey')
    require(re.fullmatch(r'[A-Za-z0-9+/]{43}=',key),'SnapshotWireGuardKeyInvalid')
    # Never pass a private key on a command line.
    result=subprocess.run(['wg','pubkey'],input=(key+'\n').encode(),stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,timeout=10,check=True,
                          env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
    value=result.stdout.decode().strip()
    require(re.fullmatch(r'[A-Za-z0-9+/]{43}=',value),'SnapshotWireGuardKeyInvalid')
    return value


def api_check(name,key):
    result=subprocess.run(['docker','--host','unix:///var/run/docker.sock','exec','-i',
                           name,'python3','-c',API_CHECK],
                          input=(key+'\n').encode(),stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,timeout=20,
                          env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','HOME':'/root'})
    return result.returncode==0 and result.stdout==b'ok\n'


def wait_candidate(name,owner,public,key,image):
    deadline=time.monotonic()+180
    while time.monotonic()<deadline:
        item=inspect_owned('container',name,owner)
        require(item['Config']['Image']==image and not item['HostConfig']['Privileged']
                and not item['HostConfig'].get('PortBindings')
                and item['HostConfig']['NetworkMode']!='host','UnsafeRehearsalContainer')
        if item['State']['Running']:
            try:
                actual=boot.command(['docker','exec',name,'wg','show','wg0','public-key'],capture=True)
                if actual==public and api_check(name,key):
                    return
            except (boot.DeployError,OSError,subprocess.SubprocessError):
                pass
        time.sleep(3)
    raise RehearsalFailure('CandidateReadinessNotConfirmed')


def rehearse(snapshot,image,confirm_ip,disposable):
    require(disposable and os.geteuid()==0,'ExplicitDisposableRootHostRequired')
    require(not os.path.lexists(boot.ROOT),'ProductionDeploymentPresent')
    require(not boot.command(['docker','ps','-aq'],capture=True),'DisposableDockerHostRequired')
    state,entries,receipt=protected_snapshot(snapshot,confirm_ip)
    candidate(image,state['image'])
    source_key=server_identity(snapshot)
    owner=secrets.token_hex(16)
    name='pushok-upgrade-test-'+owner[:12]
    network=name+'-net'
    # Pull only the explicitly approved immutable candidate on the test host.
    boot.command(['docker','pull',image],timeout=600)
    with tempfile.TemporaryDirectory(prefix='pushok-upgrade-test-',dir='/var/lib') as folder:
        root=Path(folder)/'copy'
        shutil.copytree(snapshot,root,symlinks=False)
        require(backup.inventory(root)==entries,'RecoveryCopyChanged')
        key=(root/'shop-api-token').read_text().removesuffix('\n')
        created_network=False
        started=False
        try:
            boot.command(['docker','network','create','--internal','--label',LABEL+'='+owner,network])
            created_network=True
            require(inspect_owned('network',network,owner)['Internal'] is True,
                    'InternalNetworkRequired')
            # No host ports, socket mount, host network or public DNS.
            boot.command(docker_args(name,network,owner,root,image),timeout=120)
            started=True
            wait_candidate(name,owner,source_key,key,image)
            boot.command(['docker','stop',name],timeout=90)
            require(server_identity(root)==source_key,'CandidateChangedServerIdentity')
            require(backup.inventory(snapshot)==entries,'OriginalSnapshotChanged')
            # Candidate is stopped; run read-only integrity checks on every DB.
            import sqlite3
            count=0
            for db in (root/'data').rglob('*.db'):
                require(db.is_file() and not db.is_symlink(),'InvalidCandidateDatabase')
                with sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=5) as conn:
                    require(conn.execute('PRAGMA quick_check').fetchall()==[('ok',)],
                            'CandidateDatabaseIntegrityFailure')
                count+=1
            require(count>0,'CandidateDatabaseMissing')
            return {'status':'candidate_rehearsal_passed','previous_image':state['image'],
                    'candidate_image':image,'ip':confirm_ip,'database_checks':count,
                    'source_ciphertext_sha256':receipt['ciphertext_sha256'],
                    'source_inventory_sha256':receipt['inventory_sha256'],
                    'production_changed':False,'upgrade_applied':False}
        finally:
            # Discover an ambiguously created candidate only by its unique
            # name and ownership label; never prune the host.
            names=boot.command(['docker','ps','-a','--format','{{.Names}}'],capture=True).splitlines()
            if name in names:
                inspect_owned('container',name,owner)
                boot.command(['docker','rm','-f',name],timeout=90)
            if created_network:
                inspect_owned('network',network,owner)
                boot.command(['docker','network','rm',network],timeout=30)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disposable',action='store_true')
    parser.add_argument('--snapshot',required=True,type=Path)
    parser.add_argument('--candidate-image',required=True)
    parser.add_argument('--confirm-ip',required=True)
    args=parser.parse_args(argv)
    try:
        out=rehearse(args.snapshot,args.candidate_image,args.confirm_ip,args.disposable)
        print(json.dumps(out,sort_keys=True))
        return 0
    except (RehearsalFailure,boot.DeployError,backup.BackupFailure) as exc:
        print(json.dumps({'status':'blocked','error':str(exc),'upgrade_applied':False}))
        return 1
    except Exception:
        print(json.dumps({'status':'blocked','error':'CandidateRehearsalFailed','upgrade_applied':False}))
        return 1


if __name__=='__main__':
    raise SystemExit(main())
