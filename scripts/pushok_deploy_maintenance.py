#!/usr/bin/env python3
"""Cold update of a drained, stopped, Deploy-owned WGDashboard node.

Operator must disable new assignments, drain every peer, fence external
access and stop WGDashboard/Caddy first. Requires an exact verified offline
snapshot and separate candidate rehearsal. Keeps original data and container;
no automatic admission, Caddy restart, or deletion of rollback material.
"""
import argparse
import configparser
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import time

import pushok_deploy as boot
import pushok_deploy_backup as backup
import pushok_deploy_https as https
import pushok_deploy_upgrade_check as rehearsal
import pushok_deploy_controller as ctrl

WORK=Path('/var/lib/pushok-deploy-maintenance')
HISTORY=Path('/var/lib/pushok-deploy-maintenance-history')
OP_LABEL='io.pushok.deploy.maintenance'
PHASES=('prepared','switching','candidate_ready','rolling_back','rolled_back',
        'finalizing','committed','needs_review','archiving','archived')


class MaintenanceFailure(Exception):
    pass


def require(ok,code):
    if not ok:
        raise MaintenanceFailure(code)


def no_peers(root):
    # This operation is not a migration of active or restricted subscriptions.
    conf=root/'wireguard'/'wg0.conf'
    require(not any(p.name!='wg0.conf' for p in (root/'wireguard').iterdir())
            and not any((root/'amnezia').iterdir()),'OnlySingleWireGuardInterfaceSupported')
    require(not re.search(r'(?im)^\s*\[\s*peer\s*\]',conf.read_text()),
            'WireGuardPeersMustBeDrained')
    parser=configparser.ConfigParser(interpolation=None)
    parser.read(conf)
    require(set(parser.sections())=={'Interface'},'UnexpectedWireGuardConfiguration')


def identity(state):
    return {'ip':state['ip'],'image':state['image'],'owner':state['owner']}


def read_json(path):
    boot.private_file(path)
    require(0<path.stat().st_size<=65536,'InvalidMaintenanceRecord')
    value=json.loads(path.read_text())
    require(isinstance(value,dict),'InvalidMaintenanceRecord')
    return value


def replace_json(path,value):
    temp=path.with_name('.'+path.name+'-'+secrets.token_hex(8))
    boot.write_new(temp,json.dumps(value,sort_keys=True)+'\n')
    os.replace(temp,path)
    boot.sync_directory(path.parent)


def save(record,phase):
    require(phase in PHASES,'InvalidMaintenancePhase')
    record={**record,'phase':phase,'updated':int(time.time())}
    replace_json(WORK/'operation.json',record)
    return record


def load():
    backup.protected_dir(WORK)
    record=read_json(WORK/'operation.json')
    require(record.get('phase') in PHASES and re.fullmatch(r'[0-9a-f]{24}',record.get('id',''))
            and re.fullmatch(r'[0-9a-f]{64}',record.get('old_id',''))
            and re.fullmatch(r'[0-9a-f]{64}',record.get('original_digest',''))
            and re.fullmatch(r'[0-9a-f]{64}',record.get('candidate_digest','')),
            'InvalidMaintenanceRecord')
    old=record['old']
    boot.target(old['ip'],old['image'])
    require(re.fullmatch(r'[0-9a-f]{32}',old['owner']),'InvalidMaintenanceOwner')
    rehearsal.candidate(record['image'],old['image'])
    boot.check_host(old)
    return record


def public(record):
    return {'status':record['phase'],'operation_id':record['id'],
            'ip':record['old']['ip'],'previous_image':record['old']['image'],
            'candidate_image':record['image'],'allocation_allowed':False,
            'caddy_restarted':False,'original_retained':True,
            'requires_fresh_external_acceptance':True}


def names():
    return set(boot.command(['docker','ps','-a','--format','{{.Names}}'],capture=True).splitlines())


def inspect(name):
    rows=json.loads(boot.command(['docker','inspect',name],capture=True))
    require(isinstance(rows,list) and len(rows)==1,'MaintenanceContainerMissing')
    return rows[0]


def old_name(record):
    return boot.NAME+'-rollback-'+record['id']


def failed_name(record):
    return boot.NAME+'-failed-'+record['id']


def old_container(record,name):
    info=inspect(name)
    require(info['Id']==record['old_id'] and
            info['Config']['Labels'].get(boot.LABEL)==record['old']['owner']
            and info['Config']['Image']==record['old']['image']
            and info['State']['Running'] is False,
            'OriginalContainerIdentityChanged')
    return info


def new_container(record,name):
    info=inspect(name)
    require(info['Config']['Labels'].get(boot.LABEL)==record['old']['owner']
            and info['Config']['Labels'].get(OP_LABEL)==record['id']
            and info['Config']['Image']==record['image'],'CandidateContainerIdentityChanged')
    return info


def caddy_stopped(record):
    expected=record.get('caddy_id')
    if expected is None:
        require(https.NAME not in names(),'UnexpectedHTTPSContainer')
        return
    info=inspect(https.NAME)
    require(info['Id']==expected and info['Config']['Labels'].get(https.LABEL)==record['old']['owner']
            and info['State']['Running'] is False,'KeepHTTPSStoppedDuringMaintenance')


def inventory_hash(root):
    return backup.inventory_digest(backup.inventory(root))


def source_matches(state,snapshot,report_path,candidate_image):
    recovered,entries,receipt=rehearsal.protected_snapshot(snapshot,state['ip'])
    require(identity(recovered)==identity(state),'OfflineSnapshotIdentityMismatch')
    digest=inventory_hash(boot.ROOT)
    require(digest==receipt['inventory_sha256'],'OfflineSnapshotNoLongerMatchesNode')
    report=read_json(ctrl.safe_file(report_path,size_limit=65536))
    require(report.get('status')=='candidate_rehearsal_passed'
            and report.get('ip')==state['ip']
            and report.get('previous_image')==state['image']
            and report.get('candidate_image')==candidate_image
            and report.get('source_ciphertext_sha256')==receipt['ciphertext_sha256']
            and report.get('source_inventory_sha256')==digest
            and report.get('production_changed') is False
            and report.get('upgrade_applied') is False,
            'MatchingCandidateRehearsalRequired')
    return digest


def confirmed(ip,image,confirm_ip,confirm_image,drained):
    require(ip==confirm_ip and image==confirm_image and drained,
            'ExplicitDrainedTargetAndImageConfirmationRequired')


def prepare(snapshot,report_path,image,confirm_ip,confirm_image,drained):
    require(not os.path.lexists(WORK),'ExistingMaintenanceOperation')
    state=backup.inspect_owned_stopped()
    rehearsal.candidate(image,state['image'])
    confirmed(state['ip'],image,confirm_ip,confirm_image,drained)
    no_peers(boot.ROOT)
    digest=source_matches(state,snapshot,report_path,image)
    old=boot.container_info(state)
    caddy_id=inspect(https.NAME)['Id'] if os.path.lexists(https.root()) else None
    size=sum(m.get('size',0) for m in backup.inventory(boot.ROOT).values())
    require(shutil.disk_usage(WORK.parent).free>=size+512*1024**2,'InsufficientMaintenanceDisk')
    # Pull while the prior container and files remain intact.
    boot.command(['docker','pull',image],timeout=600)
    require(backup.inspect_owned_stopped()==state and inventory_hash(boot.ROOT)==digest,
            'SourceChangedDuringPreparation')
    WORK.mkdir(mode=0o700)
    require(WORK.stat().st_dev==boot.ROOT.stat().st_dev,'SameFilesystemRequired')
    candidate=WORK/'candidate'
    shutil.copytree(boot.ROOT,candidate,symlinks=False)
    require(inventory_hash(candidate)==digest,'MaintenanceCopyChanged')
    replace_json(candidate/'state.json',{**state,'image':image})
    if caddy_id:
        path=candidate/'https'/'state.json'
        publication=read_json(path)
        require(publication['spec']['image']==state['image'],'HTTPSStateMismatch')
        publication['spec']['image']=image
        replace_json(path,publication)
    record={'id':secrets.token_hex(12),'old':identity(state),'image':image,
            'old_id':old['Id'],'caddy_id':caddy_id,'original_digest':digest,
            'candidate_digest':inventory_hash(candidate)}
    return public(save(record,'prepared'))


def run_args(state,record):
    argv=boot.run_args(state)
    index=argv.index('--restart')
    argv[index+1]='no'
    return argv[:-1]+['--label',OP_LABEL+'='+record['id'],argv[-1]]


PEER_CHECK = """
import http.client,json,sys
key=sys.stdin.readline().strip()
conn=http.client.HTTPConnection('127.0.0.1',10086,timeout=5)
try:
    conn.request('GET','/api/getWireguardConfigurationInfo?configurationName=wg0',
                 headers={'wg-dashboard-apikey':key})
    reply=conn.getresponse()
    data=reply.read(524289)
    if reply.status!=200 or len(data)>524288:raise SystemExit(2)
    result=json.loads(data)
    if result.get('status') is not True:raise SystemExit(3)
    body=result.get('data')
    if not isinstance(body,dict):raise SystemExit(4)
    if body.get('configurationPeers')!=[] or body.get('configurationRestrictedPeers')!=[]:
        raise SystemExit(5)
    print('ok')
finally:conn.close()
"""


def panel_empty(key):
    result=subprocess.run(['docker','--host','unix:///var/run/docker.sock','exec','-i',
                           boot.NAME,'python3','-c',PEER_CHECK],input=(key+'\n').encode(),
                          stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20,
                          env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C'})
    return result.returncode==0 and result.stdout==b'ok\n'


def check_candidate(record):
    state=boot.read_state()
    require(identity(state)=={**record['old'],'image':record['image']},
            'CandidateStateMismatch')
    caddy_stopped(record)
    new_container(record,boot.NAME)
    previous=old_container(record,old_name(record))
    require(previous['HostConfig']['RestartPolicy']['Name']=='no','OriginalRestartNotFenced')
    boot.wait_ready(state)
    require(boot.command(['docker','exec',boot.NAME,'wg','show','wg0','public-key'],capture=True)
            ==rehearsal.server_identity(WORK/'original'),'CandidateChangedServerIdentity')
    require(not boot.command(['docker','exec',boot.NAME,'wg','show','wg0','peers'],capture=True),
            'CandidateHasPeers')
    no_peers(boot.ROOT)
    keyfile=boot.ROOT/'shop-api-token'
    boot.private_file(keyfile)
    key=keyfile.read_text().removesuffix('\n')
    require(re.fullmatch(r'[A-Za-z0-9_-]{43}',key) and rehearsal.api_check(boot.NAME,key),
            'CandidateAPIKeyNotConfirmed')
    require(panel_empty(key),'CandidatePanelHasPeersOrUnsupportedSchema')
    require(inventory_hash(WORK/'original')==record['original_digest'],'OriginalSnapshotChanged')


def rollback(record):
    require(record['phase'] in ('switching','candidate_ready','rolling_back','needs_review'),
            'MaintenanceRollbackNotAllowed')
    caddy_stopped(record)
    record=save(record,'rolling_back')
    current=names()
    old=old_name(record)
    failed=failed_name(record)
    if failed in current:
        require(new_container(record,failed)['State']['Running'] is False,
                'FailedCandidateMustRemainStopped')
    if boot.NAME in current:
        info=inspect(boot.NAME)
        if info['Id']==record['old_id']:
            old_container(record,boot.NAME)
        else:
            info=new_container(record,boot.NAME)
            # Do not revert over new peers or a reopened dashboard.
            no_peers(boot.ROOT)
            if info['State']['Running']:
                require(not boot.command(['docker','exec',boot.NAME,'wg','show','wg0','peers'],
                                          capture=True),'CandidateHasPeers')
                boot.command(['docker','stop',boot.NAME],timeout=90)
            require(failed not in current,'FailedCandidateNameAlreadyExists')
            boot.command(['docker','rename',boot.NAME,failed])
    original=WORK/'original'
    if os.path.lexists(original):
        require(inventory_hash(original)==record['original_digest'],'OriginalSnapshotChanged')
        if os.path.lexists(boot.ROOT):
            state=boot.read_state()
            require(identity(state)=={**record['old'],'image':record['image']},
                    'CandidateStateMismatch')
            require(not os.path.lexists(WORK/'failed'),'FailedCandidateDirectoryExists')
            os.rename(boot.ROOT,WORK/'failed')
            boot.sync_directory(WORK.parent)
            boot.sync_directory(WORK)
        os.rename(original,boot.ROOT)
        boot.sync_directory(WORK.parent)
        boot.sync_directory(WORK)
    require(inventory_hash(boot.ROOT)==record['original_digest'],'OriginalSnapshotChanged')
    current=names()
    if old in current:
        old_container(record,old)
        require(boot.NAME not in current,'OriginalContainerNameOccupied')
        boot.command(['docker','rename',old,boot.NAME])
    prior=old_container(record,boot.NAME)
    if prior['HostConfig']['RestartPolicy']['Name']!='no':
        boot.command(['docker','update','--restart=no',boot.NAME])
    require(old_container(record,boot.NAME)['HostConfig']['RestartPolicy']['Name']=='no',
            'OriginalRestartNotFenced')
    caddy_stopped(record)
    # Previous state was stopped. Preserve that state; operator must
    # explicitly re-open the old service after reviewing the failure.
    return public(save(record,'rolled_back'))


def apply(record):
    require(record['phase']=='prepared','PreparedMaintenanceRequired')
    state=backup.inspect_owned_stopped()
    require(identity(state)==record['old'] and inventory_hash(boot.ROOT)==record['original_digest']
            and inventory_hash(WORK/'candidate')==record['candidate_digest'],
            'MaintenanceInputsChanged')
    old_container(record,boot.NAME)
    caddy_stopped(record)
    no_peers(boot.ROOT)
    record=save(record,'switching')
    try:
        boot.command(['docker','update','--restart=no',boot.NAME])
        boot.command(['docker','rename',boot.NAME,old_name(record)])
        os.rename(boot.ROOT,WORK/'original')
        boot.sync_directory(WORK.parent)
        boot.sync_directory(WORK)
        os.rename(WORK/'candidate',boot.ROOT)
        boot.sync_directory(WORK.parent)
        boot.sync_directory(WORK)
        boot.command(run_args(boot.read_state(),record),timeout=120)
        check_candidate(record)
        return public(save(record,'candidate_ready'))
    except Exception:
        # Only deterministic, fenced pre-activation rollback is automatic.
        # If any ownership or peer check fails, keep both copies and block.
        try:
            return rollback(record)
        except Exception:
            return public(save(record,'needs_review'))


def finalize(record):
    require(record['phase'] in ('candidate_ready','finalizing'),'CandidateNotAccepted')
    check_candidate(record)
    # Irreversible admission is outside this CLI. Persist commit intent first;
    # after this point a rollback can lose new data and is deliberately refused.
    record=save(record,'finalizing')
    boot.command(['docker','update','--restart=unless-stopped',boot.NAME])
    require(new_container(record,boot.NAME)['HostConfig']['RestartPolicy']['Name']=='unless-stopped',
            'CandidateRestartPolicyNotConfirmed')
    return public(save(record,'committed'))


def archive(record):
    """Retain all data, remove only the explicitly retired stopped container."""
    phase=record.get('archive_from') if record['phase'] in ('archiving','archived') else record['phase']
    require(phase in ('committed','rolled_back'),'CompletedMaintenanceRequired')
    current=inspect(boot.NAME)
    state=boot.read_state()
    if phase=='committed':
        new_container(record,boot.NAME)
        require(identity(state)=={**record['old'],'image':record['image']},
                'CandidateStateMismatch')
        retired=old_name(record)
        require(inventory_hash(WORK/'original')==record['original_digest'],
                'OriginalSnapshotChanged')
    else:
        require(current['Id']==record['old_id'] and identity(state)==record['old']
                and current['Config']['Image']==record['old']['image']
                and current['Config']['Labels'].get(boot.LABEL)==record['old']['owner'],
                'OriginalContainerIdentityChanged')
        retired=failed_name(record)
    if not os.path.lexists(HISTORY):
        HISTORY.mkdir(mode=0o700)
    backup.protected_dir(HISTORY)
    require(HISTORY.stat().st_dev==WORK.stat().st_dev,'SameFilesystemRequired')
    dest=HISTORY/record['id']
    require(not os.path.lexists(dest),'MaintenanceHistoryAlreadyExists')
    record=save({**record,'archive_from':phase},'archiving')
    if retired in names():
        item=old_container(record,retired) if phase=='committed' else new_container(record,retired)
        require(item['State']['Running'] is False
                and item['HostConfig']['RestartPolicy']['Name']=='no','RetiredContainerMustRemainStopped')
        # No force, no volumes and no pruning. Never remove the live container.
        require(item['Id']!=current['Id'],'RetiredContainerIdentityChanged')
        boot.command(['docker','rm',item['Id']],timeout=60)
    require(retired not in names(),'RetiredContainerRemovalNotConfirmed')
    record=save(record,'archived')
    os.rename(WORK,dest)
    boot.sync_directory(HISTORY)
    boot.sync_directory(WORK.parent)
    return public(record)|{'history':str(dest),'data_deleted':False}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='action',required=True)
    for action in ('prepare','apply','rollback','finalize','archive'):
        c=sub.add_parser(action)
        c.add_argument('--confirm-ip',required=True)
        c.add_argument('--confirm-image',required=True)
        c.add_argument('--confirm-drained',action='store_true')
        if action=='archive':
            c.add_argument('--confirm-archive',action='store_true')
        if action=='prepare':
            c.add_argument('--snapshot',type=Path,required=True)
            c.add_argument('--rehearsal-report',type=Path,required=True)
            c.add_argument('--candidate-image',required=True)
    sub.add_parser('status')
    a=p.parse_args(argv)
    try:
        require(os.geteuid()==0,'RootRequired')
        os.umask(0o077)
        with https.exclusive():
            if a.action=='prepare':
                out=prepare(a.snapshot,a.rehearsal_report,a.candidate_image,
                            a.confirm_ip,a.confirm_image,a.confirm_drained)
            else:
                record=load()
                if a.action=='status':
                    out=public(record)
                else:
                    if a.action=='archive':
                        require(a.confirm_archive and a.confirm_ip==record['old']['ip']
                                and a.confirm_image==record['image'],'ExplicitArchiveConfirmationRequired')
                        out=archive(record)
                    else:
                        confirmed(record['old']['ip'],record['image'],a.confirm_ip,
                                  a.confirm_image,a.confirm_drained)
                        out={'apply':apply,'rollback':rollback,'finalize':finalize}[a.action](record)
        print(json.dumps(out,sort_keys=True))
        return 3 if out['status'] in ('needs_review','rolled_back','switching','rolling_back','finalizing','archiving') else 0
    except (MaintenanceFailure,boot.DeployError,backup.BackupFailure,https.HTTPSFailure,
            rehearsal.RehearsalFailure,ctrl.ControllerError) as e:
        print(json.dumps({'status':'blocked','error':str(e),'allocation_allowed':False}))
        return 1
    except (OSError,ValueError,TypeError,KeyError,configparser.Error,subprocess.SubprocessError):
        print(json.dumps({'status':'blocked','error':'MaintenanceNeedsReview','allocation_allowed':False}))
        return 1


if __name__=='__main__':
    raise SystemExit(main())
