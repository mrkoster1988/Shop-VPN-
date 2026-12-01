"""Cold replacement contract with real local directory moves and fake Docker."""
import hashlib
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
try:
    import pushok_deploy_maintenance as maintenance
finally:
    sys.path.pop(0)

OLD='ghcr.io/wgdashboard/wgdashboard@sha256:'+'a'*64
NEW='ghcr.io/wgdashboard/wgdashboard@sha256:'+'b'*64
IP='8.8.4.4'
STATE={'ip':IP,'image':OLD,'owner':'c'*32,'state':'local_ready'}
OLD_ID='d'*64
NEW_ID='e'*64
OP='f'*24


@pytest.fixture
def system(tmp_path,monkeypatch):
    root=tmp_path/'node'
    work=tmp_path/'maintenance'
    monkeypatch.setattr(maintenance.boot,'ROOT',root)
    monkeypatch.setattr(maintenance,'WORK',work)
    monkeypatch.setattr(maintenance,'HISTORY',tmp_path/'history')
    monkeypatch.setattr(maintenance.backup,'protected_dir',lambda path:Path(path))
    monkeypatch.setattr(maintenance.boot,'private_file',lambda _:None)
    def populate(path,state):
        path.mkdir(mode=0o700)
        for folder in ('wireguard','amnezia','data'):
            (path/folder).mkdir(mode=0o700)
        (path/'state.json').write_text(json.dumps(state))
        (path/'wireguard/wg0.conf').write_text('[Interface]\nPrivateKey = synthetic\n')
        (path/'dashboard.env').write_text('password=fixture\n')
        (path/'data/fixture.db').write_bytes(b'synthetic sqlite')
    populate(root,STATE)
    work.mkdir(mode=0o700)
    populate(work/'candidate',{**STATE,'image':NEW})
    def digest(path):
        result={}
        for p in path.rglob('*'):
            name=p.relative_to(path).as_posix()
            result[name]={'type':'directory'} if p.is_dir() else {
                'type':'file','size':p.stat().st_size,
                'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}
        return maintenance.backup.inventory_digest(result)
    monkeypatch.setattr(maintenance,'inventory_hash',digest)
    monkeypatch.setattr(maintenance.boot,'read_state',lambda:json.loads((root/'state.json').read_text()))
    monkeypatch.setattr(maintenance.backup,'inspect_owned_stopped',lambda:STATE.copy())
    record={'id':OP,'old':maintenance.identity(STATE),'image':NEW,'old_id':OLD_ID,
            'caddy_id':None,'original_digest':digest(root),
            'candidate_digest':digest(work/'candidate'),'phase':'prepared'}
    maintenance.save(record,'prepared')
    container={
        'Id':OLD_ID,'Config':{'Labels':{maintenance.boot.LABEL:STATE['owner']},'Image':OLD},
        'State':{'Running':False},'HostConfig':{'RestartPolicy':{'Name':'unless-stopped'}}}
    boxes={maintenance.boot.NAME:container}
    actions=[]
    monkeypatch.setattr(maintenance,'names',lambda:set(boxes))
    monkeypatch.setattr(maintenance,'inspect',lambda name:boxes[name])
    def command(argv,**kwargs):
        actions.append(argv[:])
        if argv[0]!='docker':pytest.fail('unexpected local command')
        if argv[1]=='update':
            boxes[argv[-1]]['HostConfig']['RestartPolicy']['Name']=argv[2].split('=')[1]
        elif argv[1]=='rename':
            assert argv[2] in boxes and argv[3] not in boxes
            boxes[argv[3]]=boxes.pop(argv[2])
        elif argv[1]=='run':
            boxes[maintenance.boot.NAME]={
                'Id':NEW_ID,'Config':{'Labels':{maintenance.boot.LABEL:STATE['owner'],
                    maintenance.OP_LABEL:OP},'Image':NEW},'State':{'Running':True},
                'HostConfig':{'RestartPolicy':{'Name':'no'}}}
        elif argv[1]=='exec':
            return ''
        elif argv[1]=='stop':
            boxes[argv[2]]['State']['Running']=False
        elif argv[1]=='rm':
            matches=[name for name,item in boxes.items() if item['Id']==argv[2]]
            assert len(matches)==1 and not boxes[matches[0]]['State']['Running']
            del boxes[matches[0]]
        else:pytest.fail('unexpected Docker operation '+str(argv[:2]))
    monkeypatch.setattr(maintenance.boot,'command',command)
    monkeypatch.setattr(maintenance,'check_candidate',lambda _:None)
    return root,work,record,boxes,actions,digest


def test_success_keeps_original_and_requires_explicit_finalize(system):
    root,work,record,boxes,actions,digest=system
    out=maintenance.apply(record)
    assert out['status']=='candidate_ready' and out['allocation_allowed'] is False
    assert digest(work/'original')==record['original_digest']
    assert json.loads((root/'state.json').read_text())['image']==NEW
    assert boxes[maintenance.old_name(record)]['State']['Running'] is False
    assert boxes[maintenance.boot.NAME]['HostConfig']['RestartPolicy']['Name']=='no'
    latest=maintenance.read_json(work/'operation.json')
    assert maintenance.finalize(latest)['status']=='committed'
    assert boxes[maintenance.boot.NAME]['HostConfig']['RestartPolicy']['Name']=='unless-stopped'
    with pytest.raises(maintenance.MaintenanceFailure,match='MaintenanceRollbackNotAllowed'):
        maintenance.rollback(maintenance.read_json(work/'operation.json'))
    assert all(x[1]!='rm' for x in actions)


def test_failed_candidate_returns_original_stopped_and_keeps_failed_data(system,monkeypatch):
    root,work,record,boxes,actions,digest=system
    def fail(_):raise maintenance.MaintenanceFailure('CandidateAPIKeyNotConfirmed')
    monkeypatch.setattr(maintenance,'check_candidate',fail)
    out=maintenance.apply(record)
    assert out['status']=='rolled_back'
    assert digest(root)==record['original_digest']
    assert boxes[maintenance.boot.NAME]['Id']==OLD_ID
    assert boxes[maintenance.boot.NAME]['State']['Running'] is False
    assert boxes[maintenance.failed_name(record)]['State']['Running'] is False
    assert (work/'failed'/'state.json').exists()
    assert all(x[1]!='rm' for x in actions)


def test_recovery_after_interruption_before_candidate_move(system):
    root,work,record,boxes,actions,digest=system
    maintenance.boot.command(['docker','update','--restart=no',maintenance.boot.NAME])
    maintenance.boot.command(['docker','rename',maintenance.boot.NAME,maintenance.old_name(record)])
    root.rename(work/'original')
    interrupted=maintenance.save(record,'switching')
    assert maintenance.rollback(interrupted)['status']=='rolled_back'
    assert digest(root)==record['original_digest']
    assert boxes[maintenance.boot.NAME]['Id']==OLD_ID


def test_peer_configuration_blocks_replacement_before_any_mutation(system):
    root,work,record,boxes,actions,digest=system
    (root/'wireguard/wg0.conf').write_text('[Interface]\nPrivateKey=fixture\n[Peer]\nPublicKey=fixture\n')
    record['original_digest']=digest(root)
    with pytest.raises(maintenance.MaintenanceFailure,match='WireGuardPeersMustBeDrained'):
        maintenance.apply(record)
    assert not actions


def test_unexpected_https_is_not_stopped_by_maintenance(system):
    root,work,record,boxes,actions,digest=system
    boxes[maintenance.https.NAME]={'State':{'Running':True}}
    with pytest.raises(maintenance.MaintenanceFailure,match='UnexpectedHTTPSContainer'):
        maintenance.apply(record)
    assert not actions


def test_ambiguous_failed_candidate_with_peers_is_not_rolled_back(system,monkeypatch):
    root,work,record,boxes,actions,digest=system
    def fail(_):
        (root/'wireguard/wg0.conf').write_text('[Interface]\nPrivateKey=fixture\n[Peer]\nPublicKey=fixture\n')
        raise maintenance.MaintenanceFailure('CandidateHasPeers')
    monkeypatch.setattr(maintenance,'check_candidate',fail)
    assert maintenance.apply(record)['status']=='needs_review'
    assert digest(work/'original')==record['original_digest']
    assert boxes[maintenance.old_name(record)]['State']['Running'] is False
    assert not any(x[1]=='rm' for x in actions)


def test_explicit_target_and_drained_confirmation():
    for ip,image,drained in [('1.1.1.1',NEW,True),(IP,OLD,True),(IP,NEW,False)]:
        with pytest.raises(maintenance.MaintenanceFailure):
            maintenance.confirmed(IP,NEW,ip,image,drained)


def test_archive_retires_only_old_stopped_container_and_keeps_all_data(system):
    root,work,record,boxes,actions,digest=system
    assert maintenance.apply(record)['status']=='candidate_ready'
    assert maintenance.finalize(maintenance.read_json(work/'operation.json'))['status']=='committed'
    result=maintenance.archive(maintenance.read_json(work/'operation.json'))
    assert result['status']=='archived' and result['data_deleted'] is False
    assert not work.exists()
    history=Path(result['history'])
    assert digest(history/'original')==record['original_digest']
    assert json.loads((root/'state.json').read_text())['image']==NEW
    assert boxes[maintenance.boot.NAME]['State']['Running'] is True
    assert maintenance.old_name(record) not in boxes
    assert [x for x in actions if x[1]=='rm']==[['docker','rm',OLD_ID]]


def test_archival_of_rolled_back_candidate_does_not_remove_original(system,monkeypatch):
    root,work,record,boxes,actions,digest=system
    def fail(_):raise maintenance.MaintenanceFailure('CandidateAPIKeyNotConfirmed')
    monkeypatch.setattr(maintenance,'check_candidate',fail)
    assert maintenance.apply(record)['status']=='rolled_back'
    result=maintenance.archive(maintenance.read_json(work/'operation.json'))
    assert result['status']=='archived'
    assert digest(root)==record['original_digest']
    assert boxes[maintenance.boot.NAME]['Id']==OLD_ID
    assert (Path(result['history'])/'failed'/'state.json').exists()
    assert [x for x in actions if x[1]=='rm']==[['docker','rm',NEW_ID]]
