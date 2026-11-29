"""Deploy offer, explicit owner approval and service-reported progress."""
import uuid

import pytest

from app import config as c
from app.db import db, one
from app.main import app
from app.security import admin
from test_shop import client, admin_headers
from test_wg_fleet import command
from test_pushok_deploy_registration import deploy_service, secure, scoped, PAYLOAD, IP

OFFER = {'ip':IP,'name':PAYLOAD['name'],'location':PAYLOAD['location'],
         'capacity':PAYLOAD['capacity'],
         'image':'ghcr.io/wgdashboard/wgdashboard@sha256:'+'a'*64,
         'caddy_image':'docker.io/library/caddy@sha256:'+'b'*64,
         'fingerprint':'c'*64}


def offer(client, job, **patch):
    return scoped(client,'offer',job,payload={**OFFER,**patch})


def decision(client, job, action='deploy_approve', version=1, ip=IP, rid=None):
    return command(client,action,{'id':job,'version':version,'confirm_ip':ip},rid)


def poll(client, job, fingerprint=OFFER['fingerprint']):
    return scoped(client,'poll',job,payload={'fingerprint':fingerprint})


def report(client, job, version, stage, **patch):
    return scoped(client,'report',job,payload={
        'fingerprint':OFFER['fingerprint'],'version':version,'stage':stage,**patch})


def test_offer_approval_and_registration_gate(deploy_service):
    job=str(uuid.uuid4())
    first=offer(deploy_service,job)
    assert first.status_code==200,first.text
    row=first.json()['job']
    assert row['decision']=='pending' and row['stage'] is None and row['version']==1
    assert offer(deploy_service,job).json()==first.json()
    assert offer(deploy_service,job,capacity=101).status_code==409
    assert offer(deploy_service,str(uuid.uuid4())).status_code==409
    assert poll(deploy_service,job,'d'*64).status_code==409
    assert scoped(deploy_service,'register',job,payload=PAYLOAD).status_code==409
    assert scoped(deploy_service,'register',str(uuid.uuid4()),payload=PAYLOAD).status_code==409
    assert scoped(deploy_service,'register',str(uuid.uuid4()),payload={**PAYLOAD,'endpoint_ip':[]}).status_code==422
    assert report(deploy_service,job,1,'running').status_code==409
    assert decision(deploy_service,job,ip='1.1.1.1').status_code==409
    assert one('SELECT count(*) n FROM wg_fleet_nodes')['n']==0
    rid=str(uuid.uuid4())
    allowed=decision(deploy_service,job,rid=rid)
    assert allowed.status_code==200,allowed.text
    assert allowed.json()['job']['decision']=='approved'
    assert allowed.json()['job']['version']==2
    assert decision(deploy_service,job,rid=rid).json()==allowed.json()
    assert decision(deploy_service,job,'deploy_reject',version=2).status_code==409
    assert scoped(deploy_service,'register',job,payload={**PAYLOAD,'capacity':101}).status_code==409
    reg=scoped(deploy_service,'register',job,payload=PAYLOAD)
    assert reg.status_code==200,reg.text
    assert reg.json()['node']['state']=='disabled'
    assert one('SELECT accept_new FROM server_routing_nodes')['accept_new']==0
    assert poll(deploy_service,job).json()['job']['decision']=='approved'
    running=report(deploy_service,job,2,'running')
    assert running.status_code==200,running.text
    assert running.json()['job']['version']==3
    assert report(deploy_service,job,2,'dns_pending').status_code==409
    waiting=report(deploy_service,job,3,'dns_pending')
    assert waiting.status_code==200,waiting.text
    assert waiting.json()['job']['stage']=='dns_pending'
    assert decision(deploy_service,job,rid=rid).json()['job']['version']==4
    snapshot=deploy_service.get('/api/admin/wg-fleet',headers=admin_headers()).json()
    assert snapshot['deploy_jobs']==[waiting.json()['job']]
    assert one("SELECT count(*) n FROM wg_fleet_audit WHERE action='deploy_approve'")['n']==1


def test_reject_is_final_and_never_creates_node(deploy_service):
    job=str(uuid.uuid4())
    assert offer(deploy_service,job).status_code==200
    rejected=decision(deploy_service,job,'deploy_reject')
    assert rejected.status_code==200
    assert poll(deploy_service,job).json()['job']['decision']=='rejected'
    assert decision(deploy_service,job,version=2).status_code==409
    assert scoped(deploy_service,'register',job,payload=PAYLOAD).status_code==409
    assert report(deploy_service,job,2,'running').status_code==409
    assert one('SELECT count(*) n FROM wg_fleet_nodes')['n']==0


def test_only_owner_can_approve(deploy_service):
    job=str(uuid.uuid4())
    assert offer(deploy_service,job).status_code==200
    app.dependency_overrides[admin]=lambda:{'role':'admin','id':'employee'}
    try:
        assert decision(deploy_service,job).status_code==403
    finally:
        app.dependency_overrides.pop(admin,None)
    assert scoped(deploy_service,'deploy_approve',job,payload={'confirm_ip':IP}).status_code==422
    assert poll(deploy_service,job).json()['job']['decision']=='pending'


@pytest.mark.parametrize('patch',[{'ip':'127.0.0.1'},{'fingerprint':'bad'},
    {'image':'ghcr.io/wgdashboard/wgdashboard:latest'},{'ssh_key':'secret'},
    {'command':'arbitrary'}, {'name':' bad '},{'capacity':True}])
def test_offer_rejects_unsafe_or_secret_fields(deploy_service,patch):
    result=offer(deploy_service,str(uuid.uuid4()),**patch)
    assert result.status_code==422,result.text
    assert 'secret' not in result.text
    assert one('SELECT count(*) n FROM wg_deploy_jobs')['n']==0


def test_completion_is_only_controller_milestone_not_admission(deploy_service):
    job=str(uuid.uuid4())
    assert offer(deploy_service,job).status_code==200
    assert decision(deploy_service,job).status_code==200
    final='awaiting_independent_traffic_acceptance'
    assert report(deploy_service,job,2,final).status_code==409
    reg=scoped(deploy_service,'register',job,payload=PAYLOAD)
    assert reg.status_code==200,reg.text
    sid=reg.json()['node']['id']
    assert report(deploy_service,job,2,final).status_code==409
    with db() as conn:
        conn.execute("UPDATE servers SET health='ok' WHERE id=?",(sid,))
        conn.execute("UPDATE wg_fleet_nodes SET dns_state='ready' WHERE server_id=?",(sid,))
    completed=report(deploy_service,job,2,final)
    assert completed.status_code==200,completed.text
    assert report(deploy_service,job,3,'running').status_code==409
    assert report(deploy_service,job,3,final).json()==completed.json()
    assert one('SELECT state FROM servers WHERE id=?',(sid,))['state']=='disabled'
    assert one('SELECT accept_new FROM server_routing_nodes WHERE server_id=?',(sid,))['accept_new']==0
    assert command(deploy_service,'state',{'id':sid,'version':1,'state':'active'}).status_code==409


def test_owner_admission_requires_fresh_independent_evidence_and_exact_versions(deploy_service):
    import time
    from app import wg_fleet_health as health
    from test_wg_fleet import observation
    job=str(uuid.uuid4())
    assert offer(deploy_service,job).status_code==200
    assert decision(deploy_service,job).status_code==200
    reg=scoped(deploy_service,'register',job,payload=PAYLOAD)
    assert reg.status_code==200,reg.text
    sid=reg.json()['node']['id']
    now=int(time.time())
    with db() as conn:
        conn.execute("UPDATE servers SET health='ok',checked_at=? WHERE id=?",(now,sid))
        conn.execute("UPDATE wg_fleet_nodes SET dns_state='ready' WHERE server_id=?",(sid,))
        conn.execute("UPDATE wg_fleet_policy SET enabled=1")
    final=report(deploy_service,job,2,'awaiting_independent_traffic_acceptance')
    assert final.status_code==200,final.text
    payload={'id':job,'version':3,'confirm_ip':IP,'server_version':1,'routing_version':1}
    assert command(deploy_service,'deploy_admit',payload).status_code==409
    with db() as conn:
        health.register_probe(conn,sid,1,'probe-'+sid,1)
        evidence=observation(sid)
        health.ingest(conn,evidence,evidence['probe_id'])
    preview=deploy_service.get('/api/admin/wg-fleet',headers=admin_headers()).json()['deploy_jobs'][0]['admission']
    assert preview['ready'] is True,preview
    assert command(deploy_service,'deploy_admit',{**payload,'routing_version':2}).status_code==409
    app.dependency_overrides[admin]=lambda:{'role':'admin','id':'employee'}
    try:
        assert command(deploy_service,'deploy_admit',payload).status_code==403
    finally:
        app.dependency_overrides.pop(admin,None)
    assert scoped(deploy_service,'deploy_admit',job,payload=payload).status_code==422
    rid=str(uuid.uuid4())
    admitted=command(deploy_service,'deploy_admit',payload,rid)
    assert admitted.status_code==200,admitted.text
    assert admitted.json()['job']['stage']=='admitted'
    assert command(deploy_service,'deploy_admit',payload,rid).json()==admitted.json()
    assert one('SELECT state FROM servers WHERE id=?',(sid,))['state']=='active'
    assert one('SELECT accept_new FROM server_routing_nodes WHERE server_id=?',(sid,))['accept_new']==1
    assert report(deploy_service,job,4,'running').status_code==409
