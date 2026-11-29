"""Agent queue contract: no network, no real SSH, real durable SQLite state."""
import json
from pathlib import Path
import sqlite3
import sys
import uuid

import pytest

SCRIPTS=Path(__file__).resolve().parents[1]/'scripts'
sys.path.insert(0,str(SCRIPTS))
try:
    import pushok_deploy_agent as agent
finally:
    sys.path.remove(str(SCRIPTS))

ID=str(uuid.UUID(int=1))
IP='8.8.4.4'
JOB={'id':ID,'ip':IP,'state':'queued'}
OFFER={'ip':IP,'name':'Prepared node','location':'Test','capacity':10,
       'image':'ghcr.io/wgdashboard/wgdashboard@sha256:'+'a'*64,
       'caddy_image':'docker.io/library/caddy@sha256:'+'b'*64,
       'fingerprint':'c'*64}
CFG={'job_id':ID,'shop_url':'https://pushok.shop/shop'}
CONFIG={'name':OFFER['name']}
TOKEN='d'*64


@pytest.fixture
def system(tmp_path,monkeypatch):
    conn=sqlite3.connect(tmp_path/'controller.db')
    conn.row_factory=sqlite3.Row
    conn.execute('CREATE TABLE jobs(id TEXT PRIMARY KEY)')
    conn.execute('INSERT INTO jobs VALUES (?)',(ID,))
    conn.commit()
    agent.schema(conn)
    calls=[]
    row={**OFFER,'id':ID,'decision':'pending','stage':None,'version':1}
    state={'next':'dns_pending','lost_report':False,'crash':False}
    monkeypatch.setattr(agent,'bind',lambda *_:(JOB,CONFIG,{},OFFER,TOKEN))
    def remote(cfg,token,job,action,payload):
        assert cfg==CFG and token==TOKEN and job==JOB
        calls.append(action)
        if action=='offer':
            assert payload==OFFER
            assert agent.stored(conn,ID)['offer']==agent.canonical(OFFER)
        elif action=='poll':
            assert payload=={'fingerprint':OFFER['fingerprint']}
        elif action=='report':
            assert row['decision']=='approved'
            assert payload['fingerprint']==OFFER['fingerprint']
            assert payload['version']==row['version']
            if state['lost_report'] and payload['stage']!='running':
                raise agent.AgentError('lost response')
            row.update(stage=payload['stage'],version=row['version']+1)
        else:
            pytest.fail('unexpected operation')
        return {'job':dict(row)}
    monkeypatch.setattr(agent,'remote',remote)
    def advance(conn,job,ip,token,config,sources):
        calls.append('advance')
        assert row['decision']=='approved' and row['stage']=='running'
        assert job==ID and ip==IP and token==TOKEN and config==CONFIG and sources=={}
        if state['crash']:
            raise KeyboardInterrupt()
        return {'state':state['next']}
    monkeypatch.setattr(agent.cycle,'advance',advance)
    yield conn,calls,row,state
    conn.close()


def test_offer_and_poll_do_not_execute_without_approval(system):
    conn,calls,row,state=system
    assert agent.offer_job(conn,CFG)['decision']=='pending'
    assert agent.step(conn,CFG)['decision']=='pending'
    row.update(decision='rejected',version=2)
    assert agent.step(conn,CFG,resume=True)['decision']=='rejected'
    assert calls==['offer','poll','poll']
    assert TOKEN not in '\n'.join(conn.iterdump())


def test_approved_job_continues_wait_states_and_stops_at_final(system):
    conn,calls,row,state=system
    agent.offer_job(conn,CFG)
    row.update(decision='approved',version=2)
    assert agent.step(conn,CFG)['stage']=='dns_pending'
    state['next']='tls_pending'
    assert agent.step(conn,CFG)['stage']=='tls_pending'
    state['next']=agent.FINAL
    assert agent.step(conn,CFG)['stage']==agent.FINAL
    assert agent.step(conn,CFG,resume=True)['stage']==agent.FINAL
    assert calls.count('advance')==3


def test_review_needs_explicit_local_resume(system):
    conn,calls,row,state=system
    agent.offer_job(conn,CFG)
    row.update(decision='approved',version=2)
    state['next']='api_key_needs_review'
    assert agent.step(conn,CFG)['stage']=='api_key_needs_review'
    state['next']='dns_pending'
    assert agent.step(conn,CFG)['stage']=='api_key_needs_review'
    assert calls.count('advance')==1
    assert agent.step(conn,CFG,resume=True)['stage']=='dns_pending'
    assert calls.count('advance')==2


def test_lost_report_is_replayed_without_repeating_work(system):
    conn,calls,row,state=system
    agent.offer_job(conn,CFG)
    row.update(decision='approved',version=2)
    state['lost_report']=True
    with pytest.raises(agent.AgentError,match='lost response'):
        agent.step(conn,CFG)
    assert agent.stored(conn,ID)['pending_stage']=='dns_pending'
    assert row['stage']=='running'
    state['lost_report']=False
    assert agent.step(conn,CFG)['stage']=='dns_pending'
    assert agent.stored(conn,ID)['pending_stage'] is None
    assert calls.count('advance')==1


def test_process_interruption_resumes_only_same_pinned_cycle(system):
    conn,calls,row,state=system
    agent.offer_job(conn,CFG)
    row.update(decision='approved',version=2)
    state['crash']=True
    with pytest.raises(KeyboardInterrupt):
        agent.step(conn,CFG)
    assert row['stage']=='running'
    state['crash']=False
    assert agent.step(conn,CFG)['stage']=='dns_pending'
    # Actual cycle has its own durable SSH guards; agent never changes target.
    assert calls.count('advance')==2


def test_remote_offer_tampering_stops_before_execution(system):
    conn,calls,row,state=system
    agent.offer_job(conn,CFG)
    row.update(decision='approved',version=2,ip='1.1.1.1')
    with pytest.raises(agent.AgentError,match='ApprovedOfferMismatch'):
        agent.step(conn,CFG)
    assert 'advance' not in calls


def test_local_metadata_change_blocks_before_poll(system,monkeypatch):
    conn,calls,row,state=system
    agent.offer_job(conn,CFG)
    monkeypatch.setattr(agent,'bind',lambda *_:(JOB,CONFIG,{},
                              {**OFFER,'fingerprint':'e'*64},TOKEN))
    with pytest.raises(agent.AgentError,match='LocalOfferChanged'):
        agent.step(conn,CFG)
    assert calls==['offer']
