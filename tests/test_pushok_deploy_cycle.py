"""Orchestration safety tests with real SQLite and synthetic remote/API replies."""
import json
from pathlib import Path
import sqlite3
import sys
import uuid

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
try:
    import pushok_deploy_cycle as cycle
finally:
    sys.path.remove(str(SCRIPTS))

JOB = str(uuid.UUID(int=1))
SERVER = str(uuid.UUID(int=2))
IP = '8.8.4.4'
IMAGE = 'ghcr.io/wgdashboard/wgdashboard@sha256:'+'a'*64
CADDY = 'docker.io/library/caddy@sha256:'+'b'*64
SHOP = 'https://pushok.shop/shop'
DOMAIN = 'wg7.pushok.shop'
SOURCES = {'pushok_deploy_api_key':b'key module', 'pushok_deploy_https':b'https module'}
OWNER = 'c'*64
KEY = 'k'*43
CONFIG = cycle.settings({'ip':IP,'image':IMAGE}, SHOP, 'Test','Test',100,
                        CADDY,['1.1.1.1'],SOURCES)


@pytest.fixture
def system(tmp_path, monkeypatch):
    conn = sqlite3.connect(tmp_path / 'queue.db')
    conn.row_factory = sqlite3.Row
    conn.execute('CREATE TABLE jobs (id TEXT PRIMARY KEY, ip TEXT, image TEXT, state TEXT)')
    conn.execute("INSERT INTO jobs VALUES (?,?,?,'queued')", (JOB,IP,IMAGE))
    conn.commit()
    cycle.schema(conn)
    calls = []
    state = {'dns':'pending','tls':'tls_pending','api':True,'fail_publish':False}
    def ready(conn, jid, *args):
        calls.append('bootstrap')
        conn.execute("UPDATE jobs SET state='local_ready' WHERE id=?", (jid,))
        conn.commit()
        return {'state':'local_ready'}
    monkeypatch.setattr(cycle.ctrl,'execute',ready)
    monkeypatch.setattr(cycle.ctrl,'reconcile',ready)
    def remote(job, config, sources, mode, spec):
        calls.append(mode)
        if mode == 'key':
            assert spec == {'ip':IP,'image':IMAGE}
            return KEY
        assert spec['domain'] == DOMAIN
        if mode == 'plan':
            return 'dns_ready'
        if mode == 'publish':
            assert cycle.read_cycle(conn,JOB)['publication']=='publishing'
            if state['fail_publish']:
                raise cycle.CycleError('lost')
            return 'tls_pending'
        return state['tls']
    monkeypatch.setattr(cycle,'remote_bundle',remote)
    def register(conn, job, shop, confirm, name, location, cap, key, owner, *, sender):
        calls.append('register')
        assert key == KEY and owner == OWNER and confirm == IP
        assert sender is cycle.register_sender
        conn.execute("INSERT INTO deploy_registrations VALUES (?,?,?,'registered',?,?,1,0)",
                     (JOB,SHOP,'fingerprint',SERVER,DOMAIN))
        conn.commit()
    monkeypatch.setattr(cycle.handoff,'register',register)
    monkeypatch.setattr(cycle,'current_node',lambda *a: {'dns_state':state['dns']})
    monkeypatch.setattr(cycle.https,'check_dns',lambda *_: None)
    def check(*args):
        calls.append('check_api')
        return state['api']
    monkeypatch.setattr(cycle,'check_api',check)
    yield conn,calls,state
    conn.close()


def run(conn, **changes):
    return cycle.advance(conn, JOB, IP, OWNER, {**CONFIG,**changes}, SOURCES)


def test_complete_pipeline_resumes_after_dns_and_tls(system):
    conn,calls,state = system
    assert run(conn)['state']=='dns_pending'
    assert calls==['bootstrap','key','register']
    state['dns']='ready'
    assert run(conn)['state']=='tls_pending'
    assert calls==['bootstrap','key','register','bootstrap','plan','publish','status']
    state['tls']='local_https_ready'
    out=run(conn)
    assert out['state']=='awaiting_independent_traffic_acceptance'
    assert out['shop_api_checked'] is True
    assert out['allocation_allowed'] is False
    assert out['data_plane_accepted'] is False
    assert out['domain']==DOMAIN
    assert calls.count('key')==calls.count('register')==calls.count('publish')==1
    assert calls[-1]=='check_api'
    assert KEY not in '\n'.join(conn.iterdump())
    assert OWNER not in '\n'.join(conn.iterdump())


def test_conflicting_dns_never_opens_public_listener(system):
    conn,calls,state=system
    state['dns']='conflict'
    assert run(conn)['state']=='dns_needs_review'
    assert 'plan' not in calls and 'publish' not in calls


def test_public_dns_mismatch_prevents_publication(system,monkeypatch):
    conn,calls,state=system
    state['dns']='ready'
    def fail(*_):
        raise cycle.https.HTTPSFailure('PublicAMismatch')
    monkeypatch.setattr(cycle.https,'check_dns',fail)
    assert run(conn)['state']=='public_dns_pending'
    assert 'publish' not in calls


def test_ambiguous_publication_never_restarts_install(system):
    conn,calls,state=system
    state.update(dns='ready',fail_publish=True)
    assert run(conn)['state']=='https_needs_review'
    assert cycle.read_cycle(conn,JOB)['publication']=='needs_review'
    state.update(fail_publish=False,tls='local_https_ready')
    assert run(conn)['state']=='awaiting_independent_traffic_acceptance'
    assert calls.count('publish')==1
    assert calls.count('plan')==1


def test_immutable_parameters_and_sources(system):
    conn,calls,state=system
    run(conn)
    with pytest.raises(cycle.CycleError,match='DeploymentCycleIntentChanged'):
        run(conn,capacity=101)
    with pytest.raises(cycle.CycleError,match='DeploymentStageSourceChanged'):
        cycle.advance(conn,JOB,IP,OWNER,CONFIG,{**SOURCES,'pushok_deploy_https':b'changed'})
    assert calls==['bootstrap','key','register']


def test_api_failure_does_not_claim_acceptance(system):
    conn,calls,state=system
    state.update(dns='ready',tls='local_https_ready',api=False)
    out=run(conn)
    assert out['state']=='shop_api_needs_review'
    assert out['data_plane_accepted'] is False
    assert out['allocation_allowed'] is False


def test_remote_bundle_uses_pinned_ssh_and_never_carries_owner_token(monkeypatch):
    job={'ip':IP,'image':IMAGE,'identity':'/secure/id','known_hosts':'/secure/known'}
    monkeypatch.setattr(cycle.ctrl,'pinned',lambda _: ({'ip':IP,'image':IMAGE},b'bootstrap'))
    seen={}
    class Completed:
        returncode=0
        stdout=json.dumps({'state':'key_ready','ip':IP,'key':KEY}).encode()
    def invoke(argv,**kwargs):
        seen.update(argv=argv,kwargs=kwargs)
        return Completed()
    monkeypatch.setattr(cycle.subprocess,'run',invoke)
    assert cycle.remote_bundle(job,CONFIG,SOURCES,'key',{'ip':IP,'image':IMAGE})==KEY
    assert 'StrictHostKeyChecking=yes' in seen['argv']
    assert seen['argv'][-2]=='root@'+IP
    assert seen['argv'][-1]=='python3 -I -B -'
    assert OWNER.encode() not in seen['kwargs']['input']
    assert KEY.encode() not in seen['kwargs']['input']
    assert KEY not in ' '.join(seen['argv'])
    assert seen['kwargs']['stderr']==cycle.subprocess.DEVNULL


def test_node_version_change_blocks_before_publication():
    registered={'server_id':SERVER,'domain':DOMAIN,'version':1}
    node={'id':SERVER,'domain':DOMAIN,'version':2,'endpoint_ip':IP,'state':'disabled',
          'archived':False,'dns_state':'ready','readiness':{'eligible_for_new':False},
          'settings':{'url':'https://'+DOMAIN,'api':'wgdashboard','configuration':'wg0',
                      'schedule_expiry':True,'panel_timezone':'Europe/Moscow','token_configured':True}}
    with pytest.raises(cycle.CycleError,match='RegisteredNodeChanged'):
        cycle.validate_node(node,{'ip':IP},registered)


@pytest.mark.parametrize('shop_url',cycle.handoff.SHOP_URLS)
def test_scoped_transport_never_sends_general_management_command(monkeypatch,shop_url):
    seen = []
    class Response:
        status=200
        def __enter__(self): return self
        def __exit__(self,*_): pass
        def read(self,*_): return b'{"node":{}}'
    class Client:
        def open(self, req, timeout):
            seen.append((req.full_url, json.loads(req.data), req.get_header('Authorization')))
            return Response()
    monkeypatch.setattr(cycle.urllib.request,'build_opener',lambda *_:Client())
    cycle.register_sender(shop_url,JOB,{'api_token':KEY},OWNER)
    cycle.shop_request(shop_url,OWNER,JOB,'status')
    cycle.shop_request(shop_url,OWNER,JOB,'check',request_id=str(uuid.uuid4()))
    assert all(url==shop_url+'/api/admin/wg-fleet/deploy' and auth=='Bearer '+OWNER
               for url,_,auth in seen)
    assert [body['action'] for _,body,_ in seen]==['register','status','check']
    assert all(body['job_id']==JOB for _,body,_ in seen)
    with pytest.raises(cycle.CycleError):
        cycle.shop_request(shop_url,OWNER,JOB,'state')
    with pytest.raises(cycle.CycleError):
        cycle.shop_request(shop_url,OWNER,JOB,'check',payload={'id':'another'},request_id=JOB)
