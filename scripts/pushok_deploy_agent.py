#!/usr/bin/env python3
"""Owner-approved, locally pinned Deploy worker; suitable for a local timer.

Prepare one job and its root-only JSON configuration. Offer sends metadata
only. Step polls the decision, validates the identical offer and advances the
existing controller once. Shop cannot supply SSH commands, targets or keys.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path
import sqlite3
import sys
import time

import pushok_deploy as boot
import pushok_deploy_controller as ctrl
import pushok_deploy_cycle as cycle
import pushok_deploy_https as https
import pushok_deploy_register as handoff

HERE = Path(__file__).resolve().parent
CONFIG_FIELDS = frozenset(('job_id','shop_url','name','location','capacity',
                           'caddy_image','allow','service_token_file'))
FINAL = 'awaiting_independent_traffic_acceptance'
ADMITTED = 'admitted'
STAGES = frozenset(('running','bootstrap_needs_review','api_key_needs_review',
    'dns_pending','dns_needs_review','public_dns_pending',
    'https_preflight_needs_review','https_needs_review','tls_pending',
    'shop_api_needs_review',FINAL,'controller_needs_review'))
AUTOMATIC = frozenset((None,'running','dns_pending','public_dns_pending','tls_pending'))


class AgentError(Exception):
    pass


def require(ok, code):
    if not ok:
        raise AgentError(code)


def schema(conn):
    cycle.schema(conn)
    conn.execute("""CREATE TABLE IF NOT EXISTS deploy_agent_offers (
        job_id TEXT PRIMARY KEY REFERENCES jobs(id), offer TEXT NOT NULL,
        pending_stage TEXT, updated INTEGER NOT NULL
    )""")
    conn.commit()


def config_file(path):
    source=ctrl.safe_file(path, size_limit=16384)
    obj=json.loads(source.read_text())
    require(isinstance(obj,dict) and set(obj)==CONFIG_FIELDS,'InvalidAgentConfig')
    require(isinstance(obj['job_id'],str) and isinstance(obj['allow'],list)
            and all(isinstance(x,str) for x in obj['allow'])
            and isinstance(obj['service_token_file'],str),'InvalidAgentConfig')
    return obj


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'))


def bind(conn, cfg):
    import uuid
    require(str(uuid.UUID(cfg['job_id']))==cfg['job_id'],'InvalidJobID')
    job=ctrl.load(conn,cfg['job_id'])
    _, source=ctrl.pinned(job)
    sources=cycle.module_sources()
    config=cycle.settings(job,cfg['shop_url'],cfg['name'],cfg['location'],
                          cfg['capacity'],cfg['caddy_image'],cfg['allow'],sources)
    # Pin local controller modules as well as the code sent to the VPS.
    local={}
    for filename in ('pushok_deploy_controller.py','pushok_deploy_cycle.py',
                     'pushok_deploy_register.py','pushok_deploy_agent.py'):
        local[filename]=ctrl.digest(ctrl.safe_file(HERE/filename,private=False,
                                                 size_limit=524288))
    bound={'job_id':job['id'],'ip':job['ip'],'image':job['image'],
           'identity_sha':job['identity_sha'],'known_hosts_sha':job['known_hosts_sha'],
           'bootstrap_sha':hashlib.sha256(source).hexdigest(),'config':config,
           'local_modules':local}
    offer={'ip':job['ip'],'image':job['image'],'name':config['name'],
           'location':config['location'],'capacity':config['capacity'],
           'caddy_image':config['caddy_image'],
           'fingerprint':hashlib.sha256(canonical(bound).encode()).hexdigest()}
    token=handoff.secret(Path(cfg['service_token_file']))
    require(re.fullmatch(r'[0-9a-f]{64}',token),'InvalidServiceCredential')
    return job,config,sources,offer,token


def stored(conn, job_id):
    row=conn.execute('SELECT * FROM deploy_agent_offers WHERE job_id=?',(job_id,)).fetchone()
    return dict(row) if row else None


def persist_offer(conn,job,offer):
    old=stored(conn,job['id'])
    if old:
        require(old['offer']==canonical(offer),'LocalOfferChanged')
        return old
    require(job['state']=='queued' and not cycle.read_cycle(conn,job['id'])
            and not handoff.registration(conn,job['id']),'FreshQueuedJobRequired')
    conn.execute('INSERT INTO deploy_agent_offers(job_id,offer,updated) VALUES (?,?,?)',
                 (job['id'],canonical(offer),int(time.time())))
    conn.commit()
    return stored(conn,job['id'])


def remote(cfg, token, job, action, payload):
    return cycle.shop_request(cfg['shop_url'],token,job['id'],action,payload=payload)


def validate(reply, job, offer):
    require(isinstance(reply,dict) and isinstance(reply.get('job'),dict),
            'InvalidJobResponse')
    row=reply['job']
    require(row.get('id')==job['id'] and all(row.get(k)==v for k,v in offer.items()),
            'ApprovedOfferMismatch')
    require(row.get('decision') in ('pending','approved','rejected')
            and type(row.get('version')) is int and 1<=row['version']<9007199254740991
            and (row.get('stage') is None or row['stage'] in STAGES or row['stage']==ADMITTED),
            'InvalidJobResponse')
    require(row['decision']=='approved' or row.get('stage') is None,
            'InvalidJobResponse')
    return row


def view(row):
    return {k:row[k] for k in ('id','ip','decision','stage','version')}


def offer_job(conn,cfg):
    job,config,sources,offer,token=bind(conn,cfg)
    persist_offer(conn,job,offer)
    return view(validate(remote(cfg,token,job,'offer',offer),job,offer))


def set_pending(conn,job,stage):
    require(stage is None or stage in STAGES,'InvalidControllerStage')
    conn.execute('UPDATE deploy_agent_offers SET pending_stage=?,updated=? WHERE job_id=?',
                 (stage,int(time.time()),job['id']))
    conn.commit()


def send_stage(conn,cfg,token,job,offer,row,stage):
    payload={'fingerprint':offer['fingerprint'],'version':row['version'],'stage':stage}
    result=validate(remote(cfg,token,job,'report',payload),job,offer)
    require(result['decision']=='approved' and result['stage']==stage,
            'ReportNotConfirmed')
    return result


def step(conn,cfg,*,resume=False):
    job,config,sources,offer,token=bind(conn,cfg)
    saved=stored(conn,job['id'])
    require(saved is not None and saved['offer']==canonical(offer),'LocalOfferChanged')
    row=validate(remote(cfg,token,job,'poll',{'fingerprint':offer['fingerprint']}),job,offer)
    if row['decision']!='approved':
        return view(row)
    pending=saved['pending_stage']
    if row['stage']==ADMITTED:
        if pending:
            require(pending==FINAL,'UnexpectedAdmissionBeforeFinalReport')
            set_pending(conn,job,None)
        return view(row)
    if pending:
        # A lost report is retried only as a report; do not repeat VPS work.
        if row['stage']!=pending:
            require(row['stage']!=FINAL,'CompletedOfferCannotChange')
            row=send_stage(conn,cfg,token,job,offer,row,pending)
        set_pending(conn,job,None)
        return view(row)
    if row['stage']==FINAL or (row['stage'] not in AUTOMATIC and not resume):
        return view(row)
    if row['stage']!='running':
        row=send_stage(conn,cfg,token,job,offer,row,'running')
    # The existing cycle durably records every ambiguous SSH mutation.
    # Never pass arbitrary server-provided arguments to it.
    try:
        out=cycle.advance(conn,job['id'],job['ip'],token,config,sources)
        stage=out.get('state')
        require(stage in STAGES and stage!='running','InvalidControllerStage')
    except (cycle.CycleError,ctrl.ControllerError,boot.DeployError,
            handoff.HandoffError,https.HTTPSFailure,AgentError,
            OSError,ValueError,KeyError,TypeError,sqlite3.Error):
        stage='controller_needs_review'
    set_pending(conn,job,stage)
    row=send_stage(conn,cfg,token,job,offer,row,stage)
    set_pending(conn,job,None)
    return view(row)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('offer','step'))
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--resume',action='store_true')
    args=parser.parse_args(argv)
    try:
        require(not args.resume or args.action=='step','InvalidResume')
        with ctrl.locked() as conn:
            schema(conn)
            cfg=config_file(args.config)
            result=offer_job(conn,cfg) if args.action=='offer' else step(conn,cfg,resume=args.resume)
        print(json.dumps(result,sort_keys=True))
        return 0
    except (AgentError,cycle.CycleError,ctrl.ControllerError,boot.DeployError,
            handoff.HandoffError,https.HTTPSFailure) as exc:
        print(json.dumps({'state':'blocked','error':str(exc)}))
        return 1
    except (OSError,ValueError,KeyError,TypeError,sqlite3.Error):
        print(json.dumps({'state':'blocked','error':'DeployAgentFailed'}))
        return 1


if __name__=='__main__':
    raise SystemExit(main())
