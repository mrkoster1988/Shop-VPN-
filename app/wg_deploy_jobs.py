"""Owner approval and safe status projection for locally prepared Deploy jobs.

The Shop stores offers, explicit decisions and reported stages only. It never
holds SSH keys or runs remote commands. A controller must pin its own local
configuration and verify the approved offer before any installation.
"""
import ipaddress
import json
import re
import time
import uuid

from fastapi import HTTPException
from pydantic import BaseModel, Field, field_validator

MAX_JOBS = 1000
STAGES = frozenset((
    'running', 'bootstrap_needs_review', 'api_key_needs_review',
    'dns_pending', 'dns_needs_review', 'public_dns_pending',
    'https_preflight_needs_review', 'https_needs_review', 'tls_pending',
    'shop_api_needs_review', 'awaiting_independent_traffic_acceptance',
    'controller_needs_review',
))
TERMINAL = 'awaiting_independent_traffic_acceptance'
ADMITTED = 'admitted'


class Offer(BaseModel):
    model_config = {'extra': 'forbid'}
    ip: str = Field(min_length=7, max_length=15)
    name: str = Field(min_length=1, max_length=80)
    location: str = Field(default='', max_length=80)
    capacity: int = Field(ge=0, le=1000000, strict=True)
    image: str = Field(pattern=r'^ghcr\.io/wgdashboard/wgdashboard@sha256:[0-9a-f]{64}$')
    caddy_image: str = Field(pattern=r'^docker\.io/library/caddy@sha256:[0-9a-f]{64}$')
    fingerprint: str = Field(pattern=r'^[0-9a-f]{64}$')

    @field_validator('ip')
    @classmethod
    def valid_ip(cls, value):
        from .wg_fleet_dns import validate_endpoint_ip
        if ipaddress.ip_address(validate_endpoint_ip(value)).version != 4:
            raise ValueError('PublicIPv4Required')
        return value

    @field_validator('name', 'location')
    @classmethod
    def label(cls, value):
        if value != value.strip() or any(ord(ch)<32 or ord(ch)==127 for ch in value):
            raise ValueError('InvalidLabel')
        return value


class Decision(BaseModel):
    model_config = {'extra': 'forbid'}
    id: uuid.UUID
    version: int = Field(ge=1, le=9007199254740990, strict=True)
    confirm_ip: str = Field(min_length=7, max_length=15)


class Admission(Decision):
    server_version: int = Field(ge=1,le=9007199254740990,strict=True)
    routing_version: int = Field(ge=1,le=9007199254740990,strict=True)


class Poll(BaseModel):
    model_config = {'extra': 'forbid'}
    fingerprint: str = Field(pattern=r'^[0-9a-f]{64}$')


class Report(Poll):
    version: int = Field(ge=1, le=9007199254740990, strict=True)
    stage: str = Field(min_length=1, max_length=64)

    @field_validator('stage')
    @classmethod
    def known_stage(cls, value):
        if value not in STAGES:
            raise ValueError('InvalidStage')
        return value


def create_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS wg_deploy_jobs (
        id TEXT PRIMARY KEY, ip TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL, location TEXT NOT NULL, capacity INTEGER NOT NULL,
        image TEXT NOT NULL, caddy_image TEXT NOT NULL, fingerprint TEXT NOT NULL,
        decision TEXT NOT NULL DEFAULT 'pending'
            CHECK(decision IN ('pending','approved','rejected')),
        stage TEXT, version INTEGER NOT NULL DEFAULT 1,
        created INTEGER NOT NULL, updated INTEGER NOT NULL
    )""")


def _transaction(conn):
    if not conn.in_transaction:
        raise RuntimeError('Deploy job mutation requires a transaction')


def get(conn, job_id):
    row = conn.execute('SELECT * FROM wg_deploy_jobs WHERE id=?',(str(job_id),)).fetchone()
    if row is None:
        raise HTTPException(404, 'deploy_offer_missing')
    return dict(row)


def public(row):
    return {k:row[k] for k in ('id','ip','name','location','capacity','image',
            'caddy_image','fingerprint','decision','stage','version','created','updated')}


def registered_node(conn, row):
    cached=conn.execute('SELECT response FROM wg_fleet_requests WHERE actor=? AND request_id=?',
                        ('deploy:service:'+row['id'],row['id'])).fetchone()
    if cached is None:
        return None
    try:
        saved=json.loads(cached['response'])['node']
        node=conn.execute("""SELECT s.*,n.domain,n.endpoint_ip,n.archived,n.dns_state,
               r.version AS routing_version,r.accept_new
            FROM servers s JOIN wg_fleet_nodes n ON n.server_id=s.id
            LEFT JOIN server_routing_nodes r ON r.server_id=s.id WHERE s.id=?""",
            (saved['id'],)).fetchone()
        if (node is None or node['endpoint_ip']!=row['ip']
                or node['domain']!=saved['domain'] or node['archived']):
            return None
        return dict(node)
    except (TypeError,ValueError,KeyError):
        return None


def admission_preview(conn,row):
    from . import wg_fleet_readiness as readiness
    node=registered_node(conn,row)
    if node is None or row['decision']!='approved' or row['stage']!=TERMINAL:
        return None
    allowed={'node_inactive','assignments_disabled'}
    blockers=[code for code in readiness.evaluate(conn,node)['allocation_blockers'] if code not in allowed]
    from . import servers
    try:
        profile=servers.decode(node)
        if (profile.get('api')!='wgdashboard' or profile.get('url')!='https://'+node['domain']
                or profile.get('configuration')!='wg0' or profile.get('schedule_expiry') is not True
                or profile.get('panel_timezone')!='Europe/Moscow'):
            blockers.append('deploy_node_changed')
    except Exception:
        blockers.append('deploy_node_changed')
    if node['state']!='disabled' or node['accept_new']!=0 or not node['routing_version']:
        blockers.append('deploy_node_changed')
    if not node['checked_at'] or not 0<=int(time.time())-node['checked_at']<=900:
        blockers.append('deploy_api_stale')
    return {'server_id':node['id'],'server_version':node['version'],
            'routing_version':node['routing_version'] or 0,'ready':not blockers,'blockers':sorted(set(blockers))}


def snapshot(conn):
    rows=[dict(row) for row in conn.execute(
        'SELECT * FROM wg_deploy_jobs ORDER BY created DESC,id LIMIT ?', (MAX_JOBS,))]
    return [public(row) | ({'admission':preview} if (preview:=admission_preview(conn,row)) is not None else {})
            for row in rows]


def admit(conn,payload):
    """Explicit owner decision; no observer proof can be supplied in the request."""
    from . import wg_fleet as fleet
    from . import wg_fleet_readiness as readiness
    _transaction(conn)
    data=Admission.model_validate(payload)
    row=get(conn,data.id)
    if row['version']!=data.version or row['ip']!=data.confirm_ip:
        raise HTTPException(409,'deploy_offer_changed')
    node=registered_node(conn,row)
    preview=admission_preview(conn,row)
    if (node is None or preview is None or not preview['ready']
            or preview['server_version']!=data.server_version
            or preview['routing_version']!=data.routing_version):
        raise HTTPException(409,'deploy_admission_blocked')
    now=int(time.time())
    changed=conn.execute("""UPDATE servers SET state='active',version=version+1
        WHERE id=? AND state='disabled' AND version=?""",(node['id'],data.server_version)).rowcount
    routing=conn.execute("""UPDATE server_routing_nodes SET accept_new=1,version=version+1,updated=?
        WHERE server_id=? AND version=? AND accept_new=0""",
        (now,node['id'],data.routing_version)).rowcount
    if changed!=1 or routing!=1:
        raise HTTPException(409,'deploy_admission_blocked')
    fleet.carry_version(conn,node['id'],data.server_version,data.server_version+1)
    current=dict(conn.execute('SELECT * FROM servers WHERE id=?',(node['id'],)).fetchone())
    if not readiness.evaluate(conn,current,now=now)['eligible_for_new']:
        raise HTTPException(409,'deploy_admission_blocked')
    conn.execute("UPDATE wg_deploy_jobs SET stage=?,version=version+1,updated=? WHERE id=? AND version=?",
                 (ADMITTED,now,row['id'],row['version']))
    conn.execute("INSERT INTO server_changes(server_id,created,action,version) VALUES (?,?,'deploy_admitted',?)",
                 (node['id'],now,current['version']))
    return {'job':public(get(conn,row['id']))}


def offer(conn, job_id, payload):
    _transaction(conn)
    data = Offer.model_validate(payload).model_dump()
    job_id = str(job_id)
    row = conn.execute('SELECT * FROM wg_deploy_jobs WHERE id=?',(job_id,)).fetchone()
    if row:
        if any(row[k]!=v for k,v in data.items()):
            raise HTTPException(409,'deploy_offer_changed')
        return {'job':public(dict(row))}
    if (conn.execute('SELECT 1 FROM wg_deploy_jobs WHERE ip=?',(data['ip'],)).fetchone()
            or conn.execute('SELECT 1 FROM wg_fleet_nodes WHERE endpoint_ip=?',(data['ip'],)).fetchone()
            or conn.execute('SELECT 1 FROM wg_fleet_endpoint_alternates WHERE address=?',(data['ip'],)).fetchone()
            or conn.execute('SELECT 1 FROM wg_fleet_requests WHERE actor=? AND request_id=?',
                            ('deploy:service:'+job_id,job_id)).fetchone()):
        raise HTTPException(409,'deploy_offer_conflict')
    if conn.execute('SELECT count(*) FROM wg_deploy_jobs').fetchone()[0]>=MAX_JOBS:
        raise HTTPException(409,'deploy_offer_limit')
    now=int(time.time())
    conn.execute("""INSERT INTO wg_deploy_jobs
        (id,ip,name,location,capacity,image,caddy_image,fingerprint,created,updated)
        VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (job_id,data['ip'],data['name'],data['location'],data['capacity'],
         data['image'],data['caddy_image'],data['fingerprint'],now,now))
    return {'job':public(get(conn,job_id))}


def decide(conn, action, payload):
    _transaction(conn)
    data = Decision.model_validate(payload)
    row = get(conn,data.id)
    if (row['version']!=data.version or row['decision']!='pending'
            or row['ip']!=data.confirm_ip):
        raise HTTPException(409,'deploy_offer_changed')
    decision = {'deploy_approve':'approved','deploy_reject':'rejected'}.get(action)
    if decision is None:
        raise ValueError('InvalidDecision')
    conn.execute("""UPDATE wg_deploy_jobs SET decision=?,version=version+1,updated=?
        WHERE id=? AND version=?""",(decision,int(time.time()),row['id'],row['version']))
    return {'job':public(get(conn,data.id))}


def poll(conn, job_id, payload):
    data = Poll.model_validate(payload)
    row = get(conn,job_id)
    if row['fingerprint']!=data.fingerprint:
        raise HTTPException(409,'deploy_offer_changed')
    return {'job':public(row)}


def report(conn, job_id, payload):
    _transaction(conn)
    data=Report.model_validate(payload)
    row=get(conn,job_id)
    if (row['fingerprint']!=data.fingerprint or row['decision']!='approved'
            or row['version']!=data.version):
        raise HTTPException(409,'deploy_offer_changed')
    if row['stage']==ADMITTED:
        raise HTTPException(409,'deploy_offer_completed')
    if row['stage']==TERMINAL:
        if data.stage!=TERMINAL:
            raise HTTPException(409,'deploy_offer_completed')
        return {'job':public(row)}
    # The controller reports progress, not activation. For its last stage
    # also require the registered node's current independent API/DNS state.
    if data.stage==TERMINAL:
        cached=conn.execute('SELECT response FROM wg_fleet_requests WHERE actor=? AND request_id=?',
                            ('deploy:service:'+row['id'],row['id'])).fetchone()
        if cached is None:
            raise HTTPException(409,'deploy_registration_missing')
        try:
            saved=json.loads(cached['response'])['node']
            sid=saved['id']
        except (ValueError,TypeError,KeyError):
            raise HTTPException(409,'deploy_registration_changed') from None
        node=conn.execute("""SELECT s.state,s.health,s.version,n.domain,n.dns_state,n.endpoint_ip,n.archived,
                   r.accept_new
            FROM servers s JOIN wg_fleet_nodes n ON n.server_id=s.id
            LEFT JOIN server_routing_nodes r ON r.server_id=s.id WHERE s.id=?""",(sid,)).fetchone()
        if (not node or node['state']!='disabled' or node['health']!='ok'
                or node['dns_state']!='ready' or node['endpoint_ip']!=row['ip'] or node['archived']
                or node['version']!=saved.get('version') or node['domain']!=saved.get('domain')
                or node['accept_new']!=0):
            raise HTTPException(409,'deploy_registration_changed')
    conn.execute('UPDATE wg_deploy_jobs SET stage=?,version=version+1,updated=? WHERE id=? AND version=?',
                 (data.stage,int(time.time()),row['id'],row['version']))
    return {'job':public(get(conn,job_id))}


def guard_registration(conn, actor, request_id, payload):
    # Legacy explicitly run CLI jobs without an offer are still supported.
    # If an offer exists, its approval and immutable target are mandatory.
    prefix='deploy:service:'
    if not actor.startswith(prefix):
        return
    job_id=actor[len(prefix):]
    if request_id!=job_id:
        raise HTTPException(409,'deploy_offer_changed')
    row=conn.execute('SELECT * FROM wg_deploy_jobs WHERE id=?',(job_id,)).fetchone()
    ip=payload.get('endpoint_ip')
    if not isinstance(ip,str):
        raise HTTPException(422,'deploy_invalid_request')
    reserved=conn.execute('SELECT id FROM wg_deploy_jobs WHERE ip=?',(ip,)).fetchone()
    if reserved is not None and reserved['id']!=job_id:
        raise HTTPException(409,'deploy_offer_conflict')
    if row is not None and (row['decision']!='approved'
            or row['ip']!=payload.get('endpoint_ip')
            or row['ip']!=payload.get('confirm_ip')
            or row['name']!=payload.get('name')
            or row['location']!=payload.get('location','')
            or row['capacity']!=payload.get('capacity',0)):
        raise HTTPException(409,'deploy_offer_not_approved')
