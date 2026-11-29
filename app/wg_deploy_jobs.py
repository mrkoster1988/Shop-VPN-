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


def snapshot(conn):
    return [public(dict(row)) for row in conn.execute(
        'SELECT * FROM wg_deploy_jobs ORDER BY created DESC,id LIMIT ?', (MAX_JOBS,))]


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
