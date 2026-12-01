"""Owner-funded reissue of zeroed WG subscriptions on a verified standard node."""
import hashlib
import json
import time
from uuid import UUID, uuid5

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from . import admin_cleanup, config, flow_presence, providers, service, wg_fleet
from .db import db
from .security import admin

router = APIRouter(prefix='/api/admin/wg-reset-grants')


def owner(actor=Depends(admin)):
    if actor.get('role') != 'owner':
        raise HTTPException(403, 'Выдача доступна разработчику.')
    return str(actor.get('id') or 'developer')


class Batch(BaseModel):
    request_id: UUID
    server_id: str = Field(min_length=1, max_length=100)
    days: int = Field(ge=1, le=365, strict=True)
    fingerprint: str = Field(pattern=r'^[0-9a-f]{64}$')


def cohort(conn):
    return [dict(row) for row in conn.execute("""SELECT id,user_id,server_id FROM subscriptions
        WHERE protocol='wg' AND state='expired' AND expires=0 ORDER BY id""")]


def fingerprint(rows):
    return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()


def nodes(conn):
    return wg_fleet.candidates(conn, guest=False)


def install(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS wg_reset_batches(
        id TEXT PRIMARY KEY, actor TEXT NOT NULL, server_id TEXT NOT NULL REFERENCES servers(id),
        days INTEGER NOT NULL, fingerprint TEXT NOT NULL, created INTEGER NOT NULL)""")


def receipt(conn, batch):
    jobs = conn.execute("""SELECT a.request_id,a.applied,a.target,s.expires,s.state,s.secret IS NOT NULL AS profile,
        s.server_id,s.primary_key_state FROM vpn_access_changes a JOIN subscriptions s ON s.id=a.subscription_id
        WHERE a.action=? ORDER BY a.rowid""", ('reset:'+batch['id'],)).fetchall()
    return dict(batch_id=batch['id'], days=batch['days'], total=len(jobs), server_id=batch['server_id'],
                applied=sum(bool(j['applied']) for j in jobs),
                ready=sum(bool(j['applied'] and j['state']=='active' and j['profile'] and
                    j['primary_key_state']=='active' and j['server_id']==batch['server_id'] and
                    j['expires']==j['target'] and j['target']>time.time()) for j in jobs),
                expires=min((j['target'] for j in jobs if j['applied']), default=None),
                pending=[j['request_id'] for j in jobs if j['applied'] is None])


@router.get('')
def preview(actor=Depends(owner)):
    with db() as conn:
        rows = cohort(conn)
        last = conn.execute('SELECT * FROM wg_reset_batches ORDER BY rowid DESC LIMIT 1').fetchone()
        return dict(total=len(rows), fingerprint=fingerprint(rows),
                    nodes=[{'id':n['id'],'name':n['name']} for n in nodes(conn)],
                    latest=receipt(conn,last) if last else None)


def members(conn, sub):
    if (sub['primary_key_state']=='rotating' or admin_cleanup._unfinished_rotation(conn, sub['id']) or
        conn.execute("SELECT 1 FROM flow_owner_extensions WHERE subscription_id=? AND status='pending'",
                     (sub['id'],)).fetchone()):
        raise HTTPException(409, 'Идёт другое изменение доступа.')
    devices = [dict(d) for d in conn.execute(
        "SELECT * FROM devices WHERE subscription_id=? AND state!='revoked' ORDER BY id", (sub['id'],))]
    if any(d['state']!='active' for d in devices):
        raise HTTPException(409, 'Дождитесь завершения операции с устройством.')
    if not sub['server_id'] and (sub['secret'] or devices):
        raise HTTPException(409, 'Не определён исходный узел профиля.')
    return devices


@router.post('')
async def begin(cmd: Batch, actor=Depends(owner)):
    async with service.lock:
        with db() as conn:
            conn.execute('BEGIN IMMEDIATE')
            bid = str(cmd.request_id)
            old = conn.execute('SELECT * FROM wg_reset_batches WHERE id=?',(bid,)).fetchone()
            if old:
                if (old['server_id'],old['days'],old['fingerprint'])!=(cmd.server_id,cmd.days,cmd.fingerprint):
                    raise HTTPException(409,'Параметры запроса изменились.')
                return receipt(conn,old)
            rows = cohort(conn)
            if not 1<=len(rows)<=100 or fingerprint(rows)!=cmd.fingerprint:
                raise HTTPException(409,'Список подписок изменился. Обновите предварительный расчёт.')
            node = next((n for n in nodes(conn) if n['id']==cmd.server_id),None)
            if not node or (node['capacity'] and node['capacity']-node['occupied']-node['reserved']<len(rows)):
                raise HTTPException(409,'Узел пока не готов к выдаче всей группе.')
            now = int(time.time())
            conn.execute('INSERT INTO wg_reset_batches VALUES(?,?,?,?,?,?)',
                         (bid,actor,cmd.server_id,cmd.days,cmd.fingerprint,now))
            for row in rows:
                sub = dict(conn.execute('SELECT * FROM subscriptions WHERE id=?',(row['id'],)).fetchone())
                service.check_access_order(conn,sub['user_id'],ending=True)
                devices = members(conn,sub)
                if conn.execute("SELECT 1 FROM vpn_access_changes WHERE subscription_id=? AND applied IS NULL",
                                (sub['id'],)).fetchone():
                    raise HTTPException(409,'У подписки уже есть незавершённое изменение.')
                rid = str(uuid5(UUID(bid),sub['id']))
                facts = dict(source=sub['server_id'], version=node['version'], devices=[d['id'] for d in devices])
                conn.execute('INSERT INTO vpn_access_changes VALUES(?,?,?,?,?,?,?,?,NULL)',
                    (rid,sub['id'],actor,'reset:'+bid,0,cmd.days,now+cmd.days*86400,json.dumps(facts)))
            return receipt(conn,conn.execute('SELECT * FROM wg_reset_batches WHERE id=?',(bid,)).fetchone())


def retire_old(conn, sub, devices):
    if not sub['server_id']:
        return
    old = conn.execute('SELECT * FROM servers WHERE id=?',(sub['server_id'],)).fetchone()
    for device in [None,*devices]:
        record = device or sub
        if not record['secret']:
            continue
        ident = service.device_identity(device) if device else service.primary_identity(sub)
        seen = conn.execute('SELECT 1 FROM wg_fleet_placements WHERE server_id=? AND identity_hash=?',
                            (old['id'],wg_fleet._identity_hash(ident))).fetchone()
        if not seen:
            wg_fleet._remember(conn,sub,old,ident,'retiring',record['secret'],record['expires'],
                               device_id=device['id'] if device else None,state='revoking')
    conn.execute("""UPDATE wg_fleet_placements SET role='retiring',state='revoking',retire_after=0,next_attempt=0
        WHERE subscription_id=? AND state!='revoked' AND role!='retiring'""",(sub['id'],))


def validate_sub(conn, job, facts):
    raw = conn.execute('SELECT * FROM subscriptions WHERE id=?',(job['subscription_id'],)).fetchone()
    if not raw or raw['state']!='expired' or raw['expires']!=0 or raw['server_id']!=facts['source']:
        raise HTTPException(409,'Состояние подписки изменилось.')
    sub = dict(raw)
    devices = members(conn,sub)
    if [d['id'] for d in devices]!=facts['devices']:
        raise HTTPException(409,'Список устройств изменился.')
    return sub, devices


@router.post('/{batch_id}/apply/{request_id}')
async def apply(batch_id: UUID, request_id: UUID, actor=Depends(owner)):
    bid, rid = str(batch_id), str(request_id)
    async with service.lock:
        with db() as conn:
            batch = conn.execute('SELECT * FROM wg_reset_batches WHERE id=?',(bid,)).fetchone()
            job = conn.execute('SELECT * FROM vpn_access_changes WHERE request_id=? AND action=?',
                               (rid,'reset:'+bid)).fetchone()
            if not batch or not job:
                raise HTTPException(404,'Выдача не найдена.')
            if job['applied']:
                return receipt(conn,batch)
            facts = json.loads(job['identity'])
            if job['target']<=time.time():
                raise HTTPException(409,'Срок этой выдачи завершён.')
            node = next((n for n in nodes(conn) if n['id']==batch['server_id']),None)
            if not node or node['version']!=facts['version']:
                raise HTTPException(409,'Ожидается подтверждение готовности выбранного узла.')
            sub, devices = validate_sub(conn,job,facts)
        remote = dict(sub,server_id=batch['server_id'],wg_configuration=None,expires=job['target'])
        async def profile(identity, device_name=None):
            value = await providers.provision(dict(remote,id=identity,wg_device_name=device_name))
            if not isinstance(value,str) or not value.startswith('[Interface]') or '[Peer]' not in value:
                raise ValueError('IncompleteWireGuardProfile')
            return config.encrypt(value),config.encrypt(identity)
        try:
            primary, credential = await profile(rid)
            extra = []
            for device in devices:
                ident = str(uuid5(request_id,'device/'+device['id']))
                secret, key = await profile(ident,device['name'])
                extra.append((secret,key,job['target'],device['id']))
        except Exception as exc:
            from .wgdashboard import issuance_error_code
            raise HTTPException(502,'WGDashboard пока не подтвердил профиль и срок · '+issuance_error_code(exc)) from None
        with db() as conn:
            conn.execute('BEGIN IMMEDIATE')
            sub, devices = validate_sub(conn,job,facts)
            current = conn.execute('SELECT version,state FROM servers WHERE id=?',(node['id'],)).fetchone()
            if current['version']!=facts['version'] or current['state']!='active':
                raise HTTPException(409,'Параметры узла изменились во время выдачи.')
            retire_old(conn,sub,devices)
            conn.executemany("UPDATE devices SET secret=?,credential_id=?,expires=?,error=NULL WHERE id=?",extra)
            conn.execute("""UPDATE subscriptions SET server_id=?,wg_configuration=NULL,expires=?,state='active',
                secret=?,credential_id=?,primary_key_state='active',access_source='admin',reminder=0,
                free_auto_renew=0,rotation_error=NULL WHERE id=?""",
                (node['id'],job['target'],primary,credential,sub['id']))
            conn.execute("""UPDATE subscription_links SET enabled=0,token_hash=NULL,token_secret=NULL,version=version+1
                WHERE subscription_id=? AND enabled=1 AND follow_rotation=0""",(sub['id'],))
            conn.execute('DELETE FROM admin_subscription_revocations WHERE subscription_id=?',(sub['id'],))
            wg_fleet.new_access(conn,sub['id'])
            wg_fleet.sync_primary(conn,dict(conn.execute('SELECT * FROM subscriptions WHERE id=?',(sub['id'],)).fetchone()))
            conn.execute("UPDATE flow_auto_grants SET state='active',target_expires=?,error=NULL WHERE subscription_id=?",
                         (job['target'],sub['id']))
            conn.execute('UPDATE vpn_access_changes SET applied=? WHERE request_id=?',(int(time.time()),rid))
            result = receipt(conn,batch)
        await flow_presence.invalidate()
        return result
