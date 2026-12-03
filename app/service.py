import asyncio
import logging
import os
import secrets
import time
import uuid
from decimal import Decimal, InvalidOperation
import httpx
from fastapi import HTTPException
from . import config as c, providers, platega, servers, referrals, shop_settings, runtime_settings, bot_menu as menu_editor
from .db import db, one, all_rows, execute, insert_user
from .security import digest
from .pushok_button_icons import without_icons
from .wgdashboard import issuance_error_code

log = logging.getLogger('pushok')
lock = asyncio.Lock()
worker_health={}

def reset_health():
    worker_health.clear();worker_health.update(last_started=None,last_success=None,last_failure=None,running=False)

reset_health()

async def worker_iteration():
    worker_health['last_started']=int(time.time());worker_health['running']=True
    try:await tick()
    except asyncio.CancelledError:raise
    except Exception:
        worker_health['last_failure']=int(time.time());raise
    else:worker_health['last_success']=int(time.time());worker_health['last_failure']=None
    finally:worker_health['running']=False



def telegram_account(tg_id):
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        row = conn.execute('SELECT * FROM users WHERE telegram_id=?', (tg_id,)).fetchone()
        if row is None:
            uid = insert_user(conn, telegram_id=tg_id, created=int(time.time()))
            row = conn.execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone()
        user = dict(row)
    from . import flow_auto_provision
    flow_auto_provision.after_login(user['id'])
    return user


def ticket(user_id):
    token = secrets.token_urlsafe(32)
    execute('INSERT INTO tickets VALUES (?,?,?)', (digest(token), user_id, int(time.time()) + 300))
    return c.PUBLIC_URL + '/login?ticket=' + token


async def send(tg_id, text, **kwargs):
    if not c.BOT_TOKEN or not tg_id:
        return
    async with httpx.AsyncClient(timeout=15) as client:
        url = 'https://api.telegram.org/bot' + c.BOT_TOKEN + '/sendMessage'
        payload = {'chat_id': tg_id, 'text': text, **kwargs}
        r = await client.post(url, json=payload)
        plain_menu = without_icons(kwargs.get('reply_markup'))
        if plain_menu is not None and r.status_code == 400:
            try:
                refusal = r.json()
            except ValueError:
                refusal = None
            if isinstance(refusal, dict) and refusal.get('ok') is False and refusal.get('error_code') == 400:
                # Telegram явно отклонил сообщение: один повтор только без декора.
                # Тайм-ауты, 429/5xx и неоднозначные ответы не повторяем здесь.
                log.warning('Telegram отклонил меню со значками; отправляем обычное меню')
                r = await client.post(url, json={**payload, 'reply_markup': plain_menu})
        r.raise_for_status()
        if not r.json().get('ok'):
            raise RuntimeError('Telegram send failed')


async def reconcile_payment(order):
    if not order['payment_id'] or order['status'] != 'pending':
        return
    if order['method'] == 'platega':
        state = await platega.status(order)
    elif order['method'] in ('yookassa', 'sbp'):
        state = await yookassa_status(order)
    else:
        return
    if state == 'paid':
        with db() as conn:
            changed=conn.execute("UPDATE orders SET status='paid',error=NULL,next_attempt=0 WHERE id=? AND status='pending'", (order['id'],)).rowcount
            if changed:referrals.award_locked(conn,order['id'])
    elif state == 'canceled':
        execute("UPDATE orders SET status='canceled' WHERE id=? AND status='pending'", (order['id'],))


async def yookassa_status(order):
    payment = await providers.get_payment(order['payment_id'])
    try:
        valid = (payment['id'] == order['payment_id']
                 and payment['metadata']['order_id'] == order['id']
                 and payment['amount']['currency'] == 'RUB'
                 and Decimal(payment['amount']['value']) == Decimal(order['amount'])
                 and (order['method'] != 'sbp' or payment['payment_method']['type'] == 'sbp'))
    except (KeyError, InvalidOperation, TypeError, ValueError):
        valid = False
    if not valid:
        raise RuntimeError('Payment verification mismatch')
    if payment.get('status') == 'succeeded' and payment.get('paid') is True:
        return 'paid'
    return 'canceled' if payment.get('status') == 'canceled' else 'pending'


def primary_identity(sub):
    return c.decrypt(sub['credential_id']) if sub.get('credential_id') else sub['id']


def device_identity(device):
    return c.decrypt(device['credential_id']) if device.get('credential_id') else device['id']


def check_access_order(conn, user_id, *, ending=False):
    # An invoice or checkout has not started issuing keys. An order with a
    # fixed target may already have updated the remote peer and owns that term.
    order = conn.execute("""SELECT id FROM orders WHERE user_id=? AND protocol='wg'
        AND status='paid' AND (target_expires IS NOT NULL OR ?)
        ORDER BY created,id LIMIT 1""", (user_id, ending)).fetchone()
    if order:
        raise HTTPException(409, {'code': 'vpn_order_issuing', 'order_id': order['id']})


async def fulfill(order_id):
    # One process / one uvicorn worker. Persist intent before remote effects, reuse on retry.
    async with lock:
        order = one('SELECT * FROM orders WHERE id=?', (order_id,))
        if not order or order['status'] != 'paid' or order['next_attempt'] > time.time():
            return
        if order['kind']=='free_renewal':
            current=one('SELECT * FROM subscriptions WHERE user_id=? AND protocol=?',
                (order['user_id'],order['protocol']))
            # Compare against the original free grant, not an arbitrary
            # 60-second window: a paid checkout may remain pending for hours.
            original_free=one("""SELECT created FROM orders
                WHERE user_id=? AND protocol=? AND plan=? AND method='free'
                  AND kind='purchase' AND status='active'
                ORDER BY created,id LIMIT 1""",
                (order['user_id'],order['protocol'],order['plan']))
            newer_paid=one("""SELECT 1 FROM orders WHERE user_id=? AND protocol=?
                AND method!='free' AND kind='purchase'
                AND status IN ('pending','paid','active')
                AND created>=? LIMIT 1""",
                (order['user_id'],order['protocol'],original_free['created'] if original_free else 0))
            plan=one('SELECT enabled,is_free FROM plans WHERE id=?',(order['plan'],))
            if (newer_paid or not plan or not plan['enabled'] or not plan['is_free'] or
                    not current or current['state'] not in ('active','expired') or
                    current['free_plan_id']!=order['plan'] or not current['free_auto_renew'] or
                    current['free_renewals_used']>=current['free_max_renewals']):
                execute("UPDATE orders SET status='canceled' WHERE id=? AND status='paid'",(order_id,))
                return
        if order['kind']=='purchase' and one("SELECT id FROM orders WHERE user_id=? AND protocol=? AND kind='trial' AND status='paid'",(order['user_id'],order['protocol'])):
            return
        try:
            with db() as conn:
                conn.execute('BEGIN IMMEDIATE')
                raw = conn.execute('SELECT * FROM subscriptions WHERE user_id=? AND protocol=?', (order['user_id'],order['protocol'])).fetchone()
                if raw is None:
                    server = servers.select(conn, order['protocol'])
                    if server is None:
                        raise RuntimeError('NoServerAvailable')
                    sid = str(uuid.uuid4())
                    conn.execute('INSERT INTO subscriptions(id,user_id,protocol,expires,state,server_id) VALUES (?,?,?,?,?,?)',
                        (sid,order['user_id'],order['protocol'],0,'pending',server['id']))
                    raw = conn.execute('SELECT * FROM subscriptions WHERE id=?',(sid,)).fetchone()
                sub = dict(raw)
                if conn.execute('SELECT 1 FROM vpn_access_changes WHERE subscription_id=? AND applied IS NULL',(sub['id'],)).fetchone():
                    raise RuntimeError('SubscriptionChangePending')
                if conn.execute("SELECT 1 FROM flow_owner_extensions WHERE subscription_id=? AND status='pending'", (sub['id'],)).fetchone():
                    raise RuntimeError('SubscriptionChangePending')
                if not sub['server_id']:
                    from . import flow_auto_provision
                    server = flow_auto_provision.node_for_unissued_grant(conn, sub)
                    if server is None:
                        raise RuntimeError('ServerBindingMissing')
                    # Persist the first binding before any panel call. A lost
                    # reply then retries this same node, identity and term.
                    conn.execute('UPDATE subscriptions SET server_id=? WHERE id=?',
                                 (server['id'], sub['id']))
                    sub['server_id'] = server['id']
                if sub['primary_key_state']=='rotating' or conn.execute("SELECT 1 FROM primary_rotations WHERE subscription_id=? AND state NOT IN ('completed','canceled')",(sub['id'],)).fetchone():
                    raise RuntimeError('PrimaryRotationPending')
                other=conn.execute("SELECT 1 FROM orders WHERE user_id=? AND protocol=? AND status='paid' AND id!=? AND target_expires IS NOT NULL AND method='hall_gift'",(order['user_id'],order['protocol'],order_id)).fetchone()
                if other and order['target_expires'] is None:
                    return
                target = order['target_expires']
                if order['kind']=='trial' and target and target<=int(time.time()):
                    conn.execute("UPDATE orders SET status='canceled' WHERE id=?",(order_id,))
                    conn.execute("UPDATE subscriptions SET state='expired',expires=? WHERE id=? AND state='pending'",(target,sub['id']))
                    return
                if target is None:
                    base = order['created'] if order['method']=='hall_gift' else int(time.time())
                    target = max(base,sub['expires']) + order['days']*86400
                    conn.execute('UPDATE orders SET target_expires=? WHERE id=?',(target,order_id))
            quota = sub['free_traffic_gb'] if order['kind']=='referral' else (order['free_traffic_gb'] if order['method']=='free' else 0)
            identity = primary_identity(sub)
            credential = sub.get('credential_id') or c.encrypt(identity)
            reissuing = sub['protocol'] == 'wg' and sub['state'] == 'revoked'
            if reissuing:
                # Older partially fulfilled orders may have re-enabled the revoked peer.
                if order['target_expires'] is not None and one(
                        'SELECT 1 FROM wgdashboard_keys WHERE server_id=? AND credential_id=?', (sub['server_id'], identity)):
                    await providers.disable({**sub, 'id': identity})
                identity = str(uuid.uuid5(uuid.NAMESPACE_URL, 'pushok:wg:order:' + order_id))
                credential = c.encrypt(identity)
            secret = await providers.provision({**sub, 'id':identity,'expires': target,'free_traffic_gb':quota})
            encrypted = c.encrypt(secret)
            device_secrets = []
            for device in all_rows("SELECT * FROM devices WHERE subscription_id=? AND state='active'",(sub['id'],)):
                value = await providers.provision({**sub,'wg_device_name':device.get('name'),'id':device_identity(device),'expires':target,'free_traffic_gb':quota})
                device_secrets.append((c.encrypt(value),target,device['id']))
            with db() as conn:
                conn.executemany("UPDATE devices SET secret=?,expires=?,error=NULL WHERE id=?",device_secrets)
                conn.execute("UPDATE subscriptions SET expires=?,state='active',secret=?,reminder=0,device_limit=?,credential_id=?,primary_key_state='active',rotation_error=NULL,access_source=?,free_traffic_gb=?,free_plan_id=?,free_auto_renew=?,free_max_renewals=?,free_renewals_used=? WHERE id=?",
                             (target, encrypted,sub['device_limit'] if order['kind']=='referral' else order['device_limit'],credential,sub['access_source'] if order['kind'] in ('referral','free_renewal') else order['kind'],sub['free_traffic_gb'] if order['kind']=='referral' else quota,
                      sub['free_plan_id'] if order['kind'] in ('referral','free_renewal') else (order['plan'] if order['method']=='free' else None),
                      sub['free_auto_renew'] if order['kind'] in ('referral','free_renewal') else (order['free_auto_renew'] if order['method']=='free' else 0),
                      sub['free_max_renewals'] if order['kind'] in ('referral','free_renewal') else (order['free_max_renewals'] if order['method']=='free' else 0),
                      sub['free_renewals_used']+1 if order['kind']=='free_renewal' else (sub['free_renewals_used'] if order['kind']=='referral' else 0),sub['id']))
                if order['protocol']=='wg' and order['kind'] not in ('referral','free_renewal'):
                    conn.execute('UPDATE vpn_renewal_choices SET assigned_name=NULL,plan_id=NULL,version=version+1 WHERE subscription_id=?',(sub['id'],))
                if reissuing:
                    conn.execute('DELETE FROM admin_subscription_revocations WHERE subscription_id=?', (sub['id'],))
                if order['protocol'] == 'wg':
                    from . import wg_fleet
                    wg_fleet.new_access(conn, sub['id'])
                    conn.execute("UPDATE flow_auto_grants SET state='superseded',error=NULL "
                                 "WHERE subscription_id=? AND state='pending'", (sub['id'],))
                conn.execute("UPDATE orders SET status='active',error=NULL WHERE id=?", (order_id,))
        except Exception as exc:
            # Do not persist remote responses, URLs, private keys or credentials in logs.
            error_code = issuance_error_code(exc) if order['protocol'] == 'wg' else type(exc).__name__
            attempts = order['attempts'] + 1
            execute('UPDATE orders SET attempts=?,next_attempt=?,error=? WHERE id=?',
                    (attempts, int(time.time()) + min(1800, 10 * 2 ** min(attempts, 8)),
                     error_code, order_id))
            log.warning('Provisioning retry order=%s error=%s', order_id, error_code)


async def process_primary_rotations_locked():
    for job in all_rows("SELECT * FROM primary_rotations WHERE state NOT IN ('completed','canceled') AND next_attempt<=? ORDER BY created,id LIMIT 50",(int(time.time()),)):
        sub=one('SELECT * FROM subscriptions WHERE id=?',(job['subscription_id'],))
        if sub['state']!='active' or sub['expires']<=time.time():
            execute("UPDATE primary_rotations SET state='canceling' WHERE id=?",(job['id'],));job['state']='canceling'
        try:
            old=c.decrypt(job['old_credential_id']);new=c.decrypt(job['new_credential_id'])
            if job['state']=='canceling':
                for identity in (old,new):await providers.disable({**sub,'id':identity})
                with db() as conn:
                    conn.execute("UPDATE subscriptions SET primary_key_state='revoked',secret=NULL,credential_id=?,rotation_error=NULL WHERE id=?",(job['new_credential_id'],sub['id']))
                    conn.execute("UPDATE primary_rotations SET state='canceled',error=NULL WHERE id=?",(job['id'],))
                    conn.execute("UPDATE orders SET next_attempt=0 WHERE user_id=? AND protocol=? AND status='paid'",(sub['user_id'],sub['protocol']))
                continue
            if job['state']=='revoking':
                await providers.disable({**sub,'id':old})
                execute("UPDATE primary_rotations SET state='issuing',error=NULL WHERE id=?",(job['id'],))
            value=await providers.provision({**sub,'id':new})
            secret=c.encrypt(value)
            with db() as conn:
                conn.execute("UPDATE subscriptions SET primary_key_state='active',credential_id=?,secret=?,rotation_error=NULL WHERE id=?",(job['new_credential_id'],secret,sub['id']))
                conn.execute("UPDATE primary_rotations SET state='completed',error=NULL WHERE id=?",(job['id'],))
                conn.execute("UPDATE orders SET next_attempt=0 WHERE user_id=? AND protocol=? AND status='paid'",(sub['user_id'],sub['protocol']))
        except Exception as exc:
            attempts=job['attempts']+1
            with db() as conn:
                conn.execute('UPDATE primary_rotations SET attempts=?,next_attempt=?,error=? WHERE id=?',(attempts,int(time.time())+min(1800,10*2**min(attempts,8)),type(exc).__name__,job['id']))
                conn.execute('UPDATE subscriptions SET rotation_error=? WHERE id=?',(type(exc).__name__,sub['id']))
            log.warning('Primary rotation retry id=%s error=%s',job['id'],type(exc).__name__)


async def process_rotations_locked():
    # Called only under the shared single-worker lock. Persist each remote phase.
    for job in all_rows("SELECT * FROM device_rotations WHERE state NOT IN ('completed','canceled') AND next_attempt<=? ORDER BY created,id LIMIT 50",(int(time.time()),)):
        device=one('SELECT * FROM devices WHERE id=?',(job['device_id'],))
        sub=one('SELECT * FROM subscriptions WHERE id=?',(device['subscription_id'],))
        if device['state']=='revoking' or sub['state']!='active' or sub['expires']<=time.time():
            execute("UPDATE device_rotations SET state='canceling' WHERE id=?",(job['id'],));job['state']='canceling'
        try:
            old_identity=c.decrypt(job['old_credential_id'])
            new_identity=c.decrypt(job['new_credential_id'])
            if job['state']=='canceling':
                # The new key may exist even if its provision response was lost.
                for identity in (old_identity,new_identity):
                    await providers.disable({**sub,'id':identity})
                with db() as conn:
                    conn.execute("UPDATE devices SET state='revoked',secret=NULL,error=NULL WHERE id=?",(device['id'],))
                    conn.execute("UPDATE device_rotations SET state='canceled',error=NULL WHERE id=?",(job['id'],))
                continue
            if job['state']=='revoking':
                await providers.disable({**sub,'id':old_identity})
                execute("UPDATE device_rotations SET state='issuing',error=NULL WHERE id=?",(job['id'],))
            value=await providers.provision({**sub,'wg_device_name':device.get('name'),'id':new_identity})
            secret=c.encrypt(value)
            with db() as conn:
                conn.execute("UPDATE devices SET state='active',credential_id=?,secret=?,expires=?,error=NULL WHERE id=?",
                    (job['new_credential_id'],secret,sub['expires'],device['id']))
                conn.execute("UPDATE device_rotations SET state='completed',error=NULL WHERE id=?",(job['id'],))
        except Exception as exc:
            attempts=job['attempts']+1
            with db() as conn:
                conn.execute('UPDATE device_rotations SET attempts=?,next_attempt=?,error=? WHERE id=?',
                    (attempts,int(time.time())+min(1800,10*2**min(attempts,8)),type(exc).__name__,job['id']))
                conn.execute('UPDATE devices SET error=? WHERE id=?',(type(exc).__name__,device['id']))
            log.warning('Rotation retry id=%s error=%s',job['id'],type(exc).__name__)


async def process_devices():
    # Durable queue; never create another identity after an ambiguous remote response.
    async with lock:
        await process_primary_rotations_locked()
        await process_rotations_locked()
        for device in all_rows("SELECT * FROM devices WHERE state IN ('pending','revoking') AND NOT EXISTS (SELECT 1 FROM device_rotations r WHERE r.device_id=devices.id AND r.state NOT IN ('completed','canceled')) AND next_attempt<=? ORDER BY created,id LIMIT 50",(int(time.time()),)):
            sub = one('SELECT * FROM subscriptions WHERE id=?',(device['subscription_id'],))
            if device['state']=='pending' and (sub['state']!='active' or sub['expires']<=time.time()):
                execute("UPDATE devices SET state='revoking',next_attempt=0 WHERE id=?",(device['id'],))
                device['state']='revoking'
            remote = {**sub,'wg_device_name':device.get('name'),'id':device_identity(device)}
            try:
                if device['state']=='revoking':
                    await providers.disable(remote)
                    execute("UPDATE devices SET state='revoked',secret=NULL,error=NULL WHERE id=?",(device['id'],))
                else:
                    value = await providers.provision(remote)
                    execute("UPDATE devices SET state='active',secret=?,expires=?,error=NULL WHERE id=?",(c.encrypt(value),sub['expires'],device['id']))
            except Exception as exc:
                attempts=device['attempts']+1
                execute('UPDATE devices SET attempts=?,next_attempt=?,error=? WHERE id=?',
                    (attempts,int(time.time())+min(1800,10*2**min(attempts,8)),type(exc).__name__,device['id']))
                log.warning('Device retry id=%s error=%s',device['id'],type(exc).__name__)


def enqueue_free_renewals(now):
    """Queue at most one renewal per expiring free subscription.

    Renewal does not spend an activation slot; it is capped by the original
    grant and never extends a subscription after switching to a paid plan.
    """
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        rows=conn.execute("""SELECT * FROM subscriptions
            WHERE state='active' AND free_auto_renew=1
              AND free_max_renewals>free_renewals_used
              AND free_plan_id IS NOT NULL AND expires<=?""",(now+60,)).fetchall()
        for row in rows:
            sub=dict(row)
            plan=conn.execute('SELECT enabled,is_free FROM plans WHERE id=?',(sub['free_plan_id'],)).fetchone()
            if not plan or not plan['enabled'] or not plan['is_free']:
                continue
            exists=conn.execute("""SELECT 1 FROM orders WHERE user_id=? AND protocol=?
                AND kind='free_renewal' AND status='paid'""",
                (sub['user_id'],sub['protocol'])).fetchone()
            if exists:continue
            initial=conn.execute("""SELECT * FROM orders WHERE user_id=? AND protocol=?
                AND plan=? AND method='free' AND kind='purchase' AND status='active'
                ORDER BY created,id LIMIT 1""",
                (sub['user_id'],sub['protocol'],sub['free_plan_id'])).fetchone()
            if not initial:continue
            # A newer paid checkout takes precedence over an automatic free
            # extension, even while that payment/provisioning is still pending.
            paid=conn.execute("""SELECT 1 FROM orders
                WHERE user_id=? AND protocol=? AND kind='purchase'
                  AND method!='free' AND status IN ('pending','paid','active')
                  AND created>=? LIMIT 1""",
                (sub['user_id'],sub['protocol'],initial['created'])).fetchone()
            if paid:continue
            conn.execute("""INSERT INTO orders (
                id,user_id,protocol,plan,days,amount,created,currency,method,
                plan_version,plan_name,device_limit,base_amount,discount,
                status,kind,free_traffic_gb,free_auto_renew,free_max_renewals)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (str(uuid.uuid4()),sub['user_id'],sub['protocol'],initial['plan'],
                 initial['days'],0,now,initial['currency'],'free',
                 initial['plan_version'],initial['plan_name'],sub['device_limit'],0,0,
                 'paid','free_renewal',sub['free_traffic_gb'],1,sub['free_max_renewals']))


async def disable_subscription_peers(sub):
    if sub['protocol'] == 'wg':
        from . import wg_fleet
        await wg_fleet.revoke_placements(sub, include_primary=False)
    for device in all_rows("SELECT * FROM devices WHERE subscription_id=? AND state='active'",(sub['id'],)):
        await providers.disable({**sub,'wg_device_name':device.get('name'),'id':device_identity(device),'expires':device['expires']})
    await providers.disable({**sub,'id':primary_identity(sub)})
    if sub['protocol']=='wg':
        with db() as conn:
            wg_fleet.confirmed_primary_revocation(conn,sub['id'])


async def tick():
    now = int(time.time())
    enqueue_free_renewals(now)
    # Legacy link requests are idempotent and expire. A new transaction POST
    # can have succeeded even if its response was lost: keep that order until
    # verified reconciliation instead of permitting a duplicate transaction.
    execute("""UPDATE orders SET status='canceled'
        WHERE method='platega' AND status='pending' AND payment_id IS NULL AND created<=?
        AND NOT EXISTS (SELECT 1 FROM platega_checkout_attempts a
            WHERE a.order_id=orders.id AND a.api='transaction')""",
        (now - int(platega.LINK_LIFETIME.total_seconds()) - 3600,))
    for order in all_rows("SELECT * FROM orders WHERE status='pending' AND method IN ('yookassa','sbp','platega') AND payment_id IS NOT NULL AND next_attempt<=? ORDER BY next_attempt,created LIMIT 50", (now,)):
        execute('UPDATE orders SET next_attempt=? WHERE id=?', (now + 60, order['id']))
        try:
            await reconcile_payment(order)
        except Exception as exc:
            log.warning('Payment poll error=%s', type(exc).__name__)
    for order in all_rows("SELECT id FROM orders WHERE status='paid' ORDER BY (kind='trial') DESC,created,id"):
        # A failed renewal blocks later renewals of the same subscription until it succeeds.
        current = one('SELECT * FROM orders WHERE id=?', (order['id'],))
        previous = one("SELECT id FROM orders WHERE user_id=? AND protocol=? AND status='paid' AND ((kind='trial' AND ?!='trial') OR ((kind='trial')=(?='trial') AND (created<? OR (created=? AND id<?))))",
                       (current['user_id'],current['protocol'],current['kind'],current['kind'],current['created'],current['created'],current['id']))
        if not previous:
            await fulfill(order['id'])
    async with lock:
        from .premium import NO_EXPIRY
        for sub in all_rows("SELECT * FROM subscriptions WHERE state='active' AND expires<=? AND expires!=?", (now,NO_EXPIRY)):
            try:
                await disable_subscription_peers(sub)
                execute("UPDATE subscriptions SET state='expired' WHERE id=?", (sub['id'],))
            except Exception as exc:
                log.warning('Expiry retry subscription=%s error=%s', sub['id'], type(exc).__name__)
    from . import premium
    await premium.resume_pending()
    await process_devices()
    from . import flow_auto_provision
    await flow_auto_provision.process_pending()
    await notify_customers(now)
    with db() as conn:
        conn.execute('DELETE FROM sessions WHERE expires<?', (now,))
        conn.execute('DELETE FROM tickets WHERE expires<?', (now,))
        conn.execute('DELETE FROM shop_id_requests WHERE expires<=?',(now,))


async def send_service_notice(tg_id,text):
    import hmac
    import json
    import os
    import re
    key=os.getenv('FLOW_SHOP_BRIDGE_SECRET','')
    if not re.fullmatch('[0-9a-f]{64}',key):raise RuntimeError('CabinetNoticeBridgeUnavailable')
    raw=json.dumps({'chat_id':tg_id,'text':text},ensure_ascii=False,separators=(',',':')).encode()
    stamp=str(int(time.time()))
    signature=hmac.digest(bytes.fromhex(key),b'pushok-shop-telegram-notice-v1:'+stamp.encode()+b':'+raw,'sha256').hex()
    async with httpx.AsyncClient(timeout=15,trust_env=False,follow_redirects=False) as client:
        result=await client.post('https://pushok.shop/api/v1/vpn/shop-service-message',content=raw,
            headers={'Content-Type':'application/json','X-Pushok-Management':stamp+':'+signature})
        result.raise_for_status()
        if result.json()!={'sent':True}:raise RuntimeError('CabinetNoticeUnconfirmed')


async def notify_customers(now):
    try:
        policy=runtime_settings.get('notifications')
    except Exception as exc:
        # Ошибка настройки рассылки не блокирует выдачу, истечение и очистку сеансов.
        log.warning('Notification settings unavailable: %s',type(exc).__name__)
        return
    if policy['order_ready_enabled']:
        for order in all_rows("SELECT o.*,u.telegram_id FROM orders o JOIN users u ON u.id=o.user_id WHERE o.status='active' AND o.notified=0 AND u.telegram_id IS NOT NULL AND NOT (o.protocol='wg' AND EXISTS (SELECT 1 FROM flow_bridge_identities b WHERE b.shop_user_id=o.user_id))"):
            message=policy['trial_text'] if order['kind']=='trial' else policy['bonus_text'] if order['kind']=='referral' else policy['purchase_text']
            try:
                await send_service_notice(order['telegram_id'],message)
                execute('UPDATE orders SET notified=1 WHERE id=?',(order['id'],))
            except Exception:
                pass
    if policy['expiry_enabled']:
        for sub in all_rows("SELECT s.*,u.telegram_id FROM subscriptions s JOIN users u ON u.id=s.user_id WHERE s.state='active' AND s.expires>? AND s.expires<? AND s.reminder=0 AND u.telegram_id IS NOT NULL AND NOT (s.protocol='wg' AND EXISTS (SELECT 1 FROM flow_bridge_identities b WHERE b.shop_user_id=s.user_id))",(now,now+policy['expiry_hours']*3600)):
            try:
                await send_service_notice(sub['telegram_id'],policy['expiry_text'])
                # Не отмечаем напоминание нового срока, если подписку продлили во время отправки.
                execute('UPDATE subscriptions SET reminder=1 WHERE id=? AND expires=?',(sub['id'],sub['expires']))
            except Exception:
                pass


async def worker():
    while True:
        try:
            await worker_iteration()
        except Exception as exc:
            log.error('Worker iteration error=%s', type(exc).__name__)
        await asyncio.sleep(15)


def bot_menu(user_id):
    return menu_editor.keyboard(user_id, ticket)


async def open_support_chat(tg_id):
    await send(tg_id,'🐾 Вопросы о подключении, подписке и тарифах принимает Pushok ИИ.',
               reply_markup={'inline_keyboard':[[{'text':'Открыть Pushok ИИ','url':'https://pushok.shop/ai-support'}]]})


async def send_shop_info(tg_id, section):
    settings = shop_settings.public()
    text = settings['support'] if section == 'support' else (
        settings['terms'] or 'Условия продажи ещё не заполнены владельцем магазина.')
    # Не более 4000 единиц UTF-16, включая emoji.
    for start in range(0, len(text), 2000):
        await send(tg_id, text[start:start + 2000])


async def answer_info_callback(query):
    sender = query.get('from') or {}
    message = query.get('message') or {}
    chat = message.get('chat') or {}
    tg_id = sender.get('id')
    action = query.get('data')
    valid = (type(tg_id) is int and tg_id > 0 and not sender.get('is_bot')
             and chat.get('type') == 'private' and chat.get('id') == tg_id
             and message.get('date') != 0 and action in ('shop:support', 'shop:terms'))
    if query.get('id') and c.BOT_TOKEN:
        try:
            async with httpx.AsyncClient(timeout=8) as client:
                response = await client.post(
                    'https://api.telegram.org/bot' + c.BOT_TOKEN + '/answerCallbackQuery',
                    json={'callback_query_id': query['id'],
                          **({} if valid else {'text': 'Откройте меню командой /start.'})})
                response.raise_for_status()
                if not response.json().get('ok'):
                    raise RuntimeError('Telegram callback acknowledgement failed')
        except Exception as exc:
            # Просроченное подтверждение кнопки не блокирует следующие обновления.
            log.warning('Callback acknowledgement error=%s', type(exc).__name__)
    if valid:
        if action=='shop:terms':
            await send_shop_info(tg_id,'terms')
        else:
            await open_support_chat(tg_id)


class BotOwnershipError(RuntimeError):
    """Permanent operator-action error, without Telegram credentials."""


async def verify_shop_bot(client):
    api = 'https://api.telegram.org/bot' + c.BOT_TOKEN + '/'
    response = await client.post(api+'getMe', json={})
    response.raise_for_status()
    data = response.json()
    me = data.get('result') if isinstance(data, dict) and data.get('ok') is True else None
    if not isinstance(me, dict) or not isinstance(me.get('username'), str) or not me['username'].strip():
        raise BotOwnershipError('Telegram bot identity not verified')
    if me['username'].strip().lstrip('@').casefold() in {'pushok_app', 'mtproxy_pushok_bot'}:
        raise BotOwnershipError('Reserved central Pushok bot')
    response = await client.post(api+'getWebhookInfo', json={})
    response.raise_for_status()
    data = response.json()
    hook = data.get('result') if isinstance(data, dict) and data.get('ok') is True else None
    if not isinstance(hook, dict) or not isinstance(hook.get('url'), str) or hook['url']:
        raise BotOwnershipError('Telegram webhook belongs to another consumer')


async def bot_loop():
    saved = one("SELECT value FROM meta WHERE key='bot_offset'")
    offset = int(saved['value']) if saved else 0
    verified = False
    while True:
        try:
            async with httpx.AsyncClient(timeout=40) as client:
                if not verified:
                    await verify_shop_bot(client)
                    verified = True
                r = await client.post('https://api.telegram.org/bot' + c.BOT_TOKEN + '/getUpdates',
                                      json={'offset': offset, 'timeout': 25, 'allowed_updates': ['message', 'pre_checkout_query', 'callback_query']})
                if r.status_code == 409:
                    raise BotOwnershipError('Telegram polling conflict')
                r.raise_for_status()
                data = r.json()
                if isinstance(data, dict) and data.get('error_code') == 409:
                    raise BotOwnershipError('Telegram polling conflict')
                if not data.get('ok'):
                    raise RuntimeError('Telegram polling failed')
                # Answer time-sensitive pre-checkout updates before sending ordinary replies.
                for update in data['result']:
                    if 'pre_checkout_query' in update:
                        await answer_checkout(update['pre_checkout_query'])
                for update in data['result']:
                    if 'callback_query' in update:
                        await answer_info_callback(update['callback_query'])
                    msg = update.get('message', {})
                    if msg.get('chat', {}).get('type') == 'private' and not msg.get('from', {}).get('is_bot'):
                        tg_id = msg['from']['id']
                        if msg.get('successful_payment'):
                            try:
                                record_stars(tg_id, msg['successful_payment'])
                            except Exception as exc:
                                log.error('Stars payment requires review error=%s', type(exc).__name__)
                            offset = update['update_id'] + 1
                            execute("INSERT OR REPLACE INTO meta VALUES ('bot_offset',?)", (str(offset),))
                            continue
                        text = msg.get('text', '').split('@')[0].split(' ')[0]
                        if text in ('/start', '/buy', '/account'):
                            user = telegram_account(tg_id)
                            await send(tg_id, 'Pushok VPN 🐾\nВыберите тариф, оплатите и получите подключение.\nСсылка входа в браузере одноразовая и действует 5 минут.',
                                       reply_markup=bot_menu(user['id']))
                        elif text in ('/terms','/paysupport'):
                            await send_shop_info(tg_id,'terms' if text=='/terms' else 'support')
                        else:
                            await open_support_chat(tg_id)
                    offset = update['update_id'] + 1
                    execute("INSERT OR REPLACE INTO meta VALUES ('bot_offset',?)", (str(offset),))
        except BotOwnershipError:
            log.error('Shop Telegram polling stopped: reserved bot, webhook or competing consumer. Check configuration; restart after correction.')
            return
        except Exception as exc:
            log.warning('Bot polling error=%s', type(exc).__name__)
            await asyncio.sleep(5)



def stars_match(order, tg_id, payment):
    owner = one('SELECT telegram_id FROM users WHERE id=?', (order['user_id'],)) if order else None
    return bool(order and owner and order['method'] == 'stars' and order['currency'] == 'XTR'
                and owner['telegram_id'] == tg_id and payment.get('currency') == 'XTR'
                and payment.get('total_amount') == order['amount'])


def reserve_checkout(query):
    from . import premium
    order = one('SELECT * FROM orders WHERE id=?', (query.get('invoice_payload', ''),))
    if order and order['protocol']=='wg' and premium.checkout_blocked(order['user_id']):
        return False
    if not stars_match(order, query.get('from', {}).get('id'), query):
        return False
    if order['status'] == 'checkout' and order['checkout_id'] == query['id']:
        return True
    with db() as conn:
        return conn.execute("UPDATE orders SET status='checkout',checkout_id=? WHERE id=? AND status='pending'",
                            (query['id'], order['id'])).rowcount == 1


async def answer_checkout(query):
    ok = reserve_checkout(query)
    async with httpx.AsyncClient(timeout=8) as client:
        r = await client.post('https://api.telegram.org/bot' + c.BOT_TOKEN + '/answerPreCheckoutQuery',
                              json={'pre_checkout_query_id': query['id'], 'ok': ok,
                                    **({} if ok else {'error_message': 'Заказ уже обработан или недоступен. Создайте новый заказ.'})})
        r.raise_for_status()
        if not r.json().get('ok'):
            raise RuntimeError('Telegram checkout response failed')


def record_stars(tg_id, payment):
    order = one('SELECT * FROM orders WHERE id=?', (payment.get('invoice_payload', ''),))
    if not stars_match(order, tg_id, payment) or not payment.get('telegram_payment_charge_id'):
        raise RuntimeError('Stars payment mismatch')
    with db() as conn:
        # Only authenticated getUpdates results reach this function. Replayed events do not add days.
        changed=conn.execute("UPDATE orders SET status='paid',payment_id=?,next_attempt=0 WHERE id=? AND status IN ('pending','checkout')",
                     (payment['telegram_payment_charge_id'], order['id'])).rowcount
        if changed:referrals.award_locked(conn,order['id'])
