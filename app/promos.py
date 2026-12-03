"""Discounts use integer currency units. One code reserves one order per account."""
import json
import re
import time
import uuid
from typing import Literal
from fastapi import HTTPException
from pydantic import BaseModel,Field,field_validator
from . import config as c, protocols, runtime_settings, payment_policy, platega
from .db import db,all_rows

class CouponFields(BaseModel):
    model_config={'extra':'forbid'}
    percent: int=Field(ge=1,le=90,strict=True)
    enabled: bool=Field(default=False,strict=True)
    expires_at: int=Field(default=0,ge=0,le=4102444800,strict=True)
    max_uses: int=Field(default=100,ge=1,le=100000,strict=True)
    plan_id: str | None=Field(default=None,max_length=32,pattern=r'^[a-z][a-z0-9_-]*$')
    protocol: Literal['all','xui','wg','vmess','hysteria2','tuic']='all'

class CouponCreate(CouponFields):
    code: str=Field(min_length=4,max_length=32,pattern=r'^[A-Z0-9][A-Z0-9_-]{3,31}$')
    @field_validator('code',mode='before')
    @classmethod
    def normalize(cls,value):return value.strip().upper() if isinstance(value,str) else value

class CouponUpdate(CouponFields):
    version: int=Field(ge=1,strict=True)

class Quote(BaseModel):
    model_config={'extra':'forbid'}
    plan: str=Field(min_length=1,max_length=32,pattern=r'^[a-z][a-z0-9_-]*$')
    protocol: protocols.SalesProtocol
    plan_version: int=Field(ge=1,strict=True)
    promo_code: str | None=Field(default=None,min_length=1,max_length=32)


def normalize(value):
    if value is None:return None
    value=value.strip().upper()
    if not re.fullmatch(r'[A-Z0-9][A-Z0-9_-]{3,31}',value):raise HTTPException(422,'Проверьте промокод: 4–32 латинских символа, цифры, дефис или подчёркивание')
    return value


def listing():
    return [{**row,'enabled':bool(row['enabled'])} for row in all_rows('SELECT c.*,(SELECT count(*) FROM coupon_uses u WHERE u.coupon_id=c.id) AS used FROM coupons c ORDER BY created DESC,id')]


def validate_scope(conn,data):
    if data.plan_id and not conn.execute('SELECT 1 FROM plans WHERE id=?',(data.plan_id,)).fetchone():raise HTTPException(422,'Тариф для промокода не найден')


def create(data):
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE');validate_scope(conn,data)
        if conn.execute('SELECT 1 FROM coupons WHERE code=?',(data.code,)).fetchone():raise HTTPException(409,'Такой промокод уже существует')
        cid=str(uuid.uuid4());now=int(time.time())
        conn.execute('INSERT INTO coupons(id,code,percent,enabled,expires_at,max_uses,plan_id,protocol,created,updated) VALUES (?,?,?,?,?,?,?,?,?,?)',
            (cid,data.code,data.percent,int(data.enabled),data.expires_at,data.max_uses,data.plan_id,data.protocol,now,now))
        row=dict(conn.execute('SELECT * FROM coupons WHERE id=?',(cid,)).fetchone())
        conn.execute('INSERT INTO coupon_changes(coupon_id,created,before_data,after_data) VALUES (?,?,?,?)',(cid,now,'null',json.dumps(row)))
    return next(p for p in listing() if p['id']==cid)


def update(cid,data):
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE');raw=conn.execute('SELECT * FROM coupons WHERE id=?',(cid,)).fetchone()
        if not raw:raise HTTPException(404,'Промокод не найден')
        before=dict(raw)
        if before['version']!=data.version:raise HTTPException(409,'Промокод изменён. Обновите список.')
        validate_scope(conn,data)
        if all(before[key]==value for key,value in data.model_dump(exclude={'version'}).items()):return next(p for p in listing() if p['id']==cid)
        conn.execute('UPDATE coupons SET percent=?,enabled=?,expires_at=?,max_uses=?,plan_id=?,protocol=?,version=version+1,updated=? WHERE id=?',
            (data.percent,int(data.enabled),data.expires_at,data.max_uses,data.plan_id,data.protocol,int(time.time()),cid))
        after=dict(conn.execute('SELECT * FROM coupons WHERE id=?',(cid,)).fetchone())
        conn.execute('INSERT INTO coupon_changes(coupon_id,created,before_data,after_data) VALUES (?,?,?,?)',(cid,after['updated'],json.dumps(before),json.dumps(after)))
    return next(p for p in listing() if p['id']==cid)


def quote_locked(conn,data,user):
    raw=conn.execute('SELECT * FROM plans WHERE id=? AND enabled=1',(data.plan,)).fetchone()
    if not raw:raise HTTPException(409,'Тариф больше недоступен')
    plan=dict(raw)
    if plan['version']!=data.plan_version:raise HTTPException(409,'Условия тарифа изменились. Рассчитайте стоимость заново.')
    stars = payment_policy.uses_stars(user)
    base=0 if plan['is_free'] else (plan['stars'] if stars else plan['price']);code=normalize(data.promo_code)
    if base == 0 and code:raise HTTPException(422,'К бесплатному тарифу промокод не применяется')
    coupon=None;discount=0
    if code:
        raw=conn.execute('SELECT * FROM coupons WHERE code=?',(code,)).fetchone()
        if not raw:raise HTTPException(409,'Промокод недоступен или исчерпан')
        coupon=dict(raw)
        if code==c.PARTNER_PROMO_CODE:
            grant=conn.execute('SELECT 1 FROM partner_events WHERE telegram_id=? AND promo_code=? AND expires_at>? LIMIT 1',
                (user['telegram_id'] or 0,code,int(time.time()))).fetchone() if user['telegram_id'] else None
            if not grant:raise HTTPException(409,'Промокод недоступен или исчерпан')
        if (not coupon['enabled'] or (coupon['expires_at'] and coupon['expires_at']<=time.time())
            or coupon['plan_id'] not in (None,plan['id']) or coupon['protocol'] not in ('all',data.protocol)
            or conn.execute('SELECT count(*) FROM coupon_uses WHERE coupon_id=?',(coupon['id'],)).fetchone()[0]>=coupon['max_uses']):
            raise HTTPException(409,'Промокод недоступен или исчерпан')
        if conn.execute('SELECT 1 FROM coupon_uses WHERE coupon_id=? AND user_id=?',(coupon['id'],user['id'])).fetchone():
            raise HTTPException(409,'Этот код уже использован аккаунтом. Откройте заказ в истории.')
        discount=base*coupon['percent']//100
    amount=max(0,base-discount)
    if base and payment_policy.method_for(user, conn) == 'platega':
        if base > platega.MAX_RUB:
            raise HTTPException(422,'Стоимость тарифа для Platega не должна превышать 10 000 ₽.')
        if amount and not platega.MIN_RUB <= amount <= platega.MAX_RUB:
            raise HTTPException(422,'Сумма оплаты через Platega должна быть от 1 до 10 000 ₽.')
    result={'plan':plan['id'],'plan_name':plan['name'],'days':plan['days'],'device_limit':plan['device_limit'],
        'free_traffic_gb':plan['free_traffic_gb'] if plan['is_free'] else 0,
        'free_auto_renew':int(plan['free_auto_renew']) if plan['is_free'] else 0,
        'free_max_renewals':plan['free_max_renewals'] if plan['is_free'] else 0,
        'plan_version':plan['version'],'protocol':data.protocol,'currency':'XTR' if stars else 'RUB',
        'base_amount':base,'amount':amount,'discount':base-amount,'promo_code':code,
        'promo_version':coupon['version'] if coupon else None,'promo_percent':coupon['percent'] if coupon else None}
    return result,coupon


def quote(data,user):
    with db() as conn:
        conn.execute('BEGIN')
        runtime_settings.require_sale(conn,user,data.protocol)
        selected=conn.execute('SELECT is_free FROM plans WHERE id=? AND enabled=1',(data.plan,)).fetchone()
        if not selected or not selected['is_free']:
            payment_policy.require_new(conn,user,payment_policy.method_for(user,conn))
        return quote_locked(conn,data,user)[0]


def make_order(data,user,method,email,*,order_id=None,channel='shop'):
    if channel not in ('shop', 'vpn'):
        raise ValueError('Unknown sales channel')
    def same_channel(conn, order):
        dedicated = conn.execute('SELECT 1 FROM vpn_miniapp_orders WHERE order_id=?', (order['id'],)).fetchone()
        if bool(dedicated) != (channel == 'vpn'):
            raise HTTPException(409, 'Заказ оформлен в другом кабинете. Проверьте историю платежей.')
    code=normalize(data.promo_code)
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        if order_id is not None:
            old=conn.execute('SELECT * FROM orders WHERE id=?',(order_id,)).fetchone()
            if old:
                same_channel(conn, old)
                expected=(user['id'],data.protocol,data.plan,data.plan_version,method,data.quoted_amount,data.quote_currency)
                if tuple(old[k] for k in ('user_id','protocol','plan','plan_version','method','amount','currency'))!=expected:
                    raise HTTPException(409,'Условия заказа изменились')
                return dict(old)
        if code:
            previous=conn.execute('SELECT o.* FROM coupon_uses u JOIN coupons c ON c.id=u.coupon_id JOIN orders o ON o.id=u.order_id WHERE u.user_id=? AND c.code=?',(user['id'],code)).fetchone()
            if previous:
                same_channel(conn, previous)
                order=dict(previous)
                expected=(data.plan,data.protocol,data.plan_version,method,data.promo_version,data.quoted_amount,data.quote_currency)
                actual=tuple(order[k] for k in ('plan','protocol','plan_version','method','promo_version','amount','currency'))
                if expected!=actual or order['status']=='canceled':raise HTTPException(409,'Этот код уже использован. Откройте заказ в истории.')
                return order
        result,coupon=quote_locked(conn,data,user)
        if result['amount']==0:method='free'
        if code and (data.promo_version is None or data.quoted_amount is None or data.quote_currency is None):
            raise HTTPException(409,'Сначала рассчитайте скидку и подтвердите итоговую сумму')
        if code and data.promo_version!=result['promo_version']:raise HTTPException(409,'Условия промокода изменились. Рассчитайте скидку заново.')
        if data.quoted_amount is not None and data.quoted_amount!=result['amount']:raise HTTPException(409,'Итоговая сумма изменилась. Рассчитайте стоимость заново.')
        if data.quote_currency is not None and data.quote_currency!=result['currency']:raise HTTPException(409,'Валюта изменилась. Рассчитайте стоимость заново.')
        if not code and order_id is None:
            if data.promo_version is not None:raise HTTPException(422,'Версия промокода указана без кода')
            now = int(time.time())
            retry_start = now - (int(platega.LINK_LIFETIME.total_seconds()) if method == 'platega' else 1800)
            issuer = None
            if channel == 'vpn':
                from . import vpn_sales
                issuer = vpn_sales.bot_id()
            previous = conn.execute("""SELECT * FROM orders WHERE user_id=? AND protocol=? AND plan=? AND method=? AND currency=?
                AND plan_version=? AND promo_id IS NULL AND kind='purchase' AND status='pending'
                AND (created>? OR (method='platega' AND (payment_id IS NOT NULL OR EXISTS(
                    SELECT 1 FROM platega_checkout_attempts a WHERE a.order_id=orders.id AND a.api='transaction'))))
                AND EXISTS(SELECT 1 FROM vpn_miniapp_orders v WHERE v.order_id=orders.id)=?
                AND (? IS NULL OR EXISTS(SELECT 1 FROM vpn_miniapp_orders v
                    WHERE v.order_id=orders.id AND v.bot_id=?))
                ORDER BY created DESC,id LIMIT 1""",
                (user['id'],data.protocol,data.plan,method,result['currency'],data.plan_version,retry_start,int(channel=='vpn'),issuer,issuer)).fetchone()
            if previous:return dict(previous)
        if method == 'platega':
            unresolved = conn.execute("""SELECT o.id FROM orders o
                JOIN platega_checkout_attempts a ON a.order_id=o.id
                WHERE o.user_id=? AND o.method='platega' AND o.status='pending'
                AND o.payment_id IS NULL AND a.api='transaction' LIMIT 1""",
                (user['id'],)).fetchone()
            if unresolved:
                raise HTTPException(409, 'Проверяем ранее созданный платёж. Перед новой оплатой обратитесь в поддержку и укажите заказ ' + unresolved['id'] + '.')
        runtime_settings.require_sale(conn,user,data.protocol)
        if method=='free':
            active=conn.execute("SELECT 1 FROM subscriptions WHERE user_id=? AND protocol=? AND state='active' AND expires>?",
                (user['id'],data.protocol,int(time.time()))).fetchone()
            if active:
                raise HTTPException(409,'У вас уже есть действующая подписка этого протокола.')
            if result['free_traffic_gb'] and data.protocol not in ('xui','vmess'):
                raise HTTPException(409,'Лимит трафика бесплатного тарифа поддерживается только для 3x-ui.')
            free_plan=conn.execute('SELECT free_activation_limit FROM plans WHERE id=?',(data.plan,)).fetchone()
            if free_plan['free_activation_limit']:
                claims=conn.execute("SELECT count(*) FROM orders WHERE plan=? AND method='free' AND kind='purchase' AND status!='canceled'",(data.plan,)).fetchone()[0]
                if claims>=free_plan['free_activation_limit']:
                    raise HTTPException(409,'Все бесплатные активации этого тарифа использованы.')
            # One free grant per account, tariff and protocol. Prevent endlessly
            # extending an active connection through repeated zero-value orders.
            existing=conn.execute("SELECT 1 FROM orders WHERE user_id=? AND protocol=? AND plan=? AND method='free' AND status!='canceled' LIMIT 1",
                (user['id'],data.protocol,data.plan)).fetchone()
            if existing:raise HTTPException(409,'Бесплатный тариф уже получен. Проверьте подписку в кабинете.')
        else:
            payment_policy.require_new(conn,user,method,getattr(data,'payment_policy_version',None))
        oid=order_id or str(uuid.uuid4());now=int(time.time())
        conn.execute('INSERT INTO orders(id,user_id,protocol,plan,days,amount,created,receipt_email,currency,method,plan_version,plan_name,device_limit,base_amount,discount,promo_id,promo_code,promo_version,promo_percent,status,free_traffic_gb,free_auto_renew,free_max_renewals) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            (oid,user['id'],data.protocol,data.plan,result['days'],result['amount'],now,email,result['currency'],method,result['plan_version'],result['plan_name'],result['device_limit'],result['base_amount'],result['discount'],coupon['id'] if coupon else None,code,result['promo_version'],result['promo_percent'],'paid' if method=='free' else 'pending',result['free_traffic_gb'],result['free_auto_renew'],result['free_max_renewals']))
        if channel == 'vpn':
            from . import vpn_sales
            conn.execute('INSERT INTO vpn_miniapp_orders(order_id,bot_id) VALUES (?,?)', (oid,vpn_sales.bot_id()))
        if coupon:conn.execute('INSERT INTO coupon_uses(coupon_id,user_id,order_id,created) VALUES (?,?,?,?)',(coupon['id'],user['id'],oid,now))
        return dict(conn.execute('SELECT * FROM orders WHERE id=?',(oid,)).fetchone())
