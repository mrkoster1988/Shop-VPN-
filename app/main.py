import asyncio
import base64
import hashlib
import secrets
import io
import json
import logging
import os
import re
import sqlite3
import time
import uuid
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Literal
from uuid import UUID
from urllib.parse import urlsplit, quote, quote_from_bytes
import qrcode
from fastapi import FastAPI, Depends, HTTPException, Request, Query, Path as APIPath, BackgroundTasks
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from pydantic import BaseModel, Field, field_validator, ValidationError, model_validator
from starlette.applications import Starlette
from starlette.routing import Mount
from . import ads_bookings as bookings, ads_finance as finance
from . import bank_review, platega, vpn_miniapp, vpn_portal, vpn_sales, vpn_flow_handoff
from . import wg_client_platform
from . import support as support_cases
from . import shop_settings, runtime_settings, payment_policy, shop_finance, platforms, protocols, bot_menu as menu_editor, payment_events
from . import config as c, providers, service, servers, server_routing, trials, promos, referrals, diagnostics, order_progress, ads, ads_placements as placements
from .db import init_db, db, one, execute, all_rows, insert_user
from .security import current_user, admin, session, browser_session, password_hash, password_valid, digest, telegram_user
from .rate_limit import SlidingWindowRateLimiter
from .request_body_limit import RequestBodyDisconnectGuard, RequestBodyLimitMiddleware
from . import miniapp_vpn, cabinet_stars, cabinet_vpn, cabinet_notices, flow_guests
from . import staff, staff_permissions, mail, partner, commerce_analytics, updates, update_install, flow_wireguard, flow_auto_provision, flow_identity_bridge, flow_bridge_recovery, flow_owner_extension, pushok_identity, flow_wireguard_devices, admin_cleanup, admin_user_cleanup, wg_peer_diagnostics, mtproxy_web_login

logging.basicConfig(level=logging.INFO)
# Telegram credentials are embedded in its API URL: never log HTTP request URLs.
logging.getLogger('httpx').setLevel(logging.WARNING)
logging.getLogger('httpcore').setLevel(logging.WARNING)
STATIC = Path(__file__).parent / 'static'
# Content fingerprints prevent older cached CSS/JS from surviving a deployment.
ASSET_VERSIONS = {name: hashlib.sha256((STATIC / name).read_bytes()).hexdigest()[:16]
                  for name in ('style.css', 'storefront.css', 'admin.js', 'app.js', 'flow-links.js',
                               'wg-fleet.js', 'wg-fleet.css', 'observer-hosts.js', 'observer-hosts.css',
                               'vpn-miniapp.css', 'vpn-miniapp.js')}
OBSERVER_HOST_POLL = '/api/admin/wg-fleet/observer-hosts/poll'
OBSERVER_HOST_BODY_LIMIT = 512 * 1024

@asynccontextmanager
async def lifespan(app):
    init_db()
    c.cipher()  # Fail before accepting purchases if encryption is not configured.
    mail.validate_configuration()
    if len(c.ADMIN_TOKEN) < 32:
        raise RuntimeError('ADMIN_TOKEN must contain at least 32 characters')
    if c.PAYMENT_MODE not in payment_policy.METHODS:
        raise RuntimeError('PAYMENT_MODE must be manual, yookassa, sbp or platega')
    if c.PAYMENT_MODE in ('yookassa', 'sbp') and not all(os.getenv(k) for k in ('YOOKASSA_SHOP_ID', 'YOOKASSA_SECRET')):
        raise RuntimeError('Configure YooKassa credentials')
    if c.PAYMENT_MODE == 'platega' and not platega.configured():
        raise RuntimeError('Configure Platega credentials and HTTPS')
    try:
        servers.import_environment()
    except Exception:
        raise RuntimeError('Server registry import failed; check legacy provider settings') from None
    service.reset_health()
    tasks = []
    if os.getenv('BACKGROUND_TASKS', 'true') == 'true' and os.getenv('MAINTENANCE_MODE')!='true':
        from . import flow_presence
        from . import wg_fleet
        tasks.append(asyncio.create_task(wg_fleet.worker()))
        tasks.append(asyncio.create_task(wg_fleet.dns_worker()))
        tasks.append(asyncio.create_task(flow_presence.worker()))
        tasks.append(asyncio.create_task(service.worker()))
        tasks.append(asyncio.create_task(updates.worker()))
        tasks.append(asyncio.create_task(server_routing.worker()))
        if c.BOT_TOKEN:
            tasks.append(asyncio.create_task(service.bot_loop()))
        if vpn_miniapp.enabled():
            tasks.append(asyncio.create_task(vpn_sales.worker()))
    yield
    for task in tasks:
        task.cancel()
    for task in tasks:
        with suppress(asyncio.CancelledError):
            await task

app = FastAPI(title='Pushok VPN', lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
# Registered before safety below, so rate/CSRF/maintenance admission stays
# outside the bounded body read. Routing and mutation happen only afterward.
app.add_middleware(RequestBodyLimitMiddleware, post_limits={
    OBSERVER_HOST_POLL: OBSERVER_HOST_BODY_LIMIT,
    c.BASE_PATH + OBSERVER_HOST_POLL: OBSERVER_HOST_BODY_LIMIT,
})
from . import wg_fleet_management, wg_fleet_endpoint_probes, flow_wireguard_v2, flow_connectivity
from . import wg_reset_grants
app.include_router(wg_reset_grants.router)
app.include_router(wg_fleet_management.router)
app.include_router(wg_fleet_endpoint_probes.router)
app.include_router(flow_connectivity.router)
@app.exception_handler(RequestValidationError)
async def safe_validation(request, exc):
    if request.url.path.removeprefix(c.BASE_PATH) == '/api/flow/miniapp/redeem':
        return JSONResponse({'detail':'Некорректный билет подключения.'},status_code=422)
    if request.url.path.removeprefix(c.BASE_PATH).startswith('/api/partner/'):
        return JSONResponse({'detail':'Проверьте подпись и данные события партнёра.'},status_code=422)
    if request.url.path.removeprefix(c.BASE_PATH).startswith(('/api/admin/servers','/api/admin/wg-fleet')):
        return JSONResponse({'detail':'Проверьте поля сервера и профиль подключения.'},status_code=422)
    if request.url.path.removeprefix(c.BASE_PATH).startswith(('/api/ads/','/api/admin/ads/')):
        return JSONResponse({'detail':'Проверьте поля рекламной заявки или настроек.'},status_code=422)
    if request.url.path.removeprefix(c.BASE_PATH).startswith(('/api/auth/','/api/admin/auth/','/api/admin/staff')):
        return JSONResponse({'detail':'Проверьте данные для входа или смены пароля.'},status_code=422)
    return await request_validation_exception_handler(request,exc)

# Bounded per-process rate limits; run one process as required by SQLite worker design.
hits = SlidingWindowRateLimiter()

@app.middleware('http')
async def safety(request, call_next):
    path = request.url.path.removeprefix(c.BASE_PATH)
    private_feed = path.startswith(('/sub/', '/flow/wireguard/'))
    if os.getenv('MAINTENANCE_MODE')=='true' and path not in ('/health', flow_connectivity.PATH):
        headers={'Retry-After':'60','Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff'}
        if private_feed or path.startswith(('/api/','/login')):
            return JSONResponse({'detail':'Магазин временно на обслуживании. Повторите позже.'},status_code=503,headers=headers)
        return HTMLResponse('<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Магазин на обслуживании</title><body><main><h1>Скоро вернёмся</h1><p>Магазин временно на обслуживании. Пожалуйста, зайдите немного позже.</p></main></body></html>',status_code=503,headers=headers)
    if request.method in ('POST', 'PUT', 'DELETE', 'PATCH'):
        origin = request.headers.get('origin')
        if origin and origin != urlsplit(c.PUBLIC_URL)._replace(path='', query='', fragment='').geturl():
            return JSONResponse({'detail': 'Недопустимый источник запроса'}, status_code=403)
        if request.headers.get('sec-fetch-site') == 'cross-site':
            return JSONResponse({'detail': 'Недопустимый источник запроса'}, status_code=403)
        lengths = request.headers.getlist('content-length')
        if len(lengths) > 1 or lengths and (not lengths[0].isascii() or not lengths[0].isdecimal()):
            return JSONResponse({'detail': 'Некорректная длина запроса'}, status_code=400)
        maximum = OBSERVER_HOST_BODY_LIMIT if path == OBSERVER_HOST_POLL and request.method == 'POST' else 16384
        if lengths and (len(lengths[0]) > len(str(maximum)) or int(lengths[0]) > maximum):
            return JSONResponse({'detail': 'Слишком большой запрос'}, status_code=413)
    if private_feed or path.startswith('/api/'):
        ip = request.client.host if request.client else 'unknown'
        category='sub' if private_feed else 'id_approval' if path=='/api/auth/pushok-id/approve' else 'id_auth' if path.startswith('/api/auth/pushok-id/') else 'auth' if path.startswith('/api/auth/') else 'api'
        if path in ('/api/admin/wg-fleet/probes/assignment','/api/admin/wg-fleet/probes/report',
                    '/api/admin/wg-fleet/endpoint-probes/assignment',
                    '/api/admin/wg-fleet/endpoint-probes/report', OBSERVER_HOST_POLL):
            # Many enrolled probes may share one monitoring host/NAT. Bound
            # their rate independently; authentication is still mandatory.
            credential=request.headers.get('authorization','')[:220]
            category='wg_observer_host' if path == OBSERVER_HOST_POLL else 'wg_probe'
            ip=ip+':'+hashlib.sha256(credential.encode()).hexdigest()
        limit = 30 if category=='wg_observer_host' else 60 if private_feed or category=='wg_probe' else 120 if category=='id_approval' else 30 if category=='id_auth' else 20 if path.startswith(('/api/auth/','/api/admin/auth/')) else 180
        # Fixed-size identities also bound memory when a proxy supplies an
        # unusually long client address. Credentials are never retained.
        identity = hashlib.sha256(ip.encode()).digest()
        retry_after = hits.admit((identity, category), limit)
        if retry_after is not None:
            return JSONResponse({'detail': 'Слишком много запросов. Подождите минуту.'}, status_code=429,headers={'Retry-After':str(retry_after),'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff'})
    response = await call_next(request)
    actor = getattr(request.state, 'admin_actor', None)
    if actor and (path.startswith('/api/admin/') or path.startswith('/api/vpn-miniapp/management')) and not path.startswith('/api/admin/auth/'):
        try: staff.audit(actor, request.method, path, response.status_code)
        except sqlite3.Error: logging.exception('Не удалось записать событие аудита администратора')
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    if private_feed or path.startswith(('/api/', '/login')):
        response.headers['Cache-Control'] = 'no-store'
    if private_feed:
        response.headers['Pragma'] = 'no-cache'
        response.headers['X-Robots-Tag'] = 'noindex, nofollow, noarchive'
    if path == '/static/flow-import.html':
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Content-Security-Policy'] = "default-src 'none'; script-src 'self'; style-src 'self'; base-uri 'none'; form-action 'none'; connect-src 'none'; object-src 'none'; frame-ancestors 'none'"
    return response

# Catch only the body limiter's explicit disconnect outside BaseHTTP safety.
# This preserves its admission order without synthesizing a 500/response.
app.add_middleware(RequestBodyDisconnectGuard)

class Credentials(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=10, max_length=128)

class PasswordResetRequest(BaseModel):
    model_config = {'extra':'forbid'}
    email: str = Field(min_length=5,max_length=254)

class PasswordResetConfirm(BaseModel):
    model_config = {'extra':'forbid'}
    token: str = Field(min_length=32,max_length=128)
    new_password: str = Field(min_length=10,max_length=128)

class PasswordChange(BaseModel):
    model_config = {'extra': 'forbid'}
    current_password: str = Field(min_length=1, max_length=128, strict=True)
    new_password: str = Field(min_length=10, max_length=128, strict=True)

class TgAuth(BaseModel):
    init_data: str = Field(max_length=10000)

class Purchase(BaseModel):
    plan: str = Field(min_length=1, max_length=32, pattern=r'^[a-z][a-z0-9_-]*$')
    protocol: protocols.SalesProtocol
    accept_terms: bool = False
    plan_version: int = Field(default=1, ge=1, strict=True)
    receipt_email: str | None = Field(default=None, max_length=254)
    promo_code: str | None = Field(default=None,min_length=1,max_length=32)
    promo_version: int | None = Field(default=None,ge=1,strict=True)
    quoted_amount: int | None = Field(default=None,ge=0,le=1000000,strict=True)
    quote_currency: Literal['RUB','XTR'] | None = None
    payment_policy_version: int | None = Field(default=None,ge=0,strict=True)


class PlanFields(BaseModel):
    model_config = {'extra': 'forbid'}
    name: str = Field(min_length=1, max_length=80)
    days: int = Field(ge=1, le=3650, strict=True)
    price: int = Field(ge=0, le=1000000, strict=True)
    stars: int = Field(ge=0, le=100000, strict=True)
    enabled: bool = Field(strict=True)
    device_limit: int = Field(default=4,ge=0,le=20,strict=True)
    free_activation_limit: int = Field(default=0,ge=0,le=1000000,strict=True)
    free_traffic_gb: int = Field(default=0,ge=0,le=10000,strict=True)
    free_auto_renew: bool = Field(default=False,strict=True)
    free_max_renewals: int = Field(default=0,ge=0,le=12,strict=True)
    @model_validator(mode='after')
    def check_free(self):
        if self.price != 0 and (self.free_activation_limit or self.free_traffic_gb or self.free_auto_renew or self.free_max_renewals):
            raise ValueError('Ограничения бесплатного тарифа доступны только при цене 0')
        if self.free_auto_renew and self.free_traffic_gb:
            raise ValueError('Автопродление тарифа с квотой трафика недоступно до реализации сброса счётчика 3x-ui')
        if self.free_auto_renew != (self.free_max_renewals > 0):
            raise ValueError('Для автопродления укажите число продлений от 1 до 12')
        if (self.price == 0) != (self.stars == 0):
            raise ValueError('Бесплатный тариф должен стоить 0 ₽ и 0 Stars одновременно')
        return self

    @field_validator('name')
    @classmethod
    def clean_name(cls, value):
        value = value.strip()
        if not value or any(ord(char) < 32 for char in value):
            raise ValueError('Укажите название тарифа без управляющих символов')
        return value


class PlanUpdate(PlanFields):
    device_limit: int | None = Field(default=None,ge=0,le=20,strict=True)
    version: int = Field(ge=1, strict=True)

class PlanCreate(PlanFields):
    id: str = Field(min_length=1, max_length=32, pattern=r'^[a-z][a-z0-9_-]*$')
    enabled: bool = Field(default=False, strict=True)


class ServerFields(BaseModel):
    model_config = {'extra':'forbid'}
    name: str = Field(min_length=1, max_length=80)
    location: str = Field(default='', max_length=80)
    capacity: int = Field(default=0, ge=0, le=1000000, strict=True)

    @field_validator('name', 'location')
    @classmethod
    def safe_label(cls, value, info):
        value = value.strip()
        if (info.field_name=='name' and not value) or any(ord(x)<32 for x in value):
            raise ValueError('Некорректное название или локация')
        return value

class ServerCreate(ServerFields):
    protocol: protocols.SalesProtocol
    settings: dict

class ServerUpdate(ServerFields):
    state: Literal['active','draining','maintenance','disabled']
    version: int = Field(ge=1, strict=True)
    settings: dict | None = None
    schedule_expiry: bool | None = None
    panel_timezone: str | None = Field(default=None, max_length=100)

class ServerDisconnect(BaseModel):
    model_config = {'extra':'forbid'}
    version: int = Field(ge=1, strict=True)
    confirmation: Literal['DISCONNECT_WGDASHBOARD']


class ServerVisibility(BaseModel):
    model_config = {'extra': 'forbid'}
    version: int = Field(ge=1, strict=True)
    hidden: bool = Field(strict=True)
    confirmation: Literal['ARCHIVE_SERVER','RESTORE_SERVER']


class ServerCredentials(BaseModel):
    model_config = {'extra':'forbid'}
    version: int = Field(ge=1, strict=True)
    username: str | None = Field(default=None, min_length=1, max_length=256)
    password: str | None = Field(default=None, min_length=1, max_length=2048, repr=False)
    token: str | None = Field(default=None, min_length=32, max_length=2048, repr=False)


def email_address(raw):
    value = raw.strip().lower()
    if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', value):
        raise HTTPException(422, 'Укажите корректный email')
    return value

@app.get('/health')
async def health():
    one('SELECT 1 AS ok')
    return {'status': 'ok'}


@app.get('/api/version')
async def public_version():
    """Check the *deployed* Shop build, never infer runtime from GitHub Releases."""
    from scripts.release_numbers import display_version
    return JSONResponse(
        {'version': diagnostics.VERSION, 'flow_binding': 'account'},
        headers={'X-Pushok-Version': display_version(diagnostics.VERSION),
                 'Cache-Control':'no-store', 'Pragma':'no-cache',
                 'X-Robots-Tag':'noindex, nofollow'},
    )


@app.get('/api/platforms')
async def platform_catalog():
    """Read-only code/config inventory, not live platform verification."""
    return platforms.public_catalog()


@app.get('/api/admin/protocols', dependencies=[Depends(admin)])
async def protocol_catalog():
    return protocols.catalog()

def html_page(name, *, staff_cookie=False):
    html = (STATIC / name).read_text()
    for asset, fingerprint in ASSET_VERSIONS.items():
        marker = '__BASE_PATH__/static/' + asset + '"'
        html = html.replace(marker, marker[:-1] + '?v=' + fingerprint + '"')
    html = html.replace('__BANK_REVIEW_LINK__', '<a class="text-link" href="__BASE_PATH__/bank-review">Тарифы и оплата</a>' if bank_review.enabled() else '')
    html = html.replace('__BANK_REVIEW_MARKER__', bank_review.review_marker())
    headers = {'Cache-Control': 'no-cache'}
    if name == 'admin.html':
        html = html.replace('__STAFF_SESSION__', '1' if staff_cookie else '0')
        headers = {'Cache-Control': 'private, no-store', 'Vary': 'Cookie'}
    return HTMLResponse(html.replace('__BASE_PATH__', c.BASE_PATH), headers=headers)

@app.get('/')
async def index():
    return html_page('index.html')

@app.get('/vpn')
@app.get('/vpn/')
async def vpn_page(request: Request):
    vpn_miniapp.require_enabled()
    if (c.PUBLIC_URL == 'https://shop.pushok.shop'
            and request.headers.get('host', '').lower() in ('pushok.shop', 'pushok.shop:443')):
        # The old /shop proxy strips its prefix. Leave the fragment to the browser
        # so a Telegram launch still arrives at the canonical Mini App intact.
        query = quote_from_bytes(request.scope['query_string'], safe="!$&'()*+,;=:@/?%")
        return RedirectResponse(vpn_miniapp.url() + ('?' + query if query else ''),
                                status_code=307, headers={'Cache-Control': 'no-store'})
    return html_page('vpn-miniapp.html')

@app.get('/admin')
async def admin_page(request: Request):
    return html_page('admin.html', staff_cookie=bool(request.cookies.get('staff_session')))

class StaffLogin(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=128)
class StaffCreate(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=12, max_length=128)
    role: Literal['administrator','moderator','panel_operator','mtproxy_manager','finance','support']
class StaffUpdate(BaseModel):
    enabled: bool | None = None
    role: Literal['owner','administrator','moderator','panel_operator','mtproxy_manager','finance','support'] | None = None
@app.post('/api/admin/auth/login')
async def staff_login(data: StaffLogin, response: Response):
    return staff.login(data.email, data.password, response)
@app.post('/api/admin/auth/bootstrap')
async def staff_bootstrap(data: StaffLogin, request: Request, response: Response):
    result=staff.bootstrap(data.email,data.password,request.headers.get('authorization',''))
    return {**result,**staff.login(data.email,data.password,response)}
@app.get('/api/admin/auth/me')
async def staff_me(request: Request, response: Response):
    actor=staff.authorize(request)
    response.headers['Cache-Control'] = 'private, no-store'
    return {'id':actor.get('id'),'email':actor['email'],'role':actor['role'],'role_label':staff.ROLE_LABELS[actor['role']], 'permissions':actor.get('permissions',[])}
@app.post('/api/admin/auth/logout')
async def staff_logout(request: Request, response: Response):
    raw=request.cookies.get('staff_session','')
    if raw:
        with db() as conn: conn.execute('DELETE FROM staff_sessions WHERE token_hash=?',(digest(raw),))
    response.delete_cookie('staff_session',path=c.COOKIE_PATH)
    return {'ok':True}
@app.get('/api/admin/updates', dependencies=[Depends(admin)])
async def updates_status():
    return {**updates.status(), 'installer':await update_install.status()}


@app.post('/api/admin/updates/plan', dependencies=[Depends(admin)])
async def updates_plan(data: update_install.Plan):
    return await update_install.plan(data)


@app.post('/api/admin/updates/apply', dependencies=[Depends(admin)])
async def updates_apply(data: update_install.Apply):
    return await update_install.request('apply', data.model_dump(mode='json'))


@app.get('/api/admin/updates/operation', dependencies=[Depends(admin)])
async def updates_operation():
    return await update_install.status()


@app.put('/api/admin/updates/schedule', dependencies=[Depends(admin)])
async def updates_schedule(data: updates.Schedule):
    return updates.save_schedule(data)


@app.post('/api/admin/updates/check', dependencies=[Depends(admin)])
async def updates_check():
    return await updates.check(manual=True)


@app.get('/api/admin/shop-settings',dependencies=[Depends(admin)])
async def shop_settings_get(request: Request):
    return shop_settings.get()

@app.put('/api/admin/shop-settings',dependencies=[Depends(admin)])
async def shop_settings_update(data: shop_settings.SettingsUpdate, request: Request):
    return shop_settings.update(data)

@app.get('/api/admin/vpn-miniapp/settings', dependencies=[Depends(admin)])
async def admin_vpn_miniapp_settings():
    with db() as conn:
        return vpn_portal.visibility(conn)


@app.put('/api/admin/vpn-miniapp/settings', dependencies=[Depends(admin)])
async def admin_vpn_miniapp_settings_update(data: vpn_portal.VisibilitySettings):
    return vpn_portal.update_visibility(data)


# Эксплуатационные настройки: каждая секция имеет свою версию и отдельное право.
@app.get('/api/admin/runtime/appearance',dependencies=[Depends(admin)])
async def runtime_appearance_get():
    return runtime_settings.get('appearance')

@app.put('/api/admin/runtime/appearance',dependencies=[Depends(admin)])
async def runtime_appearance_update(data:runtime_settings.AppearanceUpdate):
    return runtime_settings.update('appearance',data)

@app.get('/api/admin/runtime/sales',dependencies=[Depends(admin)])
async def runtime_sales_get():
    return runtime_settings.get('sales')

@app.put('/api/admin/runtime/sales',dependencies=[Depends(admin)])
async def runtime_sales_update(data:runtime_settings.SalesUpdate):
    return runtime_settings.update('sales',data)

@app.get('/api/admin/runtime/notifications',dependencies=[Depends(admin)])
async def runtime_notifications_get():
    return runtime_settings.get('notifications')

@app.put('/api/admin/runtime/notifications',dependencies=[Depends(admin)])
async def runtime_notifications_update(data:runtime_settings.NotificationsUpdate):
    return runtime_settings.update('notifications',data)

@app.get('/api/admin/pushok-id',dependencies=[Depends(admin)])
async def pushok_id_admin():
    return pushok_identity.admin_status()

@app.put('/api/admin/pushok-id',dependencies=[Depends(admin)])
async def pushok_id_policy(data:pushok_identity.PolicyUpdate):
    async with service.lock:return pushok_identity.update_policy(data)

@app.get('/api/admin/payment-policy',dependencies=[Depends(admin)])
async def payment_policy_get():
    return payment_policy.get()

@app.put('/api/admin/payment-policy',dependencies=[Depends(admin)])
async def payment_policy_update(data:payment_policy.Update):
    async with service.lock:return payment_policy.update(data)

@app.get('/api/admin/shop-finance',dependencies=[Depends(admin)])
async def shop_finance_report(start:int|None=Query(default=None,ge=0,le=commerce_analytics.MAX_TIME),
                              end:int|None=Query(default=None,ge=1,le=commerce_analytics.MAX_TIME),
                              page:int=Query(default=1,ge=1,le=100000)):
    return shop_finance.report(start,end,page)

@app.post('/api/admin/shop-finance/entries',dependencies=[Depends(admin)])
async def shop_finance_entry(data:shop_finance.Entry,request:Request):
    return shop_finance.record(data,request.state.admin_actor)

@app.post('/api/admin/shop-finance/entries/{eid}/void',dependencies=[Depends(admin)])
async def shop_finance_void(eid:UUID,data:shop_finance.Void,request:Request):
    return shop_finance.void(str(eid),data,request.state.admin_actor)

@app.get('/api/admin/bot-menu',dependencies=[Depends(admin)])
async def bot_menu_get(request: Request):
    return menu_editor.get()

@app.put('/api/admin/bot-menu',dependencies=[Depends(admin)])
async def bot_menu_put(data: menu_editor.MenuUpdate, request: Request):
    return menu_editor.update(data)

@app.get('/api/admin/staff',dependencies=[Depends(admin)])
async def staff_list():
    return staff.list_staff()
@app.post('/api/admin/staff',dependencies=[Depends(admin)])
async def staff_create(data: StaffCreate, request: Request):
    actor=request.state.admin_actor
    if actor['role']!='owner': raise HTTPException(403,'Управлять сотрудниками может только владелец')
    return JSONResponse(staff.create_staff(data.email,data.password,data.role,actor.get('id')),status_code=201)
@app.patch('/api/admin/staff/{staff_id}',dependencies=[Depends(admin)])
async def staff_update(staff_id: int, data: StaffUpdate, request: Request):
    actor=request.state.admin_actor
    if actor['role']!='owner': raise HTTPException(403,'Управлять сотрудниками может только владелец')
    return staff.update_staff(staff_id,data.enabled,data.role,actor.get('id'))
@app.get('/api/admin/staff/{staff_id}/permissions',dependencies=[Depends(admin)])
async def staff_individual_permissions(staff_id:int):
    return staff_permissions.individual_get(staff_id)

@app.put('/api/admin/staff/{staff_id}/permissions',dependencies=[Depends(admin)])
async def staff_individual_permissions_update(staff_id:int,data:staff_permissions.IndividualUpdate):
    return staff_permissions.individual_update(staff_id,data)

@app.get('/api/admin/role-policies',dependencies=[Depends(admin)])
async def role_policies():
    return staff_permissions.get_all()

@app.put('/api/admin/role-policies/{role}',dependencies=[Depends(admin)])
async def role_policy_update(role: Literal['administrator','moderator'],data: staff_permissions.PolicyUpdate):
    return staff_permissions.update(role,data)

@app.get('/api/admin/dashboard-summary',dependencies=[Depends(admin)])
async def dashboard_summary():
    return {'users':one('SELECT count(*) AS n FROM users')['n'],
            'active':one("SELECT count(*) AS n FROM subscriptions WHERE state='active' AND expires>?",(int(time.time()),))['n'],
            'pending_orders':one("SELECT count(*) AS n FROM orders WHERE status IN ('pending','checkout','paid')")['n']}

# Модерация не раскрывает финансовую историю, данные пользователей или ключи.
MODERATION_FIELDS=('id','channel','comment','state','reason','version','created','updated')

@app.get('/api/admin/moderation/requests',dependencies=[Depends(admin)])
async def moderation_requests(page:int=Query(default=1,ge=1,le=100000),
                              state:Literal['pending','approved','rejected','canceled']='pending'):
    with db() as conn:
        conn.execute('BEGIN')
        total=conn.execute('SELECT count(*) FROM ads_requests WHERE state=?',(state,)).fetchone()[0]
        rows=conn.execute('SELECT '+','.join(MODERATION_FIELDS)+' FROM ads_requests WHERE state=? ORDER BY created DESC,id DESC LIMIT 20 OFFSET ?',
                          (state,(page-1)*20)).fetchall()
    return {'requests':[dict(r) for r in rows],'total':total,'page':page,'page_size':20}

@app.put('/api/admin/moderation/requests/{rid}',dependencies=[Depends(admin)])
async def moderation_decision(rid:UUID,data:ads.Decision):
    result=ads.transition(str(rid),data)
    return {k:result[k] for k in MODERATION_FIELDS}

@app.get('/api/admin/audit',dependencies=[Depends(admin)])
async def admin_audit(limit: int = Query(default=200,ge=1,le=500)):
    return staff.audit_rows(limit)

@app.get('/api/catalog')
async def catalog(request: Request):
    try:
        customer = current_user(request)
    except HTTPException:
        customer = None
    return catalog_for_user(customer, telegram=request.headers.get('X-Shop-Surface') == 'telegram')

def catalog_for_user(customer, *, telegram=False):
    payment = payment_policy.catalog(customer, telegram=telegram)
    tg = payment['payment_mode'] == 'stars'
    plans = [{**p, 'price': 0 if p['is_free'] else (p['stars'] if tg else p['price']), 'stars': 0 if p['is_free'] else p['stars']} for p in all_rows('SELECT id,name,days,price,stars,is_free,version,device_limit,free_activation_limit,free_traffic_gb,free_auto_renew,free_max_renewals FROM plans WHERE enabled=1 ORDER BY position,id')]
    public_settings=shop_settings.public()
    options,sale_notice=runtime_settings.catalog_options(customer,providers.available,telegram=telegram)
    appearance=runtime_settings.get('appearance')
    with db() as conn:
        fleet_access=wg_fleet_management.fleet.enabled(conn)
    return {'plans': plans, 'currency': 'XTR' if tg else 'RUB', 'protocols': options,
            'wireguard_account_access':fleet_access,
            'appearance':{k:v for k,v in appearance.items() if k not in ('version','updated')},
            'sale_notice':sale_notice,'pushok_id':pushok_identity.public_capabilities(),
            'guest_access':c.SECURE_COOKIE, 'mtproxy_login':mtproxy_web_login.enabled(), 'trial':trials.offer(customer), **payment, 'bot_username': c.BOT_USERNAME if c.BOT_TOKEN else None,
            'support': public_settings['support'],
            'receipts': not tg and payment['payment_mode'] in ('yookassa','sbp') and os.getenv('YOOKASSA_RECEIPTS') == 'true',
            'payment_email_required': payment['payment_mode'] == 'platega' and platega.requires_customer_email(customer),
            'terms': public_settings['terms']}

@app.get('/api/support/tickets')
async def support_user_list(page:int=Query(default=1,ge=1,le=100000),page_size:int=Query(default=20,ge=1,le=50),user=Depends(current_user)):
    return support_cases.list_user(user['id'],page,page_size)

@app.post('/api/support/tickets',status_code=201)
async def support_user_create(data:support_cases.TicketCreate,user=Depends(current_user)):
    return support_cases.create(user['id'],data)

@app.get('/api/support/tickets/{case_id}')
async def support_user_get(case_id:UUID,user=Depends(current_user)):
    return support_cases.get_user(str(case_id),user['id'])

@app.post('/api/support/tickets/{case_id}/messages')
async def support_user_reply(case_id:UUID,data:support_cases.UserReply,user=Depends(current_user)):
    return support_cases.reply_user(str(case_id),user['id'],data)

@app.get('/api/admin/support/tickets',dependencies=[Depends(admin)])
async def support_staff_list(status:Literal['open','waiting_staff','waiting_customer','closed']|None=None,page:int=Query(default=1,ge=1,le=100000),page_size:int=Query(default=25,ge=1,le=100)):
    return support_cases.list_staff(status,page,page_size)

@app.get('/api/admin/support/tickets/{case_id}',dependencies=[Depends(admin)])
async def support_staff_get(case_id:UUID):
    return support_cases.get_staff(str(case_id))

@app.post('/api/admin/support/tickets/{case_id}/messages',dependencies=[Depends(admin)])
async def support_staff_reply(case_id:UUID,data:support_cases.StaffReply):
    return support_cases.reply_staff(str(case_id),data)

@app.patch('/api/admin/support/tickets/{case_id}',dependencies=[Depends(admin)])
async def support_staff_status(case_id:UUID,data:support_cases.TicketStatus):
    return support_cases.set_status(str(case_id),data)

@app.get('/api/ads/policy')
async def ads_policy():return ads.policy()

@app.get('/api/ads/requests')
async def ads_requests(page:int=Query(default=1,ge=1,le=100000),user=Depends(current_user)):
    return ads.listing(user['id'],page=page)

@app.post('/api/ads/requests')
async def ads_create(data:ads.RequestCreate,user=Depends(current_user)):
    return ads.create(user,data)

@app.get('/api/ads/requests/{rid}')
async def ads_get(rid:UUID,user=Depends(current_user)):
    return ads.get(str(rid),user['id'])

@app.post('/api/ads/requests/{rid}/cancel')
async def ads_cancel(rid:UUID,data:ads.Cancel,user=Depends(current_user)):
    return ads.transition(str(rid),data,user['id'])

@app.get('/api/admin/ads/policy',dependencies=[Depends(admin)])
async def admin_ads_policy():return ads.policy()

@app.put('/api/admin/ads/policy',dependencies=[Depends(admin)])
async def admin_ads_policy_update(data:ads.Policy):return ads.update_policy(data)

@app.get('/api/admin/ads/requests',dependencies=[Depends(admin)])
async def admin_ads_requests(page:int=Query(default=1,ge=1,le=100000),state:Literal['pending','approved','rejected','canceled']|None=None):
    return ads.listing(state=state,page=page)

@app.put('/api/admin/ads/requests/{rid}',dependencies=[Depends(admin)])
async def admin_ads_decision(rid:UUID,data:ads.Decision):return ads.transition(str(rid),data)

@app.post('/api/admin/ads/requests/{rid}/payments/{action}',dependencies=[Depends(admin)])
async def admin_ads_payment(rid:UUID,action:Literal['receipt','refund'],data:ads.PaymentCommand):
    return ads.record_payment(str(rid),action,data)

@app.get('/api/admin/ads/requests/{rid}/payments',dependencies=[Depends(admin)])
async def admin_ads_payment_history(rid:UUID):
    ads.get(str(rid))
    with ads.db() as conn:return ads.payment(conn,str(rid),private=True)

@app.get('/api/admin/ads/finance',dependencies=[Depends(admin)])
async def admin_ads_finance(start:int|None=Query(default=None,ge=0,le=finance.MAX_TIME),end:int|None=Query(default=None,ge=1,le=finance.MAX_TIME),page:int=Query(default=1,ge=1,le=100000)):
    return finance.report(start,end,page)

@app.post('/api/admin/ads/expenses',dependencies=[Depends(admin)])
async def admin_ads_expense(data:finance.Expense):return finance.change('create',data)

@app.post('/api/admin/ads/expenses/{eid}/void',dependencies=[Depends(admin)])
async def admin_ads_expense_void(eid:UUID,data:finance.Void):return finance.change('void',data,str(eid))

@app.get('/api/admin/ads/bookings',dependencies=[Depends(admin)])
async def admin_ads_bookings(view:Literal['reserved','expired','all']='reserved',page:int=Query(default=1,ge=1,le=100000)):
    return bookings.listing(view,page)

@app.post('/api/admin/ads/requests/{rid}/booking/reserve',dependencies=[Depends(admin)])
async def admin_ads_reserve(rid:UUID,data:bookings.Reserve):return bookings.change(str(rid),'reserve',data)

@app.post('/api/admin/ads/requests/{rid}/booking/reschedule',dependencies=[Depends(admin)])
async def admin_ads_reschedule(rid:UUID,data:bookings.Reserve):return bookings.change(str(rid),'reschedule',data)

@app.post('/api/admin/ads/requests/{rid}/booking/cancel',dependencies=[Depends(admin)])
async def admin_ads_cancel_booking(rid:UUID,data:bookings.BaseCommand):return bookings.change(str(rid),'cancel',data)

@app.get('/api/admin/ads/stop-queue',dependencies=[Depends(admin)])
async def admin_ads_stop_queue(view:Literal['due','upcoming','paused','all']='due',page:int=Query(default=1,ge=1,le=100000)):
    return placements.stop_queue(view,page)

@app.get('/api/admin/ads/sites',dependencies=[Depends(admin)])
async def admin_ads_sites():
    with ads.db() as conn:return {'sites':placements.sites(conn,private=True)}

@app.put('/api/admin/ads/sites/{sid}',dependencies=[Depends(admin)])
async def admin_ads_site(sid:UUID,data:placements.Site):
    return placements.save_site(str(sid),data)

@app.post('/api/admin/ads/requests/{rid}/placement/{action}',dependencies=[Depends(admin)])
async def admin_ads_placement(rid:UUID,action:Literal['start','pause','resume','finish'],data:placements.Command):
    return placements.change(str(rid),action,data)

@app.post('/api/auth/register')
async def register(data: Credentials):
    email = email_address(data.email)
    encoded = await asyncio.to_thread(password_hash, data.password)
    response = JSONResponse({'ok': True})
    try:
        with db() as conn:
            conn.execute('BEGIN IMMEDIATE')
            uid = insert_user(conn, email=email, password=encoded, created=int(time.time()))
            session(response, uid, conn)
    except sqlite3.IntegrityError:
        raise HTTPException(409, 'Этот email уже зарегистрирован')
    flow_auto_provision.after_login(uid)
    return response

@app.post('/api/auth/login')
async def login(data: Credentials):
    user = one('SELECT * FROM users WHERE email=?', (email_address(data.email),))
    encoded = user['password'] if user else await asyncio.to_thread(password_hash, 'dummy-password')
    valid = await asyncio.to_thread(password_valid, data.password, encoded)
    if not user or not valid:
        raise HTTPException(401, 'Неверный email или пароль')
    response = JSONResponse({'ok': True})
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        fresh = conn.execute('SELECT password FROM users WHERE id=?', (user['id'],)).fetchone()
        if not fresh or fresh['password'] != encoded:
            raise HTTPException(401, 'Неверный email или пароль')
        browser_session(response, user['id'], conn)
    flow_auto_provision.after_login(user['id'])
    return response

@app.post('/api/auth/password')
async def change_password(data: PasswordChange, request: Request, user=Depends(current_user)):
    if not user['email'] or not user['password']:
        raise HTTPException(409, 'Смена пароля доступна для аккаунта с email')
    if not await asyncio.to_thread(password_valid, data.current_password, user['password']):
        raise HTTPException(403, 'Текущий пароль неверен')
    if data.current_password == data.new_password:
        raise HTTPException(422, 'Новый пароль должен отличаться от текущего')
    encoded = await asyncio.to_thread(password_hash, data.new_password)
    response = JSONResponse({'ok': True})
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        active = conn.execute('SELECT 1 FROM sessions WHERE token=? AND user_id=? AND expires>?',
            (digest(request.cookies.get('session', '')), user['id'], int(time.time()))).fetchone()
        if not active:
            raise HTTPException(401, 'Войдите в личный кабинет')
        fresh = conn.execute('SELECT password FROM users WHERE id=?', (user['id'],)).fetchone()
        if not fresh or fresh['password'] != user['password']:
            raise HTTPException(409, 'Пароль уже изменён. Войдите заново.')
        conn.execute('UPDATE users SET password=? WHERE id=?', (encoded, user['id']))
        conn.execute('DELETE FROM sessions WHERE user_id=?', (user['id'],))
        conn.execute('DELETE FROM tickets WHERE user_id=?', (user['id'],))
        issue = browser_session if user.get('browser_checkout') and not user.get('telegram_checkout') else session
        issue(response, user['id'], conn)
    return response

@app.post('/api/auth/password-reset/request', status_code=202)
async def request_password_reset(data: PasswordResetRequest, background_tasks: BackgroundTasks):
    email=email_address(data.email)
    user=one('SELECT id,email,password FROM users WHERE email=?',(email,))
    now=int(time.time())
    if user and user['password'] and mail.enabled():
        with db() as conn:
            conn.execute('BEGIN IMMEDIATE')
            latest=conn.execute('SELECT max(created) FROM password_reset_tokens WHERE user_id=?',(user['id'],)).fetchone()[0]
            if latest is None or now-latest>=60:
                conn.execute('DELETE FROM password_reset_tokens WHERE user_id=? AND (expires<=? OR consumed IS NOT NULL)',(user['id'],now))
                conn.execute('DELETE FROM password_reset_tokens WHERE user_id=?',(user['id'],))
                raw=secrets.token_urlsafe(32)
                conn.execute('INSERT INTO password_reset_tokens(token_hash,user_id,created,expires) VALUES (?,?,?,?)',
                    (digest(raw),user['id'],now,now+1200))
                link=c.PUBLIC_URL+'/reset-password#'+quote(raw,safe='')
                background_tasks.add_task(mail.send_password_reset,user['email'],link)
    return JSONResponse({'ok':True,'message':'Если аккаунт с таким email зарегистрирован и почта настроена, письмо для смены пароля будет отправлено.'},status_code=202)

@app.post('/api/auth/password-reset/confirm')
async def confirm_password_reset(data: PasswordResetConfirm):
    now=int(time.time()); encoded=await asyncio.to_thread(password_hash,data.new_password)
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        row=conn.execute('SELECT user_id FROM password_reset_tokens WHERE token_hash=? AND expires>? AND consumed IS NULL',
            (digest(data.token),now)).fetchone()
        if not row: raise HTTPException(400,'Ссылка недействительна или срок её действия истёк. Запросите новую.')
        uid=row['user_id']
        changed=conn.execute('UPDATE users SET password=? WHERE id=? AND email IS NOT NULL',(encoded,uid)).rowcount
        if not changed: raise HTTPException(400,'Ссылка недействительна или срок её действия истёк. Запросите новую.')
        conn.execute('DELETE FROM sessions WHERE user_id=?',(uid,))
        conn.execute('DELETE FROM tickets WHERE user_id=?',(uid,))
        conn.execute('UPDATE password_reset_tokens SET consumed=? WHERE token_hash=?',(now,digest(data.token)))
        conn.execute('DELETE FROM password_reset_tokens WHERE user_id=? AND token_hash!=?',(uid,digest(data.token)))
    return {'ok':True,'message':'Пароль изменён. Войдите с новым паролем.'}

@app.get('/reset-password')
async def reset_password_page():
    return html_page('reset-password.html')

@app.post('/api/auth/pushok-id/start')
async def pushok_id_start(data:pushok_identity.Start,request:Request):
    return pushok_identity.start(data,request)

@app.post('/api/auth/pushok-id/approve')
async def pushok_id_approve(data:pushok_identity.Approval):
    return pushok_identity.approve(data)

@app.get('/api/auth/pushok-id/status')
async def pushok_id_status(request:Request):
    return pushok_identity.status(request)

@app.post('/api/auth/pushok-id/finish')
async def pushok_id_finish(data:pushok_identity.Finish,request:Request):
    async with service.lock:return pushok_identity.finish(data,request)

@app.post('/api/auth/pushok-id/cancel')
async def pushok_id_cancel(request:Request):
    return pushok_identity.cancel(request)

@app.post('/api/auth/pushok-id/revoke')
async def pushok_id_revoke(request:Request,user=Depends(current_user)):
    return pushok_identity.revoke(request,user)

app.include_router(mtproxy_web_login.router)
app.include_router(flow_guests.router)
app.include_router(cabinet_vpn.router)
app.include_router(cabinet_stars.router)
app.include_router(cabinet_notices.router)

@app.post('/api/auth/telegram')
async def tg_login(data: TgAuth, request: Request):
    tg = telegram_user(data.init_data)
    user = service.telegram_account(tg['id'])
    response = JSONResponse({'ok': True})
    session(response, user['id'])
    flow_auto_provision.after_login(user['id'])
    return response

@app.get('/login')
async def ticket_login(ticket: str = ''):
    response = RedirectResponse(c.BASE_PATH + '/', status_code=303)
    with db() as conn:
        result = conn.execute('DELETE FROM tickets WHERE token=? AND expires>? RETURNING user_id',
                              (digest(ticket), int(time.time()))).fetchone()
        if not result:
            raise HTTPException(401, 'Ссылка истекла. Запросите новую командой /account в боте.')
        session(response, result['user_id'], conn)
    flow_auto_provision.after_login(result['user_id'])
    return response

@app.post('/api/auth/logout')
async def logout(request: Request):
    execute('DELETE FROM sessions WHERE token=?', (digest(request.cookies.get('session', '')),))
    response = JSONResponse({'ok': True})
    response.delete_cookie('session', path=c.COOKIE_PATH)
    return pushok_identity.cancel(request,response)

@app.get('/api/me')
async def me(user=Depends(current_user)):
    from .flow_presence import GRANT_TERM_SQL, LAST_ORDER_EXPIRY_SQL, RESET_NAME_SQL, TARIFF_SQL
    subs = all_rows(f'''SELECT s.id,s.protocol,s.expires,s.state,s.device_limit,s.primary_key_state,s.access_source,
        r.revoked_at,
        COALESCE({RESET_NAME_SQL},c.assigned_name,{TARIFF_SQL}) AS tariff_name,
        {LAST_ORDER_EXPIRY_SQL} AS last_order_expires_at, {GRANT_TERM_SQL} AS grant_expires_at, (s.secret IS NOT NULL) AS has_profile,(s.rotation_error IS NOT NULL) AS primary_retrying,coalesce(l.enabled,0) AS link_enabled,coalesce(l.follow_rotation,0) AS link_follows_rotation FROM subscriptions s LEFT JOIN subscription_links l ON l.subscription_id=s.id LEFT JOIN vpn_renewal_choices c ON c.subscription_id=s.id
        LEFT JOIN admin_subscription_revocations r ON s.state='revoked' AND r.subscription_id=s.id
            AND r.user_id=s.user_id AND r.protocol=s.protocol
        WHERE s.user_id=?''', (user['id'],))
    orders = all_rows('SELECT id,protocol,plan,plan_name,days,amount,currency,method,status,created,payment_url,attempts,device_limit,kind,base_amount,discount,promo_code,promo_percent FROM orders WHERE user_id=? ORDER BY created DESC LIMIT 50', (user['id'],))
    if payment_policy.uses_stars(user):
        for row in orders:
            if row['method'] in payment_policy.METHODS:
                row['payment_url'] = None
    with db() as conn:
        if wg_fleet_management.fleet.enabled(conn):
            for item in subs+orders:
                if item['protocol']=='wg':item['unlimited_devices']=True
    return {'id': user['id'], 'email': user['email'], 'telegram_id': user['telegram_id'], 'can_change_password': bool(user['email'] and user['password']), 'pushok_id':pushok_identity.own_link(user['id']), 'subscriptions': subs, 'orders': [{**row,'plan_name':miniapp_vpn.order_plan_name(row),'progress':order_progress.public(row)} for row in orders], 'referrals':referrals.summary(user)}

@app.post('/api/referrals/code')
async def referral_code(user=Depends(current_user)):
    async with service.lock:return referrals.code(user)

@app.post('/api/referrals/bind')
async def referral_bind(data: referrals.Bind,user=Depends(current_user)):
    async with service.lock:return referrals.bind(user,data)

@app.post('/api/referrals/redeem')
async def referral_redeem(data: referrals.Redeem,user=Depends(current_user)):
    async with service.lock:oid=referrals.redeem(user,data)
    return await order_status(oid,user)

@app.get('/api/admin/referrals',dependencies=[Depends(admin)])
async def referral_policy():return referrals.policy()

@app.put('/api/admin/referrals',dependencies=[Depends(admin)])
async def referral_policy_update(data: referrals.PolicyUpdate):
    async with service.lock:return referrals.update(data)

@app.post('/api/orders')
async def purchase(data: Purchase, user=Depends(current_user)):
    return await purchase_for_user(data,user)


async def purchase_for_user(data, user, *, order_id=None, cabinet_checkout=False):
    if not providers.available(data.protocol, user['id']):
        raise HTTPException(503, 'Этот способ подключения ещё не настроен')
    async with service.lock:
        from . import premium
        if data.protocol=='wg' and premium.checkout_blocked(user['id']):
            raise HTTPException(409,'Бессрочный Premium уже активен.')
        selected = one('SELECT is_free FROM plans WHERE id=? AND enabled=1',(data.plan,))
        # Free plans are issued without creating an invoice, even when a
        # payment provider is not configured.
        is_free = bool(selected and selected['is_free'])
        method = 'free' if is_free else payment_policy.method_for(user)
        shared_bot = method == 'stars' and (cabinet_checkout or not c.BOT_TOKEN) and cabinet_stars.available(user, data.protocol)
        if method == 'stars' and (not (c.BOT_TOKEN or shared_bot) or not shop_settings.terms_configured()):
            raise HTTPException(503, 'Владелец ещё не настроил оплату и условия продажи в Telegram')
        if method == 'platega' and not shop_settings.terms_configured():
            raise HTTPException(503, 'Владелец ещё не опубликовал условия продажи')
        if method in ('stars', 'platega') and not data.accept_terms:
            raise HTTPException(422, 'Подтвердите согласие с условиями продажи')
        email = email_address(data.receipt_email) if data.receipt_email else user['email']
        if not is_free and method == 'platega':
            try:
                platega.customer_email(user, email)
            except platega.InvalidCustomerEmail:
                raise HTTPException(422, 'Укажите корректный email для оплаты') from None
        if not is_free and method in ('yookassa', 'sbp') and os.getenv('YOOKASSA_RECEIPTS') == 'true' and not email:
            raise HTTPException(422, 'Укажите email для чека')
        order = promos.make_order(data,user,method,email,order_id=order_id)
        method = order['method']
        if method == 'stars' and order['status']=='pending' and not order['payment_url']:
            try:
                prior_shared = one('SELECT 1 FROM cabinet_vpn_invoices WHERE order_id=?',(order['id'],))
                if shared_bot or prior_shared:
                    url = await cabinet_stars.invoice(order)
                else:
                    url = await providers.stars_invoice(order)
                execute('UPDATE orders SET payment_url=? WHERE id=?', (url, order['id']))
            except HTTPException:
                raise
            except Exception as exc:
                logging.warning('Stars invoice order=%s error=%s', order['id'], type(exc).__name__)
                raise HTTPException(502, 'Не удалось создать счёт Telegram. Повторите запрос.')
        if method in ('yookassa', 'sbp', 'platega') and order['status']=='pending' and not order['payment_id']:
            try:
                if method == 'platega':
                    payment_id, payment_url = await platega.create(order)
                else:
                    result = await providers.payment(order, order['receipt_email'])
                    payment_id = result['id']
                    payment_url = result.get('confirmation', {}).get('confirmation_url')
                execute('UPDATE orders SET payment_id=?,payment_url=? WHERE id=?',
                        (payment_id, payment_url, order['id']))
            except platega.InvalidCustomerEmail:
                raise HTTPException(422, 'Укажите корректный email для оплаты') from None
            except platega.CreationRejected:
                raise HTTPException(502, 'Платёжная система отклонила создание счёта. Заказ отменён. Обратитесь в поддержку.') from None
            except platega.CreationUncertain as exc:
                pending_id = exc.order_id or order['id']
                raise HTTPException(409, 'Проверяем создание платежа. Заказ ' + pending_id + ' сохранён; его состояние доступно в истории заказов. Если ссылка не появилась, обратитесь в поддержку.') from None
            except Exception as exc:
                logging.warning('Payment creation order=%s error=%s', order['id'], type(exc).__name__)
                raise HTTPException(502, 'Не удалось создать оплату. Повторите запрос: заказ сохранён.')
    return await order_status(order['id'], user)

@app.get('/api/orders/{order_id}')
async def order_status(order_id: str, user=Depends(current_user)):
    order = one('SELECT * FROM orders WHERE id=? AND user_id=?', (order_id, user['id']))
    if not order:
        raise HTTPException(404, 'Заказ не найден')
    hide_web_payment = order['method'] in payment_policy.METHODS and payment_policy.uses_stars(user)
    return {k: order[k] for k in ('id', 'protocol', 'days', 'amount', 'currency', 'method', 'status', 'device_limit','kind','base_amount','discount','promo_code','promo_percent')} | {
        'plan_name': miniapp_vpn.order_plan_name(order),
        'progress': order_progress.public(order), 'payment_url': None if hide_web_payment else order['payment_url'],
        'instructions': payment_policy.manual_instructions()
        if not hide_web_payment and order['method'] == 'manual' and order['status'] in ('pending','checkout') else ''}

app.include_router(miniapp_vpn.router_for(Purchase,purchase_for_user,order_status))

@app.post('/api/payments/platega/notify')
async def platega_notify(request: Request):
    return await platega.receive(request)


@app.post('/api/payments/yookassa/notify')
async def yookassa_notify(request: Request):
    return await payment_events.receive(request)

@app.post('/api/partner/events')
async def partner_event(request: Request):
    content_type=request.headers.get('content-type','').split(';',1)[0].strip().lower()
    if content_type!='application/json':
        raise HTTPException(415,'Ожидается application/json')
    length=request.headers.get('content-length')
    if length:
        try:
            if int(length)>4096:raise HTTPException(413,'Событие партнёра слишком большое')
        except ValueError:
            raise HTTPException(400,'Некорректная длина запроса')
    chunks=[];total=0
    async for chunk in request.stream():
        total+=len(chunk)
        if total>4096:raise HTTPException(413,'Событие партнёра слишком большое')
        chunks.append(chunk)
    body=b''.join(chunks)
    return partner.accept(request.headers,body)


@app.post('/api/quote')
async def order_quote(data: promos.Quote,user=Depends(current_user)):
    if not providers.available(data.protocol,user['id']):raise HTTPException(503,'Этот способ подключения сейчас недоступен')
    return promos.quote(data,user)

@app.get('/api/admin/coupons',dependencies=[Depends(admin)])
async def coupons_list():return {'coupons':promos.listing()}

@app.post('/api/admin/coupons',dependencies=[Depends(admin)])
async def coupon_create(data: promos.CouponCreate):
    async with service.lock:row=promos.create(data)
    return JSONResponse(row,status_code=201)

@app.put('/api/admin/coupons/{cid}',dependencies=[Depends(admin)])
async def coupon_update(cid: str,data: promos.CouponUpdate):
    async with service.lock:return promos.update(cid,data)

@app.get('/api/admin/trial',dependencies=[Depends(admin)])
async def trial_policy():return trials.policy()

@app.put('/api/admin/trial',dependencies=[Depends(admin)])
async def trial_update(data: trials.PolicyUpdate):
    async with service.lock:return trials.update(data)

@app.post('/api/trial')
async def trial_claim(data: trials.Claim,user=Depends(current_user)):
    async with service.lock:oid=trials.claim(user,data)
    return await order_status(oid,user)

class DeviceCreate(BaseModel):
    model_config = {'extra':'forbid'}
    name: str = Field(min_length=1,max_length=60)
    request_id: UUID

    @field_validator('name')
    @classmethod
    def clean_name(cls,value):
        value=value.strip()
        if not value or any(ord(ch)<32 for ch in value):
            raise ValueError('Укажите название устройства')
        return value


def owned_subscription(sid,user):
    sub=one('SELECT * FROM subscriptions WHERE id=? AND user_id=?',(sid,user['id']))
    if not sub:
        raise HTTPException(404,'Подписка не найдена')
    return sub


def public_device(row,sub):
    return {k:row[k] for k in ('id','name','state','created','expires')} | {
        'protocol':sub['protocol'],'ready':row['state']=='active' and sub['state']=='active' and min(row['expires'],sub['expires'])>time.time(),
        'retrying':bool(row['error'])}

@app.get('/api/subscriptions/{sid}/devices')
async def device_list(sid: str,user=Depends(current_user)):
    sub=owned_subscription(sid,user)
    rows=all_rows("SELECT * FROM devices WHERE subscription_id=? AND state!='revoked' ORDER BY created,id",(sid,))
    with db() as conn:
        unlimited=sub['protocol']=='wg' and wg_fleet_management.fleet.enabled(conn)
    return {'devices':[public_device(row,sub) for row in rows],'max_extra':None if unlimited else sub['device_limit']}

@app.post('/api/subscriptions/{sid}/devices')
async def device_create(sid: str,data: DeviceCreate,user=Depends(current_user)):
    async with service.lock:
        sub=owned_subscription(sid,user)
        with db() as conn:
            conn.execute('BEGIN IMMEDIATE')
            row=conn.execute('SELECT * FROM devices WHERE subscription_id=? AND request_id=?',(sid,str(data.request_id))).fetchone()
            if row:
                if row['name']!=data.name:
                    raise HTTPException(409,'Этот запрос уже использован для другого устройства')
                return public_device(dict(row),sub)
            if sub['state']!='active' or sub['expires']<=time.time() or not sub['server_id']:
                raise HTTPException(409,'Нужна действующая подписка с сервером')
            unlimited=sub['protocol']=='wg' and wg_fleet_management.fleet.enabled(conn)
            if not unlimited and conn.execute("SELECT count(*) FROM devices WHERE subscription_id=? AND state!='revoked'",(sid,)).fetchone()[0]>=sub['device_limit']:
                raise HTTPException(409,'Достигнут лимит дополнительных профилей')
            if sub['protocol']=='wg' and wg_fleet_management.fleet.revocation_requested(conn,sid):
                raise HTTPException(409,'Доступ отзывается. Создание профиля недоступно.')
            did=str(uuid.uuid4())
            conn.execute('INSERT INTO devices(id,subscription_id,request_id,name,created,credential_id) VALUES (?,?,?,?,?,?)',(did,sid,str(data.request_id),data.name,int(time.time()),c.encrypt(did)))
            row=dict(conn.execute('SELECT * FROM devices WHERE id=?',(did,)).fetchone())
        return JSONResponse(public_device(row,sub),status_code=201)

class RotationCreate(BaseModel):
    model_config = {'extra':'forbid'}
    request_id: UUID

@app.post('/api/subscriptions/{sid}/rotate')
async def rotate_primary(sid: str,data: RotationCreate,user=Depends(current_user)):
    async with service.lock:
        with db() as conn:
            conn.execute('BEGIN IMMEDIATE')
            raw=conn.execute('SELECT * FROM subscriptions WHERE id=? AND user_id=?',(sid,user['id'])).fetchone()
            if not raw:raise HTTPException(404,'Подписка не найдена')
            sub=dict(raw)
            if sub['protocol']=='wg' and wg_fleet_management.fleet.revocation_requested(conn,sid):
                raise HTTPException(409,'Доступ отзывается. Смена ключа недоступна.')
            if sub['access_source']=='trial':raise HTTPException(409,'Перевыпуск станет доступен после покупки тарифа')
            previous=conn.execute('SELECT id,state FROM primary_rotations WHERE subscription_id=? AND request_id=?',(sid,str(data.request_id))).fetchone()
            if previous:return {'rotation':dict(previous),'subscription_id':sid}
            if sub['state']!='active' or sub['expires']<=time.time() or sub['primary_key_state']!='active':
                raise HTTPException(409,'Нужен действующий основной профиль')
            if conn.execute("SELECT 1 FROM primary_rotations WHERE subscription_id=? AND state NOT IN ('completed','canceled')",(sid,)).fetchone():
                raise HTTPException(409,'Основной ключ уже перевыпускается')
            job=str(uuid.uuid4())
            conn.execute('INSERT INTO primary_rotations(id,subscription_id,request_id,old_credential_id,new_credential_id,created) VALUES (?,?,?,?,?,?)',
                (job,sid,str(data.request_id),sub['credential_id'] or c.encrypt(sid),c.encrypt(str(uuid.uuid4())),int(time.time())))
            conn.execute("UPDATE subscriptions SET primary_key_state='rotating',secret=NULL,rotation_error=NULL WHERE id=?",(sid,))
            conn.execute('UPDATE subscription_links SET enabled=0,token_hash=NULL,token_secret=NULL,version=version+1 WHERE subscription_id=? AND enabled=1 AND follow_rotation=0',(sid,))
        return JSONResponse({'rotation':{'id':job,'state':'revoking'},'subscription_id':sid},status_code=201)

@app.post('/api/devices/{did}/rotate')
async def rotate_device(did: str,data: RotationCreate,user=Depends(current_user)):
    async with service.lock:
        with db() as conn:
            conn.execute('BEGIN IMMEDIATE')
            raw=conn.execute('SELECT d.* FROM devices d JOIN subscriptions s ON s.id=d.subscription_id WHERE d.id=? AND s.user_id=?',(did,user['id'])).fetchone()
            if not raw:raise HTTPException(404,'Устройство не найдено')
            device=dict(raw)
            sub=dict(conn.execute('SELECT * FROM subscriptions WHERE id=?',(device['subscription_id'],)).fetchone())
            if sub['protocol']=='wg' and wg_fleet_management.fleet.revocation_requested(conn,sub['id']):
                raise HTTPException(409,'Доступ отзывается. Смена ключа недоступна.')
            if sub['access_source']=='trial':raise HTTPException(409,'Перевыпуск станет доступен после покупки тарифа')
            previous=conn.execute('SELECT id,state FROM device_rotations WHERE device_id=? AND request_id=?',(did,str(data.request_id))).fetchone()
            if previous:return {'rotation':dict(previous),'device':public_device(device,sub)}
            if device['state']!='active' or sub['state']!='active' or min(device['expires'],sub['expires'])<=time.time():
                raise HTTPException(409,'Перевыпуск доступен для действующего профиля')
            active=conn.execute("SELECT 1 FROM device_rotations WHERE device_id=? AND state NOT IN ('completed','canceled')",(did,)).fetchone()
            if active:raise HTTPException(409,'Перевыпуск уже выполняется')
            job=str(uuid.uuid4());identity=str(uuid.uuid4())
            conn.execute('INSERT INTO device_rotations(id,device_id,request_id,old_credential_id,new_credential_id,created) VALUES (?,?,?,?,?,?)',
                (job,did,str(data.request_id),device['credential_id'] or c.encrypt(did),c.encrypt(identity),int(time.time())))
            conn.execute("UPDATE devices SET state='rotating',secret=NULL,error=NULL WHERE id=?",(did,))
            flow_wireguard_devices.invalidate_locked(conn,did)
            device.update(state='rotating',secret=None,error=None)
        return JSONResponse({'rotation':{'id':job,'state':'revoking'},'device':public_device(device,sub)},status_code=201)

@app.delete('/api/devices/{did}')
async def device_revoke(did: str,user=Depends(current_user)):
    async with service.lock:
        row=one('SELECT d.* FROM devices d JOIN subscriptions s ON s.id=d.subscription_id WHERE d.id=? AND s.user_id=?',(did,user['id']))
        if not row: raise HTTPException(404,'Устройство не найдено')
        with db() as conn:
            conn.execute("UPDATE devices SET state='revoking',secret=NULL,next_attempt=0,error=NULL WHERE id=? AND state NOT IN ('revoking','revoked')",(did,))
            conn.execute("UPDATE device_rotations SET state='canceling',next_attempt=0 WHERE device_id=? AND state NOT IN ('completed','canceled')",(did,))
    return {'ok':True}

@app.get('/api/devices/{did}/config')
async def device_config(did: str,user=Depends(current_user)):
    row=one('SELECT d.*,s.protocol,s.state AS parent_state,s.expires AS parent_expires,s.server_id AS parent_server_id FROM devices d JOIN subscriptions s ON s.id=d.subscription_id WHERE d.id=? AND s.user_id=?',(did,user['id']))
    if not row or row['state']!='active' or row['parent_state']!='active' or min(row['expires'],row['parent_expires'])<=time.time():
        raise HTTPException(404,'Действующий профиль не найден')
    if row['protocol'] == 'wg' and servers.detached_server(row['parent_server_id']):
        raise HTTPException(409, 'Подключение к серверу удалено владельцем Shop.')
    return {'config':c.decrypt(row['secret']),'protocol':row['protocol']}

@app.get('/api/devices/{did}/download')
async def device_download(request: Request, did: str,user=Depends(current_user)):
    result=await device_config(did,user)
    if result['protocol']=='wg': wg_client_platform.observe_import(request,result['config'])
    extension='conf' if result['protocol']=='wg' else 'txt'
    return Response(result['config'],media_type='text/plain',headers={'Content-Disposition':f'attachment; filename="pushok-device.{extension}"'})

@app.get('/api/devices/{did}/qr')
async def device_qr(did: str,user=Depends(current_user)):
    result=await device_config(did,user)
    buffer=io.BytesIO();qrcode.make(result['config']).save(buffer,format='PNG')
    return Response(buffer.getvalue(),media_type='image/png')

class LinkUpdate(BaseModel):
    model_config = {'extra':'forbid'}
    action: Literal['enable','rotate','disable']
    version: int = Field(ge=0,strict=True)
    follow_rotation: bool = Field(default=False,strict=True)


def link_metadata(row):
    if not row:return {'enabled':False,'follow_rotation':False,'version':0,'url':None}
    return {'enabled':bool(row['enabled']),'follow_rotation':bool(row['follow_rotation']),'version':row['version'],
            'url':c.PUBLIC_URL+'/sub/'+c.decrypt(row['token_secret']) if row['enabled'] else None}

@app.get('/api/subscriptions/{sid}/link')
async def subscription_link(sid: str,user=Depends(current_user)):
    sub=owned_subscription(sid,user)
    if sub['protocol']!='xui' or sub['access_source']=='trial':raise HTTPException(409,'Ссылки подписки доступны для оплаченного VLESS')
    return link_metadata(one('SELECT * FROM subscription_links WHERE subscription_id=?',(sid,)))

@app.put('/api/subscriptions/{sid}/link')
async def update_subscription_link(sid: str,data: LinkUpdate,user=Depends(current_user)):
    async with service.lock:
        sub=owned_subscription(sid,user)
        if sub['protocol']!='xui' or sub['access_source']=='trial':raise HTTPException(409,'Ссылки подписки доступны для оплаченного VLESS')
        with db() as conn:
            conn.execute('BEGIN IMMEDIATE')
            raw=conn.execute('SELECT * FROM subscription_links WHERE subscription_id=?',(sid,)).fetchone()
            before=dict(raw) if raw else None
            if (before['version'] if before else 0)!=data.version:raise HTTPException(409,'Настройки ссылки изменились. Обновите окно.')
            if data.action=='enable' and (sub['state']!='active' or sub['expires']<=time.time() or sub['primary_key_state']!='active'):
                raise HTTPException(409,'Включение ссылки доступно для действующего основного профиля')
            if data.action=='rotate' and (not before or not before['enabled']):raise HTTPException(409,'Сначала включите ссылку')
            if data.action=='disable' and not before:return link_metadata(None)
            new_token=data.action=='rotate' or (data.action=='enable' and (not before or not before['enabled']))
            token=secrets.token_urlsafe(32) if new_token else None
            encrypted=c.encrypt(token) if new_token else (before['token_secret'] if before else None)
            hashed=digest(token) if new_token else (before['token_hash'] if before else None)
            enabled=data.action!='disable'
            if not enabled:encrypted=hashed=None
            conn.execute('INSERT INTO subscription_links(subscription_id,token_hash,token_secret,enabled,follow_rotation,version,created) VALUES (?,?,?,?,?,?,?) ON CONFLICT(subscription_id) DO UPDATE SET token_hash=excluded.token_hash,token_secret=excluded.token_secret,enabled=excluded.enabled,follow_rotation=excluded.follow_rotation,version=excluded.version',
                (sid,hashed,encrypted,int(enabled),int(data.follow_rotation),data.version+1,int(time.time())))
            result=dict(conn.execute('SELECT * FROM subscription_links WHERE subscription_id=?',(sid,)).fetchone())
        return link_metadata(result)

@app.get('/sub/{token}')
async def export_subscription(token: str):
    if not re.fullmatch(r'[A-Za-z0-9_-]{43}',token):raise HTTPException(404,'Подписка недоступна')
    row=one('SELECT s.* FROM subscription_links l JOIN subscriptions s ON s.id=l.subscription_id WHERE l.token_hash=? AND l.enabled=1',(digest(token),))
    if not row or row['protocol']!='xui' or row['access_source']=='trial' or row['state']!='active' or row['primary_key_state']!='active' or row['expires']<=time.time() or not row['secret']:
        raise HTTPException(404,'Подписка недоступна')
    try:config=c.decrypt(row['secret'])
    except Exception:raise HTTPException(503,'Профиль временно недоступен') from None
    if config.startswith('https://'):
        try:
            parsed=urlsplit(config)
            parsed.port
        except (TypeError, ValueError):
            raise HTTPException(503,'Профиль временно недоступен') from None
        if (len(config)>4096 or not parsed.hostname or parsed.username or parsed.password
                or parsed.fragment or any(ord(ch)<33 for ch in config)):
            raise HTTPException(503,'Профиль временно недоступен')
        # Сохраняем URL и User-Agent клиента: панель формирует для него формат подписки.
        return RedirectResponse(config,status_code=302,headers={
            'Cache-Control':'no-store','Referrer-Policy':'no-referrer',
            'X-Robots-Tag':'noindex, nofollow, noarchive'})
    if not config.startswith('vless://') or len(config)>16384 or any(ord(ch)<33 for ch in config):
        raise HTTPException(503,'Профиль временно недоступен')
    body=base64.b64encode((config+'\n').encode()).decode()
    return Response(body,media_type='text/plain',headers={'Subscription-Userinfo':'expire='+str(row['expires']),'Profile-Update-Interval':'12',
        'Content-Disposition':'attachment; filename="pushok-subscription.txt"','X-Robots-Tag':'noindex, nofollow, noarchive'})

class FlowWireGuardLinkAction(BaseModel):
    model_config = {'extra':'forbid'}
    action: Literal['enable','rotate','disable']
    version: int = Field(ge=0, strict=True)


@app.get('/api/flow/wireguard/subscriptions/{sid}/link')
async def flow_wireguard_link_status(sid: str, user=Depends(current_user)):
    return flow_wireguard.link_for_user(user['id'], sid)


@app.put('/api/flow/wireguard/subscriptions/{sid}/link')
async def flow_wireguard_link_change(sid: str, data: FlowWireGuardLinkAction,
                                    user=Depends(current_user)):
    async with service.lock:
        return flow_wireguard.change_link(user['id'], sid, data.action, data.version)


@app.get('/flow/wireguard/{token}')
async def flow_wireguard_public_feed(request: Request, token: str):
    document = wg_client_platform.feed(request,flow_wireguard.feed_for_link(token,
        version=flow_wireguard_v2.requested_version(request),
        request_nonce=flow_wireguard_v2.requested_nonce(request)))
    return JSONResponse(document, headers={'Cache-Control':'no-store',
        'Pragma':'no-cache','X-Robots-Tag':'noindex, nofollow, noarchive',
        'Referrer-Policy':'no-referrer','Vary':flow_wireguard_v2.response_vary(request)})


# Device feeds reuse the existing per-device provisioning lifecycle.
@app.get('/api/flow/wireguard/devices/{did}/link')
async def flow_device_link_status(did: str,user=Depends(current_user)):
    return flow_wireguard_devices.link_for_user(user['id'],did)


@app.put('/api/flow/wireguard/devices/{did}/link')
async def flow_device_link_change(did: str,data: FlowWireGuardLinkAction,user=Depends(current_user)):
    async with service.lock:
        return flow_wireguard_devices.change_link(user['id'],did,data.action,data.version)


@app.get('/api/flow/wireguard/devices/{did}')
async def flow_device_feed(request: Request, did: str,user=Depends(current_user)):
    return JSONResponse(wg_client_platform.feed(request,flow_wireguard_devices.feed_for_user(user['id'],did,
        version=flow_wireguard_v2.requested_version(request),
        request_nonce=flow_wireguard_v2.requested_nonce(request))),
        headers={'Cache-Control':'no-store','Pragma':'no-cache','X-Robots-Tag':'noindex, nofollow, noarchive',
                 'Vary':flow_wireguard_v2.response_vary(request)})


@app.get('/flow/wireguard/device/{token}')
async def flow_device_public_feed(request: Request, token: str):
    return JSONResponse(wg_client_platform.feed(request,flow_wireguard_devices.feed_for_link(token,
        version=flow_wireguard_v2.requested_version(request),
        request_nonce=flow_wireguard_v2.requested_nonce(request))),
        headers={'Cache-Control':'no-store','Pragma':'no-cache','X-Robots-Tag':'noindex, nofollow, noarchive',
                 'Referrer-Policy':'no-referrer','Vary':flow_wireguard_v2.response_vary(request)})


# Owner-enabled, bounded starter access for registered Shop users.
@app.get('/api/admin/flow/wireguard/auto', dependencies=[Depends(admin)])
async def flow_auto_policy():
    return flow_auto_provision.policy()


@app.put('/api/admin/flow/wireguard/auto', dependencies=[Depends(admin)])
async def flow_auto_policy_update(data: flow_auto_provision.PolicyUpdate):
    return await flow_auto_provision.update_policy(data)


# Public only in the sense that it needs no Shop cookie: every request must
# carry a valid one-minute signed MTProxy proof, consumed exactly once.
@app.get('/api/flow/cabinet-presence')
async def flow_cabinet_presence(request: Request):
    from . import flow_presence
    flow_presence.authorize(request.headers.get('X-Pushok-Presence'))
    return JSONResponse(await flow_presence.snapshot(), headers=flow_identity_bridge.headers())


@app.post('/api/flow/guest')
def flow_guest_claim(data: flow_guests.GuestRequest, request: Request):
    reply = flow_guests.claim(data.device, request.headers.get('authorization', ''),
                              request.client.host if request.client else 'unknown')
    reply = flow_identity_bridge.compatible_flow_reply(
        reply, request.headers.get('host', ''))
    return JSONResponse(reply, headers=flow_identity_bridge.headers())


@app.post('/api/flow/bridge/exchange')
async def flow_bridge_exchange(data: flow_identity_bridge.ExchangeRequest, request: Request):
    async with service.lock:
        value = flow_identity_bridge.exchange(data.ticket, data.client_id)
    value = flow_identity_bridge.compatible_flow_reply(
        value, request.headers.get('host', ''))
    return JSONResponse(value, headers=flow_identity_bridge.headers())


# Shop-session endpoints for accounts that already own WireGuard access.
# They do not create free subscriptions or accept an MTProxy read-only token.
@app.get('/api/flow/wireguard/connections')
async def flow_wireguard_connections(user=Depends(current_user)):
    flow_auto_provision.after_login(user['id'])
    return flow_wireguard.discover(user['id'])

@app.get('/api/flow/wireguard/subscriptions/{sid}')
async def flow_wireguard_feed(request: Request, sid: str, user=Depends(current_user)):
    document = wg_client_platform.feed(request,flow_wireguard.feed_for_owned_subscription(user['id'], sid,
        version=flow_wireguard_v2.requested_version(request),
        request_nonce=flow_wireguard_v2.requested_nonce(request)))
    return JSONResponse(document, headers={'Cache-Control': 'no-store',
        'Pragma': 'no-cache', 'X-Robots-Tag': 'noindex, nofollow, noarchive',
        'Vary':flow_wireguard_v2.response_vary(request)})

@app.get('/api/subscriptions/{sid}/config')
async def config_file(sid: str, user=Depends(current_user)):
    sub = one('SELECT * FROM subscriptions WHERE id=? AND user_id=?', (sid, user['id']))
    if not sub or sub['state'] != 'active' or sub['expires'] <= time.time() or sub['primary_key_state']!='active':
        raise HTTPException(404, 'Активная подписка не найдена')
    if sub['protocol'] == 'wg' and servers.detached_server(sub['server_id']):
        raise HTTPException(409, 'Подключение к серверу удалено владельцем Shop.')
    return {'config': c.decrypt(sub['secret']), 'protocol': sub['protocol']}

@app.get('/api/subscriptions/{sid}/download')
async def download(request: Request, sid: str, user=Depends(current_user)):
    result = await config_file(sid, user)
    if result['protocol']=='wg': wg_client_platform.observe_import(request,result['config'])
    extension = 'conf' if result['protocol'] == 'wg' else 'txt'
    return Response(result['config'], media_type='text/plain', headers={
        'Content-Disposition': f'attachment; filename="pushok.{extension}"'})

@app.get('/api/subscriptions/{sid}/qr')
async def qr(sid: str, user=Depends(current_user)):
    result = await config_file(sid, user)
    img = qrcode.make(result['config'])
    buffer = io.BytesIO()
    img.save(buffer, format='PNG')
    return Response(buffer.getvalue(), media_type='image/png')


def admin_plan(row):
    return {**row, 'enabled': bool(row['enabled']), 'free_auto_renew': bool(row['free_auto_renew']), 'price': 0 if row['is_free'] else row['price'], 'stars': 0 if row['is_free'] else row['stars']}


@app.get('/api/admin/servers', dependencies=[Depends(admin)])
async def admin_servers():
    return {'servers':servers.list_servers(), 'unassigned_subscriptions':one('SELECT count(*) AS n FROM subscriptions WHERE server_id IS NULL')['n']}

def _server_profile_error(data, fallback):
    """Do not expose credentials or full server URLs in validation responses."""
    settings = data.settings
    if (isinstance(settings, dict)
            and settings.get('api') == 'wgdashboard'):
        raw = settings.get('url')
        if isinstance(raw, str):
            try:
                from ipaddress import ip_address
                parsed = urlsplit(raw)
                host = parsed.hostname
                if (parsed.scheme == 'http' and host and
                        not (ip_address(host).is_private if _is_ip_address(host)
                             else host == 'localhost' or ('.' not in host and ':' not in host))):
                    return ('Для WGDashboard с публичным IP нужен HTTPS. '
                            'Порт панели и UDP-порт WireGuard — разные адреса.')
            except ValueError:
                pass
    return fallback


def _is_ip_address(host):
    from ipaddress import ip_address
    try:
        ip_address(host)
        return True
    except ValueError:
        return False


@app.post('/api/admin/servers', dependencies=[Depends(admin)])
async def create_server(data: ServerCreate):
    async with service.lock:
        try:
            result = servers.create(data)
        except (ValidationError, ValueError):
            raise HTTPException(422,_server_profile_error(data,'Проверьте профиль подключения: API, адрес, секреты, inbound и параметры протокола.')) from None
    return JSONResponse(result, status_code=201)

@app.put('/api/admin/servers/{sid}', dependencies=[Depends(admin)])
async def update_server(sid: str, data: ServerUpdate):
    async with service.lock:
        try:
            return servers.update(sid,data)
        except (ValidationError, ValueError):
            raise HTTPException(422,_server_profile_error(data,'Проверьте профиль подключения. Секреты в ответе не возвращаются.')) from None

@app.patch('/api/admin/servers/{sid}/credentials', dependencies=[Depends(admin)])
async def update_server_credentials(sid: str, data: ServerCredentials):
    async with service.lock:
        try:
            return servers.update_credentials(sid, data)
        except (ValidationError, ValueError):
            raise HTTPException(422, 'Проверьте новые данные доступа для выбранного режима API.') from None

@app.post('/api/admin/servers/{sid}/disconnect')
async def disconnect_server(sid: str, data: ServerDisconnect, actor=Depends(admin)):
    _developer_only(actor)
    async with service.lock:
        return servers.disconnect_wgdashboard(sid, data.version)


@app.post('/api/admin/servers/{sid}/check', dependencies=[Depends(admin)])
async def check_server(sid: str):
    if servers.detached_server(sid):
        raise HTTPException(409, 'Подключение WGDashboard удалено.')
    await server_routing.probe(sid)
    return next(item for item in servers.list_servers() if item['id']==sid)


@app.get('/api/admin/server-routing',dependencies=[Depends(admin)])
async def routing_report():
    return server_routing.report()


@app.put('/api/admin/server-routing/policy',dependencies=[Depends(admin)])
async def routing_policy(data:server_routing.PolicyUpdate):
    return server_routing.update_policy(data)


@app.put('/api/admin/server-routing/nodes/{sid}',dependencies=[Depends(admin)])
async def routing_node(sid:str,data:server_routing.NodeUpdate):
    return server_routing.update_node(sid,data)


@app.get('/api/admin/server-routing/history/{sid}',dependencies=[Depends(admin)])
async def routing_history(sid:str):
    return server_routing.history(sid)


@app.get('/api/admin/plans', dependencies=[Depends(admin)])
async def admin_plans():
    return {'plans': [admin_plan(row) for row in all_rows('SELECT * FROM plans ORDER BY position,id')]}


@app.post('/api/admin/plans', dependencies=[Depends(admin)])
async def create_plan(data: PlanCreate):
    async with service.lock:
        with db() as conn:
            conn.execute('BEGIN IMMEDIATE')
            payment_policy.require_plan_price(conn, data.price)
            if conn.execute('SELECT 1 FROM plans WHERE id=?', (data.id,)).fetchone():
                raise HTTPException(409, 'Тариф с таким кодом уже существует. Обновите список тарифов.')
            position = conn.execute('SELECT coalesce(max(position),-1)+1 FROM plans').fetchone()[0]
            conn.execute('INSERT INTO plans(id,name,days,price,stars,is_free,enabled,position,updated,device_limit,free_activation_limit,free_traffic_gb,free_auto_renew,free_max_renewals) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                         (data.id, data.name, data.days, max(1,data.price), max(1,data.stars), int(data.price==0), int(data.enabled), position, int(time.time()),data.device_limit,data.free_activation_limit,data.free_traffic_gb,int(data.free_auto_renew),data.free_max_renewals))
            saved = dict(conn.execute('SELECT * FROM plans WHERE id=?', (data.id,)).fetchone())
            conn.execute('INSERT INTO plan_changes(plan_id,created,before_data,after_data) VALUES (?,?,?,?)',
                         (data.id, saved['updated'], 'null', json.dumps(saved, ensure_ascii=False)))
    return JSONResponse(admin_plan(saved), status_code=201)

@app.put('/api/admin/plans/{plan_id}', dependencies=[Depends(admin)])
async def update_plan(plan_id: str, data: PlanUpdate):
    async with service.lock:
        with db() as conn:
            conn.execute('BEGIN IMMEDIATE')
            payment_policy.require_plan_price(conn, data.price)
            row = conn.execute('SELECT * FROM plans WHERE id=?', (plan_id,)).fetchone()
            if row is None:
                raise HTTPException(404, 'Тариф не найден')
            before = dict(row)
            if before['version'] != data.version:
                raise HTTPException(409, 'Тариф уже изменён. Обновите страницу перед сохранением.')
            if all((0 if before['is_free'] else before[key]) == value for key, value in data.model_dump(exclude={'version','device_limit'},exclude_none=True).items() if key in ('price','stars')) and all(before[key] == value for key, value in data.model_dump(exclude={'version','price','stars'},exclude_none=True).items()):
                return admin_plan(before)
            conn.execute('UPDATE plans SET name=?,days=?,price=?,stars=?,is_free=?,enabled=?,device_limit=?,free_activation_limit=?,free_traffic_gb=?,free_auto_renew=?,free_max_renewals=?,version=version+1,updated=? WHERE id=?',
                         (data.name, data.days, max(1,data.price), max(1,data.stars), int(data.price==0), int(data.enabled),before['device_limit'] if data.device_limit is None else data.device_limit,data.free_activation_limit,data.free_traffic_gb,int(data.free_auto_renew),data.free_max_renewals,int(time.time()),plan_id))
            after = dict(conn.execute('SELECT * FROM plans WHERE id=?', (plan_id,)).fetchone())
            conn.execute('INSERT INTO plan_changes(plan_id,created,before_data,after_data) VALUES (?,?,?,?)',
                         (plan_id, after['updated'], json.dumps(before, ensure_ascii=False), json.dumps(after, ensure_ascii=False)))
    return admin_plan(after)

@app.get('/api/admin/diagnostics',dependencies=[Depends(admin)])
async def diagnostic_report():
    try:return diagnostics.report(dict(service.worker_health))
    except sqlite3.Error:raise HTTPException(503,'Не удалось прочитать локальное состояние магазина') from None

@app.get('/api/admin/commerce-analytics', dependencies=[Depends(admin)])
async def commerce_analytics_report(
        start: int | None = Query(default=None, ge=0, le=commerce_analytics.MAX_TIME),
        end: int | None = Query(default=None, ge=1, le=commerce_analytics.MAX_TIME)):
    return commerce_analytics.report(start, end)


@app.get('/api/admin/overview', dependencies=[Depends(admin)])
async def overview():
    return {'orders': all_rows('SELECT o.*,u.email,u.telegram_id FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.created DESC LIMIT 200'),
            'users': one('SELECT count(*) AS count FROM users')['count'],
            'active': one("SELECT count(*) AS count FROM subscriptions WHERE state='active' AND expires>?", (int(time.time()),))['count'],
            'revenue': one("SELECT coalesce(sum(amount),0) AS amount FROM orders WHERE status IN ('paid','active') AND currency='RUB'")['amount'],
            'stars': one("SELECT coalesce(sum(amount),0) AS amount FROM orders WHERE status IN ('paid','active') AND currency='XTR'")['amount']}


@app.get('/api/admin/users', dependencies=[Depends(admin)])
async def admin_users(q: str = Query(default='', max_length=100),
                      page: int = Query(default=1, ge=1, le=1000000),
                      page_size: int = Query(default=25, ge=1, le=100)):
    query = q.strip()
    where, args = '', []
    if query:
        escaped = query.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
        where = "WHERE (u.email LIKE ? ESCAPE '\\' OR CAST(u.id AS TEXT)=? OR CAST(u.telegram_id AS TEXT)=?)"
        args = ['%' + escaped + '%', query, query]
    with db() as conn:
        conn.execute('BEGIN')
        total = conn.execute('SELECT count(*) FROM users u ' + where, args).fetchone()[0]
        rows = conn.execute("""SELECT u.id,u.email,u.telegram_id,u.created,
            (SELECT count(*) FROM subscriptions s WHERE s.user_id=u.id AND s.state='active' AND s.expires>?) AS active_subscriptions,
            (SELECT count(*) FROM orders o WHERE o.user_id=u.id) AS orders_count
            FROM users u """ + where + ' ORDER BY u.created DESC,u.id DESC LIMIT ? OFFSET ?',
            [int(time.time()), *args, page_size, (page-1)*page_size]).fetchall()
    return {'users': [dict(row) for row in rows], 'total': total, 'page': page, 'page_size': page_size}

# Destructive maintenance requires the developer role regardless of
# delegated customer/catalog/server privileges.
def _developer_only(actor):
    if actor.get('role') != 'owner':
        raise HTTPException(403, 'Удаление доступно только разработчику')


# Account-scoped WG renewals: only the Developer can grant days without
# a paid order. The remote WGDashboard expiration must be verified first.
@app.get('/api/admin/users/{user_id}/wireguard/extend/plan')
async def admin_flow_extend_plan(
        user_id: int = APIPath(ge=1, le=9223372036854775807),
        days: int = Query(default=30, ge=1, le=365),
        shorten: bool = False, actor=Depends(admin)):
    _developer_only(actor)
    return flow_owner_extension.proposal(user_id, days, shorten)


@app.get('/api/admin/users/{user_id}/wireguard/extend/pending')
async def admin_flow_extend_pending(
        user_id: int = APIPath(ge=1, le=9223372036854775807),
        actor=Depends(admin)):
    _developer_only(actor)
    return flow_owner_extension.pending(user_id)


@app.post('/api/admin/users/{user_id}/wireguard/extend')
async def admin_flow_extend(
        data: flow_owner_extension.Extension,
        user_id: int = APIPath(ge=1, le=9223372036854775807),
        actor=Depends(admin)):
    _developer_only(actor)
    async with service.lock:
        return await flow_owner_extension.extend(user_id, data, actor.get('id'))


@app.get('/api/admin/users/{user_id}/delete/preview')
async def admin_user_delete_preview(
        user_id: int = APIPath(ge=1, le=9223372036854775807),
        actor=Depends(admin)):
    _developer_only(actor)
    return admin_user_cleanup.preview(user_id)


@app.post('/api/admin/users/{user_id}/delete')
async def admin_user_delete(
        data: admin_user_cleanup.DeleteUser,
        user_id: int = APIPath(ge=1, le=9223372036854775807),
        actor=Depends(admin)):
    _developer_only(actor)
    async with service.lock:
        return admin_user_cleanup.remove(user_id, data)


@app.post('/api/admin/subscriptions/{sid}/revoke')
async def admin_subscription_revoke(sid: str = APIPath(min_length=1,max_length=100),
                                    actor=Depends(admin)):
    _developer_only(actor)
    return await admin_cleanup.revoke_subscription(sid)


@app.post('/api/admin/subscriptions/{sid}/remove')
async def admin_subscription_remove(sid: str = APIPath(min_length=1,max_length=100),
                                    actor=Depends(admin)):
    _developer_only(actor)
    return await admin_cleanup.remove_subscription(sid)


@app.delete('/api/admin/subscriptions/{sid}')
async def admin_subscription_delete(sid: str = APIPath(min_length=1,max_length=100),
                                    actor=Depends(admin)):
    _developer_only(actor)
    async with service.lock:
        return admin_cleanup.purge_subscription(sid)


@app.delete('/api/admin/plans/{plan_id}')
async def admin_plan_delete(plan_id: str = APIPath(min_length=1,max_length=32),
                            actor=Depends(admin)):
    _developer_only(actor)
    async with service.lock:
        return admin_cleanup.delete_unused_plan(plan_id)


@app.put('/api/admin/servers/{sid}/visibility')
async def admin_server_visibility(
        data: ServerVisibility,
        sid: str = APIPath(min_length=1,max_length=100),
        actor=Depends(admin)):
    _developer_only(actor)
    expected = 'ARCHIVE_SERVER' if data.hidden else 'RESTORE_SERVER'
    if data.confirmation != expected:
        raise HTTPException(422, 'Подтвердите действие с архивом сервера.')
    async with service.lock:
        return servers.owner_set_visibility(sid, version=data.version, hidden=data.hidden)


@app.delete('/api/admin/servers/{sid}')
async def admin_server_delete(sid: str = APIPath(min_length=1,max_length=100),
                              actor=Depends(admin)):
    _developer_only(actor)
    async with service.lock:
        return admin_cleanup.delete_unused_server(sid)


# The Flow bridge entitlement is account-scoped; no device hash is read
# or exposed. The legacy phone recovery endpoint remains for old admin URLs.
@app.get('/api/admin/users/{user_id}/flow/account')
async def admin_flow_account_status(
        user_id: int = APIPath(ge=1, le=9223372036854775807),
        actor=Depends(admin)):
    _developer_only(actor)
    return flow_identity_bridge.account_status(user_id)


# Developer-only Flow phone-binding diagnostics. No private identifiers are read
# by the admin panel, and release is restricted to never-issued WireGuard.
@app.get('/api/admin/users/{user_id}/flow/device')
async def admin_flow_device_binding_check(
        user_id: int = APIPath(ge=1, le=9223372036854775807),
        actor=Depends(admin)):
    _developer_only(actor)
    return flow_bridge_recovery.inspect(user_id)


@app.post('/api/admin/users/{user_id}/flow/device/release')
async def admin_flow_unused_device_release(
        data: flow_bridge_recovery.ReleaseRequest,
        user_id: int = APIPath(ge=1, le=9223372036854775807),
        actor=Depends(admin)):
    _developer_only(actor)
    async with service.lock:
        return flow_bridge_recovery.release_unused(user_id, data)


@app.get('/api/admin/users/{user_id}/wireguard/peer')
async def admin_wireguard_peer_check(
        user_id: int = APIPath(ge=1, le=9223372036854775807),
        actor=Depends(admin)):
    _developer_only(actor)
    return await wg_peer_diagnostics.inspect(user_id)


@app.post('/api/admin/users/{user_id}/wireguard/restore')
async def admin_wireguard_peer_restore(
        user_id: int = APIPath(ge=1, le=9223372036854775807),
        actor=Depends(admin)):
    _developer_only(actor)
    return await wg_peer_diagnostics.restore_primary(user_id)


@app.post('/api/admin/users/{user_id}/wireguard/retry')
async def admin_wireguard_peer_retry(
        user_id: int = APIPath(ge=1, le=9223372036854775807),
        actor=Depends(admin)):
    _developer_only(actor)
    return await wg_peer_diagnostics.retry_pending(user_id)


@app.get('/api/admin/users/{user_id}', dependencies=[Depends(admin)])
async def admin_user(user_id: int = APIPath(ge=1, le=9223372036854775807),
                     orders_page: int = Query(default=1, ge=1, le=1000000),
                     orders_page_size: int = Query(default=20, ge=1, le=100)):
    with db() as conn:
        conn.execute('BEGIN')
        row = conn.execute('SELECT id,email,telegram_id,created FROM users WHERE id=?', (user_id,)).fetchone()
        if row is None:
            raise HTTPException(404, 'Пользователь не найден')
        subscriptions = [dict(sub) for sub in conn.execute(
            'SELECT id,user_id,protocol,expires,state,device_limit FROM subscriptions WHERE user_id=? ORDER BY protocol,id', (user_id,))]
        for sub in subscriptions:
            reason = admin_cleanup.purge_blocker(conn, sub)
            sub['can_delete'] = reason is None
            sub['delete_blocker'] = reason
            sub.pop('user_id', None)
        total = conn.execute('SELECT count(*) FROM orders WHERE user_id=?', (user_id,)).fetchone()[0]
        orders = [dict(order) for order in conn.execute("""SELECT id,protocol,plan,plan_name,days,amount,
            currency,method,status,created,attempts,error,promo_code,promo_percent,base_amount,discount FROM orders WHERE user_id=?
            ORDER BY created DESC,id DESC LIMIT ? OFFSET ?""", (user_id, orders_page_size, (orders_page-1)*orders_page_size))]
    now = int(time.time())
    for sub in subscriptions:
        sub['access_active'] = sub['state'] == 'active' and sub['expires'] > now
    return {'user': dict(row), 'subscriptions': subscriptions, 'orders': orders,
            'orders_total': total, 'orders_page': orders_page, 'orders_page_size': orders_page_size}


@app.get('/api/admin/orders', dependencies=[Depends(admin)])
async def admin_orders(q: str = Query(default='', max_length=100),
                       status: Literal['', 'pending', 'checkout', 'paid', 'active', 'canceled'] = '',
                       method: Literal['', 'manual', 'yookassa', 'sbp', 'platega', 'stars','trial','referral'] = '',
                       protocol: Literal['', 'xui', 'wg', 'vmess', 'hysteria2','tuic'] = '',
                       page: int = Query(default=1, ge=1, le=1000000),
                       page_size: int = Query(default=25, ge=1, le=100)):
    conditions, args = [], []
    query = q.strip()
    if query:
        escaped = query.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
        conditions.append("(o.id LIKE ? ESCAPE '\\' OR u.email LIKE ? ESCAPE '\\' OR CAST(u.telegram_id AS TEXT)=? OR CAST(u.id AS TEXT)=?)")
        args.extend(['%' + escaped + '%', '%' + escaped + '%', query, query])
    for field, value in (('status', status), ('method', method), ('protocol', protocol)):
        if value:
            conditions.append('o.' + field + '=?')
            args.append(value)
    where = ' WHERE ' + ' AND '.join(conditions) if conditions else ''
    with db() as conn:
        conn.execute('BEGIN')
        total = conn.execute('SELECT count(*) FROM orders o JOIN users u ON u.id=o.user_id' + where, args).fetchone()[0]
        rows = conn.execute("""SELECT o.id,o.user_id,o.protocol,o.plan,o.plan_name,o.days,o.amount,
            o.currency,o.method,o.status,o.created,o.attempts,o.error,o.promo_code,o.promo_percent,o.base_amount,o.discount,u.email,u.telegram_id,
            (o.status='pending' AND o.method='manual' AND o.payment_id IS NULL) AS can_confirm,
            (o.status='paid') AS can_retry
            FROM orders o JOIN users u ON u.id=o.user_id""" + where +
            ' ORDER BY o.created DESC,o.id DESC LIMIT ? OFFSET ?', [*args, page_size, (page-1)*page_size]).fetchall()
    orders = []
    for row in rows:
        item = dict(row)
        item['can_confirm'] = bool(item['can_confirm'])
        item['can_reject'] = item['can_confirm']
        item['can_retry'] = bool(item['can_retry'])
        orders.append(item)
    return {'orders': orders, 'total': total, 'page': page, 'page_size': page_size}

@app.post('/api/admin/orders/{oid}/confirm', dependencies=[Depends(admin)])
async def confirm(oid: str):
    async with service.lock:
        order = one('SELECT * FROM orders WHERE id=?', (oid,))
        if not order:
            raise HTTPException(404, 'Заказ не найден')
        if order['payment_id'] or order['method'] != 'manual':
            raise HTTPException(409, 'Платёж проверяется через ЮKassa')
        if order['status'] == 'canceled':
            raise HTTPException(409, 'Заказ отменён')
        with db() as conn:
            changed = conn.execute("UPDATE orders SET status='paid' WHERE id=? AND status='pending'", (oid,)).rowcount
            if changed:
                referrals.award_locked(conn,oid)
                conn.execute('INSERT INTO audit(created,action,order_id) VALUES (?,?,?)',
                             (int(time.time()), 'manual_payment_confirmed', oid))
    return {'ok': True}

@app.post('/api/admin/orders/{oid}/reject', dependencies=[Depends(admin)])
async def reject(oid: str):
    async with service.lock:
        order = one('SELECT * FROM orders WHERE id=?', (oid,))
        if not order or order['status'] != 'pending' or order['method'] != 'manual' or order['payment_id']:
            raise HTTPException(409, 'Можно отменить только неоплаченный ручной заказ')
        execute("UPDATE orders SET status='canceled' WHERE id=?", (oid,))
        execute('INSERT INTO audit(created,action,order_id) VALUES (?,?,?)', (int(time.time()), 'manual_order_canceled', oid))
    return {'ok': True}

@app.post('/api/admin/orders/{oid}/retry', dependencies=[Depends(admin)])
async def retry(oid: str):
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        order = conn.execute("SELECT user_id,protocol,status FROM orders WHERE id=?", (oid,)).fetchone()
        if not order:
            raise HTTPException(404, 'Заказ не найден')
        if order['status'] != 'paid':
            raise HTTPException(409, 'Повтор доступен только в очереди выдачи')
        # The worker processes a single subscription in trial-first, then FIFO order.
        first = conn.execute("SELECT id FROM orders WHERE user_id=? AND protocol=? AND status='paid' "
                             "ORDER BY (kind='trial') DESC,created,id LIMIT 1",
                             (order['user_id'],order['protocol'])).fetchone()
        conn.execute("UPDATE orders SET next_attempt=0 WHERE id IN (?,?)", (first['id'],oid))
    return {'ok': True}

app.include_router(vpn_miniapp.router)
app.include_router(vpn_flow_handoff.router)
app.include_router(vpn_portal.router)

# This namespace accepts only the dedicated Mini App session. The shared
# business functions retain their normal ownership and price checks.
@app.get('/api/vpn-miniapp/config')
async def vpn_public_config():
    vpn_miniapp.require_enabled()
    return {'name': 'Pushok VPN', 'bot_username': vpn_miniapp.bot_username(),
            'bot_url': 'https://t.me/' + vpn_miniapp.bot_username(),
            **shop_settings.public(),
            'privacy': bank_review.privacy_text()}


@app.get('/api/vpn-miniapp/catalog')
async def vpn_catalog(user=Depends(vpn_miniapp.current_user)):
    result = catalog_for_user(user)
    result.pop('appearance', None)
    result.pop('pushok_id', None)
    result.pop('mtproxy_login', None)
    result['guest_access'] = False
    result['bot_username'] = vpn_miniapp.bot_username()
    result['payment_available'] = bool(result['payment_available'] and shop_settings.terms_configured())
    return result


@app.get('/vpn/legal/{document}')
async def vpn_legal(document: Literal['terms', 'privacy', 'support']):
    from html import escape
    # Public documents remain reachable without a Telegram session, including
    # while bot checkout is temporarily disabled during provider approval.
    settings = {**shop_settings.public(), 'privacy': bank_review.privacy_text()}
    title = {'terms': 'Пользовательское соглашение', 'privacy': 'Политика конфиденциальности', 'support': 'Поддержка'}[document]
    base = escape(c.BASE_PATH, quote=True)
    nav = ' · '.join(f'<a href="{base}/vpn/legal/{key}">{label}</a>' for key, label in
                     [('terms', 'Пользовательское соглашение'), ('privacy', 'Политика конфиденциальности'), ('support', 'Поддержка')])
    actions = bank_review.support_actions() if document == 'support' else ''
    return HTMLResponse(f'''<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{title} · Pushok VPN</title>
<link rel="stylesheet" href="{base}/static/vpn-miniapp.css"></head><body class="vpn-miniapp">
<main class="app-frame"><p><a href="{base}/vpn">← Pushok VPN</a></p><h1>{title}</h1>
<article class="card" style="white-space:pre-wrap;overflow-wrap:anywhere">{escape(settings[document])}</article>
{actions}<footer class="legal-links">{nav}</footer>{bank_review.review_marker()}</main></body></html>''', headers={'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})


def vpn_order_view(order):
    # Historical VPN purchases remain visible, but another bot's unpaid
    # invoice is never offered as this bot's checkout.
    return {**order, 'payment_url': order.get('payment_url') if vpn_sales.owns_invoice(order['id']) else None,
            'instructions': ''}


@app.get('/api/vpn-miniapp/me')
async def vpn_account(user=Depends(vpn_miniapp.current_user)):
    result = await me(user)
    vpn_portal.add_subscription_activity(result['subscriptions'], user['id'])
    result['orders'] = [vpn_order_view(row) for row in result['orders']]
    result['referrals'] = vpn_portal.referral_summary(user)
    return result


@app.post('/api/vpn-miniapp/orders')
async def vpn_purchase(data: Purchase, user=Depends(vpn_miniapp.current_user)):
    oid = await vpn_sales.checkout(data, user)
    return vpn_order_view(await order_status(oid, user))


@app.get('/api/vpn-miniapp/orders/{oid}')
async def vpn_order_status(oid: str, user=Depends(vpn_miniapp.current_user)):
    return vpn_order_view(await order_status(oid, user))


@app.post('/api/vpn-miniapp/quote')
async def vpn_quote(data: promos.Quote, user=Depends(vpn_miniapp.current_user)):
    return promos.quote(data, user)


@app.post('/api/vpn-miniapp/referrals/redeem')
async def vpn_referral_redeem(data: referrals.Redeem, user=Depends(vpn_miniapp.current_user)):
    return await referral_redeem(data, user)


@app.post('/api/vpn-miniapp/access/start')
async def vpn_start_access(user=Depends(vpn_miniapp.current_user)):
    # Used after an explicit decision to continue without a pending invitation.
    # The existing starter policy remains the only authority to grant access.
    flow_auto_provision.after_login(user['id'])
    return {'ok': True}


@app.get('/api/vpn-miniapp/subscriptions/{sid}/config')
async def vpn_config(sid: str, user=Depends(vpn_miniapp.current_user)):
    vpn_portal.require_connection_details()
    return await config_file(sid, user)


@app.get('/api/vpn-miniapp/subscriptions/{sid}/download')
async def vpn_download(request: Request, sid: str, user=Depends(vpn_miniapp.current_user)):
    vpn_portal.require_connection_details()
    return await download(request, sid, user)


@app.get('/api/vpn-miniapp/subscriptions/{sid}/qr')
async def vpn_qr(sid: str, user=Depends(vpn_miniapp.current_user)):
    vpn_portal.require_connection_details(qr=True)
    return await qr(sid, user)


def vpn_subscription_protocol(sid, user):
    row = one('SELECT protocol FROM subscriptions WHERE id=? AND user_id=?', (sid, user['id']))
    if not row or row['protocol'] not in ('wg', 'xui'):
        raise HTTPException(404, 'Ссылка для этой подписки недоступна')
    return row['protocol']


@app.get('/api/vpn-miniapp/subscriptions/{sid}/flow')
async def vpn_flow(sid: str, user=Depends(vpn_miniapp.current_user)):
    if vpn_subscription_protocol(sid, user) == 'wg':
        return await flow_wireguard_link_status(sid, user)
    return await subscription_link(sid, user)


@app.put('/api/vpn-miniapp/subscriptions/{sid}/flow')
async def vpn_flow_change(sid: str, data: FlowWireGuardLinkAction, user=Depends(vpn_miniapp.current_user)):
    if vpn_subscription_protocol(sid, user) == 'wg':
        return await flow_wireguard_link_change(sid, data, user)
    return await update_subscription_link(sid, LinkUpdate(**data.model_dump()), user)


def vpn_staff_authorize(request, path, method='GET'):
    """Check the exact existing staff permission for the action being wrapped."""
    request.scope.setdefault('state', {})
    scope = dict(request.scope)
    scope.update(path=c.BASE_PATH + path, raw_path=(c.BASE_PATH + path).encode(), method=method)
    return staff.authorize(Request(scope))


@app.get('/api/vpn-miniapp/management')
async def vpn_management(request: Request, user=Depends(vpn_miniapp.current_user)):
    actor = vpn_staff_authorize(request, '/api/admin/auth/me')
    result = {'actor': {**actor, 'role_label': staff.ROLE_LABELS[actor['role']]},
              'summary': None, 'plans': [], 'can_edit_plans': False, 'settings': None}
    try:
        vpn_staff_authorize(request, '/api/admin/vpn-miniapp/settings', 'PUT')
        with db() as conn:
            result['settings'] = vpn_portal.visibility(conn)
    except HTTPException as exc:
        if exc.status_code != 403:
            raise
    try:
        vpn_staff_authorize(request, '/api/admin/dashboard-summary')
        result['summary'] = await dashboard_summary()
    except HTTPException as exc:
        if exc.status_code != 403:
            raise
    try:
        vpn_staff_authorize(request, '/api/admin/plans')
        result['plans'] = (await admin_plans())['plans']
        vpn_staff_authorize(request, '/api/admin/plans/example', 'PUT')
        result['can_edit_plans'] = True
    except HTTPException as exc:
        if exc.status_code != 403:
            raise
    return result


@app.put('/api/vpn-miniapp/management/settings')
async def vpn_update_settings(data: vpn_portal.VisibilitySettings, request: Request,
                              user=Depends(vpn_miniapp.current_user)):
    vpn_staff_authorize(request, '/api/admin/vpn-miniapp/settings', 'PUT')
    return vpn_portal.update_visibility(data)


@app.put('/api/vpn-miniapp/management/plans/{plan_id}')
async def vpn_plan_update(plan_id: str, data: PlanUpdate, request: Request,
                          user=Depends(vpn_miniapp.current_user)):
    vpn_staff_authorize(request, '/api/admin/plans/' + plan_id, 'PUT')
    return await update_plan(plan_id, data)


@app.post('/api/vpn-miniapp/management/plans')
async def vpn_plan_create(data: PlanCreate, request: Request, user=Depends(vpn_miniapp.current_user)):
    vpn_staff_authorize(request, '/api/admin/plans', 'POST')
    return await create_plan(data)
app.include_router(bank_review.router)
app.mount('/static', StaticFiles(directory=STATIC), name='static')


# Preserve the external prefix: reverse proxies must forward /shop unchanged.
shop_app = app

def create_app(base_path):
    if not base_path:
        return shop_app
    return Starlette(routes=[Mount(base_path, app=shop_app)], lifespan=lifespan)

app = create_app(c.BASE_PATH)
