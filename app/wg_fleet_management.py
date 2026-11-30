"""One management executor shared by Shop and the authenticated Mini App bridge."""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import time
import uuid
from urllib.parse import urlsplit
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, ValidationError, field_validator

from . import config as c, providers, servers, service, wg_fleet as fleet
from . import wg_fleet_health as health
from . import wg_fleet_endpoints as endpoints
from . import wg_fleet_readiness as readiness
from . import wg_fleet_topology as topology
from . import wg_observer_hosts as observer_hosts
from . import wg_deploy_jobs as deploy_jobs
from .db import db
from .security import admin

router = APIRouter(prefix='/api/admin/wg-fleet')
HOST_MUTATIONS = frozenset(('observer_host_enroll', 'observer_host_revoke',
                           'observer_host_jobs', 'observer_host_cancel'))
DEPLOY_MUTATIONS = frozenset(('deploy_approve','deploy_reject','deploy_admit'))
MUTATIONS = DEPLOY_MUTATIONS | frozenset(('create','deploy_register','update','check','state','drain','retry','policy','probe_enroll','probe_revoke',
                       'endpoint_update','endpoint_probe_enroll','endpoint_probe_revoke')) | HOST_MUTATIONS
DEVELOPER_ACTIONS = MUTATIONS | {'probe_setup','endpoint_probe_setup'}
ENROLLMENT_RECEIPT = 'encrypted-probe-enrollment-v1'


class Fields(BaseModel):
    model_config = {'extra': 'forbid'}
    name: str = Field(min_length=1, max_length=80)
    location: str = Field(default='', max_length=80)
    capacity: int = Field(default=0, ge=0, le=1000000, strict=True)
    endpoint_ip: str | None = Field(default=None, max_length=45)
    provider: str | None = Field(default=None, max_length=80)
    failure_domain: str | None = Field(default=None, max_length=80)

    @field_validator('provider', 'failure_domain')
    @classmethod
    def infrastructure_label(cls, value):
        return None if value is None else topology.label(value)

    @field_validator('name', 'location')
    @classmethod
    def text(cls, value):
        if any(ord(ch)<32 or ord(ch)==127 for ch in value):
            raise ValueError('InvalidText')
        return value.strip()

    @field_validator('endpoint_ip')
    @classmethod
    def endpoint(cls, value):
        if value is None or value == '':
            return None
        from . import wg_fleet_dns
        return wg_fleet_dns.validate_endpoint_ip(value)


class Create(Fields):
    protocol: str = 'wg'
    settings: dict


class DeployRegister(Fields):
    """Registration of a dedicated, prepared VPS; no caller-chosen URL or domain."""
    endpoint_ip: str = Field(min_length=7, max_length=15)
    confirm_ip: str = Field(min_length=7, max_length=15)
    api_token: str = Field(min_length=32, max_length=2048, repr=False)

    @field_validator('endpoint_ip')
    @classmethod
    def ipv4_only(cls, value):
        if ipaddress.ip_address(value).version != 4:
            raise ValueError('PublicIPv4Required')
        return value


class Update(Fields):
    id: str = Field(min_length=1, max_length=100)
    version: int = Field(ge=1, strict=True)
    state: str | None = None
    settings: dict | None = None
    schedule_expiry: bool | None = None
    panel_timezone: str | None = Field(default=None, max_length=100)


class Command(BaseModel):
    model_config = {'extra': 'forbid'}
    action: str = Field(min_length=1, max_length=30)
    payload: dict = Field(default_factory=dict)
    request_id: uuid.UUID | None = None


class Envelope(Command):
    actor: uuid.UUID
    actor_role: str


class ProbeNode(BaseModel):
    model_config = {'extra': 'forbid'}
    id: str = Field(min_length=1,max_length=100)
    version: int = Field(ge=1,strict=True)


class ProbeRevoke(ProbeNode):
    probe_id: str = Field(min_length=1,max_length=100)
    generation: int = Field(ge=1,strict=True)


class DrainPlan(ProbeNode):
    deadline_hours: int = Field(default=24, ge=1, le=720, strict=True)
    lost: bool = Field(default=False, strict=True)


class EndpointUpdate(ProbeNode):
    endpoint_version: int = Field(ge=0,le=endpoints.MAX_VERSION,strict=True)
    address: str = Field(min_length=1,max_length=45)
    port: int = Field(ge=1,le=65535,strict=True)
    enabled: bool = Field(strict=True)


def snapshot(conn, *, developer=False):
    from . import wg_fleet_endpoint_health
    now = int(time.time())
    nodes = []
    resilience = topology.summaries(conn)
    for raw in conn.execute("""SELECT s.*,n.domain,n.endpoint_ip,n.dns_state,
            COALESCE(n.archived,0) AS archived FROM servers s
        LEFT JOIN wg_fleet_nodes n ON n.server_id=s.id WHERE s.protocol='wg'
        ORDER BY s.created,s.id"""):
        row = dict(raw)
        try:
            profile = servers.decode(row)
        except Exception:
            profile = {}
        detached = servers.connection_removed(profile)
        if profile.get('api') != 'wgdashboard' and not row['domain'] and not detached:
            continue
        counts = fleet.counts(conn, row['id'], now)
        state = health.health_summary(conn, row['id'], row['version'], now=now)
        score=None
        if state['metrics_status'] == 'available':
            score=max(state['cpu_percent']/100,max(state['rx_bps'],state['tx_bps'])/state['bandwidth_capacity_bps'],
                      (counts['occupied']+counts['reserved'])/row['capacity'] if row['capacity'] else 0)
        item = {k: row[k] for k in ('id','name','location','domain','endpoint_ip','state','health','capacity','version','error_code')}
        item.update({
            'connection_detached': detached,
            'dns_state': row['dns_state'] or 'unconfigured', 'archived': bool(row['archived']),
            'traffic_verified': state['traffic_verified'], 'checked_at': state['checked_at'],
            'traffic_status': state['traffic_status'], 'traffic_expires_at': state['traffic_expires_at'],
            'metrics_status': state['metrics_status'], 'failure_domain': state['failure_domain'],
            'api_checked_at': row['checked_at'], 'probe_status': state['status'],
            'load_score': score,
            'occupied': counts['occupied'] + counts['reserved'],
            'primary_count': counts['primary_count'], 'standby_count': counts['standby_count'],
            'readiness': readiness.evaluate(conn,row,now=now),
            'observer': readiness.observer(conn,row['id'],row['version'],now=now),
            'endpoints': endpoints.inventory(conn,row['id']),
            'topology': topology.metadata(conn,row['id']),
            'resilience': resilience.get(row['id'], topology.empty_summary()),
        })
        for endpoint in item['endpoints']:
            if not endpoint['is_default']:
                endpoint['health'] = wg_fleet_endpoint_health.summary(conn,endpoint['id'],now=now)
        if developer:
            item['settings'] = {key: profile.get(key) for key in ('api','url','configuration','schedule_expiry','panel_timezone')}
            item['settings']['token_configured'] = bool(profile.get('token'))
        nodes.append(item)
    operations = [fleet.operation(conn, r[0]) for r in conn.execute('SELECT id FROM wg_fleet_operations ORDER BY created DESC,id LIMIT 100')]
    from . import wg_deploy_capacity
    policy = fleet.policy(conn)
    jobs = deploy_jobs.snapshot(conn)
    return {'nodes': nodes, 'operations': operations, 'policy': policy,
            'observer_hosts': observer_hosts.snapshot(conn),
            'deploy_jobs': jobs, 'deploy_capacity': wg_deploy_capacity.plan(nodes,jobs,policy),
            'capabilities': {'drain_plan': True, 'standby_separation': True, 'topology': True,
                             'observer_hosts': True}}


def _node(conn, sid, developer=True):
    row = next((item for item in snapshot(conn, developer=developer)['nodes'] if item['id']==sid), None)
    if row is None:
        raise HTTPException(404, 'Сервер не найден')
    return row


def _required_id(payload):
    value = payload.get('id')
    if not isinstance(value, str) or not 1 <= len(value) <= 100:
        raise HTTPException(422, 'Укажите сервер или операцию.')
    return value


def _version(payload, row):
    if type(payload.get('version')) is not int or row['version'] != payload['version']:
        raise HTTPException(409, 'Версия изменилась. Обновите список.')


def _load_node(conn, payload, *, allow_detached=False):
    sid = _required_id(payload)
    row = conn.execute("SELECT * FROM servers WHERE id=? AND protocol='wg'", (sid,)).fetchone()
    if not row:
        raise HTTPException(404, 'Сервер не найден')
    profile = servers.decode(dict(row))
    if profile.get('api') != 'wgdashboard' and not (
            allow_detached and row['state'] == 'disabled' and servers.connection_removed(profile)):
        raise HTTPException(404, 'Сервер не найден')
    return dict(row)


def _activate(conn, row):
    blockers = readiness.evaluate(conn,row)['activation_blockers']
    if 'archived' in blockers:
        raise HTTPException(409, 'Сервер архивирован. Для новой машины добавьте новый узел.')
    if any(code.startswith('dns_') for code in blockers):
        raise HTTPException(409, 'Сначала подтвердите DNS WireGuard.')
    if 'operation_pending' in blockers:
        raise HTTPException(409, 'Сначала завершите перенос и отзыв прежних подключений.')
    if 'profile_invalid' in blockers or 'expiry_unconfigured' in blockers:
        raise HTTPException(409, 'Для узла нужен WGDashboard с заданием окончания доступа и часовым поясом.')
    if blockers:
        raise HTTPException(409, 'Нужны успешная проверка API и свежая проверка трафика WireGuard.')


def _profile(settings):
    profile = servers.validated('wg', settings)
    if profile.get('api')!='wgdashboard' or not profile.get('schedule_expiry') or not profile.get('panel_timezone'):
        raise HTTPException(422, 'Для узла нужен WGDashboard с заданием окончания доступа и часовым поясом.')
    return profile


def _probe_tls():
    if not c.SECURE_COOKIE or urlsplit(c.PUBLIC_URL).scheme != 'https':
        raise HTTPException(409,'Передача ключа проверки требует HTTPS.')


def _probe_setup(conn, row):
    """An intentionally incomplete template, never an assertion of traffic."""
    _probe_tls()
    registration = conn.execute('SELECT * FROM wg_fleet_probes WHERE server_id=?', (row['id'],)).fetchone()
    token = conn.execute('SELECT probe_id FROM wg_fleet_probe_tokens WHERE server_id=?', (row['id'],)).fetchone()
    meta = conn.execute('SELECT archived FROM wg_fleet_nodes WHERE server_id=?', (row['id'],)).fetchone()
    if (not registration or registration['revoked_at'] is not None
            or not token or token['probe_id'] != registration['probe_id'] or (meta and meta['archived'])):
        raise HTTPException(409,'wg_fleet_observer_inactive')
    if registration['server_version'] != row['version']:
        raise HTTPException(409,'wg_fleet_observer_changed')
    report_url = c.PUBLIC_URL.rstrip('/') + '/api/admin/wg-fleet/probes/report'
    return {
        'schema_version': 1,
        'report_url': report_url,
        'assignment_url': c.PUBLIC_URL.rstrip('/') + '/api/admin/wg-fleet/probes/assignment',
        'config_template': {
            'schema_version': 1, 'server_id': row['id'], 'server_version': row['version'],
            'probe_id': registration['probe_id'], 'generation': registration['generation'],
            'namespace': '<EXISTING_PROBE_NAMESPACE>', 'interface': '<EXISTING_WG_INTERFACE>',
            'server_public_key': '<WG_SERVER_PUBLIC_KEY>', 'dns_server': '<DNS_IP>',
            'https_url': '<HTTPS_CONTROL_URL>', 'https_status': 200,
            'bandwidth_capacity_bps': '<MEASURED_CHANNEL_CAPACITY_BPS>',
            'metrics_ssh': {
                'host': '<METRICS_SSH_HOST>', 'port': 22, 'user': '<METRICS_SSH_USER>',
                'private_key_file': '<PRIVATE_SSH_KEY_FILE>',
                'known_hosts_file': '<PINNED_KNOWN_HOSTS_FILE>', 'interface': '<SERVER_NETWORK_INTERFACE>',
            },
            'report_url': report_url, 'token_file': '<PRIVATE_PROBE_TOKEN_FILE>',
            'state_file': '<PERSISTENT_SEQUENCE_STATE_FILE>',
        },
        'required_inputs': [
            'namespace','interface','server_public_key','dns_server','https_url','bandwidth_capacity_bps',
            'metrics_ssh.host','metrics_ssh.user','metrics_ssh.private_key_file',
            'metrics_ssh.known_hosts_file','metrics_ssh.interface','token_file','state_file',
        ],
        'instructions': [
            'Заполните поля шаблона фактическими параметрами отдельного технического peer на внешнем хосте мониторинга.',
            'Namespace и WireGuard-интерфейс должны быть заранее подготовлены; шаблон не создаёт туннель и не меняет маршруты.',
            'Сохраните токен отдельно в приватном файле 0600. Не помещайте токен, SSH-ключ или WG private key в этот шаблон.',
            'Сохраняйте файл sequence при каждом перезапуске и повторной установке того же наблюдателя.',
            'Настройте периодический запуск по docs/WG-FLEET-PROBE.md; готовность появится после свежего успешного отчёта.',
        ],
    }


def _enroll_probe(conn, payload):
    data = ProbeNode.model_validate(payload)
    _probe_tls()
    row = _load_node(conn,data.model_dump())
    _version(payload,row)
    meta = conn.execute('SELECT archived FROM wg_fleet_nodes WHERE server_id=?', (row['id'],)).fetchone()
    if meta and meta['archived']:
        raise HTTPException(409,'Сервер архивирован. Для новой машины добавьте новый узел.')
    old = conn.execute('SELECT generation FROM wg_fleet_probes WHERE server_id=?', (row['id'],)).fetchone()
    token, probe_id = secrets.token_urlsafe(48), str(uuid.uuid4())
    enrollment = health.register_probe(conn,row['id'],row['version'],probe_id,old['generation']+1 if old else 1)
    conn.execute('DELETE FROM wg_fleet_failures WHERE server_id=?', (row['id'],))
    conn.execute('''INSERT INTO wg_fleet_probe_tokens VALUES (?,?,?,?)
        ON CONFLICT(server_id) DO UPDATE SET probe_id=excluded.probe_id,
        token_hash=excluded.token_hash,created=excluded.created''',
        (row['id'],probe_id,hashlib.sha256(token.encode()).hexdigest(),int(time.time())))
    return {'node':_node(conn,row['id']), 'enrollment':{**enrollment,'token':token},
            'setup':_probe_setup(conn,row)}


def _revoke_probe(conn, payload):
    data = ProbeRevoke.model_validate(payload)
    row = _load_node(conn,data.model_dump())
    _version(payload,row)
    current = conn.execute('SELECT * FROM wg_fleet_probes WHERE server_id=?', (row['id'],)).fetchone()
    if not current or current['probe_id'] != data.probe_id or current['generation'] != data.generation:
        raise HTTPException(409,'wg_fleet_observer_changed')
    health.revoke_probe(conn,row['id'],data.probe_id,data.generation)
    conn.execute('DELETE FROM wg_fleet_probe_tokens WHERE server_id=?', (row['id'],))
    conn.execute('DELETE FROM wg_fleet_failures WHERE server_id=?', (row['id'],))
    return {'node':_node(conn,row['id'])}


def _stored_response(action, result):
    if action in ('probe_enroll','endpoint_probe_enroll','observer_host_enroll'):
        return json.dumps({'receipt_format':ENROLLMENT_RECEIPT,
                           'ciphertext':c.encrypt(json.dumps(result))})
    return json.dumps(result)


def _cached_response(conn, data, fingerprint, cached):
    if not hmac.compare_digest(cached['fingerprint'],fingerprint):
        raise HTTPException(409,'Этот request_id уже использован для другого действия.')
    if data.action == 'deploy_register':
        _probe_tls()
        data_fields = DeployRegister.model_validate(data.payload)
        try:
            saved = json.loads(cached['response'])['node']
            row = _load_node(conn, {'id': saved['id']})
            current = _node(conn, row['id'])
            profile = servers.decode(row)
            if (current['archived'] or current['state'] != 'disabled'
                    or current['endpoint_ip'] != data_fields.endpoint_ip
                    or current['domain'] != saved['domain']
                    or profile['url'] != 'https://' + current['domain']
                    or profile['configuration'] != 'wg0'
                    or profile.get('panel_timezone') != 'Europe/Moscow'
                    or profile.get('schedule_expiry') is not True
                    or not hmac.compare_digest(profile['token'], data_fields.api_token)):
                raise ValueError('RegistrationChanged')
        except Exception:
            raise HTTPException(409, 'deploy_registration_changed') from None
        return {'node': current}
    if data.action in DEPLOY_MUTATIONS:
        return {'job':deploy_jobs.public(deploy_jobs.get(conn,data.payload['id']))}
    if data.action in HOST_MUTATIONS:
        if data.action == 'observer_host_enroll':
            _probe_tls()
            try:
                receipt = json.loads(cached['response'])
                if receipt.get('receipt_format') != ENROLLMENT_RECEIPT:
                    raise ValueError('UnknownReceipt')
                result = json.loads(c.decrypt(receipt['ciphertext']))
            except Exception:
                raise HTTPException(409, 'wg_observer_host_receipt_unavailable') from None
            return observer_hosts.replay_enrollment(conn, result)
        result = json.loads(cached['response'])
        current = next((host for host in observer_hosts.snapshot(conn)
                        if host['id'] == data.payload.get('id')), None)
        if current is not None:
            result['host'] = current
        return result
    if data.action in ('endpoint_probe_enroll','endpoint_probe_revoke'):
        from . import wg_fleet_endpoint_probes
        if data.action == 'endpoint_probe_enroll':
            _probe_tls()
            try:
                receipt = json.loads(cached['response'])
                if receipt.get('receipt_format') != ENROLLMENT_RECEIPT:
                    raise ValueError('UnknownReceipt')
                result = json.loads(c.decrypt(receipt['ciphertext']))
            except Exception:
                raise HTTPException(409,'wg_fleet_endpoint_observer_receipt_unavailable') from None
        else:
            result = json.loads(cached['response'])
        return wg_fleet_endpoint_probes.cached_response(conn,data.action,result)
    if data.action == 'probe_enroll':
        _probe_tls()
        try:
            receipt = json.loads(cached['response'])
            if receipt.get('receipt_format') != ENROLLMENT_RECEIPT:
                raise ValueError('UnknownReceipt')
            result = json.loads(c.decrypt(receipt['ciphertext']))
            enrollment = result['enrollment']
            sid, probe_id, generation = (enrollment[key] for key in ('server_id','probe_id','generation'))
            token_hash = hashlib.sha256(enrollment['token'].encode()).hexdigest()
        except Exception:
            raise HTTPException(409,'wg_fleet_observer_receipt_unavailable') from None
        row = conn.execute("SELECT * FROM servers WHERE id=? AND protocol='wg'", (sid,)).fetchone()
        registration = conn.execute('SELECT * FROM wg_fleet_probes WHERE server_id=?', (sid,)).fetchone()
        token = conn.execute('SELECT * FROM wg_fleet_probe_tokens WHERE server_id=?', (sid,)).fetchone()
        meta = conn.execute('SELECT archived FROM wg_fleet_nodes WHERE server_id=?', (sid,)).fetchone()
        if (not row or not registration or registration['revoked_at'] is not None
                or registration['probe_id'] != probe_id or registration['generation'] != generation
                or registration['server_version'] != row['version']
                or not token or token['probe_id'] != probe_id
                or not hmac.compare_digest(token['token_hash'],token_hash) or (meta and meta['archived'])):
            raise HTTPException(409,'wg_fleet_observer_receipt_unavailable')
        # Metadata-only edits rebase the same identity. Re-export current metadata
        # while keeping the acknowledged token and generation exactly unchanged.
        return {'node':_node(conn,sid),
                'enrollment':{**enrollment,'server_version':row['version']},
                'setup':_probe_setup(conn,dict(row))}
    if data.action == 'probe_revoke':
        # A completed request is a no-op even if a replacement was enrolled.
        # Returning its current safe snapshot avoids hiding that replacement.
        return {'node':_node(conn,_required_id(data.payload))}
    return json.loads(cached['response'])


def _insert_node(conn, data, profile, *, deployment=False):
    sid, now = str(uuid.uuid4()), int(time.time())
    from . import wg_fleet_dns
    base = wg_fleet_dns.domain_suffix()
    # Both the initial encrypted profile and final assigned URL are written in
    # the caller's transaction; the temporary IP URL is never committed.
    conn.execute("INSERT INTO servers(id,name,location,protocol,capacity,settings,created,state) VALUES (?,?,?,?,?,?,?,'disabled')",
                 (sid,data.name,data.location,'wg',data.capacity,c.encrypt(json.dumps(profile)),now))
    serial = conn.execute('INSERT INTO wg_fleet_nodes(server_id,endpoint_ip,dns_state,created) VALUES (?,?,?,?)',
                          (sid,data.endpoint_ip,'pending' if data.endpoint_ip else 'unconfigured',now)).lastrowid
    domain = f'wg{serial}.{base}'
    conn.execute('UPDATE wg_fleet_nodes SET domain=? WHERE server_id=?', (domain,sid))
    if deployment:
        if not re.fullmatch(r'wg[1-9][0-9]{0,8}\.pushok\.shop', domain):
            raise HTTPException(409, 'deploy_domain_not_supported')
        final_profile = _profile({**profile, 'url': 'https://' + domain})
        conn.execute('UPDATE servers SET settings=? WHERE id=?',
                     (c.encrypt(json.dumps(final_profile)), sid))
        # Independent owner-controlled routing gate, even if the global
        # fleet policy is disabled. Activation itself still uses readiness.
        conn.execute('''INSERT INTO server_routing_nodes
            (server_id,priority,reserve,accept_new,version,updated)
            VALUES (?,100,0,0,1,?)''', (sid, now))
    topology.update(conn,sid,provider=data.provider,failure_domain=data.failure_domain,now=now)
    conn.execute("INSERT INTO server_changes(server_id,created,action,version) VALUES (?,?,?,1)",
                 (sid,now,'deploy_registered' if deployment else 'fleet_created'))
    return {'node': _node(conn,sid)}


def _create(conn, payload):
    data = Create.model_validate(payload)
    if data.protocol != 'wg' or not data.name:
        raise HTTPException(422, 'Укажите имя сервера WireGuard.')
    return _insert_node(conn, data, _profile(data.settings))


def _deploy_register(conn, payload):
    from . import wg_fleet_dns
    _probe_tls()
    data = DeployRegister.model_validate(payload)
    if not data.name or not data.endpoint_ip or data.confirm_ip != data.endpoint_ip:
        raise HTTPException(422, 'deploy_target_confirmation_required')
    if wg_fleet_dns.domain_suffix() != 'pushok.shop':
        raise HTTPException(409, 'deploy_domain_not_supported')
    # This is a dedicated fresh VPS, not an adoption/replacement operation.
    if (conn.execute('SELECT 1 FROM wg_fleet_nodes WHERE endpoint_ip=?',
                     (data.endpoint_ip,)).fetchone()
            or conn.execute('SELECT 1 FROM wg_fleet_endpoint_alternates WHERE address=?',
                            (data.endpoint_ip,)).fetchone()):
        raise HTTPException(409, 'deploy_endpoint_already_registered')
    for row in conn.execute('SELECT protocol,settings FROM servers'):
        try:
            existing = servers.decode(dict(row))
            # The owner may disconnect a WGDashboard control-plane record
            # while retaining subscription/payment history. That tombstone
            # has deliberately lost its URL and cannot reserve a new VPS IP.
            if servers.connection_removed(existing):
                continue
            host = urlsplit(existing['url']).hostname
        except Exception:
            raise HTTPException(409, 'deploy_existing_profile_unreadable') from None
        if host == data.endpoint_ip:
            raise HTTPException(409, 'deploy_endpoint_already_registered')
    profile = _profile({'api':'wgdashboard','url':'https://' + data.endpoint_ip,
                        'token':data.api_token,'configuration':'wg0',
                        'panel_timezone':'Europe/Moscow','schedule_expiry':True})
    return _insert_node(conn, data, profile, deployment=True)


def _update(conn, payload):
    data = Update.model_validate(payload)
    if not data.name:
        raise HTTPException(422,'Укажите имя сервера.')
    row = _load_node(conn, payload)
    _version(payload, row)
    old_profile = servers.decode(row)
    replacement = dict(old_profile)
    if data.settings is not None:
        incoming = dict(data.settings)
        if not incoming.get('token'):
            incoming.pop('token', None)
        replacement.update(incoming)
    if data.schedule_expiry is not None:
        replacement['schedule_expiry'] = data.schedule_expiry
    if data.panel_timezone is not None:
        replacement['panel_timezone'] = data.panel_timezone
    replacement = _profile(replacement)
    occupied = fleet.counts(conn,row['id'])
    bound = occupied['occupied'] + occupied['reserved']
    if bound and any(old_profile.get(key)!=replacement.get(key) for key in ('url','api','configuration')):
        raise HTTPException(409, 'У узла есть подключения. Для новой машины добавьте отдельный сервер.')
    meta = conn.execute('SELECT * FROM wg_fleet_nodes WHERE server_id=?', (row['id'],)).fetchone()
    endpoint_changed = bool(data.endpoint_ip and meta and meta['endpoint_ip'] != data.endpoint_ip)
    if endpoint_changed:
        if bound:
            raise HTTPException(409, 'Изменение IP занятого узла выполняется через добавление и перенос.')
        endpoints.validate_primary_change(conn,row['id'],data.endpoint_ip)
        conn.execute("UPDATE wg_fleet_nodes SET endpoint_ip=?,dns_state='pending' WHERE server_id=?", (data.endpoint_ip,row['id']))
    changed_profile = replacement != old_profile or endpoint_changed
    state = data.state or row['state']
    if state not in ('active','draining','maintenance','disabled'):
        raise HTTPException(422, 'Неизвестное состояние узла.')
    if state in ('disabled','maintenance') and bound and state != row['state']:
        raise HTTPException(409, 'У узла есть подключения. Используйте перенос.')
    if changed_profile:
        state = 'disabled'
    elif state=='active' and row['state']!='active':
        _activate(conn,row)
    conn.execute('''UPDATE servers SET name=?,location=?,capacity=?,state=?,settings=?,version=version+1,
        health=?,checked_at=?,error_code=? WHERE id=?''',
        (data.name,data.location,data.capacity,state,c.encrypt(json.dumps(replacement)),
         'unknown' if changed_profile else row['health'], None if changed_profile else row['checked_at'],
         None if changed_profile else row['error_code'],row['id']))
    if not changed_profile:
        fleet.carry_version(conn,row['id'],row['version'],row['version']+1)
    topology.update(conn,row['id'],provider=data.provider,failure_domain=data.failure_domain)
    conn.execute("INSERT INTO server_changes(server_id,created,action,version) VALUES (?,?,'fleet_updated',?)", (row['id'],int(time.time()),row['version']+1))
    return {'node':_node(conn,row['id'])}


def _execute(conn, action, payload):
    if action=='snapshot':
        return snapshot(conn,developer=True)
    if action == 'deploy_admit':
        return deploy_jobs.admit(conn,payload)
    if action in DEPLOY_MUTATIONS:
        return deploy_jobs.decide(conn, action, payload)
    if action in HOST_MUTATIONS:
        if action == 'observer_host_enroll':
            _probe_tls()
        return observer_hosts.execute(conn, action, payload)
    if action=='create':
        return _create(conn,payload)
    if action=='deploy_register':
        return _deploy_register(conn,payload)
    if action=='update':
        return _update(conn,payload)
    if action=='endpoint_update':
        data = EndpointUpdate.model_validate(payload)
        row = _load_node(conn,data.model_dump())
        endpoints.update(conn,row['id'],server_version=data.version,
                         endpoint_version=data.endpoint_version,address=data.address,
                         port=data.port,enabled=data.enabled)
        return {'node':_node(conn,row['id'])}
    if action in ('endpoint_probe_enroll','endpoint_probe_revoke','endpoint_probe_setup'):
        from . import wg_fleet_endpoint_probes
        return wg_fleet_endpoint_probes.execute(conn,action,payload)
    if action=='probe_enroll':
        return _enroll_probe(conn,payload)
    if action=='probe_revoke':
        return _revoke_probe(conn,payload)
    if action=='probe_setup':
        data = ProbeNode.model_validate(payload)
        row = _load_node(conn,data.model_dump())
        _version(payload,row)
        return {'setup':_probe_setup(conn,row)}
    if action=='migration':
        return {'operation':fleet.operation(conn,_required_id(payload))}
    if action=='drain_plan':
        from . import wg_fleet_plan
        data = DrainPlan.model_validate(payload)
        row = _load_node(conn,data.model_dump(),allow_detached=data.lost)
        return {'plan':wg_fleet_plan.build(conn,row['id'],data.version,
                                          deadline_hours=data.deadline_hours,lost=data.lost)}
    if action=='retry':
        operation = fleet.operation(conn,_required_id(payload))
        conn.execute("UPDATE wg_fleet_placements SET next_attempt=0 WHERE server_id=? AND state!='revoked'", (operation['source_server_id'],))
        conn.execute("UPDATE wg_fleet_placements SET next_attempt=0 WHERE subscription_id IN (SELECT subscription_id FROM wg_fleet_moves WHERE operation_id=?) AND state IN ('pending','revoking')", (operation['id'],))
        return {'operation':fleet.operation(conn,operation['id'])}
    if action=='policy':
        old = fleet.policy(conn)
        _version(payload, old)
        if (type(payload.get('enabled')) is not bool or type(payload.get('standby_count')) is not int
                or payload.get('standby_count') != 1):
            raise HTTPException(422, 'Резерв подписки должен быть равен одному.')
        topology.set_policy(conn,payload.get('standby_separation',old['standby_separation']))
        conn.execute('UPDATE wg_fleet_policy SET enabled=?,version=version+1,updated=? WHERE id=1', (int(payload['enabled']),int(time.time())))
        return {'policy':fleet.policy(conn)}
    if action in ('state','drain'):
        row = _load_node(conn,payload,allow_detached=action=='drain' and payload.get('lost') is True)
        _version(payload,row)
        if action=='drain':
            if type(payload.get('lost',False)) is not bool:
                raise HTTPException(422, 'Проверьте режим переноса.')
            if servers.detached_server(row['id'], conn) and (
                    payload.get('lost') is not True or not payload.get('plan_token')):
                raise HTTPException(409, 'Для отключённого узла обязателен расчёт аварийного переноса.')
            if not fleet.enabled(conn):
                raise HTTPException(409, 'Сначала включите управление пулом WireGuard.')
            if 'plan_token' in payload:
                from . import wg_fleet_plan
                wg_fleet_plan.verify(conn,payload)
            return {'operation':fleet.drain(conn,row['id'],row['version'],deadline_hours=payload.get('deadline_hours',24),lost=payload.get('lost',False))}
        state = payload.get('state')
        if state not in ('active','draining','disabled','maintenance'):
            raise HTTPException(422, 'Неизвестное состояние узла.')
        if state=='active':
            _activate(conn,row)
        if state in ('disabled','maintenance') and any(fleet.counts(conn,row['id'])[k] for k in ('occupied','reserved')):
            raise HTTPException(409, 'У узла есть подключения. Используйте перенос.')
        conn.execute('UPDATE servers SET state=?,version=version+1 WHERE id=?',(state,row['id']))
        fleet.carry_version(conn,row['id'],row['version'],row['version']+1)
        return {'node':_node(conn,row['id'])}
    raise HTTPException(422, 'Неизвестное действие.')


async def command(data, actor, *, developer):
    if data.action in DEVELOPER_ACTIONS and not developer:
        raise HTTPException(403, 'Управление узлами доступно разработчику.')
    if data.action not in MUTATIONS | {'snapshot','migration','drain_plan','probe_setup','endpoint_probe_setup'}:
        raise HTTPException(422, 'Неизвестное действие.')
    if data.action in MUTATIONS and data.request_id is None:
        raise HTTPException(422, 'Для действия требуется request_id UUID.')
    fingerprint = hashlib.sha256(json.dumps([data.action,data.payload],sort_keys=True,separators=(',',':')).encode()).hexdigest()
    rid = str(data.request_id) if data.request_id else None
    async with service.lock:
        with db() as conn:
            # A receipt must be checked against one consistent registration;
            # concurrent enrollment in another worker cannot race its replay.
            conn.execute('BEGIN IMMEDIATE')
            if data.action == 'deploy_register':
                deploy_jobs.guard_registration(conn,actor,rid,data.payload)
            cached = conn.execute('SELECT fingerprint,response FROM wg_fleet_requests WHERE actor=? AND request_id=?', (actor,rid)).fetchone() if rid else None
            if cached:
                return _cached_response(conn,data,fingerprint,cached)
        check = None
        if data.action=='check':
            with db() as conn:
                check = _load_node(conn,data.payload)
                if 'version' in data.payload:
                    _version(data.payload, check)
            try:
                import asyncio
                await asyncio.wait_for(providers.probe_server(check),timeout=30)
                check_result = ('ok', None)
            except Exception:
                check_result = ('error','ProviderCheckFailed')
        try:
            with db() as conn:
                conn.execute('BEGIN IMMEDIATE')
                # Protect also against a second process using the same bridge.
                if data.action == 'deploy_register':
                    deploy_jobs.guard_registration(conn,actor,rid,data.payload)
                cached = conn.execute('SELECT fingerprint,response FROM wg_fleet_requests WHERE actor=? AND request_id=?', (actor,rid)).fetchone() if rid else None
                if cached:
                    return _cached_response(conn,data,fingerprint,cached)
                if data.action=='snapshot':
                    result = snapshot(conn,developer=developer)
                elif check:
                    changed = conn.execute('UPDATE servers SET health=?,error_code=?,checked_at=? WHERE id=? AND version=?', (*check_result,int(time.time()),check['id'],check['version'])).rowcount
                    if not changed:
                        raise HTTPException(409,'Настройки сервера изменились во время проверки.')
                    result = {'node':_node(conn,check['id'])}
                else:
                    result = _execute(conn,data.action,data.payload)
                if data.action in MUTATIONS:
                    conn.execute('INSERT INTO wg_fleet_requests VALUES (?,?,?,?,?)', (actor,rid,fingerprint,_stored_response(data.action,result),int(time.time())))
                    target = data.payload.get('id') or result.get('node',{}).get('id')
                    conn.execute('INSERT INTO wg_fleet_audit(actor,action,target,created) VALUES (?,?,?,?)', (actor,data.action,target,int(time.time())))
                return result
        except (ValidationError,ValueError):
            # Pydantic error inputs may contain credentials. Never serialize them.
            raise HTTPException(422,'Проверьте поля узла и профиль подключения.') from None


@router.get('')
async def get_fleet(actor=Depends(admin)):
    with db() as conn:
        return snapshot(conn,developer=actor.get('role')=='owner')


@router.post('/commands')
async def local_command(data: Command, response: Response, actor=Depends(admin)):
    response.headers['Cache-Control'] = 'private, no-store'
    return await command(data,'shop:'+str(actor.get('id','owner')),developer=actor.get('role')=='owner')


@router.post('/bridge')
async def bridge(request: Request, response: Response):
    response.headers['Cache-Control'] = 'private, no-store'
    raw = await request.body()
    if len(raw)>16384:
        raise HTTPException(413,'Слишком большой запрос.')
    secret = os.getenv('FLOW_SHOP_BRIDGE_SECRET','')
    if (os.getenv('WG_FLEET_MANAGEMENT_ENABLED','false').lower()!='true'
            or not c.SECURE_COOKIE or not re.fullmatch('[0-9a-f]{64}',secret)):
        raise HTTPException(503,'Управление серверами из Mini App не настроено.')
    signature = request.headers.get('X-Pushok-Management','')
    try:
        timestamp, digest = signature.split(':',1)
        if not re.fullmatch(r'[0-9]{10}',timestamp) or abs(int(time.time())-int(timestamp))>60 or not re.fullmatch('[0-9a-f]{64}',digest):
            raise ValueError()
        expected = hmac.new(bytes.fromhex(secret),b'pushok-wg-fleet-management-v1:'+timestamp.encode()+b':'+raw,hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected,digest):
            raise ValueError()
        data = Envelope.model_validate_json(raw)
        if data.actor_role not in ('developer','admin'):
            raise ValueError()
    except (ValueError,ValidationError):
        raise HTTPException(401,'Недействительный запрос управления.') from None
    return await command(data,'miniapp:'+str(data.actor),developer=data.actor_role=='developer')



class DeployServiceCommand(BaseModel):
    model_config = {'extra': 'forbid'}
    action: Literal['register','status','check','offer','poll','report']
    job_id: uuid.UUID
    payload: dict = Field(default_factory=dict)
    request_id: uuid.UUID | None = None


def _deploy_service_actor(job_id):
    return 'deploy:service:' + str(job_id)


def _deploy_service_node(conn, job_id):
    # The registration actor is unique per Deploy job and only the restricted
    # register action can write under it. No caller-supplied server ID.
    rid = str(job_id)
    cached = conn.execute('SELECT response FROM wg_fleet_requests WHERE actor=? AND request_id=?',
                          (_deploy_service_actor(job_id), rid)).fetchone()
    if cached is None:
        raise HTTPException(404, 'deploy_job_not_registered')
    try:
        saved = json.loads(cached['response'])['node']
        row = _load_node(conn, {'id':saved['id']})
        current = _node(conn, row['id'])
        profile = servers.decode(row)
        if (current['archived'] or current['state'] != 'disabled'
                or current['version'] != saved['version']
                or current['endpoint_ip'] != saved['endpoint_ip']
                or current['domain'] != saved['domain']
                or profile.get('url') != 'https://' + saved['domain']
                or profile.get('configuration') != 'wg0'
                or profile.get('panel_timezone') != 'Europe/Moscow'
                or profile.get('schedule_expiry') is not True):
            raise ValueError('RegistrationChanged')
    except Exception:
        raise HTTPException(409, 'deploy_registration_changed') from None
    return current


@router.post('/deploy')
async def deploy_service(request: Request, response: Response):
    """Separate deployment credential, no general owner or Mini App rights."""
    response.headers['Cache-Control'] = 'private, no-store'
    secret = os.getenv('WG_DEPLOY_SERVICE_TOKEN', '')
    if (os.getenv('WG_DEPLOY_SERVICE_ENABLED', 'false').lower() != 'true'
            or not re.fullmatch(r'[0-9a-f]{64}', secret)
            or secret in (c.ADMIN_TOKEN, os.getenv('FLOW_SHOP_BRIDGE_SECRET',''))
            or not c.SECURE_COOKIE or urlsplit(c.PUBLIC_URL).scheme != 'https'):
        raise HTTPException(503, 'deploy_service_not_configured')
    supplied = request.headers.get('Authorization', '')
    if (len(supplied) != 71 or not supplied.startswith('Bearer ')
            or not hmac.compare_digest(supplied[7:], secret)):
        raise HTTPException(401, 'deploy_service_unauthorized')
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 16384:
            raise HTTPException(413, 'deploy_request_too_large')
        raw.extend(chunk)
    try:
        data = DeployServiceCommand.model_validate_json(bytes(raw))
    except (ValueError, ValidationError):
        raise HTTPException(422, 'deploy_invalid_request') from None
    if data.action in ('offer','poll','report'):
        if data.request_id is not None:
            raise HTTPException(422,'deploy_invalid_request')
        try:
            with db() as conn:
                conn.execute('BEGIN' if data.action=='poll' else 'BEGIN IMMEDIATE')
                operation={'offer':deploy_jobs.offer,'poll':deploy_jobs.poll,'report':deploy_jobs.report}[data.action]
                return operation(conn,data.job_id,data.payload)
        except (ValueError,ValidationError):
            raise HTTPException(422,'deploy_invalid_request') from None
    if data.action == 'register':
        if data.request_id is not None and data.request_id != data.job_id:
            raise HTTPException(422, 'deploy_invalid_request')
        return await command(Command(action='deploy_register',payload=data.payload,request_id=data.job_id),
                             _deploy_service_actor(data.job_id), developer=True)
    if data.payload or (data.action == 'status' and data.request_id is not None):
        raise HTTPException(422, 'deploy_invalid_request')
    with db() as conn:
        conn.execute('BEGIN')
        node = _deploy_service_node(conn,data.job_id)
    if data.action == 'status':
        return {'node':node}
    if data.request_id is None:
        raise HTTPException(422, 'deploy_invalid_request')
    # Only check the unchanged disabled node belonging to this job. The
    # existing command also checks the version before/after network I/O.
    return await command(Command(action='check',payload={'id':node['id'],'version':node['version']},
                                 request_id=data.request_id),
                         'deploy:check:'+str(data.job_id), developer=True)


class Enrollment(ProbeNode):
    request_id: uuid.UUID | None = None


@router.post('/probes/enroll')
async def enroll(data: Enrollment, response: Response, actor=Depends(admin)):
    response.headers['Cache-Control'] = 'private, no-store'
    result = await command(Command(action='probe_enroll',payload=data.model_dump(exclude={'request_id'}),
                                   request_id=data.request_id or uuid.uuid4()),
                           'shop:'+str(actor.get('id','owner')),developer=actor.get('role')=='owner')
    return {**result['enrollment'],'setup':result['setup']}


def _probe_auth(conn,request):
    header=request.headers.get('authorization','')
    if not header.startswith('Bearer ') or not 32<=len(header[7:])<=200:
        raise HTTPException(401,'Недействительный ключ проверки.')
    row=conn.execute('''SELECT t.* FROM wg_fleet_probe_tokens t
        JOIN wg_fleet_probes p ON p.server_id=t.server_id AND p.probe_id=t.probe_id
        WHERE token_hash=? AND p.revoked_at IS NULL''',
                     (hashlib.sha256(header[7:].encode()).hexdigest(),)).fetchone()
    if row is None:
        raise HTTPException(401,'Недействительный ключ проверки.')
    return dict(row)


@router.get('/probes/assignment')
async def probe_assignment(request: Request):
    with db() as conn:
        source=_probe_auth(conn,request)
        row=conn.execute('SELECT server_id,server_version,probe_id,generation FROM wg_fleet_probes WHERE server_id=?', (source['server_id'],)).fetchone()
        node=conn.execute('SELECT version FROM servers WHERE id=?',(source['server_id'],)).fetchone()
        if not row or not node or row['server_version']!=node['version']:
            raise HTTPException(409,'После изменения профиля зарегистрируйте проверку заново.')
        return dict(row)


@router.post('/probes/report')
async def probe_report(request: Request):
    if len(await request.body())>4096:
        raise HTTPException(413,'Слишком большой отчёт.')
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        source=_probe_auth(conn,request)
        try:
            report=await request.json()
            result=health.ingest(conn,report,source['probe_id'])
            fleet.record_failure(conn,report)
        except (ValueError,health.HealthReportError):
            raise HTTPException(422,'Недействительный или устаревший отчёт проверки.') from None
        return {'accepted':True,'health':result}


@router.post('/observer-hosts/poll')
async def observer_host_poll(request: Request, response: Response):
    """Host control authenticates independently from probe traffic reports."""
    response.headers['Cache-Control'] = 'private, no-store'
    _probe_tls()
    header = request.headers.get('authorization', '')
    if not header.startswith('Bearer ') or not re.fullmatch(r'[A-Za-z0-9_-]{32,200}', header[7:]):
        raise HTTPException(401, 'wg_observer_host_inactive')
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > 512 * 1024:
            raise HTTPException(413, 'wg_observer_host_invalid')
    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        return observer_hosts.poll(conn, header[7:], bytes(raw))
