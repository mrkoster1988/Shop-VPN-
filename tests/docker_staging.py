"""Real Docker integration runner. Only for an explicitly disposable Linux host."""
import argparse
from contextlib import redirect_stdout
import importlib.util
import io
import ast
import hashlib
import http.client
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request,urlopen,install_opener,build_opener,ProxyHandler,HTTPSHandler
import uuid

class StageError(RuntimeError):pass


def check(condition,message):
    if not condition:raise StageError(message)


# A reviewed additive migration, never a prefix/wildcard exemption. Existing
# tables (including sqlite_sequence) still pass the historical digest checks.
WG_FLEET_EMPTY_TABLES=frozenset({
    'wg_fleet_audit','wg_fleet_dns_records','wg_fleet_failures','wg_fleet_health',
    'wg_fleet_moves','wg_fleet_nodes','wg_fleet_operations','wg_fleet_placements',
    'wg_fleet_probe_tokens','wg_fleet_probes','wg_fleet_requests','wg_fleet_revocations',
    'wg_fleet_endpoint_alternates','wg_fleet_endpoint_probes',
    'wg_fleet_endpoint_probe_tokens','wg_fleet_endpoint_health',
    'wg_fleet_topology','sqlite_sequence',
    'wg_observer_hosts','wg_observer_installations','wg_observer_jobs', 'wg_deploy_jobs',
})
WG_FLEET_NEW_TABLES=WG_FLEET_EMPTY_TABLES|{'wg_fleet_policy','wg_fleet_resilience_policy'}
WG_FLEET_POLICY_COLUMNS=['id','enabled','standby_count','version','updated']
# Same row serialization as staging_data.snapshot(), so every stored policy
# value is checked without adding a new privileged container-side query.
WG_FLEET_INITIAL_POLICY_DIGEST=hashlib.sha256(json.dumps(
    [json.dumps((1,0,1,1,0),ensure_ascii=True)],sort_keys=True).encode()).hexdigest()
WG_FLEET_RESILIENCE_COLUMNS=['id','standby_separation']
WG_FLEET_INITIAL_RESILIENCE_DIGEST=hashlib.sha256(json.dumps(
    [json.dumps((1,'any'),ensure_ascii=True)],sort_keys=True).encode()).hexdigest()
VPN_ANNOUNCEMENT='vpn_miniapp_announcement'
VPN_ANNOUNCEMENT_DEFAULT_DIGEST=hashlib.sha256(json.dumps([json.dumps((1,0,''))]).encode()).hexdigest()
TRANSIENT_LOGIN_TABLES=('shop_id_requests','shop_id_sessions','mtproxy_web_requests','shop_web_checkout_sessions')
PLATEGA_ATTEMPTS='platega_checkout_attempts'
PLATEGA_ATTEMPT_COLUMNS=['order_id','api','state','user_email','transaction_id','payment_url','attempted_at']
PLATEGA_MIGRATION_META_DIGEST=hashlib.sha256(json.dumps(
    [json.dumps(('platega_transactions_v1','1'),ensure_ascii=True)],sort_keys=True).encode()).hexdigest()


def check_new_platega_attempts(snapshot,added):
    if PLATEGA_ATTEMPTS in added:
        # This disposable v0.021/v0.024 fixture contains no Platega orders.
        # Real newer installations may backfill legacy link attempts; that
        # production migration is covered separately by adapter tests.
        marker=snapshot.get('platega_migration_meta') or {}
        check(snapshot['counts'].get(PLATEGA_ATTEMPTS)==0 and
              snapshot.get('table_columns',{}).get(PLATEGA_ATTEMPTS)==PLATEGA_ATTEMPT_COLUMNS and
              marker.get('marker_count')==1 and marker.get('marker_digest')==PLATEGA_MIGRATION_META_DIGEST,
              'Unexpected initial Platega attempts during fixture migration')


def reviewed_platega_meta_addition(expected,current,added):
    before=expected.get('platega_migration_meta') or {}
    after=current.get('platega_migration_meta') or {}
    original=expected.get('table_digests',{}).get('meta')
    count=expected.get('counts',{}).get('meta')
    # Permit one exact new marker only when installing its new table. Every
    # other row, including additional keys and changed historical values,
    # must reproduce the complete old meta digest without exceptions.
    return (PLATEGA_ATTEMPTS in added and original is not None and type(count) is int
            and expected.get('table_columns',{}).get('meta')==['key','value']
            and current.get('table_columns',{}).get('meta')==['key','value']
            and before.get('marker_count')==0 and after.get('marker_count')==1
            and after.get('marker_digest')==PLATEGA_MIGRATION_META_DIGEST
            and before.get('remaining_digest')==original
            and after.get('remaining_digest')==original
            and current.get('counts',{}).get('meta')==count+1)


def check_new_announcement(snapshot,added):
    if VPN_ANNOUNCEMENT in added:
        check(snapshot['counts'].get(VPN_ANNOUNCEMENT)==1 and
              snapshot.get('table_columns',{}).get(VPN_ANNOUNCEMENT)==['id','enabled','message'] and
              snapshot['table_digests'].get(VPN_ANNOUNCEMENT)==VPN_ANNOUNCEMENT_DEFAULT_DIGEST,
              'Unexpected initial VPN announcement during migration')


def check_new_wg_fleet_tables(snapshot,added):
    for table in sorted(set(added)&WG_FLEET_EMPTY_TABLES):
        check(snapshot['counts'].get(table)==0,
              'Unexpected initial WG fleet data during migration: '+table)
    if 'wg_fleet_policy' in added:
        check(snapshot['counts'].get('wg_fleet_policy')==1 and
              snapshot.get('table_columns',{}).get('wg_fleet_policy')==WG_FLEET_POLICY_COLUMNS and
              snapshot['table_digests'].get('wg_fleet_policy')==WG_FLEET_INITIAL_POLICY_DIGEST,
              'Unexpected initial WG fleet policy during migration')
    if 'wg_fleet_resilience_policy' in added:
        check(snapshot['counts'].get('wg_fleet_resilience_policy')==1 and
              snapshot.get('table_columns',{}).get('wg_fleet_resilience_policy')==WG_FLEET_RESILIENCE_COLUMNS and
              snapshot['table_digests'].get('wg_fleet_resilience_policy')==WG_FLEET_INITIAL_RESILIENCE_DIGEST,
              'Unexpected initial WG fleet resilience policy during migration')


def version(source):
    tree=ast.parse((source/'scripts/install.py').read_text())
    for node in tree.body:
        if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='VERSION' for t in node.targets):return ast.literal_eval(node.value)
    raise StageError('Source release not found')


def volume_names(root,project):
    names={project+'_shop_data'}
    for path in (root/'upgrades').glob('*') if (root/'upgrades').is_dir() else []:
        if re.fullmatch(r'[a-f0-9]{24}',path.name) and not path.is_symlink():names.add(project+'-upgrade-'+path.name)
    return names


def owned_container(info,project,volumes,initial):
    if info['Id'] in initial:return False
    return (info.get('Config',{}).get('Labels') or {}).get('com.docker.compose.project')==project or any(m.get('Name') in volumes for m in info.get('Mounts',[]))


class Staging:
    def __init__(self,args):
        self.args=args;self.secrets=[];self.events=[];self.initial_containers=set();self.initial_volumes=set();self.initial_tags=set();self.cleanup_ok=True
        self.root=None;self.project=None;self.compose=None;self.proxy=None
    def scrub(self,text):
        for value in self.secrets:
            if value:text=text.replace(value,'[redacted]')
        return text[-6000:]
    def run(self,label,args,*,input=None,env=None,ok=(0,),timeout=900):
        result=subprocess.run(args,input=input,capture_output=True,env=env,timeout=timeout)
        if result.returncode not in ok:raise StageError(label+': exit '+str(result.returncode)+' '+self.scrub(result.stderr.decode(errors='replace')))
        return result.stdout.decode().strip(),result.returncode
    def json(self,label,args,**kwargs):return json.loads(self.run(label,args,**kwargs)[0])
    def event(self,name):
        self.events.append(name);print(json.dumps({'docker_stage':name}),flush=True)
    def container(self):
        cid=self.run('find shop',self.compose+['ps','-q','shop'])[0];check(bool(re.fullmatch(r'[a-f0-9]{12,64}',cid)),'Expected one running shop');return cid
    def data(self,command,payload=None,database=None):
        args=['docker','exec','-i',self.container(),'python','-c',self.data_code,command]
        if database:args.append(database)
        return self.json(command,args,input=json.dumps(payload).encode() if payload else None)
    def snapshot(self):return self.data('snapshot')
    def http(self,path,*,cookie=None,body=None,expected=200,method=None):
        headers={'Authorization':'Bearer '+self.admin}
        if cookie:headers['Cookie']='session='+cookie
        if body is not None:headers.update({'Content-Type':'application/json','Origin':'https://127.0.0.1'})
        request=Request('https://127.0.0.1/shop'+path,headers=headers,data=json.dumps(body).encode() if body is not None else None,method=method)
        try:response=urlopen(request,timeout=10)
        except HTTPError as error:response=error
        with response:
            data=response.read(262144);status=response.status;result_headers=response.headers
        check(status==expected,'Unexpected HTTP status for staging request: '+str(status))
        return data,result_headers
    def controller(self,source,command,expected):
        spec=importlib.util.spec_from_file_location('staging_upgrade_'+secrets.token_hex(8),self.args.source/'scripts/upgrade.py')
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        # Construct an older-image fixture with the corrected engine; no Docker calls are mocked.
        if source==self.args.intermediate:module.VERSION=version(source)
        output=io.StringIO()
        try:
            with redirect_stdout(output):module.main([command,'--source',str(source),'--dir',str(self.root),'--password-file',str(self.password_file)])
        except subprocess.CalledProcessError as error:
            detail=error.stderr.decode(errors='replace') if isinstance(error.stderr,bytes) else str(error.stderr or '')
            phase={}
            if (self.root/'upgrade.json').is_file():
                state=json.loads((self.root/'upgrade.json').read_text());phase={k:state.get(k) for k in ('phase','failure_stage','target')}
            raise StageError('upgrade '+command+' '+json.dumps(phase)+' '+self.scrub(detail)) from None
        result=json.loads(output.getvalue());check(result['phase']==expected,'Unexpected controller phase');return result
    def host_update(self,temp):
        """Настоящий HTTP → журнал службы → subprocess → Docker. Источник — checkout CI."""
        spec=importlib.util.spec_from_file_location('staging_host_updater',self.args.source/'scripts/host_updater.py')
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        work=temp/'host-cache';work.mkdir(mode=0o700)
        (self.root/'updater').mkdir(mode=0o700)
        shutil.copyfile(self.password_file,self.root/'updater/backup-password');(self.root/'updater/backup-password').chmod(0o600)
        controller=module.Controller(self.root,{'work':str(work)})
        original=module.update_source.fetch
        def fixture_source(tag,directory):
            check(tag==version(self.args.source),'Unexpected host target')
            directory.mkdir(mode=0o700);source=directory/'source'
            shutil.copytree(self.args.source,source,ignore=shutil.ignore_patterns('.git','.venv','__pycache__','.pytest_cache','.env','*.db'))
            return source,'f'*40
        module.update_source.fetch=fixture_source
        token=secrets.token_hex(32);self.secrets.append(token)
        server=ThreadingHTTPServer(('127.0.0.1',0),module.handler(controller,token))
        threading.Thread(target=server.serve_forever,daemon=True).start()
        def request(action,payload=None,auth=True,expected=200):
            headers={'Content-Type':'application/json'}
            if auth:headers['Authorization']='Bearer '+token
            req=Request('http://127.0.0.1:'+str(server.server_port)+'/v1/'+action,headers=headers,
                        data=json.dumps(payload).encode() if payload is not None else None)
            try:response=urlopen(req,timeout=10)
            except HTTPError as error:response=error
            with response:
                check(response.status==expected,'Host API status mismatch')
                return json.load(response)
        try:
            request('status',auth=False,expected=403)
            payload={'request_id':str(uuid.uuid4()),'tag':version(self.args.source)}
            request('plan',payload,expected=202);request('plan',payload,expected=202)
            check(controller.process_one(),'Missing queued host plan')
            status=request('status');check(status['job']['state']=='ready','Host plan failed')
            apply={'request_id':str(uuid.uuid4()),'plan_id':payload['request_id'],'tag':payload['tag']}
            request('apply',apply,expected=202);request('apply',apply,expected=202)
            check(controller.process_one(),'Missing queued host update')
            status=request('status');check(status['job']['state']=='succeeded','Host apply failed: '+json.dumps(status))
            request('apply',apply,expected=202);check(not controller.process_one(),'Duplicate update was executed')
            request('rollback',{**apply,'request_id':str(uuid.uuid4())},expected=409)
            self.event('host_http_plan_apply_backup_activation_idempotency_verified')
        finally:
            server.shutdown();server.server_close();module.update_source.fetch=original
    def compare(self,expected,*,cleared):
        # SQLite ALTER TABLE ADD COLUMN changes SELECT * digests without
        # changing historical business data. Re-read every row using the
        # original column order; still reject any actual row/value changes.
        current=self.snapshot()
        old=expected.get('table_digests',{});new=current.get('table_digests',{})
        # Unit fixtures with matching schemas can compare their complete rows.
        # Real historical migrations provide column metadata so that additive
        # columns do not obscure changes to pre-upgrade values.
        projected=(self.data('snapshot_projected',{'columns':expected['table_columns']})
                   if 'table_columns' in expected else current)
        historical=projected['projected_table_digests'] if 'table_columns' in expected else new
        changed=[name for name in set(old)&set(new)
                 if old[name]!=historical.get(name)]
        missing=sorted(set(old)-set(new))
        allowed_new={'admin_audit','admin_subscription_revocations','password_reset_tokens','staff_sessions','staff_users',
                     'store_settings','support_cases','support_messages','partner_events',
                     'order_history_state','order_milestones','bot_menu_settings','wgdashboard_keys',
                     'wgdashboard_expirations','hysteria2_credentials','tuic_credentials','update_checker',
                     'cabinet_vpn_limits','cabinet_vpn_notices','cabinet_vpn_invoices',
                     'wg_reset_batches','vpn_access_changes','vpn_renewal_choices','wg_client_platform','wg_observed_peers','wg_peer_owners','wg_daily_usage',
                     'flow_wireguard_versions','flow_wireguard_links',
                     'flow_wireguard_device_versions','flow_wireguard_device_links',
                     'flow_wireguard_v2_versions','flow_wireguard_device_v2_versions','flow_wireguard_v3_versions','flow_wireguard_device_v3_versions',
                     'flow_auto_policy','flow_auto_grants','flow_guest_trials','flow_owner_extensions','flow_bridge_identities','flow_bridge_devices','flow_bridge_nonces','staff_role_assignments','staff_role_policies','shop_runtime_settings','staff_permission_limits','shop_payment_policy','shop_finance_entries','shop_finance_actions','server_routing_policy','server_routing_nodes','server_probe_history','shop_id_policy','shop_id_links','shop_id_requests','shop_id_sessions','mtproxy_web_requests'}
        # The disposable upgrade fixture starts at v0.021. Keep the explicit
        # allowlist current with tables introduced by later schema migrations;
        # historical tables and values are still compared above.
        allowed_new|={'sqlite_sequence','vpn_miniapp_profiles','vpn_miniapp_notice_reads',
                     'vpn_miniapp_orders','vpn_miniapp_payment_incidents','vpn_miniapp_proofs','vpn_flow_handoffs',
                     'vpn_miniapp_settings',
                     'wg_fleet_audit','wg_fleet_dns_records','wg_fleet_endpoint_alternates',
                     'wg_fleet_endpoint_health','wg_fleet_endpoint_probe_tokens','wg_fleet_endpoint_probes',
                     'wg_fleet_failures','wg_fleet_health','wg_fleet_moves','wg_fleet_nodes',
                     'wg_fleet_operations','wg_fleet_placements','wg_fleet_policy','wg_fleet_probe_tokens',
                     'wg_fleet_probes','wg_fleet_requests','wg_fleet_resilience_policy',
                     'wg_fleet_revocations','wg_fleet_topology','wg_observer_hosts',
                     'wg_observer_installations','wg_observer_jobs','vpn_miniapp_orders',
                     'vpn_miniapp_payment_incidents','vpn_miniapp_profiles','vpn_miniapp_proofs',
                     'vpn_miniapp_notice_reads'}
        allowed_new|=WG_FLEET_NEW_TABLES|{VPN_ANNOUNCEMENT,PLATEGA_ATTEMPTS}
        added=sorted(set(new)-set(old))
        check_new_platega_attempts(current,added)
        if ('meta' in changed and reviewed_platega_meta_addition(expected,projected,added)
                and new.get('meta')==projected.get('table_digests',{}).get('meta')):
            changed.remove('meta')
        check_new_wg_fleet_tables(current,added)
        check_new_announcement(current,added)
        for table in ('cabinet_vpn_limits','cabinet_vpn_notices','cabinet_vpn_invoices','wg_reset_batches','vpn_access_changes','vpn_renewal_choices','wg_client_platform','wg_observed_peers','wg_peer_owners','wg_daily_usage'):
            check(table not in added or current['counts'].get(table)==0,
                  'Unexpected VPN change or notification during migration')
        for table in ('flow_wireguard_device_links','flow_wireguard_device_versions'):
            check(table not in added or current['counts'].get(table)==0,
                  'Unexpected WireGuard device feed data during migration')
        for table in ('flow_wireguard_v2_versions','flow_wireguard_device_v2_versions','flow_wireguard_v3_versions','flow_wireguard_device_v3_versions'):
            check(table not in added or current['counts'].get(table)==0,
                  'Unexpected versioned WireGuard feed revisions during migration')
        for table in ('staff_role_assignments','staff_role_policies','shop_runtime_settings','staff_permission_limits','shop_payment_policy','shop_finance_entries','shop_finance_actions','server_routing_policy','server_routing_nodes','server_probe_history','shop_id_policy','shop_id_links','shop_id_requests','shop_id_sessions','mtproxy_web_requests','flow_owner_extensions'):
            check(table not in added or current['counts'].get(table)==0,'Unexpected delegated roles during migration')
        check('flow_wireguard_links' not in added or current['counts'].get('flow_wireguard_links') == 0,
              'Unexpected automatic WireGuard links during migration')
        check('flow_wireguard_versions' not in added or current['counts'].get('flow_wireguard_versions') == 0,
              'Unexpected automatic WireGuard feed revisions during migration')
        for table in ('flow_bridge_identities','flow_bridge_devices','flow_bridge_nonces'):
            check(table not in added or current['counts'].get(table) == 0,
                  'Automatic identity bridge created users/devices during migration')
        check('vpn_miniapp_settings' not in added or current['counts'].get('vpn_miniapp_settings') == 1,
              'VPN Mini App migration did not install its default settings')
        for table in ('vpn_miniapp_profiles','vpn_miniapp_notice_reads','vpn_miniapp_orders',
                      'vpn_miniapp_payment_incidents','vpn_miniapp_proofs','vpn_flow_handoffs'):
            check(table not in added or current['counts'].get(table) == 0,
                  'VPN Mini App migration created user or payment data')
        check('flow_guest_trials' not in added or current['counts'].get('flow_guest_trials') == 0,
              'Unexpected guest trials during migration')
        check('flow_auto_grants' not in added or current['counts'].get('flow_auto_grants') == 0,
              'Unexpected automatic starter grants during migration')
        check('admin_subscription_revocations' not in added or
              current['counts'].get('admin_subscription_revocations') == 0,
              'Unexpected owner-verified revocations during migration')
        check('flow_auto_policy' not in added or current['counts'].get('flow_auto_policy') == 1,
              'Missing safe disabled starter policy during migration')
        if 'update_checker' in added:
            check(current['counts'].get('update_checker') == 1 and self.data('updates') == {
                'id':1,'enabled':1,'check_time':'21:00','timezone':'Europe/Moscow','version':1,
                'next_check':0,'last_attempt':None,'last_success':None,'error_code':None,
                'release_json':None,'etag':'','failures':0,'retry_at':0,'lease_token':None,'lease_until':0},
                'Unexpected initial update checker settings')
        check('tuic_credentials' not in added or current['counts'].get('tuic_credentials') == 0,
              'Unexpected credentials during initial TUIC migration')
        check('hysteria2_credentials' not in added or current['counts'].get('hysteria2_credentials') == 0,
              'Unexpected credentials during initial Hysteria2 migration')
        check('wgdashboard_keys' not in added or current['counts'].get('wgdashboard_keys') == 0,
              'Unexpected keys during initial WGDashboard migration')
        check('wgdashboard_expirations' not in added or current['counts'].get('wgdashboard_expirations') == 0,
              'Unexpected expiration jobs during initial WGDashboard migration')
        check(not changed and not missing and set(added)<=allowed_new,
              'Application data changed across snapshot/upgrade: changed='+','.join(sorted(changed))+
              '; missing='+','.join(missing)+'; added='+','.join(added))
        check(current['counts']['sessions']==(0 if cleared else 1) and current['counts']['tickets']==(0 if cleared else 1),'Session cleanup mismatch')
        for table in TRANSIENT_LOGIN_TABLES:
            check(current['counts'].get(table,0)==(0 if cleared else expected['counts'].get(table,0)),
                  'Unexpected login session or request during migration: '+table)
        if cleared:check(current['db_uid']==10001 and current['db_gid']==10001 and current['db_mode']==0o600 and current['directory_mode']==0o700,'Restored file permissions mismatch')
        return current
    def compare_restored(self,expected,restored):
        old=expected.get('table_digests',{});new=restored.get('table_digests',{})
        changed=[name for name in set(old)&set(new) if old[name]!=new[name]]
        missing=sorted(set(old)-set(new));added=sorted(set(new)-set(old))
        allowed_new={'admin_audit','password_reset_tokens','staff_sessions','staff_users',
                     'store_settings','support_cases','support_messages','partner_events',
                     'flow_wireguard_v2_versions','flow_wireguard_device_v2_versions','flow_wireguard_v3_versions','flow_wireguard_device_v3_versions'}|WG_FLEET_NEW_TABLES|{VPN_ANNOUNCEMENT}
        check_new_wg_fleet_tables(restored,added)
        check_new_announcement(restored,added)
        for table in ('flow_wireguard_v2_versions','flow_wireguard_device_v2_versions','flow_wireguard_v3_versions','flow_wireguard_device_v3_versions'):
            check(table not in added or restored['counts'].get(table)==0,
                  'Unexpected versioned WireGuard feed revisions during migration')
        check(not changed and not missing and set(added)<=allowed_new and restored['counts']['sessions']==0,
              'Backup restore mismatch: changed='+','.join(sorted(changed))+
              '; missing='+','.join(missing)+'; added='+','.join(added))
        for table in TRANSIENT_LOGIN_TABLES:
            check(restored['counts'].get(table,0)==0,'Restored a transient login session: '+table)
        return restored
    def start_proxy(self,port,certificate,key):
        class Proxy(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):self.forward()
            def do_POST(self):self.forward()
            def do_PUT(self):self.forward()
            def forward(self):
                size=int(self.headers.get('Content-Length','0'));body=self.rfile.read(size) if size else None
                conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
                try:
                    headers={k:v for k,v in self.headers.items() if k.lower() not in ('connection','transfer-encoding')}
                    conn.request(self.command,self.path,body=body,headers=headers);response=conn.getresponse();raw=response.read()
                    self.send_response(response.status)
                    for name,value in response.getheaders():
                        if name.lower() not in ('content-length','connection','transfer-encoding'):self.send_header(name,value)
                    self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
                except OSError:self.send_error(502,'Fixture backend unavailable')
                finally:conn.close()
        self.proxy=ThreadingHTTPServer(('127.0.0.1',443),Proxy)
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(certificate,key)
        self.proxy.socket=context.wrap_socket(self.proxy.socket,server_side=True)
        threading.Thread(target=self.proxy.serve_forever,daemon=True).start()
    def setup(self,temp):
        import importlib.util
        spec=importlib.util.spec_from_file_location('staging_installer',self.args.source/'scripts/install.py')
        installer=importlib.util.module_from_spec(spec);spec.loader.exec_module(installer)
        self.root=temp/'installed';self.root.mkdir(mode=0o700);self.project='pushok-'+hashlib.sha256(str(self.root).encode()).hexdigest()[:10]
        self.initial_containers=set(self.run('inventory containers',['docker','ps','-aq','--no-trunc'])[0].split())
        self.initial_volumes=set(self.run('inventory volumes',['docker','volume','ls','-q'])[0].split())
        self.initial_tags=set(self.run('inventory images',['docker','image','ls','--format','{{.Repository}}:{{.Tag}}'])[0].split())
        check(self.project+'_shop_data' not in self.initial_volumes and self.project+'-shop:latest' not in self.initial_tags,'Fixture resource name already exists')
        check(not self.run('check fixture namespace',['docker','ps','-aq','--filter','label=com.docker.compose.project='+self.project])[0],'Fixture project already exists')
        with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        settings={'version':'v0.021','url':'https://127.0.0.1/shop','mode':'external','port':port,'project':self.project,'nginx_config':None,'support':'Disposable CI fixture'}
        installer.atomic_text(self.root/'installer.json',json.dumps(settings))
        raw=installer.environment(settings)+"BACKGROUND_TASKS='false'\nMAINTENANCE_MODE='false'\n"
        installer.atomic_text(self.root/'.env',raw)
        values=dict(line.split('=',1) for line in raw.splitlines());self.admin=ast.literal_eval(values['ADMIN_TOKEN'])
        self.secrets.extend(ast.literal_eval(values[k]) for k in ('ADMIN_TOKEN','ENCRYPTION_KEY','WG_AGENT_TOKEN'))
        self.password=secrets.token_urlsafe(32);self.secrets.append(self.password);self.password_file=temp/'password';installer.atomic_text(self.password_file,self.password)
        shutil.copytree(self.args.baseline,self.root/'source',ignore=shutil.ignore_patterns('.git','.env','.venv','__pycache__','data','*.pvb','upgrades','backups'))
        installer.atomic_text(self.root/'compose.install.json',installer.compose(settings,self.root))
        self.compose=['docker','compose','--project-name',self.project,'--env-file',str(self.root/'.env'),'-f',str(self.root/'compose.install.json')]
        self.data_code=(self.args.source/'tests/staging_data.py').read_text()
        cert=temp/'certificate.pem';key=temp/'key.pem'
        self.run('fixture certificate',['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'])
        os.environ['SSL_CERT_FILE']=str(cert);os.environ['NO_PROXY']='127.0.0.1,localhost,::1'
        # Each disposable scenario has a new CA; do not reuse urllib's previous HTTPS context.
        install_opener(build_opener(ProxyHandler({}),HTTPSHandler(context=ssl.create_default_context(cafile=str(cert)))))
        self.start_proxy(port,cert,key)
        self.run('build baseline',self.compose+['build','shop'])
        self.fixture={name:str(uuid.uuid4()) for name in ('subscription','trial_subscription','credential','redemption','device','pending_device')}
        self.fixture.update(password=secrets.token_urlsafe(32),session=secrets.token_urlsafe(32),ticket=secrets.token_urlsafe(32),link=secrets.token_urlsafe(32))
        self.fixture['config']='vless://'+self.fixture['credential']+'@example.invalid:443'
        self.secrets.extend(self.fixture[k] for k in ('password','session','ticket','link','config'))
        self.json('seed baseline',self.compose+['run','--rm','--no-deps','--entrypoint','python','shop','-c',self.data_code,'seed'],input=json.dumps(self.fixture).encode())
        self.run('start baseline',self.compose+['up','-d','--no-deps','--no-build','--wait','--wait-timeout','120','shop'])
        self.backend_url='http://127.0.0.1:'+str(port)+'/shop'
        self.http('/health');self.http('/api/me',cookie=self.fixture['session']);self.event('baseline_0.021_ready')
    def scenario(self,temp,managed_origin=True):
        self.setup(temp);initial=self.snapshot()
        if managed_origin:
            self.controller(self.args.intermediate,'prepare','ready');self.http('/api/me',cookie=self.fixture['session'],expected=503);self.compare(initial,cleared=True)
            self.event('real_prepare_0.024_permissions_verified')
            self.controller(self.args.intermediate,'rollback','rolled_back');self.compare(initial,cleared=False);self.http('/api/me',cookie=self.fixture['session'])
            self.event('real_rollback_to_0.021_verified')
            self.controller(self.args.intermediate,'prepare','ready');self.controller(self.args.intermediate,'activate','committed');self.compare(initial,cleared=True)
            self.http('/api/me',cookie=self.fixture['session'],expected=401)
            self.data('sentinel',{'value':secrets.token_hex(24)});managed=self.snapshot();check(managed['digest']!=initial['digest'],'Missing active-volume sentinel')
            self.event('managed_0.024_has_new_data')
        else:managed=initial
        self.controller(self.args.source,'prepare','ready');self.compare(managed,cleared=True);self.http('/api/catalog',expected=503)
        self.controller(self.args.source,'rollback','rolled_back');self.compare(managed,cleared=managed_origin)
        self.event('managed_prepare_and_rollback_verified' if managed_origin else 'direct_prepare_and_rollback_verified')
        self.host_update(temp);self.compare(managed,cleared=True)
        update_config={'enabled':False,'check_time':'22:30','timezone':'UTC','version':1}
        saved,_=self.http('/api/admin/updates/schedule',body=update_config,method='PUT')
        check(json.loads(saved)['settings']=={**update_config,'version':2,'check_time':'01:30','timezone':'Europe/Moscow'},'Update schedule API mismatch')
        expected_updates=self.data('updates')
        self.event('update_schedule_saved_without_network_check')
        managed=self.snapshot()
        settings=self.data('settings')
        check(settings=={'support_text':'Disposable CI fixture','terms_configured':False},
              'Store settings were not initialized from the installation environment')
        migrated_tables=set(self.snapshot()['tables'])
        check({'ads_policy','ads_requests','ads_events','ads_payment_entries','ads_sites','ads_placements','ads_placement_actions','ads_bookings','ads_booking_actions','ads_expenses','ads_expense_actions'}<=migrated_tables,'Missing advertising migration tables')
        check({VPN_ANNOUNCEMENT,'shop_web_checkout_sessions'}<=migrated_tables,'Missing VPN announcement or web checkout session migration')
        self.event('target_activated_data_preserved')
        login,headers=self.http('/api/auth/login',body={'email':'fixture1@example.invalid','password':self.fixture['password']})
        cookies=SimpleCookie();cookies.load(headers['Set-Cookie']);token=cookies['session'].value;self.secrets.append(token)
        check(bool(cookies['session']['secure']) and bool(cookies['session']['httponly']) and cookies['session']['path']=='/shop/','Secure cookie attributes mismatch')
        config,_=self.http('/api/subscriptions/'+self.fixture['subscription']+'/config',cookie=token)
        check(json.loads(config)['config']==self.fixture['config'],'Private profile decryption failed')
        self.event('https_login_and_profile_decryption_verified')
        cid=self.container();env={**os.environ,'PUSHOK_BACKUP_PASSWORD':self.password};base=['docker','exec','-i','-e','PUSHOK_BACKUP_PASSWORD',cid,'python','scripts/backup.py']
        self.json('create backup',base+['create','--env-stdin','--output','/tmp/final.pvb'],input=(self.root/'.env').read_bytes(),env=env)
        self.json('verify backup',base+['verify','/tmp/final.pvb'],env=env)
        self.json('restore backup',base+['restore','/tmp/final.pvb','--target','/tmp/final-restore'],env=env)
        restored=self.data('snapshot',database='/tmp/final-restore/shop.db')
        self.compare_restored(managed,restored)
        restored_settings=self.data('settings',database='/tmp/final-restore/shop.db')
        check(restored_settings=={'support_text':'Disposable CI fixture','terms_configured':False},
              'Store settings were not preserved by backup restore')
        check(self.data('updates',database='/tmp/final-restore/shop.db')==expected_updates,
              'Update schedule was not preserved by backup restore')
        self.event('update_schedule_backup_restore_verified')
        self.run('refuse overwrite',base+['restore','/tmp/final.pvb','--target','/tmp/final-restore'],env=env,ok=(1,))
        diagnostic=self.json('status CLI',['docker','exec',cid,'python','scripts/status.py','--url',self.backend_url],ok=(0,1))
        check(diagnostic['scope']['external_requests'] is False and diagnostic['release']==version(self.args.source),'Diagnostic scope/version mismatch')
        self.event('backup_restore_and_local_status_verified')
        before_probe=self.snapshot()
        probe=self.json('panel CLI safe failure',['docker','exec',cid,'python','scripts/panel_check.py','--server','fixture-xui'],ok=(1,))
        check(probe['status']=='needs_attention' and probe['api_mode']=='legacy' and probe['error_code']=='PanelConnectionFailed','Panel CLI failure classification mismatch')
        after_probe=self.snapshot()
        check(before_probe['digest']==after_probe['digest'] and before_probe['counts']==after_probe['counts'],'Panel CLI changed application records')
        self.event('packaged_panel_cli_safe_failure_and_no_database_writes_verified')
        _,headers=self.http('/api/auth/login',body={'email':'fixture1@example.invalid','password':self.fixture['password']})
        cookies=SimpleCookie();cookies.load(headers['Set-Cookie']);second=cookies['session'].value;self.secrets.append(second)
        ticket=secrets.token_urlsafe(32);new_password=secrets.token_urlsafe(32);self.secrets.extend([ticket,new_password])
        self.data('ticket',{'ticket':ticket})
        _,headers=self.http('/api/auth/password',cookie=token,body={'current_password':self.fixture['password'],'new_password':new_password})
        cookies=SimpleCookie();cookies.load(headers['Set-Cookie']);fresh=cookies['session'].value;self.secrets.append(fresh)
        check(fresh not in (token,second) and bool(cookies['session']['secure']) and bool(cookies['session']['httponly']) and cookies['session']['path']=='/shop/','Password cookie rotation failed')
        for old in (token,second):self.http('/api/me',cookie=old,expected=401)
        self.http('/login?ticket='+ticket,expected=401)
        self.http('/api/auth/login',body={'email':'fixture1@example.invalid','password':self.fixture['password']},expected=401)
        self.http('/api/auth/login',body={'email':'fixture1@example.invalid','password':new_password})
        config,_=self.http('/api/subscriptions/'+self.fixture['subscription']+'/config',cookie=fresh)
        check(json.loads(config)['config']==self.fixture['config'],'Password change affected VPN profile')
        changed=self.snapshot()
        check(changed['business_digest']==managed['business_digest'] and changed['digest']!=managed['digest'],'Password change affected unrelated data')
        self.event('https_password_rotation_revocation_and_business_data_verified')
        counts_before_ads=self.snapshot()['counts']
        policy_body={'version':0,'accepting':True,'amount':300,'hours':24,'instructions':'Проверка заявок без оплаты'}
        self.http('/api/admin/ads/policy',body=policy_body,method='PUT')
        body,_=self.http('/api/ads/requests',cookie=fresh,body={'request_id':str(uuid.uuid4()),'policy_version':1,'channel':'@fixture_channel','comment':'Тестовая заявка'})
        ad=json.loads(body)
        self.http('/api/admin/ads/requests/'+ad['id'],body={'version':1,'state':'approved','reason':'Проверено на стенде'},method='PUT')
        body,_=self.http('/api/ads/requests/'+ad['id'],cookie=fresh)
        check(json.loads(body)['state']=='approved','Advertising moderation mismatch')
        payment_path='/api/admin/ads/requests/'+ad['id']+'/payments/'
        receipt={'operation_id':str(uuid.uuid4()),'request_version':2,'payment_version':0,'amount':300,'reference':'fixture/receipt','note':'Сверено на стенде без банка','checked':True}
        self.http(payment_path+'receipt',body=receipt)
        self.http(payment_path+'receipt',body=receipt)
        body,_=self.http('/api/ads/requests/'+ad['id'],cookie=fresh)
        check(json.loads(body)['payment']['status']=='confirmed' and 'fixture/receipt' not in body.decode(),'Advertising receipt privacy mismatch')
        self.http('/api/ads/requests/'+ad['id']+'/cancel',cookie=fresh,body={'version':2},expected=409)
        site_id=str(uuid.uuid4())
        self.http('/api/admin/ads/sites/'+site_id,body={'version':0,'name':'Тестовая площадка','enabled':True,'verified':True,'note':'Синтетическая проверка без Telegram'},method='PUT')
        placement_path='/api/admin/ads/requests/'+ad['id']+'/placement/'
        placement={'operation_id':str(uuid.uuid4()),'request_version':2,'payment_version':1,'placement_version':0,'site_id':site_id,'site_version':1,'note':'Синтетическое подтверждение без узла','checked':True}
        booking_path='/api/admin/ads/requests/'+ad['id']+'/booking/'
        booking={'operation_id':str(uuid.uuid4()),'request_version':2,'payment_version':1,'booking_version':0,'site_id':site_id,'site_version':1,'starts_at':int(time.time())+3600,'note':'Синтетическая бронь'}
        self.http(booking_path+'reserve',body=booking)
        self.http(booking_path+'reserve',body=booking)
        self.http(booking_path+'reschedule',body={**booking,'operation_id':str(uuid.uuid4()),'booking_version':1,'starts_at':int(time.time())-1},expected=409)
        body,_=self.http('/api/admin/ads/bookings?view=reserved&page=1')
        original_booking=json.loads(body)['requests'][0]['booking']
        check(original_booking['starts_at']==booking['starts_at'] and original_booking['version']==1,'Failed transfer changed original reservation')
        self.http(booking_path+'reschedule',body={**booking,'operation_id':str(uuid.uuid4()),'booking_version':1,'starts_at':booking['starts_at']+3600})
        self.http(payment_path+'refund',body={**receipt,'operation_id':str(uuid.uuid4()),'payment_version':1,'reference':'fixture/refund-booked'},expected=409)
        self.http(placement_path+'start',body={**placement,'booking_version':2},expected=409)
        self.http(booking_path+'cancel',body={'operation_id':str(uuid.uuid4()),'request_version':2,'payment_version':1,'booking_version':2,'note':'Перенос на стенде'})
        booking_start=int(time.time())+2
        self.http(booking_path+'reserve',body={**booking,'operation_id':str(uuid.uuid4()),'booking_version':3,'starts_at':booking_start})
        body,_=self.http('/api/admin/ads/bookings?view=reserved&page=1')
        check(json.loads(body)['total']==1,'Reservation calendar mismatch')
        while time.time()<booking_start:time.sleep(0.1)
        placement['booking_version']=4
        self.http(placement_path+'start',body=placement)
        self.http(placement_path+'start',body=placement)
        self.event('https_reservation_atomic_transfer_cancel_rebook_and_manual_consumption_verified')
        self.http(payment_path+'refund',body={**receipt,'operation_id':str(uuid.uuid4()),'payment_version':1,'reference':'fixture/refund-blocked'},expected=409)
        before_queue=self.snapshot()
        body,_=self.http('/api/admin/ads/stop-queue?view=upcoming&page=1')
        queue=json.loads(body)
        check(queue['counts']=={'due':0,'upcoming':1,'paused':0} and queue['requests'][0]['id']==ad['id'],'Upcoming stop queue mismatch')
        check(self.snapshot()['digest']==before_queue['digest'],'Stop queue changed stored data')
        for version_number,action in enumerate(('pause','resume','finish'),start=1):
            self.http(placement_path+action,body={**{k:v for k,v in placement.items() if k not in ('site_id','site_version','booking_version')},'operation_id':str(uuid.uuid4()),'placement_version':version_number})
            body,_=self.http('/api/admin/ads/stop-queue?view=all&page=1')
            queue=json.loads(body)
            check(queue['total']==(0 if action=='finish' else 1),'Stop queue lifecycle count mismatch')
            if action!='finish':check(queue['requests'][0]['queue_status']==('paused' if action=='pause' else 'upcoming'),'Stop queue lifecycle status mismatch')
        self.event('https_stop_queue_read_only_and_lifecycle_transitions_verified')
        body,_=self.http('/api/ads/requests/'+ad['id'],cookie=fresh)
        final_placement=json.loads(body)['placement']
        check(final_placement['state']=='finished' and final_placement['remaining_seconds']>0,'Early placement finish mismatch')
        self.http(payment_path+'refund',body={**receipt,'operation_id':str(uuid.uuid4()),'payment_version':1,'reference':'fixture/refund'})
        body,_=self.http('/api/ads/requests/'+ad['id'],cookie=fresh)
        check(json.loads(body)['payment']['status']=='refunded','Advertising refund mismatch')
        expense={'operation_id':str(uuid.uuid4()),'amount':50,'category':'server','incurred_at':int(time.time()),'reference':'fixture/cost','note':'Синтетический расход без банка'}
        body,_=self.http('/api/admin/ads/expenses',body=expense)
        cost=json.loads(body)
        self.http('/api/admin/ads/expenses',body=expense)
        self.http('/api/admin/ads/expenses/'+cost['id']+'/void',body={'operation_id':str(uuid.uuid4()),'version':1,'note':'Исправление тестовой суммы'})
        self.http('/api/admin/ads/expenses',body={**expense,'operation_id':str(uuid.uuid4()),'amount':30})
        before_finance=self.snapshot()
        body,_=self.http('/api/admin/ads/finance?page=1')
        financial=json.loads(body)
        check(financial['cash']=={'received':300,'refunded':300,'net_received':0} and financial['expenses']['amount']==30 and financial['expenses']['voided_count']==1 and financial['cash_after_recorded_expenses']==-30 and financial['is_net_profit'] is False,'Manual finance summary mismatch')
        check(self.snapshot()['digest']==before_finance['digest'],'Finance report changed stored records')
        self.event('https_manual_finance_expense_correction_and_read_only_snapshot_verified')
        advertised=self.snapshot()
        check(advertised['counts']['orders']==counts_before_ads['orders'] and advertised['counts']['subscriptions']==counts_before_ads['subscriptions'],'Advertising request changed VPN orders')
        self.json('create advertising backup',base+['create','--env-stdin','--output','/tmp/ads.pvb'],input=(self.root/'.env').read_bytes(),env=env)
        self.json('restore advertising backup',base+['restore','/tmp/ads.pvb','--target','/tmp/ads-restore'],env=env)
        restored_ads=self.data('snapshot',database='/tmp/ads-restore/shop.db')
        check(restored_ads['digest']==advertised['digest'] and restored_ads['counts']['ads_requests']==1 and restored_ads['counts']['ads_events']==18 and restored_ads['counts']['ads_expenses']==2 and restored_ads['counts']['ads_expense_actions']==3 and restored_ads['counts']['ads_bookings']==1 and restored_ads['counts']['ads_booking_actions']==4 and restored_ads['counts']['ads_sites']==1 and restored_ads['counts']['ads_placements']==1 and restored_ads['counts']['ads_placement_actions']==4 and restored_ads['counts']['ads_payment_entries']==2 and restored_ads['counts']['sessions']==0,'Advertising backup mismatch')
        self.event('https_advertising_manual_placement_lifecycle_payment_and_backup_verified')
        return {'status':'passed','scenario':('0.021 -> 0.024 -> ' if managed_origin else '0.021 -> ')+version(self.args.source),'events':self.events,'data_digest':managed['digest'],
                'real_docker':True,'intermediate_fixture_engine':'candidate','real_loopback_https':True,'real_provider_payment':False,'real_vpn_traffic':False}
    def cleanup(self):
        if self.proxy:self.proxy.shutdown();self.proxy.server_close()
        if not self.root or not self.project:return
        volumes=volume_names(self.root,self.project)
        try:
            ids=self.run('cleanup inventory',['docker','ps','-aq','--no-trunc'])[0].split()
            for cid in ids:
                if cid in self.initial_containers:continue
                info=self.json('inspect cleanup',['docker','inspect',cid])[0]
                if owned_container(info,self.project,volumes,self.initial_containers):self.run('remove fixture container',['docker','rm','-f',cid],timeout=30)
            existing=set(self.run('find fixture volumes',['docker','volume','ls','-q'])[0].split())
            for name in sorted((volumes-self.initial_volumes)&existing):
                if name in existing:self.run('remove fixture volume',['docker','volume','rm',name],timeout=30)
            tags={self.project+'-shop:latest'}
            tags.update('pushok-upgrade:'+p.name for p in (self.root/'upgrades').glob('*') if re.fullmatch(r'[a-f0-9]{24}',p.name))
            current=set(self.run('image cleanup inventory',['docker','image','ls','--format','{{.Repository}}:{{.Tag}}'])[0].split())
            for tag in (tags-self.initial_tags)&current:self.run('remove fixture image',['docker','image','rm',tag],timeout=30)
            remaining=set(self.run('verify volume cleanup',['docker','volume','ls','-q'])[0].split())
            check(not ((volumes-self.initial_volumes)&remaining),'Fixture volumes remain after cleanup')
        except Exception as error:
            self.cleanup_ok=False;print(json.dumps({'cleanup_error':self.scrub(str(error))}),flush=True)


def main(argv=None):
    p=argparse.ArgumentParser(description='Disposable-host Docker staging; never run on a production VPS')
    p.add_argument('--disposable',action='store_true');p.add_argument('--baseline',type=Path,required=True);p.add_argument('--intermediate',type=Path,required=True);p.add_argument('--source',type=Path,required=True);p.add_argument('--report',type=Path,required=True)
    args=p.parse_args(argv)
    check(args.disposable and os.geteuid()==0,'An explicitly disposable root runner is required')
    for name in ('baseline','intermediate','source'):setattr(args,name,getattr(args,name).resolve())
    check(version(args.baseline)=='v0.021' and version(args.intermediate)=='v0.024' and bool(re.fullmatch(r'v[0-9]+\.[0-9]{3}',version(args.source))) and version(args.source)>'v0.024','Unexpected fixture source versions')
    check(not args.report.exists() and not args.report.is_symlink(),'Report output already exists')
    for executable in ('docker','openssl'):check(shutil.which(executable) is not None,'Missing staging dependency: '+executable)
    results=[];code=0
    for managed_origin in (False,True):
        stage=Staging(args);result={'status':'failed','real_docker':True}
        with tempfile.TemporaryDirectory(prefix='pushok-docker-stage-') as temp:
            try:
                stage.run('Docker',['docker','version']);stage.run('Compose',['docker','compose','version'])
                result=stage.scenario(Path(temp),managed_origin)
            except Exception as error:
                result.update(events=stage.events,error=stage.scrub(str(error)));print(json.dumps({'staging_error':result['error']}),flush=True)
            finally:stage.cleanup()
        result['cleanup_ok']=stage.cleanup_ok
        if not stage.cleanup_ok:result['status']='failed'
        results.append(result)
        if result['status']!='passed':code=1;break
    result={'status':'passed' if code==0 else 'failed','scenarios':results}
    fd=os.open(args.report,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,'w') as stream:json.dump(result,stream,indent=2)
    print(json.dumps(result),flush=True);return code

if __name__=='__main__':
    try:raise SystemExit(main())
    except StageError as error:print(str(error),file=sys.stderr);raise SystemExit(2)
