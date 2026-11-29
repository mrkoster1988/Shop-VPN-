// Full admin-page acceptance against synthetic responses only. Never use a live API.
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {chromium}=require('playwright');
const root=path.resolve(__dirname,'..'),output=process.env.PANEL_UI_OUTPUT||'/tmp';
const origin='https://pushok.test',base='/shop',clone=value=>JSON.parse(JSON.stringify(value));
const panelToken='fixture-panel-key-not-a-real-secret-12345';
const probeToken='fixture-probe-key-not-a-real-secret-67890';
const endpointToken='fixture-endpoint-probe-key-not-a-real-secret-24680';
const assets=new Set(['admin.js','style.css','wg-fleet.js','wg-fleet.css','observer-hosts.js','observer-hosts.css']);
const planToken='gAAAAA-fixture-opaque-plan-token-not-a-real-secret-1234567890==';
fs.mkdirSync(output,{recursive:true});

function planFixture(row,payload,blocked=false){
 const now=1800000000;
 return {schema_version:1,source_server_id:row.id,source_version:row.version,policy_version:1,generated_at:now,expires_at:now+120,
  read_only:true,capacity_reserved:false,mode:payload.lost?'lost':'planned',deadline:now+(payload.lost?0:payload.deadline_hours*3600),can_start:!blocked,
  counts:{primary_active:7,primary_pending:1,technical_devices:5,ready_standby:3,standby_preparing:1,busy_accounts:0,new_slots_needed:4,capacity_shortfall:blocked?2:0,standby_only_accounts:1,peers_to_revoke:12},
  targets:[{id:row.id==='server-1'?'server-2':'server-1',name:'Резервный узел',current_used:7,capacity:500,existing_reservations:3,new_reservations:4,free_after:489}],
  blockers:blocked?[{code:'capacity_shortfall',count:2}]:[],warnings:['peer_preparation_required','client_receipt_unknown','remaining_reserve_unconfirmed','standby_separation_unconfirmed','standby_only_affected','remote_revocation_required'],
  plan_token:planToken};
}

function fixture(){
 const node={id:'server-1',name:'Амстердам',location:'Нидерланды',domain:'wg1.pushok.shop',endpoint_ip:'8.8.8.8',
  topology:{provider:'Provider A',failure_domain:'Amsterdam host'},resilience:{subscriptions:7,standby_ready:3,standby_pending:1,standby_missing:3,standby_non_independent:2},
  dns_state:'ready',state:'draining',health:'ok',traffic_verified:false,probe_status:'unhealthy',archived:false,
  load_score:.25,capacity:500,occupied:10,primary_count:7,standby_count:3,version:1,
  api_checked_at:1799996400,checked_at:1800000000,error_code:null,
  readiness:{can_activate:false,eligible_for_new:false,activation_blockers:['probe_unhealthy'],allocation_blockers:['probe_unhealthy','node_inactive'],configuration_scope:'standard'},
  observer:{registered:true,probe_id:'probe-1',generation:7,status:'unhealthy',failure_code:'https_failed',checked_at:1800000000,received_at:1800000001,report_expires_at:1800000180},
  settings:{api:'wgdashboard',url:'https://panel.example.invalid',configuration:'wg0',
   panel_timezone:'Europe/Moscow',schedule_expiry:true,token_configured:true}};
 const result={nodes:[node,{...clone(node),id:'server-2',name:'Хельсинки',location:'Финляндия',domain:'wg2.pushok.shop',
  state:'disabled',health:'unknown',probe_status:'unregistered',capacity:0,load_score:null,
  dns_state:'pending',checked_at:null,api_checked_at:null,
  readiness:{can_activate:false,eligible_for_new:false,activation_blockers:['api_unchecked','dns_pending','probe_unregistered'],allocation_blockers:['node_inactive'],configuration_scope:'standard'},
  observer:{registered:false,probe_id:null,generation:null,status:'unregistered',failure_code:null,checked_at:null,received_at:null,report_expires_at:null}}],
  operations:[{id:'move-1',source_server_id:'server-1',state:'revoking',total:7,completed:7,failed:0,
   error:'RemoteRevokeUnconfirmed',pending_revocations:3,deadline:1800086400,lost:false}],
  policy:{enabled:true,standby_count:1,version:1,standby_separation:'different_provider'}};
 for(const node of result.nodes)node.endpoints=[{id:'primary',server_id:node.id,version:node.version,
  family:4,address:node.endpoint_ip,port:null,enabled:true,is_default:true}];
 return result;
}

function setup(node){
 const report=origin+base+'/api/admin/wg-fleet/probes/report';
 return {schema_version:1,report_url:report,assignment_url:origin+base+'/api/admin/wg-fleet/probes/assignment',
  config_template:{schema_version:1,server_id:node.id,server_version:node.version,probe_id:node.observer.probe_id,generation:node.observer.generation,
   namespace:'<NAMESPACE>',interface:'<INTERFACE>',server_public_key:'<PUBLIC_KEY>',dns_server:'<DNS>',https_url:'<HTTPS_URL>',https_status:200,
   bandwidth_capacity_bps:'<CAPACITY>',metrics_ssh:{host:'<HOST>',port:22,user:'<USER>',private_key_file:'<KEY_FILE>',known_hosts_file:'<HOSTS_FILE>',interface:'<INTERFACE>'},
   report_url:report,token_file:'<TOKEN_FILE>',state_file:'<STATE_FILE>'},required_inputs:['namespace','token_file'],instructions:['Заполните шаблон на независимом узле проверки.']};
}

function endpointHealth(node,endpoint,changes={}){
 const unknown={healthy:false,status:'unknown',failure_code:null,checked_at:null,expires_at:null};
 return {endpoint_id:endpoint.id,endpoint_version:endpoint.version,server_id:node.id,server_version:node.version,
  probe_id:null,generation:null,status:'unregistered',outer_verified:false,failure_code:null,checked_at:null,
  received_at:null,expires_at:null,inner_ipv4:clone(unknown),inner_ipv6:clone(unknown),...changes};
}
function endpointSetup(node,endpoint){
 const state=endpoint.health,report=origin+base+'/api/admin/wg-fleet/endpoint-probes/report';
 return {schema_version:2,report_url:report,assignment_url:origin+base+'/api/admin/wg-fleet/endpoint-probes/assignment',
  config_template:{schema_version:2,server_id:node.id,server_version:node.version,endpoint_id:endpoint.id,endpoint_version:endpoint.version,
   probe_id:state.probe_id,generation:state.generation,endpoint:{family:endpoint.family,address:endpoint.address,port:endpoint.port,private_key:endpointToken},
   namespace:'<NAMESPACE>',interface:'<INTERFACE>',server_public_key:'<SERVER_PUBLIC_KEY>',client_public_key:'<DEDICATED_PUBLIC_KEY>',
   inner_ipv4:{dns_server:'<IPV4_DNS_SERVER>',https_url:'<HTTPS_CONTROL_URL>',https_status:200,token:endpointToken},inner_ipv6:null,
   report_url:report,token_file:'<TOKEN_FILE>',state_file:'<STATE_FILE>',token:endpointToken},
  instructions:['Подготовьте отдельный технический peer и namespace для этого дополнительного адреса.']};
}

async function count(page,selector,expected){
 await page.waitForFunction(({selector,expected})=>document.querySelectorAll(selector).length===expected,{selector,expected});
}
async function contains(page,selector,text){
 await page.waitForFunction(({selector,text})=>document.querySelector(selector)?.textContent.includes(text),{selector,text});
}
async function layout(page){
 const widths=await page.evaluate(()=>{
  const section=document.getElementById('wg-fleet-section');
  return {viewport:innerWidth,page:document.documentElement.scrollWidth,section:section.scrollWidth,client:section.clientWidth};
 });
 assert.ok(widths.page<=widths.viewport+1&&widths.section<=widths.client+1,'Fleet must fit the viewport: '+JSON.stringify(widths));
}

async function run(browser,width){
 const context=await browser.newContext({viewport:{width,height:900},locale:'ru-RU',timezoneId:'Europe/Moscow',reducedMotion:'reduce'});
 const page=await context.newPage();page.setDefaultTimeout(10000);await page.clock.install({time:new Date(1800000010000)});
 const errors=[],unexpected=[],writes=[],consoleText=[];
 const state=fixture(),creates=new Map(),enrollmentReceipts=new Map(),revocations=new Map();
 const endpointWrites=new Map(),endpointEnrollments=new Map();
 let actorRole='owner',snapshots=0,firstCreate=true,enrollments=0,firstEnroll=true,mixedEnrollment=true,failSnapshot=false,replaceDuringRevoke=false;
 let firstEndpointUpdate=true,firstEndpointEnroll=true,mixedEndpointEnroll=true;
 const plans=[],drainReceipts=new Map();let planBlocked=false,firstDrain=true;
 page.on('pageerror',error=>errors.push(error.message));
 page.on('console',message=>consoleText.push(message.text()));
 await page.route('**/*',async route=>{
  const request=route.request(),url=new URL(request.url()),p=url.pathname,method=request.method();
  if(url.hostname==='fonts.googleapis.com')return route.fulfill({contentType:'text/css',body:''});
  if(url.origin!==origin){unexpected.push(url.origin+p);return route.abort();}
  if(p===base+'/admin')return route.fulfill({contentType:'text/html',body:fs.readFileSync(root+'/app/static/admin.html','utf8')
   .replaceAll('__BASE_PATH__',base).replaceAll('__STAFF_SESSION__','0')});
  if(p.startsWith(base+'/static/')&&assets.has(p.split('/').at(-1))){
   const file=p.split('/').at(-1);
   return route.fulfill({contentType:file.endsWith('.js')?'text/javascript':'text/css',body:fs.readFileSync(root+'/app/static/'+file)});
  }
  if(p==='/favicon.ico')return route.fulfill({status:204,body:''});
  if(p===base+'/api/admin/auth/logout'&&method==='POST')return route.fulfill({json:{ok:true}});
  if(p===base+'/api/admin/wg-fleet'&&method==='GET'){
   snapshots++;if(failSnapshot)return route.fulfill({status:503,json:{detail:'wg_fleet_node_unavailable'}});const data=clone(state);
   if(actorRole!=='owner')data.nodes.forEach(node=>delete node.settings);
   return route.fulfill({json:data});
  }
  if(p===base+'/api/admin/wg-fleet/commands'&&method==='POST'){
   const body=request.postDataJSON();const {action,payload}=body;
   if(action==='drain_plan'){assert.equal('request_id' in body,false);plans.push(clone(body));const row=state.nodes.find(node=>node.id===payload.id);return route.fulfill({json:{plan:planFixture(row,payload,planBlocked)}});}
   writes.push(body);
   if(actorRole!=='owner')return route.fulfill({status:403,json:{detail:'Управление узлами доступно разработчику.'}});
   if(action==='deploy_approve'||action==='deploy_reject'){
    const job=state.deploy_jobs?.find(row=>row.id===payload.id);
    if(!job||job.decision!=='pending'||job.version!==payload.version||job.ip!==payload.confirm_ip)return route.fulfill({status:409,json:{detail:'deploy_offer_changed'}});
    job.decision=action==='deploy_approve'?'approved':'rejected';job.version++;
    return route.fulfill({json:{job:clone(job)}});
   }
   if(action==='endpoint_update'){
    if(endpointWrites.has(body.request_id)){
     const saved=endpointWrites.get(body.request_id);assert.deepEqual(saved.payload,payload);return route.fulfill({json:saved.result});
    }
    const node=state.nodes.find(row=>row.id===payload.id),saved=node.endpoints.find(row=>!row.is_default);
    if(payload.version!==node.version||payload.endpoint_version!==(saved?.version||0))return route.fulfill({status:409,json:{detail:'Версия дополнительного адреса изменилась. Обновите список.'}});
    const endpoint={id:saved?.id||'endpoint-'+node.id,server_id:node.id,version:(saved?.version||0)+1,family:6,
     address:payload.address,port:payload.port,enabled:payload.enabled,is_default:false,created:1800000000,updated:1800000000};
    endpoint.health=endpointHealth(node,endpoint);node.endpoints=[node.endpoints[0],endpoint];
    const result={node:clone(node)};endpointWrites.set(body.request_id,{payload:clone(payload),result});
    if(firstEndpointUpdate){firstEndpointUpdate=false;return route.abort('timedout');}
    return route.fulfill({json:result});
   }
   if(action.startsWith('endpoint_probe_')){
    const node=state.nodes.find(row=>row.id===payload.id),endpoint=node?.endpoints.find(row=>!row.is_default);
    if(!endpoint||payload.version!==node.version||payload.endpoint_id!==endpoint.id||payload.endpoint_version!==endpoint.version)return route.fulfill({status:409,json:{detail:'wg_fleet_endpoint_observer_changed'}});
    if(action==='endpoint_probe_setup')return route.fulfill({json:{setup:endpointSetup(node,endpoint)}});
    if(action==='endpoint_probe_enroll'){
     if(!endpointEnrollments.has(body.request_id)){
      endpoint.health=endpointHealth(node,endpoint,{probe_id:'endpoint-probe-'+(endpointEnrollments.size+1),generation:(endpoint.health.generation||0)+1,status:'never_reported'});
      endpointEnrollments.set(body.request_id,{payload:clone(payload),probe_id:endpoint.health.probe_id,generation:endpoint.health.generation});
     }
     const receipt=endpointEnrollments.get(body.request_id);assert.deepEqual(receipt.payload,payload);
     const result={endpoint_probe:clone(endpoint.health),enrollment:{server_id:node.id,server_version:node.version,endpoint_id:endpoint.id,endpoint_version:endpoint.version,
      probe_id:receipt.probe_id,generation:receipt.generation,token:endpointToken},setup:endpointSetup(node,endpoint)};
     if(firstEndpointEnroll){firstEndpointEnroll=false;return route.abort('timedout');}
     if(mixedEndpointEnroll){mixedEndpointEnroll=false;result.setup.config_template.endpoint_id='wrong-endpoint';}
     return route.fulfill({json:result});
    }
    if(action==='endpoint_probe_revoke'){
     if(payload.probe_id!==endpoint.health.probe_id||payload.generation!==endpoint.health.generation)return route.fulfill({status:409,json:{detail:'wg_fleet_endpoint_observer_changed'}});
     endpoint.health={...endpoint.health,status:'revoked',outer_verified:false};return route.fulfill({json:{endpoint_probe:clone(endpoint.health)}});
    }
   }
   if(action==='probe_setup'){
    const node=state.nodes.find(row=>row.id===payload.id);return route.fulfill({json:{setup:setup(node)}});
   }
   if(action==='probe_enroll'){
    const node=state.nodes.find(row=>row.id===payload.id);
    if(!enrollmentReceipts.has(body.request_id)){
     assert.equal(payload.version,node.version);node.version++;enrollments++;
     node.observer={registered:true,probe_id:'new-probe-'+enrollments,generation:(node.observer.generation||0)+1,status:'never_reported',failure_code:null,checked_at:null,received_at:null,report_expires_at:null};
     node.readiness={can_activate:false,eligible_for_new:false,activation_blockers:['probe_never_reported'],allocation_blockers:['probe_never_reported','node_inactive'],configuration_scope:'standard'};
     enrollmentReceipts.set(body.request_id,{payload:clone(payload),probe_id:node.observer.probe_id,generation:node.observer.generation});
    }
    const receipt=enrollmentReceipts.get(body.request_id);assert.deepEqual(receipt.payload,payload);
    if(firstEnroll){firstEnroll=false;return route.abort('timedout');}
    const result={node:clone(node),enrollment:{server_id:node.id,server_version:node.version,probe_id:receipt.probe_id,generation:receipt.generation,token:probeToken},setup:setup(node)};
    if(mixedEnrollment){mixedEnrollment=false;result.setup.config_template.probe_id='wrong-probe';result.setup.config_template.generation++;}
    return route.fulfill({json:result});
   }
   if(action==='probe_revoke'){
    const node=state.nodes.find(row=>row.id===payload.id);
    if(!revocations.has(body.request_id)){
     assert.equal(payload.version,node.version);assert.equal(payload.probe_id,node.observer.probe_id);assert.equal(payload.generation,node.observer.generation);
     revocations.set(body.request_id,clone(payload));node.version++;node.observer.registered=false;node.observer.status='revoked';
     if(replaceDuringRevoke){replaceDuringRevoke=false;node.version++;node.observer={...node.observer,registered:true,probe_id:'replacement-after-revoke',generation:node.observer.generation+1,status:'never_reported'};return route.abort('timedout');}
    }else assert.deepEqual(revocations.get(body.request_id),payload);
    return route.fulfill({json:{node:clone(node)}});
   }
   if(action==='create'){
    // The first request is persisted, then its reply is lost. Only the same UUID deduplicates the retry.
    if(!creates.has(body.request_id)){
     const node={...clone(state.nodes[0]),id:'server-'+(state.nodes.length+1),name:payload.name,location:payload.location,
      endpoint_ip:payload.endpoint_ip,capacity:payload.capacity,state:'disabled',health:'unknown',traffic_verified:false,
      primary_count:0,standby_count:0,occupied:0,domain:'wg'+(state.nodes.length+1)+'.pushok.shop',version:1,
      readiness:clone(state.nodes[1].readiness),observer:clone(state.nodes[1].observer),settings:{...payload.settings,token_configured:true}};
     delete node.settings.token;state.nodes.push(node);creates.set(body.request_id,node);
     node.endpoints=[{id:'primary',server_id:node.id,version:node.version,family:4,address:node.endpoint_ip,port:null,enabled:true,is_default:true}];
    }
    if(firstCreate){firstCreate=false;return route.abort('timedout');}
    return route.fulfill({status:201,json:{node:clone(creates.get(body.request_id))}});
   }
   if(action==='update'){
    const node=state.nodes.find(row=>row.id===payload.id);
    for(const key of ['name','location','capacity'])if(key in payload)node[key]=payload[key];node.version++;
    for(const key of ['provider','failure_domain'])if(key in payload)node.topology[key]=payload[key];
    return route.fulfill({json:{node:clone(node)}});
   }
   if(action==='check'){
    const node=state.nodes.find(row=>row.id===payload.id);node.health='ok';node.api_checked_at++;
    return route.fulfill({json:{node:clone(node)}});
   }
   if(action==='retry')return route.fulfill({json:{operation:clone(state.operations.find(row=>row.id===payload.id))}});
   if(action==='policy'){state.policy={...state.policy,...payload,version:state.policy.version+1};return route.fulfill({json:{policy:state.policy}});}
   if(action==='drain'){
    assert.equal(payload.plan_token,planToken);
    if(!drainReceipts.has(body.request_id)){
     const operation={id:'move-2',source_server_id:payload.id,state:'preparing',total:3,completed:0,failed:0,error:null,pending_revocations:3,deadline:1800086400,lost:payload.lost};
     state.operations.unshift(operation);drainReceipts.set(body.request_id,{payload:clone(payload),operation});
    }else assert.deepEqual(drainReceipts.get(body.request_id).payload,payload);
    if(firstDrain){firstDrain=false;return route.abort('timedout');}
    return route.fulfill({status:202,json:{operation:drainReceipts.get(body.request_id).operation}});
   }
  }
  unexpected.push(method+' '+p);return route.fulfill({status:404,json:{detail:'Unexpected fixture request'}});
 });

 async function role(name,permissions=[]){
  actorRole=name;
  await page.evaluate(({name,permissions})=>{
   authEpoch++;acceptStaffRole({id:1,role:name,permissions});currentManagementSection='management-overview';
   document.getElementById('dashboard').hidden=false;document.getElementById('admin-login').hidden=true;renderManagementNav();
  },{name,permissions});
 }
 async function open(){
  await page.locator('#management-quick [data-admin-target="wg-fleet-section"]').click();
  await page.locator('#wg-fleet-section').waitFor({state:'visible'});
  await count(page,'.wg-fleet-card',state.nodes.length);
  assert.equal(await page.locator('.observer-hosts').count(),1);
 }
 async function home(){
  // Mobile hides the header button; its visible Home action is in the bottom navigation.
  const mobile=page.locator('#management-mobile-nav [data-admin-target="management-overview"]');
  const control=await mobile.isVisible()?mobile:page.locator('#management-home');
  await control.click();
  await page.locator('#management-overview').waitFor({state:'visible'});
  assert.equal(await page.locator('#wg-fleet-section').isVisible(),false);
 }
 async function enrollment(){
  const missed=firstEnroll,first=page.locator('[data-node-id="server-1"]');
  await first.getByRole('button',{name:/^(Подключить проверку трафика|Заменить доступ проверки)$/}).click();
  const confirm=first.getByRole('button',{name:'Выдать новый доступ',exact:true});if(await confirm.isVisible())await confirm.click();
  if(missed){
   await contains(page,'[data-node-id="server-1"] > .wg-fleet-feedback','не подтвердил');
   const version=state.nodes[0].version;await page.clock.runFor(12050);await contains(page,'[data-node-id="server-1"] .wg-fleet-observer-status','Ожидается первый отчёт');
   await first.getByRole('button',{name:'Повторить получение доступа',exact:true}).click();
   await contains(page,'[data-node-id="server-1"] > .wg-fleet-feedback','не подтвердил');
   assert.equal(await page.getByLabel('Секрет проверки',{exact:true}).count(),0,'Mixed identity must not expose credentials');
   assert.equal(await first.locator('.wg-fleet-setup').count(),0,'Mixed identity must not expose a template');
   await first.getByRole('button',{name:'Повторить получение доступа',exact:true}).click();
   const attempts=writes.filter(row=>row.action==='probe_enroll');assert.equal(attempts.length,3);
   for(const attempt of attempts){assert.equal(attempt.request_id,attempts[0].request_id);assert.deepEqual(attempt.payload,attempts[0].payload);}
   assert.equal(enrollmentReceipts.size,1);assert.equal(state.nodes[0].version,version);
  }
  const secret=page.getByLabel('Секрет проверки',{exact:true});await secret.waitFor({state:'visible'});
  assert.equal(await secret.getAttribute('type'),'password');
  assert.ok(await secret.evaluate(input=>input.readOnly));
  assert.equal((await secret.inputValue())===probeToken,true,'Enrollment must show the one-time fixture value');
  assert.equal(await page.evaluate(value=>document.body.textContent.includes(value)||
   JSON.stringify({...localStorage,...sessionStorage}).includes(value),probeToken),false,'Probe credentials must not be stored or rendered as text');
  return secret.elementHandle();
 }
 async function alternateEnrollment(){
  const missed=firstEndpointEnroll,box=page.locator('[data-node-id="server-1"] .wg-fleet-endpoints');
  await box.getByRole('button',{name:/^(Подключить проверку адреса|Заменить проверку адреса)$/}).click();
  const confirm=box.getByRole('button',{name:'Выдать доступ для адреса',exact:true});if(await confirm.isVisible())await confirm.click();
  if(missed){
   await contains(page,'[data-node-id="server-1"] .wg-fleet-endpoint-feedback','не подтвердил');
   await page.clock.runFor(12050);await contains(page,'[data-node-id="server-1"] .wg-fleet-endpoint-status','Ожидается первый отчёт');
   await box.getByRole('button',{name:'Повторить доступ адреса',exact:true}).click();
   await contains(page,'[data-node-id="server-1"] .wg-fleet-endpoint-feedback','не подтвердил');
   assert.equal(await box.getByLabel('Секрет проверки адреса',{exact:true}).count(),0,'A different endpoint must not expose a token');
   assert.equal(await box.locator('.wg-fleet-setup').count(),0,'A mismatched endpoint must not expose a setup');
   await box.getByRole('button',{name:'Повторить доступ адреса',exact:true}).click();
   const attempts=writes.filter(row=>row.action==='endpoint_probe_enroll');assert.equal(attempts.length,3);
   for(const attempt of attempts){assert.equal(attempt.request_id,attempts[0].request_id);assert.deepEqual(attempt.payload,attempts[0].payload);}
   assert.equal(endpointEnrollments.size,1);
  }
  const secret=box.getByLabel('Секрет проверки адреса',{exact:true});await secret.waitFor({state:'visible'});
  assert.equal(await secret.getAttribute('type'),'password');assert.equal(await secret.inputValue(),endpointToken);
  assert.ok(await secret.evaluate(input=>input.readOnly));
  assert.equal(await page.evaluate(value=>document.body.textContent.includes(value)||JSON.stringify({...localStorage,...sessionStorage}).includes(value),endpointToken),false,
   'Endpoint credential fields must not leak through nested setup fields, text or storage');
  return secret.elementHandle();
 }

 async function exercisePlan(card){
  const before=writes.length;
  await card.getByRole('button',{name:'Перенести пользователей',exact:true}).click();
  const form=card.locator('.wg-fleet-plan-form'),start=form.getByRole('button',{name:'Начать перенос',exact:true}),refresh=form.getByRole('button',{name:'Рассчитать перенос',exact:true});
  await contains(page,'[data-node-id="'+await card.getAttribute('data-node-id')+'"] .wg-fleet-plan','Можно начать перенос');
  assert.equal(writes.length,before,'Preview must not execute a mutation');assert.equal(await start.isEnabled(),true);
  assert.match(await form.textContent(),/Основные подписки7.*Технические профили5.*Резерв подготовлен3/);
  await form.getByLabel('Время на переход, часов',{exact:true}).fill('48');assert.equal(await start.isDisabled(),true);
  await refresh.click();await start.waitFor({state:'visible'});await page.waitForFunction(()=>!document.querySelector('.wg-fleet-plan-form button[type=submit]').disabled);
  const id=await card.getAttribute('data-node-id');state.nodes.find(row=>row.id===id).version++;
  await page.clock.runFor(12050);await contains(page,'[data-node-id="'+id+'"] .wg-fleet-plan-form > .wg-fleet-feedback','изменились');
  assert.equal(await start.isDisabled(),true);
  planBlocked=true;await refresh.click();await contains(page,'[data-node-id="'+id+'"] .wg-fleet-plan','не хватает мест');
  assert.equal(await start.isDisabled(),true);await layout(page);
  await form.screenshot({path:path.join(output,'wg-fleet-'+width+'-plan-blocked.png')});
  planBlocked=false;await refresh.click();await contains(page,'[data-node-id="'+id+'"] .wg-fleet-plan','Можно начать перенос');
  await page.clock.runFor(120100);await contains(page,'[data-node-id="'+id+'"] .wg-fleet-plan-form > .wg-fleet-feedback','устарел');
  assert.equal(await start.isDisabled(),true);
  await refresh.click();await contains(page,'[data-node-id="'+id+'"] .wg-fleet-plan','Можно начать перенос');
  await form.getByLabel('Аварийный перенос без ожидания клиентов',{exact:true}).check();assert.equal(await start.isDisabled(),true);
  await refresh.click();await contains(page,'[data-node-id="'+id+'"] .wg-fleet-plan','Аварийный перенос: без переходного периода');
  assert.equal(plans.at(-1).payload.lost,true);assert.equal(plans.at(-1).payload.deadline_hours,48);
  await layout(page);await form.screenshot({path:path.join(output,'wg-fleet-'+width+'-plan-ready.png')});
  await form.locator('.wg-fleet-plan-actions').evaluate(node=>node.scrollIntoView({block:'center'}));
  await page.screenshot({path:path.join(output,'wg-fleet-'+width+'-plan-actions.png')});
  assert.equal(await page.evaluate(value=>document.documentElement.outerHTML.includes(value)||JSON.stringify({...localStorage,...sessionStorage}).includes(value),planToken),false);
  await start.click();await contains(page,'[data-node-id="'+id+'"] .wg-fleet-plan-form > .wg-fleet-feedback','не подтвердил');
  const retry=form.getByRole('button',{name:'Повторить подтверждение',exact:true});
  assert.equal(await form.getByLabel('Время на переход, часов',{exact:true}).isDisabled(),true);
  await page.clock.runFor(120100);assert.equal(await retry.isEnabled(),true,'A lost ACK can be reconciled after the preview expires');
  await retry.click();await contains(page,'[data-operation-id="move-2"]','Готовятся новые подключения');
  const attempts=writes.filter(row=>row.action==='drain');assert.equal(attempts.length,2);assert.deepEqual(attempts[0],attempts[1]);assert.equal(drainReceipts.size,1);
 }

 try{
  await page.goto(origin+base+'/admin');
  // Real role/navigation helpers deny a crafted destination without servers_read.
  for(const name of ['support','administrator']){
   await role(name);const before=snapshots;
   assert.equal(await page.locator('#management-quick [data-admin-target="wg-fleet-section"]').count(),0);
   await page.evaluate(()=>showManagementSection('wg-fleet-section'));
   assert.equal(await page.locator('#wg-fleet-section').isVisible(),false);assert.equal(snapshots,before);
  }
  await role('owner');await open();await layout(page);
  assert.equal(await page.locator('body').evaluate(element=>getComputedStyle(element).backgroundColor),'rgb(255, 255, 255)');
  const first=page.locator('[data-node-id="server-1"]'),operation=page.locator('[data-operation-id="move-1"]');
  assert.match(await first.locator('.wg-fleet-health').textContent(),/Панель отвечает/);
  assert.match(await first.locator('.wg-fleet-health-detail').textContent(),/Проверка трафика не прошла/);
  assert.match(await first.locator('.wg-fleet-facts').textContent(),/25%/);
  assert.match(await operation.textContent(),/Отключаются прежние подключения/);
  assert.match(await operation.textContent(),/Перенесено: 7 из 7/);
  assert.match(await operation.textContent(),/На прежнем узле ждут отключения: 3/);
  assert.doesNotMatch(await operation.textContent(),/Перенос завершён/);
  await page.screenshot({path:path.join(output,'wg-fleet-'+width+'-overview.png'),fullPage:true});
  await first.getByRole('button',{name:'Проверить панель',exact:true}).click();
  await contains(page,'[data-node-id="server-1"] .wg-fleet-feedback','Работа интернета оценивается отдельно');
  assert.match(await first.locator('.wg-fleet-health-detail').textContent(),/Проверка трафика не прошла/);

  // The operator must see traffic, capacity measurements and recovery reasons
  // independently. A valid 503 cannot be presented as a proved tunnel failure.
  const original=clone(state.nodes[0]);
  Object.assign(state.nodes[0],{traffic_verified:false,traffic_status:'check_unavailable',
   traffic_expires_at:null,failure_domain:'control_service',metrics_status:'available'});
  Object.assign(state.nodes[0].observer,{failure_code:'https_service_unavailable',failure_domain:'control_service',
   traffic_verified:false,traffic_status:'check_unavailable',traffic_expires_at:null,metrics_status:'available',
   recovery:{confirmed:false,reason:'control_service_unavailable',consecutive_failures:0,required_failures:2}});
  await home();await open();
  assert.match(await first.locator('.wg-fleet-health-detail').textContent(),/Контрольный HTTPS-сервис недоступен/);
  assert.doesNotMatch(await first.locator('.wg-fleet-health-detail').textContent(),/Проверка трафика не прошла|Трафик подтверждён/);
  assert.match(await first.locator('.wg-fleet-recovery').textContent(),/Автоматический перенос не подтверждён/);
  assert.match(await first.locator('.wg-fleet-observer-facts').textContent(),/Данные о нагрузке получены/);
  await layout(page);
  await first.screenshot({path:path.join(output,'wg-fleet-'+width+'-control-unavailable.png')});

  Object.assign(state.nodes[0],{traffic_verified:true,traffic_status:'verified',
   traffic_expires_at:1800000170,failure_domain:'metrics',metrics_status:'unavailable',load_score:null});
  Object.assign(state.nodes[0].observer,{failure_code:'metrics_failed',failure_domain:'metrics',
   traffic_verified:true,traffic_status:'verified',traffic_expires_at:1800000170,metrics_status:'unavailable',
   recovery:{confirmed:false,reason:'traffic_verified',consecutive_failures:0,required_failures:2}});
  await home();await open();
  assert.match(await first.locator('.wg-fleet-health-detail').textContent(),/Трафик подтверждён/);
  assert.match(await first.locator('.wg-fleet-observer-facts').textContent(),/Нет данных о нагрузке/);
  assert.doesNotMatch(await first.locator('.wg-fleet-facts').textContent(),/25%/);
  assert.equal(await first.locator('.wg-fleet-readiness').getAttribute('data-ready'),'false');
  await first.screenshot({path:path.join(output,'wg-fleet-'+width+'-metrics-unavailable.png')});
  assert.equal(await first.getByRole('button',{name:'Режим',exact:true}).isEnabled(),true);
  await first.getByRole('button',{name:'Режим',exact:true}).click();
  // isDisabled() follows the enclosing label to its enabled select. Inspect
  // this option itself; other modes must remain available in the same select.
  assert.equal(await first.locator('select option[value="active"]').evaluate(option=>option.disabled),true,'Traffic proof alone cannot enable an unmeasured node');
  const modeForm=first.locator('.wg-fleet-editor form'),stateWritesBefore=writes.filter(row=>row.action==='state').length;
  await modeForm.locator('select').evaluate(select=>{select.value='active';});
  await modeForm.getByRole('button',{name:'Применить режим',exact:true}).click();
  await contains(page,'[data-node-id="server-1"] .wg-fleet-editor .wg-fleet-feedback','Сначала устраните причины');
  assert.equal(writes.filter(row=>row.action==='state').length,stateWritesBefore,'Even a forced selection must not submit activation without admission');
  await home();

  Object.assign(state.nodes[0],{traffic_verified:false,traffic_status:'stale',traffic_expires_at:null,
   probe_status:'stale',metrics_status:'stale'});
  Object.assign(state.nodes[0].observer,{status:'stale',traffic_verified:false,traffic_status:'stale',
   traffic_expires_at:null,metrics_status:'stale',
   recovery:{confirmed:false,reason:'observation_stale',consecutive_failures:0,required_failures:2}});
  await open();
  assert.match(await first.locator('.wg-fleet-health-detail').textContent(),/Проверка трафика устарела/);
  assert.match(await first.locator('.wg-fleet-observer-facts').textContent(),/Данные о нагрузке устарели/);
  assert.match(await first.locator('.wg-fleet-recovery').textContent(),/Автоматический перенос по ним не запускается/);
  await first.screenshot({path:path.join(output,'wg-fleet-'+width+'-evidence-stale.png')});
  state.nodes[0]=original;await home();await open();

  await page.locator('.wg-fleet-add > summary').click();const form=page.locator('.wg-fleet-add form');
  await form.getByLabel('Название сервера',{exact:true}).fill('Варшава');
  await form.getByLabel('Расположение',{exact:true}).fill('Польша');
  await form.getByLabel('IP подключения WireGuard',{exact:true}).fill('8.8.4.4');
  await form.getByLabel('Адрес панели WGDashboard',{exact:true}).fill('https://new-panel.example.invalid');
  await layout(page);await page.screenshot({path:path.join(output,'wg-fleet-'+width+'-create.png'),fullPage:true});
  await form.getByLabel('API-ключ панели',{exact:true}).fill(panelToken);
  await form.getByRole('button',{name:'Добавить сервер',exact:true}).click();
  await contains(page,'.wg-fleet-add .wg-fleet-feedback','не подтвердил');
  assert.equal(await page.locator('#wg-fleet-status').textContent(),'','A timed-out write must not report success');
  await form.getByRole('button',{name:'Добавить сервер',exact:true}).click();
  await contains(page,'#wg-fleet-status','Сервер добавлен выключенным');await count(page,'.wg-fleet-card',3);
  const created=writes.filter(row=>row.action==='create');assert.equal(created.length,2);
  assert.match(created[0].request_id,/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
  assert.equal(created[0].request_id,created[1].request_id);assert.equal(creates.size,1);
  assert.equal(created[1].payload.endpoint_ip,'8.8.4.4');assert.equal(created[1].payload.settings.url,'https://new-panel.example.invalid');
  assert.equal(created[1].payload.settings.token===panelToken,true);
  assert.equal(await page.locator('.wg-fleet-add input[type=password]').inputValue(),'');

  const second=page.locator('[data-node-id="server-2"]');await second.getByRole('button',{name:'Изменить',exact:true}).click();
  const editor=second.locator('form');assert.equal(await editor.getByLabel('Новый API-ключ панели',{exact:true}).inputValue(),'');
  assert.equal(await editor.locator('.wg-fleet-endpoint-version-note').count(),0);
  await editor.getByLabel('Название сервера',{exact:true}).fill('Хельсинки 2');
  await editor.getByLabel('IP подключения WireGuard',{exact:true}).fill('');await layout(page);
  await editor.getByRole('button',{name:'Сохранить параметры',exact:true}).click();
  await contains(page,'[data-node-id="server-2"] h3','Хельсинки 2');
  const update=writes.find(row=>row.action==='update').payload;
  assert.equal('settings' in update,false,'Metadata edits must preserve credentials');
  assert.equal('endpoint_ip' in update,false,'A blank endpoint must retain the saved IP');assert.equal(update.capacity,0);
  assert.deepEqual(Object.keys(update).sort(),['capacity','id','location','name','version']);

  await second.getByRole('button',{name:'Изменить',exact:true}).click();
  await second.getByLabel('Провайдер',{exact:true}).fill(' Provider B ');
  await second.getByLabel('Группа отказа',{exact:true}).fill('');
  await second.getByRole('button',{name:'Сохранить параметры',exact:true}).click();
  await contains(page,'[data-node-id="server-2"] .wg-fleet-topology','Provider B');
  const topologyWrite=writes.filter(row=>row.action==='update').at(-1).payload;
  assert.equal(topologyWrite.provider,'Provider B');assert.equal(topologyWrite.failure_domain,'');assert.equal('settings' in topologyWrite,false);
  const policy=page.locator('.wg-fleet-policy');
  await policy.getByLabel('Разделение основного и резервного узла',{exact:true}).selectOption('different_failure_domain');
  await policy.getByRole('button',{name:'Сохранить распределение',exact:true}).click();
  await contains(page,'#wg-fleet-status','Распределение включено');
  assert.equal(writes.filter(row=>row.action==='policy').at(-1).payload.standby_separation,'different_failure_domain');
  assert.equal(await policy.getByLabel('Разделение основного и резервного узла',{exact:true}).inputValue(),'different_failure_domain');

  await operation.getByRole('button',{name:'Повторить перенос',exact:true}).click();
  await contains(page,'#wg-fleet-status','Отключаются прежние подключения');
  assert.doesNotMatch(await operation.textContent(),/Перенос завершён/);
  await exercisePlan(second);
  assert.match(await page.locator('[data-operation-id="move-2"]').textContent(),/Перенесено: 0 из 3/);
  assert.doesNotMatch(await page.locator('[data-operation-id="move-2"]').textContent(),/Перенос завершён/);

  assert.match(await first.locator('.wg-fleet-readiness').textContent(),/Узел пока не готов/);
  assert.match(await first.locator('.wg-fleet-observer').textContent(),/Не прошла проверка HTTPS/);
  state.nodes[0].state='active';state.nodes[0].readiness={can_activate:true,eligible_for_new:false,activation_blockers:[],allocation_blockers:['policy_disabled'],configuration_scope:'guest'};
  await page.clock.runFor(12050);await contains(page,'[data-node-id="server-1"] .wg-fleet-readiness','Распределение подключений выключено');
  assert.match(await first.locator('.wg-fleet-readiness-title').textContent(),/Проверки пройдены/);
  assert.match(await first.locator('.wg-fleet-readiness').textContent(),/Гостевой пул/);
  assert.doesNotMatch(await first.locator('.wg-fleet-pill').textContent(),/Принимает подключения/);
  failSnapshot=true;await page.clock.runFor(12050);await contains(page,'[data-node-id="server-1"] .wg-fleet-readiness-title','Статус требует обновления');
  assert.equal(await first.locator('.wg-fleet-readiness').getAttribute('data-ready'),'unknown');
  failSnapshot=false;await page.clock.runFor(12050);await contains(page,'[data-node-id="server-1"] .wg-fleet-readiness-title','Проверки пройдены');
  let secret=await enrollment();
  await page.getByRole('button',{name:'Закрыть реквизиты',exact:true}).click();
  assert.equal(await secret.evaluate(input=>input.value),'');await secret.dispose();
  assert.equal(await page.getByLabel('Секрет проверки',{exact:true}).count(),0);
  secret=await enrollment();await first.getByRole('button',{name:'Изменить',exact:true}).click();
  assert.equal(await secret.evaluate(input=>input.value),'');await secret.dispose();
  secret=await enrollment();state.nodes[0].version++;state.nodes[0].observer.probe_id='changed-by-another-owner';state.nodes[0].observer.generation++;
  await page.clock.runFor(12050);
  // Advancing timers starts the poll; wait for its asynchronous response and paint.
  await page.waitForFunction(input=>input.value==='',secret);
  assert.equal(await secret.evaluate(input=>input.value),'');await secret.dispose();
  assert.equal(await page.getByLabel('Секрет проверки',{exact:true}).count(),0);
  await first.getByRole('button',{name:'Отозвать доступ проверки',exact:true}).click();const staleConfirm=first.getByRole('button',{name:'Подтвердить отзыв',exact:true});
  const beforeRevoke=writes.filter(row=>row.action==='probe_revoke').length;
  state.nodes[0].version++;state.nodes[0].observer.probe_id='another-current-observer';state.nodes[0].observer.generation++;
  await page.clock.runFor(12050);
  await contains(page,'[data-node-id="server-1"] .wg-fleet-editor .wg-fleet-feedback','Наблюдатель уже изменился');
  assert.equal(await staleConfirm.isDisabled(),true);
  assert.equal(writes.filter(row=>row.action==='probe_revoke').length,beforeRevoke);
  await first.getByRole('button',{name:'Отмена',exact:true}).click();
  await first.getByRole('button',{name:'Отозвать доступ проверки',exact:true}).click();replaceDuringRevoke=true;
  await first.getByRole('button',{name:'Подтвердить отзыв',exact:true}).click();
  await contains(page,'[data-node-id="server-1"] .wg-fleet-editor .wg-fleet-feedback','не подтвердил');
  await first.getByRole('button',{name:'Подтвердить отзыв',exact:true}).click();
  await contains(page,'[data-node-id="server-1"] > .wg-fleet-feedback','Сейчас подключён другой наблюдатель');
  assert.equal(state.nodes[0].observer.registered,true);assert.equal(state.nodes[0].observer.probe_id,'replacement-after-revoke');
  const revoked=writes.filter(row=>row.action==='probe_revoke');assert.equal(revoked.length,2);assert.equal(revoked[0].request_id,revoked[1].request_id);
  await first.getByRole('button',{name:'Настройка наблюдателя',exact:true}).click();await first.locator('.wg-fleet-setup[open]').waitFor({state:'visible'});
  assert.equal(await page.getByLabel('Секрет проверки',{exact:true}).count(),0);await layout(page);
  await page.screenshot({path:path.join(output,'wg-fleet-'+width+'-observer-setup.png'),fullPage:true});

  const endpointBox=first.locator('.wg-fleet-endpoints');
  assert.match(await endpointBox.locator('[data-endpoint-kind="primary"]').textContent(),/Отдельная проверка семейства внешнего адреса: нет данных/);
  const beforeEndpoint=clone(state.nodes[0]);delete beforeEndpoint.endpoints;const policyBeforeEndpoint=clone(state.policy);
  await endpointBox.getByRole('button',{name:'Добавить IPv6',exact:true}).click();const endpointForm=endpointBox.locator('form');
  assert.equal(await endpointForm.getByLabel('UDP-порт дополнительного адреса',{exact:true}).inputValue(),'','A port must be provided explicitly');
  await endpointForm.getByLabel('Дополнительный IPv6',{exact:true}).fill('8.8.4.4');
  await endpointForm.getByLabel('UDP-порт дополнительного адреса',{exact:true}).fill('51820');
  await endpointForm.getByRole('button',{name:'Сохранить дополнительный адрес',exact:true}).click();
  await contains(page,'[data-node-id="server-1"] .wg-fleet-endpoint-editor .wg-fleet-feedback','другого семейства');
  assert.equal(writes.filter(row=>row.action==='endpoint_update').length,0);
  await endpointForm.getByLabel('Дополнительный IPv6',{exact:true}).fill('2606:4700:4700:0:0:0:0:1111');
  assert.equal(await endpointForm.getByLabel('Использовать после проверки',{exact:true}).isChecked(),true);
  await endpointForm.getByRole('button',{name:'Сохранить дополнительный адрес',exact:true}).click();
  await contains(page,'[data-node-id="server-1"] .wg-fleet-endpoint-editor .wg-fleet-feedback','не подтвердил');
  await page.clock.runFor(12050);await contains(page,'[data-node-id="server-1"] .wg-fleet-endpoint-address','8.8.8.8');
  await endpointForm.getByRole('button',{name:'Сохранить дополнительный адрес',exact:true}).click();
  await contains(page,'#wg-fleet-status','Дополнительный адрес сохранён');
  const endpointAttempts=writes.filter(row=>row.action==='endpoint_update');assert.equal(endpointAttempts.length,2);
  assert.equal(endpointAttempts[0].request_id,endpointAttempts[1].request_id);assert.deepEqual(endpointAttempts[0].payload,endpointAttempts[1].payload);
  assert.equal(endpointAttempts[0].payload.address,'2606:4700:4700::1111');assert.equal(endpointWrites.size,1);
  const afterEndpoint=clone(state.nodes[0]);delete afterEndpoint.endpoints;assert.deepEqual(afterEndpoint,beforeEndpoint,'Occupied node, legacy observer and version must remain unchanged');
  assert.deepEqual(state.policy,policyBeforeEndpoint);
  assert.match(await endpointBox.locator('.wg-fleet-endpoint-health').textContent(),/IPv6 внутри туннеляНет данных/);

  await first.getByRole('button',{name:'Изменить',exact:true}).click();
  assert.match(await first.locator('.wg-fleet-endpoint-version-note').textContent(),/включая провайдера и группу отказа.*заново подключите наблюдателей дополнительных адресов/);
  await first.locator('.wg-fleet-editor form').getByRole('button',{name:'Отмена',exact:true}).click();

  await endpointBox.getByRole('button',{name:'Изменить дополнительный адрес',exact:true}).click();
  await endpointBox.getByLabel('Дополнительный IPv6',{exact:true}).fill('2606:4700:4700::1001');
  let alternate=state.nodes[0].endpoints[1];alternate.version++;alternate.health=endpointHealth(state.nodes[0],alternate);
  await endpointBox.getByRole('button',{name:'Сохранить дополнительный адрес',exact:true}).click();
  await contains(page,'[data-node-id="server-1"] .wg-fleet-endpoint-editor .wg-fleet-feedback','уже изменились');
  assert.equal(alternate.address,'2606:4700:4700::1111','Stale endpoint CAS cannot change its address');
  await endpointBox.getByRole('button',{name:'Отмена',exact:true}).click();await page.clock.runFor(12050);
  await page.waitForFunction(version=>document.querySelector('[data-node-id="server-1"] [data-endpoint-kind="alternate"]')?.dataset.endpointVersion===String(version),alternate.version);

  let endpointSecret=await alternateEnrollment();await layout(page);
  assert.deepEqual(state.nodes[0].observer,beforeEndpoint.observer,'Alternate enrollment cannot replace the legacy observer');
  await endpointBox.locator('.wg-fleet-setup > summary').click();await layout(page);
  await page.screenshot({path:path.join(output,'wg-fleet-'+width+'-endpoint-setup.png'),fullPage:true});
  await endpointBox.getByRole('button',{name:'Закрыть доступ адреса',exact:true}).click();
  assert.equal(await endpointSecret.evaluate(input=>input.value),'');await endpointSecret.dispose();
  endpointSecret=await alternateEnrollment();alternate=state.nodes[0].endpoints[1];alternate.version++;
  alternate.health={...alternate.health,endpoint_version:alternate.version,status:'configuration_changed',outer_verified:false};
  await page.clock.runFor(12050);await page.waitForFunction(input=>input.value==='',endpointSecret);
  assert.equal(await endpointSecret.evaluate(input=>input.value),'');await endpointSecret.dispose();
  await endpointBox.getByRole('button',{name:'Отозвать проверку адреса',exact:true}).click();
  const endpointConfirm=endpointBox.getByRole('button',{name:'Подтвердить отзыв адреса',exact:true}),endpointRevokes=writes.filter(row=>row.action==='endpoint_probe_revoke').length;
  state.nodes[0].version++;alternate.health.server_version=state.nodes[0].version;
  await page.clock.runFor(12050);await contains(page,'[data-node-id="server-1"] .wg-fleet-endpoint-editor .wg-fleet-feedback','уже изменился');
  assert.equal(await endpointConfirm.isDisabled(),true);assert.equal(writes.filter(row=>row.action==='endpoint_probe_revoke').length,endpointRevokes);
  await endpointBox.getByRole('button',{name:'Отмена',exact:true}).click();
  alternate.enabled=false;alternate.version++;alternate.health={...alternate.health,endpoint_version:alternate.version,status:'disabled'};
  await page.clock.runFor(12050);await page.waitForFunction(version=>document.querySelector('[data-node-id="server-1"] [data-endpoint-kind="alternate"]')?.dataset.endpointVersion===String(version),alternate.version);
  assert.equal(await endpointBox.getByRole('button',{name:'Отозвать проверку адреса',exact:true}).isEnabled(),true,'Disabled address must still allow access revocation');
  assert.equal(await endpointBox.getByRole('button',{name:'Настройка проверки адреса',exact:true}).isDisabled(),true);
  const beforeEndpointRevoke=clone(state.nodes[0].observer),versionBeforeEndpointRevoke=state.nodes[0].version;
  await endpointBox.getByRole('button',{name:'Отозвать проверку адреса',exact:true}).click();
  await endpointBox.getByRole('button',{name:'Подтвердить отзыв адреса',exact:true}).click();
  await contains(page,'[data-node-id="server-1"] .wg-fleet-endpoint-feedback','адреса отозван');
  assert.deepEqual(state.nodes[0].observer,beforeEndpointRevoke);assert.equal(state.nodes[0].version,versionBeforeEndpointRevoke);
  assert.equal(alternate.enabled,false);assert.equal(alternate.health.status,'revoked');
  alternate.enabled=true;alternate.version++;
  const measuredAt=await page.evaluate(()=>Math.floor(Date.now()/1000));
  alternate.health={...alternate.health,endpoint_version:alternate.version,probe_id:'after-reenable',generation:alternate.health.generation+1,
   status:'healthy',outer_verified:true,checked_at:measuredAt,received_at:measuredAt+1,expires_at:measuredAt+180,
   inner_ipv4:{healthy:true,status:'healthy',failure_code:null,checked_at:measuredAt,expires_at:measuredAt+180}};
  await page.clock.runFor(12050);await contains(page,'[data-node-id="server-1"] .wg-fleet-endpoint-health','Подтверждён');
  assert.match(await endpointBox.locator('.wg-fleet-endpoint-health').textContent(),/IPv4 внутри туннеляРаботает/);
  assert.match(await endpointBox.locator('.wg-fleet-endpoint-health').textContent(),/IPv6 внутри туннеляНет данных/);
  failSnapshot=true;await page.clock.runFor(12050);await contains(page,'[data-node-id="server-1"] .wg-fleet-endpoint-status','требует обновления');
  assert.deepEqual(await endpointBox.locator('.wg-fleet-endpoint-health dd').allTextContents(),['Требуется обновление','Требуется обновление','Требуется обновление']);
  assert.doesNotMatch(await endpointBox.locator('.wg-fleet-endpoint-health').textContent(),/Подтверждён|Работает/);
  failSnapshot=false;await page.clock.runFor(12050);await contains(page,'[data-node-id="server-1"] .wg-fleet-endpoint-health','Подтверждён');
  await endpointBox.getByRole('button',{name:'Настройка проверки адреса',exact:true}).click();
  await endpointBox.locator('.wg-fleet-setup[open]').waitFor({state:'visible'});
  assert.equal(await endpointBox.getByLabel('Секрет проверки адреса',{exact:true}).count(),0);
  assert.doesNotMatch(await endpointBox.locator('.wg-fleet-setup').textContent(),new RegExp(endpointToken));
  endpointSecret=await alternateEnrollment();await home();assert.equal(await endpointSecret.evaluate(input=>input.value),'');await endpointSecret.dispose();
  await open();
  secret=await enrollment();await home();
  assert.equal(await secret.evaluate(input=>input.value),'');await secret.dispose();
  await count(page,'.wg-fleet-card',0);

  // A prepared Deploy offer contains metadata only; owner types exact target.
  const deployId='00000000-0000-4000-8000-000000000001';
  state.deploy_jobs=[{id:deployId,ip:'8.8.4.4',name:'Новый VPS',location:'Финляндия',capacity:100,
    image:'ghcr.io/wgdashboard/wgdashboard@sha256:'+'a'.repeat(64),
    caddy_image:'docker.io/library/caddy@sha256:'+'b'.repeat(64),fingerprint:'c'.repeat(64),
    decision:'pending',stage:null,version:1,created:1800000000,updated:1800000000}];
  await role('owner');await open();
  const deployCard=page.locator('[data-deploy-job-id="'+deployId+'"]');
  const approve=deployCard.getByRole('button',{name:'Развернуть сервер',exact:true});
  const ipConfirm=deployCard.getByLabel('Подтвердите IP нового VPS',{exact:true});
  assert.equal(await approve.isDisabled(),true);
  await ipConfirm.fill('1.1.1.1');assert.equal(await approve.isDisabled(),true);
  await ipConfirm.fill('8.8.4.4');assert.equal(await approve.isEnabled(),true);
  await deployCard.locator('details summary').click();await layout(page);
  await page.screenshot({path:path.join(output,'wg-fleet-'+width+'-deploy-approval.png'),fullPage:true});
  const beforeDeploy=writes.length;await approve.click();
  await page.waitForFunction(()=>document.querySelector('[data-deploy-job-id]')?.textContent.includes('Подтверждено'));
  assert.equal(writes.length,beforeDeploy+1);assert.equal(writes.at(-1).action,'deploy_approve');
  assert.deepEqual(writes.at(-1).payload,{id:deployId,version:1,confirm_ip:'8.8.4.4'});
  state.deploy_jobs[0].stage='tls_pending';state.deploy_jobs[0].version++;
  await page.clock.runFor(12050);await contains(page,'[data-deploy-job-id="'+deployId+'"]','Ожидается SSL-сертификат');
  assert.equal(await approve.count(),0);
  await home();
  state.deploy_jobs.push({...clone(state.deploy_jobs[0]),id:'00000000-0000-4000-8000-000000000002',ip:'9.9.9.9',decision:'pending',stage:null,version:1});

  await role('administrator',['servers_read']);await open();await layout(page);
  assert.equal(await page.locator('.wg-deploy-job').count(),2);
  assert.equal(await page.locator('.wg-deploy-job input').count(),0);
  assert.equal(await page.locator('.wg-deploy-job button').count(),0);
  const writesBefore=writes.length;
  assert.equal(await page.locator('.wg-fleet-add').count(),0);
  assert.equal(await page.locator('#wg-fleet-section .wg-fleet-actions button').count(),0);
  assert.equal(await page.locator('#wg-fleet-section input[type=password]').count(),0);
  assert.match(await page.locator('#wg-fleet-section').textContent(),/Просмотр серверов/);
  await first.getByRole('button',{name:'План переноса',exact:true}).click();await first.locator('.wg-fleet-plan[data-state=ready]').waitFor();
  assert.equal(await first.getByRole('button',{name:'Начать перенос',exact:true}).count(),0);
  assert.equal(writes.length,writesBefore);await layout(page);
  await first.locator('.wg-fleet-plan-form').screenshot({path:path.join(output,'wg-fleet-'+width+'-plan-readonly.png')});
  await first.getByRole('button',{name:'Закрыть',exact:true}).click();
  await page.screenshot({path:path.join(output,'wg-fleet-'+width+'-readonly.png'),fullPage:true});
  await home();await count(page,'.wg-fleet-card',0);

  await role('owner');await open();secret=await enrollment();await page.locator('#exit').click();
  assert.equal(await secret.evaluate(input=>input.value),'');await secret.dispose();
  await count(page,'.wg-fleet-card',0);assert.equal(await page.locator('#dashboard').isVisible(),false);
  await role('owner');await open();endpointSecret=await alternateEnrollment();await page.locator('#exit').click();
  assert.equal(await endpointSecret.evaluate(input=>input.value),'');await endpointSecret.dispose();
  await count(page,'.wg-fleet-card',0);
  assert.equal(consoleText.some(text=>text.includes(panelToken)||text.includes(probeToken)||text.includes(planToken)||text.includes(endpointToken)),false,'Credentials must not be logged');
  assert.deepEqual(errors,[]);assert.deepEqual(unexpected,[]);
  return {width,checks:['read-only migration preview','capacity blockers','source and option invalidation','preview expiry','same drain UUID and payload after lost ACK','opaque plan never rendered or persisted','admin read-only planning','role-scoped navigation','API versus traffic','separate endpoint IP','metadata preserves credentials',
   'same UUID after timed-out create and enrollment with intervening poll and mixed template identity','readiness versus policy and stale snapshot','observer CAS revoke and safe replay after replacement',
   'alternate occupied-node preservation and stale endpoint CAS','alternate enrollment UUID replay and exact endpoint identity','independent outer/inner family evidence',
   'alternate revoke leaves legacy observer unchanged','nested v2 setup whitelist and endpoint credential cleanup','revoking and preparing are pending','one-time secret close/navigation/logout cleanup','Deploy exact-IP owner approval and read-only administrator','no horizontal overflow']};
 }finally{await context.close();}
}

(async()=>{
 const browser=await chromium.launch({headless:true,args:['--no-sandbox'],executablePath:process.env.BROWSER_EXECUTABLE||undefined});
 try{
  const scenarios=[];for(const width of [390,1100]){scenarios.push(await run(browser,width));scenarios.push(await require('./observer_hosts_browser.cjs').run(browser,width,{root,assetDir:'app/static',theme:'shop',output}));}
  console.log(JSON.stringify({status:'passed',scenarios,scope:'synthetic admin UI; no live API, DNS or VPN traffic'}));
 }finally{await browser.close();}
})().catch(error=>{console.error(error.stack||error.message);process.exitCode=1;});
