'use strict';
// The host control plane is separate from WireGuard health and probe enrollment.
window.pushokObserverHosts = (() => {
  const messages = {
    wg_observer_host_upgrade_required:'Обновите Shop до 2.036 или новее для управления хостами наблюдателей.',
    wg_observer_host_rollout_upgrade_required:'Обновите Shop до 2.037 или новее для проверяемых пакетов заданий.',
    wg_observer_host_plan_invalid:'Shop не подтвердил план. Проверьте задания заново.',
    wg_observer_host_plan_expired:'Срок плана истёк. Проверьте задания заново.',
    wg_observer_host_plan_changed:'Параметры хоста, установок или выпуска изменились. Получите новый план.',
    wg_observer_host_plan_not_ready:'План пока нельзя выполнить. Обновите список и устраните причины.',
    wg_observer_host_release_unavailable:'Каталог выпусков недоступен. Проверка не завершена; задания не созданы.',
    wg_observer_host_release_invalid:'Каталог не подтвердил этот стабильный выпуск. Проверьте его тег.',
    wg_observer_host_release_rate_limited:'Каталог временно ограничил запросы. Повторите проверку позже.',
    wg_observer_host_batch_missing:'Пакет не найден. Обновите список.',
    wg_observer_host_batch_changed:'Пакет уже изменился. Проверьте его актуальный остаток и откройте отмену заново.',
    wg_observer_host_invalid:'Проверьте имя хоста и параметры задания.',
    wg_observer_host_missing:'Хост больше не найден. Обновите список.',
    wg_observer_host_changed:'Доступ или очередь хоста уже изменились. Обновите список и проверьте действие заново.',
    wg_observer_host_inactive:'Доступ агента отозван. Для управления нужен новый доступ.',
    wg_observer_host_stale:'Список установок устарел. Дождитесь свежего отчёта агента.',
    wg_observer_host_busy:'Для установки уже есть задание или очередь заполнена. Дождитесь результата и обновите список.',
    wg_observer_host_binding_changed:'Регистрация наблюдателя изменилась. Проверьте локальную конфигурацию и свежий отчёт агента.',
    wg_observer_host_ownership_conflict:'Этой проверкой управляет другой хост. Сначала явно отзовите прежний доступ агента.',
    wg_observer_host_request_conflict:'Этот номер запроса уже использован с другими параметрами. Обновите список.',
    wg_observer_host_receipt_unavailable:'Этот доступ уже заменён или отозван. Обновите список перед новой выдачей.',
    wg_observer_host_job_missing:'Задание больше не найдено. Обновите список.',
    wg_observer_host_already_delivered:'Задание уже передано агенту. Удалённая отмена больше недоступна.',
    wg_observer_host_poll_rejected:'Shop не подтвердил отчёт агента. Проверьте его локальное состояние.'
  };
  const unknown='Shop не подтвердил результат. Повторите тот же запрос: его номер и параметры сохранены до закрытия раздела.';
  const resultErrors={local_configuration_invalid:'Нужно проверить локальную конфигурацию',installation_changed:'Локальная установка изменилась или отсутствует',assignment_changed:'Регистрация проверки изменилась',release_unavailable:'Релиз недоступен',release_invalid:'Релиз не прошёл проверку',downgrade_refused:'Переход на старую версию отклонён',install_failed:'Установка не завершена',upgrade_failed:'Обновление не завершено',recovery_failed:'Восстановление не завершено',operation_interrupted:'Выполнение прервано; автоматического повтора нет',result_unconfirmed:'Результат выполнения не подтверждён',agent_error:'Агент не подтвердил выполнение'};
  const jobStates={queued:'В очереди',delivered:'Передано агенту',succeeded:'Выполнено',failed:'Не выполнено',interrupted:'Прервано',cancelled:'Отменено до передачи',unconfirmed:'Результат не подтверждён'};
  const installStates={prepared:'Подготовлено локально',installed:'Установлено',recovery_required:'Нужно восстановление',invalid:'Требуется локальная проверка'};
  const bindingStates={current:'Регистрация актуальна',changed:'Регистрация изменилась',revoked:'Регистрация отозвана',missing:'Регистрация не найдена'};
  const actions={install:'Установка',upgrade:'Обновление',recover:'Восстановление'};
  const actionStates={install:'prepared',upgrade:'installed',recover:'recovery_required'};
  const batchStates={active:'Выполняется',paused:'Приостановлен',finished:'Завершён'};
  const batchStops={failed:'Задание завершилось ошибкой',interrupted:'Выполнение задания прервано',unconfirmed:'Результат задания не подтверждён',cancelled:'Оставшиеся задания отменены',host_revoked:'Доступ агента отозван',generation_changed:'Доступ агента заменён'};
  const releasePrefix='https://github.com/mrkoster1988/Shop-VPN-/releases/tag/';
  const id=value=>typeof value==='string'&&/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(value);
  const uuid=value=>typeof value==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value);
  const positive=value=>Number.isSafeInteger(value)&&value>0;
  const release=value=>typeof value==='string'&&/^v(?:0|[1-9][0-9]{0,5})\.[0-9]{3}$/.test(value);
  const fingerprint=value=>typeof value==='string'&&/^[0-9a-f]{64}$/.test(value);
  const safeText=(value,fallback='—')=>typeof value==='string'&&value.length<=160&&!/[\x00-\x1f\x7f]/.test(value)?value:fallback;
  const hostValid=row=>row&&uuid(row.id)&&positive(row.version)&&positive(row.generation)&&['active','revoked'].includes(row.status)&&Array.isArray(row.installations)&&Array.isArray(row.jobs);
  const when=value=>typeof value==='number'&&Number.isFinite(value)&&value>0?new Date(value*1000).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit',timeZone:'Europe/Moscow'})+' мск':'ещё не получен';
  const fresh=value=>typeof value==='number'&&Number.isFinite(value)&&Date.now()/1000-value>=-30&&Date.now()/1000-value<=180;
  function el(tag,text,cls){const node=document.createElement(tag);if(text!==undefined)node.textContent=text;if(cls)node.className=cls;return node;}
  function button(text,click){const node=el('button',text,'oh-button');node.type='button';if(click)node.onclick=click;return node;}
  function field(text,input){const node=el('label',text,'oh-field');input.setAttribute('aria-label',text);node.append(input);return node;}
  function note(text){return el('p',text,'oh-note');}
  function feedback(){const node=el('p','','oh-feedback');node.setAttribute('role','status');node.setAttribute('aria-live','polite');return node;}
  function fact(title,value){const cell=el('div');cell.append(el('dt',title),el('dd',value));return cell;}
  function checkedRelease(value,tag){
    if(tag===null){if(value!==null)throw new Error(messages.wg_observer_host_plan_invalid);return null;}
    if(!release(tag)||!value||value.tag!==tag||typeof value.commit!=='string'||!/^[0-9a-f]{40}$/.test(value.commit)||!positive(value.published_at)||!positive(value.checked_at)||value.url!==releasePrefix+tag)throw new Error(messages.wg_observer_host_plan_invalid);
    return {tag,commit:value.commit,published_at:value.published_at,checked_at:value.checked_at,url:value.url};
  }
  function checkedBatch(value){
    if(!value||!uuid(value.id)||!positive(value.generation)||!positive(value.version)||!Object.hasOwn(batchStates,value.state)||!Object.hasOwn(actions,value.action)||value.commit_pinned!==false||!positive(value.created)||!positive(value.updated)||!(value.stop_job_id===null||uuid(value.stop_job_id))||!(value.stop_reason===null||Object.hasOwn(batchStops,value.stop_reason))||!Array.isArray(value.job_ids)||value.job_ids.length<1||value.job_ids.length>64||!value.job_ids.every(uuid)||new Set(value.job_ids).size!==value.job_ids.length)throw new Error(unknown);
    const counts={};for(const key of Object.keys(jobStates)){if(!Number.isSafeInteger(value.counts?.[key])||value.counts[key]<0)throw new Error(unknown);counts[key]=value.counts[key];}
    if(Object.values(counts).reduce((sum,n)=>sum+n,0)!==value.job_ids.length||(value.action==='recover'?value.release!==null:!release(value.release)))throw new Error(unknown);
    let evidence;try{evidence=checkedRelease(value.release_check,value.release);}catch{throw new Error(unknown);}
    return {id:value.id,generation:value.generation,version:value.version,state:value.state,action:value.action,release:value.release,created:value.created,updated:value.updated,stop_job_id:value.stop_job_id,stop_reason:value.stop_reason,job_ids:[...value.job_ids],counts,release_check:evidence,commit_pinned:false};
  }
  function batches(row){if(!Array.isArray(row?.batches))return [];return row.batches.flatMap(value=>{try{return [checkedBatch(value)];}catch{return [];}});}
  function inputItem(value){
    if(!value||!id(value.installation_id)||!fingerprint(value.fingerprint)||!Object.hasOwn(actions,value.action)||(value.action==='recover'?Object.hasOwn(value,'release'):!release(value.release))||Object.keys(value).some(key=>!['installation_id','fingerprint','action','release'].includes(key)))throw new Error(messages.wg_observer_host_plan_invalid);
    return {installation_id:value.installation_id,fingerprint:value.fingerprint,action:value.action,...(value.action==='recover'?{}:{release:value.release})};
  }
  function checkedPlan(result,payload){
    const value=result?.plan,host=result?.host;
    if(!hostValid(host)||host.id!==payload.id||host.version!==payload.version||!value||value.schema_version!==1||value.host_id!==host.id||value.host_version!==host.version||value.host_generation!==host.generation||value.read_only!==true||value.stop_on_failure!==true||value.can_start!==true||value.commit_pinned!==false||!positive(value.generated_at)||!positive(value.expires_at)||value.expires_at<=value.generated_at||value.expires_at-value.generated_at>180||Date.now()/1000>=value.expires_at||!Array.isArray(value.items)||value.items.length!==payload.items.length||typeof value.plan_token!=='string'||value.plan_token.length>2048||!/^[-_A-Za-z0-9]{32,}={0,2}$/.test(value.plan_token))throw new Error(messages.wg_observer_host_plan_invalid);
    const items=value.items.map(inputItem);if(JSON.stringify(items)!==JSON.stringify(payload.items.map(inputItem)))throw new Error(messages.wg_observer_host_plan_invalid);
    const evidence=checkedRelease(value.release_check,items[0].action==='recover'?null:items[0].release);
    if(evidence&&(evidence.checked_at>value.generated_at||value.generated_at-evidence.checked_at>180))throw new Error(messages.wg_observer_host_plan_invalid);
    return {host,plan:{host_id:host.id,host_version:host.version,host_generation:host.generation,generated_at:value.generated_at,expires_at:value.expires_at,items,release_check:evidence,plan_token:value.plan_token}};
  }
  function releaseEvidence(evidence){
    if(!evidence)return note('Восстановление выполняется по локальному журналу. Проверка каталога выпусков для него не требуется.');
    const box=el('section',undefined,'oh-release-check'),details=el('details'),facts=el('dl',undefined,'oh-facts'),link=el('a','Открыть выпуск в каталоге','oh-release-link');link.href=evidence.url;link.target='_blank';link.rel='noopener noreferrer';
    facts.append(fact('Выпуск',evidence.tag),fact('Опубликован',when(evidence.published_at)),fact('Проверен',when(evidence.checked_at)));
    details.append(el('summary','Сведения о проверке'),facts,el('p',evidence.commit,'oh-release-sha'),note('Это SHA каталога на момент проверки. Выполнение по этому SHA не закреплено: агент повторно разрешает тег перед установкой.'),link);
    box.append(note('Выпуск найден в каталоге. Перед установкой агент проверит его заново.'),details);return box;
  }
  function newerHost(before,after){
    if(!before)return after;
    let chosen=after;
    if(before.version!==after.version)chosen=before.version>after.version?before:after;
    else if((before.last_seen||0)!==(after.last_seen||0))chosen=(before.last_seen||0)>(after.last_seen||0)?before:after;
    // Poll timestamps are seconds. Preserve an already observed delivery/result
    // when an earlier response with the same second arrives after a command ACK.
    const rank=state=>state==='queued'?0:state==='delivered'?1:2;
    const known=new Map([...batches(before),...batches(after)].map(batch=>[batch.id,batch]));for(const batch of batches(before))if(batch.version>(known.get(batch.id)?.version||0))known.set(batch.id,batch);
    return {...chosen,jobs:chosen.jobs.map(job=>{const previous=before.jobs.find(item=>item.id===job.id);return previous&&((previous.updated||0)>(job.updated||0)||rank(previous.state)>rank(job.state))?previous:job;}),batches:batches(chosen).map(batch=>known.get(batch.id))};
  }

  function checkedEnrollment(result,payload,pollUrl){
    const host=result?.host,enrollment=result?.host_enrollment,setup=result?.host_setup,config=setup?.config_template;
    if(!hostValid(host)||host.status!=='active'||(payload.id&&host.id!==payload.id)||!enrollment||enrollment.host_id!==host.id||enrollment.generation!==host.generation||typeof enrollment.token!=='string'||!/^[-_A-Za-z0-9]{32,200}$/.test(enrollment.token))throw new Error(unknown);
    if(setup?.schema_version!==1||setup.poll_url!==pollUrl||config?.schema_version!==1||config.host_id!==host.id||config.generation!==host.generation||config.poll_url!==pollUrl||config.token_file!=='<PRIVATE_HOST_TOKEN_FILE>'||config.state_file!=='<PERSISTENT_HOST_STATE_FILE>'||!Array.isArray(config.installations)||config.installations.length!==0)throw new Error(unknown);
    const url=new URL(pollUrl);if(url.protocol!=='https:'||url.username||url.password||url.search||url.hash||!url.pathname.endsWith('/api/admin/wg-fleet/observer-hosts/poll'))throw new Error(unknown);
    // Build a new allowlisted document. Raw instructions and extra response fields never enter the page.
    return {host,token:enrollment.token,config:{schema_version:1,host_id:host.id,generation:host.generation,poll_url:pollUrl,token_file:'<PRIVATE_HOST_TOKEN_FILE>',state_file:'<PERSISTENT_HOST_STATE_FILE>',installations:[]}};
  }

  function mount({api,canManage,alive,pollUrl,theme='mini'}){
    let disposed=false,supported=false,rolloutsSupported=false,snapshotHealthy=true,timer=null,secret=null,newEditor=null;
    const hosts=new Map(),cards=new Map(),accepted=new Map();
    const box=el('details',undefined,'observer-hosts');box.dataset.theme=theme;
    const summary=el('summary'),title=el('span','Хосты наблюдателей'),total=el('span','', 'oh-count');summary.append(title,total);
    const content=el('div',undefined,'oh-content'),availability=feedback(),toolbar=el('div',undefined,'oh-actions'),newSlot=el('div',undefined,'oh-editor'),list=el('div',undefined,'oh-hosts'),empty=note('Хостов пока нет. Сначала подготовьте агент на отдельной машине и добавьте его доступ здесь.');
    const add=button('Добавить хост',()=>enrollForm(null,newSlot));toolbar.append(add);
    content.append(note('Агент управляет только заранее подготовленными локальными установками наблюдателей. Его связь с Shop и результаты заданий не подтверждают работу трафика WireGuard.'),availability,toolbar,newSlot,list,empty);box.append(summary,content);
    const active=()=>!disposed&&alive()&&box.isConnected;
    const writable=()=>active()&&supported&&canManage;
    const reviewable=()=>active()&&supported&&rolloutsSupported;
    const current=host=>hosts.get(host.id);
    function clearSecret(){if(!secret)return;secret.input.value='';secret.template.textContent='';secret.panel.remove();secret=null;}
    function acceptHost(row){if(!hostValid(row))throw new Error(unknown);const chosen=newerHost(hosts.get(row.id),row);hosts.set(row.id,chosen);accepted.set(row.id,chosen);paintHosts();}
    function eligible(row,installation){return snapshotHealthy&&row.status==='active'&&row.online===true&&fresh(row.last_seen)&&id(installation.id)&&fingerprint(installation.fingerprint)&&fresh(installation.reported_at)&&installation.binding_status==='current'&&['prepared','installed','recovery_required'].includes(installation.status)&&!row.jobs.some(job=>job.installation_id===installation.id&&['queued','delivered'].includes(job.state));}
    const actionEligible=(row,installation,action)=>eligible(row,installation)&&installation.status===actionStates[action];
    function unavailable(row,installation){
      if(!snapshotHealthy)return 'Состояние требует обновления';
      if(row.status!=='active')return 'Доступ агента отозван';
      if(row.online!==true||!fresh(row.last_seen))return 'Нет свежей связи с агентом';
      if(!fresh(installation.reported_at))return 'Список установок устарел';
      if(installation.binding_status!=='current')return bindingStates[installation.binding_status]||'Регистрация не подтверждена';
      if(installation.status==='invalid')return resultErrors[installation.error_code]||installStates.invalid;
      if(row.jobs.some(job=>job.installation_id===installation.id&&['queued','delivered'].includes(job.state)))return 'Для установки уже есть задание';
      return 'Готово к выбранному заданию';
    }

    // A form owns one exact request until Shop confirms or explicitly rejects it.
    // Polling may update host versions without changing an uncertain request.
    function editor(slot,titleText,submitText){
      clearSecret();
      const form=el('form',undefined,'oh-form'),heading=el('h4',titleText),body=el('div',undefined,'oh-form-body'),controls=el('div',undefined,'oh-actions'),status=feedback(),submit=button(submitText),cancel=button('Закрыть');submit.type='submit';controls.append(submit,cancel);form.append(heading,body,controls,status);slot.replaceChildren(form);
      let pending=null,busy=false,dead=false,onClose=()=>{};
      const valid=()=>!dead&&active()&&form.isConnected;
      const state={form,body,submit,cancel,status,valid,permitted:()=>true,rejected:()=>{},get pending(){return pending!==null;},get busy(){return busy;},onClose:fn=>{onClose=fn;},dispose(){dead=true;pending=null;form.querySelectorAll('input[type=password]').forEach(input=>{input.value='';});},check:()=>{},refresh:()=>{}};
      cancel.onclick=()=>{if(busy||pending)return;state.dispose();slot.replaceChildren();onClose();};
      function freeze(on){body.querySelectorAll('input,select,button').forEach(node=>{node.disabled=on;});cancel.disabled=on;}
      state.send=async(action,payload,validate,done)=>{
        if(!valid()||!writable()||!state.permitted()||busy)return;
        if(!pending)pending={action,request_id:crypto.randomUUID(),payload:JSON.parse(JSON.stringify(payload))};
        busy=true;freeze(true);submit.disabled=true;status.textContent='Ожидаем подтверждения Shop…';
        try{
          const result=await api(pending.action,{request_id:pending.request_id,payload:JSON.parse(JSON.stringify(pending.payload))});
          if(!valid())return;
          const checked=validate(result,pending.payload);
          pending=null;busy=false;freeze(false);status.textContent='';done(checked);
        }catch(error){
          if(!valid())return;
          const code=Object.keys(messages).find(key=>key===error?.message||messages[key]===error?.message),known=messages[code];
          if(known){pending=null;freeze(false);status.textContent=known;submit.textContent=submitText;state.rejected(code);}
          else {status.textContent=unknown;submit.textContent='Повторить тот же запрос';}
        }finally{busy=false;if(valid()){submit.disabled=!writable()||!state.permitted();if(!pending)state.check();}}
      };
      form.onsubmit=event=>event.preventDefault();return state;
    }

    function reveal(value,slot,onClose){
      clearSecret();
      if(!writable()||!box.open){value.token='';slot.replaceChildren(note('Доступ выдан, но раздел уже закрыт. Для получения нового токена замените доступ агента.'));onClose();return;}
      const panel=el('section',undefined,'oh-secret'),input=el('input'),template=el('pre'),status=feedback(),actionsBox=el('div',undefined,'oh-actions');input.type='password';input.readOnly=true;input.autocomplete='off';input.spellcheck=false;input.value=value.token;value.token='';
      template.textContent=JSON.stringify(value.config,null,2);template.tabIndex=0;
      const close=button('Закрыть доступ',()=>{clearSecret();slot.replaceChildren();onClose();});
      const copy=button('Скопировать токен',async()=>{if(!active()||secret?.input!==input)return;try{await navigator.clipboard.writeText(input.value);if(active())status.textContent='Токен скопирован. Сохраните его в приватный файл агента.';}catch{if(active())status.textContent='Не удалось скопировать токен. Выделите значение в поле.';}});
      const copyConfig=button('Скопировать шаблон',async()=>{if(!active()||secret?.input!==input)return;try{await navigator.clipboard.writeText(template.textContent);if(active())status.textContent='Шаблон скопирован. Заполните локальные пути и список установок на хосте.';}catch{if(active())status.textContent='Не удалось скопировать шаблон.';}});
      actionsBox.append(copy,copyConfig,close);panel.append(el('h4','Доступ агента: '+safeText(value.host.name)),note('Сохраните токен сейчас в отдельный приватный файл на хосте. При закрытии, выходе из раздела или замене доступа поле очищается.'),field('Токен агента',input),note('Шаблон не содержит токена. Локальные пути и установки заполняются на хосте; сеть и проверки должны быть подготовлены заранее.'),template,note('После выдачи нового доступа используйте новую привязку состояния агента. Сохраните прежние журналы и результаты; не сбрасывайте последовательность запросов вручную.'),actionsBox,status);slot.replaceChildren(panel);
      secret={host_id:value.host.id,generation:value.host.generation,input,template,panel};
    }

    function enrollForm(row,slot,card){
      if(!writable()||(card?.editor?.pending)||(slot===newSlot&&newEditor?.pending))return;
      card?.editor?.dispose();if(slot===newSlot)newEditor?.dispose();
      const original=row?{id:row.id,version:row.version,generation:row.generation}:null;
      const e=editor(slot,row?'Заменить доступ агента':'Добавить хост наблюдателей',row?'Заменить доступ':'Выдать доступ'),name=el('input');name.type='text';name.maxLength=80;name.required=true;name.value=row?.name||'';
      e.body.append(field('Имя хоста',name),note(row?'Прежний доступ агента перестанет работать. Задания в очереди будут отменены, а результат уже переданного задания останется неподтверждённым. Установленные проверки продолжают работать.':'На хосте нужен локально подготовленный агент. Shop не подключается по SSH и не получает конфигурации WireGuard.'));
      if(card){card.editor=e;e.onClose(()=>{card.editor=null;card.paint(current(row));});}else{newEditor=e;add.disabled=true;e.onClose(()=>{newEditor=null;paintHosts();});}
      e.check=()=>{if(!e.pending&&!e.busy){const changed=original&&(!current(original)||current(original).version!==original.version);e.submit.disabled=!writable()||!!changed;if(changed)e.status.textContent=messages.wg_observer_host_changed;}};
      e.form.onsubmit=event=>{event.preventDefault();e.check();if(e.submit.disabled)return;const payload={name:name.value.trim(),...(original?{id:original.id,version:original.version}:{})};if(!e.pending&&(!payload.name||/[\x00-\x1f\x7f]/.test(payload.name))){e.status.textContent=messages.wg_observer_host_invalid;return;}
        void e.send('observer_host_enroll',payload,(result,sent)=>{const checked=checkedEnrollment(result,sent,pollUrl);if(original&&checked.host.generation!==original.generation+1)throw new Error(unknown);return checked;},value=>{e.dispose();if(card)card.editor=null;else newEditor=null;acceptHost(value.host);reveal(value,slot,()=>{if(card)card.paint(current(row));});});};
      e.check();card?.paint(row);
    }

    function confirmForm(card,kind,job){
      if(!writable()||card.editor?.pending)return;card.editor?.dispose();
      const row=card.row,originalVersion=row.version,isRevoke=kind==='revoke';
      const e=editor(card.slot,isRevoke?'Отозвать доступ агента':'Отменить задание до передачи',isRevoke?'Отозвать доступ':'Отменить задание');card.editor=e;
      e.body.append(note(isRevoke?'Shop перестанет принимать команды от этого агента. Ожидающие задания отменяются; результат уже переданного задания остаётся неподтверждённым. Это не отзывает регистрации наблюдателей и не останавливает установленные проверки.':'Отмена возможна, пока задание находится в очереди. После передачи агенту удалённая отмена недоступна.'));
      e.onClose(()=>{card.editor=null;card.paint(card.row);});
      e.check=()=>{if(!e.pending&&!e.busy){const changed=card.row.version!==originalVersion||(!isRevoke&&card.row.jobs.find(item=>item.id===job.id)?.state!=='queued');e.submit.disabled=!writable()||changed;if(changed)e.status.textContent=isRevoke?messages.wg_observer_host_changed:messages.wg_observer_host_already_delivered;}};
      e.form.onsubmit=event=>{event.preventDefault();e.check();if(e.submit.disabled)return;const payload={id:row.id,version:originalVersion,...(isRevoke?{}:{job_id:job.id})};void e.send('observer_host_'+kind,payload,result=>{if(!hostValid(result?.host)||result.host.id!==row.id)throw new Error(unknown);const accessChanged=isRevoke&&result.host.status==='active'&&result.host.generation>row.generation&&result.host.version>originalVersion;if(isRevoke?(result.host.status!=='revoked'&&!accessChanged):(result.job?.id!==job.id||result.job.state!=='cancelled'))throw new Error(unknown);return {...result,accessChanged};},result=>{e.dispose();card.editor=null;card.slot.replaceChildren();acceptHost(result.host);card.status.textContent=result.accessChanged?'Состояние доступа уже изменилось. Показаны актуальные данные. Прежний запрос повторно не отзывает новый доступ.':isRevoke?'Доступ агента отозван. Состояние работающих проверок учитывается отдельно.':'Задание отменено до передачи агенту.';});};e.check();card.paint(row);
    }

    function queueForm(card,selectedId){
      if(!reviewable()||card.editor?.pending)return;card.editor?.dispose();
      const e=editor(card.slot,'Задания для хоста','Поставить в очередь');card.editor=e;
      const select=el('select'),tag=el('input'),checks=el('div',undefined,'oh-selection'),selectionStatus=note(''),review=el('section',undefined,'oh-review'),preview=button('Проверить выбранные задания'),choose=button('Выбрать доступные (до 64)'),fields=el('div',undefined,'oh-fields'),checkInputs=new Map();
      for(const [value,text] of Object.entries(actions)){const option=el('option',text);option.value=value;select.append(option);}const chosen=card.row.installations.find(item=>item.id===selectedId)||card.row.installations.find(item=>eligible(card.row,item));select.value=chosen?.status==='installed'?'upgrade':chosen?.status==='recovery_required'?'recover':'install';
      tag.type='text';tag.placeholder='v2.036';tag.maxLength=40;tag.autocomplete='off';const releaseField=field('Стабильный релиз Shop',tag);fields.append(field('Действие',select),releaseField);
      for(const item of card.row.installations){if(!id(item.id))continue;const input=el('input');input.type='checkbox';input.value=item.id;input.checked=item.id===selectedId;const label=el('label',undefined,'oh-choice'),text=el('span',safeText(item.name,item.id)),why=el('small');label.append(input,text,why);checks.append(label);checkInputs.set(item.id,{input,why});}
      e.body.append(note('Один пакет содержит одно действие для выбранных установок этого хоста. Сначала Shop проверит параметры и доступность выпуска. Проверка плана не создаёт задания.'),fields,choose,checks,selectionStatus,preview,review);
      if(!canManage)e.body.append(note('Вы можете проверить план. Запустить пакет может разработчик.'));e.submit.hidden=!canManage;e.permitted=()=>rolloutsSupported;
      let reviewed=null,loading=false,epoch=0,expiryTimer=null;
      const dispose=e.dispose;e.dispose=()=>{epoch++;clearTimeout(expiryTimer);if(reviewed)reviewed.plan_token='';reviewed=null;dispose();};
      const selected=()=>[...checkInputs].filter(([,value])=>value.input.checked).map(([key])=>card.row.installations.find(item=>item.id===key)).filter(Boolean);
      const inputs=()=>selected().map(item=>({installation_id:item.id,fingerprint:item.fingerprint,action:select.value,...(select.value==='recover'?{}:{release:tag.value.trim()})}));
      function reviewCurrent(){return reviewable()&&reviewed&&Date.now()/1000<reviewed.expires_at&&card.row.version===reviewed.host_version&&card.row.generation===reviewed.host_generation&&JSON.stringify(inputs())===JSON.stringify(reviewed.items)&&reviewed.items.every(item=>{const now=card.row.installations.find(row=>row.id===item.installation_id);return now&&now.fingerprint===item.fingerprint&&actionEligible(card.row,now,item.action);});}
      function invalidate(message=''){clearTimeout(expiryTimer);expiryTimer=null;if(reviewed)reviewed.plan_token='';reviewed=null;review.replaceChildren();e.submit.disabled=true;if(message)e.status.textContent=message;}
      e.collapse=()=>{if(!e.pending){epoch++;invalidate();}};
      e.rejected=code=>{if(code?.startsWith('wg_observer_host_plan_'))invalidate();};
      e.refresh=()=>{
        if(e.pending||e.busy){e.submit.disabled=e.busy||!writable()||!rolloutsSupported;return;}
        if(loading){e.submit.disabled=true;return;}
        for(const [key,value] of checkInputs){const item=card.row.installations.find(row=>row.id===key);value.input.disabled=!item||!actionEligible(card.row,item,select.value);value.why.textContent=item?(eligible(card.row,item)&&item.status!==actionStates[select.value]?'Для этого действия нужно состояние «'+installStates[actionStates[select.value]]+'».':unavailable(card.row,item)):'Установка отсутствует в свежем списке';}
        if(reviewed&&!reviewCurrent())invalidate(Date.now()/1000>=reviewed.expires_at?'Срок плана истёк. Проверьте задания заново.':'Состав, версия хоста или свежесть данных изменились. Проверьте задания заново.');
        const count=selected().length;selectionStatus.textContent='Выбрано: '+count+' из 64 за один пакет.';choose.disabled=!reviewable();preview.disabled=!reviewable()||count<1||count>64||selected().some(item=>!actionEligible(card.row,item,select.value));releaseField.hidden=select.value==='recover';tag.required=select.value!=='recover';e.submit.disabled=!writable()||!reviewCurrent();
      };
      e.check=e.refresh;e.onClose(()=>{card.editor=null;card.paint(card.row);});
      checks.onchange=()=>{invalidate();e.refresh();};select.onchange=()=>{for(const [key,{input}] of checkInputs){const item=card.row.installations.find(row=>row.id===key);if(!item||!actionEligible(card.row,item,select.value))input.checked=false;}invalidate();e.refresh();};tag.oninput=()=>{invalidate();e.refresh();};
      choose.onclick=()=>{let count=0;for(const {input} of checkInputs.values()){input.checked=!input.disabled&&count++<64;}invalidate();e.refresh();};
      preview.onclick=async()=>{
        if(!reviewable()||e.pending||e.busy||loading)return;const items=selected();
        if(!items.length||items.length>64||items.some(item=>!actionEligible(card.row,item,select.value))){invalidate('Выберите от 1 до 64 актуальных установок, подходящих для этого действия и не ожидающих других заданий.');return;}
        if(select.value!=='recover'&&!release(tag.value.trim())){invalidate('Укажите стабильный тег Shop, например v2.036.');return;}
        invalidate();const request=++epoch,payload={id:card.row.id,version:card.row.version,items:inputs()};loading=true;e.body.querySelectorAll('input,select,button').forEach(input=>{input.disabled=true;});e.status.textContent='Shop проверяет план'+(select.value==='recover'?'…':' и каталог выпусков…');
        try{
          const response=await api('observer_host_plan',{payload});if(!e.valid()||request!==epoch||!reviewable()||!box.open)return;
          const checked=checkedPlan(response,payload);acceptHost(checked.host);reviewed=checked.plan;
          if(!reviewCurrent()){invalidate('Параметры изменились во время проверки. Получите новый план.');return;}
          const ul=el('ul');for(const item of reviewed.items){const local=card.row.installations.find(row=>row.id===item.installation_id);ul.append(el('li',safeText(local?.name,item.installation_id)+' · '+actions[item.action]+(item.action==='recover'?'':' → '+item.release)));}
          review.replaceChildren(el('h4','План проверен · заданий: '+reviewed.items.length),ul,releaseEvidence(reviewed.release_check),note('Первый сбой остановит выдачу оставшихся заданий этого пакета. Уже переданное задание ожидает результата. Другие пакеты и отдельное восстановление не приостанавливаются.'),note('Действует до '+when(reviewed.expires_at)+'. Задания появятся только после подтверждения разработчиком.'));e.status.textContent='';
          expiryTimer=setTimeout(()=>{if(!e.pending&&e.valid())e.refresh();},Math.max(1,reviewed.expires_at*1000-Date.now()+1));
        }catch(error){if(e.valid()&&request===epoch)invalidate(messages[error?.message]||Object.values(messages).find(text=>text===error?.message)||'Не удалось проверить план. Повторите проверку.');}
        finally{loading=false;if(e.valid()){select.disabled=false;tag.disabled=false;e.refresh();}}
      };
      e.form.onsubmit=event=>{
        event.preventDefault();if(!e.pending){e.refresh();if(e.submit.disabled||!reviewed)return;}
        const payload={id:card.row.id,version:reviewed?.host_version,items:reviewed?.items,plan_token:reviewed?.plan_token};
        if(!e.pending&&new TextEncoder().encode(JSON.stringify({request_id:'00000000-0000-0000-0000-000000000000',payload})).length>16384){e.status.textContent='Размер запроса превышает лимит Shop. Выберите меньше установок.';return;}
        void e.send('observer_host_jobs',payload,result=>{
          if(!hostValid(result?.host)||result.host.id!==card.row.id||!Array.isArray(result.jobs)||result.jobs.length!==reviewed.items.length||new Set(result.jobs.map(job=>job.installation_id)).size!==reviewed.items.length||new Set(result.jobs.map(job=>job.id)).size!==reviewed.items.length||result.jobs.some(job=>!uuid(job.id)||!Object.hasOwn(jobStates,job.state)||!reviewed.items.some(item=>item.installation_id===job.installation_id&&item.action===job.action&&(item.release||null)===(job.release||null))))throw new Error(unknown);
          const batch=checkedBatch(result.batch);if(batch.generation!==reviewed.host_generation||batch.action!==reviewed.items[0].action||batch.release!==(reviewed.items[0].release||null)||batch.job_ids.length!==result.jobs.length||batch.job_ids.some((key,index)=>key!==result.jobs[index].id))throw new Error(unknown);return {...result,batch};
        },result=>{e.dispose();card.editor=null;card.slot.replaceChildren();acceptHost(result.host);card.batchHistory.open=true;card.status.textContent='Задания приняты в пакет: '+result.jobs.length+'. Показаны актуальные счётчики пакета и результаты отдельных заданий.';});
      };e.refresh();card.paint(card.row);
    }

    function cancelBatchForm(card,batch){
      if(!writable()||!rolloutsSupported||card.editor?.pending)return;card.editor?.dispose();
      const original={id:card.row.id,version:card.row.version,generation:card.row.generation,batch_id:batch.id,batch_version:batch.version};
      const e=editor(card.slot,'Отменить оставшиеся задания пакета','Отменить остаток пакета');card.editor=e;e.permitted=()=>rolloutsSupported;let rejected=false;
      e.body.append(note('Будут отменены только задания, ещё не переданные агенту: '+batch.counts.queued+'. Уже переданные задания остаются в ожидании результата. Прежняя причина остановки пакета сохраняется.'),note('Продолжения этого пакета нет. Для новой попытки получите свежий план и создайте отдельный пакет.'));
      e.check=()=>{if(e.pending){e.submit.disabled=e.busy||!writable()||!rolloutsSupported;return;}const currentBatch=batches(card.row).find(row=>row.id===batch.id);const changed=rejected||card.row.version!==original.version||card.row.generation!==original.generation||!currentBatch||currentBatch.version!==original.batch_version||currentBatch.counts.queued<1;e.submit.disabled=!writable()||!rolloutsSupported||changed;if(changed)e.status.textContent=messages.wg_observer_host_batch_changed;};
      e.rejected=code=>{if(['wg_observer_host_batch_changed','wg_observer_host_changed'].includes(code))rejected=true;};e.onClose(()=>{card.editor=null;card.paint(card.row);});
      e.form.onsubmit=event=>{event.preventDefault();e.check();if(e.submit.disabled)return;const payload={id:original.id,version:original.version,batch_id:original.batch_id,batch_version:original.batch_version};void e.send('observer_host_batch_cancel',payload,result=>{if(!hostValid(result?.host)||result.host.id!==original.id)throw new Error(unknown);const currentBatch=checkedBatch(result.batch);if(currentBatch.id!==original.batch_id||currentBatch.generation!==batch.generation||currentBatch.version<original.batch_version||currentBatch.counts.queued!==0)throw new Error(unknown);return {...result,batch:currentBatch};},result=>{e.dispose();card.editor=null;card.slot.replaceChildren();acceptHost(result.host);card.batchHistory.open=true;card.status.textContent='Оставшиеся задания пакета отменены. Состояние уже переданных заданий показано отдельно.';});};e.check();card.paint(card.row);
    }

    function renderBatches(target,row,card){
      target.replaceChildren();const rows=batches(row);
      if(!rolloutsSupported){target.append(note('Планы и пакеты с остановкой при ошибке требуют Shop 2.037 или новее. Прямое создание заданий из этого интерфейса отключено.'));return;}
      if(!rows.length){target.append(note('Проверяемых пакетов пока нет. Прежние отдельные задания остаются в очереди и истории ниже.'));return;}
      for(const batch of rows){
        const tile=el('section',undefined,'oh-batch');tile.dataset.batchId=batch.id;tile.dataset.state=batch.state;
        const header=el('div',undefined,'oh-heading');header.append(el('h4',actions[batch.action]+(batch.release?' · '+batch.release:'')),el('span',batchStates[batch.state],'oh-badge'));
        const counts=el('dl',undefined,'oh-batch-counts');for(const key of Object.keys(jobStates))counts.append(fact(jobStates[key],String(batch.counts[key])));
        tile.append(header,note('Пакет '+batch.id+' · обновлён '+when(batch.updated)),counts);
        if(batch.stop_reason)tile.append(el('p',batchStops[batch.stop_reason],'oh-batch-stop'));
        if(batch.state==='paused')tile.append(note('Выдача оставшихся заданий этого пакета остановлена. Отмените остаток и получите новый план. Отдельное восстановление проблемной установки доступно после свежего локального отчёта.'));
        if(batch.counts.delivered)tile.append(note('Переданные задания ожидают результата. Удалённая отмена их выполнения недоступна.'));
        tile.append(releaseEvidence(batch.release_check));
        const details=el('details',undefined,'oh-batch-jobs');details.append(el('summary','Задания пакета · '+batch.job_ids.length));const items=el('ul');let missing=0;
        for(const jobId of batch.job_ids){const job=row.jobs.find(value=>value.id===jobId);if(!job){missing++;continue;}const local=row.installations.find(value=>value.id===job.installation_id);items.append(el('li',safeText(local?.name,job.installation_id)+' · '+(jobStates[job.state]||'Состояние неизвестно')));}details.append(items);if(missing)details.append(note('В текущий список последних заданий не входят: '+missing+'. Счётчики пакета выше включают все его задания.'));tile.append(details);
        if(canManage&&batch.generation===row.generation&&row.status==='active'&&batch.counts.queued>0){const cancel=button('Отменить остаток пакета',()=>cancelBatchForm(card,batch));cancel.disabled=!writable()||!!card.editor;tile.append(cancel);}
        const stopJob=row.jobs.find(job=>job.id===batch.stop_job_id),failed=stopJob&&row.installations.find(item=>item.id===stopJob.installation_id);
        if(batch.state==='paused'&&failed&&actionEligible(row,failed,'recover')){const recover=button('План восстановления',()=>queueForm(card,failed.id));recover.disabled=!reviewable()||!!card.editor;tile.append(recover);}
        target.append(tile);
      }
    }

    function hostCard(row){
      const card={row,editor:null,tile:el('article',undefined,'oh-card'),slot:el('div',undefined,'oh-editor'),status:feedback()};card.tile.dataset.hostId=row.id;
      const heading=el('header',undefined,'oh-heading'),name=el('h3'),state=el('span',undefined,'oh-badge'),facts=el('dl',undefined,'oh-facts'),buttons=el('div',undefined,'oh-actions');heading.append(name,state);
      const rotate=button('Заменить доступ',()=>enrollForm(card.row,card.slot,card)),revoke=button('Отозвать доступ',()=>confirmForm(card,'revoke')),queue=button('Создать задания',()=>queueForm(card));buttons.append(queue,rotate,revoke);
      const inventory=el('details',undefined,'oh-inventory'),inventoryTitle=el('summary'),installations=el('div',undefined,'oh-installations');inventory.append(inventoryTitle,installations);
      const history=el('details',undefined,'oh-history'),historyTitle=el('summary'),jobs=el('div',undefined,'oh-jobs');history.append(historyTitle,jobs);card.history=history;
      const batchHistory=el('details',undefined,'oh-batches'),batchTitle=el('summary'),batchList=el('div',undefined,'oh-batch-list');batchHistory.append(batchTitle,batchList);card.batchHistory=batchHistory;
      card.tile.append(heading,facts,buttons,card.slot,card.status,inventory,batchHistory,history);
      let rendered='';
      card.paint=next=>{
        if(!next)return;card.row=next;name.textContent=safeText(next.name,'Хост наблюдателей');
        const online=snapshotHealthy&&next.status==='active'&&next.online===true&&fresh(next.last_seen);state.textContent=next.status==='revoked'?'Доступ отозван':online?'Агент на связи':'Нет свежей связи';state.dataset.state=online?'online':'unknown';
        facts.replaceChildren(fact('Последний отчёт агента',when(next.last_seen)),fact('Локальных установок',String(next.installations.length)),fact('Ожидают результата',String(next.jobs.filter(job=>['queued','delivered'].includes(job.state)).length)));
        buttons.hidden=!supported;rotate.hidden=revoke.hidden=!canManage;for(const control of [rotate,revoke])control.disabled=!writable()||!!card.editor;
        revoke.disabled||=next.status!=='active';queue.textContent=canManage?'Создать задания':'Проверить план';queue.disabled=!reviewable()||!!card.editor||!next.installations.some(item=>eligible(next,item));
        const signature=JSON.stringify([next.installations,next.jobs,batches(next),next.version,next.status,online,snapshotHealthy,supported,rolloutsSupported,!!card.editor,next.installations.map(item=>fresh(item.reported_at))]);
        if(signature===rendered){card.editor?.check();return;}rendered=signature;
        inventoryTitle.textContent='Локальные установки · '+next.installations.length;installations.replaceChildren();
        if(!next.installations.length)installations.append(note('Агент ещё не сообщил о локальных установках. Заполните его локальный список и дождитесь отчёта.'));
        for(const item of next.installations){
          const tile=el('section',undefined,'oh-installation');tile.dataset.installationId=safeText(item.id,'');const title=el('h4',safeText(item.name,item.id)),meta=el('p',(item.kind==='endpoint'?'Дополнительный адрес':'Основная проверка')+' · '+(installStates[item.status]||'Состояние неизвестно'),'oh-installation-meta');
          const details=el('dl',undefined,'oh-installation-facts');details.append(fact('Релиз',release(item.release)?item.release:'не указан'),fact('Таймер',item.timer_enabled===true?(item.timer_active===true?'Включён и активен':'Включён; не активен'):item.timer_enabled===false?'Выключен':'нет данных'),fact('Отчёт об установке',when(item.reported_at)),fact('Локальный ID',id(item.id)?item.id:'не указан'));
          tile.append(title,meta,details,note(unavailable(next,item)));if(resultErrors[item.error_code])tile.append(note(resultErrors[item.error_code]));
          const single=button(canManage?'Задание для установки':'План для установки',()=>queueForm(card,item.id));single.disabled=!reviewable()||!!card.editor||!eligible(next,item);tile.append(single);installations.append(tile);
        }
        const managed=batches(next),paused=managed.filter(batch=>batch.state==='paused').length;batchTitle.textContent=rolloutsSupported?'Пакеты заданий · '+managed.length+(paused?' · приостановлено '+paused:''):'Пакеты заданий · требуется Shop 2.037';batchHistory.dataset.paused=String(paused>0);renderBatches(batchList,next,card);
        historyTitle.textContent='Очередь и история · '+next.jobs.length;jobs.replaceChildren();
        if(!next.jobs.length)jobs.append(note('Заданий пока нет.'));
        for(const job of next.jobs){const item=next.installations.find(item=>item.id===job.installation_id),tile=el('section',undefined,'oh-job');tile.dataset.jobId=safeText(job.id,'');tile.dataset.state=Object.hasOwn(jobStates,job.state)?job.state:'unknown';tile.append(el('h4',safeText(item?.name,job.installation_id)+' · '+(actions[job.action]||'Задание')),el('p',(jobStates[job.state]||'Результат неизвестен')+(release(job.release)?' · '+job.release:''),'oh-job-state'),note('Обновлено: '+when(job.updated)));
          if(resultErrors[job.error_code])tile.append(note(resultErrors[job.error_code]));
          if(job.state==='unconfirmed')tile.append(note('Нет подтверждённого результата. Задание не считается отменённым или успешным. Автоматического повторного выполнения нет.'));
          if(job.state==='interrupted')tile.append(note('Агент прервался без сохранённого результата. Повторное выполнение автоматически не запускается; проверьте локальный журнал и при необходимости выберите восстановление.'));
          if(canManage&&job.state==='queued'){const cancel=button('Отменить задание',()=>confirmForm(card,'cancel',job));cancel.disabled=!writable()||!!card.editor;tile.append(cancel);}jobs.append(tile);
        }
        card.editor?.check();
      };
      card.clear=()=>{card.editor?.dispose();card.editor=null;card.slot.replaceChildren();};card.paint(row);return card;
    }
    function paintHosts(){
      if(!active())return;
      if(secret){const row=hosts.get(secret.host_id);if(!supported||!row||row.status!=='active'||row.generation!==secret.generation)clearSecret();}
      total.textContent=supported?String(hosts.size):'Требуется обновление Shop';availability.textContent=!supported?'Этот Shop пока не поддерживает управление хостами наблюдателей. Обновите Shop до 2.036 или новее, чтобы открыть этот раздел.':!snapshotHealthy?'Состояние хостов требует обновления. Новые задания временно недоступны.':!canManage?'Просмотр установок и очереди. Выдавать доступ и создавать задания может разработчик.':'';
      toolbar.hidden=!supported||!canManage;add.disabled=!writable()||!!newEditor;empty.hidden=!supported||hosts.size>0;list.hidden=!supported;newSlot.hidden=!supported;
      for(const row of hosts.values()){if(cards.has(row.id))cards.get(row.id).paint(row);else{const card=hostCard(row);cards.set(row.id,card);list.append(card.tile);}}
      for(const [key,card] of cards)if(!hosts.has(key)){card.clear();card.tile.remove();cards.delete(key);}newEditor?.check();
    }
    function update(rows,capability,rolloutCapability){if(disposed)return;supported=capability===true;rolloutsSupported=supported&&rolloutCapability===true;snapshotHealthy=true;const before=new Map(hosts);hosts.clear();if(supported&&Array.isArray(rows))for(const row of rows)if(hostValid(row))hosts.set(row.id,newerHost(before.get(row.id),row));if(supported){for(const [key,row] of accepted){const seen=hosts.get(key);if(seen&&(seen.version>row.version||(seen.version===row.version&&(seen.last_seen||0)>=(row.last_seen||0))))accepted.delete(key);else hosts.set(key,newerHost(seen,row));}}else accepted.clear();paintHosts();}
    function markStale(){snapshotHealthy=false;paintHosts();}
    function clear(){disposed=true;clearTimeout(timer);clearSecret();newEditor?.dispose();newEditor=null;for(const card of cards.values())card.clear();cards.clear();hosts.clear();accepted.clear();}
    const collapse=()=>{clearSecret();for(const card of cards.values())card.editor?.collapse?.();};
    summary.addEventListener('click',()=>{if(box.open)collapse();});
    box.addEventListener('toggle',()=>{if(!box.open)collapse();});
    const tick=()=>{if(disposed)return;if(!alive()){clear();return;}paintHosts();const expires=[...hosts.values()].flatMap(row=>[row.last_seen,...row.installations.map(item=>item.reported_at)]).filter(value=>typeof value==='number').map(value=>value*1000+180001-Date.now()).filter(value=>value>0);timer=setTimeout(tick,Math.max(1,expires.reduce((wait,value)=>Math.min(wait,value),15000)));};timer=setTimeout(tick,15000);
    return {box,update,markStale,clear};
  }
  return {mount,messages};
})();
