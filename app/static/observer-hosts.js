'use strict';
// The host control plane is separate from WireGuard health and probe enrollment.
window.pushokObserverHosts = (() => {
  const messages = {
    wg_observer_host_upgrade_required:'Обновите Shop до 2.036 или новее для управления хостами наблюдателей.',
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
  const id=value=>typeof value==='string'&&/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(value);
  const uuid=value=>typeof value==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value);
  const positive=value=>Number.isSafeInteger(value)&&value>0;
  const release=value=>typeof value==='string'&&/^v(?:0|[1-9][0-9]{0,5})\.(?:[0-9]{3}|(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5}))$/.test(value);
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
  function newerHost(before,after){
    if(!before)return after;
    if(before.version!==after.version)return before.version>after.version?before:after;
    if((before.last_seen||0)!==(after.last_seen||0))return (before.last_seen||0)>(after.last_seen||0)?before:after;
    // Poll timestamps are seconds. Preserve an already observed delivery/result
    // when an earlier response with the same second arrives after a command ACK.
    const rank=state=>state==='queued'?0:state==='delivered'?1:2;
    return {...after,jobs:after.jobs.map(job=>{const previous=before.jobs.find(item=>item.id===job.id);return previous&&((previous.updated||0)>(job.updated||0)||rank(previous.state)>rank(job.state))?previous:job;})};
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
    let disposed=false,supported=false,snapshotHealthy=true,timer=null,secret=null,newEditor=null;
    const hosts=new Map(),cards=new Map(),accepted=new Map();
    const box=el('details',undefined,'observer-hosts');box.dataset.theme=theme;
    const summary=el('summary'),title=el('span','Хосты наблюдателей'),total=el('span','', 'oh-count');summary.append(title,total);
    const content=el('div',undefined,'oh-content'),availability=feedback(),toolbar=el('div',undefined,'oh-actions'),newSlot=el('div',undefined,'oh-editor'),list=el('div',undefined,'oh-hosts'),empty=note('Хостов пока нет. Сначала подготовьте агент на отдельной машине и добавьте его доступ здесь.');
    const add=button('Добавить хост',()=>enrollForm(null,newSlot));toolbar.append(add);
    content.append(note('Агент управляет только заранее подготовленными локальными установками наблюдателей. Его связь с Shop и результаты заданий не подтверждают работу трафика WireGuard.'),availability,toolbar,newSlot,list,empty);box.append(summary,content);
    const active=()=>!disposed&&alive()&&box.isConnected;
    const writable=()=>active()&&supported&&canManage;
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
      const state={form,body,submit,cancel,status,get pending(){return pending!==null;},get busy(){return busy;},onClose:fn=>{onClose=fn;},dispose(){dead=true;pending=null;form.querySelectorAll('input[type=password]').forEach(input=>{input.value='';});},check:()=>{},refresh:()=>{}};
      cancel.onclick=()=>{if(busy||pending)return;state.dispose();slot.replaceChildren();onClose();};
      function freeze(on){body.querySelectorAll('input,select,button').forEach(node=>{node.disabled=on;});cancel.disabled=on;}
      state.send=async(action,payload,validate,done)=>{
        if(!valid()||!writable()||busy)return;
        if(!pending)pending={action,request_id:crypto.randomUUID(),payload:JSON.parse(JSON.stringify(payload))};
        busy=true;freeze(true);submit.disabled=true;status.textContent='Ожидаем подтверждения Shop…';
        try{
          const result=await api(pending.action,{request_id:pending.request_id,payload:JSON.parse(JSON.stringify(pending.payload))});
          if(!valid())return;
          const checked=validate(result,pending.payload);
          pending=null;busy=false;freeze(false);status.textContent='';done(checked);
        }catch(error){
          if(!valid())return;
          const known=messages[error?.message]||Object.values(messages).find(message=>message===error?.message);
          if(known){pending=null;freeze(false);status.textContent=known;submit.textContent=submitText;}
          else {status.textContent=unknown;submit.textContent='Повторить тот же запрос';}
        }finally{busy=false;if(valid()){submit.disabled=!writable();if(!pending)state.check();}}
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
      if(!writable()||card.editor?.pending)return;card.editor?.dispose();
      const e=editor(card.slot,'Задания для хоста','Поставить в очередь');card.editor=e;
      const select=el('select'),tag=el('input'),checks=el('div',undefined,'oh-selection'),selectionStatus=note(''),review=el('section',undefined,'oh-review'),preview=button('Проверить выбранные задания'),choose=button('Выбрать доступные (до 64)'),fields=el('div',undefined,'oh-fields'),checkInputs=new Map();
      for(const [value,text] of Object.entries(actions)){const option=el('option',text);option.value=value;select.append(option);}const chosen=card.row.installations.find(item=>item.id===selectedId)||card.row.installations.find(item=>eligible(card.row,item));select.value=chosen?.status==='installed'?'upgrade':chosen?.status==='recovery_required'?'recover':'install';
      tag.type='text';tag.placeholder='v2.035';tag.maxLength=40;tag.autocomplete='off';const releaseField=field('Стабильный релиз Shop',tag);fields.append(field('Действие',select),releaseField);
      for(const item of card.row.installations){if(!id(item.id))continue;const input=el('input');input.type='checkbox';input.value=item.id;input.checked=item.id===selectedId;const label=el('label',undefined,'oh-choice'),text=el('span',safeText(item.name,item.id)),why=el('small');label.append(input,text,why);checks.append(label);checkInputs.set(item.id,{input,why});}
      e.body.append(note('Один агент выполняет задания последовательно. Установка подходит для подготовленной проверки, обновление — для установленной, восстановление — для незавершённой локальной операции. Новые сетевые настройки здесь не создаются.'),fields,choose,checks,selectionStatus,preview,review);
      let reviewed=null;
      const selected=()=>[...checkInputs].filter(([,value])=>value.input.checked).map(([key])=>card.row.installations.find(item=>item.id===key)).filter(Boolean);
      function reviewCurrent(){return reviewed&&card.row.version===reviewed.version&&card.row.generation===reviewed.generation&&reviewed.items.every(item=>{const now=card.row.installations.find(row=>row.id===item.installation_id);return now&&now.fingerprint===item.fingerprint&&actionEligible(card.row,now,item.action);});}
      function invalidate(message=''){reviewed=null;review.replaceChildren();e.submit.disabled=true;if(message)e.status.textContent=message;}
      e.refresh=()=>{
        if(e.pending||e.busy)return;
        for(const [key,value] of checkInputs){const item=card.row.installations.find(row=>row.id===key);value.input.disabled=!item||!actionEligible(card.row,item,select.value);value.why.textContent=item?(eligible(card.row,item)&&item.status!==actionStates[select.value]?'Для этого действия нужно состояние «'+installStates[actionStates[select.value]]+'».':unavailable(card.row,item)):'Установка отсутствует в свежем списке';}
        if(reviewed&&!reviewCurrent())invalidate('Состав, версия хоста или свежесть данных изменились. Проверьте задания заново.');
        const count=selected().length;selectionStatus.textContent='Выбрано: '+count+' из 64 за один запрос.';choose.disabled=!writable();preview.disabled=!writable()||count<1||count>64||selected().some(item=>!actionEligible(card.row,item,select.value));releaseField.hidden=select.value==='recover';tag.required=select.value!=='recover';e.submit.disabled=!writable()||!reviewCurrent();
      };
      e.check=e.refresh;e.onClose(()=>{card.editor=null;card.paint(card.row);});
      checks.onchange=()=>{invalidate();e.refresh();};select.onchange=()=>{for(const [key,{input}] of checkInputs){const item=card.row.installations.find(row=>row.id===key);if(!item||!actionEligible(card.row,item,select.value))input.checked=false;}invalidate();e.refresh();};tag.oninput=()=>{invalidate();e.refresh();};
      choose.onclick=()=>{let count=0;for(const {input} of checkInputs.values()){input.checked=!input.disabled&&count++<64;}invalidate();e.refresh();};
      preview.onclick=()=>{if(!writable()||e.pending||e.busy)return;const items=selected();if(!items.length||items.length>64||items.some(item=>!actionEligible(card.row,item,select.value))){invalidate('Выберите от 1 до 64 актуальных установок, подходящих для этого действия и не ожидающих других заданий.');return;}if(select.value!=='recover'&&!release(tag.value.trim())){invalidate('Укажите стабильный тег Shop, например v2.035.');return;}
        reviewed={version:card.row.version,generation:card.row.generation,items:items.map(item=>({installation_id:item.id,fingerprint:item.fingerprint,action:select.value,...(select.value==='recover'?{}:{release:tag.value.trim()})}))};
        const ul=el('ul');for(const item of items)ul.append(el('li',safeText(item.name,item.id)+' · '+actions[select.value]+(select.value==='recover'?'':' → '+tag.value.trim())));review.replaceChildren(el('h4','Будет поставлено в очередь: '+items.length),ul,note('Этот просмотр не запускает выполнение. Проверьте список и подтвердите постановку в очередь.'));e.status.textContent='';e.refresh();};
      e.form.onsubmit=event=>{event.preventDefault();if(!e.pending){e.refresh();if(e.submit.disabled||!reviewed)return;}const payload={id:card.row.id,version:reviewed?.version,items:reviewed?.items};if(!e.pending&&new TextEncoder().encode(JSON.stringify({request_id:'00000000-0000-0000-0000-000000000000',payload})).length>16384){e.status.textContent='Размер запроса превышает лимит Shop. Выберите меньше установок.';return;}void e.send('observer_host_jobs',payload,result=>{if(!hostValid(result?.host)||result.host.id!==card.row.id||!Array.isArray(result.jobs)||result.jobs.length!==reviewed.items.length||new Set(result.jobs.map(job=>job.installation_id)).size!==reviewed.items.length||new Set(result.jobs.map(job=>job.id)).size!==reviewed.items.length||result.jobs.some(job=>!uuid(job.id)||!Object.hasOwn(jobStates,job.state)||!reviewed.items.some(item=>item.installation_id===job.installation_id&&item.action===job.action&&(item.release||null)===(job.release||null))))throw new Error(unknown);return result;},result=>{e.dispose();card.editor=null;card.slot.replaceChildren();acceptHost(result.host);card.history.open=true;card.status.textContent='Задания приняты в очередь: '+result.jobs.length+'. Состояние выполнения показано в очереди и истории.';});};e.refresh();card.paint(card.row);
    }

    function hostCard(row){
      const card={row,editor:null,tile:el('article',undefined,'oh-card'),slot:el('div',undefined,'oh-editor'),status:feedback()};card.tile.dataset.hostId=row.id;
      const heading=el('header',undefined,'oh-heading'),name=el('h3'),state=el('span',undefined,'oh-badge'),facts=el('dl',undefined,'oh-facts'),buttons=el('div',undefined,'oh-actions');heading.append(name,state);
      const rotate=button('Заменить доступ',()=>enrollForm(card.row,card.slot,card)),revoke=button('Отозвать доступ',()=>confirmForm(card,'revoke')),queue=button('Создать задания',()=>queueForm(card));buttons.append(queue,rotate,revoke);
      const inventory=el('details',undefined,'oh-inventory'),inventoryTitle=el('summary'),installations=el('div',undefined,'oh-installations');inventory.append(inventoryTitle,installations);
      const history=el('details',undefined,'oh-history'),historyTitle=el('summary'),jobs=el('div',undefined,'oh-jobs');history.append(historyTitle,jobs);card.history=history;
      card.tile.append(heading,facts,buttons,card.slot,card.status,inventory,history);
      let rendered='';
      card.paint=next=>{
        if(!next)return;card.row=next;name.textContent=safeText(next.name,'Хост наблюдателей');
        const online=snapshotHealthy&&next.status==='active'&&next.online===true&&fresh(next.last_seen);state.textContent=next.status==='revoked'?'Доступ отозван':online?'Агент на связи':'Нет свежей связи';state.dataset.state=online?'online':'unknown';
        facts.replaceChildren(fact('Последний отчёт агента',when(next.last_seen)),fact('Локальных установок',String(next.installations.length)),fact('Ожидают результата',String(next.jobs.filter(job=>['queued','delivered'].includes(job.state)).length)));
        buttons.hidden=!canManage;for(const control of [rotate,revoke,queue])control.disabled=!writable()||!!card.editor;
        revoke.disabled||=next.status!=='active';queue.disabled||=!next.installations.some(item=>eligible(next,item));
        const signature=JSON.stringify([next.installations,next.jobs,next.version,next.status,online,snapshotHealthy,supported,!!card.editor,next.installations.map(item=>fresh(item.reported_at))]);
        if(signature===rendered){card.editor?.check();return;}rendered=signature;
        inventoryTitle.textContent='Локальные установки · '+next.installations.length;installations.replaceChildren();
        if(!next.installations.length)installations.append(note('Агент ещё не сообщил о локальных установках. Заполните его локальный список и дождитесь отчёта.'));
        for(const item of next.installations){
          const tile=el('section',undefined,'oh-installation');tile.dataset.installationId=safeText(item.id,'');const title=el('h4',safeText(item.name,item.id)),meta=el('p',(item.kind==='endpoint'?'Дополнительный адрес':'Основная проверка')+' · '+(installStates[item.status]||'Состояние неизвестно'),'oh-installation-meta');
          const details=el('dl',undefined,'oh-installation-facts');details.append(fact('Релиз',release(item.release)?item.release:'не указан'),fact('Таймер',item.timer_enabled===true?(item.timer_active===true?'Включён и активен':'Включён; не активен'):item.timer_enabled===false?'Выключен':'нет данных'),fact('Отчёт об установке',when(item.reported_at)),fact('Локальный ID',id(item.id)?item.id:'не указан'));
          tile.append(title,meta,details,note(unavailable(next,item)));if(resultErrors[item.error_code])tile.append(note(resultErrors[item.error_code]));
          if(canManage){const single=button('Задание для установки',()=>queueForm(card,item.id));single.disabled=!writable()||!!card.editor||!eligible(next,item);tile.append(single);}installations.append(tile);
        }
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
    function update(rows,capability){if(disposed)return;supported=capability===true;snapshotHealthy=true;const before=new Map(hosts);hosts.clear();if(supported&&Array.isArray(rows))for(const row of rows)if(hostValid(row))hosts.set(row.id,newerHost(before.get(row.id),row));if(supported){for(const [key,row] of accepted){const seen=hosts.get(key);if(seen&&(seen.version>row.version||(seen.version===row.version&&(seen.last_seen||0)>=(row.last_seen||0))))accepted.delete(key);else hosts.set(key,newerHost(seen,row));}}else accepted.clear();paintHosts();}
    function markStale(){snapshotHealthy=false;paintHosts();}
    function clear(){disposed=true;clearTimeout(timer);clearSecret();newEditor?.dispose();newEditor=null;for(const card of cards.values())card.clear();cards.clear();hosts.clear();accepted.clear();}
    summary.addEventListener('click',()=>{if(box.open)clearSecret();});
    box.addEventListener('toggle',()=>{if(!box.open)clearSecret();});
    const tick=()=>{if(disposed)return;if(!alive()){clear();return;}paintHosts();const expires=[...hosts.values()].flatMap(row=>[row.last_seen,...row.installations.map(item=>item.reported_at)]).filter(value=>typeof value==='number').map(value=>value*1000+180001-Date.now()).filter(value=>value>0);timer=setTimeout(tick,Math.max(1,expires.reduce((wait,value)=>Math.min(wait,value),15000)));};timer=setTimeout(tick,15000);
    return {box,update,markStale,clear};
  }
  return {mount,messages};
})();
