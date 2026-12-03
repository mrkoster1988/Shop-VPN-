'use strict';
// Standalone Telegram VPN cabinet. All identity, prices, access and payment
// states come from the server; the Telegram invoice callback only triggers a read.
(() => {
  const $ = id => document.getElementById(id);
  const base = document.querySelector('meta[name="vpn-base"]').content;
  const apiBase = base + '/api/vpn-miniapp';
  const assets = base + '/static/vpn/';
  const routes = {
    home: ['Главная', 'Подключение и доступ к подписке.'],
    subscriptions: ['Подписки', 'Ваши подписки, срок доступа и подключение.'],
    plans: ['Тарифы', 'Сумму и срок подтверждает сервер. Оплата в Telegram — через Stars.'],
    profile: ['Профиль', 'Ваш аккаунт, приглашения и настройки приватности.'],
    leaders: ['Лидеры месяца', 'Рейтинг по новым приглашениям за текущий месяц. Публичное участие включается в профиле.'],
    referrals: ['Приглашения', 'Условия бонуса фиксируются при принятии приглашения.'],
    payments: ['История оплат', 'Подтверждение оплаты и выдача доступа — отдельные этапы.'],
    notifications: ['Уведомления', 'События вашей подписки и сообщения сервиса.'],
    help: ['Помощь', 'Подключение, оплата и связь с поддержкой.'],
    management: ['Управление', 'Доступ к настройкам определяется вашей учётной записью сотрудника.']
  };
  const orderNames = {pending: 'Ожидает оплаты', checkout: 'Оплата не завершена', paid: 'Оплачено · готовим доступ', active: 'Доступ выдан', canceled: 'Отменён'};
  const paymentMethods = new Map([
    ['platega', 'Platega'], ['stars', 'Telegram Stars'], ['manual', 'Ручная оплата'],
    ['sbp', 'СБП'], ['yookassa', 'ЮKassa']
  ]);
  const webPlategaStatuses = new Map([
    ['pending', 'Ожидает подключения'], ['paused', 'Приём платежей приостановлен'],
    ['configured', 'Настроено в магазине']
  ]);
  let tg, me, profile, catalog, publicConfig = {}, staff = null;
  let ready = false, generation = 0, renderId = 0, sheetId = 0, accountReadId = 0, authBusy = false;
  let route = 'home', selectedProtocol = '', toastTimer, pollTimer, connectionExpiry, connectionId = null;
  let leadersCache = null, noticeCache = null, pendingOrder = null, verificationBusy = false, invoiceOpen = false;
  let orderReadId = 0, acceptedOrderReadId = 0;
  const referralIntents = new Map();
  const pendingControllers = new Set();
  const flowButtons = new Set();

  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  }
  function icon(name) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('aria-hidden', 'true'); svg.classList.add('ui-icon');
    const use = document.createElementNS(svg.namespaceURI, 'use'); use.setAttribute('href', assets + 'pushok-icons.svg#pi-' + name); svg.append(use); return svg;
  }
  function button(text, action, className = '') {
    const node = el('button', text, className); node.type = 'button';
    if (action) node.addEventListener('click', () => Promise.resolve(action(node)).catch(error => toast(error.message)));
    return node;
  }
  function iconButton(name, text, action) {
    const node = button('', action, 'icon-button'); node.append(icon(name)); node.title = text; node.setAttribute('aria-label', text); return node;
  }
  function routeLink(label, target, name, className = '') {
    const node = el('a', undefined, className); node.href = '#/' + target;
    if (name) node.append(icon(name)); node.append(el('span', label)); return node;
  }
  function external(label, url, className = 'button') {
    const safe = safeUrl(url); if (!safe) return el('span', label, 'muted');
    const node = el('a', label, className); node.href = safe; node.target = '_blank'; node.rel = 'noopener noreferrer'; return node;
  }
  function safeUrl(value, {sameOrigin = false} = {}) {
    if (typeof value !== 'string' || !value || value.length > 8192) return null;
    try {
      const url = new URL(value, location.origin);
      if (url.username || url.password || !['http:', 'https:'].includes(url.protocol)) return null;
      if (sameOrigin && url.origin !== location.origin) return null;
      if (url.origin !== location.origin && url.protocol !== 'https:') return null;
      return url.href;
    } catch { return null; }
  }
  function avatar(person, rank = null, subscriptions = person === profile ? me?.subscriptions : null, showVerification = true) {
    const name = person?.display_name || 'Пользователь';
    const node = el('span', undefined, 'avatar' + (rank && rank <= 10 ? ' placed place-' + rank : ''));
    const initial = name.trim().split(/\s+/u).slice(0, 2).map(word => Array.from(word)[0] || '').join('').toUpperCase();
    const face = el('span', initial, 'avatar-face'); node.append(face);
    const verified = showVerification && profile?.verification_enabled === true && person?.phone_verified === true;
    const label = name + (verified ? ' · номер подтверждён' : '');
    node.setAttribute('role', 'img'); node.setAttribute('aria-label', label);
    const photoUrl = safeUrl(person?.avatar_url || person?.photo_url);
    const src = person === profile ? apiBase + '/profile/avatar' : photoUrl;
    if (src) {
      const image = el('img'); image.alt = ''; image.width = 48; image.height = 48;
      image.referrerPolicy = 'no-referrer'; image.decoding = 'async';
      image.hidden = true;
      image.onload = () => { face.replaceChildren(image); image.hidden = false; };
      image.onerror = () => {
        if (src !== photoUrl && photoUrl && image.src !== photoUrl) image.src = photoUrl;
      };
      image.src = src;
    }
    if (verified) {
      const badge = el('span', undefined, 'verified-badge');
      badge.title = 'Номер подтверждён в Pushok'; badge.setAttribute('aria-hidden', 'true');
      badge.append($('verified-mark').content.firstElementChild.cloneNode(true)); node.append(badge);
    }
    const now = Date.now();
    const seenUntil = (subscriptions || []).reduce((until, sub) => {
      if (!isActive(sub) || !(sub.last_seen > 0) || sub.last_seen * 1000 > now) return until;
      return Math.max(until, Math.min(sub.expires * 1000, (sub.last_seen + 180) * 1000));
    }, 0);
    const closed = subscriptions?.length > 0 && subscriptions.every(sub =>
      ['revoked', 'expired'].includes(sub.state) || (sub.state === 'active' && sub.expires > 0 && sub.expires * 1000 <= now));
    if (seenUntil > now || closed) {
      const mark = el('span', 'VPN', 'avatar-vpn');
      mark.dataset.signal = closed ? 'offline' : 'online';
      mark.title = closed ? 'Доступ к VPN завершён' : 'Недавний отклик VPN';
      node.append(mark); node.setAttribute('aria-label', label + ' · ' + mark.title);
      if (!closed) setTimeout(() => { mark.remove(); node.setAttribute('aria-label', label); }, seenUntil - now);
    }
    return node;
  }
  const date = (seconds, short = false) => Number.isFinite(Number(seconds)) ? new Date(Number(seconds) * 1000).toLocaleDateString('ru-RU', {timeZone: 'Europe/Moscow', day: 'numeric', month: short ? 'short' : 'long', ...(short ? {} : {year: 'numeric'})}) : '—';
  const money = (amount, currency = 'XTR') => Number(amount || 0).toLocaleString('ru-RU') + (currency === 'XTR' ? ' ★' : ' ₽');
  const protocolName = id => catalog?.protocols?.find(item => item.id === id)?.name || ({wg: 'WireGuard', xui: 'VLESS', vmess: 'VMess'}[id] || 'VPN');
  const isActive = sub => sub.state === 'active' && Number(sub.expires) * 1000 > Date.now();
  const isReady = sub => isActive(sub) && sub.has_profile !== 0 && (sub.primary_key_state || 'active') === 'active';
  const supportsFlow = sub => sub.protocol === 'wg';
  function clientGuidance(protocol) {
    if (protocol === 'wg') return 'Подключение в Pushok Flow для Android.';
    const manual = manualAccessEnabled() ? 'Настройки будут доступны в карточке подписки.' : 'Ручная выдача настроек в Mini App отключена.';
    return 'Для ' + protocolName(protocol) + ' нужен отдельный VPN-клиент. ' + manual;
  }
  const connectionDetailsEnabled = () => profile?.connection_details_enabled === true;
  const qrEnabled = () => profile?.qr_enabled === true;
  const manualAccessEnabled = () => connectionDetailsEnabled() || qrEnabled();
  const manualAccessLabel = () => connectionDetailsEnabled() ? (qrEnabled() ? 'Настройки и QR-код' : 'Настройки подключения') : 'QR-код';
  function allowance(plan, unlimited = false) {
    return unlimited ? 'Без лимита дополнительных профилей' : 'Доп. профили: ' + (plan.device_limit ?? '—');
  }
  function traffic(bytes) {
    if (!Number.isFinite(bytes) || bytes < 0) return '—';
    const units = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
    let value = bytes, index = 0;
    while (value >= 1024 && index < units.length - 1) { value /= 1024; index++; }
    return value.toLocaleString('ru-RU', {maximumFractionDigits: 1}) + ' ' + units[index];
  }
  function toast(text) { if (!text) return; $('toast').textContent = text; $('toast').hidden = false; clearTimeout(toastTimer); toastTimer = setTimeout(() => { $('toast').hidden = true; }, 6000); }
  function feedback() { const node = el('p', '', 'feedback'); node.setAttribute('role', 'status'); return node; }
  function loading(text = 'Загружаем…') { const node = el('p', text, 'loading-line'); node.setAttribute('role', 'status'); return node; }
  function empty(title, text, name = 'server', action) { const node = el('section', undefined, 'empty-state'); node.append(icon(name), el('h2', title), el('p', text)); if (action) node.append(action); return node; }
  function failed(target, error, retry) { const node = empty('Не удалось обновить', error.message || 'Проверьте соединение и повторите.', 'alert', button('Повторить', retry)); node.classList.add('error-state'); target.replaceChildren(node); }
  function stats(values) { const row = el('div', undefined, 'stats'); for (const [label, value] of values) { const cell = el('div', undefined, 'stat'); cell.append(el('strong', value ?? 0), el('span', label)); row.append(cell); } return row; }
  function field(label, type = 'text', value = '') { const wrap = el('label', label), input = el('input'); input.type = type; input.value = value ?? ''; wrap.append(input); return {wrap, input}; }
  function check(label, checked = false) { const wrap = el('label', undefined, 'check-field'), input = el('input'); input.type = 'checkbox'; input.checked = checked; wrap.append(input, el('span', label)); return {wrap, input}; }

  async function request(url, {method = 'GET', data, session = true} = {}) {
    const epoch = generation, controller = new AbortController(); pendingControllers.add(controller);
    const timer = setTimeout(() => controller.abort(), method === 'GET' ? 18000 : 30000);
    try {
      const response = await fetch(url, {method, credentials: 'same-origin', cache: 'no-store', signal: controller.signal,
        headers: data === undefined ? {} : {'Content-Type': 'application/json'}, body: data === undefined ? undefined : JSON.stringify(data)});
      const result = await response.json().catch(() => ({}));
      if (epoch !== generation) throw new Error('Сессия изменилась.');
      if (!response.ok) {
        const message = typeof result.detail === 'string' ? result.detail : response.status === 422 ? 'Проверьте заполненные поля.' : 'Сервер временно недоступен. Повторите позже.';
        if (response.status === 401 && session && ready) lock('Сессия завершена. Заново откройте Mini App из Telegram.');
        throw Object.assign(new Error(message), {status: response.status});
      }
      return result;
    } catch (error) { if (error.name === 'AbortError') throw new Error('Сервер долго отвечает. Проверьте соединение и повторите.'); throw error; }
    finally { clearTimeout(timer); pendingControllers.delete(controller); }
  }
  const api = (path, options) => request(apiBase + path, options);
  async function busy(node, action, output) {
    if (node.disabled) return;
    node.disabled = true;
    try { return await action(); } catch (error) { if (output?.isConnected) output.textContent = error.message; else if (ready) toast(error.message); }
    finally { node.disabled = false; }
  }
  function clearSheet() { sheetId++; clearTimeout(pollTimer); clearTimeout(connectionExpiry); connectionId = null; pendingOrder = null; $('sheet-body').replaceChildren(); }
  function closeSheet() { clearSheet(); if ($('sheet').open) $('sheet').close(); syncBack(); }
  function sheet(title) { clearSheet(); $('sheet-title').textContent = title; if (!$('sheet').open) $('sheet').showModal(); syncBack(); return {node: $('sheet-body'), id: sheetId, epoch: generation}; }
  const alive = context => context.id === sheetId && context.epoch === generation && $('sheet').open && ready;
  function lock(message) {
    clearFlowButtons(); generation++; ready = false; me = profile = catalog = staff = null; leadersCache = noticeCache = null; referralIntents.clear();
    for (const controller of pendingControllers) controller.abort(); pendingControllers.clear(); closeSheet();
    $('workspace').replaceChildren(); $('workspace').hidden = true; $('bottom-nav').hidden = true;
    $('app-documents').hidden = false;
    for (const id of ['refresh', 'profile-shortcut', 'notification-shortcut']) $(id).hidden = true;
    $('profile-shortcut').replaceChildren(); $('entry').hidden = false; $('entry').dataset.failed = 'true';
    $('entry-title').textContent = 'Вход в Pushok VPN'; $('entry-status').textContent = message; $('retry-login').hidden = false;
    const bot = safeUrl(publicConfig.bot_url); if (bot) { $('open-bot').href = bot; $('open-bot').hidden = false; }
    clearTimeout(toastTimer); $('toast').hidden = true; $('toast').textContent = '';
    $('page-label').textContent = 'puShok'; $('brand-caption').hidden = false; syncBack();
  }
  async function refreshAccount() {
    const epoch = generation, readId = ++accountReadId;
    const values = await Promise.all([api('/me'), api('/catalog'), api('/profile')]);
    if (epoch !== generation || readId !== accountReadId) return false;
    if (me && me.id !== values[0].id) { lock('Аккаунт изменился. Заново откройте Mini App.'); return false; }
    if (profile && (profile.verification_enabled !== values[2].verification_enabled)) leadersCache = null;
    if (connectionId && profile && (profile.connection_details_enabled !== values[2].connection_details_enabled ||
        profile.qr_enabled !== values[2].qr_enabled)) closeSheet();
    [me, catalog, profile] = values;
    const webStatus = $('web-platega-status');
    if (webStatus) webStatus.textContent = webPlategaStatusText();
    $('profile-shortcut').replaceChildren(avatar(profile));
    if (connectionId && !me.subscriptions.some(sub => sub.id === connectionId && isReady(sub))) closeSheet();
    return true;
  }
  async function refreshVisibleAccess() {
    const current = renderId;
    if (await refreshAccount() && current === renderId && !document.hidden &&
        (route === 'home' || route === 'subscriptions')) await render({resume: true});
  }
  function navigate(name) { if (!routes[name]) name = 'home'; if (route === name && location.hash === '#/' + name) void render(); else location.hash = '/' + name; }
  function syncBack() {
    const visible = ready && ($('sheet').open || route !== 'home');
    $('back').hidden = !visible; if (visible) tg?.BackButton?.show?.(); else tg?.BackButton?.hide?.();
  }
  function goBack() { if ($('top-help').open) { $('top-help').open = false; return; } if ($('sheet').open) closeSheet(); else if (location.hash === '#/notifications/subscriptions') navigate('subscriptions');
    else navigate(['payments', 'referrals', 'notifications', 'management', 'help'].includes(route) ? 'profile' : 'home'); }
  function mountNav() {
    const nav = $('bottom-nav'); nav.replaceChildren();
    for (const [target, name, label] of [['home', 'home', 'Главная'], ['subscriptions', 'server', 'Подписки'], ['plans', 'star', 'Тарифы'], ['profile', 'user', 'Профиль']]) {
      const link = routeLink(label, target, name); link.dataset.route = target; nav.append(link);
    }
  }
  async function render({resume = false} = {}) {
    if (!ready) return;
    const restoreFocus = !resume || $('workspace').contains(document.activeElement);
    clearFlowButtons();
    if (!resume) { closeSheet(); $('top-help').open = false; }
    const requested = location.hash.replace(/^#\/?/, '').split('/')[0]; route = Object.hasOwn(routes, requested) ? requested : 'home';
    const current = ++renderId, epoch = generation, valid = () => current === renderId && epoch === generation && ready;
    const title = routes[route][0]; $('page-label').textContent = route === 'home' ? 'puShok' : title; $('brand-caption').hidden = route !== 'home';
    document.querySelector('.brand').classList.toggle('subpage', route !== 'home'); $('screen-hint').textContent = routes[route][1];
    $('app-documents').hidden = route === 'subscriptions';
    $('profile-shortcut').hidden = route !== 'home'; $('notification-shortcut').hidden = route !== 'home';
    document.title = title + ' · Pushok VPN';
    const section = location.hash === '#/notifications/subscriptions' ? 'subscriptions' :
      ['payments', 'referrals', 'notifications', 'help', 'management', 'leaders'].includes(route) ? 'profile' : route;
    for (const link of $('bottom-nav').children) { if (link.dataset.route === section) link.setAttribute('aria-current', 'page'); else link.removeAttribute('aria-current'); }
    const root = el('section', undefined, 'stack'); root.dataset.screen = route;
    if (route !== 'home') root.append(el('h1', title, 'screen-reader-only'));
    $('workspace').replaceChildren(root); syncBack();
    if (!resume) window.scrollTo({top: 0, behavior: 'instant'});
    if (restoreFocus) $('screen').focus({preventScroll: true});
    const renderers = {home: renderHome, plans: renderPlans, subscriptions: renderSubscriptions, profile: renderProfile, referrals: renderReferrals, leaders: renderLeaders, payments: renderPayments, notifications: renderNotifications, help: renderHelp, management: renderManagement};
    try { await renderers[route](root, valid); } catch (error) { if (valid()) failed(root, error, render); }
  }

  async function readLeaders() { if (leadersCache && Date.now() - leadersCache.at < 30000) return leadersCache.data; const data = await api('/leaders'); leadersCache = {at: Date.now(), data}; return data; }
  function renderHome(root) {
    root.className = 'home-grid';
    const invitation = el('section', undefined, 'panel invite-overview'), inviteCopy = el('div'), inviteTitle = el('h2', 'Приглашайте друзей'); inviteTitle.prepend(icon('users'));
    inviteCopy.append(inviteTitle, el('p', me.referrals?.balance_days ? me.referrals.balance_days + ' бонусных дней' : 'Делитесь Pushok с близкими'));
    invitation.append(inviteCopy, button('Пригласить', () => navigate('referrals')));
    const active = me.subscriptions.filter(isReady), flow = active.filter(supportsFlow);
    const target = flow.length === 1 ? flow[0] : active.length === 1 ? active[0] : null;
    const pending = me.subscriptions.some(sub => sub.state === 'pending' || (isActive(sub) && !isReady(sub)));
    const hero = el('section', undefined, 'panel connect-card'), copy = el('div', undefined, 'connect-copy');
    copy.append(el('h1', 'Мой VPN'));
    const mascot = el('img', null, 'connect-mascot'); mascot.src = assets + 'pushok-pencil.webp'; mascot.alt = ''; mascot.width = 50; mascot.height = 56;
    const action = el('div', undefined, 'connect-action');
    const connect = target && supportsFlow(target)
      ? flowButton(target, '', 'connect-button')
      : button('', () => target ? openConnection(target) : navigate(active.length || pending ? 'subscriptions' : 'plans'), 'connect-button');
    const label = target ? 'Подключить' : active.length ? 'Выбрать подписку' : pending ? 'Мои подписки' : 'Выбрать тариф';
    connect.append(icon(active.length ? 'power' : 'server'), el('strong', label)); action.append(connect);
    const status = el('div', undefined, 'connect-info');
    let access = pending ? 'Доступ готовится' : 'Активных подписок пока нет';
    if (target) access = target.expires >= 253402214400 ? 'Premium · бессрочно' : 'Подписка до ' + date(target.expires, true);
    else if (active.length) access = 'Активных подписок: ' + active.length;
    status.append(el('span', null, 'status-dot' + (active.length ? ' active' : '')), el('span', access));
    hero.append(copy, mascot, action, status, flowDownloadActions());
    root.append(hero, invitation);
  }
  const premiumAccess = sub => isActive(sub) && sub.expires === 253402214400;

  function accessTime(seconds) {
    return new Date(seconds * 1000).toLocaleString('ru-RU', {
      timeZone: 'Europe/Moscow', dateStyle: 'short', timeStyle: 'short'
    }) + ' мск';
  }
  function subscriptionTerm(sub, state) {
    if (premiumAccess(sub)) return 'Бессрочно';
    if (state === 'revoked' && sub.revoked_at > 0) return 'Отозвана ' + accessTime(sub.revoked_at);
    if (sub.expires > 0) {
      const prefix = {active: 'До ', expired: 'Срок закончился ', revoked: 'Срок доступа до ', pending: 'Срок до '};
      return (prefix[state] || 'До ') + accessTime(sub.expires);
    }
    if (sub.last_order_expires_at > 0) return 'По последнему заказу до ' + accessTime(sub.last_order_expires_at);
    if (sub.grant_expires_at > 0) return 'По записи автовыдачи до ' + accessTime(sub.grant_expires_at);
    if (sub.first_profile_unissued) return 'Первый профиль ещё не выдан';
    if (state === 'pending') return 'Срок появится после выдачи';
    if (state === 'revoked') return 'Доступ отозван';
    return 'Дата окончания не сохранена';
  }

  function webPlategaStatusText() {
    return webPlategaStatuses.get(catalog.web_platega_status) || 'Статус уточняется';
  }
  function webPlategaInfo() {
    const panel = el('aside', undefined, 'panel');
    const status = el('p', webPlategaStatusText());
    status.id = 'web-platega-status';
    panel.append(el('h2', 'СБП через Platega в веб-магазине'), status);
    return panel;
  }

  function renderPlans(root) {
    const protocols = (catalog.protocols || []).filter(item => item.available && item.sales_allowed !== false);
    const available = protocols.filter(item => !me.subscriptions.some(sub => sub.protocol === item.id && premiumAccess(sub)));
    if (!available.length) {
      const premium = protocols.length > 0;
      root.append(empty(premium ? 'У вас бессрочная подписка' : 'Тарифы пока недоступны',
          premium ? 'Продлевать доступ не требуется.' : catalog.sale_notice || 'Проверьте позже или напишите в поддержку.',
          'server', premium ? routeLink('Мои подписки', 'subscriptions', 'server', 'button') : routeLink('Поддержка', 'help', 'support', 'button')), webPlategaInfo());
      return;
    }
    const box = el('section', undefined, 'panel tariff-picker');
    root.append(box, webPlategaInfo());
    function show(protocol) {
      selectedProtocol = protocol;
      box.replaceChildren();
      if (available.length > 1) {
        const tabs = el('div', undefined, 'tabs'); tabs.setAttribute('aria-label', 'Способ подключения');
        for (const item of available) {
          const tab = button(protocolName(item.id), () => {
            if (item.id === protocol) return;
            show(item.id);
            box.querySelector('.tabs [aria-pressed="true"]').focus();
          });
          tab.setAttribute('aria-pressed', String(protocol === item.id)); tabs.append(tab);
        }
        box.append(tabs);
      }
      if (protocol !== 'wg') box.append(el('p', clientGuidance(protocol), 'field-help'));
      const plans = (catalog.plans || []).filter(plan =>
        !(plan.price === 0 && plan.free_traffic_gb > 0 && !['xui', 'vmess'].includes(protocol)));
      if (!plans.length) { box.append(el('p', 'Для этого способа подключения пока нет тарифов.', 'muted-block')); return; }
      const canChoose = plan => plan.price === 0 || (catalog.payment_available !== false && catalog.currency === 'XTR');
      let selected = plans.find(plan => plan.id === catalog.preferred_plan && canChoose(plan)) || plans.find(canChoose);
      const choices = el('fieldset', undefined, 'plans-grid tariff-options'), group = 'vpn-plan-' + crypto.randomUUID();
      choices.append(el('legend', 'Срок подписки', 'visually-hidden'));
      const existing = me.subscriptions.filter(sub => sub.protocol === protocol);
      const base = renewalBase(protocol);
      const actionLabel = base ? 'Продлить' : existing.length ? 'Возобновить подписку' : 'Оформить подписку';
      const buy = button('', () => { if (selected) openCheckout(selected, protocol); }, 'primary tariff-checkout');
      function update() {
        buy.disabled = !selected;
        buy.textContent = !selected ? 'Оплата на паузе' : selected.price === 0 ? 'Получить' : actionLabel;
      }
      for (const plan of plans) {
        const card = el('label', undefined, 'plan flow-tariff' + (plan.days >= 90 ? ' long-term' : ''));
        const radio = el('input'); radio.type = 'radio'; radio.name = group; radio.value = plan.id;
        radio.checked = selected === plan; radio.disabled = !canChoose(plan);
        radio.addEventListener('change', () => { if (radio.checked) { selected = plan; update(); } });
        const until = estimateAccessUntil(base, plan.days);
        const copy = el('span', undefined, 'plan-copy');
        copy.append(el('strong', plan.name), el('b', plan.price === 0 ? 'Бесплатно' : money(plan.price, catalog.currency), 'plan-price'),
          el('small', plan.days + ' дн.'),
          el('small', (base ? 'После продления до ' : 'Доступ до ') + date(until), 'plan-until'));
        if (plan.days > 30 && plan.price > 0) {
          const monthly = (plan.price * 30 / plan.days).toLocaleString('ru-RU', {maximumFractionDigits: 2});
          copy.append(el('small', monthly + (catalog.currency === 'XTR' ? ' ★' : ' ₽') + ' за 30 дней', 'plan-monthly'));
        }
        copy.append(el('small', allowance(plan, protocol === 'wg' && catalog.wireguard_account_access)));
        if (plan.free_traffic_gb) copy.append(el('small', 'Трафик: ' + plan.free_traffic_gb + ' ГБ на профиль'));
        if (plan.free_auto_renew) copy.append(el('small', 'Автопродлений: ' + plan.free_max_renewals));
        card.append(radio, copy); choices.append(card);
      }
      update(); box.append(choices, buy);
      if (catalog.payment_available === false) box.append(el('p', catalog.payment_notice || 'Оплата временно недоступна.', 'field-help'));
    }
    show((available.find(item => item.id === selectedProtocol) || available.find(item => item.id === 'wg') || available[0]).id);
  }

  function renderSubscriptions(root) {
    renderVpnAnnouncement(root);
    if (!me.subscriptions.length) {
      root.append(empty('Подписок пока нет', 'Здесь появится ваша VPN-подписка.', 'server'));
    }
    for (const sub of me.subscriptions) {
      const card = el('article', undefined, 'panel subscription-card'), active = isActive(sub);
      const state = active ? 'active' : sub.state === 'active' ? 'expired' : sub.state;
      const premium = premiumAccess(sub);
      if (premium) card.classList.add('premium');
      const head = el('div', undefined, 'subscription-head'), identity = el('div', undefined, 'subscription-identity');
      identity.append(el('h2', 'Моя подписка'), el('small', protocolName(sub.protocol)));
      const statusText = ({active: 'Активна', pending: 'Готовится', revoked: 'Отозвана', expired: 'Истекла'})[state];
      head.append(avatar(profile, null, [sub]), identity, el('span', statusText || 'Неактивна', 'badge ' + state));
      card.append(head);
      const dates = el('div', undefined, 'subscription-dates');
      const terms = el('div', undefined, 'subscription-terms');
      const tariff = premium ? 'Premium' : sub.tariff_name || (sub.access_source === 'trial' ? 'Пробник' : 'Тариф не указан');
      terms.append(el('strong', tariff), el('span', subscriptionTerm(sub, state)));
      dates.append(terms);
      const mail = el('a', undefined, 'subscription-mail');
      mail.href = '#/notifications/subscriptions'; mail.title = 'История уведомлений';
      mail.setAttribute('aria-label', mail.title); mail.append(icon('mail')); dates.append(mail);
      if (sub.last_seen > 0) {
        const moment = new Date(sub.last_seen * 1000);
        const seen = el('time', accessTime(sub.last_seen), 'subscription-seen');
        seen.dateTime = moment.toISOString(); seen.title = 'Последний отклик';
        seen.setAttribute('aria-label', seen.title + ' ' + seen.textContent); dates.append(seen);
      }
      card.append(dates);
      const facts = el('dl', undefined, 'subscription-facts');
      const limit = sub.unlimited_devices ? 'Без лимита' : sub.device_limit ?? '—';
      for (const [label, value] of [['Получено', traffic(sub.received)], ['Отправлено', traffic(sub.sent)], ['Доп. профили', limit]]) {
        const cell = el('div'); cell.append(el('dt', label), el('dd', value)); facts.append(cell);
      }
      card.append(facts);
      if (sub.primary_key_state === 'rotating') card.append(el('p', 'Обновляем основной ключ. Проверьте статус позже.', 'subscription-note'));
      const actions = el('div', undefined, 'subscription-actions');
      if (isReady(sub)) {
        if (supportsFlow(sub)) actions.append(flowButton(sub, 'Подключить в Flow', 'primary'));
        if (manualAccessEnabled()) {
          actions.append(button(manualAccessLabel(), () => openConfig(sub), supportsFlow(sub) ? '' : 'primary'));
        } else if (!supportsFlow(sub)) {
          card.append(el('p', clientGuidance(sub.protocol), 'subscription-note'));
          actions.append(routeLink('Помощь с подключением', 'help', 'support', 'button'));
        }
      }
      if (!premium && state !== 'pending') {
        actions.append(button(active ? 'Продлить подписку' : 'Возобновить подписку', () => { selectedProtocol = sub.protocol; navigate('plans'); }));
      }
      if (!premium && active && sub.access_source !== 'trial' && me.referrals?.balance_days > 0) {
        actions.append(button('Использовать бонусные дни', () => openRedeem(sub)));
      }
      if (actions.childElementCount) card.append(actions);
      root.append(card);
    }
    root.append(flowDownloadActions());
  }
  function openConnection(sub) {
    if (!isReady(sub)) { toast('Обновите статус подписки.'); return; }
    if (manualAccessEnabled()) return openConfig(sub);
    const context = sheet('Подключение');
    context.node.append(el('p', clientGuidance(sub.protocol)), routeLink('Помощь', 'help', 'support', 'button'));
    watchConnection(context, sub);
  }
  function watchConnection(context, sub) {
    connectionId = sub.id;
    const remaining = Number(sub.expires) * 1000 - Date.now();
    if (remaining < 2147483647) connectionExpiry = setTimeout(() => { if (alive(context)) { closeSheet(); toast('Срок доступа закончился. Обновите подписку.'); void refreshAccount().then(render).catch(() => {}); } }, Math.max(0, remaining));
  }
  async function openConfig(sub) {
    if (!manualAccessEnabled()) { toast('Ручные настройки подключения отключены.'); return; }
    if (!isReady(sub)) { toast('Обновите статус подписки.'); return; }
    const context = sheet(manualAccessLabel()), root = context.node;
    const path = '/subscriptions/' + encodeURIComponent(sub.id);
    root.append(el('p', 'Настройки дают доступ к вашей подписке. Передавайте их только своим устройствам.', 'private-note'));
    watchConnection(context, sub);
    if (connectionDetailsEnabled()) {
      const area = el('div', undefined, 'form'); area.append(loading()); root.append(area);
      const loadDetails = async () => {
        try {
          const data = await api(path + '/config');
          if (!alive(context)) return;
          const value = el('textarea', undefined, 'config-value'); value.value = data.config; value.readOnly = true; value.spellcheck = false; value.setAttribute('aria-label', 'Личные настройки подключения');
          const copy = button('Скопировать настройки', () => copyText(value.value, value), 'primary'); copy.prepend(icon('copy'));
          const download = external('Скачать файл', apiBase + path + '/download'); download.removeAttribute('target'); download.setAttribute('download', sub.protocol === 'wg' ? 'pushok.conf' : 'pushok.txt');
          const actions = el('div', undefined, 'actions'); actions.append(copy, download);
          area.replaceChildren(value, actions);
        } catch (error) { if (alive(context)) failed(area, error, loadDetails); }
      };
      void loadDetails();
    }
    if (qrEnabled()) {
      const qr = el('img', undefined, 'config-qr'); qr.alt = 'QR-код личных настроек VPN'; qr.hidden = true;
      const show = button('Показать QR-код', () => display(qr.hidden));
      function display(visible) {
        qr.hidden = !visible;
        show.setAttribute('aria-expanded', String(visible));
        show.textContent = visible ? 'Скрыть QR-код' : 'Показать QR-код';
        if (visible && !qr.hasAttribute('src')) qr.src = apiBase + path + '/qr';
      }
      qr.onerror = () => {
        if (!alive(context)) return;
        qr.removeAttribute('src'); display(false);
        show.textContent = 'Загрузить QR-код ещё раз'; toast('QR-код не загрузился.');
      };
      root.append(show, qr); display(!connectionDetailsEnabled());
    }
  }
  function clearFlowButtons() {
    for (const control of flowButtons) control.clear();
    flowButtons.clear();
  }

  function flowDownloadActions() {
    const row = el('div', undefined, 'flow-download-actions');
    const android = external('', 'https://pushok.shop/api/v1/vpn/flow.apk', 'button flow-download-android');
    android.setAttribute('aria-label', 'Скачать Pushok Flow для Android');
    android.append(icon('download'), el('span', 'Скачать Pushok Flow'), el('small', 'Android'));
    android.addEventListener('click', event => {
      if (tg?.downloadFile && tg.isVersionAtLeast?.('8.0')) {
        try {
          tg.downloadFile({url: android.href, file_name: 'Pushok-Flow.apk'});
          event.preventDefault();
          return;
        } catch { /* Continue with the Telegram browser or the link. */ }
      }
      if (tg?.openLink) { event.preventDefault(); tg.openLink(android.href); }
    });
    const iphone = button('', null, 'flow-download-iphone');
    iphone.disabled = true;
    iphone.setAttribute('aria-label', 'iPhone — в разработке');
    iphone.append(el('span', 'iPhone'), el('small', 'В разработке'));
    row.append(android, iphone);
    return row;
  }

  function renewalBase(protocol) {
    return me.subscriptions.find(sub => sub.protocol === protocol && isActive(sub))?.expires || 0;
  }
  function estimateAccessUntil(expires, days) {
    return Math.max(expires, Math.floor(Date.now() / 1000)) + days * 86400;
  }

  function flowButton(sub, label, style) {
    const node = button(label, launch, style);
    let url = null, expires = 0, timer, preparing = false;
    const valid = () => ready && node.isConnected && !document.hidden &&
      me?.subscriptions.some(item => item.id === sub.id && isReady(item) && supportsFlow(item));
    function clear() { clearTimeout(timer); url = null; expires = 0; }

    async function prepare() {
      if (!valid() || preparing || (url && Date.now() < expires)) return;
      clear();
      preparing = true;
      node.disabled = true;
      node.setAttribute('aria-busy', 'true');
      try {
        const data = await api('/subscriptions/' + encodeURIComponent(sub.id) + '/flow/connect', {method: 'POST', data: {}});
        if (!valid()) return;
        // Only accept the first-party Android App Link. Keep its one-use ticket in memory.
        if (typeof data.url !== 'string' || !/^https:\/\/pushok\.shop\/flow\/connect#ticket=pv1\.[A-Za-z0-9_-]{43}$/.test(data.url)) return;
        const deadline = Math.min(Number(data.expires_at), Number(sub.expires)) * 1000 - 2000;
        if (!Number.isFinite(deadline) || deadline <= Date.now()) return;
        url = data.url;
        expires = deadline;
        timer = setTimeout(prepare, deadline - Date.now() + 1);
      } catch {
        // Session expiry is handled by request(). A foreground tap retries other failures.
      } finally {
        preparing = false;
        node.disabled = false;
        node.removeAttribute('aria-busy');
      }
    }

    function launch() {
      if (!valid()) { toast('Обновите статус подписки.'); return; }
      if (!url || Date.now() >= expires) {
        toast('Не удалось подготовить подключение. Запрашиваем новую ссылку.');
        void prepare();
        return;
      }
      const target = url;
      clear();
      node.disabled = true;
      try {
        if (tg?.openLink) tg.openLink(target);
        else window.location.assign(target);
      } catch {
        toast('Не удалось открыть Flow. Повторите попытку.');
      } finally {
        // Another tap needs a new ticket, including after returning from Flow.
        timer = setTimeout(prepare, 1200);
      }
    }
    node.disabled = true;
    flowButtons.add({prepare, clear});
    queueMicrotask(prepare);
    return node;
  }

  function openCheckout(plan, protocol) {
    const context = sheet('Оформить подписку'), root = context.node;
    const form = el('form', undefined, 'form'), terms = check('Принимаю условия продажи и политику конфиденциальности'), status = feedback();
    terms.input.required = true;
    const summary = el('dl', undefined, 'meta-list');
    for (const [label, value] of [['Тариф', plan.name], ['Срок', plan.days + ' дней'], ['Ориентировочно до', date(estimateAccessUntil(renewalBase(protocol), plan.days))], ['Подключение', protocolName(protocol)], ['Доп. профили', protocol === 'wg' && catalog.wireguard_account_access ? 'Без лимита' : (plan.device_limit ?? '—')]]) summary.append(el('dt', label), el('dd', value));
    const policy = el('details'), legal = el('div', undefined, 'actions');
    policy.append(el('summary', 'Условия продажи'), el('p', catalog.terms || publicConfig.terms || '', 'muted-block'));
    legal.append(external('Условия', base + '/vpn/legal/terms', ''), external('Конфиденциальность', base + '/vpn/legal/privacy', ''));
    const submit = el('button', plan.price === 0 ? 'Получить доступ' : 'Перейти к оплате', 'primary'); submit.type = 'submit';
    form.append(el('div', plan.price === 0 ? 'Бесплатно' : money(plan.price, catalog.currency), 'invoice-price'), summary, el('p', clientGuidance(protocol), 'field-help'), policy, legal, terms.wrap, status, submit); root.append(form);
    form.addEventListener('submit', event => {
      event.preventDefault(); if (!form.reportValidity()) return;
      void busy(submit, async () => {
        status.textContent = 'Готовим заказ…';
        const data = {plan: plan.id, plan_version: plan.version, protocol, accept_terms: terms.input.checked};
        if (Number.isInteger(catalog.payment_policy_version)) data.payment_policy_version = catalog.payment_policy_version;
        const order = await api('/orders', {method: 'POST', data});
        if (!alive(context)) return;
        renderOrder(context, order);
        await refreshAccount();
      }, status);
    });
  }
  async function openOrder(id) {
    const context = sheet('Заказ'), root = context.node; root.append(loading());
    try { const order = await api('/orders/' + encodeURIComponent(id)); if (alive(context)) renderOrder(context, order); }
    catch (error) { if (alive(context)) failed(root, error, () => openOrder(id)); }
  }
  function appendOrderMethod(container, order) {
    const name = paymentMethods.get(order.method);
    if (name) container.append(el('p', name, 'field-help'));
  }
  function renderOrder(context, order, polls = 0) {
    if (!alive(context)) return;
    clearTimeout(pollTimer); pendingOrder = order.id; const root = context.node;
    $('sheet-title').textContent = order.status === 'active' ? 'Подписка готова' : 'Ваш заказ';
    const status = feedback(), details = el('div', undefined, 'stack');
    details.append(el('h3', order.plan_name || protocolName(order.protocol)), el('div', order.kind === 'referral' ? order.days + ' бонусных дней' : money(order.amount, order.currency), 'invoice-price'), el('span', orderNames[order.status] || 'Статус уточняется', 'badge ' + order.status));
    appendOrderMethod(details, order);
    if (order.progress?.message) details.append(el('p', order.progress.message, 'progress-line'));
    details.append(el('p', 'Заказ ' + order.id, 'order-id'));
    const refresh = button('Проверить статус', node => busy(node, () => refreshOrder(context, order.id, polls), status)); refresh.prepend(icon('refresh'));
    const actions = el('div', undefined, 'actions');
    if (['pending', 'checkout'].includes(order.status) && order.method === 'stars' && order.payment_url) {
      const pay = button('Оплатить ' + money(order.amount, order.currency), node => busy(node, async () => {
        status.textContent = 'Открываем счёт Telegram…';
        const result = await payInvoice(order.payment_url);
        if (!alive(context)) return;
        status.textContent = result === 'cancelled' ? 'Оплата отменена. Можно открыть этот счёт повторно.' : result === 'failed' ? 'Оплата не завершена. Проверяем статус заказа.' : 'Проверяем подтверждение оплаты…';
        await refreshOrder(context, order.id, polls);
      }, status), 'primary'); pay.disabled = invoiceOpen; actions.append(pay);
    }
    if (order.status === 'active') actions.append(button('Открыть подписки', () => navigate('subscriptions'), 'primary'));
    else actions.append(refresh);
    root.replaceChildren(details, actions, status);
    if (['pending', 'checkout', 'paid'].includes(order.status) && polls < 36) {
      pollTimer = setTimeout(() => {
        if (!alive(context)) return;
        if (document.hidden) { renderOrder(context, order, polls + 1); return; }
        void refreshOrder(context, order.id, polls + 1).catch(error => { if (alive(context)) status.textContent = error.message; });
      }, 5000);
    } else if (polls >= 36 && order.status !== 'active') status.textContent = 'Заказ сохранён в истории оплат. Нажмите «Проверить статус» позже.';
  }
  async function refreshOrder(context, id, polls = 0, resume = false) {
    const readId = ++orderReadId;
    const next = await api('/orders/' + encodeURIComponent(id));
    if (!alive(context) || readId < acceptedOrderReadId) return;
    acceptedOrderReadId = readId;
    try {
      if (resume || next.status === 'active' || next.status === 'paid') await refreshVisibleAccess();
    } finally {
      if (alive(context) && readId === acceptedOrderReadId) renderOrder(context, next, polls);
    }
  }
  function payInvoice(url) {
    const normalized = typeof url === 'string' ? url.replace('https://t.me/invoice/', 'https://t.me/$') : '';
    if (!/^https:\/\/t\.me\/\$[A-Za-z0-9_-]{1,256}$/.test(normalized) || typeof tg?.openInvoice !== 'function') return Promise.reject(new Error('Для оплаты Stars откройте приложение в актуальной версии Telegram.'));
    if (invoiceOpen) return Promise.reject(new Error('Сначала завершите текущую оплату в Telegram.'));
    invoiceOpen = true;
    return new Promise((resolve, reject) => {
      try { tg.openInvoice(normalized, result => resolve(result)); }
      catch { reject(new Error('Не удалось открыть счёт. Проверьте статус заказа перед повтором.')); }
    }).finally(() => { invoiceOpen = false; });
  }
  function renderPayments(root) {
    if (!me.orders.length) root.append(empty('Оплат пока нет', 'Здесь появятся заказы, их суммы и подтверждённые статусы.', 'history', routeLink('Выбрать тариф', 'plans', 'star', 'button primary')));
    for (const order of me.orders) {
      const card = el('article', undefined, 'panel'), head = el('div', undefined, 'order-head'), copy = el('div');
      copy.append(el('strong', order.plan_name || protocolName(order.protocol)), el('p', order.kind === 'referral' ? order.days + ' бонусных дней' : money(order.amount, order.currency)));
      appendOrderMethod(copy, order);
      head.append(copy, el('span', orderNames[order.status] || 'Обрабатывается', 'badge ' + order.status));
      const footer = el('div', undefined, 'order-footer'); footer.append(el('time', date(order.created, true)), button(['pending', 'checkout'].includes(order.status) && order.method === 'stars' ? 'Оплатить' : 'Подробнее', () => openOrder(order.id)));
      card.append(head); if (order.progress?.message) card.append(el('p', order.progress.message)); card.append(footer); root.append(card);
    }
    root.append(webPlategaInfo());
  }
  async function copyText(value, input) {
    try { await navigator.clipboard.writeText(value); toast('Скопировано'); }
    catch { if (input) { input.focus(); input.select(); toast('Скопируйте выделенный текст.'); } else toast('Не удалось скопировать. Повторите или используйте кнопку «Поделиться».'); }
  }

  function renderProfile(root) {
    const identity = el('section', undefined, 'panel profile-identity'), copy = el('div', undefined, 'profile-copy');
    const role = el('span', staff?.role_label || 'Пользователь', 'profile-role'); if (staff) role.dataset.role = staff.role;
    const nameRow = el('div', null, 'profile-name-row');
    nameRow.append(el('h2', profile.display_name || 'Пользователь'), role); copy.append(nameRow);
    if (profile.username) copy.append(el('p', '@' + profile.username, 'profile-username'));
    const meta = el('div', null, 'profile-meta'); meta.append(el('span', 'Telegram ID ' + profile.telegram_id));
    if (profile.registered_at > 0) meta.append(el('span', 'С нами с ' + date(profile.registered_at)));
    copy.append(meta);
    identity.append(avatar(profile), copy); root.append(identity);
    root.append(stats([['Активных подписок', me.subscriptions.filter(isActive).length], ['Приглашено', me.referrals?.invited || 0], ['Бонусных дней', me.referrals?.balance_days || 0]]));
    const form = el('form', undefined, 'panel form'), name = field('Имя в Pushok', 'text', profile.display_name), visible = check('Показывать мой профиль в рейтинге приглашений', profile.allow_public === true), status = feedback();
    name.input.required = true; name.input.maxLength = 64; name.input.autocomplete = 'nickname';
    const save = el('button', 'Сохранить профиль', 'primary'); save.type = 'submit';
    form.append(name.wrap, visible.wrap, el('p', 'В рейтинге видны имя, аватар и количество приглашений. Telegram ID и телефон не публикуются.', 'field-help'), status, save);
    form.onsubmit = event => { event.preventDefault(); if (!form.reportValidity()) return; void busy(save, async () => {
      profile = await api('/profile', {method: 'PATCH', data: {display_name: name.input.value.trim(), allow_public: visible.input.checked}});
      leadersCache = null; $('profile-shortcut').replaceChildren(avatar(profile)); status.textContent = 'Профиль сохранён.'; copy.querySelector('h2').textContent = profile.display_name;
      identity.replaceChildren(avatar(profile), copy);
    }, status); };
    const edit = el('details', undefined, 'panel profile-edit'); edit.append(el('summary', 'Имя и приватность'), form);
    if (profile.verification_enabled) {
      const verification = el('section', undefined, 'panel');
      verification.append(el('h2', profile.phone_verified ? 'Номер подтверждён' : 'Верификация профиля'), el('p', profile.phone_verified ? 'Подтверждение получено от Telegram. В профиле отображается синяя отметка.' : 'Передайте свой контакт через Telegram, чтобы подтвердить профиль.'));
      if (!profile.phone_verified) {
        const state = feedback(), verify = button('Подтвердить номер', node => verifyPhone(node, state), 'primary');
        verification.append(el('div', undefined, 'actions')); verification.lastChild.append(verify); verification.append(state);
      }
      root.append(verification);
    }
    const links = el('nav', undefined, 'panel profile-links'); links.setAttribute('aria-label', 'Разделы профиля');
    const sections = [['subscriptions', 'server', 'Мои подписки'], ['payments', 'history', 'История оплат'], ['referrals', 'gift', 'Приглашения и бонусы'], ['leaders', 'star', 'Лидеры месяца'], ['notifications', 'mail', 'Уведомления'], ['help', 'support', 'Помощь']];
    if (staff) sections.push(['management', 'settings', 'Панель управления']);
    for (const [target, symbol, label] of sections) {
      const link = routeLink(label, target, symbol), chevron = icon('chevron'); chevron.classList.add('chevron'); link.append(chevron); links.append(link);
    }
    if (typeof tg?.addToHomeScreen === 'function' && tg?.isVersionAtLeast?.('8.0')) { const add = button('Добавить ярлык на экран', () => tg.addToHomeScreen()); add.prepend(icon('plus')); links.append(add); }
    root.append(links, edit, button('Выйти из Mini App', () => confirmLogout(), 'danger'));
  }
  async function verifyPhone(node, status) {
    if (verificationBusy) return;
    if (typeof tg?.requestContact !== 'function' || !tg.isVersionAtLeast?.('6.9')) { status.textContent = 'Обновите Telegram и откройте Mini App снова, чтобы подтвердить номер.'; return; }
    verificationBusy = true; node.disabled = true; const epoch = generation;
    const valid = () => epoch === generation && ready && status.isConnected;
    try {
      await api('/profile/verification/request', {method: 'POST', data: {}}); if (!valid()) return;
      status.textContent = 'Подтвердите передачу своего контакта в Telegram.';
      const sent = await new Promise(resolve => { let done = false; const finish = result => { if (done) return; done = true; clearTimeout(timer); resolve(result); }; const timer = setTimeout(() => finish(false), 30000); try { tg.requestContact(finish); } catch { finish(false); } });
      if (!valid()) return;
      if (!sent) { status.textContent = 'Контакт не передан. Вы можете повторить верификацию позже.'; return; }
      status.textContent = 'Проверяем подтверждение…';
      for (let i = 0; i < 7; i++) {
        const next = await api('/profile'); if (!valid()) return;
        if (next.phone_verified === true) { profile = next; toast('Номер подтверждён'); await render(); return; }
        await new Promise(resolve => setTimeout(resolve, 1800));
      }
      if (valid()) status.textContent = 'Подтверждение ещё не получено. Обновите профиль через несколько секунд.';
    } catch (error) { if (valid()) status.textContent = error.message; }
    finally { verificationBusy = false; node.disabled = false; }
  }
  function confirmLogout() {
    const context = sheet('Выйти из Mini App?'), status = feedback();
    context.node.append(el('p', 'Для следующего входа понадобится заново открыть приложение из Telegram.'), button('Выйти', node => busy(node, async () => {
      await request(base + '/api/auth/vpn-miniapp/logout', {method: 'POST', data: {}});
      lock('Вы вышли. Закройте Mini App и откройте его заново из Telegram.'); $('retry-login').hidden = true;
    }, status), 'danger'), button('Остаться', closeSheet), status);
  }
  async function renderLeaders(root, valid) {
    const placeholder = loading(); root.append(placeholder);
    const data = await readLeaders(); if (!valid()) return; placeholder.remove();
    if (/^\d{4}-\d{2}$/.test(data.month)) root.append(el('p', new Date(data.month + '-15T12:00:00Z').toLocaleDateString('ru-RU', {timeZone: 'Europe/Moscow', month: 'long', year: 'numeric'}), 'eyebrow'));
    const people = data.items || [];
    if (!people.length) root.append(empty('Первые места пока свободны', 'Приглашайте друзей и включите участие в рейтинге в своём профиле.', 'star', routeLink('Мой профиль', 'profile', 'user', 'button')));
    else root.append(el('p', 'Новые приглашения за месяц', 'muted-block'));
    const podium = el('div', undefined, 'leader-podium');
    for (const [index, person] of people.entries()) {
      const rank = person.rank || index + 1, top = rank <= 3;
      const row = el('article', undefined, top ? 'panel podium-person' : 'panel leader-row');
      row.dataset.rank = rank;
      const portrait = avatar(person, rank, null, false);
      const name = el('strong', person.display_name || 'Участник', 'person-copy');
      const place = el('span', rank + '-е место', 'leader-place');
      const score = el('div', person.invited, 'leader-score'); score.append(el('small', 'приглашений'));
      row.append(place, portrait, name, score);
      if (top) { if (!podium.childElementCount) root.append(podium); podium.append(row); }
      else root.append(row);
    }
    if (Number.isFinite(data.own_count)) root.append(el('p', 'Ваших приглашений за месяц: ' + data.own_count, 'muted-block'));
  }

  async function renderReferrals(root, valid) {
    const placeholder = loading(); root.append(placeholder); const data = await api('/referrals'); if (!valid()) return;
    placeholder.remove(); me.referrals = data; const policy = data.policy || {};
    root.append(stats([['Приглашено', data.invited], ['Бонусных дней', data.balance_days], ['Начислено дней', data.earned_days]]));
    const terms = el('section', undefined, 'panel'); terms.append(el('h2', 'Приглашайте друзей'), el('p', policy.enabled ? 'За подходящую оплату друга вы получите ' + policy.days + ' бонусных дней. Минимальная оплата: ' + money(policy.min_stars) + ' в Telegram или ' + money(policy.min_rub, 'RUB') + ' вне Telegram.' : 'Новые приглашения сейчас отключены. Ранее начисленные дни остаются в вашем кабинете.')); root.append(terms);
    const share = el('section', undefined, 'panel stack'), state = feedback(); share.append(el('h2', 'Ваше приглашение'));
    function showLink(value) {
      const f = field('Личная ссылка', 'text', value); f.input.readOnly = true; f.wrap.className = 'field';
      const row = el('div', undefined, 'copy-row'); row.append(f.input, iconButton('copy', 'Скопировать приглашение', () => copyText(value, f.input))); f.wrap.append(row);
      const url = 'https://t.me/share/url?url=' + encodeURIComponent(value) + '&text=' + encodeURIComponent('Открой Pushok VPN — твоё личное подключение.');
      share.replaceChildren(el('h2', 'Ваше приглашение'), f.wrap, external('Поделиться в Telegram', url, 'button primary'), state);
    }
    if (data.url) showLink(data.url);
    else if (data.can_share) share.append(button('Создать ссылку', node => busy(node, async () => { const next = await api('/referrals/code', {method: 'POST', data: {}}); if (!valid()) return; me.referrals = next; if (next.url) showLink(next.url); }, state), 'primary'), state);
    else share.append(el('p', policy.enabled ? 'Приглашения доступны владельцам платной подписки, если в программе есть свободные места.' : 'Создание приглашений пока отключено.'));
    root.append(share);
    if (data.can_bind) {
      const form = el('form', undefined, 'panel form'), code = field('Код приглашения', 'text', incomingReferral || ''), accept = check('Принимаю условия реферальной программы'), feedbackNode = feedback();
      code.input.required = true; code.input.maxLength = 24; code.input.pattern = '[a-f0-9]{24}'; code.input.autocomplete = 'off'; code.input.spellcheck = false; accept.input.required = true;
      const submit = el('button', 'Принять приглашение', 'primary'); submit.type = 'submit';
      form.append(el('h2', 'Вас пригласил друг?'), el('p', 'Приглашение принимают до первого заказа или пробного доступа.'), code.wrap, accept.wrap, submit, feedbackNode);
      form.onsubmit = event => { event.preventDefault(); if (!form.reportValidity()) return; void busy(submit, async () => { await api('/referrals/bind', {method: 'POST', data: {code: code.input.value.trim(), policy_version: policy.version, accept_terms: accept.input.checked}}); if (!valid()) return; clearReferral(); leadersCache = null; await refreshAccount(); await render(); toast('Приглашение принято'); }, feedbackNode); };
      root.append(form);
    } else if (data.bound) root.append(el('p', data.bound.rewarded ? 'Приглашение принято. Бонус вашему другу начислен.' : 'Приглашение принято. Бонус другу начислится после подходящей оплаты.', 'muted-block'));
    if (incomingReferral) {
      const choice = el('section', undefined, 'panel stack'), choiceStatus = feedback();
      choice.append(el('p', data.can_bind ? 'Примите приглашение выше или продолжите без него.' : data.bound ? 'Приглашение уже было принято. Можно продолжить работу.' : 'Для этого аккаунта приглашение сейчас недоступно. Можно продолжить без него.'));
      choice.append(button(data.bound ? 'Продолжить' : 'Продолжить без приглашения', node => busy(node, async () => {
        await api('/access/start', {method: 'POST', data: {}}); if (!valid()) return;
        clearReferral(); await refreshAccount(); navigate('home');
      }, choiceStatus)), choiceStatus); root.append(choice);
    }
    if (data.balance_days > 0) root.append(routeLink('Продлить подписку бонусами', 'subscriptions', 'gift', 'button'));
    if (data.history?.length) { const history = el('section', undefined, 'panel stack'); history.append(el('h2', 'Начисления')); for (const item of data.history) history.append(el('p', '+' + item.days + ' дней · ' + date(item.created))); root.append(history); }
  }
  function renderVpnAnnouncement(root) {
    if (!profile?.vpn_announcement_enabled || !profile.vpn_announcement_text) return;
    const notice = el('aside', undefined, 'vpn-announcement');
    notice.setAttribute('aria-label', 'Объявление VPN');
    notice.append(el('strong', 'Объявление'), el('p', profile.vpn_announcement_text));
    root.append(notice);
  }
  function openRedeem(sub) {
    const context = sheet('Продлить бонусными днями'), form = el('form', undefined, 'form'), days = field('Сколько дней использовать', 'number', Math.min(me.referrals?.balance_days || 0, 30)), status = feedback();
    days.input.required = true; days.input.min = '1'; days.input.max = String(Math.min(me.referrals?.balance_days || 0, 365)); days.input.step = '1';
    const submit = el('button', 'Продлить подписку', 'primary'); submit.type = 'submit';
    form.append(el('p', 'Доступно: ' + (me.referrals?.balance_days || 0) + ' дней'), days.wrap, submit, status); context.node.append(form);
    form.onsubmit = event => { event.preventDefault(); if (!form.reportValidity()) return; void busy(submit, async () => {
      const count = Number(days.input.value), key = sub.id + ':' + count;
      if (!referralIntents.has(key)) referralIntents.set(key, crypto.randomUUID());
      const order = await api('/referrals/redeem', {method: 'POST', data: {subscription_id: sub.id, days: count, request_id: referralIntents.get(key)}});
      await refreshAccount(); referralIntents.delete(key); if (alive(context)) renderOrder(context, order);
    }, status); };
  }

  async function readNotifications() {
    const data = await api('/notifications'); noticeCache = data;
    const count = Math.max(0, Number(data.unread) || 0), badge = $('unread-count'); badge.textContent = count > 9 ? '9+' : String(count); badge.hidden = count < 1;
    $('notification-shortcut').setAttribute('aria-label', count ? 'Уведомления, непрочитанных: ' + count : 'Уведомления'); return data;
  }
  async function renderNotifications(root, valid) {
    const placeholder = loading(); root.append(placeholder); const data = await readNotifications(); if (!valid()) return; placeholder.remove();
    if (!(data.items || []).length) { root.append(empty('Пока нет уведомлений', 'Здесь появятся события вашей подписки и заказы.', 'mail')); return; }
    const unread = data.items.filter(item => item.unread), toolbar = el('div', undefined, 'notice-toolbar'); toolbar.append(el('p', 'Непрочитанных: ' + (data.unread || 0)));
    if (unread.length) toolbar.append(button('Прочитать все', node => busy(node, async () => { await api('/notifications/read', {method: 'POST', data: {ids: unread.map(item => item.id).slice(0, 100)}}); if (valid()) await render(); })));
    root.append(toolbar);
    for (const item of data.items) {
      const card = el('article', undefined, 'panel notice-card' + (item.unread ? ' unread' : '')), head = el('header'); head.append(el('h3', item.title || 'Pushok VPN'));
      if (item.created != null && Number.isFinite(Number(item.created))) { const created = el('time', date(item.created, true)); created.title = 'Заказ создан ' + date(item.created); head.append(created); }
      card.append(head, el('p', item.text || item.body || ''));
      const actions = el('div', undefined, 'actions');
      if (item.view) actions.append(button('Открыть', async () => { if (item.unread) await api('/notifications/read', {method: 'POST', data: {ids: [item.id]}}); navigate(item.view === 'history' ? 'payments' : 'subscriptions'); }));
      if (item.unread) actions.append(button('Прочитано', node => busy(node, async () => { await api('/notifications/read', {method: 'POST', data: {ids: [item.id]}}); if (valid()) await render(); })));
      card.append(actions); root.append(card);
    }
  }
  function renderHelp(root) {
    const help = el('div', undefined, 'help-list');
    for (const [title, text] of [
      ['Как подключиться?', 'Нажмите «Подключить» на главной. Если доступны несколько подписок для Flow, выберите нужную. Для WireGuard откроется Pushok Flow. Для VLESS и VMess нужен отдельный совместимый VPN-клиент. При первом подключении Android может попросить разрешение на VPN.'],
      ['Как оплатить или продлить?', 'Выберите тариф и подтвердите условия продажи. Mini App откроет счёт Telegram Stars. После оплаты дождитесь подтверждения сервера и выдачи доступа. Существующая подписка продлевается по правилам выбранного тарифа.'],
      ['Оплата прошла, а доступа пока нет', 'Откройте заказ в «Истории оплат» и нажмите «Проверить статус». Если статус «Оплачено · готовим доступ» сохраняется, напишите в поддержку и приложите номер заказа. Повторная оплата для проверки не нужна.'],
      ['Почему не горит «Подключено»?', 'Mini App показывает состояние подписки. Фактическое VPN-соединение включается и проверяется в Pushok Flow или другом VPN-клиенте на устройстве.'],
      ['Как работают приглашения?', 'Создайте свою ссылку в разделе «Приглашения». Друг принимает её до первого заказа или пробного доступа. После подходящей оплаты бонус начисляется по действующим условиям программы.'],
      ...(profile?.verification_enabled ? [['Как подтвердить профиль?', 'В профиле нажмите «Подтвердить номер» и передайте свой контакт через Telegram. Синяя отметка появляется после проверки ботом.']] : [])
    ]) { const details = el('details'); details.append(el('summary', title), el('p', text)); help.append(details); }
    root.append(help, flowDownloadActions());
    const support = el('section', undefined, 'panel stack'); support.append(el('h2', 'Связаться с поддержкой'), el('p', catalog?.support || publicConfig.support || 'Откройте страницу поддержки.', 'muted-block'), external('Открыть поддержку', base + '/vpn/legal/support', 'button primary'));
    root.append(support);
    if (!staff) {
      const team = el('details'); team.append(el('summary', 'Для сотрудников'), routeLink('Вход для сотрудников', 'management', 'settings', 'button')); help.append(team);
    }
    if (publicConfig.bot_url) root.append(external('Открыть Telegram-бот', publicConfig.bot_url));
  }
  async function renderManagement(root, valid) {
    const placeholder = loading(); root.append(placeholder);
    let data;
    try { data = await api('/management', {session: false}); }
    catch (error) {
      if (!valid()) return; placeholder.remove();
      if (error.status !== 401 && error.status !== 403) throw error;
      // A missing staff cookie and an expired VPN session both return 401.
      // Check the customer session before asking for staff credentials.
      if (error.status === 401) { await api('/me'); if (!valid()) return; }
      const form = el('form', undefined, 'panel form'), email = field('Email сотрудника', 'email'), password = field('Пароль', 'password'), state = feedback();
      email.input.required = password.input.required = true; email.input.autocomplete = 'username'; password.input.autocomplete = 'current-password'; password.input.maxLength = 128;
      const submit = el('button', 'Войти в управление', 'primary'); submit.type = 'submit';
      form.append(el('h2', 'Вход для сотрудников'), el('p', 'Используйте существующую учётную запись сотрудника Pushok.'), email.wrap, password.wrap, submit, state);
      form.onsubmit = event => { event.preventDefault(); if (!form.reportValidity()) return; void busy(submit, async () => {
        try { await request(base + '/api/admin/auth/login', {method: 'POST', data: {email: email.input.value.trim(), password: password.input.value}, session: false}); if (valid()) await render(); }
        finally { password.input.value = ''; }
      }, state); }; root.append(form); return;
    }
    if (!valid()) return; placeholder.remove(); staff = data.actor;
    const who = el('section', undefined, 'panel'), role = el('span', staff.role_label || staff.role, 'profile-role'); role.dataset.role = staff.role;
    who.append(role, el('h2', staff.email || 'Панель управления'), el('p', 'Настройки подписок и тарифов VPN.')); root.append(who);
    if (data.summary) root.append(stats([['Пользователей', data.summary.users], ['Активных подписок', data.summary.active], ['Заказов в работе', data.summary.pending_orders]]));
    if (data.settings) {
      const settings = data.settings;
      const section = el('section', undefined, 'panel form');
      const details = check('Показывать ручные настройки подключения', settings.connection_details_enabled);
      const qr = check('Показывать QR-коды', settings.qr_enabled);
      const announcement = check('Показывать объявление в подписках', settings.vpn_announcement_enabled);
      const label = el('label', 'Текст объявления'), message = el('textarea');
      message.maxLength = 600; message.value = settings.vpn_announcement_text || ''; label.append(message);
      const state = feedback(), save = button('Сохранить настройки', node => busy(node, async () => {
        if (announcement.input.checked && !message.value.trim()) { message.focus(); throw new Error('Введите текст объявления.'); }
        let next;
        try {
          next = await api('/management/settings', {method: 'PUT', session: false, data: {
            verification_enabled: settings.verification_enabled === true, connection_details_enabled: details.input.checked,
            qr_enabled: qr.input.checked, vpn_announcement_enabled: announcement.input.checked,
            vpn_announcement_text: message.value.trim(), version: settings.version
          }});
        } catch (error) {
          if (error.status !== 409) throw error;
          if (valid()) { toast('Другой сотрудник изменил настройки. Загружаем текущие значения.'); await render(); }
          return;
        }
        settings.version = next.version;
        if (await refreshAccount() && valid()) state.textContent = 'Настройки сохранены.';
      }, state), 'primary');
      section.append(el('h2', 'Настройки Mini App'), details.wrap, qr.wrap, announcement.wrap, label, save, state);
      root.append(section);
    }
    const plans = el('section', undefined, 'panel'), head = el('div', undefined, 'panel-heading'); head.append(el('h2', 'Тарифы'));
    if (data.can_edit_plans) head.append(iconButton('plus', 'Добавить тариф', () => editPlan(null)));
    plans.append(head);
    for (const plan of data.plans || []) {
      const row = el('div', undefined, 'management-plan'), text = el('div'); text.append(el('strong', plan.name), el('small', plan.days + ' дней · ' + money(plan.stars) + ' · ' + money(plan.price, 'RUB') + (plan.enabled ? '' : ' · выключен'))); row.append(text);
      if (data.can_edit_plans) row.append(iconButton('edit', 'Изменить тариф ' + plan.name, () => editPlan(plan)));
      plans.append(row);
    }
    if (!(data.plans || []).length) plans.append(el('p', data.can_edit_plans ? 'Тарифов пока нет. Создайте первый.' : 'Просмотр тарифов недоступен этой роли.'));
    root.append(plans, button('Выйти из управления', node => busy(node, async () => { await request(base + '/api/admin/auth/logout', {method: 'POST', data: {}, session: false}); staff = null; if (valid()) await render(); }), 'danger'));
  }
  function editPlan(plan) {
    const context = sheet(plan ? 'Изменить тариф' : 'Новый тариф'), form = el('form', undefined, 'form'), state = feedback();
    const name = field('Название', 'text', plan?.name || ''), days = field('Срок, дней', 'number', plan?.days ?? 30), stars = field('Цена в Telegram Stars', 'number', plan?.stars ?? 100), rubles = field('Цена вне Telegram, ₽', 'number', plan?.price ?? 100), devices = field('Лимит дополнительных профилей', 'number', plan?.device_limit ?? 4), enabled = check('Показывать тариф', plan?.enabled ?? true);
    name.input.required = true; name.input.maxLength = 80;
    for (const [control, min, max] of [[days, 1, 3650], [stars, 0, 100000], [rubles, 0, 1000000], [devices, 0, 20]]) { control.input.required = true; control.input.min = String(min); control.input.max = String(max); control.input.step = '1'; }
    let id;
    if (!plan) { id = field('Код тарифа', 'text'); id.input.required = true; id.input.maxLength = 32; id.input.pattern = '[a-z][a-z0-9_-]*'; id.input.placeholder = 'month'; form.append(id.wrap); }
    form.append(name.wrap, days.wrap, stars.wrap, rubles.wrap, devices.wrap, enabled.wrap);
    const free = el('details'), limit = field('Лимит активаций · 0 без лимита', 'number', plan?.free_activation_limit ?? 0), traffic = field('Трафик на профиль, ГБ · 0 без лимита', 'number', plan?.free_traffic_gb ?? 0), auto = check('Автопродление бесплатного тарифа', plan?.free_auto_renew ?? false), renewals = field('Число автопродлений', 'number', plan?.free_max_renewals ?? 0);
    free.append(el('summary', 'Ограничения бесплатного тарифа'), el('p', 'Действуют только при цене 0 ₽ и 0 Stars.', 'field-help'));
    for (const [control, max] of [[limit, 1000000], [traffic, 10000], [renewals, 12]]) { control.input.min = '0'; control.input.max = String(max); control.input.step = '1'; control.input.required = true; }
    free.append(limit.wrap, traffic.wrap, auto.wrap, renewals.wrap); form.append(free);
    const save = el('button', 'Сохранить тариф', 'primary'); save.type = 'submit'; form.append(save, state); context.node.append(form);
    form.onsubmit = event => { event.preventDefault(); if (!form.reportValidity()) return; void busy(save, async () => {
      const payload = {name: name.input.value.trim(), days: Number(days.input.value), price: Number(rubles.input.value), stars: Number(stars.input.value), device_limit: Number(devices.input.value), enabled: enabled.input.checked, free_activation_limit: Number(limit.input.value), free_traffic_gb: Number(traffic.input.value), free_auto_renew: auto.input.checked, free_max_renewals: Number(renewals.input.value)};
      if (plan) payload.version = plan.version; else payload.id = id.input.value.trim();
      await api('/management/plans' + (plan ? '/' + encodeURIComponent(plan.id) : ''), {method: plan ? 'PUT' : 'POST', data: payload, session: false});
      if (!alive(context)) return; await refreshAccount(); closeSheet(); await render(); toast('Тариф сохранён');
    }, state); };
  }

  let incomingReferral = /^[a-f0-9]{24}$/.test(new URLSearchParams(location.search).get('ref') || '') ? new URLSearchParams(location.search).get('ref') : '';
  let launchFingerprint = '';
  // Store only a one-way launch digest and a completed referral-choice marker.
  // This is not a session credential and cannot be used to authenticate.
  const referralChoiceKey = 'pushok-vpn-referral-choice';
  async function fingerprintLaunch() {
    try { const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(tg?.initData || '')); launchFingerprint = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join(''); }
    catch { launchFingerprint = ''; }
  }
  function referralWasHandled() { try { return Boolean(launchFingerprint) && sessionStorage.getItem(referralChoiceKey) === launchFingerprint; } catch { return false; } }
  function clearReferral() {
    incomingReferral = '';
    try { if (launchFingerprint) sessionStorage.setItem(referralChoiceKey, launchFingerprint); } catch { /* Storage may be disabled in a WebView. */ }
    const url = new URL(location.href); url.searchParams.delete('ref'); history.replaceState(null, '', url);
  }
  function cleanLaunch() {
    const signed = new URLSearchParams(tg?.initData || ''), start = signed.get('start_param') || '', invite = /^(?:vpnref_|ref_|r_)([a-f0-9]{24})$/.exec(start);
    if (invite && !referralWasHandled()) incomingReferral = invite[1];
    const url = new URL(location.href);
    for (const key of [...url.searchParams.keys()]) if (key.startsWith('tgWebApp')) url.searchParams.delete(key);
    if (!/^#\/(?:home|plans|subscriptions|profile|leaders|referrals|payments|notifications|help|management)$/.test(url.hash)) url.hash = '/home';
    if (incomingReferral) { url.searchParams.set('ref', incomingReferral); url.hash = '/referrals'; }
    else if (['account', 'subscriptions'].includes(url.searchParams.get('view')) || ['account', 'subscriptions'].includes(start)) url.hash = '/subscriptions';
    else if (start === 'plans') url.hash = '/plans';
    history.replaceState(null, '', url);
  }
  function updateTelegramInsets() {
    if (!tg) return;
    const cap = value => Number.isFinite(Number(value)) ? Math.min(160, Math.max(0, Number(value))) : 0;
    document.documentElement.style.setProperty('--safe-top', (cap(tg.safeAreaInset?.top) + cap(tg.contentSafeAreaInset?.top)) + 'px');
    for (const side of ['bottom', 'left', 'right']) document.documentElement.style.setProperty('--safe-' + side, Math.max(cap(tg.safeAreaInset?.[side]), cap(tg.contentSafeAreaInset?.[side])) + 'px');
    document.body.dataset.telegramTheme = tg.colorScheme || 'dark';
    try { tg.setHeaderColor?.('#071625'); tg.setBackgroundColor?.('#071625'); } catch { /* Older Telegram keeps its own system colors. */ }
  }
  async function loadSDK() {
    if (window.Telegram?.WebApp) return window.Telegram.WebApp;
    await new Promise((resolve, reject) => {
      const script = el('script'); script.src = assets + 'vendor/telegram-web-app.baa788a6f686.js';
      const timer = setTimeout(() => { script.remove(); reject(new Error('Не удалось загрузить компонент Telegram. Проверьте соединение и повторите.')); }, 8000);
      script.onload = () => { clearTimeout(timer); if (window.Telegram?.WebApp) resolve(); else reject(new Error('Компонент Telegram недоступен.')); };
      script.onerror = () => { clearTimeout(timer); script.remove(); reject(new Error('Не удалось загрузить компонент Telegram. Проверьте соединение и повторите.')); }; document.head.append(script);
    }); return window.Telegram.WebApp;
  }
  let sdkBound = false;
  async function start() {
    if (authBusy) return; authBusy = true; $('retry-login').disabled = true; $('retry-login').hidden = true;
    $('entry-title').textContent = 'Пушок готовит кабинет…'; $('entry-status').textContent = 'Проверяем вход через Telegram.'; $('entry').dataset.failed = 'false';
    try {
      tg = await loadSDK();
      if (!sdkBound) {
        sdkBound = true; tg.ready?.(); tg.expand?.(); updateTelegramInsets(); tg.BackButton?.onClick?.(goBack);
        for (const event of ['themeChanged', 'safeAreaChanged', 'contentSafeAreaChanged', 'viewportChanged']) tg.onEvent?.(event, updateTelegramInsets);
      }
      await fingerprintLaunch(); cleanLaunch();
      publicConfig = await api('/config', {session: false});
      const bot = safeUrl(publicConfig.bot_url); if (bot) { $('open-bot').href = bot; $('open-bot').hidden = false; }
      if (!tg.initData) { lock('Откройте Mini App из Telegram-бота Pushok VPN. Здесь можно ознакомиться с условиями и связаться с поддержкой.'); return; }
      await request(base + '/api/auth/vpn-miniapp', {method: 'POST', data: {init_data: tg.initData, defer_access: Boolean(incomingReferral)}, session: false});
      if (!(await refreshAccount())) return;
      ready = true; $('entry').hidden = true; $('workspace').hidden = false; $('bottom-nav').hidden = false; $('refresh').hidden = false;
      $('entry-status').textContent = ''; $('open-bot').hidden = true;
      await render(); void readNotifications().catch(() => {});
    } catch (error) { lock(error.message || 'Вход не завершён. Закройте Mini App и откройте заново.'); }
    finally { authBusy = false; $('retry-login').disabled = false; }
  }

  $('notification-shortcut').prepend(icon('mail'));
  $('back').replaceChildren(icon('back')); $('refresh').replaceChildren(icon('refresh')); $('close-sheet').replaceChildren(icon('close'));
  $('back').onclick = goBack; $('close-sheet').onclick = closeSheet; $('retry-login').onclick = start;
  document.querySelector('.skip-link').addEventListener('click', event => { event.preventDefault(); $('screen').focus(); });
  $('sheet').addEventListener('close', () => { if (!$('sheet').open) { clearSheet(); syncBack(); } });
  $('refresh').onclick = () => busy($('refresh'), async () => { if (await refreshAccount()) { leadersCache = null; await render(); void readNotifications().catch(() => {}); toast('Данные обновлены'); } });
  window.addEventListener('hashchange', () => { if (ready) void render(); });
  document.addEventListener('click', event => {
    const link = event.target.closest('a'); if (!link || event.defaultPrevented || !tg?.openTelegramLink) return;
    const url = safeUrl(link.href); if (!url) return;
    const parsed = new URL(url); if (parsed.protocol === 'https:' && parsed.hostname === 't.me') { event.preventDefault(); tg.openTelegramLink(url); }
  });
  document.addEventListener('visibilitychange', () => {
    if (!ready) return;
    if (document.hidden) { for (const control of flowButtons) control.clear(); return; }
    const refresh = pendingOrder && $('sheet').open
      ? refreshOrder({id: sheetId, epoch: generation, node: $('sheet-body')}, pendingOrder, 0, true)
      : refreshVisibleAccess();
    void refresh.catch(() => {}).finally(() => {
      for (const control of flowButtons) void control.prepare();
    });
    void readNotifications().catch(() => {});
  });
  window.addEventListener('pageshow', () => { for (const control of flowButtons) void control.prepare(); });
  window.addEventListener('pagehide', () => { for (const control of flowButtons) control.clear(); closeSheet(); for (const controller of pendingControllers) controller.abort(); });
  mountNav(); void start();
})();
