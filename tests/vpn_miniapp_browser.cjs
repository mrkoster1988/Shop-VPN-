// Standalone VPN Mini App browser regression. All people, orders, signatures
// and payment callbacks below are synthetic; no Telegram or VPN service is called.
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const root = path.resolve(__dirname, '..');
const output = process.env.VPN_MINIAPP_UI_OUTPUT || '/tmp/pushok-vpn-miniapp-ui';
fs.mkdirSync(output, {recursive: true});
const origin = 'https://pushok.test';
const rawLaunch = 'auth_date=1900000000&hash=synthetic_signature_only&user=%7B%22id%22%3A1234%7D';
const referral = 'a'.repeat(24);
const testTicketUrl = 'https://pushok.shop/flow/connect#ticket=pv1.' + 'q'.repeat(43);
const now = Math.floor(Date.now() / 1000);
const plan = {id: 'month', name: 'Месяц', price: 140, stars: 140, days: 30, version: 4, device_limit: 4, enabled: true, free_activation_limit: 0, free_traffic_gb: 0, free_auto_renew: false, free_max_renewals: 0};
const newCatalog = () => ({currency: 'XTR', sale_notice: 'Продажа этого подключения приостановлена.', payment_available: true, payment_policy_version: 3, protocols: [{id: 'wg', name: 'WireGuard', available: true}, {id: 'xui', name: 'VLESS', available: true}], plans: [{...plan}, {...plan, id: 'quarter', name: 'Три месяца', days: 90, price: 390, stars: 390}], support: 'Поддержка тестового сервиса', terms: 'Условия тестовой покупки'});
const newReferrals = () => ({policy: {enabled: true, days: 7, min_stars: 50, min_rub: 100, version: 2}, can_share: true, can_bind: false, url: null, balance_days: 7, earned_days: 7, spent_days: 0, invited: 3, rewarded: 1, history: []});

async function fixture(browser, options = {}) {
  const base = options.rootPath ? '' : '/shop';
  const page = await browser.newPage({viewport: {width: options.width || 390, height: 844}, reducedMotion: 'reduce'});
  const state = {calls: [], errors: [], unexpected: [], staff: false, expired: false, flow: false, order: options.order || null, noticesRead: false,
    profile: {verification_enabled: true, connection_details_enabled: Boolean(options.manual), qr_enabled: Boolean(options.manual), id: 1, telegram_id: 1234, registered_at: 1704067200, display_name: options.longName ? 'ОченьДлинноеИмяБезПробеловДляПроверкиМобильногоИнтерфейсаПушок' : 'Тестовый пользователь', avatar_url: '', phone_verified: false, allow_public: false},
    referrals: newReferrals(), catalog: newCatalog(), subscriptions: options.empty ? [] : [{id: 'sub-test', protocol: 'wg', state: 'active', primary_key_state: 'active', expires: now + 864000, device_limit: 4}], leaders: options.empty ? [] : [{rank: 1, display_name: 'Участник теста', invited: 3, phone_verified: true}], releaseMe: null};
  state.settings = {verification_enabled: true, connection_details_enabled: Boolean(options.manual),
    qr_enabled: Boolean(options.manual), version: 1};
  if (options.referral) { state.referrals.can_bind = true; state.referrals.can_share = false; state.referrals.balance_days = 0; state.subscriptions = []; }
  if (options.subscriptions) state.subscriptions = options.subscriptions;
  if (options.webPlategaStatus) state.catalog.web_platega_status = options.webPlategaStatus;

  page.on('pageerror', error => state.errors.push(error.message));
  await page.addInitScript(({launch, noTelegram}) => {
    window.__flowLinks = []; window.__invoiceCalls = []; window.__telegramLinks = []; window.__backVisible = false;
    window.Telegram = {WebApp: {initData: noTelegram ? '' : launch, colorScheme: 'dark', safeAreaInset: {top: 20, bottom: 20}, contentSafeAreaInset: {top: 12, bottom: 0},
      ready() {}, expand() {}, setHeaderColor() {}, setBackgroundColor() {}, onEvent() {}, isVersionAtLeast() {return true;},
      BackButton: {show() {window.__backVisible = true;}, hide() {window.__backVisible = false;}, onClick(fn) {window.__back = fn;}},
      openLink(url) {window.__flowLinks.push({url, active: navigator.userActivation.isActive});},
      openTelegramLink(url) {window.__telegramLinks.push(url);},
      openInvoice(url, callback) {window.__invoiceCalls.push(url); window.__finishInvoice = callback;},
      requestContact(callback) {callback(true);}, addToHomeScreen() {window.__shortcutAdded = true;}
    }};
  }, {launch: options.signedReferral ? rawLaunch + '&start_param=vpnref_' + referral : rawLaunch, noTelegram: options.noTelegram});
  await page.route('**/*', async route => {
    const req = route.request(), url = new URL(req.url()), p = options.rootPath ? '/shop' + url.pathname : url.pathname, method = req.method();
    if (url.origin !== origin) { state.unexpected.push(url.href); return route.abort(); }
    if (p === '/shop/vpn') return route.fulfill({contentType: 'text/html', body: fs.readFileSync(path.join(root, 'app/static/vpn-miniapp.html'), 'utf8').replaceAll('__BASE_PATH__', base).replaceAll('__BANK_REVIEW_MARKER__', '')});
    if (p.startsWith('/shop/static/')) {
      if (p.endsWith('telegram-web-app.baa788a6f686.js')) return route.fulfill({contentType: 'text/javascript', body: ''});
      const rel = p.slice('/shop/static/'.length), local = path.join(root, 'app/static', rel);
      if (!local.startsWith(path.join(root, 'app/static') + path.sep) || !fs.existsSync(local)) { state.unexpected.push(p); return route.abort(); }
      const types = {'.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.webp': 'image/webp', '.svg': 'image/svg+xml'};
      return route.fulfill({contentType: types[path.extname(local)] || 'text/plain', body: fs.readFileSync(local)});
    }
    if (p.startsWith('/shop/vpn/legal/')) return route.fulfill({contentType: 'text/html', body: '<h1>Тестовый документ</h1>'});
    const body = method === 'GET' ? null : req.postDataJSON(); state.calls.push({p, method, body});
    if (p === '/shop/api/auth/vpn-miniapp') { state.expired = false; return route.fulfill({json: {ok: true}}); }
    if (p === '/shop/api/auth/vpn-miniapp/logout') { state.expired = true; return route.fulfill({json: {ok: true}}); }
    if (p === '/shop/api/admin/auth/login') { state.staff = true; return route.fulfill({json: {ok: true}}); }
    if (p === '/shop/api/admin/auth/logout') { state.staff = false; return route.fulfill({json: {ok: true}}); }
    const api = p.replace('/shop/api/vpn-miniapp', '');
    if (api === '/config') return route.fulfill(options.configFailure ? {status: 503, json: {detail: 'Test configuration unavailable'}} : {json: {name: 'Pushok VPN', bot_url: 'https://t.me/pushok_vpn_test_bot', terms: 'Условия теста', support: 'Поддержка теста'}});
    if (state.expired) return route.fulfill({status: 401, json: {detail: 'Сессия завершена'}});
    if (api === '/me') {
      if (state.delayMe) { const snapshot = {id: 1, telegram_id: 1234, subscriptions: state.subscriptions, orders: state.order ? [state.order] : [], referrals: state.referrals}; await new Promise(resolve => {state.releaseMe = resolve; state.onMeDelayed?.();}); return route.fulfill({json: snapshot}).catch(() => {}); }
      return route.fulfill({json: {id: 1, telegram_id: 1234, subscriptions: state.subscriptions, orders: state.order ? [state.order] : [], referrals: state.referrals}});
    }
    if (api === '/catalog') return route.fulfill({json: state.catalog});
    if (api === '/profile') { if (method === 'PATCH') Object.assign(state.profile, body); return route.fulfill({json: state.profile}); }
    if (api === '/profile/avatar') return options.noAvatar ? route.fulfill({status: 404}) : route.fulfill({
      contentType: 'image/webp', body: fs.readFileSync(path.join(root, 'app/static/vpn/pushok-pencil.webp'))});
    if (api === '/profile/verification/request') return route.fulfill({json: {ok: true, expires: now + 300}});
    if (api === '/leaders') return route.fulfill({json: {month: '2026-11', items: state.leaders, own_count: 3}});
    if (api === '/referrals') return route.fulfill({json: state.referrals});
    if (api === '/referrals/code') { state.referrals.url = 'https://t.me/pushok_vpn_test_bot?start=vpnref_' + referral; return route.fulfill({json: state.referrals}); }
    if (api === '/referrals/bind') { state.referrals.bound = {rewarded: false}; state.referrals.can_bind = false; return route.fulfill({json: state.referrals}); }
    if (api === '/access/start') return route.fulfill({json: {ok: true}});
    if (api === '/notifications') return route.fulfill({json: {items: options.empty ? [] : [{id: 'order:test', title: 'Тестовое событие', text: 'Заказ ожидает оплаты.', created: null, unread: !state.noticesRead, view: 'history'}], unread: options.empty || state.noticesRead ? 0 : 1}});
    if (api === '/notifications/read') { state.noticesRead = true; return route.fulfill({json: {ok: true}}); }
    if (api === '/orders' && method === 'POST') { state.order = {id: 'order-test', protocol: 'wg', plan_name: 'Месяц', days: 30, amount: 140, currency: 'XTR', method: 'stars', status: 'pending', payment_url: 'https://t.me/$fixture_invoice', created: now, progress: {message: 'Ожидаем оплату'}}; return route.fulfill({json: state.order}); }
    if (api === '/orders/order-test') {
      const snapshot = structuredClone(state.order);
      if (state.delayOrder) await new Promise(resolve => { state.releaseOrder = resolve; state.onOrderDelayed(); });
      return route.fulfill({json: snapshot});
    }
    if (api === '/subscriptions/sub-test/config') return route.fulfill({json: {protocol: 'wg', config: '[Interface]\nPrivateKey = synthetic_not_a_key\nAddress = 192.0.2.1/32'}});
    if (api === '/subscriptions/sub-test/qr') return route.fulfill({contentType: 'image/png', body: Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aQ1cAAAAASUVORK5CYII=', 'base64')});
    if (api === '/subscriptions/sub-test/flow/connect' && method === 'POST') {
      if (options.flowFailure) return route.fulfill({status: 503, json: {detail: 'Flow временно недоступен'}});
      return route.fulfill({json: {url: testTicketUrl, expires_at: Math.floor(Date.now()/1000) + 120}});
    }
    if (api === '/management') return route.fulfill(state.staff ? {json: {actor: {role: 'owner', role_label: 'Владелец', email: 'staff@example.test'}, summary: {users: 5, active: 3, pending_orders: 1}, plans: state.catalog.plans, can_edit_plans: true, settings: state.settings}} : {status: 401, json: {detail: 'Войдите как сотрудник'}});
    if (api === '/management/settings' && method === 'PUT' && state.staff) {
      state.settings = {...body, version: state.settings.version + 1};
      Object.assign(state.profile, state.settings);
      return route.fulfill({json: state.settings});
    }
    if (api.startsWith('/management/plans') && ['PUT', 'POST'].includes(method)) return route.fulfill({json: {...body, version: 5}});
    state.unexpected.push(method + ' ' + p); return route.fulfill({status: 404, json: {detail: 'Unexpected test API'}});
  });
  await page.goto(origin + base + '/vpn' + (options.query || '') + (options.launchHash ? '#tgWebAppData=should_disappear' : ''));
  if (options.configFailure) await page.getByText('Test configuration unavailable', {exact: true}).waitFor();
  else if (options.noTelegram) await page.locator('#entry-status').filter({hasText: 'Откройте Mini App'}).waitFor();
  else await page.locator('#workspace:not([hidden])').waitFor();
  return {page, state, close: () => page.close()};
}
async function screen(page, route) {
  await page.evaluate(value => {location.hash = '/' + value;}, route);
  await page.locator('[data-screen="' + route + '"]').waitFor();
  await page.waitForFunction(() => !document.querySelector('#workspace .loading-line'));
}
async function noOverflow(page, label) {
  const result = await page.evaluate(() => ({width: innerWidth, doc: document.documentElement.scrollWidth, offenders: [...document.querySelectorAll('body *')].map(node => {const r = node.getBoundingClientRect(); return {tag: node.tagName, id: node.id, cls: typeof node.className === 'string' ? node.className : '', left: r.left, right: r.right, width: r.width};}).filter(r => r.width && (r.left < -1 || r.right > innerWidth + 1)).slice(0, 8)}));
  assert.equal(result.doc <= result.width, true, label + ': ' + JSON.stringify(result));
}
async function helpDocuments(page, base = '/shop') {
  await page.getByLabel('Помощь и документы', {exact: true}).click();
  const menu = page.locator('#top-help .help-documents');
  for (const [name, path] of [['Политика конфиденциальности', 'privacy'], ['Пользовательское соглашение', 'terms'], ['Помощь и поддержка', 'support']]) {
    const link = menu.getByRole('link', {name, exact: true});
    assert.equal(await link.isVisible(), true);
    assert.equal(await link.getAttribute('href'), base + '/vpn/legal/' + path);
    assert.equal(await link.getAttribute('target'), '_blank');
    assert.equal(await link.getAttribute('rel'), 'noopener noreferrer');
    assert.ok((await link.boundingBox()).height >= 44, 'Document link has a touch target');
  }
  await noOverflow(page, 'Top help documents');
}

(async () => {
  const installedChromium = chromium.executablePath();
  const executablePath = process.env.PLAYWRIGHT_EXECUTABLE_PATH || (fs.existsSync(installedChromium) ? installedChromium : undefined);
  const browser = await chromium.launch({headless: true, args: ['--no-sandbox'], ...(executablePath ? {executablePath} : {})});
  const checked = [];
  try {
    for (const [status, caption, method, paymentName] of [
      ['pending', 'Ожидает подключения', 'platega', 'Platega'],
      ['paused', 'Приём платежей приостановлен', 'stars', 'Telegram Stars'],
      ['configured', 'Настроено в магазине', 'manual', 'Ручная оплата'],
      [undefined, 'Статус уточняется', 'sbp', 'СБП'],
      ['future', 'Статус уточняется', 'legacy', null]
    ]) {
      const {page, state} = await fixture(browser, {width: 320, webPlategaStatus: status, order: {
        id: 'order-test', plan_name: 'Месяц', amount: 140, currency: method === 'stars' ? 'XTR' : 'RUB',
        method, status: 'pending', created: now
      }});
      try {
        for (const route of ['plans', 'payments']) {
          await screen(page, route);
          const panel = page.locator('#workspace aside').filter({hasText: 'СБП через Platega в веб-магазине'});
          assert.equal(await panel.getByText(caption, {exact: true}).isVisible(), true);
          assert.equal(await panel.locator('a, button, input, [tabindex]').count(), 0);
          await noOverflow(page, route + ' with web payment status');
        }
        const card = page.locator('#workspace article');
        if (paymentName) assert.equal(await card.getByText(paymentName, {exact: true}).isVisible(), true);
        assert.equal(await card.getByText('Platega', {exact: true}).count(), Number(method === 'platega'));
        await card.getByRole('button').click();
        const dialog = page.getByRole('dialog');
        await dialog.getByText('Заказ order-test', {exact: true}).waitFor();
        if (paymentName) assert.equal(await dialog.getByText(paymentName, {exact: true}).isVisible(), true);
        assert.equal(await dialog.getByText('Platega', {exact: true}).count(), Number(method === 'platega'));
        assert.equal(await dialog.getByRole('button', {name: /оплатить/i}).count(), 0);
        assert.deepEqual(state.unexpected, []); assert.deepEqual(state.errors, []);
      } finally {await page.close();}
    }
    checked.push('web-platega-status-and-order-methods');
    {
      const {page, state} = await fixture(browser, {order: {
        id: 'order-test', protocol: 'wg', plan_name: 'Месяц', amount: 140, currency: 'XTR', method: 'stars',
        status: 'pending', payment_url: 'https://t.me/$fixture_invoice', created: now
      }});
      try {
        await screen(page, 'payments');
        await page.getByRole('button', {name: 'Оплатить', exact: true}).click();
        await page.getByRole('button', {name: 'Проверить статус'}).waitFor();
        // First delay an old order response, then the account refresh for a paid order.
        for (const [hold, status, label] of [['Order', 'paid', 'Оплачено · готовим доступ'], ['Me', 'active', 'Доступ выдан']]) {
          state['delay' + hold] = true;
          const blocked = new Promise(resolve => { state['on' + hold + 'Delayed'] = resolve; });
          const manual = await page.getByRole('button', {name: 'Проверить статус'}).elementHandle();
          await manual.click(); await blocked;
          state['delay' + hold] = false;
          state.order.status = status;
          try {
            await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
            await page.getByText(label, {exact: true}).waitFor({timeout: 3000});
          } finally { state['release' + hold](); }
          // The old manual handler re-enables its own detached button after completing.
          await page.waitForFunction(node => !node.disabled, manual);
          assert.equal(await page.getByText(label, {exact: true}).isVisible(), true);
        }
        await page.getByRole('button', {name: 'Открыть подписки'}).waitFor();
        assert.deepEqual(state.errors, []); assert.deepEqual(state.unexpected, []);
        checked.push('overlapping-order-reads-preserve-confirmed-status');
      } finally { state.releaseOrder?.(); state.releaseMe?.(); await page.close(); }
    }
    {
      const {page, state} = await fixture(browser, {manual: true});
      const resume = () => page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
      try {
        const [sub] = state.subscriptions;
        await page.getByRole('button', {name: 'Подключить', exact: true}).click();
        state.subscriptions = [{...sub, state: 'revoked'}];
        await resume();
        await page.getByRole('button', {name: 'Выбрать тариф', exact: true}).waitFor({timeout: 3000});

        await screen(page, 'subscriptions');
        await page.getByText('Отозвана', {exact: true}).waitFor();
        // A slow foreground response for the revoked state may arrive after access is restored.
        state.delayMe = true;
        const delayed = new Promise(resolve => { state.onMeDelayed = resolve; });
        await resume(); await delayed;
        state.delayMe = false; state.subscriptions = [sub];
        await resume();
        const connect = page.getByRole('button', {name: 'Подключить в Flow', exact: true});
        await connect.waitFor({timeout: 3000});
        const olderRead = page.waitForResponse(response => response.url().endsWith('/vpn-miniapp/me'));
        state.releaseMe(); await olderRead;
        await connect.click({timeout: 3000});
        assert.deepEqual(await page.evaluate(() => window.__flowLinks),
          Array(2).fill({url: testTicketUrl, active: true}));
        assert.equal(state.calls.filter(call => call.p.endsWith('/api/auth/vpn-miniapp')).length, 1);

        await page.getByRole('button', {name: 'Настройки и QR-код', exact: true}).click();
        const copyConfig = page.getByRole('button', {name: 'Скопировать настройки'});
        await copyConfig.focus();
        state.subscriptions = [{...sub, tariff_name: 'Новый тариф'}];
        await resume();
        const tariff = page.locator('.subscription-terms').getByText('Новый тариф', {exact: true});
        await tariff.waitFor({state: 'attached', timeout: 3000});
        assert.equal(await copyConfig.evaluate(node => document.activeElement === node), true);
        await page.locator('#close-sheet').click();
        await tariff.waitFor();
        assert.deepEqual(state.errors, []); assert.deepEqual(state.unexpected, []);
        checked.push('resume-revoked-restored-and-open-settings');
      } finally {state.releaseMe?.(); await page.close();}
    }
    {
      const {page, state} = await fixture(browser, {width: 320, query: '?view=subscriptions'});
      try {
        await page.locator('.subscription-card').waitFor();
        assert.equal(await page.locator('.tariff-picker').count(), 0);
        assert.equal(await page.locator('#app-documents').isVisible(), false);
        await helpDocuments(page);
        await page.screenshot({path: path.join(output, 'vpn-subscriptions-help-320.png'), fullPage: true});
        await page.getByLabel('Помощь и документы', {exact: true}).click();
        assert.equal(await page.getByRole('link', {name: 'Скачать Pushok Flow для Android'}).count(), 1);
        assert.equal(await page.getByRole('button', {name: 'iPhone — в разработке'}).isDisabled(), true);
        await page.getByRole('button', {name: 'Продлить подписку', exact: true}).click();
        await page.locator('[data-screen="plans"]').waitFor();
        const picker = page.locator('.tariff-picker'), choices = picker.getByRole('radio');
        await choices.first().waitFor();
        assert.equal(await choices.count(), 2);
        assert.equal(await picker.getByText(state.catalog.sale_notice).count(), 0);
        assert.equal(await choices.first().isChecked(), true);
        await choices.last().check();
        assert.equal(await choices.first().isChecked(), false);
        assert.equal(state.calls.filter(call => call.method === 'POST' && call.p.endsWith('/orders')).length, 0);
        const assets = await picker.locator('.flow-tariff').evaluateAll(async cards => {
          return Promise.all(cards.map(async card => {
            const url = getComputedStyle(card).backgroundImage.match(/url\("(.*?)"\)/)[1];
            const img = new Image(); img.src = url; await img.decode();
            return [new URL(url).pathname.split('/').pop(), img.naturalWidth > 100];
          }));
        });
        assert.deepEqual(assets, [['flow-map.webp', true], ['flow-stars.webp', true]]);
        await noOverflow(page, 'Flow tariff choices @ 320');
        await picker.getByRole('button', {name: 'Продлить', exact: true}).click();
        const until = new Date((state.subscriptions[0].expires + 90 * 86400) * 1000)
          .toLocaleDateString('ru-RU', {timeZone: 'Europe/Moscow', day: 'numeric', month: 'long', year: 'numeric'});
        await picker.getByText('После продления до ' + until, {exact: true}).waitFor();
        const dialog = page.getByRole('dialog');
        await dialog.getByText(until, {exact: true}).waitFor();
        await dialog.getByText('Три месяца', {exact: true}).waitFor();
        await dialog.getByText('390 ★', {exact: true}).waitFor();
        state.catalog.web_platega_status = 'configured';
        await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
        await page.locator('#web-platega-status').filter({hasText: 'Настроено в магазине'}).waitFor();
        assert.equal(await choices.last().isChecked(), true);
        assert.equal(await dialog.isVisible(), true);
        await dialog.getByRole('button', {name: 'Закрыть', exact: true}).click();
        await screen(page, 'subscriptions');
        await page.locator('.subscription-mail').click();
        await page.locator('[data-screen="notifications"]').waitFor();
        assert.deepEqual(state.errors, []); assert.deepEqual(state.unexpected, []);
        checked.push('subscription-downloads-renewal-date-and-personal-history');
      } finally {await page.close();}
    }
    {
      const {page} = await fixture(browser, {query: '?view=subscriptions', subscriptions: [
        {id: 'premium', protocol: 'wg', state: 'active', expires: 253402214400, device_limit: 0}
      ]});
      try {
        await page.locator('.subscription-card.premium').getByText('Бессрочно', {exact: true}).waitFor();
        assert.equal(await page.locator('.tariff-picker').count(), 0);
        assert.equal(await page.getByRole('button', {name: /Продлить|бонусные дни/}).count(), 0);
        await screen(page, 'plans');
        assert.equal(await page.getByRole('button', {name: 'WireGuard', exact: true}).count(), 0);
        await page.getByText('Для VLESS нужен отдельный VPN-клиент.', {exact: false}).waitFor();
        checked.push('permanent-access-excludes-paid-and-bonus-renewals');
      } finally {await page.close();}
    }
    {
      const {page} = await fixture(browser, {query: '?view=subscriptions', subscriptions: [
        {id: 'revoked', protocol: 'wg', state: 'revoked', expires: now + 86400, revoked_at: now - 60},
        {id: 'legacy-order', protocol: 'xui', state: 'expired', expires: 0, last_order_expires_at: now - 86400},
        {id: 'legacy-grant', protocol: 'vmess', state: 'pending', expires: 0, grant_expires_at: now + 86400}
      ]});
      try {
        const dates = page.locator('.subscription-terms');
        await dates.first().waitFor();
        assert.match(await dates.nth(0).innerText(), /Отозвана .+ мск/);
        assert.match(await dates.nth(1).innerText(), /По последнему заказу до .+ мск/);
        assert.match(await dates.nth(2).innerText(), /По записи автовыдачи до .+ мск/);
        checked.push('subscription-terms-and-legacy-expiry-fallbacks');
      } finally {await page.close();}
    }
    {
      const {page} = await fixture(browser, {width: 320, query: '?view=subscriptions', subscriptions: [
        {id: 'sub-test', protocol: 'wg', state: 'active', expires: now + 86400, tariff_name: 'Тариф семьи',
          device_limit: 0, last_seen: now - 20, received: 1024, sent: 0},
        {id: 'vmess-test', protocol: 'vmess', state: 'active', expires: now + 86400, device_limit: 3}
      ]});
      try {
        const cards = page.locator('.subscription-card');
        await cards.first().getByText('Тариф семьи').waitFor();
        assert.equal(await cards.first().locator('.avatar-vpn').count(), 1);
        assert.equal(await cards.last().locator('.avatar-vpn').count(), 0);
        assert.deepEqual(await cards.first().locator('.subscription-facts dd').allTextContents(), ['1 КБ','0 Б','0']);
        assert.deepEqual(await cards.last().locator('.subscription-facts dd').allTextContents(), ['—','—','3']);
        await screen(page, 'plans');
        await page.locator('.plan.long-term').getByText('130 ★ за 30 дней').waitFor();
        await noOverflow(page, 'MTProxy tariff and subscription metrics @ 320');
        await screen(page, 'home');
        await page.locator('.connect-button').getByText('Подключить', {exact: true}).waitFor();
        await page.locator('.connect-button').click();
        assert.deepEqual(await page.evaluate(() => window.__flowLinks), [{url: testTicketUrl, active: true}]);
        checked.push('subscription-activity-and-tariffs');
      } finally {await page.close();}
    }
    {
      const {page} = await fixture(browser, {noAvatar: true});
      try {
        await page.locator('#profile-shortcut .avatar-face').getByText('ТП', {exact: true}).waitFor();
        assert.equal(await page.locator('#profile-shortcut .avatar img').count(), 0);
        await screen(page, 'profile');
        await page.locator('.profile-identity .avatar-face').getByText('ТП', {exact: true}).waitFor();
        checked.push('avatar-fallback');
      } finally {await page.close();}
    }
    for (const width of [320, 390, 768]) {
      const {page, state} = await fixture(browser, {width, longName: true, launchHash: true});
      try {
        await page.waitForFunction(() => !document.querySelector('#workspace .loading-line'));
        assert.equal(new URL(page.url()).hash, '#/home');
        assert.deepEqual(await page.locator('#bottom-nav a').allTextContents(), ['Главная', 'Подписки', 'Тарифы', 'Профиль']);
        assert.equal(await page.locator('.home-shortcuts').count(), 0);
        assert.equal(await page.locator('.home-leaders').count(), 0);
        assert.equal(state.calls.filter(call => call.p.endsWith('/leaders')).length, 0);
        for (const selector of ['#profile-shortcut .avatar img', '.profile-identity .avatar img']) {
          if (selector.startsWith('.profile')) await screen(page, 'profile');
          const image = page.locator(selector); await image.waitFor();
          const box = await image.boundingBox();
          assert.deepEqual([box.width, box.height], [48, 48]);
        }
        await screen(page, 'home');
        assert.equal(await page.locator('.connect-button').isVisible(), true);
        assert.equal(await page.locator('.connect-button strong').evaluate(label => {
          const text = document.createRange(); text.selectNodeContents(label); return text.getClientRects().length;
        }), 1);
        assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--safe-top')), '32px');
        assert.equal(await page.locator('script[src*="/app.js"]').count(), 0);
        await page.screenshot({path: path.join(output, 'vpn-home-' + width + '.png'), fullPage: true});
        for (const route of ['home', 'plans', 'subscriptions', 'profile', 'leaders', 'referrals', 'payments', 'notifications', 'help', 'management']) {
          await screen(page, route); await noOverflow(page, route + ' @ ' + width);
          if (width === 390) await page.screenshot({path: path.join(output, 'vpn-' + route + '.png'), fullPage: true});
        }
        await screen(page, 'profile');
        assert.equal(await page.locator('.profile-identity .verified-badge').count(), 0);
        await page.getByText('С нами с 1 января 2024 г.').waitFor();
        assert.equal(await page.getByRole('link', {name: 'Вход для сотрудников'}).count(), 0);
        await page.getByText('Имя и приватность', {exact: true}).click();
        await page.getByLabel('Показывать мой профиль в рейтинге приглашений').check();
        await page.getByRole('button', {name: 'Сохранить профиль', exact: true}).click();
        await page.getByText('Профиль сохранён.', {exact: true}).waitFor(); assert.equal(state.profile.allow_public, true);
        await screen(page, 'leaders');
        await page.locator('.leader-podium .podium-person[data-rank="1"] .avatar.place-1').waitFor();
        assert.equal(await page.locator('.leader-podium .verified-badge, .leader-podium .avatar-vpn').count(), 0);
        await screen(page, 'help'); await page.getByText('Для сотрудников', {exact: true}).click();
        await page.getByRole('link', {name: 'Вход для сотрудников'}).waitFor();
        await screen(page, 'referrals'); await page.getByRole('button', {name: 'Создать ссылку'}).click(); await page.getByText('Поделиться в Telegram', {exact: true}).waitFor();
        await screen(page, 'notifications'); await page.getByRole('button', {name: 'Прочитать все'}).click(); await page.getByText('Непрочитанных: 0', {exact: true}).waitFor();
        assert.equal(await page.locator('.notice-card time').count(), 0);
        await screen(page, 'management'); await page.getByLabel('Email сотрудника').fill('staff@example.test'); await page.getByLabel('Пароль', {exact: true}).fill('synthetic-password-only'); await page.getByRole('button', {name: 'Войти в управление'}).click();
        await page.getByText('Владелец', {exact: true}).waitFor(); await page.getByRole('button', {name: 'Изменить тариф Месяц', exact: true}).click(); await page.getByLabel('Название', {exact: true}).fill('Обновлённый месяц'); await noOverflow(page, 'plan editor @ ' + width); await page.getByRole('button', {name: 'Сохранить тариф', exact: true}).click(); await page.getByText('Тариф сохранён', {exact: true}).waitFor();
        assert.equal(state.calls.find(call => call.p.endsWith('/management/plans/month') && call.method === 'PUT').body.version, 4);
        await page.getByLabel('Показывать QR-коды').check();
        await page.getByLabel('Показывать объявление в подписках').check();
        await page.getByLabel('Текст объявления').fill('Сообщение для подписчиков');
        await page.getByRole('button', {name: 'Сохранить настройки', exact: true}).click();
        await page.getByText('Настройки сохранены.', {exact: true}).waitFor();
        assert.equal(state.settings.vpn_announcement_text, 'Сообщение для подписчиков');
        await screen(page, 'subscriptions');
        await page.locator('.vpn-announcement').getByText('Сообщение для подписчиков', {exact: true}).waitFor();
        await page.getByRole('button', {name: 'QR-код', exact: true}).click();
        await page.waitForFunction(() => document.querySelector('.config-qr')?.naturalWidth > 0);
        const dialog = page.getByRole('dialog');
        assert.equal(await dialog.locator('textarea, a[download]').count(), 0);
        assert.equal(state.calls.filter(call => /\/subscriptions\/[^/]+\/(config|download)$/.test(call.p)).length, 0);
        await page.locator('#close-sheet').click();
        await screen(page, 'management');
        await page.getByLabel('Показывать QR-коды').uncheck();
        assert.equal(await page.getByLabel('Верификация профиля').count(), 0, 'Verification is not configurable in user-facing settings');
        await page.getByLabel('Показывать ручные настройки подключения').check();
        await page.getByRole('button', {name: 'Сохранить настройки', exact: true}).click();
        await page.getByText('Настройки сохранены.', {exact: true}).waitFor();
        assert.equal(state.settings.verification_enabled, true, 'Saving visible settings preserves the existing server verification flag');
        await screen(page, 'profile');
        await page.getByRole('button', {name: 'Подтвердить номер'}).waitFor();
        await screen(page, 'subscriptions');
        await page.getByRole('button', {name: 'Настройки подключения', exact: true}).click();
        await page.getByRole('button', {name: 'Скопировать настройки'}).waitFor();
        assert.equal(await page.getByRole('button', {name: 'Показать QR-код'}).count(), 0);
        assert.deepEqual(state.errors, []); assert.deepEqual(state.unexpected, []); checked.push('screens-' + width);
      } finally {await page.close();}
    }
    {
      const {page, state} = await fixture(browser, {query: '?view=subscriptions'});
      try {
        await page.locator('[data-screen="subscriptions"]').waitFor();
        await page.getByRole('button', {name: 'Подключить в Flow', exact: true}).click();
        const handoff = await page.evaluate(() => window.__flowLinks);
        assert.deepEqual(handoff, [{url: testTicketUrl, active: true}], 'A single foreground tap dispatches a trusted App Link');
        assert.equal(await page.locator('#sheet').isVisible(), false);
        assert.equal(await page.getByRole('button', {name: 'Настройки и QR-код', exact: true}).count(), 0);
        await screen(page, 'plans'); await page.getByRole('button', {name: 'Продлить', exact: true}).first().click();
        await page.getByLabel('Принимаю условия продажи и политику конфиденциальности').check(); await page.getByRole('button', {name: 'Перейти к оплате'}).click(); await page.getByRole('button', {name: 'Оплатить 140 ★'}).waitFor();
        const checkout = state.calls.find(call => call.p.endsWith('/orders') && call.method === 'POST'); assert.equal(checkout.body.plan_version, 4); assert.equal(checkout.body.accept_terms, true); assert.equal(checkout.body.payment_policy_version, 3);
        await page.getByRole('button', {name: 'Оплатить 140 ★'}).click(); await page.waitForFunction(() => window.__invoiceCalls.length === 1); await page.evaluate(() => window.__finishInvoice('cancelled'));
        await page.getByRole('button', {name: 'Оплатить 140 ★'}).waitFor({state: 'visible'}); await page.waitForFunction(() => !document.querySelector('#sheet-body button.primary').disabled);
        await page.getByRole('button', {name: 'Оплатить 140 ★'}).click(); await page.waitForFunction(() => window.__invoiceCalls.length === 2); await page.evaluate(() => window.__finishInvoice('paid'));
        await page.getByText('Ожидает оплаты', {exact: true}).waitFor(); assert.equal(state.order.status, 'pending', 'Paid browser callback never credits access');
        assert.equal(state.calls.filter(call => call.method === 'POST' && /paid|confirm|success/.test(call.p)).length, 0);
        state.order.status = 'paid'; state.order.progress.message = 'Готовим доступ'; await page.getByRole('button', {name: 'Проверить статус'}).click(); await page.getByText('Оплачено · готовим доступ', {exact: true}).waitFor();
        state.order.status = 'active'; state.order.progress.message = 'Готово'; await page.getByRole('button', {name: 'Проверить статус'}).click(); await page.getByRole('button', {name: 'Открыть подписки'}).waitFor();
        await page.getByRole('button', {name: 'Открыть подписки'}).click();
        await screen(page, 'profile'); await page.getByRole('button', {name: 'Подтвердить номер'}).click();
        await page.waitForFunction(() => document.querySelector('#workspace').textContent.includes('Проверяем подтверждение'));
        assert.equal(await page.locator('.profile-identity .verified-badge').count(), 0, 'Contact callback alone does not verify'); state.profile.phone_verified = true;
        await page.getByRole('heading', {name: 'Номер подтверждён'}).waitFor();
        await page.getByRole('button', {name: 'Выйти из Mini App', exact: true}).click(); await page.getByRole('button', {name: 'Выйти', exact: true}).click(); await page.locator('#entry-status').filter({hasText: 'Вы вышли'}).waitFor();
        assert.equal(await page.locator('#workspace').textContent(), ''); assert.equal(await page.locator('#sheet-body').textContent(), ''); assert.equal(await page.locator('#profile-shortcut').textContent(), '');
        const stores = await page.evaluate(() => JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)])); assert.equal(stores.includes(rawLaunch), false); assert.equal(stores.includes('pv1.'), false);
        assert.deepEqual(state.errors, []); assert.deepEqual(state.unexpected, []); checked.push('checkout-contact-flow-logout');
      } finally {await page.close();}
    }
    {
      const {page, state} = await fixture(browser, {rootPath: true, width: 320});
      try {
        const skip = page.getByRole('link', {name: 'Перейти к содержимому'});
        await skip.focus(); await page.keyboard.press('Enter');
        assert.equal(await page.evaluate(() => document.activeElement.id), 'screen');
        assert.equal(new URL(page.url()).hash, '#/home');
        const install = page.getByRole('link', {name: 'Скачать Pushok Flow для Android'});
        assert.equal(await install.getAttribute('href'), 'https://pushok.shop/api/v1/vpn/flow.apk');
        await page.locator('.connect-button').click();
        assert.deepEqual(await page.evaluate(() => window.__flowLinks), [{url: testTicketUrl, active: true}]);
        assert.equal(state.calls.filter(call => call.p.endsWith('/sub-test/flow/connect')).map(call => call.method).join(','), 'POST');
        assert.equal(await page.locator('#sheet').isVisible(), false);
        assert.equal(await page.locator('a[href*="pv1."]').count(), 0);
        assert.equal(await page.locator('.legal-links a').first().getAttribute('href'), '/vpn/legal/terms');
        await helpDocuments(page, '');
        await page.getByLabel('Помощь и документы', {exact: true}).click();
        await noOverflow(page, 'Flow on Shop subdomain @ 320');
        assert.deepEqual(state.errors, []); assert.deepEqual(state.unexpected, []); checked.push('root-path-existing-flow-link');
      } finally {await page.close();}
    }
    {
      const {page, state} = await fixture(browser, {query: '?view=subscriptions', flowFailure: true, manual: true, subscriptions: [
        {id: 'sub-test', protocol: 'wg', state: 'active', expires: now + 86400},
        {id: 'vmess-test', protocol: 'vmess', state: 'active', expires: now + 86400},
        {id: 'expired', protocol: 'wg', state: 'active', expires: now - 60},
        {id: 'pending', protocol: 'xui', state: 'pending', expires: now + 86400},
        {id: 'no-profile', protocol: 'wg', state: 'active', has_profile: 0, expires: now + 86400},
        {id: 'rotating', protocol: 'wg', state: 'active', primary_key_state: 'rotating', expires: now + 86400},
      ]});
      try {
        const cards = page.locator('#workspace article');
        assert.equal(await cards.getByRole('button', {name: 'Подключить в Flow', exact: true}).count(), 1);
        assert.equal(await cards.nth(2).locator('.avatar-vpn[data-signal="offline"]').count(), 1);
        assert.equal(await cards.nth(3).locator('.avatar-vpn').count(), 0);
        assert.equal(await cards.getByRole('button', {name: 'Настройки и QR-код', exact: true}).count(), 2);
        assert.equal(await cards.nth(1).getByRole('button', {name: 'Настройки и QR-код', exact: true}).count(), 1);
        await cards.first().getByRole('button', {name: 'Подключить в Flow', exact: true}).click();
        assert.deepEqual(await page.evaluate(() => window.__flowLinks), []);
        await page.locator('#toast').filter({hasText: 'Не удалось подготовить подключение'}).waitFor();
        await cards.first().getByRole('button', {name: 'Настройки и QR-код', exact: true}).click();
        const dialog = page.getByRole('dialog');
        await dialog.getByLabel('Личные настройки подключения').waitFor();
        await dialog.getByRole('button', {name: 'Показать QR-код', exact: true}).click();
        await page.waitForFunction(() => document.querySelector('.config-qr')?.naturalWidth > 0);
        assert.deepEqual(state.errors, []); assert.deepEqual(state.unexpected, []); checked.push('flow-unavailable-manual-fallback-and-access-states');
      } finally {await page.close();}
    }
    for (const manual of [true, false]) {
      const {page, state} = await fixture(browser, {manual, subscriptions: [
        {id: 'sub-test', protocol: 'xui', state: 'active', expires: now + 86400},
      ]});
      try {
        await page.locator('.connect-button').click();
        const dialog = page.getByRole('dialog');
        if (manual) await dialog.getByLabel('Личные настройки подключения').waitFor();
        else await dialog.getByText('Для VLESS нужен отдельный VPN-клиент.', {exact: false}).waitFor();
        await dialog.getByRole('button', {name: 'Закрыть', exact: true}).click();
        await screen(page, 'subscriptions');
        const card = page.locator('.subscription-card');
        assert.equal(await card.getByRole('button', {name: 'Подключить в Flow', exact: true}).count(), 0);
        if (manual) await card.getByRole('button', {name: 'Настройки и QR-код'}).waitFor();
        else await card.getByRole('link', {name: 'Помощь с подключением'}).waitFor();
        await screen(page, 'plans');
        await page.getByRole('button', {name: 'VLESS', exact: true}).click();
        await page.getByText('Для VLESS нужен отдельный VPN-клиент.', {exact: false}).waitFor();
        await page.getByRole('button', {name: 'Продлить', exact: true}).first().click();
        await dialog.getByText('Для VLESS нужен отдельный VPN-клиент.', {exact: false}).waitFor();
        assert.equal(state.calls.some(call => call.p.endsWith('/flow/connect')), false);
        assert.deepEqual(await page.evaluate(() => window.__flowLinks), []);
        assert.deepEqual(state.errors, []); assert.deepEqual(state.unexpected, []);
        checked.push(manual ? 'vless-manual-client' : 'vless-help-only');
      } finally {await page.close();}
    }
    for (const accept of [true, false]) {
      const {page, state} = await fixture(browser, {referral: true, signedReferral: true});
      try {
        await page.locator('[data-screen="referrals"]').waitFor(); await page.getByRole('button', {name: 'Принять приглашение'}).waitFor();
        assert.equal(state.calls.find(call => call.p.endsWith('/auth/vpn-miniapp')).body.defer_access, true);
        assert.equal(state.calls.some(call => call.p.endsWith('/referrals/bind')), false);
        if (accept) { await page.getByLabel('Принимаю условия реферальной программы').check(); await page.getByRole('button', {name: 'Принять приглашение'}).click(); await page.getByText('Приглашение принято', {exact: true}).waitFor(); }
        else { await page.getByRole('button', {name: 'Продолжить без приглашения'}).click(); await page.locator('[data-screen="home"]').waitFor(); assert.equal(state.calls.filter(call => call.p.endsWith('/access/start')).length, 1); }
        assert.equal(new URL(page.url()).searchParams.has('ref'), false);
        await page.reload(); await page.locator('#workspace:not([hidden])').waitFor();
        const logins = state.calls.filter(call => call.p.endsWith('/auth/vpn-miniapp')); assert.equal(logins.at(-1).body.defer_access, false, 'Completed referral choice survives same-launch reload');
        assert.deepEqual(state.errors, []); assert.deepEqual(state.unexpected, []); checked.push(accept ? 'referral-accept' : 'referral-decline');
      } finally {await page.close();}
    }
    {
      const {page, state} = await fixture(browser, {empty: true, width: 320});
      try {for (const route of ['home', 'subscriptions', 'payments', 'leaders', 'notifications']) {await screen(page, route); await noOverflow(page, 'empty ' + route); } assert.deepEqual(state.errors, []); assert.deepEqual(state.unexpected, []); checked.push('empty-states');} finally {await page.close();}
    }
    {
      const {page, state} = await fixture(browser, {noTelegram: true, launchHash: true});
      try {assert.equal(state.calls.some(call => call.p.endsWith('/auth/vpn-miniapp')), false); assert.equal(await page.locator('#workspace').isVisible(), false); assert.equal(await page.locator('.legal-links a').count(), 3); assert.equal(page.url().includes('tgWebAppData'), false); await helpDocuments(page); await page.screenshot({path: path.join(output, 'vpn-open-in-telegram.png'), fullPage: true}); assert.deepEqual(state.errors, []); checked.push('outside-telegram-with-documents');} finally {await page.close();}
    }
    {
      const {page, state} = await fixture(browser);
      try {state.expired = true; await page.evaluate(() => {location.hash = '/management';}); await page.locator('#entry-status').filter({hasText: 'Сессия завершена'}).waitFor(); assert.equal(await page.locator('#workspace').textContent(), ''); assert.equal(await page.getByLabel('Email сотрудника').count(), 0); checked.push('expired-management');} finally {await page.close();}
    }
    {
      const {page, state} = await fixture(browser, {configFailure: true, launchHash: true});
      try {assert.equal(page.url().includes('tgWebAppData'), false, 'Launch credentials stripped even when public config fails'); assert.equal(state.calls.some(call => call.p.endsWith('/auth/vpn-miniapp')), false); assert.deepEqual(state.errors, []); checked.push('config-failure-url-cleanup');} finally {await page.close();}
    }
    {
      const {page, state} = await fixture(browser);
      try {
        const delayed = new Promise(resolve => {state.onMeDelayed = resolve;}); state.delayMe = true;
        await page.getByRole('button', {name: 'Обновить данные'}).click(); await delayed;
        await screen(page, 'profile'); await page.getByRole('button', {name: 'Выйти из Mini App', exact: true}).click(); await page.getByRole('button', {name: 'Выйти', exact: true}).click();
        await page.locator('#entry-status').filter({hasText: 'Вы вышли'}).waitFor(); state.releaseMe();
        await page.waitForFunction(() => !document.getElementById('refresh').disabled);
        assert.equal(await page.locator('#workspace').textContent(), ''); assert.equal(await page.locator('#workspace').isVisible(), false); assert.deepEqual(state.errors, []); checked.push('late-account-after-logout');
      } finally {state.releaseMe?.(); await page.close();}
    }
  } finally {await browser.close();}
  console.log(JSON.stringify({status: 'passed', checked, output, note: 'Synthetic browser fixtures; not a live Telegram payment or VPN traffic test.'}));
})().catch(error => {console.error(error); process.exit(1);});
