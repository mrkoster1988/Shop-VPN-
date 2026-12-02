# Миграция Shop на shop.pushok.shop

Целевой URL: `https://shop.pushok.shop` (без `/shop`). Существующий Shop остаётся в Docker-сети `mtproxy-pushok_edge`, Caddy MTProxy продолжает обслуживать 80/443. Не создавайте второй Caddy и не меняйте блоки `ads.pushok.shop` / `auth.pushok.shop`.

## 0. Запрет на переключение без предварительных проверок

* Сохраните `.env` с разрешениями 0600, снимок SQLite через `sqlite3 .backup` или штатную процедуру из BACKUP.md, текущий `/opt/mtproxy-pushok/Caddyfile` и текущий `installer.json` (если существует).
* Не меняйте `ENCRYPTION_KEY`, `FLOW_SHOP_BRIDGE_SECRET`, `ADMIN_TOKEN`, volume `pushok_shop_data` и адреса API WGDashboard/3x-ui.
* Выполните DNS-проверку: A/AAAA `shop.pushok.shop` указывает на публичный адрес edge VPS, а порт 443 доступен. Для Cloudflare сначала использовать режим DNS-only; затем можно включить проксирование при корректном TLS Full (strict) и корректных правилах.
* Проверьте актуальные настройки уведомлений Platega/ЮKassa/СБП, Telegram web_app, Flow и MTProxy — их callback и origin могут быть привязаны к старому адресу. Не переключайте сервис пока зависимости не готовы.

## 1. Проксирование на том же Caddy

В существующий Caddyfile **добавьте отдельный блок** (не заменяя существующие блоки):

```caddyfile
shop.pushok.shop {
    @private path /login /sub/* /flow/wireguard/*
    log_skip @private
    reverse_proxy pushok-shop:8000
}
```

`log_skip` требует совместимой версии Caddy (см. TECHNICAL_GUIDE.md). Секреты в URL профилей и одноразовые билеты входа не должны попадать в access-log даже у Cloudflare или сторонних лог-агентов. Сохраните правила для текущего `pushok.shop/shop` **до окончания перехода**.

Не делайте глобальный 301/308 редирект `/shop/*` → `shop.pushok.shop/*`: запросы `POST`, login tickets, OAuth callback и приватные ссылки подписок должны мигрировать по отдельным проверенным правилам.

## 2. Проверка реальной версии и совместимость обновлятора

`git log` в `/opt/pushok-shop` показывает версию исходников на диске,
а **не обязательно** версию работающего контейнера: автообновлятор загружает
и запускает Docker-образ отдельно. `edge_auto_update.py status` читает
сохранённый `last-result.json`, поэтому нужен независимый preflight:

```bash
curl -fsS https://pushok.shop/shop/api/version
cd /opt/pushok-shop
python3 -B scripts/edge_auto_update.py plan
python3 -B scripts/upgrade_mtproxy_edge.py status --dir /opt/pushok-shop
```

Перед миграцией остановите **только таймер** автообновлений и убедитесь,
что его service больше не выполняется. Проверяйте все изменения в тестовой
рабочей копии; не запускайте `compose up` из каталога с пустой `.env`.

Обновлённый `upgrade_mtproxy_edge.py` теперь умеет проверять `/health`
и `/api/version` на корневом домене, сохраняя проверку старых
`/shop/health` и `/shop/api/version`. Действующий
`compose.mtproxy-edge.yaml` **тоже должен быть обновлён** до варианта,
где healthcheck берёт путь из `PUBLIC_URL`. Иначе после смены адреса
Docker отметит здоровое приложение как `unhealthy`. Перед включением
автообновлений убедитесь, что реальный Compose hash соответствует
развёрнутому контейнеру.

Старые адреса `https://pushok.shop/shop/sub/*`,
`https://pushok.shop/shop/flow/wireguard/*` и server-to-server API
должны продолжить работать. В старом блоке Caddy используйте
`uri strip_prefix /shop` **перед** `reverse_proxy pushok-shop:8000`,
сохраняя остальной MTProxy-конфиг. Это не делает старый HTML-интерфейс
полноценным: пользовательские страницы нужно направлять на новый адрес,
а старые секретные URL обрабатывать через обратный прокси, не раскрывая
их во внешнем редиректе.

## 3. Настройка приложения

Замените **только значение** `PUBLIC_URL` в работающем
`/opt/pushok-shop/.env` на:

```dotenv
PUBLIC_URL=https://shop.pushok.shop
```

Если Shop установлен через мастер, который сохраняет URL также в `installer.json`, **не редактируйте оба файла вслепую**. Текущий установщик специально блокирует смену URL; нужен согласованный переход и проверка условий текущей версии, иначе автообновления могут вернуть старое значение.

После подготовки DNS/Caddy, обновления Compose, интеграций и резервных копий пересоздайте **только** сервис Shop:

```bash
cd /opt/pushok-shop
shop_compose=(docker compose --project-name pushok-shop --env-file "$PWD/.env" -f "$PWD/compose.mtproxy-edge.yaml")
if [[ -f compose.wg-ip.yaml ]]; then
  shop_compose+=(-f "$PWD/compose.wg-ip.yaml")
fi
"${shop_compose[@]}" config --quiet && "${shop_compose[@]}" up -d --no-deps --build shop
"${shop_compose[@]}" ps
docker exec mtproxy-pushok-caddy-1 caddy validate --config /etc/caddy/Caddyfile
docker exec mtproxy-pushok-caddy-1 caddy reload --config /etc/caddy/Caddyfile
```

Порядок важен: сначала подготовка и валидация Caddyfile, затем переключение Shop и reload, с минимальным коротким интервалом. Если нельзя обеспечить совместимость старого пути, включите maintenance на время переключения и заранее предупредите пользователей.

## 4. Приёмка

```bash
curl -fsS https://shop.pushok.shop/health
curl -I https://shop.pushok.shop/
curl -I https://shop.pushok.shop/admin
curl -fsS https://auth.pushok.shop/health/ready
curl -I https://ads.pushok.shop/
```

Критерии выпуска: HTTPS без ошибок, главная/админка/статические файлы/вход Telegram, корректные cookies (Path=/, Secure, SameSite), покупки и тестовый callback провайдера, рабочее API Flow, выдача/продление/отзыв WG peer на тестовом пользователе. Проверить, что созданные ранее профили и ссылки сохраняют работоспособность. Проверить `pushok.shop/api/v1/flow/capabilities` отдельно.

## 5. Откат

Верните прежний `PUBLIC_URL`, прежний образ/ревизию Shop и проверенную резервную копию Caddyfile; перезапустите только Shop и перечитайте Caddy. Никогда не удаляйте volume и не откатывайте базу с новыми заказами без отдельно согласованного восстановления: это может потерять платежи. Переключение не считается завершённым, пока не подтверждены DNS/TLS и бизнес-проверки на живом VPS.
