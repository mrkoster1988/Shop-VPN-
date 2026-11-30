#!/usr/bin/env bash
# Migration to shop.pushok.shop. Leaves MTProxy, Ads, ID and WG containers alone.
set -Eeuo pipefail
umask 077
SHOP=/opt/pushok-shop
CADDY=/opt/mtproxy-pushok/Caddyfile
CADDY_CONTAINER=mtproxy-pushok-caddy-1
CONTAINER=pushok-shop
PROD_IMAGE=pushok-shop:mtproxy-edge
CANDIDATE=pushok-shop:domain-migration-20261130
CUTOVER_COMMIT=5c0098259df2fe31289eb83cb28982d1d4b9277a
BACKUP="/root/pushok-shop-cutover-$(date +%Y%m%d-%H%M%S)"
CHANGED=0
SWITCHED=0

fail(){ printf 'ОСТАНОВЛЕНО: %s\n' "$*" >&2; exit 1; }
rollback(){
  code=$?
  trap - EXIT
  if (( code != 0 && CHANGED != 0 )); then
    echo 'ОШИБКА. Возвращаем конфигурацию и прежний Docker-образ Shop. Базу не откатываем.' >&2
    cp -a "$BACKUP/Caddyfile" "$CADDY" || true
    cp -a "$BACKUP/shop.env" "$SHOP/.env" || true
    if (( SWITCHED != 0 )); then
      docker tag "$OLD_IMAGE" "$PROD_IMAGE" || true
      docker compose --project-name pushok-shop --env-file "$SHOP/.env" "${COMPOSE[@]}" \
        up -d --no-deps --no-build --force-recreate --wait --wait-timeout 120 shop || true
    fi
    docker exec "$CADDY_CONTAINER" caddy validate --config /etc/caddy/Caddyfile >/dev/null || true
    docker exec "$CADDY_CONTAINER" caddy reload --config /etc/caddy/Caddyfile || true
    echo "Каталог сохранённых файлов: $BACKUP" >&2
  fi
  exit "$code"
}
trap rollback EXIT

[[ $(id -u) -eq 0 ]] || fail 'Нужны права root'
[[ -f "$SHOP/.env" && ! -L "$SHOP/.env" && -f "$CADDY" ]] || fail 'Файлы Shop/Caddy не найдены'
for unit in pushok-shop-edge-autoupdate.timer pushok-shop-edge-autoupdate.service; do
  if systemctl is-active --quiet "$unit"; then fail "Сначала остановите $unit"; fi
done
[[ -z $(git -C "$SHOP" status --porcelain --untracked-files=no) ]] || fail 'В рабочей ветке есть изменённые отслеживаемые файлы'

echo '=== Обновление исходников (контейнер пока не меняем) ==='
git -C "$SHOP" fetch origin main
git -C "$SHOP" merge --ff-only origin/main
[[ -f "$SHOP/scripts/upgrade_mtproxy_edge.py" ]] || fail 'Обновлятор не найден'
grep -q 'Внутренний Shop /health недоступен' "$SHOP/scripts/upgrade_mtproxy_edge.py" || fail 'В main нет поддержки корневого домена'
grep -q "urlsplit" "$SHOP/compose.mtproxy-edge.yaml" || fail 'В Compose нет динамического healthcheck'
git -C "$SHOP" merge-base --is-ancestor "$CUTOVER_COMMIT" HEAD || fail 'Тестируемый коммит отсутствует в main'

docker image inspect "$CANDIDATE" >/dev/null || fail 'Тестовый образ отсутствует'
[[ $(docker inspect "$CONTAINER" --format '{{.State.Health.Status}}') == healthy ]] || fail 'Рабочий Shop не healthy'
[[ $(docker inspect "$CONTAINER" --format '{{range .Mounts}}{{if eq .Destination "/app/data"}}{{.Name}}{{end}}{{end}}') == pushok_shop_data ]] || fail 'Изменился Docker-том Shop'

COMPOSE=(-f "$SHOP/compose.mtproxy-edge.yaml")
if [[ -f "$SHOP/compose.wg-ip.yaml" ]]; then COMPOSE+=(-f "$SHOP/compose.wg-ip.yaml"); fi
EXPECTED="$SHOP/compose.mtproxy-edge.yaml"
if [[ -f "$SHOP/compose.wg-ip.yaml" ]]; then EXPECTED+=",$SHOP/compose.wg-ip.yaml"; fi
RUNNING=$(docker inspect "$CONTAINER" --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}')
[[ "$RUNNING" == "$EXPECTED" ]] || fail 'Список Compose-файлов отличается от текущего контейнера'

OLD_IMAGE=$(docker inspect "$CONTAINER" --format '{{.Image}}')
install -d -m 700 "$BACKUP"
cp -a "$SHOP/.env" "$BACKUP/shop.env"
cp -a "$SHOP/compose.mtproxy-edge.yaml" "$BACKUP/compose.mtproxy-edge.yaml"
cp -a "$SHOP/compose.wg-ip.yaml" "$BACKUP/compose.wg-ip.yaml" 2>/dev/null || true
cp -a "$CADDY" "$BACKUP/Caddyfile"
printf '%s\n' "$OLD_IMAGE" > "$BACKUP/original-image.txt"

# Fresh, consistent SQLite snapshot, without copying files while SQLite writes.
echo '=== Снимок базы данных ==='
docker exec "$CONTAINER" python -c '
import sqlite3
src=sqlite3.connect("file:/app/data/shop.db?mode=ro",uri=True)
dst=sqlite3.connect("/app/data/shop-domain-cutover-snapshot.db")
try: src.backup(dst)
finally: dst.close();src.close()
'
docker cp "$CONTAINER:/app/data/shop-domain-cutover-snapshot.db" "$BACKUP/shop.db" >/dev/null
docker exec "$CONTAINER" python -c 'from pathlib import Path;Path("/app/data/shop-domain-cutover-snapshot.db").unlink(missing_ok=True)'
python3 - "$BACKUP/shop.db" <<'PY'
import sqlite3,sys
with sqlite3.connect(sys.argv[1]) as db:
    assert db.execute('pragma integrity_check').fetchone()[0]=='ok'
print('SQLite backup: OK')
PY

# Prepare a Caddy config without touching existing MTProxy/ads/auth blocks.
python3 - "$CADDY" "$SHOP/.env" "$BACKUP" <<'PY'
from pathlib import Path
import re,sys
caddy,env,backup=map(Path,sys.argv[1:])
s=caddy.read_text()

def site_span(name):
    p=re.compile(r'(?m)^[ \t]*'+re.escape(name)+r'[ \t]*\{[ \t]*$')
    matches=list(p.finditer(s))
    if len(matches)!=1: raise SystemExit('Ожидался один блок '+name)
    start=matches[0].start(); op=s.index('{',start); depth=0
    for pos in range(op,len(s)):
        if s[pos]=='{':depth+=1
        elif s[pos]=='}':
            depth-=1
            if depth==0:return start,pos+1
    raise SystemExit('Не закрыт блок '+name)

lo,hi=site_span('pushok.shop')
root=s[lo:hi]
if '@shop path /shop /shop/*' not in root or 'handle @shop {' not in root:
    raise SystemExit('Нестандартный маршрутизатор старого Shop; изменение отклонено')
proxy=re.compile(r'(?m)^(?P<indent>[ \t]*)reverse_proxy[ \t]+pushok-shop:8000[ \t]*$')
hits=list(proxy.finditer(root))
if len(hits)!=1 or 'uri strip_prefix /shop' in root:
    raise SystemExit('Неоднозначный legacy proxy; изменение отклонено')
m=hits[0]; root=root[:m.start()]+m.group('indent')+'uri strip_prefix /shop\n'+root[m.start():]
# Redirect only old browser page URLs. Do not redirect old APIs or VPN links.
route_marker='@shop path /shop /shop/*'
redirects='''redir /shop https://shop.pushok.shop/?{http.request.uri.query} 302
    redir /shop/ https://shop.pushok.shop/?{http.request.uri.query} 302
    redir /shop/admin https://shop.pushok.shop/admin 302
    redir /shop/login https://shop.pushok.shop/login?{http.request.uri.query} 302
    redir /shop/reset-password https://shop.pushok.shop/reset-password 302
    redir /shop/bank-review https://shop.pushok.shop/bank-review 302
    '''
if root.count(route_marker)!=1: raise SystemExit('Ожидался один @shop-маршрут')
root=root.replace(route_marker,redirects+route_marker,1)
s=s[:lo]+root+s[hi:]
lo,hi=site_span('shop.pushok.shop')
temporary=s[lo:hi]
if ('@legacy path /shop /shop/*' not in temporary or 'rewrite * /shop{uri}' not in temporary
        or temporary.count('reverse_proxy pushok-shop:8000')!=2):
    raise SystemExit('Нестандартный блок временного домена; изменение отклонено')
new_domain='''shop.pushok.shop {
    @private_shop path /login /sub/* /flow/wireguard/*
    log_skip @private_shop
    reverse_proxy pushok-shop:8000
}'''
s=s[:lo]+new_domain+s[hi:]
(backup/'Caddyfile.new').write_text(s)
raw=env.read_bytes()
old=b'PUBLIC_URL=https://pushok.shop/shop'
if len(re.findall(rb'(?m)^PUBLIC_URL=',raw))!=1 or len(re.findall(rb'(?m)^'+re.escape(old)+rb'\r?$',raw))!=1:
    raise SystemExit('PUBLIC_URL не соответствует ожидаемому значению')
(backup/'shop.env.new').write_bytes(raw.replace(old,b'PUBLIC_URL=https://shop.pushok.shop',1))
print('Caddy и .env подготовлены без публикации секретов.')
PY

# Pre-validation: only the Caddy file changes on disk, runtime not reloaded.
CHANGED=1
cp -a "$BACKUP/Caddyfile.new" "$CADDY"
docker exec "$CADDY_CONTAINER" caddy validate --config /etc/caddy/Caddyfile >/dev/null
cp -a "$BACKUP/shop.env.new" "$SHOP/.env"
docker compose --project-name pushok-shop --env-file "$SHOP/.env" "${COMPOSE[@]}" config --quiet

echo '=== Переключаем только Shop ==='
docker tag "$OLD_IMAGE" "pushok-shop:rollback-domain-$(date +%Y%m%d%H%M%S)"
docker tag "$CANDIDATE" "$PROD_IMAGE"
SWITCHED=1
docker compose --project-name pushok-shop --env-file "$SHOP/.env" "${COMPOSE[@]}" \
    up -d --no-deps --no-build --force-recreate --wait --wait-timeout 120 shop

echo '=== Обновляем маршруты Caddy ==='
docker exec "$CADDY_CONTAINER" caddy reload --config /etc/caddy/Caddyfile

[[ $(docker inspect "$CONTAINER" --format '{{.State.Health.Status}}') == healthy ]] || fail 'После запуска Shop unhealthy'
[[ $(docker inspect "$CONTAINER" --format '{{range .Mounts}}{{if eq .Destination "/app/data"}}{{.Name}}{{end}}{{end}}') == pushok_shop_data ]] || fail 'После запуска изменился Docker-том'
for path in 'https://shop.pushok.shop/health' 'https://shop.pushok.shop/api/version' 'https://shop.pushok.shop/admin' 'https://shop.pushok.shop/static/style.css' 'https://pushok.shop/shop/health' 'https://pushok.shop/shop/api/version'; do
  code=$(curl -sS -L --max-time 12 -o /dev/null -w '%{http_code}' "$path")
  [[ "$code" == 200 ]] || fail "HTTP $code у $path"
  printf '%s: %s\n' "$code" "$path"
done

python3 -B "$SHOP/scripts/upgrade_mtproxy_edge.py" plan --dir "$SHOP" --release v2.037 || fail 'Обновлятор не прошёл локальную проверку'
echo '=== УСПЕШНО. Новый Shop работает, старые API сохранены ==='
echo "Резервная копия: $BACKUP"
CHANGED=0
