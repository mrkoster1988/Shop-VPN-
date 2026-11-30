# Подготовка IKEv2/strongSwan и AmneziaWG для Pushok

## Разделение управляющих систем

- WireGuard остаётся на действующем интерфейсе WGDashboard (`wg-guest` или другой) без изменения порта, ключей и подсети.
- Для AmneziaWG 2.0 используется собственная конфигурация WGDashboard с `Protocol: awg` и совместимый клиент. Внутренний адаптер `app/wgdashboard_awg.py` валидирует профиль, но пока не включён в продажи и Flow.
- AmneziaWG 3.1 имеет новые параметры и не считается совместимым с WGDashboard 4.3.4 без отдельной проверки. Для 3.1 планируется независимый адаптер.
- strongSwan IKEv2 не управляется WGDashboard. Стартовый модуль `scripts/strongswan_staging.py` только готовит `swanctl.conf`; он не устанавливает пакеты и не трогает сеть.

## Подготовка без изменения работающего VPS

Пример: staging на операторском Linux-хосте с правами на новый закрытый каталог.

```bash
python3 scripts/strongswan_staging.py \
  --gateway ikev2.example.com \
  --pool 10.77.0.0/24 \
  --dns 1.1.1.1 \
  --server-cert vpn-cert.pem \
  --avoid-network 10.0.0.0/22 \
  --avoid-network 172.18.0.0/16
```

После сверки IP-сетей можно добавить `--stage /root/pushok-ikev2-stage` для создания приватного шаблона. Имя сервера должно присутствовать в SAN сертификата; ключи и цепочка доверия нужны отдельно. Только после независимого подтверждения сертификатов, NAT, UDP 500/4500 и клиента можно устанавливать strongSwan в production.

## Профили AWG

Внутренний AWG 2.0 адаптер проверяет точный `Protocol=awg`, индивидуальный публичный ключ, полный набор параметров S1–S4, диапазоны H1–H4 и запрещает исполняемые hooks. При наличии только WireGuard-интерфейса он отказывает. Он не подтверждает handshake и пока не подключён к покупке/пробному доступу.

Формат AWG 3.1 и выдача IKEv2 требуют отдельных маршрутов в Shop, хранения ключей/сертификатов, продления и отзыва. Не меняйте существующий `protocol=wg` ради AWG.

Источники: https://docs.amnezia.org/documentation/amnezia-wg/ ; https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html ; https://docs.wgdashboard.dev/install/
