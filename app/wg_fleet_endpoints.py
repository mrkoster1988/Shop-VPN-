"""Explicit alternate addresses for the same WireGuard node and peer.

The legacy node address and its owned DNS record remain the default. An
alternate has its own identity and version; changing it never changes the
node incarnation, placements, allocation policy or existing configurations.
"""
import ipaddress
import time
import uuid

from fastapi import HTTPException

from .wg_fleet_dns import validate_endpoint_ip


MAX_VERSION = 9007199254740991


def create_schema(conn):
    """An additive migration inside the caller's transaction, without backfill."""
    conn.execute('''CREATE TABLE IF NOT EXISTS wg_fleet_endpoint_alternates (
        id TEXT PRIMARY KEY NOT NULL,
        server_id TEXT NOT NULL UNIQUE REFERENCES wg_fleet_nodes(server_id),
        version INTEGER NOT NULL CHECK(version > 0),
        family INTEGER NOT NULL CHECK(family IN (4,6)),
        address TEXT NOT NULL,
        port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
        enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
        created INTEGER NOT NULL, updated INTEGER NOT NULL)''')


def _one(conn, sql, parameters):
    cursor = conn.execute(sql, parameters)
    row = cursor.fetchone()
    return dict(zip((column[0] for column in cursor.description), row)) if row is not None else None


def alternate(conn, server_id):
    """Return public endpoint metadata only, with no provider or peer secrets."""
    row = _one(conn, 'SELECT * FROM wg_fleet_endpoint_alternates WHERE server_id=?', (server_id,))
    if row is not None:
        row['enabled'] = bool(row['enabled'])
    return row


def _node(conn, server_id):
    return _one(conn, '''SELECT s.id,s.version,n.endpoint_ip,n.archived
        FROM servers s JOIN wg_fleet_nodes n ON n.server_id=s.id
        WHERE s.id=? AND s.protocol='wg' ''', (server_id,))


def inventory(conn, server_id):
    """The default's port is known only when a particular config is exported.

    Listing an endpoint is configuration inventory, not evidence that its
    outer address family has carried traffic. Legacy health makes no such
    assertion, and an alternate requires its separate version-bound probe.
    """
    node = _node(conn, server_id)
    if node is None:
        return []
    result = []
    try:
        address = validate_endpoint_ip(node['endpoint_ip'])
    except ValueError:
        # Historic or incomplete settings must not break the admin snapshot.
        pass
    else:
        result.append({'id': 'primary', 'server_id': server_id,
                       'version': node['version'], 'family': ipaddress.ip_address(address).version,
                       'address': address, 'port': None, 'enabled': True, 'is_default': True})
    saved = alternate(conn, server_id)
    if saved is not None:
        result.append({**saved, 'is_default': False})
    return result


def validate_primary_change(conn, server_id, address):
    """Changing the default family is a separate migration, not an IP edit."""
    saved = alternate(conn, server_id)
    if saved is not None and ipaddress.ip_address(address).version == saved['family']:
        raise HTTPException(409, 'Основной и дополнительный адреса должны быть разных семейств.')


def update(conn, server_id, *, server_version, endpoint_version, address, port, enabled, now=None):
    """Set the one alternate using independent, strict compare-and-swap.

    A zero expected endpoint version creates it. An unchanged request is a
    no-op only with the current version; stale requests never bypass CAS.
    The caller owns authorization, BEGIN IMMEDIATE, receipts and audit.
    """
    if not conn.in_transaction:
        raise RuntimeError('Endpoint update requires a transaction')
    if (type(server_version) is not int or not 1 <= server_version <= MAX_VERSION
            or type(endpoint_version) is not int or not 0 <= endpoint_version <= MAX_VERSION
            or type(port) is not int or not 1 <= port <= 65535 or type(enabled) is not bool):
        raise HTTPException(422, 'Проверьте версию, порт и состояние дополнительного адреса.')
    try:
        address = validate_endpoint_ip(address)
    except ValueError:
        raise HTTPException(422, 'Нужен публичный числовой IP-адрес без зоны интерфейса.') from None
    now = int(time.time()) if now is None else now
    if type(now) is not int or now < 0:
        raise ValueError('InvalidEndpointTimestamp')
    node = _node(conn, server_id)
    if node is None:
        raise HTTPException(404, 'Узел WireGuard не найден.')
    if node['version'] != server_version:
        raise HTTPException(409, 'Версия узла изменилась. Обновите список.')
    if node['archived']:
        raise HTTPException(409, 'Сервер архивирован. Для новой машины добавьте новый узел.')
    try:
        primary = ipaddress.ip_address(validate_endpoint_ip(node['endpoint_ip']))
    except ValueError:
        raise HTTPException(409, 'Сначала задайте публичный основной IP-адрес узла.') from None
    family = ipaddress.ip_address(address).version
    if family == primary.version:
        raise HTTPException(409, 'Дополнительный адрес должен быть другого семейства IP.')
    saved = alternate(conn, server_id)
    if endpoint_version != (saved['version'] if saved else 0):
        raise HTTPException(409, 'Версия дополнительного адреса изменилась. Обновите список.')
    if saved is None:
        conn.execute('''INSERT INTO wg_fleet_endpoint_alternates
            (id,server_id,version,family,address,port,enabled,created,updated)
            VALUES (?,?,1,?,?,?,?,?,?)''',
            (str(uuid.uuid4()), server_id, family, address, port, int(enabled), now, now))
    elif (address, port, enabled) != (saved['address'], saved['port'], saved['enabled']):
        if saved['version'] >= MAX_VERSION:
            raise HTTPException(503, 'Версия дополнительного адреса недоступна.')
        changed = conn.execute('''UPDATE wg_fleet_endpoint_alternates
            SET version=version+1,family=?,address=?,port=?,enabled=?,updated=?
            WHERE id=? AND version=?''',
            (family, address, port, int(enabled), now, saved['id'], endpoint_version)).rowcount
        if changed != 1:
            raise HTTPException(409, 'Версия дополнительного адреса изменилась. Обновите список.')
        from . import wg_fleet_endpoint_health
        wg_fleet_endpoint_health.invalidate(conn, saved['id'])
    return alternate(conn, server_id)
