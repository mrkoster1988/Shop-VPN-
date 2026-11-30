"""Owner-only Shop WGDashboard disconnect; never mutates remote VPS or financial history."""
import json
import time
import pytest

from app import config as c, providers, servers, flow_wireguard, flow_wireguard_devices
from app.db import db, execute, one
from test_shop import client, register


def auth():
    return {"Authorization": "Bearer " + c.ADMIN_TOKEN}


PROFILE = {
    "api": "wgdashboard", "url": "https://old-wg.example/panel",
    "token": "S" * 48, "configuration": "wg-guest",
    "schedule_expiry": True, "panel_timezone": "Europe/Moscow",
}
CONFIRM = "DISCONNECT_WGDASHBOARD"
SID = "8b300651-e466-466b-9140-eac2296b6b62"
DID = "8b300651-e466-466b-9140-eac2296b6b63"


def prepare(client):
    register(client)
    execute(
        "UPDATE servers SET settings=?,state='active',health='ok' WHERE id='test-wg'",
        (c.encrypt(json.dumps(PROFILE)),),
    )
    execute(
        """INSERT INTO subscriptions(id,user_id,protocol,expires,state,
          server_id,secret) VALUES (?,?,?,?,'active','test-wg',?)""",
        (SID, 1, "wg", int(time.time()) + 86400, c.encrypt("old-wg-secret")),
    )
    execute(
        """INSERT INTO devices(id,subscription_id,request_id,name,state,created,
          expires,secret) VALUES (?,?,?,'Phone','active',?,?,?)""",
        (DID, SID, "device-identity", int(time.time()),
         int(time.time()) + 86400, c.encrypt("old-device-secret")),
    )
    execute(
        "INSERT INTO orders(id,user_id,protocol,plan,days,amount,created,status)"
        " VALUES ('paid-original',1,'wg','month',30,199,1,'active')"
    )
    return one("SELECT version FROM servers WHERE id='test-wg'")["version"]


def disconnect(client, version):
    return client.post("/api/admin/servers/test-wg/disconnect",
                       headers=auth(),
                       json={"version": version, "confirmation": CONFIRM})


def test_owner_disconnect_erases_panel_profile_and_preserves_every_ledger(client, monkeypatch):
    version = prepare(client)
    def forbid(*args, **kwargs):
        raise AssertionError("Owner disconnect must not call a live VPN panel")
    monkeypatch.setattr(providers, "probe_server", forbid)
    monkeypatch.setattr(providers, "disable", forbid)
    assert client.post("/api/admin/servers/test-wg/disconnect",
                       json={"version": version, "confirmation": CONFIRM}).status_code == 401
    assert client.post("/api/admin/servers/test-wg/disconnect",
                       headers=auth(),
                       json={"version": version, "confirmation": "DELETE"}).status_code == 422

    response = disconnect(client, version)
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["status"] == "disconnected"
    assert result["state"] == "disabled"
    assert result["connection_detached"] is True
    assert result["history_preserved"] is True
    assert result["remote_peers_revoked"] is False
    assert result["bound_subscriptions"] == 1
    assert PROFILE["token"] not in response.text

    row = one("SELECT state,settings,health,version FROM servers WHERE id='test-wg'")
    assert row["state"] == "disabled" and row["health"] == "unknown"
    assert row["version"] == version + 1
    assert json.loads(c.decrypt(row["settings"])) == {"_connection_removed": True}
    assert PROFILE["url"] not in c.decrypt(row["settings"])
    assert PROFILE["token"] not in c.decrypt(row["settings"])

    saved = one("SELECT state,secret,server_id FROM subscriptions WHERE id=?", (SID,))
    assert saved["state"] == "active" and c.decrypt(saved["secret"]) == "old-wg-secret"
    assert saved["server_id"] == "test-wg"
    device = one("SELECT state,secret FROM devices WHERE id=?", (DID,))
    assert device["state"] == "active" and c.decrypt(device["secret"]) == "old-device-secret"
    assert one("SELECT amount,status FROM orders WHERE id='paid-original'") == {
        "amount": 199, "status": "active",
    }
    assert one("SELECT id FROM servers WHERE id='test-xui'") is not None
    available = client.get("/api/admin/servers", headers=auth()).json()["servers"]
    assert next(item for item in available if item["id"] == "test-wg")["profile"] == "disconnected"


def test_detached_server_blocks_old_exports_and_cannot_reconnect(client):
    version = prepare(client)
    assert disconnect(client, version).status_code == 200
    for route in (
        f"/api/subscriptions/{SID}/config",
        f"/api/subscriptions/{SID}/download",
        f"/api/subscriptions/{SID}/qr",
        f"/api/devices/{DID}/config",
        f"/api/devices/{DID}/download",
    ):
        assert client.get(route).status_code == 409, route
    assert client.post("/api/admin/servers/test-wg/check", headers=auth()).status_code == 409
    assert disconnect(client, version).status_code == 409
    assert client.patch("/api/admin/servers/test-wg/credentials", headers=auth(), json={
        "version": version + 1, "token": "X" * 48,
    }).status_code == 409
    assert client.put("/api/admin/servers/test-wg", headers=auth(), json={
        "version": version + 1, "state": "active", "name": "Reactivated",
        "location": "", "capacity": 0, "settings": PROFILE,
    }).status_code == 409
    with pytest.raises(RuntimeError, match="ServerConnectionRemoved"):
        servers.for_subscription({"protocol": "wg", "server_id": "test-wg"}, revoking=True)
    assert client.delete("/api/admin/servers/test-wg", headers=auth()).status_code == 409


def test_flow_withdraws_old_wireguard_connection_without_changing_entitlement(client):
    version = prepare(client)
    assert disconnect(client, version).status_code == 200
    discovered = flow_wireguard.discover(1)["subscriptions"][0]
    assert discovered["ready"] is False and discovered["state"] == "revoked"
    primary = flow_wireguard.feed_for_owned_subscription(1, SID)
    assert primary["profiles"] == [] and primary["state"] == "revoked"
    device = flow_wireguard_devices.feed_for_user(1, DID)
    assert device["profiles"] == [] and device["state"] == "revoked"
    assert one("SELECT state FROM subscriptions WHERE id=?", (SID,))["state"] == "active"


def test_discovery_works_before_disconnection_and_pending_feeds_are_withdrawn(client):
    version = prepare(client)
    normal = flow_wireguard.discover(1)["subscriptions"][0]
    assert normal["state"] == "active" and normal["ready"] is True
    execute("UPDATE devices SET state='pending' WHERE id=?", (DID,))
    execute("UPDATE subscriptions SET state='pending' WHERE id=?", (SID,))
    assert disconnect(client, version).status_code == 200
    assert flow_wireguard.discover(1)["subscriptions"][0]["ready"] is False
    assert flow_wireguard.feed_for_owned_subscription(1, SID)["profiles"] == []
    device = flow_wireguard_devices.feed_for_user(1, DID)
    assert device["state"] == "revoked" and device["profiles"] == []


def test_disconnect_rejects_untrusted_request_and_non_wgdashboard_server(client):
    for bad in (
        {"version": True, "confirmation": CONFIRM},
        {"version": 1.0, "confirmation": CONFIRM},
        {"version": 1, "confirmation": CONFIRM, "extra": 1},
    ):
        assert client.post("/api/admin/servers/test-wg/disconnect",
                           json=bad, headers=auth()).status_code == 422
    assert client.post("/api/admin/servers/test-xui/disconnect", headers=auth(), json={
        "version": 1, "confirmation": CONFIRM,
    }).status_code == 409
    assert one("SELECT state FROM servers WHERE id='test-xui'")["state"] == "active"


def test_panel_operator_cannot_disconnect_even_with_server_permissions(client):
    initial = client.post("/api/admin/auth/bootstrap", headers=auth(), json={
        "email": "developer@example.org", "password": "long-developer-password",
    })
    assert initial.status_code == 200
    made = client.post("/api/admin/staff", json={
        "email": "operator@example.org", "password": "long-operator-password",
        "role": "panel_operator",
    })
    assert made.status_code == 201
    client.post("/api/admin/auth/logout")
    login = client.post("/api/admin/auth/login", json={
        "email": "operator@example.org", "password": "long-operator-password",
    })
    assert login.status_code == 200
    assert client.post("/api/admin/servers/test-wg/disconnect", json={
        "version": 1, "confirmation": CONFIRM,
    }).status_code == 403
