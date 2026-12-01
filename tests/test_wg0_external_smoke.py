"""No-network tests for the disposable Shop -> WG0 tunnel diagnostic."""
import base64
import importlib.util
from pathlib import Path
import pytest

SPEC = importlib.util.spec_from_file_location(
    "wg0_external_smoke", Path(__file__).resolve().parents[1] / "scripts" / "wg0_external_smoke.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)

PRIVATE = base64.b64encode(bytes(range(32))).decode()
SERVER = base64.b64encode(bytes(reversed(range(32)))).decode()


def config(private=PRIVATE, public=SERVER, address="10.20.0.2/32"):
    return (f"[Interface]\nPrivateKey = {private}\nAddress = {address}\nDNS = 1.1.1.1\n\n"
            f"[Peer]\nPublicKey = {public}\nAllowedIPs = 0.0.0.0/0\n"
            "Endpoint = wg1.pushok.shop:51820\nPersistentKeepalive = 25\n")


def test_known_test_peer_profile_parses():
    assert mod.parse_profile(config(), SERVER) == {
        "private": PRIVATE, "public": SERVER, "psk": None}


@pytest.mark.parametrize("invalid", [
    config(public=PRIVATE),
    config(address="11.0.0.2/32"),
    config().replace("AllowedIPs = 0.0.0.0/0", "AllowedIPs = 10.0.0.0/8"),
    config() + "\n[Peer]\nPublicKey = duplicate\n",
    config().replace("PrivateKey =", "PublicKey =", 1),
    config().replace("[Peer]", "[Interface]"),
    config() + "\x00",
])
def test_bad_profiles_rejected(invalid):
    with pytest.raises(mod.SmokeFailure):
        mod.parse_profile(invalid, SERVER)


def test_embedded_container_and_namespace_programs_compile():
    compile(mod.SHOP_SOURCE, "shop_source", "exec")
    compile(mod.NETWORK_PROBE, "network_probe", "exec")
    assert "wg-dashboard-apikey" in mod.SHOP_SOURCE
    assert "SHOP_SOURCE" not in mod.NETWORK_PROBE


def test_preflight_refuses_non_root(monkeypatch):
    monkeypatch.setattr(mod.os, "geteuid", lambda: 1000)
    with pytest.raises(mod.SmokeFailure, match="requires_root"):
        mod.preflight()


def simulate(monkeypatch, fails=False):
    monkeypatch.setattr(mod, "preflight", lambda: "104.26.13.162")
    monkeypatch.setattr(mod, "existing_peer", lambda: {
        "private": PRIVATE, "public": SERVER, "psk": None})
    monkeypatch.setattr(mod.secrets, "token_hex", lambda _: "abcd1234")
    events = []
    def fake_command(args, *, data=None, timeout=30):
        events.append((list(args), data))
        if "route" in args and "get" in args:
            return "104.26.13.162 dev pwgsmabcd1234 src 10.20.0.2"
        if "python3" in args and "-c" in args:
            if fails:
                raise mod.SmokeFailure("https_test_failed")
            return '{"dns":"ok","https":"ok","exit_ip":"46.28.71.99"}'
        if "latest-handshakes" in args:
            return SERVER + " 1800000000"
        if "transfer" in args:
            return SERVER + " 2000 3000"
        return ""
    monkeypatch.setattr(mod, "command", fake_command)
    monkeypatch.setattr(mod.time, "time", lambda: 1800000003)
    return events


def test_tunnel_test_only_changes_its_ephemeral_network_namespace(monkeypatch):
    events = simulate(monkeypatch)
    result = mod.smoke()
    assert result["result"] == "healthy"
    assert result["public_exit_ip"] == "46.28.71.99"
    assert result["handshake_age_seconds"] == 3
    assert events[-1][0] == ["ip", "netns", "delete", "pwgsm-abcd1234"]
    assert any(e[0][:3] == ["ip", "link", "add"] for e in events)
    assert not any(e[0][:3] == ["ip", "route", "add"] for e in events)
    assert not any(e[0][:2] == ["iptables", "-t"] for e in events)
    assert not any(e[0][:2] == ["docker", "restart"] for e in events)
    assert any(e[1] and PRIVATE in e[1] for e in events)
    assert all(PRIVATE not in " ".join(e[0]) for e in events)


def test_tunnel_is_removed_on_failed_internet_check(monkeypatch):
    events = simulate(monkeypatch, fails=True)
    with pytest.raises(mod.SmokeFailure, match="https_test_failed"):
        mod.smoke()
    assert events[-1][0] == ["ip", "netns", "delete", "pwgsm-abcd1234"]


def test_cleanup_failure_cannot_report_success(monkeypatch):
    events = simulate(monkeypatch)
    command = mod.command
    def fail_delete(args, *, data=None, timeout=30):
        if args[:3] == ["ip", "netns", "delete"]:
            raise mod.SmokeFailure("cleanup_error")
        return command(args, data=data, timeout=timeout)
    monkeypatch.setattr(mod, "command", fail_delete)
    with pytest.raises(mod.SmokeFailure, match="isolated_namespace_cleanup_unconfirmed"):
        mod.smoke()
