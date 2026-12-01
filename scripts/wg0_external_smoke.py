#!/usr/bin/env python3
"""Isolated test of the existing Pushok WG0 technical peer from the Shop VPS.

The host's default route, firewall, Docker and Shop data are not changed.
The saved WGDashboard test peer is read from the running Shop container
in memory only. A transient WireGuard interface is created in the host
network namespace and moved into a disposable namespace so its original
encrypted UDP socket retains an internet route, while all probe traffic
remains inside the independent test namespace. No secrets are printed.
"""
import argparse
from contextlib import contextmanager
import base64
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time

SERVER_IP = "46.28.71.99"
PEER_NAME = "pushok-test-wg0"
PEER_IP = "10.20.0.2/32"
SERVER_PORT = 51820

# Executed inside the running Shop container; its stdout stays in parent
# process memory, never printed, logged or written to disk by this script.
SHOP_SOURCE = r'''
import json
import re
import httpx
from app import servers
from app.db import db

with db() as conn:
    rows = conn.execute(
        "SELECT * FROM servers WHERE id LIKE ? AND name=? AND protocol='wg'",
        ("46c38c06%", "Pushok WG0")
    ).fetchall()
if len(rows) != 1:
    raise SystemExit(4)
p = servers.decode(dict(rows[0]))
if (p.get("api") != "wgdashboard"
        or p.get("url") != "https://wg2.pushok.shop"
        or p.get("configuration") != "wg0" or not p.get("token")):
    raise SystemExit(5)
with httpx.Client(base_url=p["url"], headers={"wg-dashboard-apikey": p["token"]},
                  timeout=20, verify=True, trust_env=False, follow_redirects=False) as c:
    def get(path, **kw):
        r = c.get("/api/" + path, **kw)
        if r.status_code != 200:
            raise SystemExit(6)
        body = r.json()
        if not isinstance(body, dict) or body.get("status") is not True:
            raise SystemExit(7)
        return body.get("data")
    info = get("getWireguardConfigurationInfo", params={"configurationName": "wg0"})
    if not isinstance(info, dict):
        raise SystemExit(8)
    cfg = info.get("configurationInfo") or {}
    if (cfg.get("Name") != "wg0" or str(cfg.get("ListenPort")) != "51820"
            or str(cfg.get("Address")) != "10.20.0.1/24"):
        raise SystemExit(9)
    peers = info.get("configurationPeers") or []
    if not isinstance(peers, list):
        raise SystemExit(10)
    matches = [peer for peer in peers if isinstance(peer, dict)
               and peer.get("name") == "pushok-test-wg0"
               and peer.get("allowed_ip") == "10.20.0.2/32"]
    if len(matches) != 1 or len(peers) != 1:
        raise SystemExit(11)
    pub = matches[0].get("id")
    if not isinstance(pub, str) or not re.fullmatch(r"[A-Za-z0-9+/]{43}=", pub):
        raise SystemExit(12)
    exported = get("downloadPeer/wg0", params={"id": pub})
    if not isinstance(exported, dict) or not isinstance(exported.get("file"), str):
        raise SystemExit(13)
    print(json.dumps({"config": exported["file"],
                      "server_public_key": cfg.get("PublicKey"),
                      "peer_public_key": pub}))
'''

# Executed exclusively in a disposable network namespace.
NETWORK_PROBE = r'''
import json
import random
import socket
import ssl
import struct
import sys
import urllib.request

dns_server = "1.1.1.1"
ident = random.randint(0, 65535)
qname = b"\x03api\x05ipify\x03org\x00"
query = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(8)
try:
    sock.sendto(query, (dns_server, 53))
    response, source = sock.recvfrom(2048)
finally:
    sock.close()
if (source[0] != dns_server or len(response) < 12
        or struct.unpack("!H", response[:2])[0] != ident
        or response[3] & 15 or struct.unpack("!H", response[6:8])[0] < 1):
    raise RuntimeError("dns_response_invalid")

# The destination IPv4 was resolved by the host before namespace creation.
# TLS still uses api.ipify.org for SNI and certificate hostname verification.
destination = sys.argv[1]
original_getaddrinfo = socket.getaddrinfo
def lookup(host, port, *args, **kwargs):
    return original_getaddrinfo(destination if host == "api.ipify.org" else host,
                                port, *args, **kwargs)
socket.getaddrinfo = lookup
request = urllib.request.Request("https://api.ipify.org",
                                 headers={"User-Agent": "Pushok-WG0-Smoke/1"})
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise RuntimeError("https_redirect")
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    NoRedirect()
)
with opener.open(request, timeout=12) as result:
    if result.status != 200:
        raise RuntimeError("https_status_invalid")
    public_ip = result.read(64).decode("ascii").strip()
if public_ip != "46.28.71.99":
    raise RuntimeError("unexpected_public_exit_ip")
print(json.dumps({"dns": "ok", "https": "ok", "exit_ip": public_ip}))
'''


class SmokeFailure(RuntimeError):
    pass


def key(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9+/]{43}=", value):
        raise SmokeFailure("invalid_wireguard_key")
    try:
        if len(base64.b64decode(value, validate=True)) != 32:
            raise SmokeFailure("invalid_wireguard_key")
    except (ValueError, base64.binascii.Error):
        raise SmokeFailure("invalid_wireguard_key") from None
    return value


def parse_profile(raw, server_public_key):
    if not isinstance(raw, str) or len(raw) > 16384 or "\x00" in raw:
        raise SmokeFailure("unexpected_client_profile")
    sections = {}
    current = None
    for original in raw.replace("\r\n", "\n").splitlines():
        line = original.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            if current not in ("Interface", "Peer") or current in sections:
                raise SmokeFailure("unexpected_client_profile")
            sections[current] = {}
            continue
        if current is None or "=" not in line:
            raise SmokeFailure("unexpected_client_profile")
        field, value = (part.strip() for part in line.split("=", 1))
        if not field or field in sections[current]:
            raise SmokeFailure("unexpected_client_profile")
        sections[current][field] = value
    if set(sections) != {"Interface", "Peer"}:
        raise SmokeFailure("unexpected_client_profile")
    iface, peer = sections["Interface"], sections["Peer"]
    if iface.get("Address") != PEER_IP or peer.get("AllowedIPs") != "0.0.0.0/0":
        raise SmokeFailure("peer_route_mismatch")
    if key(peer.get("PublicKey")) != key(server_public_key):
        raise SmokeFailure("server_public_key_mismatch")
    private = key(iface.get("PrivateKey"))
    psk = peer.get("PresharedKey")
    if psk:
        key(psk)
    return {"private": private, "public": peer["PublicKey"], "psk": psk}


def command(args, *, data=None, timeout=30):
    try:
        output = subprocess.run(args, input=data, capture_output=True,
                                text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        raise SmokeFailure("command_unavailable_or_timed_out") from None
    if output.returncode:
        # Some programs echo settings or credentials to stderr. Do not expose it.
        raise SmokeFailure("command_failed_" + os.path.basename(args[0]))
    return output.stdout.strip()


def preflight():
    if os.geteuid() != 0:
        raise SmokeFailure("requires_root_on_shop_vps")
    for binary in ("ip", "wg", "docker", "python3"):
        if shutil.which(binary) is None:
            raise SmokeFailure("missing_" + binary)
    if not ipaddress.ip_address(SERVER_IP).is_global:
        raise SmokeFailure("server_address_invalid")
    try:
        hosts = {entry[4][0] for entry in socket.getaddrinfo(
            "api.ipify.org", 443, socket.AF_INET, socket.SOCK_STREAM)}
    except OSError:
        raise SmokeFailure("public_dns_unavailable_on_shop") from None
    if not hosts:
        raise SmokeFailure("public_dns_unavailable_on_shop")
    return sorted(hosts)[0]


def existing_peer():
    result = command(["docker", "exec", "-i", "pushok-shop", "python3", "-"],
                     data=SHOP_SOURCE, timeout=50)
    try:
        obj = json.loads(result)
    except ValueError:
        raise SmokeFailure("shop_peer_export_unavailable") from None
    if not isinstance(obj, dict):
        raise SmokeFailure("shop_peer_export_invalid")
    parsed = parse_profile(obj.get("config"), obj.get("server_public_key"))
    derived_public = command(["wg", "pubkey"], data=parsed["private"] + "\n")
    if key(derived_public) != key(obj.get("peer_public_key")):
        raise SmokeFailure("client_private_key_mismatch")
    return parsed


@contextmanager
def isolated_peer(peer, namespace, iface):
    created_namespace = False
    created_link = False
    try:
        # The encrypted UDP socket is created in the normal network namespace.
        # The WireGuard device is then moved to the isolated namespace.
        command(["ip", "netns", "add", namespace])
        created_namespace = True
        command(["ip", "link", "add", iface, "type", "wireguard"])
        created_link = True
        command(["ip", "link", "set", iface, "netns", namespace])
        created_link = False
        config = ("[Interface]\nPrivateKey = " + peer["private"] + "\n"
                  "[Peer]\nPublicKey = " + peer["public"] + "\n"
                  "AllowedIPs = 0.0.0.0/0\n"
                  "Endpoint = " + SERVER_IP + ":" + str(SERVER_PORT) + "\n"
                  "PersistentKeepalive = 25\n")
        if peer["psk"]:
            config += "PresharedKey = " + peer["psk"] + "\n"
        command(["ip", "netns", "exec", namespace, "wg", "setconf",
                 iface, "/dev/stdin"], data=config)
        command(["ip", "-n", namespace, "addr", "add", PEER_IP, "dev", iface])
        command(["ip", "-n", namespace, "link", "set", iface, "mtu", "1420", "up"])
        command(["ip", "-n", namespace, "link", "set", "lo", "up"])
        command(["ip", "-n", namespace, "route", "add", "default", "dev", iface])
        yield
    finally:
        cleanup_failed = False
        if created_link:
            try:
                command(["ip", "link", "delete", iface], timeout=8)
            except SmokeFailure:
                cleanup_failed = True
        if created_namespace:
            try:
                command(["ip", "netns", "delete", namespace], timeout=8)
            except SmokeFailure:
                cleanup_failed = True
        if cleanup_failed:
            raise SmokeFailure("isolated_namespace_cleanup_unconfirmed")


def smoke():
    destination = preflight()
    peer = existing_peer()
    namespace = "pwgsm-" + secrets.token_hex(5)
    iface = "pwgsm" + secrets.token_hex(4)
    with isolated_peer(peer, namespace, iface):
        route = command(["ip", "-n", namespace, "route", "get", destination])
        if not re.search(r"\bdev\s+" + re.escape(iface) + r"\b", route):
            raise SmokeFailure("isolated_route_unavailable")
        output = command(["ip", "netns", "exec", namespace, "python3", "-c",
                          NETWORK_PROBE, destination], timeout=40)
        try:
            probe = json.loads(output)
        except ValueError:
            raise SmokeFailure("probe_response_invalid") from None
        if probe != {"dns": "ok", "https": "ok", "exit_ip": SERVER_IP}:
            raise SmokeFailure("probe_response_invalid")
        handshake = command(["ip", "netns", "exec", namespace, "wg", "show",
                             iface, "latest-handshakes"])
        transfer = command(["ip", "netns", "exec", namespace, "wg", "show",
                            iface, "transfer"])
        try:
            timestamp = int(handshake.split()[1])
            received = int(transfer.split()[1])
            sent = int(transfer.split()[2])
        except (IndexError, ValueError):
            raise SmokeFailure("handshake_or_transfer_missing") from None
        age = int(time.time()) - timestamp
        if age < -5 or age > 180 or received < 1 or sent < 1:
            raise SmokeFailure("handshake_or_transfer_invalid")
        return {"result": "healthy", "server": "wg0", "peer": PEER_NAME,
                "handshake_age_seconds": age, "received_bytes": received,
                "sent_bytes": sent, "dns": "ok", "https": "ok",
                "public_exit_ip": probe["exit_ip"], "isolated_namespace": True}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Shop -> WG0 independent smoke test")
    parser.add_argument("--check-only", action="store_true",
                        help="Read-only prerequisite check")
    args = parser.parse_args(argv)
    try:
        if args.check_only:
            preflight()
            print(json.dumps({"ready_for_test": True}))
        else:
            print(json.dumps(smoke(), ensure_ascii=False))
        return 0
    except SmokeFailure as exc:
        print(json.dumps({"result": "not_verified", "error": str(exc)}))
        return 1
    except Exception:
        # Never output an upstream exception containing a secret.
        print(json.dumps({"result": "not_verified",
                          "error": "unexpected_probe_failure"}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
