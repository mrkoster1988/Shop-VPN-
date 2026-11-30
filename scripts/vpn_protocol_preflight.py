#!/usr/bin/env python3
"""Read-only inventory for WGDashboard WireGuard/AmneziaWG and local strongSwan.

No provisioning, no tokens in logs, no service or firewall changes.
Run on an authorized operator host; strongSwan checks refer to THIS host.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
from urllib.error import HTTPError, URLError
from http.client import HTTPException
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener


class PreflightError(Exception):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise PreflightError("RedirectForbidden")


def read_profile(filename):
    path = Path(filename)
    try:
        st = path.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
                or st.st_uid != os.geteuid() or (st.st_mode & 0o077)):
            raise PreflightError("UnsafeProfileFile")
        with path.open("rb") as stream:
            raw = stream.read(8193)
        if len(raw) > 8192:
            raise PreflightError("OversizedProfileFile")
        profile = json.loads(raw)
    except (OSError, ValueError, UnicodeError) as exc:
        raise PreflightError("InvalidProfileFile") from exc
    if not isinstance(profile, dict):
        raise PreflightError("InvalidProfileFile")
    url, token, name = (profile.get(k) for k in ("url", "token", "configuration"))
    if not all(isinstance(x, str) for x in (url, token, name)):
        raise PreflightError("InvalidProfileFields")
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        parsed.port
    except ValueError as exc:
        raise PreflightError("InvalidPanelURL") from exc
    if (not host or parsed.username or parsed.password or parsed.query or parsed.fragment
            or parsed.scheme not in ("http", "https")
            or any(not (33 <= ord(ch) <= 126) for ch in url)):
        raise PreflightError("InvalidPanelURL")
    if parsed.scheme == "http":
        # An API key must not cross the public network in cleartext.
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = host == "localhost"
        if not loopback:
            raise PreflightError("HTTPSRequired")
    if not re.fullmatch(r"[A-Za-z0-9_=+.-]{1,64}", name):
        raise PreflightError("InvalidConfigurationName")
    if not (32 <= len(token) <= 2048 and all(33 <= ord(ch) <= 126 for ch in token)):
        raise PreflightError("InvalidAPIKey")
    return {"url": url.rstrip("/"), "token": token, "configuration": name}


def check_dashboard(profile, protocol, *, opener=None):
    """Only confirm WGD active API schema; do not claim an actual VPN handshake."""
    if protocol not in ("wg", "awg"):
        raise PreflightError("InvalidProtocol")
    if opener is None:
        opener = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context()), NoRedirect())
    request = Request(profile["url"] + "/api/getWireguardConfigurations",
                      headers={"wg-dashboard-apikey": profile["token"]}, method="GET")
    try:
        with opener.open(request, timeout=8) as response:
            raw = response.read(131073)
        if len(raw) > 131072:
            raise PreflightError("OversizedResponse")
        body = json.loads(raw)
    except (HTTPError, URLError, HTTPException, OSError, ValueError, UnicodeError) as exc:
        raise PreflightError("DashboardUnavailable") from exc
    if (not isinstance(body, dict) or body.get("status") is not True
            or not isinstance(body.get("data"), list)):
        raise PreflightError("DashboardSchemaMismatch")
    entries = body["data"]
    if any(not isinstance(item, dict) or
           not isinstance(item.get("Name"), str) or
           item.get("Protocol") not in ("wg", "awg") or
           type(item.get("Status")) is not bool for item in entries):
        raise PreflightError("DashboardSchemaMismatch")
    matches = [row for row in entries if row["Name"] == profile["configuration"]]
    if len(matches) != 1:
        raise PreflightError("ConfigurationMissingOrAmbiguous")
    if matches[0]["Protocol"] != protocol:
        raise PreflightError("WrongProtocol")
    if matches[0]["Status"] is not True:
        raise PreflightError("InterfaceInactive")
    return {"state": "control_plane_ready", "managed_by": "wgdashboard",
            "protocol": protocol, "traffic_verified": False}


def check_strongswan(*, runner=subprocess.run):
    """The local daemon's control plane only; never expose SA, IP or login."""
    services = ("strongswan", "strongswan-swanctl", "strongswan-starter")
    active = False
    for name in services:
        try:
            result = runner(["systemctl", "is-active", "--quiet", name],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=5, check=False)
            if result.returncode == 0:
                active = True
                break
        except (OSError, subprocess.TimeoutExpired):
            return {"state": "unavailable", "managed_by": "strongswan",
                    "traffic_verified": False}
    if not active:
        return {"state": "inactive", "managed_by": "strongswan", "traffic_verified": False}
    try:
        result = runner(["swanctl", "--list-conns"], stdin=subprocess.DEVNULL,
                        capture_output=True, timeout=8, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return {"state": "unavailable", "managed_by": "strongswan", "traffic_verified": False}
    return {"state": "control_plane_ready" if result.returncode == 0 else "unavailable",
            "managed_by": "strongswan", "traffic_verified": False}


def report(*, wg_profile=None, awg_profile=None, strongswan=False, opener=None, runner=subprocess.run):
    results = {}
    for proto, filename in (("wg", wg_profile), ("awg", awg_profile)):
        if filename is None:
            results["wireguard" if proto == "wg" else "amneziawg"] = {
                "state": "not_checked", "managed_by": "wgdashboard", "traffic_verified": False}
            continue
        try:
            profile = read_profile(filename)
            state = check_dashboard(profile, proto, opener=opener)
        except PreflightError as exc:
            state = {"state": "blocked", "managed_by": "wgdashboard",
                     "code": str(exc), "traffic_verified": False}
        results["wireguard" if proto == "wg" else "amneziawg"] = state
    results["ikev2"] = (check_strongswan(runner=runner) if strongswan else
                       {"state": "not_checked", "managed_by": "strongswan",
                        "traffic_verified": False})
    return {"schema_version": 1, "read_only": True, "changes_applied": False,
            "live_traffic_verified": False, "checks": results}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only Pushok VPN protocol diagnostics")
    parser.add_argument("--wg-profile", type=Path)
    parser.add_argument("--awg-profile", type=Path)
    parser.add_argument("--strongswan-local", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if not (args.wg_profile or args.awg_profile or args.strongswan_local):
        parser.error("Select at least one protocol check")
    result = report(wg_profile=args.wg_profile, awg_profile=args.awg_profile,
                    strongswan=args.strongswan_local)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        for name, item in result["checks"].items():
            print(f"{name}: {item['state']}" + (f" ({item['code']})" if "code" in item else ""))
        print("Read-only checks: no peers created and no live VPN traffic verified.")
    return 1 if any(x["state"] in ("blocked", "inactive", "unavailable")
                    for x in result["checks"].values()) else 0


if __name__ == "__main__":
    sys.exit(main())
