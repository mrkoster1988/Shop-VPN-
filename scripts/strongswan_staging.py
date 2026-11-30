#!/usr/bin/env python3
"""Stage a certificate-authenticated strongSwan IKEv2 config without installing it.

No package/network/firewall/systemd/peer changes and no keys are generated.
The operator must separately provide and verify certificates and private keys,
review NAT/routing, and manually activate in a dedicated staging environment.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys


class PlanError(ValueError):
    pass


def _hostname(value):
    if (not isinstance(value, str) or len(value) > 253
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                   for label in value.lower().split(".")) or "." not in value):
        raise PlanError("InvalidGatewayFQDN")
    return value.lower()


def _filename(value):
    if (not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}", value)
            or ".." in value or "/" in value):
        raise PlanError("InvalidCertificateFilename")
    return value


def prepare(gateway, pool, dns, certificate, avoid):
    gateway = _hostname(gateway)
    certificate = _filename(certificate)
    try:
        block = ipaddress.ip_network(pool, strict=True)
        resolver = ipaddress.ip_address(dns)
        existing = [ipaddress.ip_network(s, strict=False) for s in avoid]
    except ValueError as exc:
        raise PlanError("InvalidAddressOrPool") from exc
    if (block.version != 4 or not block.is_private or not (24 <= block.prefixlen <= 29)
            or resolver.version != 4):
        raise PlanError("InvalidAddressOrPool")
    if not existing:
        raise PlanError("KnownNetworkListRequired")
    if any(block.overlaps(other) for other in existing if other.version == 4):
        raise PlanError("OverlappingAddressPools")
    return {
        "gateway": gateway, "pool": str(block), "dns": str(resolver),
        "certificate": certificate,
        "authentication": "client_x509_certificates_only",
        "ports_required": ["500/udp", "4500/udp"],
        "network_verified_on_host": False,
        "certificate_verified_on_host": False,
        "firewall_or_nat_modified": False,
        "traffic_verified": False,
    }


def render(plan):
    return (
        "# Pushok IKEv2 stage only; install separately after review.\n"
        "connections {\n"
        "  pushok-ikev2 {\n"
        "    version = 2\n"
        "    local_addrs = %any\n"
        "    remote_addrs = %any\n"
        "    pools = pushok-ikev2-v4\n"
        "    local {\n"
        "      auth = pubkey\n"
        f"      id = {plan['gateway']}\n"
        f"      certs = {plan['certificate']}\n"
        "    }\n"
        "    remote {\n"
        "      auth = pubkey\n"
        "    }\n"
        "    children {\n"
        "      pushok-traffic {\n"
        "        local_ts = 0.0.0.0/0\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "}\n"
        "pools {\n"
        "  pushok-ikev2-v4 {\n"
        f"    addrs = {plan['pool']}\n"
        f"    dns = {plan['dns']}\n"
        "  }\n"
        "}\n"
    )


def stage(plan, destination):
    destination = Path(destination)
    if not destination.is_absolute() or destination.exists() or destination.is_symlink():
        raise PlanError("NewAbsoluteStagingDirectoryRequired")
    parent = destination.parent
    info = parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o022):
        raise PlanError("UnsafeStagingParent")
    destination.mkdir(mode=0o700)
    try:
        path = destination / "swanctl.conf"
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            output.write(render(plan))
            output.flush()
            os.fsync(output.fileno())
        path.chmod(0o600)
    except BaseException:
        # Keep the new directory for inspection rather than deleting unknown data.
        raise
    return {"state": "staged_only", "file": str(path),
            "system_changes": False, "certificates_created": False,
            "traffic_verified": False}


def main(argv=None):
    p = argparse.ArgumentParser(description="Review-only strongSwan IKEv2 swanctl config")
    p.add_argument("--gateway", required=True, help="FQDN matching server certificate SAN")
    p.add_argument("--pool", required=True, help="Exclusive private IPv4 /24..../29")
    p.add_argument("--dns", required=True)
    p.add_argument("--server-cert", required=True, help="Existing file name in swanctl x509 directory")
    p.add_argument("--avoid-network", action="append", required=True,
                   help="Repeat for each existing WireGuard, AWG, Docker and LAN subnet")
    p.add_argument("--stage", type=Path, help="Create NEW private directory with swanctl.conf")
    args = p.parse_args(argv)
    try:
        plan = prepare(args.gateway, args.pool, args.dns, args.server_cert, args.avoid_network)
        report = stage(plan, args.stage) if args.stage else plan
    except (PlanError, OSError) as exc:
        print(json.dumps({"state": "blocked",
                          "code": str(exc) if isinstance(exc, PlanError) else "FilesystemError",
                          "changes_applied": False}, ensure_ascii=False))
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
