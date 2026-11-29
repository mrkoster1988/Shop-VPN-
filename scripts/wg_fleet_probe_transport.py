#!/usr/bin/env python3
"""Bounded HTTPS evidence for the two external WireGuard observers.

Only numeric, approved addresses are dialled. The caller checks their routes
and runs this helper in its dedicated namespace. A complete authenticated HTTP
status is enough to distinguish control-service availability from a failed
transport; no response body, redirects or system DNS are needed.
"""
import ipaddress
import math
from pathlib import Path
import re
import secrets
import socket
import ssl
import sys
import time
import urllib.parse


MAX_ADDRESSES = 4
MAX_DNS_ANSWERS = 64
MAX_STATUS_LINE_BYTES = 1024
ATTEMPT_SECONDS = 4


class ProbeFailure(Exception):
    pass


class Deadline:
    def __init__(self, seconds=60, *, end=None):
        self.end = time.monotonic() + seconds if end is None else end
        if not math.isfinite(self.end):
            raise ProbeFailure('deadline_exceeded')

    def timeout(self, maximum):
        remaining = self.end - time.monotonic()
        if remaining <= 0:
            raise ProbeFailure('deadline_exceeded')
        return min(maximum, remaining)

    def child(self, maximum, *, reserve=0):
        return Deadline(end=min(self.end - reserve, time.monotonic() + maximum))


def approved_addresses(values, family):
    """Validate the complete bounded answer before selecting unique candidates."""
    if type(family) is not int or family not in (4, 6) or not isinstance(values, list) or not 1 <= len(values) <= MAX_DNS_ANSWERS:
        raise ProbeFailure('dns_failed')
    selected = []
    for value in values:
        try:
            address = ipaddress.ip_address(value)
        except (TypeError, ValueError):
            raise ProbeFailure('dns_failed') from None
        if (not isinstance(value, str) or '%' in value or str(address) != value
                or address.version != family or not address.is_global
                or address.is_multicast or address.is_reserved
                or getattr(address, 'ipv4_mapped', None) is not None):
            raise ProbeFailure('dns_failed')
        if value not in selected:
            selected.append(value)
    return selected[:MAX_ADDRESSES]


def probe_addresses(addresses, family, expected_status, deadline, attempt):
    """Retry path failures only, under one budget including the route checks."""
    if type(expected_status) is not int or expected_status not in (200, 204):
        raise ProbeFailure('https_failed')
    failure = 'https_failed'
    for address in approved_addresses(addresses, family):
        deadline.timeout(1)
        attempt_deadline = deadline.child(ATTEMPT_SECONDS)
        try:
            status = attempt(address, attempt_deadline)
            # Discard late results even if a fake/foreign subprocess returned.
            attempt_deadline.timeout(1)
            if not isinstance(status, str) or not re.fullmatch(r'[1-5][0-9]{2}', status):
                raise ProbeFailure('https_failed')
        except ProbeFailure as error:
            # An individual timeout permits another approved address, whereas
            # the shared deadline is never renewed by retries.
            deadline.timeout(1)
            if str(error) not in ('https_failed', 'route_mismatch', 'deadline_exceeded'):
                raise
            failure = 'https_failed' if str(error) == 'deadline_exceeded' else str(error)
            continue
        if int(status) != expected_status:
            raise ProbeFailure('https_service_unavailable')
        return
    raise ProbeFailure(failure)


def https_command(parsed, interface, family, address, deadline):
    path = urllib.parse.quote(parsed.path or '/', safe="/%:@!$&'()*+,;=-._~")
    path += '?pushok_probe_nonce=' + secrets.token_hex(12)
    return [sys.executable, str(Path(__file__).resolve()), '--https', parsed.hostname,
            str(parsed.port or 443), path, interface, str(family), address, repr(deadline.end)]


def _status_line(client, deadline):
    line = bytearray()
    while len(line) < MAX_STATUS_LINE_BYTES:
        client.settimeout(deadline.timeout(ATTEMPT_SECONDS))
        chunk = client.recv(1)
        deadline.timeout(1)
        if not chunk:
            raise ProbeFailure('https_failed')
        line.extend(chunk)
        if chunk == b'\n':
            match = re.fullmatch(rb'HTTP/1\.[01] ([1-5][0-9]{2})(?: [\t\x20-\x7e\x80-\xff]*)?\r\n', line)
            if not match:
                raise ProbeFailure('https_failed')
            return int(match[1])
    raise ProbeFailure('https_failed')


def https_status(hostname, port, path, interface, family, address, deadline):
    """Run INSIDE the probe namespace; close immediately after the status line."""
    approved_addresses([address], family)
    if (not isinstance(hostname, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', hostname)
            or any(not part or len(part) > 63 for part in hostname.split('.'))
            or type(port) is not int or not 1 <= port <= 65535
            or not isinstance(path, str) or len(path) > 4096 or not path.startswith('/')
            or not path.isascii() or any(ord(ch) < 33 or ord(ch) == 127 for ch in path)
            or not isinstance(interface, str) or interface == 'lo'
            or not re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_.-]{0,14}', interface)):
        raise ProbeFailure('https_failed')
    host = hostname if port == 443 else hostname + ':' + str(port)
    request = ('GET ' + path + ' HTTP/1.1\r\nHost: ' + host + '\r\n'
               'Cache-Control: no-cache\r\nConnection: close\r\n\r\n').encode('ascii')
    try:
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_alpn_protocols(['http/1.1'])
        with socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, socket.SOCK_STREAM) as client:
            client.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode('ascii') + b'\0')
            client.settimeout(deadline.timeout(ATTEMPT_SECONDS))
            client.connect((address, port))
            client.settimeout(deadline.timeout(ATTEMPT_SECONDS))
            with context.wrap_socket(client, server_hostname=hostname) as secure:
                secure.settimeout(deadline.timeout(ATTEMPT_SECONDS))
                secure.sendall(request)
                return _status_line(secure, deadline)
    except (OSError, ValueError):
        raise ProbeFailure('https_failed') from None


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 8 or args[0] != '--https':
        return 2
    try:
        # The subprocess cannot grant itself a fresh attempt budget if launch
        # consumed part of the parent's absolute monotonic deadline.
        deadline = Deadline(end=min(float(args[7]), time.monotonic() + ATTEMPT_SECONDS))
        status = https_status(args[1], int(args[2]), args[3], args[4], int(args[5]), args[6], deadline)
        print(status)
        return 0
    except Exception:
        return 2  # Never expose hostnames, addresses, bodies or raw TLS errors.


if __name__ == '__main__':
    raise SystemExit(main())
