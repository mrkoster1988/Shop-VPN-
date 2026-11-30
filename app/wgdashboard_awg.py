"""AWG 2.0 WGDashboard adapter contract; not routed to Shop sales yet.

A WGDashboard 4.3.x AmneziaWG interface is distinct from WireGuard's
Protocol=wg. A validated AWG client profile is not evidence of live traffic.
AWG 3.1 requires its own compatible controller and tests.
"""
import base64
import configparser
import io
import re
from .wgdashboard import WGDashboard
from .panel import PanelError


NUMERIC = ("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4")
HEADERS = ("H1", "H2", "H3", "H4")
CPS = ("I1", "I2", "I3", "I4", "I5")
AWG_KEYS = frozenset(NUMERIC + HEADERS + CPS)
MAX_PROFILE_BYTES = 16384


def _integer(value, field):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,5}", value):
        raise PanelError("AWG2InvalidParameter")
    number = int(value)
    if not 0 <= number <= 65535:
        raise PanelError("AWG2InvalidParameter")
    return number


def _header_range(value):
    if not re.fullmatch(r"[0-9]{1,10}(?:-[0-9]{1,10})?", value or ""):
        raise PanelError("AWG2InvalidHeader")
    parts = [int(x) for x in value.split("-")]
    if any(x > 4294967295 for x in parts):
        raise PanelError("AWG2InvalidHeader")
    low, high = (parts[0], parts[0]) if len(parts) == 1 else parts
    if low > high:
        raise PanelError("AWG2InvalidHeader")
    return low, high


def _cps(value):
    """Validate bounded AWG2 CPS grammar before handing a profile to a client."""
    if not value:
        return
    if len(value) > 2048:
        raise PanelError("AWG2InvalidCPS")
    offset, approximate_length = 0, 0
    while offset < len(value):
        m = re.match(r"<([a-z]{1,2})(?:\s+([^<>]+))?>", value[offset:])
        if m is None:
            raise PanelError("AWG2InvalidCPS")
        tag, arg = m.group(1), m.group(2)
        if tag == "b":
            if not arg:
                raise PanelError("AWG2InvalidCPS")
            code = arg.removeprefix("0x")
            if not code or len(code) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", code):
                raise PanelError("AWG2InvalidCPS")
            approximate_length += len(code) // 2
        elif tag in ("r", "rc", "rd", "dz"):
            if not arg or not re.fullmatch(r"[0-9]{1,4}", arg):
                raise PanelError("AWG2InvalidCPS")
            count = int(arg)
            if not 1 <= count <= (4 if tag == "dz" else 1024):
                raise PanelError("AWG2InvalidCPS")
            approximate_length += count
        elif tag in ("t", "d", "ds"):
            if arg is not None:
                raise PanelError("AWG2InvalidCPS")
            approximate_length += 4 if tag == "t" else 0
        else:
            raise PanelError("AWG2InvalidCPS")
        if approximate_length > 4096:
            raise PanelError("AWG2InvalidCPS")
        offset += m.end()


class WGDashboardAWG2(WGDashboard):
    """Separate AWG adapter. Existing WG subscription and peer paths unchanged."""

    async def check(self, client):
        response = await client.get(
            self.profile["url"] + "/api/getWireguardConfigurations",
            headers={"wg-dashboard-apikey": self.profile["token"]},
        )
        response.raise_for_status()
        try:
            body = response.json()
        except ValueError:
            raise PanelError("UnsupportedWGDashboardSchema") from None
        if (not isinstance(body, dict) or body.get("status") is not True
                or not isinstance(body.get("data"), list)
                or any(not isinstance(item, dict)
                       or not isinstance(item.get("Name"), str)
                       or item.get("Protocol") not in ("awg", "wg")
                       or type(item.get("Status")) is not bool
                       for item in body["data"])):
            raise PanelError("UnsupportedWGDashboardSchema")
        matches = [item for item in body["data"]
                   if item["Name"] == self.profile["configuration"]]
        if (len(matches) != 1 or matches[0]["Protocol"] != "awg"
                or matches[0]["Status"] is not True):
            raise PanelError("AWG2InterfaceUnavailable")
        return {"amneziawg_interface": True,
                "supported_schema": True,
                "traffic_verified": False}

    async def peer_rows(self, client):
        data = await self.request(
            client, "GET", "getWireguardConfigurationInfo",
            params={"configurationName": self.profile["configuration"]},
        )
        if not isinstance(data, dict):
            raise PanelError("UnsupportedWGDashboardSchema")
        info = data.get("configurationInfo")
        if (not isinstance(info, dict)
                or info.get("Name") != self.profile["configuration"]
                or info.get("Protocol") != "awg"):
            raise PanelError("AWG2InterfaceMismatch")
        groups = []
        for field in ("configurationPeers", "configurationRestrictedPeers"):
            rows = data.get(field)
            if (not isinstance(rows, list) or
                    any(not isinstance(row, dict)
                        or not isinstance(row.get("id"), str) for row in rows)):
                raise PanelError("UnsupportedWGDashboardSchema")
            groups.append((field, rows))
        return groups

    @staticmethod
    def validate_config(raw, private_key):
        """Strict AWG2 client profile with all S1-S4, no shell hooks or AWG3.1 keys."""
        if (not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_PROFILE_BYTES
                or "\x00" in raw):
            raise PanelError("UnsupportedAWG2Config")
        parser = configparser.ConfigParser(interpolation=None, strict=True)
        parser.optionxform = str
        try:
            parser.read_string(raw)
        except (configparser.Error, ValueError):
            raise PanelError("AWG2ConfigSections") from None
        if set(parser.sections()) != {"Interface", "Peer"} or parser.defaults():
            raise PanelError("AWG2ConfigSections")
        # ConfigParser folds indented lines; awg-quick may reparse them as
        # executable directives, so reject every multiline value.
        if any("\n" in value or "\r" in value for section in parser.sections()
               for value in parser[section].values()):
            raise PanelError("AWG2MultilineValue")
        interface = parser["Interface"]
        # The existing WG validator remains authoritative for keys, IPs,
        # AllowedIPs, endpoint and forbidden executable hooks.
        if set(interface) - (AWG_KEYS | {
            "PrivateKey", "Address", "DNS", "MTU", "ListenPort",
        }):
            raise PanelError("AWG2UnsupportedParameter")
        if not set(NUMERIC + HEADERS).issubset(interface):
            raise PanelError("AWG2RequiredParametersMissing")
        numeric = {key: _integer(interface[key], key) for key in NUMERIC}
        if numeric["Jmin"] > numeric["Jmax"]:
            raise PanelError("AWG2InvalidParameter")
        ranges = [_header_range(interface[key]) for key in HEADERS]
        ordered = sorted(ranges)
        if any(ordered[i][1] >= ordered[i + 1][0]
               for i in range(len(ordered) - 1)):
            raise PanelError("AWG2OverlappingHeaders")
        for key in CPS:
            if key not in interface:
                continue
            value = interface[key]
            if any(not (32 <= ord(ch) <= 126) for ch in value):
                raise PanelError("AWG2InvalidCPS")
            _cps(value)
        # Strip only AWG-specific settings for the well-tested WG identity,
        # IP, endpoint and injection-safe validation; never strip other fields.
        clean = configparser.ConfigParser(interpolation=None, strict=True)
        clean.optionxform = str
        clean["Interface"] = {key: value for key, value in interface.items()
                              if key not in AWG_KEYS}
        clean["Peer"] = dict(parser["Peer"])
        standard_text = io.StringIO()
        clean.write(standard_text)
        validated = WGDashboard.validate_config(standard_text.getvalue(), private_key)
        verified = configparser.ConfigParser(interpolation=None, strict=True)
        verified.optionxform = str
        verified.read_string(validated)
        parser["Peer"]["Endpoint"] = verified["Peer"]["Endpoint"]
        output = io.StringIO()
        parser.write(output)
        return output.getvalue()
