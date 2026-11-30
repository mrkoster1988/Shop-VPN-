"""AWG 2.0 configuration contract before turning on Shop/Flow sales."""
import asyncio
import base64
import httpx
import pytest
from app.wgdashboard_awg import WGDashboardAWG2
from app.panel import PanelError
from test_wgdashboard_peers import PROFILE, PRIVATE

SERVER = base64.b64encode(bytes(range(1, 33))).decode()
AWG = f"""[Interface]
PrivateKey = {PRIVATE}
Address = 10.77.0.2/32
DNS = 1.1.1.1
Jc = 4
Jmin = 10
Jmax = 50
S1 = 98
S2 = 52
S3 = 33
S4 = 15
H1 = 100000-100020
H2 = 200000-200020
H3 = 300000-300020
H4 = 400000-400020
I1 = <r 2><b 0xaaff>
[Peer]
PublicKey = {SERVER}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example:51821
PersistentKeepalive = 25
"""
PROFILE_AWG = PROFILE | {"configuration": "awg0"}


def adapter_request(*, raw=AWG, target_protocol="awg", state="active"):
    adapter = WGDashboardAWG2(PROFILE_AWG)
    public = adapter.identity(PRIVATE)
    calls = []

    def handler(req):
        calls.append(req)
        assert req.headers["wg-dashboard-apikey"] == PROFILE_AWG["token"]
        if req.url.path.endswith("getWireguardConfigurations"):
            data = [{"Name": "awg0", "Protocol": target_protocol,
                     "Status": True}]
        elif req.url.path.endswith("getWireguardConfigurationInfo"):
            data = {
                "configurationInfo": {"Name": "awg0", "Protocol": target_protocol},
                "configurationPeers": [{"id": public}] if state == "active" else [],
                "configurationRestrictedPeers": [{"id": public}] if state == "restricted" else [],
            }
        else:
            assert req.url.path.endswith("/api/downloadPeer/awg0")
            assert req.url.params["id"] == public
            data = {"file": raw, "fileName": "../../unsafe.conf"}
        return httpx.Response(200, json={"status": True, "data": data})

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await adapter.download_config(client, PRIVATE)
    return asyncio.run(run()), calls


def test_awg2_endpoint_and_keys_verified_without_wg_sales_changes():
    config, calls = adapter_request()
    assert len(calls) == 3
    assert "S3 = 33" in config and "S4 = 15" in config
    assert "Endpoint = vpn.example:51821" in config
    assert "PrivateKey = " + PRIVATE in config
    assert "PostUp" not in config


@pytest.mark.parametrize("protocol", ["wg", "unknown"])
def test_awg_refuses_non_awg_interfaces(protocol):
    with pytest.raises(PanelError):
        adapter_request(target_protocol=protocol)


@pytest.mark.parametrize("bad,code", [
    (AWG.replace("S3 = 33\n", ""), "AWG2RequiredParametersMissing"),
    (AWG.replace("S4 = 15\n", ""), "AWG2RequiredParametersMissing"),
    (AWG.replace("S1 = 98", "S1 = 99999"), "AWG2InvalidParameter"),
    (AWG.replace("Jmin = 10", "Jmin = 100"), "AWG2InvalidParameter"),
    (AWG.replace("H2 = 200000-200020", "H2 = 100000-100020"), "AWG2OverlappingHeaders"),
    (AWG.replace("H3 = 300000-300020", "H3 = 900-800"), "AWG2InvalidHeader"),
    (AWG.replace("Jc = 4", "Jc = 4\nPostUp = bash unsafe"), "AWG2UnsupportedParameter"),
    (AWG.replace("DNS = 1.1.1.1", "DNS = 1.1.1.1\n PostUp = touch /tmp/executed"), "AWG2MultilineValue"),
    (AWG.replace("I1 = <r 2><b 0xaaff>", "I1 = <b 0xzz>"), "AWG2InvalidCPS"),
    (AWG.replace("I1 = <r 2><b 0xaaff>", "I1 = <r 2"), "AWG2InvalidCPS"),
    (AWG.replace("I1 = <r 2><b 0xaaff>", "I1 = <unknown 2>"), "AWG2InvalidCPS"),
    (AWG.replace("Jc = 4", "Jc = 4\nHeaderProtectionKey = invalid"), "AWG2UnsupportedParameter"),
    (AWG.replace("10.77.0.2/32", "invalid"), "WGDashboardConfigAddress"),
    (AWG.replace(PRIVATE, SERVER), "WGDashboardConfigPrivateKey"),
    (AWG.replace("51821", "70000"), "WGDashboardConfigEndpoint"),
    (AWG + "\n[Unknown]\nx=y", "AWG2ConfigSections"),
])
def test_awg2_invalid_profile_is_rejected_without_leaking_keys(bad, code):
    with pytest.raises(PanelError) as err:
        adapter_request(raw=bad)
    assert err.value.args == (code,)
    assert PRIVATE not in str(err.value)
    assert PROFILE_AWG["token"] not in str(err.value)


def test_awg2_corrects_only_single_unambiguous_endpoint():
    got, _ = adapter_request(raw=AWG.replace("vpn.example:51821", "vpn.example:51821:51821"))
    assert "Endpoint = vpn.example:51821\n" in got
    with pytest.raises(PanelError, match="WGDashboardConfigEndpoint"):
        adapter_request(raw=AWG.replace("vpn.example:51821", "vpn.example:51822:51821"))


def test_awg2_only_downloads_confirmed_active_peer():
    with pytest.raises(PanelError, match="WGDashboardPeerUnavailable"):
        adapter_request(state="restricted")


def test_awg2_catalog_still_not_saleable():
    from app import protocols
    item = next(p for p in protocols.catalog()["protocols"] if p["id"] == "amneziawg")
    assert item["driver_id"] is None
    assert item["implementation"] == "planned"
    assert "amneziawg" not in protocols.supported_drivers()
