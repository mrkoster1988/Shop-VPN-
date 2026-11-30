"""StrongSwan config staging has no service, key or firewall effects."""
import importlib.util
import ipaddress
import os
from pathlib import Path
import stat
import tempfile
import pytest


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("strongswan_staging", ROOT / "scripts/strongswan_staging.py")
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)


def plan():
    return s.prepare("vpn.example.com", "10.77.0.0/24", "1.1.1.1",
                     "vpn-cert.pem", ["10.0.0.0/22", "172.18.0.0/16"])


def test_certificate_auth_and_private_pool_only():
    config = s.render(plan())
    assert "auth = pubkey" in config
    assert "auth = psk" not in config and "auth = eap" not in config
    assert "local_ts = 0.0.0.0/0" in config
    assert "version = 2" in config
    assert "addrs = 10.77.0.0/24" in config
    assert "certs = vpn-cert.pem" in config
    assert "secret =" not in config
    assert plan()["traffic_verified"] is False


@pytest.mark.parametrize("gateway", ["example", "host;evil.example", "-bad.example.com",
                                     "http://vpn.example.com", "a" * 64 + ".example.com"])
def test_gateway_validation_rejects_injection(gateway):
    with pytest.raises(s.PlanError, match="InvalidGatewayFQDN"):
        s.prepare(gateway, "10.77.0.0/24", "1.1.1.1",
                  "server.pem", ["10.0.0.0/22"])


@pytest.mark.parametrize("pool,avoid,code", [
    ("10.0.0.0/24", ["10.0.0.0/22"], "OverlappingAddressPools"),
    ("10.77.0.0/16", ["10.0.0.0/22"], "InvalidAddressOrPool"),
    ("10.77.0.0/24", [], "KnownNetworkListRequired"),
    ("8.8.8.0/24", ["10.0.0.0/22"], "InvalidAddressOrPool"),
    ("127.0.0.0/24", ["10.0.0.0/22"], "InvalidAddressOrPool"),
    ("169.254.0.0/24", ["10.0.0.0/22"], "InvalidAddressOrPool"),
    ("240.0.0.0/24", ["10.0.0.0/22"], "InvalidAddressOrPool"),
    ("10.77.0.1/24", ["10.0.0.0/22"], "InvalidAddressOrPool"),
])
def test_pool_checks_block_overlap_and_public_ranges(pool, avoid, code):
    with pytest.raises(s.PlanError, match=code):
        s.prepare("vpn.example.com", pool, "1.1.1.1", "server.pem", avoid)


def test_new_private_staging_directory_does_not_touch_system():
    with tempfile.TemporaryDirectory() as parent:
        destination = Path(parent) / "new-staging"
        report = s.stage(plan(), destination)
        assert report["state"] == "staged_only"
        assert not report["system_changes"]
        assert not report["traffic_verified"]
        assert stat.S_IMODE(destination.stat().st_mode) == 0o700
        file = destination / "swanctl.conf"
        assert stat.S_IMODE(file.stat().st_mode) == 0o600
        assert "vpn.example.com" in file.read_text()
        with pytest.raises(s.PlanError, match="NewAbsoluteStagingDirectoryRequired"):
            s.stage(plan(), destination)


def test_staging_rejects_unsafe_parent_and_symlink():
    with tempfile.TemporaryDirectory() as parent:
        p = Path(parent)
        target = p / "target"
        target.mkdir()
        link = p / "symlink"
        link.symlink_to(target, target_is_directory=True)
        with pytest.raises(s.PlanError, match="NewAbsoluteStagingDirectoryRequired"):
            s.stage(plan(), link)
        bad = p / "bad"
        bad.mkdir(mode=0o777)
        bad.chmod(0o777)
        with pytest.raises(s.PlanError, match="UnsafeStagingParent"):
            s.stage(plan(), bad / "new")


def test_staging_rejects_symlinked_ancestor():
    with tempfile.TemporaryDirectory() as parent:
        root = Path(parent)
        real = root / "real"
        real.mkdir(mode=0o700)
        link = root / "linked"
        link.symlink_to(real, target_is_directory=True)
        with pytest.raises(OSError):
            s.stage(plan(), link / "new")
        assert not (real / "new").exists()


def test_staging_rejects_writable_intermediate_ancestor():
    with tempfile.TemporaryDirectory() as parent:
        root = Path(parent)
        unsafe = root / "unsafe"
        unsafe.mkdir(mode=0o777)
        unsafe.chmod(0o777)
        private = unsafe / "private"
        private.mkdir(mode=0o700)
        with pytest.raises(s.PlanError, match="UnsafeStagingAncestor"):
            s.stage(plan(), private / "new")
        assert not (private / "new").exists()


def test_certificate_filename_cannot_escape_directory():
    for cert in ("../etc/passwd", "server/key.pem", "..", ".pem", "bad;name.pem"):
        with pytest.raises(s.PlanError):
            s.prepare("vpn.example.com", "10.77.0.0/24", "1.1.1.1",
                      cert, ["10.0.0.0/22"])
