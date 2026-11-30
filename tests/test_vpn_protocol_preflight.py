"""Security and API contracts for read-only WG, AWG and IKEv2 preflight."""
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("protocol_preflight", ROOT / "scripts/vpn_protocol_preflight.py")
pre = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pre)


class FakeResponse:
    def __init__(self, data):
        self.data = json.dumps(data).encode()
    def __enter__(self):
        return self
    def __exit__(self, exc_type, exc, tb):
        return False
    def read(self, n):
        return self.data[:n]


class FakeOpener:
    def __init__(self, data):
        self.data = data
        self.calls = []
    def open(self, req, timeout):
        self.calls.append((req, timeout))
        return FakeResponse(self.data)


def profile_file(tmpdir, **overrides):
    file = Path(tmpdir) / "profile.json"
    payload = {"url": "https://dashboard.example", "token": "a" * 48,
               "configuration": "awg0"} | overrides
    file.write_text(json.dumps(payload))
    file.chmod(0o600)
    return file


def test_awg_active_does_not_claim_handshake_or_expose_api_key():
    with tempfile.TemporaryDirectory() as d:
        file = profile_file(d)
        opener = FakeOpener({"status": True, "data": [
            {"Name": "wg0", "Protocol": "wg", "Status": True},
            {"Name": "awg0", "Protocol": "awg", "Status": True}]})
        result = pre.report(awg_profile=file, opener=opener)
        assert result["checks"]["amneziawg"]["state"] == "control_plane_ready"
        assert result["live_traffic_verified"] is False
        assert "a" * 48 not in json.dumps(result)
        assert opener.calls[0][0].get_header("Wg-dashboard-apikey") == "a" * 48
        assert opener.calls[0][1] == 8


def test_wrong_protocol_and_inactive_are_blocked():
    with tempfile.TemporaryDirectory() as d:
        file = profile_file(d)
        for entry, expected in [
            ({"Name": "awg0", "Protocol": "wg", "Status": True}, "WrongProtocol"),
            ({"Name": "awg0", "Protocol": "awg", "Status": False}, "InterfaceInactive")]:
            result = pre.report(awg_profile=file, opener=FakeOpener({"status": True, "data": [entry]}))
            assert result["checks"]["amneziawg"]["code"] == expected
            assert result["checks"]["amneziawg"]["state"] == "blocked"


def test_invalid_schema_and_duplicate_name_fail_closed():
    with tempfile.TemporaryDirectory() as d:
        file = profile_file(d)
        for data in [
            {"status": True, "data": [{"Name": "awg0", "Protocol": "awg", "Status": "true"}]},
            {"status": True, "data": [
                {"Name": "awg0", "Protocol": "awg", "Status": True},
                {"Name": "awg0", "Protocol": "awg", "Status": True}]}]:
            result = pre.report(awg_profile=file, opener=FakeOpener(data))
            assert result["checks"]["amneziawg"]["state"] == "blocked"


def test_profile_file_permissions_http_and_path_are_strict():
    with tempfile.TemporaryDirectory() as d:
        file = profile_file(d)
        file.chmod(0o644)
        try:
            pre.read_profile(file)
            assert False, "World-readable key must be rejected"
        except pre.PreflightError as exc:
            assert str(exc) == "UnsafeProfileFile"
        file.chmod(0o600)
        for url in ("http://public.example:10086", "https://username:secret@host",
                    "https://host/api?secret=1", "ftp://host"):
            file = profile_file(d, url=url)
            try:
                pre.read_profile(file)
                assert False, url
            except pre.PreflightError:
                pass
        file = profile_file(d, url="http://127.0.0.1:10086")
        assert pre.read_profile(file)["url"] == "http://127.0.0.1:10086"


def test_malformed_url_is_sanitized_and_other_checks_continue():
    with tempfile.TemporaryDirectory() as d:
        def runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 1)
        for invalid_url in ("https://[::1", "http://127.0.0.1/\x7f"):
            file = profile_file(d, url=invalid_url)
            result = pre.report(awg_profile=file, strongswan=True, runner=runner)
            assert result["checks"]["amneziawg"] == {
                "state": "blocked", "managed_by": "wgdashboard",
                "code": "InvalidPanelURL", "traffic_verified": False}
            assert result["checks"]["ikev2"]["state"] == "inactive"
            assert result["changes_applied"] is False
            assert invalid_url not in json.dumps(result)


def test_broken_http_chunks_and_status_are_sanitized_without_aborting_other_checks():
    from http.client import IncompleteRead, BadStatusLine

    class BrokenOpener:
        def __init__(self, error):
            self.error = error

        def open(self, req, timeout):
            raise self.error

    with tempfile.TemporaryDirectory() as d:
        file = profile_file(d)
        def runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 1)
        for error in (IncompleteRead(b"partial", 123), BadStatusLine("bad status line")):
            result = pre.report(awg_profile=file, strongswan=True,
                                opener=BrokenOpener(error), runner=runner)
            assert result["checks"]["amneziawg"]["code"] == "DashboardUnavailable"
            assert result["checks"]["amneziawg"]["state"] == "blocked"
            assert result["checks"]["ikev2"]["state"] == "inactive"
            assert result["changes_applied"] is False
            assert "partial" not in json.dumps(result) and "bad status line" not in json.dumps(result)


def test_no_commands_and_unreachable_strongswan_redacted():
    calls = []
    def runner(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0 if cmd[-1] == "strongswan" else 1)
    ready = pre.check_strongswan(runner=runner)
    assert ready["state"] == "unavailable"  # swanctl was attempted and failed.
    assert all(cmd[0] in ("systemctl", "swanctl") for cmd in calls)
    assert all("restart" not in cmd and "start" not in cmd for cmd in calls)


def test_strongswan_with_active_service_and_swanctl_is_only_control_plane_ready():
    def runner(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0)
    result = pre.check_strongswan(runner=runner)
    assert result["state"] == "control_plane_ready"
    assert result["traffic_verified"] is False
