"""Versioned WGDashboard API bootstrap contract, with no live HTTP."""
import contextlib
import json
from pathlib import Path
import sys

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
try:
    import pushok_deploy_api_key as api
finally:
    sys.path.remove(str(SCRIPTS))

SPEC = {'ip':'8.8.4.4','image':'ghcr.io/wgdashboard/wgdashboard@sha256:'+'a'*64}
KEY = 'k'*43
SEED = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'


def test_rfc6238_sha1_truncated_to_six_digits():
    assert api.totp(SEED, 59) == '287082'
    with pytest.raises(api.KeyFailure):
        api.totp('not-a-base32-seed', 59)


@pytest.fixture
def panel(monkeypatch, tmp_path):
    monkeypatch.setattr(api.boot, 'ROOT', tmp_path)
    monkeypatch.setattr(api.boot, 'check_host', lambda *_: None)
    monkeypatch.setattr(api.boot, 'read_state', lambda: {
        **SPEC, 'state':'local_ready', 'owner':'owned'})
    monkeypatch.setattr(api.boot, 'verify', lambda *_: None)
    monkeypatch.setattr(api.boot, 'command', lambda *a, **kw: '')
    monkeypatch.setattr(api.boot, 'private_file', lambda *_: None)
    monkeypatch.setattr(api, 'credentials', lambda: ('p'*48, SEED))
    monkeypatch.setattr(api, 'opener', object)
    state = {'keys':[], 'calls':[], 'lost':False, 'auth':False}
    def call(client, endpoint, *, body=None, token=None, unauthorized=False):
        state['calls'].append(endpoint)
        if endpoint == 'handshake':
            assert unauthorized
            return None
        if endpoint == 'authenticate':
            assert body['username'] == 'pushokadmin'
            assert body['password'] == 'p'*48
            assert len(body['totp']) == 6
            state['auth'] = True
        elif endpoint == 'getDashboardAPIKeys':
            assert state['auth']
            return [{'Key':key} for key in state['keys']]
        elif endpoint == 'updateDashboardConfigurationItem':
            assert body == {'section':'Server','key':'dashboard_api_key','value':True}
            assert (tmp_path / 'api-key-intent.json').is_file()
            return True
        elif endpoint == 'newDashboardAPIKey':
            assert body == {'NeverExpire':True}
            assert (tmp_path / 'api-key-intent.json').is_file()
            state['keys'].append(KEY)
            if state['lost']:
                raise api.KeyFailure('PanelOperationNotConfirmed')
        elif endpoint == 'getWireguardConfigurations':
            assert token == KEY
            return [{'Name':'wg0','Protocol':'wg','Status':True}]
    monkeypatch.setattr(api, 'call', call)
    return state


def test_create_once_and_reuse_verified_key(panel, tmp_path):
    assert api.ensure_locked(SPEC) == KEY
    path = tmp_path / 'shop-api-token'
    assert path.read_text() == KEY+'\n'
    assert path.stat().st_mode & 0o777 == 0o600
    assert KEY not in (tmp_path / 'api-key-intent.json').read_text()
    assert api.ensure_locked(SPEC) == KEY
    assert panel['calls'].count('newDashboardAPIKey') == 1


def test_lost_creation_response_never_creates_second_key(panel, tmp_path):
    panel['lost'] = True
    with pytest.raises(api.KeyFailure):
        api.ensure_locked(SPEC)
    assert not (tmp_path / 'shop-api-token').exists()
    assert (tmp_path / 'api-key-intent.json').exists()
    with pytest.raises(api.KeyFailure, match='APIKeyCreationNeedsReview'):
        api.ensure_locked(SPEC)
    assert panel['calls'].count('newDashboardAPIKey') == 1


def test_existing_manual_key_cannot_be_adopted(panel, tmp_path):
    panel['keys'] = ['x'*43]
    with pytest.raises(api.KeyFailure, match='ExistingAPIKeysRequireOwnerReview'):
        api.ensure_locked(SPEC)
    assert not (tmp_path / 'api-key-intent.json').exists()
    assert 'newDashboardAPIKey' not in panel['calls']


def test_reuse_refuses_changed_inventory(panel):
    api.ensure_locked(SPEC)
    panel['keys'] = ['x'*43]
    with pytest.raises(api.KeyFailure, match='APIKeyInventoryChanged'):
        api.ensure_locked(SPEC)


def test_dedicated_prepublication_only(panel, tmp_path, monkeypatch):
    (tmp_path / 'https').mkdir()
    with pytest.raises(api.KeyFailure, match='HTTPSAlreadyPublished'):
        api.ensure_locked(SPEC)
    (tmp_path / 'https').rmdir()
    monkeypatch.setattr(api.boot, 'command', lambda *a, **kw: 'some-peer')
    with pytest.raises(api.KeyFailure, match='ExistingWireGuardPeers'):
        api.ensure_locked(SPEC)
    assert not panel['calls']


def test_key_requires_anonymous_denial_and_active_wg0(monkeypatch):
    monkeypatch.setattr(api, 'opener', object)
    calls = []
    def call(client, endpoint, **kwargs):
        calls.append((endpoint, kwargs))
        return [{'Name':'wg0','Protocol':'wg','Status':False}]
    monkeypatch.setattr(api, 'call', call)
    with pytest.raises(api.KeyFailure, match='WireGuardAPIUnavailable'):
        api.verify_key(KEY)
    assert calls == [('handshake', {'unauthorized':True}),
                     ('getWireguardConfigurations', {'token':KEY})]


def test_local_http_cannot_follow_redirects():
    with pytest.raises(api.KeyFailure, match='PanelRedirectRefused'):
        api.NoRedirect().redirect_request(None, None, 302, '', {}, 'https://evil.example')
