"""Local handoff persistence and exact HTTP trust boundary. No network."""
import json
from pathlib import Path
import sqlite3
import sys
import uuid

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
try:
    import pushok_deploy_register as handoff
finally:
    sys.path.remove(str(SCRIPTS))

IP = '8.8.4.4'
JOB = str(uuid.UUID(int=10))
SERVER = str(uuid.UUID(int=11))
PANEL = 'panel-' + 'p'*40
OWNER = 'owner-' + 'o'*40
SHOP = 'https://pushok.shop/shop'
DOMAIN = 'wg12.pushok.shop'


def reply(**changes):
    return {'node': {'id': SERVER, 'domain': DOMAIN, 'version': 1,
                     'endpoint_ip': IP, 'state': 'disabled', 'archived': False,
                     'readiness': {'eligible_for_new': False},
                     'settings': {'url': 'https://' + DOMAIN, 'api': 'wgdashboard',
                                  'configuration': 'wg0', 'schedule_expiry': True,
                                  'panel_timezone': 'Europe/Moscow', 'token_configured': True},
                     **changes}}


@pytest.fixture
def db(tmp_path, monkeypatch):
    conn = sqlite3.connect(tmp_path / 'controller.db')
    conn.row_factory = sqlite3.Row
    conn.execute('CREATE TABLE jobs(id TEXT PRIMARY KEY, ip TEXT, state TEXT)')
    conn.execute("INSERT INTO jobs VALUES (?,?,'local_ready')", (JOB, IP))
    conn.commit()
    handoff.schema(conn)
    def load(conn, job_id):
        return dict(conn.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone())
    monkeypatch.setattr(handoff.ctrl, 'load', load)
    monkeypatch.setattr(handoff.ctrl, 'reconcile', load)
    yield conn
    conn.close()


def register(db, **changes):
    args = dict(job_id=JOB, shop_url=SHOP, confirm_ip=IP, name='Node',
                location='Test', capacity=10, api_token=PANEL, owner_token=OWNER)
    return handoff.register(db, **{**args, **changes})


def test_intent_is_committed_before_network_and_no_plaintext_secrets(db, monkeypatch):
    calls = []
    def send(url, job, payload, token):
        filename = db.execute('PRAGMA database_list').fetchone()[2]
        with sqlite3.connect(filename) as reader:
            assert reader.execute('SELECT state FROM deploy_registrations').fetchone()[0] == 'pending'
        calls.append((url, job, payload, token))
        return reply()
    monkeypatch.setattr(handoff, 'send', send)
    result = register(db)
    assert result['state'] == 'registered'
    assert result['server_id'] == SERVER
    assert result['domain'] == DOMAIN
    assert result['allocation_allowed'] is False
    assert result['data_plane_accepted'] is False
    assert PANEL not in '\n'.join(db.iterdump())
    assert OWNER not in '\n'.join(db.iterdump())
    assert len(calls) == 1
    assert calls[0][0:2] == (SHOP, JOB)


def test_lost_reply_uses_same_job_uuid_and_identical_payload(db, monkeypatch):
    calls = []
    def send(url, job, payload, token):
        calls.append((url, job, payload))
        if len(calls) == 1:
            raise handoff.HandoffError('ShopRegistrationNotConfirmed')
        return reply()
    monkeypatch.setattr(handoff, 'send', send)
    with pytest.raises(handoff.HandoffError):
        register(db)
    assert handoff.registration(db, JOB)['state'] == 'pending'
    with pytest.raises(handoff.HandoffError, match='RegistrationIntentChanged'):
        register(db, capacity=11)
    assert register(db)['state'] == 'registered'
    assert calls[0] == calls[1]


def test_wrong_target_and_unready_node_never_send(db, monkeypatch):
    monkeypatch.setattr(handoff, 'send', lambda *_: pytest.fail('unexpected mutation'))
    with pytest.raises(handoff.HandoffError, match='ExplicitTargetConfirmationRequired'):
        register(db, confirm_ip='9.9.9.9')
    monkeypatch.setattr(handoff.ctrl, 'reconcile', lambda *_: {'state': 'needs_review'})
    with pytest.raises(handoff.HandoffError, match='LocalBootstrapNotConfirmed'):
        register(db)
    assert handoff.registration(db, JOB) is None


@pytest.mark.parametrize('changes', [
    {'domain': 'auth.pushok.shop'}, {'domain': 'wg01.pushok.shop'},
    {'endpoint_ip': '1.1.1.1'}, {'state': 'active'}, {'archived': True},
    {'readiness': {'eligible_for_new': True}}, {'settings': {'url': 'https://evil.example'}},
    {'version': True},
])
def test_invalid_reply_never_marks_registered(db, monkeypatch, changes):
    monkeypatch.setattr(handoff, 'send', lambda *_: reply(**changes))
    with pytest.raises(handoff.HandoffError):
        register(db)
    assert handoff.registration(db, JOB)['state'] == 'pending'


def test_replay_refuses_changed_server_identity(db, monkeypatch):
    monkeypatch.setattr(handoff, 'send', lambda *_: reply())
    register(db)
    monkeypatch.setattr(handoff, 'send', lambda *_: reply(id=str(uuid.uuid4())))
    with pytest.raises(handoff.HandoffError, match='RegisteredNodeChanged'):
        register(db)
    assert handoff.registration(db, JOB)['server_id'] == SERVER


def test_origin_allowlist_refuses_credentials_to_other_sites(db, monkeypatch):
    monkeypatch.setattr(handoff, 'send', lambda *_: pytest.fail('unexpected network'))
    for url in ('http://pushok.shop', 'https://evil.example', 'https://pushok.shop.evil.example',
                'https://pushok.shop:444', 'https://pushok.shop/shop/',
                'https://shop.pushok.shop.evil.example','https://shop.pushok.shop:444',
                'https://shop.pushok.shop/shop','https://shop.pushok.shop/'):
        with pytest.raises(handoff.HandoffError, match='ApprovedShopOriginRequired'):
            register(db, shop_url=url)


@pytest.mark.parametrize('shop_url',handoff.SHOP_URLS)
def test_http_request_uses_existing_command_and_no_redirects(monkeypatch,shop_url):
    seen = {}
    class Response:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *_): pass
        def read(self, *_): return json.dumps(reply()).encode()
    class Opener:
        def open(self, req, timeout):
            seen.update(url=req.full_url, body=json.loads(req.data),
                        auth=req.get_header('Authorization'), timeout=timeout)
            return Response()
    def opener(*handlers):
        assert any(isinstance(h, handoff.NoRedirect) for h in handlers)
        assert any(isinstance(h, handoff.urllib.request.ProxyHandler) and h.proxies == {}
                   for h in handlers)
        return Opener()
    monkeypatch.setattr(handoff.urllib.request, 'build_opener', opener)
    payload = {'api_token': PANEL}
    assert handoff.send(shop_url, JOB, payload, OWNER) == reply()
    assert seen == {'url': shop_url + '/api/admin/wg-fleet/commands',
                    'body': {'action': 'deploy_register', 'request_id': JOB, 'payload': payload},
                    'auth': 'Bearer ' + OWNER, 'timeout': 30}
    with pytest.raises(handoff.HandoffError, match='ShopRedirectRefused'):
        handoff.NoRedirect().redirect_request(None, None, 302, '', {}, 'https://evil.example')
