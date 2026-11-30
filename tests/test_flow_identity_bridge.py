"""Cross-product proof accepts only the owner's managed WireGuard access."""
import base64
import hashlib
import hmac
import json
import secrets
import time
import pytest
from uuid import UUID

from app import config as c, flow_identity_bridge as bridge
from app.db import db, one, execute
from test_shop import client, register
from test_flow_wireguard import _VALID


KEY = '1a' * 32
ONE = '12345678-1234-4234-8234-123456789abc'
TWO = '12345678-1234-4234-8234-123456789abd'
PATH='/api/flow/bridge/exchange'


def _ticket(sub=ONE, tg=98455677, stamp=None, aud='pushok-shop', iat_delta=0, secret=KEY, jti=None):
    stamp=int(time.time()) if stamp is None else stamp
    value = {
        'v':1, 'iss':'mtproxy', 'aud':aud, 'sub':sub, 'tg':tg,
        'iat':stamp+iat_delta, 'exp':stamp+iat_delta+60,
        'jti':jti or base64.urlsafe_b64encode(secrets.token_bytes(24)).rstrip(b'=').decode(),
    }
    raw=json.dumps(value,ensure_ascii=True,separators=(',', ':'),sort_keys=True).encode('ascii')
    mac=hmac.new(bytes.fromhex(secret),b'pushok-flow-shop-v1\0'+raw,hashlib.sha256).hexdigest()
    return 'psb1.'+base64.urlsafe_b64encode(raw).rstrip(b'=').decode()+'.'+mac


def _enabled(monkeypatch):
    monkeypatch.setenv('FLOW_SHOP_BRIDGE_SECRET',KEY)
    monkeypatch.setattr(c,'PUBLIC_URL','https://shop.example')
    monkeypatch.setattr(c,'SECURE_COOKIE',True)


def _call(client, ticket=None, client_id=None):
    client_id=client_id or 'pfc_'+'a'*43
    return client.post(PATH,json={'ticket':ticket or _ticket(),'client_id':client_id})


def test_missing_secret_no_account_no_peer_and_malformed_input(client, monkeypatch):
    monkeypatch.delenv('FLOW_SHOP_BRIDGE_SECRET',raising=False)
    _enabled(monkeypatch)
    monkeypatch.delenv('FLOW_SHOP_BRIDGE_SECRET',raising=False)
    result=_call(client)
    assert result.status_code==503
    assert one('SELECT count(*) AS n FROM users')['n']==0
    assert client.post(PATH,json={'ticket':'bogus','client_id':'pfc_'+'a'*43}).status_code==422
    monkeypatch.setenv('FLOW_SHOP_BRIDGE_SECRET',KEY)
    for token in [_ticket(aud='other-service'),
                  _ticket(secret='2b'*32),_ticket(iat_delta=-300),
                  _ticket(iat_delta=120),
                  (lambda signed: signed[:-1]+('1' if signed[-1]=='0' else '0'))(_ticket())]:
        assert _call(client,token).status_code==401
    assert one('SELECT count(*) AS n FROM users')['n']==0


def test_existing_shop_telegram_user_no_free_grant_default_and_replay(client, monkeypatch):
    _enabled(monkeypatch)
    # Shop's verified Telegram login is the authoritative binding, never username.
    from app import service
    user=service.telegram_account(98455677)
    assert user['id']==1
    request=_ticket()
    first=_call(client,request)
    assert first.status_code==200,first.text
    assert first.json()=={'status':'disabled','subscription_url':None}
    assert first.headers['cache-control']=='no-store'
    assert _call(client,request).status_code==409
    # Signing in never binds a phone, regardless of WG entitlement.
    assert one('SELECT count(*) AS n FROM flow_bridge_devices')['n']==0
    assert one('SELECT count(*) AS n FROM flow_auto_grants')['n']==0
    assert one('SELECT count(*) AS n FROM flow_bridge_identities')['n']==1


def test_account_receives_same_entitlement_independent_of_phone(client,monkeypatch):
    _enabled(monkeypatch)
    # Simulate a previously purchased/provisioned WireGuard entitlement.
    from app import service
    service.telegram_account(98455677)
    expires=int(time.time())+86400
    with db() as conn:
        conn.execute("INSERT INTO subscriptions(id,user_id,protocol,expires,state,secret,access_source) "
                     "VALUES ('owned',1,'wg',?,'active',?,'purchase')",
                     (expires,c.encrypt(_VALID)))
    phone='pfc_'+'x'*43
    first=_call(client,client_id=phone)
    assert first.status_code==200,first.text
    res=first.json()
    assert res['status']=='active'
    assert res['subscription_url'].startswith('https://shop.example/flow/wireguard/')
    assert len(res)==2
    assert 'PrivateKey' not in first.text and 'token' not in first.text
    assert _call(client,client_id=phone).json()==res
    assert _call(client,client_id='pfc_'+'y'*43).json()==res
    assert client.post(PATH,json={'ticket':_ticket()}).json()==res
    assert one('SELECT count(*) AS n FROM flow_bridge_devices')['n']==0
    assert _call(client,_ticket(TWO,98455677),client_id=phone).status_code==409
    assert _call(client,_ticket(ONE,98455678),client_id=phone).status_code==409
    # The personal bearer feed is account-owned, never device-scoped.
    token=res['subscription_url'].rsplit('/',1)[-1]
    feed=client.get('/flow/wireguard/'+token)
    assert feed.status_code==200 and feed.json()['schema']=='pushok-flow-subscription'
    assert feed.json()['profiles'][0]['config']==_VALID



def test_legacy_phone_binding_does_not_limit_verified_account(client,monkeypatch):
    _enabled(monkeypatch)
    from app import service
    service.telegram_account(98455677)
    expires=int(time.time())+86400
    with db() as conn:
        conn.execute("INSERT INTO subscriptions(id,user_id,protocol,expires,state,secret,access_source) "
                     "VALUES ('owned',1,'wg',?,'active',?,'purchase')",
                     (expires,c.encrypt(_VALID)))
        # Old installations retained a device hash. It is historical data,
        # never an authorization check or a reason to delete valid peers.
        conn.execute("INSERT INTO flow_bridge_devices(shop_user_id,client_hash,created) "
                     "VALUES (1,?,?)", ('f'*64,123456))
    older = _call(client,client_id='pfc_'+'a'*43)
    assert older.status_code == 200,older.text
    newer = _call(client,client_id='pfc_'+'b'*43)
    assert newer.status_code == 200,newer.text
    without = client.post(PATH,json={'ticket':_ticket()})
    assert without.status_code == 200,without.text
    assert older.json() == newer.json() == without.json()
    assert one('SELECT client_hash FROM flow_bridge_devices WHERE shop_user_id=1')['client_hash']=='f'*64
    assert one('SELECT count(*) AS n FROM flow_bridge_nonces')['n']==3
    # Account security still rejects a different signed identity.
    conflict = _call(client,_ticket(TWO,98455677))
    assert conflict.status_code == 409
    assert conflict.json()['detail']=={'code':'FLOW_IDENTITY_CONFLICT'}


def test_pending_and_server_expiry_then_link_respects_manual_disable(client,monkeypatch):
    _enabled(monkeypatch)
    from app import service
    service.telegram_account(98455677)
    with db() as conn:
        conn.execute("INSERT INTO subscriptions(id,user_id,protocol,expires,state,access_source) "
                     "VALUES ('owned',1,'wg',0,'pending','trial')")
    assert _call(client).json()=={'status':'pending','subscription_url':None}
    with db() as conn:
        conn.execute("UPDATE subscriptions SET state='active',expires=?,secret=?,primary_key_state='active' WHERE id='owned'",
                     (int(time.time())+500,c.encrypt(_VALID)))
    assert _call(client).json()['status']=='active'
    assert bridge.exchange(_ticket(), 'pfc_'+'a'*43)['status']=='active'
    disabled=client.put('/api/flow/wireguard/subscriptions/owned/link',
        json={'action':'disable','version':1})
    # Without Shop session this route is 401; emulate an owner-managed disable via DB.
    assert disabled.status_code==401
    with db() as conn:
        conn.execute('UPDATE flow_wireguard_links SET enabled=0,version=version+1')
    assert _call(client).json()=={'status':'link_disabled','subscription_url':None}
    with db() as conn:
        conn.execute("UPDATE subscriptions SET state='expired',expires=1 WHERE id='owned'")
    assert _call(client).json()=={'status':'expired','subscription_url':None}


def test_bridge_never_merge_by_email_or_username(client,monkeypatch):
    _enabled(monkeypatch)
    register(client)
    assert one('SELECT telegram_id FROM users WHERE id=1')['telegram_id'] is None
    response=_call(client)
    assert response.status_code==200
    with db() as conn:
        people=conn.execute('SELECT id,email,telegram_id FROM users ORDER BY id').fetchall()
    assert len(people)==2
    assert people[0]['email']=='user@example.com' and people[0]['telegram_id'] is None
    assert people[1]['email'] is None and people[1]['telegram_id']==98455677
    assert _call(client).status_code==200


def test_failed_token_cannot_pollute_global_binds_and_no_login_cookie_needed(client,monkeypatch):
    _enabled(monkeypatch)
    expired=_ticket(iat_delta=-1000)
    assert _call(client,expired).status_code==401
    assert one('SELECT count(*) AS n FROM flow_bridge_nonces')['n']==0
    assert one('SELECT count(*) AS n FROM flow_bridge_devices')['n']==0
    # No device identifier is required. The authenticated proof remains mandatory.
    wrong=_ticket()
    ok=client.post(PATH,json={'ticket':wrong})
    assert ok.status_code==200
    assert one('SELECT count(*) AS n FROM flow_bridge_nonces')['n']==1


def test_flow_account_status_is_redacted_and_independent_of_legacy_phone(client, monkeypatch):
    _enabled(monkeypatch)
    from app import service
    service.telegram_account(98455677)
    headers={'Authorization':'Bearer '+c.ADMIN_TOKEN}
    url='/api/admin/users/1/flow/account'
    assert client.get(url).status_code==401
    assert client.get(url+'?client_id=private').status_code==401
    initial=client.get(url,headers=headers)
    assert initial.status_code==200
    assert initial.json()=={
        'account_linked':False,'access':'none','expires_at':None,
        'binding_scope':'account'}
    assert _call(client).status_code==200
    assert client.get(url,headers=headers).json()['account_linked'] is True
    expiry=int(time.time())+3600
    with db() as conn:
        conn.execute(
            "INSERT INTO subscriptions(id,user_id,protocol,state,expires,secret) "
            "VALUES ('account-owned',1,'wg','active',?,?)",
            (expiry,c.encrypt(_VALID)))
        conn.execute("INSERT INTO flow_bridge_devices(shop_user_id,client_hash,created) "
                     "VALUES (1,?,?)",('f'*64,123))
    status=client.get(url,headers=headers)
    assert status.status_code==200
    assert status.json()=={
        'account_linked':True,'access':'active','expires_at':expiry,
        'binding_scope':'account'}
    assert 'f'*64 not in status.text and 'pfc_' not in status.text
    execute("UPDATE subscriptions SET state='expired',expires=1 WHERE id='account-owned'")
    assert client.get(url,headers=headers).json()['access']=='expired'
    assert client.get('/api/admin/users/999/flow/account',headers=headers).status_code==404


def test_paid_wg_queue_precedes_old_revocation_for_same_account_only(client, monkeypatch):
    from app import service
    from test_shop import add_admin_order
    _enabled(monkeypatch)
    uid = service.telegram_account(98455677)['id']
    execute("INSERT INTO subscriptions(id,user_id,protocol,expires,state) VALUES ('old',?,'wg',0,'revoked')", (uid,))
    other = service.telegram_account(77344)['id']
    add_admin_order(other, 'other-purchase', status='paid', protocol='wg')
    assert _call(client).json()['status'] == 'revoked'
    add_admin_order(uid, 'paid-purchase', status='paid', protocol='wg')
    assert _call(client).json() == {'status':'pending','subscription_url':None}


def test_subdomain_returns_legacy_first_party_feed_for_installed_flow(client, monkeypatch):
    """Flow 2.0.17 rejects new-domain URLs; both paths represent one bearer key."""
    _enabled(monkeypatch)
    monkeypatch.setattr(c, 'PUBLIC_URL', 'https://shop.pushok.shop')
    from app import service
    service.telegram_account(98455677)
    expires = int(time.time()) + 86400
    with db() as conn:
        conn.execute("INSERT INTO subscriptions(id,user_id,protocol,expires,state,secret,access_source) "
                     "VALUES ('owned',1,'wg',?,'active',?,'purchase')",
                     (expires,c.encrypt(_VALID)))
    old = client.post(PATH, json={'ticket':_ticket()}, headers={'Host':'pushok.shop'})
    new = client.post(PATH, json={'ticket':_ticket()}, headers={'Host':'shop.pushok.shop'})
    assert old.status_code == new.status_code == 200
    legacy = old.json()['subscription_url']
    canonical = new.json()['subscription_url']
    assert legacy.startswith('https://pushok.shop/shop/flow/wireguard/')
    assert canonical.startswith('https://shop.pushok.shop/flow/wireguard/')
    assert legacy.rsplit('/',1)[1] == canonical.rsplit('/',1)[1]
    assert len(legacy.rsplit('/',1)[1]) == 43
    assert client.get('/flow/wireguard/' + legacy.rsplit('/',1)[1]).json()['state'] == 'active'
    assert one('SELECT count(*) n FROM flow_wireguard_links')['n'] == 1
    assert old.headers['cache-control'] == 'private, no-store'
    assert '_VALID' not in old.text and 'PrivateKey' not in old.text


def test_legacy_feed_adapter_only_for_exact_origin_and_valid_active_link(monkeypatch):
    monkeypatch.setattr(c, 'PUBLIC_URL', 'https://shop.pushok.shop')
    url = 'https://shop.pushok.shop/flow/wireguard/' + 'a'*43
    original = {'status':'active', 'subscription_url':url}
    expect = 'https://pushok.shop/shop/flow/wireguard/' + 'a'*43
    assert bridge.compatible_flow_reply(original, 'pushok.shop')['subscription_url'] == expect
    for host in ('pushok.shop.evil.example','shop.pushok.shop','PUSHOK.SHOP','pushok.shop:443',''):
        assert bridge.compatible_flow_reply(original,host) == original
    assert bridge.compatible_flow_reply({'status':'revoked','subscription_url':None},'pushok.shop') == {
        'status':'revoked','subscription_url':None}
    assert bridge.compatible_flow_reply(original,'pushok.shop')['subscription_url'] == expect
    from fastapi import HTTPException
    for malicious in (
        'https://shop.pushok.shop.evil.example/flow/wireguard/'+'a'*43,
        'https://shop.pushok.shop/flow/wireguard/'+'a'*43+'?x=1',
        'https://shop.pushok.shop/flow/wireguard/'+'a'*42,
    ):
        with pytest.raises(HTTPException) as exc:
            bridge.compatible_flow_reply({'status':'active','subscription_url':malicious},'pushok.shop')
        assert exc.value.status_code == 503
