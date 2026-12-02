import hashlib
import hmac
import json
import time
from uuid import uuid4

from app import cabinet_stars, config, miniapp_vpn
from app.db import one, execute
from test_shop import client


def test_cabinet_checkout_is_private_and_replay_safe(client,monkeypatch):
    secret='6a'*32
    monkeypatch.setenv('FLOW_SHOP_BRIDGE_SECRET',secret)
    monkeypatch.setattr(config,'SECURE_COOKIE',True)
    monkeypatch.setattr(config,'PUBLIC_URL','https://pushok.shop/shop')
    monkeypatch.setattr(cabinet_stars.mtproxy_web_login,'enabled',lambda:True)
    issued=[]
    async def invoice(order):
        issued.append(order['id'])
        return 'https://t.me/$fixture'
    monkeypatch.setattr(cabinet_stars,'invoice',invoice)
    identity={'telegram_id':1234,'subject':str(uuid4())}
    def post(action,add=None,who=identity,nonce=None,valid=True):
        body=json.dumps({**who,'nonce':nonce or str(uuid4()),**(add or {})}).encode()
        stamp=str(int(time.time()))
        signature=hmac.digest(bytes.fromhex(secret),miniapp_vpn.DOMAIN+stamp.encode()+b':'+action.encode()+b':'+body,'sha256').hex()
        return client.post('/api/flow/miniapp-vpn/'+action,content=body,headers={'Content-Type':'application/json','X-Pushok-Management':stamp+':'+(signature if valid else '0'*64)})
    assert post('plans',valid=False).status_code==403
    nonce=str(uuid4())
    catalog=post('plans',nonce=nonce).json()
    assert post('plans',nonce=nonce).status_code==409
    assert catalog['available'] and catalog['terms'] and all(p['amount']>0 for p in catalog['plans'])
    p=catalog['plans'][0]
    choice={'plan':p['id'],'plan_version':p['version'],'amount':p['amount'],'policy_version':catalog['policy_version'],'accept_terms':True,'request_id':str(uuid4())}
    assert post('checkout',{'choice':{**choice,'amount':p['amount']+1}}).status_code==409
    order=post('checkout',{'choice':choice}).json()
    assert order['payment_url']=='https://t.me/$fixture' and order['currency']=='XTR'
    assert post('checkout',{'choice':choice}).json()['id']==order['id'] and issued==[order['id']]
    assert post('status',{'order_id':order['id']},who={'telegram_id':5678,'subject':str(uuid4())}).status_code==404
    execute("UPDATE orders SET status='active' WHERE id=?",(order['id'],))
    assert post('checkout',{'choice':choice}).json()['status']=='active'
    assert post('status',{'order_id':order['id']}).json()['status']=='active'
    assert one('SELECT count(*) AS n FROM orders')['n']==1


def test_rank_gifts_stack_on_account_and_retry_once(client,monkeypatch):
    from app import providers
    from test_vpn_only_miniapp import enable, login, signed
    secret='8b'*32
    monkeypatch.setattr(config,'SECURE_COOKIE',True)
    monkeypatch.setattr(config,'PUBLIC_URL','https://pushok.shop/shop')
    monkeypatch.setenv('FLOW_SHOP_BRIDGE_SECRET',secret)
    identity={'telegram_id':98232,'subject':str(uuid4())}
    calls=[]
    async def provision(sub):
        calls.append(sub['expires'])
        return '[Interface]\n[Peer]'
    monkeypatch.setattr(providers,'provision',provision)
    def claim(gid,days):
        body=json.dumps({**identity,'nonce':str(uuid4()),'gift_id':gid,'days':days}).encode()
        stamp=str(int(time.time()))
        sig=hmac.digest(bytes.fromhex(secret),miniapp_vpn.DOMAIN+stamp.encode()+b':gift:'+body,'sha256').hex()
        return client.post('/api/flow/miniapp-vpn/gift',content=body,headers={'Content-Type':'application/json','X-Pushok-Management':stamp+':'+sig})
    start=int(time.time())
    first,second,third=(str(uuid4()) for _ in range(3))
    response=claim(first,30)
    assert response.status_code==200,response.text
    end=response.json()['expires']
    assert start+30*86400<=end<=int(time.time())+30*86400
    assert claim(first,30).json()['expires']==end
    assert claim(second,90).json()['expires']==end+90*86400
    assert len(calls)==2
    execute("UPDATE subscriptions SET expires=?,state='expired'",(start-86400,))
    assert claim(third,30).json()['expires']<=int(time.time())+30*86400
    assert len(calls)==3

    # First visit to the VPN bot after a gift was claimed in the cabinet.
    order = one("SELECT id,plan_name FROM orders WHERE method='hall_gift' LIMIT 1")
    assert order['plan_name'] == 'Подарок Pushok Flow'
    execute("UPDATE orders SET plan_name='Подарок за приглашения' WHERE id=?", (order['id'],))
    enable(client, monkeypatch)
    assert login(client, signed(identity['telegram_id'])).status_code == 200
    account = client.get('/api/vpn-miniapp/me').json()
    assert len(account['subscriptions']) == 1
    assert len(account['orders']) == 3
    assert all(item['plan_name'] == 'Подарок Pushok Flow' for item in account['orders'])
    receipt = client.get('/api/vpn-miniapp/orders/' + order['id'])
    assert receipt.status_code == 200
    assert receipt.json()['plan_name'] == 'Подарок Pushok Flow'


def test_personal_connection_checks_owner_and_expiry(client,monkeypatch):
    from test_flow_wireguard import _seed, _VALID
    secret = 'ab' * 32
    monkeypatch.setenv('FLOW_SHOP_BRIDGE_SECRET', secret)
    monkeypatch.setattr(config, 'PUBLIC_URL', 'https://shop.pushok.shop')
    monkeypatch.setattr(config, 'SECURE_COOKIE', True)
    owner = {'subject': str(uuid4()), 'telegram_id': 12345}
    other = {'subject': str(uuid4()), 'telegram_id': 54321}

    def request(identity):
        raw = json.dumps({**identity, 'nonce': str(uuid4())}).encode()
        stamp = str(int(time.time()))
        signature = hmac.digest(bytes.fromhex(secret), miniapp_vpn.DOMAIN + stamp.encode() + b':connection:' + raw, 'sha256')
        return client.post('/api/flow/miniapp-vpn/connection', content=raw, headers={
            'Content-Type': 'application/json', 'X-Pushok-Management': stamp + ':' + signature.hex()})

    assert request(owner).status_code == 409
    assert one('SELECT count(*) AS n FROM subscriptions')['n'] == 0
    uid = one('SELECT id FROM users WHERE telegram_id=?',(owner['telegram_id'],))['id']
    end = int(time.time()) + 3600
    _seed(uid, 'personal-connection', end)
    assert request(other).status_code == 409
    result = request(owner)
    assert result.json() == {'config': _VALID, 'expires_at': end}
    assert 'no-store' in result.headers['cache-control']
    assert request({**other,'telegram_id':owner['telegram_id']}).status_code == 409
    execute("UPDATE subscriptions SET expires=0 WHERE id='personal-connection'")
    assert request(owner).status_code == 409
