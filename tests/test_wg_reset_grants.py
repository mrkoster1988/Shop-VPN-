import time
from uuid import uuid4

from app import config, providers
from app.db import db, one
from test_shop import client, register, admin_headers
from test_wg_fleet import CONFIG, node

URL='/api/admin/wg-reset-grants'


def test_reset_group_restores_detached_and_unissued_only(client,monkeypatch):
    register(client)
    node('old')
    node('new',capacity=100)
    with db() as c:
        c.execute("UPDATE servers SET state='disabled' WHERE id='old'")
        c.execute("INSERT INTO users(id,created) VALUES(2,0),(3,0)")
        c.execute("INSERT INTO subscriptions(id,user_id,protocol,state,expires,server_id,secret) VALUES('a',1,'wg','expired',0,'old',?),('b',2,'wg','expired',0,NULL,NULL),('c',3,'wg','expired',1,NULL,NULL)",(config.encrypt(CONFIG),))
        c.execute("INSERT INTO devices(id,subscription_id,name,request_id,state,expires,secret,created) VALUES('phone','a','Mobile','req','active',0,?,0)",(config.encrypt(CONFIG),))
    assert client.get(URL).status_code==401
    headers=admin_headers()
    plan=client.get(URL,headers=headers).json()
    assert plan['total']==2 and {'id':'new','name':'new'} in plan['nodes']
    cmd=dict(request_id=str(uuid4()),server_id='new',days=45,fingerprint=plan['fingerprint'])
    assert client.post(URL,headers=headers,json={**cmd,'fingerprint':'0'*64}).status_code==409
    batch=client.post(URL,headers=headers,json=cmd)
    assert batch.status_code==200,batch.text
    data=batch.json()
    calls=[]
    async def provision(sub):
        assert sub['server_id']=='new' and sub['wg_configuration'] is None
        calls.append((sub['id'], sub['expires']))
        if len(calls)==2:
            raise RuntimeError('lost reply')
        return CONFIG
    monkeypatch.setattr(providers,'provision',provision)
    start=int(time.time())
    for i, rid in enumerate(data['pending']):
        path=f"{URL}/{data['batch_id']}/apply/{rid}"
        if i==0:
            assert client.post(path,headers=headers).status_code==502
            assert one("SELECT state FROM subscriptions WHERE id='a'")['state']=='expired'
        reply=client.post(path,headers=headers)
        assert reply.status_code==200,reply.text
        assert client.post(path,headers=headers).json()==reply.json()
    assert calls[:2]==calls[2:4]
    r=reply.json()
    assert r['ready']==r['applied']==r['total']==2 and not r['pending']
    assert abs(r['expires']-start-45*86400)<10
    assert one("SELECT state FROM subscriptions WHERE id='c'")['state']=='expired'
    assert one("SELECT count(*) n FROM wg_fleet_placements WHERE role='retiring' AND server_id='old'")['n']==2
    assert client.post(URL,headers=headers,json=cmd).json()==r
    me=client.get('/api/me').json()['subscriptions'][0]
    assert me['tariff_name']=='Доступ на 45 дн.' and me['expires']==r['expires'] and me['has_profile']
