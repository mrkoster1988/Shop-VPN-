"""External acceptance uses only temporary namespace and existing probe evidence."""
import base64
import json
from pathlib import Path
import sys

import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
try:
    import pushok_deploy_accept as accept
finally:
    sys.path.pop(0)

IP='8.8.4.4'
DOMAIN='wg8.pushok.shop'
PRIVATE=base64.b64encode(b'a'*32).decode()
PUBLIC=base64.b64encode(b'b'*32).decode()
PROFILE=('[Interface]\nPrivateKey = '+PRIVATE+'\nAddress = 10.66.0.2/32\nMTU = 1420\n'
         '[Peer]\nPublicKey = '+PUBLIC+'\nAllowedIPs = 0.0.0.0/0\nEndpoint = '+DOMAIN+':51820\n')


@pytest.mark.parametrize('text',[
    PROFILE.replace('MTU = 1420','PostUp = arbitrary'),
    PROFILE.replace('AllowedIPs = 0.0.0.0/0','AllowedIPs = ::/0'),
    PROFILE.replace(DOMAIN+':51820','1.1.1.1:51820'),
    PROFILE.replace('10.66.0.2/32','10.66.0.1/32'),
    PROFILE+'[Peer]\nPublicKey = '+PUBLIC,
])
def test_profile_refuses_hooks_wrong_endpoint_address_and_extra_peers(text):
    with pytest.raises((accept.AcceptanceError,ValueError)):
        accept.profile(text,IP,DOMAIN,PUBLIC)


def test_wrong_server_identity_fails():
    with pytest.raises(accept.AcceptanceError,match='ServerPublicKeyMismatch'):
        accept.profile(PROFILE,IP,DOMAIN,PRIVATE)


@pytest.mark.parametrize('control',accept.CONTROL_URLS)
def test_external_probe_creates_only_temporary_isolated_route(monkeypatch,control):
    data=accept.profile(PROFILE,IP,DOMAIN,PUBLIC)
    assert data['endpoint']==IP+':51820'
    commands=[]
    monkeypatch.setattr(accept,'host_gate',lambda ip:None)
    monkeypatch.setattr(accept.secrets,'token_hex',lambda _: 'ab'*5)
    def command(args,**kwargs):
        commands.append(args)
        assert PRIVATE not in ' '.join(args)
        if args[:2]==['wg','setconf']:
            assert 'PrivateKey = '+PRIVATE in Path(args[-1]).read_text()
    monkeypatch.setattr(accept.boot,'command',command)
    def traffic(cfg):
        assert cfg['namespace']=='pushok-probe-'+'ab'*5
        assert cfg['server_public_key']==PUBLIC
        return {'failure_code':None,'dns_ok':True,'https_ok':True,
                'handshake_at':123,'rx_delta_bytes':512,'tx_delta_bytes':256}
    monkeypatch.setattr(accept.probe,'probe_traffic',traffic)
    out=accept.check(data,IP,DOMAIN,'9.9.9.9',control,200,IP)
    assert out['status']=='external_test_passed'
    assert out['submitted_to_shop'] is False and out['allocation_allowed'] is False
    assert all(args[:2]!=['ip','route'] for args in commands)
    assert commands[-1]==['ip','netns','del','pushok-probe-'+'ab'*5]
    assert PRIVATE not in json.dumps(out)


def test_failed_tunnel_does_not_report_success(monkeypatch):
    data=accept.profile(PROFILE,IP,DOMAIN,PUBLIC)
    monkeypatch.setattr(accept,'host_gate',lambda ip:None)
    monkeypatch.setattr(accept.boot,'command',lambda *_a,**_k:None)
    monkeypatch.setattr(accept.probe,'probe_traffic',lambda _: {
        'failure_code':'dns_failed','dns_ok':False,'https_ok':False,
        'handshake_at':0,'rx_delta_bytes':0,'tx_delta_bytes':0})
    out=accept.check(data,IP,DOMAIN,'9.9.9.9','https://pushok.shop/shop/health',200,IP)
    assert out['status']=='external_test_failed'
    assert not out['allocation_allowed']


def test_unconfirmed_target_stops_before_host_or_network(monkeypatch):
    monkeypatch.setattr(accept,'host_gate',lambda _:pytest.fail('unexpected host gate'))
    with pytest.raises(accept.AcceptanceError,match='ExplicitTargetConfirmationRequired'):
        accept.check({},IP,DOMAIN,'9.9.9.9','https://pushok.shop/shop/health',200,'1.1.1.1')
