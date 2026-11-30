#!/usr/bin/env python3
"""One-shot external acceptance of a dedicated technical WireGuard peer.

Run on a separately trusted Linux observation host. Uses the existing Fleet
traffic probe in a fresh temporary network namespace, never changes the host
default route, never submits observations or admits a node. No arbitrary
wg-quick hooks or DNS changes. The supplied peer must be for this test only.
"""
import argparse
import base64
import configparser
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import tempfile

import pushok_deploy as boot
import pushok_deploy_controller as ctrl
import wg_fleet_probe as probe

DOMAIN=r'wg[1-9][0-9]{0,8}\.pushok\.shop'
CONTROL_URLS=('https://pushok.shop/health','https://pushok.shop/shop/health',
              'https://shop.pushok.shop/health')
DNS_SERVERS=('9.9.9.9','1.1.1.1','8.8.8.8')


class AcceptanceError(Exception):
    pass


def require(ok,code):
    if not ok:
        raise AcceptanceError(code)


def key(value):
    try:
        raw=base64.b64decode(value,validate=True)
        require(len(raw)==32 and base64.b64encode(raw).decode()==value,'InvalidWireGuardKey')
    except (ValueError,TypeError):
        raise AcceptanceError('InvalidWireGuardKey') from None
    return value


def profile(raw,ip,domain,server_key):
    require(re.fullmatch(DOMAIN,domain),'InvalidManagedDomain')
    address=ipaddress.IPv4Address(ip)
    require(address.is_global and not address.is_multicast and not address.is_reserved,
            'PublicIPv4Required')
    require(len(raw)<=65536 and '\x00' not in raw,'InvalidProfile')
    parser=configparser.ConfigParser(interpolation=None,strict=True)
    try:
        parser.read_string(raw)
    except configparser.Error:
        raise AcceptanceError('InvalidProfile') from None
    require(set(parser.sections())=={'Interface','Peer'} and not parser.defaults(),'InvalidProfileSections')
    interface,peer=parser['Interface'],parser['Peer']
    require(not set(interface)-{'privatekey','address','dns','mtu','listenport'}
            and not set(peer)-{'publickey','presharedkey','allowedips','endpoint','persistentkeepalive'},
            'ProfileContainsUnsupportedFields')
    private=key(interface.get('privatekey'))
    public=key(peer.get('publickey'))
    require(public==key(server_key),'ServerPublicKeyMismatch')
    require(peer.get('endpoint') in (ip+':51820',domain+':51820'),'EndpointMismatch')
    require(peer.get('allowedips')=='0.0.0.0/0','IPv4FullTunnelRequired')
    address=ipaddress.IPv4Interface(interface.get('address'))
    require(address.ip in ipaddress.IPv4Network(boot.NETWORK)
            and address.ip not in (ipaddress.IPv4Network(boot.NETWORK).network_address,
                ipaddress.IPv4Network(boot.NETWORK).broadcast_address,
                ipaddress.IPv4Network(boot.NETWORK).network_address+1),'UnexpectedClientAddress')
    mtu=int(interface.get('mtu','1420'))
    require(1280<=mtu<=1500,'InvalidMTU')
    out={'private':private,'public':public,'address':str(address.ip)+'/32',
         'mtu':mtu,'endpoint':ip+':51820'}
    if peer.get('presharedkey'):
        out['psk']=key(peer['presharedkey'])
    return out


def config_text(data):
    lines=['[Interface]','PrivateKey = '+data['private'],
           '[Peer]','PublicKey = '+data['public'],'AllowedIPs = 0.0.0.0/0',
           'Endpoint = '+data['endpoint'],'PersistentKeepalive = 21']
    if data.get('psk'):
        lines.append('PresharedKey = '+data['psk'])
    return '\n'.join(lines)+'\n'


def host_gate(ip):
    require(os.geteuid()==0,'RootRequiredOnObserver')
    addresses=json.loads(boot.command(['ip','-j','-4','addr','show'],capture=True))
    require(not any(x.get('local')==ip for link in addresses for x in link.get('addr_info',[])),
            'ObserverMustNotBeTheVPNHost')
    route=json.loads(boot.command(['ip','-4','-j','route','get',ip],capture=True))
    require(len(route)==1 and route[0].get('type') not in ('local','unreachable','blackhole')
            and route[0].get('dev') not in (None,'lo'),'IndependentRouteRequired')


def check(data,ip,domain,dns,control,status,confirm_ip):
    require(confirm_ip==ip,'ExplicitTargetConfirmationRequired')
    require(dns in DNS_SERVERS and control in CONTROL_URLS
            and status in (200,204),'ApprovedControlEndpointRequired')
    host_gate(ip)
    suffix=secrets.token_hex(5)
    namespace='pushok-probe-'+suffix
    iface='pwg'+suffix
    ns_created=False
    link_created=False
    moved=False
    results=None
    try:
        # Random names, explicit create (never adopt or delete a preexisting namespace).
        boot.command(['ip','netns','add',namespace])
        ns_created=True
        boot.command(['ip','link','add',iface,'type','wireguard'])
        link_created=True
        with tempfile.TemporaryDirectory(prefix='pushok-external-probe-') as folder:
            path=Path(folder)/'wireguard.conf'
            boot.write_new(path,config_text(data))
            boot.command(['wg','setconf',iface,str(path)])
        # WireGuard's UDP socket stays in the original namespace; only the
        # test interface and default route move into the dedicated namespace.
        boot.command(['ip','link','set',iface,'netns',namespace])
        moved=True
        boot.command(['ip','-n',namespace,'link','set','lo','up'])
        boot.command(['ip','-n',namespace,'addr','add',data['address'],'dev',iface])
        boot.command(['ip','-n',namespace,'link','set',iface,'mtu',str(data['mtu']),'up'])
        boot.command(['ip','-n',namespace,'route','add','default','dev',iface])
        results=probe.probe_traffic({'namespace':namespace,'interface':iface,
            'server_public_key':data['public'],'dns_server':dns,
            'https_url':control,'https_status':status})
    finally:
        # Delete only resources created by this invocation, not unrelated links.
        cleanup_ok=True
        if link_created:
            try:
                boot.command(['ip','-n',namespace,'link','del',iface] if moved
                             else ['ip','link','del',iface])
            except boot.DeployError:
                cleanup_ok=False
        if ns_created:
            try:
                boot.command(['ip','netns','del',namespace])
            except boot.DeployError:
                cleanup_ok=False
        require(cleanup_ok,'TemporaryProbeCleanupNeedsReview')
    passed=bool(results and not results['failure_code'] and results['dns_ok']
                and results['https_ok'] and results['handshake_at']>0
                and results['rx_delta_bytes']>0 and results['tx_delta_bytes']>0)
    return {'status':'external_test_passed' if passed else 'external_test_failed',
            'ip':ip,'domain':domain,'dns_ok':results['dns_ok'],'https_ok':results['https_ok'],
            'handshake_at':results['handshake_at'],'rx_delta_bytes':results['rx_delta_bytes'],
            'tx_delta_bytes':results['tx_delta_bytes'],'failure_code':results['failure_code'],
            'submitted_to_shop':False,'allocation_allowed':False}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile',required=True,type=Path)
    parser.add_argument('--ip',required=True)
    parser.add_argument('--domain',required=True)
    parser.add_argument('--server-public-key',required=True)
    parser.add_argument('--confirm-ip',required=True)
    parser.add_argument('--dns',choices=DNS_SERVERS,default='9.9.9.9')
    parser.add_argument('--control',choices=CONTROL_URLS,required=True)
    parser.add_argument('--http-status',type=int,choices=(200,204),required=True)
    args=parser.parse_args(argv)
    try:
        source=ctrl.safe_file(args.profile,size_limit=65536)
        data=profile(source.read_text(),args.ip,args.domain,args.server_public_key)
        result=check(data,args.ip,args.domain,args.dns,args.control,args.http_status,args.confirm_ip)
        print(json.dumps(result,sort_keys=True))
        return 0 if result['status']=='external_test_passed' else 1
    except (AcceptanceError,boot.DeployError,ctrl.ControllerError) as exc:
        print(json.dumps({'status':'blocked','error':str(exc),'allocation_allowed':False}))
        return 1
    except (OSError,ValueError,TypeError,KeyError,configparser.Error):
        print(json.dumps({'status':'blocked','error':'ExternalTestFailed','allocation_allowed':False}))
        return 1


if __name__=='__main__':
    raise SystemExit(main())
