"""HTTPS publication contract. No live DNS, certificates, SSH or containers."""
import json
from pathlib import Path
import sys

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
try:
    import pushok_deploy_https as https
finally:
    sys.path.remove(str(SCRIPTS))

IP = '8.8.8.8'
IMAGE = 'ghcr.io/wgdashboard/wgdashboard@sha256:' + 'a' * 64
CADDY = 'docker.io/library/caddy@sha256:' + 'b' * 64
DOMAIN = 'wg12.pushok.shop'
ALLOW = ['9.9.9.9', '1.1.1.1']
SPEC = https.parameters(IP, IMAGE, DOMAIN, CADDY, ALLOW)


@pytest.mark.parametrize('domain', ['wg.pushok.shop', 'wg0.pushok.shop',
    'wg01.pushok.shop', 'auth.pushok.shop', 'wg1.evil.example',
    'wg1.pushok.shop\nrespond 200', 'wg1.pushok.shop.'])
def test_only_managed_node_name(domain):
    with pytest.raises(https.HTTPSFailure, match='ManagedFleetDomainRequired'):
        https.parameters(IP, IMAGE, domain, CADDY, ALLOW)


@pytest.mark.parametrize('allow', [[], ['0.0.0.0/0'], ['127.0.0.1'],
                                  [IP], ['1.1.1.1', '1.1.1.1'], ['::1']])
def test_explicit_distinct_public_allowlist(allow):
    with pytest.raises(https.HTTPSFailure):
        https.parameters(IP, IMAGE, DOMAIN, CADDY, allow)


def test_no_unpinned_caddy():
    with pytest.raises(https.HTTPSFailure, match='PinnedOfficialCaddyImageRequired'):
        https.parameters(IP, IMAGE, DOMAIN, 'caddy:latest', ALLOW)


def test_two_resolvers_both_address_families():
    calls = []
    def lookup(resolver, domain, kind):
        calls.append((resolver, domain, kind))
        return [IP] if kind == 'A' else []
    https.check_dns(SPEC, lookup)
    assert calls == [(r, DOMAIN, k) for r in https.RESOLVERS for k in ('A', 'AAAA')]


@pytest.mark.parametrize('result, kind, reason', [
    ([], 'A', 'PublicAMismatch'),
    (['9.9.9.9'], 'A', 'PublicAMismatch'),
    ([IP, '9.9.9.9'], 'A', 'PublicAMismatch'),
    (['2606:4700:4700::1111'], 'AAAA', 'UnexpectedAAAA'),
])
def test_dns_mismatch_on_second_resolver(result, kind, reason):
    def lookup(resolver, domain, current):
        if resolver == https.RESOLVERS[1] and current == kind:
            return result
        return [IP] if current == 'A' else []
    with pytest.raises(https.HTTPSFailure, match=reason):
        https.check_dns(SPEC, lookup)


def test_proxy_configuration_restricts_immediate_peer():
    config = https.caddyfile(SPEC)
    assert 'remote_ip 127.0.0.1 1.1.1.1 9.9.9.9' in config
    assert 'client_ip' not in config
    assert 'trusted_proxies' not in config
    assert 'reverse_proxy 127.0.0.1:10086' in config
    assert 'respond 403' in config
    assert 'admin off' in config
    assert 'protocols h1 h2' in config
    assert 'bind 127.0.0.1 ' + IP in config
    assert config.count('reverse_proxy') == 1


def test_proxy_container_has_restricted_capabilities():
    args = https.start_args(SPEC, 'owner')
    assert '--network=host' in args
    assert '--cap-drop=ALL' in args
    assert '--cap-add=NET_BIND_SERVICE' in args
    assert '--read-only' in args
    assert '--privileged' not in args
    assert '--pull=never' in args
    assert '--security-opt=no-new-privileges:true' in args
    assert args.count('--mount') == 3
    assert '/var/run/docker.sock' not in ' '.join(args)
    assert CADDY in args


def test_confirm_both_before_mutation(monkeypatch):
    monkeypatch.setattr(https, 'exclusive', lambda: pytest.fail('must not acquire lock'))
    with pytest.raises(https.HTTPSFailure, match='ExplicitIPAndDomainConfirmationRequired'):
        https.publish(SPEC, IP, 'wg13.pushok.shop')
    with pytest.raises(https.HTTPSFailure, match='ExplicitIPAndDomainConfirmationRequired'):
        https.publish(SPEC, '9.9.9.9', DOMAIN)


def test_plan_checks_local_owner_and_dns(monkeypatch):
    calls = []
    monkeypatch.setattr(https, 'local_bootstrap', lambda spec: calls.append('local'))
    monkeypatch.setattr(https, 'clean_ports', lambda: calls.append('ports'))
    monkeypatch.setattr(https, 'check_dns', lambda spec: calls.append('dns'))
    out = https.plan(SPEC)
    assert calls == ['local', 'ports', 'dns']
    assert out['state'] == 'dns_ready'
    assert out['allocation_allowed'] is False


def test_local_bootstrap_refuses_other_ip_or_state(monkeypatch):
    monkeypatch.setattr(https.boot, 'check_host', lambda spec: None)
    monkeypatch.setattr(https.boot, 'read_state', lambda: {'ip': IP, 'image': IMAGE,
                                                          'state': 'installing'})
    monkeypatch.setattr(https.boot, 'verify', lambda _: pytest.fail('not ready'))
    with pytest.raises(https.HTTPSFailure, match='MatchingLocalBootstrapRequired'):
        https.local_bootstrap(SPEC)


def test_tls_pending_is_not_ready_or_allocatable(monkeypatch):
    monkeypatch.setattr(https, 'local_bootstrap', lambda spec: {'owner': 'owner'})
    monkeypatch.setattr(https, 'load', lambda *_: {})
    monkeypatch.setattr(https, 'verify_container', lambda *_: None)
    monkeypatch.setattr(https, 'check_dns', lambda *_: None)
    def fail(_):
        raise https.HTTPSFailure('TLSOrHTTPSNotReady')
    monkeypatch.setattr(https, 'local_tls', fail)
    out = https.status(SPEC)
    assert out['state'] == 'tls_pending'
    assert not out['allocation_allowed']
    assert not out['data_plane_accepted']


def test_local_https_success_is_not_data_plane_acceptance(monkeypatch):
    monkeypatch.setattr(https, 'local_bootstrap', lambda spec: {'owner': 'owner'})
    monkeypatch.setattr(https, 'load', lambda *_: {})
    monkeypatch.setattr(https, 'verify_container', lambda *_: None)
    monkeypatch.setattr(https, 'check_dns', lambda *_: None)
    monkeypatch.setattr(https, 'local_tls', lambda *_: None)
    out = https.status(SPEC)
    assert out['state'] == 'local_https_ready'
    assert not out['allocation_allowed']
    assert not out['shop_registered']


@pytest.mark.parametrize('answers', [
    [{'name': DOMAIN + '.', 'type': 5, 'data': 'alias.example.'}],
    [{'name': 'other.example.', 'type': 1, 'data': IP}],
    [{'name': DOMAIN + '.', 'type': 1, 'data': 'not-an-ip'}],
])
def test_resolver_rejects_aliases_and_malformed_answers(monkeypatch, answers):
    class Response:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *_): pass
        def read(self, *_):
            return json.dumps({'Status': 0, 'Question': [{'name': DOMAIN + '.', 'type': 1}],
                               'Answer': answers}).encode()
    class Opener:
        def open(self, *_a, **_kw): return Response()
    monkeypatch.setattr(https.urllib.request, 'build_opener', lambda *_: Opener())
    with pytest.raises(https.HTTPSFailure):
        https.query(https.RESOLVERS[0], DOMAIN, 'A')
