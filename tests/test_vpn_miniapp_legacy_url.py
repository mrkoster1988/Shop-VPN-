"""Saved Mini App links from before Shop moved to its own hostname."""
import pytest

from app import config as c
from test_shop import client
from test_vpn_only_miniapp import enable


@pytest.mark.parametrize('path', ['/vpn', '/vpn/'])
def test_legacy_entry_keeps_the_telegram_launch(client, monkeypatch, path):
    enable(client, monkeypatch)
    monkeypatch.setattr(c, 'PUBLIC_URL', 'https://shop.pushok.shop')
    query = 'view=subscriptions&ref=' + 'a' * 24 + '&start=one%2Ftwo+three&start=%23four'
    fragment = 'tgWebAppData=query_id%3Dsynthetic%26user%3D123&tgWebAppPlatform=android'
    # The legacy proxy forwards /shop/vpn as /vpn, preserving the Host header.
    base = 'https://pushok.shop' + path
    canonical = 'https://shop.pushok.shop/vpn'
    page = client.get(base + '?' + query + '#' + fragment, follow_redirects=True)
    assert len(page.history) == 1
    redirect = page.history[0]
    assert redirect.status_code == 307
    assert redirect.headers['location'] == canonical + '?' + query
    assert redirect.headers['cache-control'] == 'no-store'
    assert page.status_code == 200
    assert str(page.url).partition('#')[0] == canonical + '?' + query
    assert page.url.fragment == redirect.request.url.fragment
    assert 'src="/static/vpn-miniapp.js' in page.text


def test_redirect_is_limited_to_the_official_legacy_vpn_entry(client, monkeypatch):
    enable(client, monkeypatch)
    monkeypatch.setattr(c, 'PUBLIC_URL', 'https://shop.pushok.shop')
    canonical = 'https://shop.pushok.shop/vpn'
    assert client.get('https://pushok.shop:443/vpn', follow_redirects=False).headers['location'] == canonical
    for url in (canonical, canonical + '/', 'https://custom.example/vpn', 'https://pushok.shop/',
                'https://pushok.shop/vpn/legal/privacy', 'https://pushok.shop/api/version'):
        response = client.get(url, headers={'X-Forwarded-Host': 'pushok.shop'}, follow_redirects=False)
        assert response.status_code == 200 and 'location' not in response.headers
    monkeypatch.setattr(c, 'PUBLIC_URL', 'https://pushok.shop/shop')
    assert client.get('https://pushok.shop/vpn', follow_redirects=False).status_code == 200
