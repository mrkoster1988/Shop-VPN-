"""Verify deployed Shop identity without cookies, API tokens or cache staleness."""
from test_shop import client


def test_deployed_version_only_exposes_public_constant(client):
    response = client.get('/api/version')
    assert response.status_code == 200
    assert response.headers['x-pushok-version'] == '2.0.53'
    assert response.json() == {'version': 'v2.053', 'flow_binding': 'account'}
    assert response.headers['cache-control'] == 'no-store'
    assert response.headers['pragma'] == 'no-cache'
    assert response.headers['x-robots-tag'] == 'noindex, nofollow'
    assert 'secret' not in response.text.lower()
    assert 'token' not in response.text.lower()
    assert 'client_id' not in response.text.lower()
    assert 'telegram_id' not in response.text.lower()


def test_v067_upgrade_scripts_accept_previous_release():
    """No version split between installed API, installer and two upgrade modes."""
    from scripts import install, upgrade
    from app import diagnostics
    from pathlib import Path
    assert diagnostics.VERSION == install.VERSION == upgrade.VERSION == 'v2.053'
    assert {'v2.037','v2.038','v2.039','v2.040','v2.041','v2.042','v2.043','v2.044','v2.045','v2.046','v2.047','v2.048','v2.049','v2.050','v2.051','v2.052'} <= upgrade.SUPPORTED
    assert {'v2.036','v2.035','v2.034','v2.033','v2.032','v2.031','v2.030','v2.029','v2.028','v2.027','v2.026','v2.025','v2.024','v2.023','v2.022','v2.021','v0.067','v0.068','v2.002','v2.003','v2.004','v2.005','v2.006','v2.007'} <= upgrade.SUPPORTED
    edge = Path(__file__).resolve().parents[1] / 'scripts' / 'upgrade_mtproxy_edge.py'
    assert 'default="v2.053"' in edge.read_text(encoding='utf-8')
