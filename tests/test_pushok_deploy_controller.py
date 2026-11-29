"""Controller contract tests. No SSH calls or writes outside tmp_path."""
import importlib.util
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
try:
    import pushok_deploy_controller as ctrl
finally:
    sys.path.remove(str(SCRIPTS))

SPEC = {'ip': '8.8.8.8', 'image': 'ghcr.io/wgdashboard/wgdashboard@sha256:' + 'a'*64}
KEYS = {'identity': '/secure/id', 'known_hosts': '/secure/known',
        'identity_sha': 'b'*64, 'known_hosts_sha': 'c'*64}


@pytest.fixture
def db(monkeypatch, tmp_path):
    # Test real SQLite transitions without root filesystem changes.
    monkeypatch.setattr(ctrl, 'ROOT', tmp_path / 'controller')
    monkeypatch.setattr(ctrl.os, 'geteuid', lambda: 0)
    original_umask = ctrl.os.umask(0o077)
    try:
        # A non-root CI runner owns its temporary directory; replace the
        # permission-checked opener by a synthetic DB with the same schema.
        conn = sqlite3.connect(tmp_path / 'jobs.db')
        conn.row_factory = sqlite3.Row
        conn.execute('''CREATE TABLE jobs (
            id TEXT PRIMARY KEY, ip TEXT NOT NULL UNIQUE, image TEXT NOT NULL,
            identity TEXT NOT NULL, known_hosts TEXT NOT NULL,
            identity_sha TEXT NOT NULL, known_hosts_sha TEXT NOT NULL,
            source_sha TEXT NOT NULL, state TEXT NOT NULL, error TEXT,
            created INTEGER NOT NULL, updated INTEGER NOT NULL)''')
        conn.commit()
        monkeypatch.setattr(ctrl, 'key_files', lambda *_: KEYS.copy())
        monkeypatch.setattr(ctrl, 'source_digest', lambda: 'd'*64)
        yield conn
        conn.close()
    finally:
        ctrl.os.umask(original_umask)


def add(db):
    return ctrl.enqueue(db, SPEC, '/secure/id', '/secure/known')


def test_enqueue_is_idempotent_and_conflicts_fail(db):
    first = add(db)
    assert add(db)['id'] == first['id']
    assert first['state'] == 'queued'
    assert not first['shop_registered']
    assert not first['data_plane_accepted']
    assert not (set(KEYS) & set(first))
    with pytest.raises(ctrl.ControllerError, match='ExistingTargetConflict'):
        ctrl.enqueue(db, {**SPEC, 'image': SPEC['image'][:-1]+'b'}, '/secure/id', '/secure/known')


def test_no_network_before_confirmation(db, monkeypatch):
    job = add(db)
    monkeypatch.setattr(ctrl, 'remote', lambda *_: pytest.fail('unexpected SSH'))
    with pytest.raises(ctrl.ControllerError, match='ExplicitTargetConfirmationRequired'):
        ctrl.execute(db, job['id'], '9.9.9.9')
    assert ctrl.load(db, job['id'])['state'] == 'queued'


def test_preflight_failure_never_installs(db, monkeypatch):
    job = add(db)
    calls = []
    def remote(row, mode):
        calls.append(mode)
        raise ctrl.ControllerError('unreachable')
    monkeypatch.setattr(ctrl, 'remote', remote)
    assert ctrl.execute(db, job['id'], SPEC['ip'])['state'] == 'preflight_failed'
    assert calls == ['plan']


def test_install_commits_intent_before_ssh(db, monkeypatch):
    job = add(db)
    calls = []
    def remote(row, mode):
        calls.append(mode)
        if mode == 'install':
            # Observe committed state from an independent connection.
            name = db.execute('PRAGMA database_list').fetchone()[2]
            with sqlite3.connect(name) as reader:
                assert reader.execute('SELECT state FROM jobs WHERE id=?',
                                      (job['id'],)).fetchone()[0] == 'installing'
    monkeypatch.setattr(ctrl, 'remote', remote)
    assert ctrl.execute(db, job['id'], SPEC['ip'])['state'] == 'local_ready'
    assert calls == ['plan', 'install']
    with pytest.raises(ctrl.ControllerError, match='ReconcileRequiredOrAlreadyReady'):
        ctrl.execute(db, job['id'], SPEC['ip'])


def test_lost_install_response_only_allows_status(db, monkeypatch):
    job = add(db)
    calls = []
    def remote(row, mode):
        calls.append(mode)
        if mode == 'install':
            raise ctrl.ControllerError('lost response')
    monkeypatch.setattr(ctrl, 'remote', remote)
    assert ctrl.execute(db, job['id'], SPEC['ip'])['state'] == 'needs_review'
    with pytest.raises(ctrl.ControllerError, match='ReconcileRequiredOrAlreadyReady'):
        ctrl.execute(db, job['id'], SPEC['ip'])
    assert ctrl.reconcile(db, job['id'])['state'] == 'local_ready'
    assert calls == ['plan', 'install', 'status']


def test_interruption_preserves_durable_install_state(db, monkeypatch):
    job = add(db)
    def remote(row, mode):
        if mode == 'install':
            raise KeyboardInterrupt
    monkeypatch.setattr(ctrl, 'remote', remote)
    with pytest.raises(KeyboardInterrupt):
        ctrl.execute(db, job['id'], SPEC['ip'])
    assert ctrl.load(db, job['id'])['state'] == 'installing'
    with pytest.raises(ctrl.ControllerError, match='ReconcileRequiredOrAlreadyReady'):
        ctrl.execute(db, job['id'], SPEC['ip'])
    assert ctrl.reconcile(db, job['id'])['state'] == 'local_ready'


def test_lost_status_keeps_node_unaccepted(db, monkeypatch):
    job = add(db)
    ctrl.transition(db, ctrl.load(db, job['id']), 'installing')
    def remote(*_):
        raise ctrl.ControllerError('timeout')
    monkeypatch.setattr(ctrl, 'remote', remote)
    out = ctrl.reconcile(db, job['id'])
    assert out['state'] == 'needs_review'
    assert out['data_plane_accepted'] is False
    assert out['shop_registered'] is False


def test_ssh_material_change_blocks_before_execution(db, monkeypatch):
    job = add(db)
    monkeypatch.setattr(ctrl, 'key_files', lambda *_: {**KEYS, 'known_hosts_sha': 'e'*64})
    with pytest.raises(ctrl.ControllerError, match='SSHMaterialChanged'):
        ctrl.pinned(ctrl.load(db, job['id']))


def test_source_change_blocks_before_execution(db, monkeypatch):
    job = add(db)
    monkeypatch.setattr(ctrl, 'source_bytes', lambda: b'changed source')
    with pytest.raises(ctrl.ControllerError, match='BootstrapSourceChanged'):
        ctrl.pinned(ctrl.load(db, job['id']))


@pytest.mark.parametrize('change', [
    {'ip': '9.9.9.9'}, {'state': 'installing'}, {'shop_registered': True},
    {'data_plane_accepted': True}, {'public_dashboard': True},
])
def test_unexpected_remote_result_never_marks_ready(db, monkeypatch, change):
    job = add(db)
    row = ctrl.load(db, job['id'])
    monkeypatch.setattr(ctrl, 'pinned', lambda _: (SPEC, b'code'))
    reply = {**SPEC, 'state': 'local_ready', 'shop_registered': False,
             'data_plane_accepted': False, 'public_dashboard': False, **change}
    monkeypatch.setattr(ctrl.subprocess, 'run', lambda *a, **k:
                        subprocess.CompletedProcess(a, 0, json.dumps(reply).encode()))
    with pytest.raises(ctrl.ControllerError):
        ctrl.remote(row, 'status')


def test_exact_host_file_refuses_wildcards(monkeypatch, tmp_path):
    # Call original validator outside db fixture; no key contents in logs.
    identity = tmp_path / 'id'
    hosts = tmp_path / 'known'
    identity.write_text('test')
    monkeypatch.setattr(ctrl, 'safe_file', lambda p, **kw: Path(p))
    hosts.write_text('* ssh-ed25519 AAAA\n')
    with pytest.raises(ctrl.ControllerError, match='ExactVerifiedHostKeyRequired'):
        ctrl.key_files(SPEC['ip'], identity, hosts)
    hosts.write_text(SPEC['ip'] + ' ssh-ed25519 AAAA\n')
    assert ctrl.key_files(SPEC['ip'], identity, hosts)['identity'] == str(identity)
