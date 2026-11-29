#!/usr/bin/env python3
"""Local, root-only durable controller for the Pushok Deploy bootstrap.

No web endpoint, background worker, DNS writes, or automatic VPN allocation.
Run and reconcile are explicit commands; an ambiguous install is never retried.
"""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import time
import uuid

import pushok_deploy as bootstrap

ROOT = Path('/var/lib/pushok-deploy-controller')
SOURCE = Path(__file__).resolve().with_name('pushok_deploy.py')
STATES = ('queued', 'preflight_failed', 'installing', 'local_ready', 'needs_review')
MAX_SECRET_FILE = 65536


class ControllerError(Exception):
    pass


def require(ok, code):
    if not ok:
        raise ControllerError(code)


def safe_file(path, *, private=True, size_limit=MAX_SECRET_FILE):
    """Trust root-controlled paths only, including every parent component."""
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts, 'AbsoluteTrustedPathRequired')
    for parent in reversed(path.parents):
        s = parent.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022,
                'UntrustedParentDirectory')
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
            and not s.st_mode & (0o077 if private else 0o022)
            and 0 < s.st_size <= size_limit, 'UntrustedControllerFile')
    return path


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def key_files(ip, identity, known_hosts):
    identity = safe_file(identity)
    known_hosts = safe_file(known_hosts)
    require(identity != known_hosts, 'DistinctSSHFilesRequired')
    # Dedicated file; no wildcard, revoked/cert-authority markers or other hosts.
    lines = [line.split() for line in known_hosts.read_text().splitlines()
             if line.strip() and not line.lstrip().startswith('#')]
    require(bool(lines) and all(len(line) >= 3 and line[0] == ip
            and line[1] in ('ssh-ed25519', 'ecdsa-sha2-nistp256',
                            'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa')
            and re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', line[2]) for line in lines),
            'ExactVerifiedHostKeyRequired')
    return {'identity': str(identity), 'known_hosts': str(known_hosts),
            'identity_sha': digest(identity), 'known_hosts_sha': digest(known_hosts)}


def source_bytes():
    source = safe_file(SOURCE, private=False, size_limit=524288)
    return source.read_bytes()


def source_digest():
    return hashlib.sha256(source_bytes()).hexdigest()


def now():
    return int(time.time())


@contextlib.contextmanager
def locked():
    require(os.geteuid() == 0, 'RootRequiredOnController')
    os.umask(0o077)
    ROOT.mkdir(mode=0o700, exist_ok=True)
    s = ROOT.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o077,
            'UnsafeControllerDirectory')
    fd = os.open(ROOT / 'controller.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    conn = None
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
                and not s.st_mode & 0o077, 'UnsafeControllerLock')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ControllerError('ControllerBusy') from None
        path = ROOT / 'jobs.sqlite3'
        if os.path.lexists(path):
            s = path.lstat()
            require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
                    and not s.st_mode & 0o077, 'UnsafeControllerDatabase')
        conn = sqlite3.connect(path, timeout=5)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA synchronous=FULL')
        conn.execute('''CREATE TABLE IF NOT EXISTS jobs (
            id TEXT PRIMARY KEY, ip TEXT NOT NULL UNIQUE, image TEXT NOT NULL,
            identity TEXT NOT NULL, known_hosts TEXT NOT NULL,
            identity_sha TEXT NOT NULL, known_hosts_sha TEXT NOT NULL,
            source_sha TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('queued','preflight_failed',
                'installing','local_ready','needs_review')),
            error TEXT, created INTEGER NOT NULL, updated INTEGER NOT NULL
        )''')
        conn.commit()
        yield conn
    finally:
        if conn is not None:
            conn.close()
        os.close(fd)


def enqueue(conn, spec, identity, known_hosts):
    keys = key_files(spec['ip'], identity, known_hosts)
    job = {**spec, **keys, 'source_sha': source_digest()}
    existing = conn.execute('SELECT * FROM jobs WHERE ip=?', (spec['ip'],)).fetchone()
    if existing:
        require(all(existing[k] == v for k, v in job.items()), 'ExistingTargetConflict')
        return public(existing)
    stamp = now()
    job_id = str(uuid.uuid4())
    conn.execute('''INSERT INTO jobs
        (id,ip,image,identity,known_hosts,identity_sha,known_hosts_sha,source_sha,
         state,created,updated)
        VALUES (?,?,?,?,?,?,?,?,'queued',?,?)''',
        (job_id, job['ip'], job['image'], job['identity'], job['known_hosts'],
         job['identity_sha'], job['known_hosts_sha'], job['source_sha'], stamp, stamp))
    conn.commit()
    return public(load(conn, job_id))


def load(conn, job_id):
    row = conn.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone()
    require(row is not None, 'DeploymentNotFound')
    return dict(row)


def public(row):
    return {k: row[k] for k in ('id', 'ip', 'image', 'state', 'error', 'created', 'updated')} | {
        'data_plane_accepted': False, 'shop_registered': False
    }


def transition(conn, row, state, error=None):
    require(state in STATES, 'InvalidTransition')
    n = conn.execute('UPDATE jobs SET state=?,error=?,updated=? WHERE id=? AND state=?',
                     (state, error, now(), row['id'], row['state'])).rowcount
    require(n == 1, 'DeploymentStateChanged')
    conn.commit()  # durable BEFORE making a remote mutation
    return load(conn, row['id'])


def pinned(row):
    spec = bootstrap.target(row['ip'], row['image'])
    keys = key_files(spec['ip'], row['identity'], row['known_hosts'])
    require(all(row[k] == v for k, v in keys.items()), 'SSHMaterialChanged')
    source = source_bytes()
    require(hashlib.sha256(source).hexdigest() == row['source_sha'], 'BootstrapSourceChanged')
    return spec, source


def remote(row, mode):
    spec, source = pinned(row)
    argv = bootstrap.ssh_args(spec, mode, row['identity'], row['known_hosts'],
                              spec['ip'] if mode == 'install' else None)
    try:
        result = subprocess.run(argv, input=source, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL,
                                timeout=2100 if mode == 'install' else 90,
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin',
                                     'HOME': '/root', 'LC_ALL': 'C'})
        require(len(result.stdout) <= 16384, 'UnexpectedRemoteResponse')
        reply = json.loads(result.stdout)
        require(isinstance(reply, dict) and result.returncode == 0
                and reply.get('ip') == spec['ip'] and reply.get('image') == spec['image'],
                'RemoteOperationNotConfirmed')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ControllerError('RemoteOperationNotConfirmed') from None
    expected = 'preflight_ok' if mode == 'plan' else 'local_ready'
    require(reply.get('state') == expected, 'RemoteOperationNotConfirmed')
    if mode == 'plan':
        require(reply.get('mutations') is False, 'InvalidPreflightResult')
    else:
        require(reply.get('public_dashboard') is False
                and reply.get('data_plane_accepted') is False
                and reply.get('shop_registered') is False, 'InvalidBootstrapResult')
    return reply


def execute(conn, job_id, confirmation):
    row = load(conn, job_id)
    require(confirmation == row['ip'], 'ExplicitTargetConfirmationRequired')
    require(row['state'] in ('queued', 'preflight_failed'), 'ReconcileRequiredOrAlreadyReady')
    try:
        remote(row, 'plan')
    except (ControllerError, bootstrap.DeployError, OSError, ValueError):
        return public(transition(conn, row, 'preflight_failed', 'PreflightNotConfirmed'))
    # A crash or disconnect after this commit is ambiguous. Never auto-retry.
    row = transition(conn, row, 'installing')
    try:
        remote(row, 'install')
    except (ControllerError, bootstrap.DeployError, OSError, ValueError):
        return public(transition(conn, row, 'needs_review', 'InstallationNotConfirmed'))
    return public(transition(conn, row, 'local_ready'))


def reconcile(conn, job_id):
    row = load(conn, job_id)
    require(row['state'] in ('installing', 'needs_review', 'local_ready'),
            'NoInstallationToReconcile')
    try:
        remote(row, 'status')
    except (ControllerError, bootstrap.DeployError, OSError, ValueError):
        return public(transition(conn, row, 'needs_review', 'RemoteStatusNotConfirmed'))
    return public(transition(conn, row, 'local_ready'))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    add = sub.add_parser('enqueue')
    add.add_argument('--ip', required=True)
    add.add_argument('--image', required=True)
    add.add_argument('--identity', required=True, type=Path)
    add.add_argument('--known-hosts', required=True, type=Path)
    run = sub.add_parser('run')
    run.add_argument('id')
    run.add_argument('--confirm-ip', required=True)
    sub.add_parser('list')
    for action in ('show', 'reconcile'):
        sub.add_parser(action).add_argument('id')
    args = parser.parse_args(argv)
    try:
        with locked() as conn:
            if args.action == 'enqueue':
                result = enqueue(conn, bootstrap.target(args.ip, args.image),
                                 args.identity, args.known_hosts)
            elif args.action == 'run':
                result = execute(conn, args.id, args.confirm_ip)
            elif args.action == 'reconcile':
                result = reconcile(conn, args.id)
            elif args.action == 'show':
                result = public(load(conn, args.id))
            else:
                result = [public(row) for row in conn.execute('SELECT * FROM jobs ORDER BY created,id')]
        print(json.dumps(result, sort_keys=True))
        return 1 if isinstance(result, dict) and result['state'] in (
            'preflight_failed', 'installing', 'needs_review') else 0
    except (ControllerError, bootstrap.DeployError) as exc:
        print(json.dumps({'state': 'blocked', 'error': str(exc)}))
        return 1
    except (OSError, ValueError, sqlite3.Error):
        print(json.dumps({'state': 'blocked', 'error': 'ControllerOperationFailed'}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
