#!/usr/bin/env python3
"""Disposable-only acceptance of the real WGDashboard image and Shop adapter.

The fixture binds both panel and VPN to loopback, creates one synthetic peer
and tests an actual encrypted handshake and ping. No public DNS, ACME, live
Shop credentials or external VPN egress test. Never run on an existing VPS.
"""
import argparse
import asyncio
import configparser
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sys
import tempfile
import time

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE))
sys.path.insert(0, str(SOURCE / 'scripts'))
import pushok_deploy as boot
import pushok_deploy_api_key as api
import pushok_deploy_backup as backup
import pushok_deploy_online_backup as online_backup
import pushok_deploy_offsite as offsite
import pushok_deploy_maintenance as maintenance


class StageFailure(Exception):
    pass


def check(value, message):
    if not value:
        raise StageFailure(message)


def event(report, name):
    report['checks'].append(name)
    print(json.dumps({'wgdashboard_deploy_stage':name}), flush=True)


def loopback_fixture(spec):
    # Explicitly substitute only the public address policy in a disposable
    # test. Production target validation remains unchanged and separately tested.
    check(spec['ip'] == '127.0.0.1' and os.geteuid() == 0,
          'InvalidLoopbackFixture')


def fixture_clean():
    # The CI image may have unrelated preinstalled web software. This
    # disposable loopback test never binds 80/443 or changes its configs.
    check(not os.path.lexists(boot.ROOT), 'ExistingFixtureState')
    check(not boot.command(['docker','ps','-aq'],capture=True), 'DockerHostNotEmpty')
    sockets=boot.command(['ss','-H','-lntu'],capture=True)
    for line in sockets.splitlines():
        fields=line.split()
        check(len(fields)>=5, 'UnexpectedSocketListing')
        check(fields[4].rsplit(':',1)[-1] not in ('10086','51820'),
              'FixturePortInUse')


async def peer_roundtrip(report, token, directory):
    import httpx
    from app.wgdashboard import WGDashboard
    adapter = WGDashboard({'api':'wgdashboard','url':'http://127.0.0.1:10086',
                           'token':token,'configuration':'wg0',
                           'panel_timezone':'Europe/Moscow','schedule_expiry':True})
    private = boot.command(['wg','genkey'],capture=True)
    public = adapter.identity(private)
    iface = 'pwg' + secrets.token_hex(5)
    link_created = False
    async with httpx.AsyncClient(timeout=20,trust_env=False,follow_redirects=False) as client:
        try:
            await adapter.check(client)
            check(await adapter.ensure_peer(client,private,'Deploy CI') == public,
                  'PeerWriteNotConfirmed')
            check(await adapter.ensure_peer(client,private,'Deploy CI') == public,
                  'PeerRepeatNotConfirmed')
            raw = await adapter.download_config(client,private)
            event(report,'shop_adapter_peer_create_repeat_export')
            config = configparser.ConfigParser(interpolation=None)
            config.read_string(raw)
            addresses = [ipaddress.ip_interface(x.strip()) for x in config['Interface']['Address'].split(',')]
            network = ipaddress.ip_network(boot.NETWORK)
            gateway = str(network.network_address + 1)
            selected = [x for x in addresses if x.version == 4 and x.ip in network]
            check(len(selected) == 1 and str(selected[0].ip) != gateway, 'UnexpectedPeerAddress')
            check(config['Peer']['Endpoint'] == '127.0.0.1:51820', 'UnexpectedPeerEndpoint')
            # Only validated fields; no DNS rewrites, default route, or hooks
            # from the export are ever executed on the runner.
            lines = ['[Interface]', 'PrivateKey = '+private, '[Peer]',
                     'PublicKey = '+config['Peer']['PublicKey'],
                     'AllowedIPs = '+gateway+'/32','Endpoint = 127.0.0.1:51820']
            if config['Peer'].get('PresharedKey'):
                lines.append('PresharedKey = '+config['Peer']['PresharedKey'])
            path = directory / 'test-client.conf'
            boot.write_new(path,'\n'.join(lines)+'\n')
            boot.command(['ip','link','add',iface,'type','wireguard'])
            link_created = True
            boot.command(['wg','setconf',iface,str(path)])
            boot.command(['ip','addr','add',str(selected[0].ip)+'/32','dev',iface])
            boot.command(['ip','link','set',iface,'up'])
            boot.command(['ip','route','add',gateway+'/32','dev',iface])
            boot.command(['ping','-I',iface,'-c','3','-W','3',gateway],timeout=20)
            handshake = boot.command(['wg','show',iface,'latest-handshakes'],capture=True)
            rows = [line.split() for line in handshake.splitlines()]
            check(len(rows)==1 and int(rows[0][1])>0, 'HandshakeNotConfirmed')
            event(report,'real_wireguard_handshake_and_tunnel_ping')
            await adapter.revoke_peer(client,public)
            check(await adapter.peer(client,public) is None, 'PeerRevocationNotConfirmed')
            check(not boot.command(['docker','exec',boot.NAME,'wg','show','wg0','peers'],
                                   capture=True), 'KernelPeerStillPresent')
            event(report,'shop_adapter_peer_revoked')
        finally:
            if link_created:
                boot.command(['ip','link','del',iface])


def online_backup_roundtrip(report,spec):
    before=boot.container_info(boot.read_state())
    check(before['State']['Running'],'OnlineFixtureNotRunning')
    with tempfile.TemporaryDirectory(prefix='pushok-online-backup-ci-',dir='/var/lib') as folder:
        root=Path(folder)
        identity=root/'identity'
        boot.command(['age-keygen','-o',str(identity)],timeout=20)
        identity.chmod(0o600)
        to=boot.command(['age-keygen','-y',str(identity)],capture=True)
        archive=root/'online.age'
        created=online_backup.create(archive,to,spec['ip'],64)
        check(created['status']=='encrypted_online_snapshot' and
              created['cross_database_atomic'] is False,'OnlineBackupNotConfirmed')
        # The real encrypted bytes exercise the offsite receiver, without
        # pretending this disposable loopback test is a real external SSH host.
        import io,struct
        payload=archive.read_bytes()
        raw=json.dumps({**created,'recipient':to}).encode()
        frame=io.BytesIO(struct.pack('!IQ',len(raw),len(payload))+raw+payload)
        remote_copy=root/'offsite'
        remote_copy.mkdir(mode=0o700)
        # Production public-address validation remains unchanged; only the
        # already pinned disposable loopback fixture target is accepted here.
        receipt=offsite.receive(frame.read,remote_copy,spec['ip'],'2026-11-30')
        check(receipt['ciphertext_sha256']==created['ciphertext_sha256'],
              'OffsiteCiphertextMismatch')
        restored=root/'restored'
        staged=backup.stage(remote_copy/'snapshot.age',identity,restored,spec['ip'],created['ciphertext_sha256'])
        check(staged['status']=='online_recovery_staged' and
              staged['database_checks']>0 and staged['cross_database_atomic'] is False,
              'OnlineRecoveryNotConfirmed')
        after=boot.container_info(boot.read_state())
        check(after['State']['Running'] and before['Id']==after['Id']
              and before['RestartCount']==after['RestartCount']
              and before['State']['StartedAt']==after['State']['StartedAt'],
              'OnlineBackupInterruptedDashboard')
        boot.verify(boot.read_state())
        event(report,'real_running_dashboard_online_age_sqlite_restore')
        event(report,'real_ciphertext_offsite_receiver_and_restore')
        proof=backup.verified_receipt(restored,backup.inventory(restored),spec['ip'])
        check(proof['capture_mode']=='online_sqlite','OnlineRecoveryReceiptMismatch')
        try:
            backup.verified_receipt(restored,backup.inventory(restored),spec['ip'],offline_only=True)
        except backup.BackupFailure as error:
            check(str(error)=='OfflineRecoveryRequiredForUpgrade','WrongOnlineRecoveryFence')
        else:
            raise StageFailure('OnlineSnapshotAcceptedForUpgrade')


def backup_roundtrip(report,spec):
    # This is a disposable stopped test node. Neither production backup
    # nor verification ever stops or starts a service itself.
    boot.command(['docker','stop',boot.NAME],timeout=90)
    with tempfile.TemporaryDirectory(prefix='pushok-deploy-backup-ci-',dir='/var/lib') as folder:
        root=Path(folder)
        identity=root/'identity'
        boot.command(['age-keygen','-o',str(identity)],timeout=20)
        identity.chmod(0o600)
        to=boot.command(['age-keygen','-y',str(identity)],capture=True)
        archive=root/'snapshot.age'
        created=backup.create(archive,to,spec['ip'])
        check(created['status']=='encrypted_snapshot','BackupCreationNotConfirmed')
        check(archive.read_bytes().startswith(b'age-encryption.org/v1\n'),
              'UnexpectedEncryptedArchiveFormat')
        target=root/'restored'
        staged=backup.stage(archive,identity,target,spec['ip'],created['ciphertext_sha256'])
        check(staged['status']=='restoration_staged' and staged['database_checks']>0,
              'BackupRestoreNotConfirmed')
        check(backup.inventory(target)==backup.inventory(boot.ROOT),'BackupContentsChanged')
        event(report,'real_age_encrypted_snapshot_and_sqlite_restore')
        proof=backup.verified_receipt(target,backup.inventory(target),spec['ip'],offline_only=True)
        check(proof['ciphertext_sha256']==created['ciphertext_sha256'],'OfflineRecoveryReceiptMismatch')


def rollback_roundtrip(report,spec,parent):
    # The real original container is stopped after the offline snapshot. A
    # nonexistent immutable image exercises failure of docker run --pull=never.
    # This fixture proves Docker rename/data recovery, not a version upgrade.
    state=boot.read_state()
    original=boot.container_info(state)
    check(not original['State']['Running'],'RollbackFixtureMustBeStopped')
    maintenance.WORK=parent/'maintenance'
    maintenance.WORK.mkdir(mode=0o700)
    import shutil
    clone=maintenance.WORK/'candidate'
    shutil.copytree(boot.ROOT,clone,symlinks=False)
    bad='ghcr.io/wgdashboard/wgdashboard@sha256:'+'0'*64
    check(bad!=state['image'],'InvalidRollbackFixture')
    maintenance.replace_json(clone/'state.json',{**state,'image':bad})
    record={'id':secrets.token_hex(12),'old':maintenance.identity(state),'image':bad,
            'old_id':original['Id'],'caddy_id':None,
            'original_digest':maintenance.inventory_hash(boot.ROOT),
            'candidate_digest':maintenance.inventory_hash(clone)}
    record=maintenance.save(record,'prepared')
    outcome=maintenance.apply(record)
    check(outcome['status']=='rolled_back','RealDockerRollbackNotConfirmed')
    check(maintenance.inventory_hash(boot.ROOT)==record['original_digest'],
          'RollbackChangedOriginalFiles')
    restored=boot.container_info(state)
    check(restored['Id']==original['Id'] and not restored['State']['Running'],
          'RollbackChangedOriginalContainer')
    # Explicit fixture-only restart verifies preserved kernel/panel identity.
    boot.command(['docker','start',boot.NAME],timeout=90)
    boot.wait_ready(state)
    check(maintenance.panel_empty((boot.ROOT/'shop-api-token').read_text().strip()),
          'RestoredPanelPeerInventoryNotEmpty')
    event(report,'real_docker_failed_candidate_rollback_and_original_restart')


def run(args, report):
    check(args.disposable and os.geteuid()==0 and sys.platform=='linux',
          'ExplicitDisposableRootLinuxRequired')
    check(re.fullmatch(boot.IMAGE,args.image), 'PinnedOfficialImageRequired')
    # Reject existing deployments and occupied Docker hosts before changes.
    check(not os.path.lexists(boot.ROOT), 'ExistingProductionState')
    fixture_clean()
    event(report,'disposable_loopback_preflight')
    spec = {'ip':'127.0.0.1','image':args.image}
    with tempfile.TemporaryDirectory(prefix='pushok-deploy-ci-') as name:
        parent=Path(name)
        boot.ROOT=parent/'deploy'
        boot.LOCK=parent/'deploy.lock'
        original_target=boot.target
        boot.check_host=loopback_fixture
        boot.check_clean=fixture_clean
        boot.target=lambda ip,image: (spec.copy() if ip==spec['ip'] and image==spec['image']
                                       else original_target(ip,image))
        report['image']=args.image
        try:
            outcome=boot.install(spec,spec['ip'])
            check(outcome['state']=='local_ready','BootstrapNotReady')
            event(report,'real_dashboard_bootstrap_nat_auth')
            key=api.ensure(spec)
            check(api.ensure(spec)==key,'APIKeyRepeatChanged')
            event(report,'real_totp_login_key_create_and_reuse')
            asyncio.run(peer_roundtrip(report,key,parent))
            online_backup_roundtrip(report,spec)
            backup_roundtrip(report,spec)
            rollback_roundtrip(report,spec,parent)
        finally:
            # Inspect the ownership marker before removing any container. No
            # Docker prune, no volume deletion, no cleanup of unrelated objects.
            if (boot.ROOT/'state.json').is_file():
                state=boot.read_state()
                names=boot.command(['docker','ps','-a','--format','{{.Names}}'],capture=True).splitlines()
                if boot.NAME in names:
                    boot.container_info(state)
                    boot.command(['docker','rm','-f',boot.NAME],timeout=90)
            check(boot.NAME not in boot.command(['docker','ps','-a','--format','{{.Names}}'],
                                               capture=True).splitlines(), 'FixtureCleanupFailed')
            event(report,'fixture_cleanup')


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disposable',action='store_true')
    parser.add_argument('--image',required=True)
    parser.add_argument('--report',required=True,type=Path)
    args=parser.parse_args(argv)
    report={'status':'failed','checks':[],'public_dns_checked':False,
            'public_acme_checked':False,'external_data_plane_checked':False}
    try:
        run(args,report)
        report['status']='passed'
    except Exception as exc:
        # Exception messages and HTTP bodies can include private keys, TOTP
        # seeds or WGDashboard's full API token. Report only fixed stage/error types.
        report['error_type']=type(exc).__name__
        if isinstance(exc,(StageFailure,boot.DeployError,api.KeyFailure)):
            report['error_code']=str(exc)
    finally:
        fd=os.open(args.report,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'w') as out:
            json.dump(report,out,sort_keys=True)
            out.write('\n')
        print(json.dumps(report,sort_keys=True),flush=True)
    return 0 if report['status']=='passed' else 1


if __name__=='__main__':
    raise SystemExit(main())
