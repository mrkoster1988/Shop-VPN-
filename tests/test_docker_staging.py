import importlib.util
import copy
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import pytest

spec=importlib.util.spec_from_file_location('docker_stage',Path(__file__).with_name('docker_staging.py'))
s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)


def test_disposable_root_guard_refuses_before_docker(tmp_path,monkeypatch):
    monkeypatch.setattr(s.os,'geteuid',lambda:0)
    with pytest.raises(s.StageError):s.main(['--baseline',str(tmp_path),'--intermediate',str(tmp_path),'--source',str(tmp_path),'--report',str(tmp_path/'report')])
    assert not (tmp_path/'report').exists()


def test_cleanup_inventory_only_derives_own_volume_names(tmp_path):
    (tmp_path/'upgrades').mkdir();(tmp_path/'upgrades'/('a'*24)).mkdir();(tmp_path/'upgrades'/'other').mkdir()
    (tmp_path/'upgrades'/('b'*24)).symlink_to(tmp_path,target_is_directory=True)
    assert s.volume_names(tmp_path,'pushok-1234567890')=={'pushok-1234567890_shop_data','pushok-1234567890-upgrade-'+'a'*24}


def test_existing_containers_are_never_cleanup_candidates():
    data={'Id':'old','Config':{'Labels':{'com.docker.compose.project':'our-project'}},'Mounts':[{'Name':'our-volume'}]}
    assert not s.owned_container(data,'our-project',{'our-volume'},{'old'})
    data['Id']='new';assert s.owned_container(data,'our-project',{'our-volume'},{'old'})
    data['Config']['Labels']=None;assert s.owned_container(data,'our-project',{'our-volume'},{'old'})
    data['Mounts']=[{'Name':'unrelated'}];assert not s.owned_container(data,'our-project',{'our-volume'},{'old'})


def test_log_redaction_never_prints_known_fixture_secrets(tmp_path):
    stage=s.Staging(type('Args',(),{})());stage.secrets=['secret-cookie','secret-encryption-key']
    text=stage.scrub('failure: secret-cookie and secret-encryption-key')
    assert 'secret-cookie' not in text and 'secret-encryption-key' not in text


def test_synthetic_fixture_snapshot_survives_real_backup(client,tmp_path):
    import uuid
    from app import config as c
    from test_backup import b
    code=Path(__file__).with_name('staging_data.py').read_text()
    # Empty isolated SQLite file; use the same container-side program against it.
    folder=tmp_path/'fixture';folder.mkdir();key=os.environ['ENCRYPTION_KEY'];env={**os.environ,'DATA_DIR':str(folder),'ENCRYPTION_KEY':key}
    data={k:str(uuid.uuid4()) for k in ('subscription','trial_subscription','credential','redemption','device','pending_device')}
    data.update(password='long-fixture-password',session='long-fixture-session',ticket='long-fixture-ticket',link='long-fixture-link');data['config']='vless://'+data['credential']+'@example.invalid:443'
    subprocess.run([sys.executable,'-c',code,'seed'],input=json.dumps(data).encode(),env=env,capture_output=True,check=True)
    snap=lambda path:json.loads(subprocess.run([sys.executable,'-c',code,'snapshot',str(path)],env=env,capture_output=True,check=True).stdout)
    with sqlite3.connect(folder/'shop.db') as conn:
        conn.execute('INSERT INTO shop_web_checkout_sessions SELECT token FROM sessions')
    before=snap(folder/'shop.db');archive=tmp_path/'fixture.pvb'
    s.check_new_announcement(before,{s.VPN_ANNOUNCEMENT})
    b.create(folder/'shop.db',('ENCRYPTION_KEY='+key+'\n').encode(),archive,'long-fixture-backup-password')
    b.restore(archive,'long-fixture-backup-password',tmp_path/'restored');after=snap(tmp_path/'restored/shop.db')
    assert before['digest']==after['digest'] and before['counts']['sessions']==1 and after['counts']['sessions']==0
    assert before['counts']['shop_web_checkout_sessions']==1 and after['counts']['shop_web_checkout_sessions']==0
    assert before['counts']['referral_rewards']==1 and before['counts']['trial_claims']==1 and before['counts']['coupon_uses']==1

from test_shop import client


@pytest.mark.parametrize('restore',[False,True])
def test_upgrade_rejects_non_default_new_announcement_and_unexpected_checkout_sessions(monkeypatch,restore):
    stage=s.Staging(type('Args',(),{})())
    baseline={'table_digests':{'users':'same'},'counts':{'sessions':1,'tickets':1}}
    table=s.VPN_ANNOUNCEMENT
    current={'table_digests':{'users':'same',table:s.VPN_ANNOUNCEMENT_DEFAULT_DIGEST},
             'table_columns':{table:['id','enabled','message']},
             'counts':{'sessions':int(not restore),'tickets':int(not restore),table:1,'shop_web_checkout_sessions':0}}
    monkeypatch.setattr(stage,'snapshot',lambda:current)
    def compare():
        return stage.compare_restored(baseline,current) if restore else stage.compare(baseline,cleared=False)
    compare()
    current['counts']['shop_web_checkout_sessions']=1
    with pytest.raises(s.StageError,match='shop_web_checkout_sessions'):
        compare()
    current['counts']['shop_web_checkout_sessions']=0
    current['table_digests'][table]='wrong'
    with pytest.raises(s.StageError,match='initial VPN announcement'):
        compare()


def test_upgrade_allows_only_empty_new_key_table_and_preserves_existing_rows(monkeypatch):
    stage=s.Staging(type('Args',(),{})())
    base={'table_digests':{'users':'users-hash'},'counts':{'sessions':1,'tickets':1}}
    current={'table_digests':{'users':'users-hash','wgdashboard_keys':'empty-hash'},
             'counts':{'sessions':1,'tickets':1,'wgdashboard_keys':0}}
    monkeypatch.setattr(stage,'snapshot',lambda:current)
    stage.compare(base,cleared=False)
    current['counts']['wgdashboard_keys']=1
    with pytest.raises(s.StageError,match='Unexpected keys'):stage.compare(base,cleared=False)
    baseline={**current,'table_digests':dict(current['table_digests'])}
    stage.compare(baseline,cleared=False)
    current['table_digests']['wgdashboard_keys']='modified-key'
    with pytest.raises(s.StageError,match='changed=wgdashboard_keys'):stage.compare(baseline,cleared=False)
    del current['table_digests']['wgdashboard_keys']
    with pytest.raises(s.StageError,match='missing=wgdashboard_keys'):stage.compare(baseline,cleared=False)


def test_encrypted_wgdashboard_key_survives_real_backup_restore(client,tmp_path):
    import sqlite3,uuid
    from app import config as c
    from app.wgdashboard import stored_private_key
    from test_backup import b
    identity=str(uuid.uuid4());key=stored_private_key('test-wg',identity)
    archive=tmp_path/'keys.pvb'
    b.create(c.DB,('ENCRYPTION_KEY='+os.environ['ENCRYPTION_KEY']+'\n').encode(),archive,'test-backup-password-long')
    b.restore(archive,'test-backup-password-long',tmp_path/'restored-keys')
    with sqlite3.connect(tmp_path/'restored-keys/shop.db') as conn:
        row=conn.execute('SELECT server_id,credential_id,private_key FROM wgdashboard_keys').fetchone()
    assert row[:2]==('test-wg',identity) and row[2]!=key
    assert c.decrypt(row[2])==key


def test_upgrade_preserves_expiration_jobs_and_only_allows_empty_initial_table(monkeypatch):
    stage=s.Staging(type('Args',(),{})())
    baseline={'table_digests':{'users':'users-hash'},'counts':{'sessions':1,'tickets':1}}
    current={'table_digests':{'users':'users-hash','wgdashboard_expirations':'empty-hash'},
             'counts':{'sessions':1,'tickets':1,'wgdashboard_expirations':0}}
    monkeypatch.setattr(stage,'snapshot',lambda:current)
    stage.compare(baseline,cleared=False)
    current['counts']['wgdashboard_expirations']=1
    with pytest.raises(s.StageError,match='Unexpected expiration jobs'):
        stage.compare(baseline,cleared=False)
    existing={**current,'table_digests':dict(current['table_digests'])}
    stage.compare(existing,cleared=False)
    current['table_digests']['wgdashboard_expirations']='changed-job'
    with pytest.raises(s.StageError,match='changed=wgdashboard_expirations'):
        stage.compare(existing,cleared=False)
    del current['table_digests']['wgdashboard_expirations']
    with pytest.raises(s.StageError,match='missing=wgdashboard_expirations'):
        stage.compare(existing,cleared=False)


@pytest.mark.parametrize('table',['hysteria2_credentials','tuic_credentials'])
def test_upgrade_preserves_sui_passwords_and_allows_only_empty_new_table(monkeypatch,table):
    stage=s.Staging(type('Args',(),{})())
    base={'table_digests':{'users':'users-hash'},'counts':{'sessions':1,'tickets':1}}
    current={'table_digests':{'users':'users-hash',table:'empty-hash'},
             'counts':{'sessions':1,'tickets':1,table:0}}
    monkeypatch.setattr(stage,'snapshot',lambda:current)
    stage.compare(base,cleared=False)
    current['counts'][table]=1
    with pytest.raises(s.StageError,match='Unexpected credentials'):stage.compare(base,cleared=False)
    baseline={**current,'table_digests':dict(current['table_digests'])}
    stage.compare(baseline,cleared=False)
    current['table_digests'][table]='modified-secret'
    with pytest.raises(s.StageError,match='changed='+table):stage.compare(baseline,cleared=False)
    del current['table_digests'][table]
    with pytest.raises(s.StageError,match='missing='+table):stage.compare(baseline,cleared=False)


def test_upgrade_allows_exact_initial_update_settings_and_preserves_existing_rows(monkeypatch):
    stage=s.Staging(type('Args',(),{})())
    base={'table_digests':{'users':'users-hash'},'counts':{'sessions':1,'tickets':1}}
    current={'table_digests':{'users':'users-hash','update_checker':'default-settings'},
             'counts':{'sessions':1,'tickets':1,'update_checker':1}}
    settings={'id':1,'enabled':1,'check_time':'21:00','timezone':'Europe/Moscow','version':1,
              'next_check':0,'last_attempt':None,'last_success':None,'error_code':None,'release_json':None,
              'etag':'','failures':0,'retry_at':0,'lease_token':None,'lease_until':0}
    monkeypatch.setattr(stage,'snapshot',lambda:current)
    monkeypatch.setattr(stage,'data',lambda command:dict(settings))
    stage.compare(base,cleared=False)
    settings['check_time']='12:00'
    with pytest.raises(s.StageError,match='Unexpected initial update'):stage.compare(base,cleared=False)
    existing={**current,'table_digests':dict(current['table_digests'])}
    stage.compare(existing,cleared=False)
    current['table_digests']['update_checker']='changed-settings'
    with pytest.raises(s.StageError,match='changed=update_checker'):stage.compare(existing,cleared=False)
    del current['table_digests']['update_checker']
    with pytest.raises(s.StageError,match='missing=update_checker'):stage.compare(existing,cleared=False)


def test_custom_update_schedule_survives_real_encrypted_backup_restore(client,tmp_path):
    import sqlite3
    from app import config as c,updates
    from test_backup import b
    updates.save_schedule(updates.Schedule(enabled=False,check_time='22:30',timezone='UTC',version=1))
    with sqlite3.connect(c.DB) as conn:before=conn.execute('SELECT * FROM update_checker').fetchall()
    archive=tmp_path/'schedule.pvb'
    b.create(c.DB,('ENCRYPTION_KEY='+os.environ['ENCRYPTION_KEY']+'\n').encode(),archive,'test-backup-password-long')
    b.restore(archive,'test-backup-password-long',tmp_path/'restored-schedule')
    with sqlite3.connect(tmp_path/'restored-schedule/shop.db') as conn:after=conn.execute('SELECT * FROM update_checker').fetchall()
    assert after==before and after[0][1:4]==(0,'01:30','Europe/Moscow')



def test_additive_sqlite_columns_do_not_hide_historical_row_changes(tmp_path):
    import sqlite3
    source=Path(__file__).with_name('staging_data.py')
    helper=importlib.util.spec_from_file_location('shop_staging_data',source)
    data=importlib.util.module_from_spec(helper)
    helper.loader.exec_module(data)
    database=tmp_path/'shop.db'
    with sqlite3.connect(database) as conn:
        conn.execute('CREATE TABLE plans(id TEXT PRIMARY KEY,price INTEGER NOT NULL)')
        conn.execute('INSERT INTO plans(id,price) VALUES (?,?)',('legacy',199))
    before=data.snapshot(str(database))
    with sqlite3.connect(database) as conn:
        conn.execute('ALTER TABLE plans ADD COLUMN is_free INTEGER NOT NULL DEFAULT 0')
    after=data.snapshot(str(database),projected_columns=before['table_columns'])
    assert after['table_digests']['plans']!=before['table_digests']['plans']
    assert after['projected_table_digests']['plans']==before['table_digests']['plans']
    with sqlite3.connect(database) as conn:
        conn.execute('UPDATE plans SET price=? WHERE id=?',(999,'legacy'))
    tampered=data.snapshot(str(database),projected_columns=before['table_columns'])
    assert tampered['projected_table_digests']['plans']!=before['table_digests']['plans']


@pytest.fixture
def platega_migration_snapshot(tmp_path,monkeypatch):
    """The old disposable fixture has meta values and no Platega payments."""
    from app import platega
    spec=importlib.util.spec_from_file_location('platega_staging_data',Path(__file__).with_name('staging_data.py'))
    data=importlib.util.module_from_spec(spec);spec.loader.exec_module(data)
    database=tmp_path/'platega-migration.db'
    with sqlite3.connect(database) as conn:
        conn.executescript('''
            CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT);
            INSERT INTO meta VALUES('docker_staging_sentinel','opaque-existing-value');
            INSERT INTO meta VALUES('old_setting','preserve-every-value');
            INSERT INTO meta VALUES('optional_setting',NULL);
            CREATE TABLE orders(id TEXT PRIMARY KEY,method TEXT,status TEXT,payment_id TEXT,created INTEGER);
            INSERT INTO orders VALUES('manual-order','manual','active',NULL,123);
            CREATE TABLE sessions(token TEXT PRIMARY KEY);
            INSERT INTO sessions VALUES('fixture-session');
            CREATE TABLE tickets(token TEXT PRIMARY KEY);
            INSERT INTO tickets VALUES('fixture-ticket');
        ''')
    before=data.snapshot(str(database))
    with sqlite3.connect(database) as conn:platega.install(conn)
    stage=s.Staging(type('Args',(),{})())
    monkeypatch.setattr(stage,'snapshot',lambda:data.snapshot(str(database)))
    def projected(command,payload=None):
        assert command=='snapshot_projected'
        return data.snapshot(str(database),projected_columns=payload['columns'])
    monkeypatch.setattr(stage,'data',projected)
    return stage,before,database,data


def test_platega_migration_accepts_only_its_exact_new_meta_marker(platega_migration_snapshot):
    from app import platega
    stage,before,database,data=platega_migration_snapshot
    current=stage.compare(before,cleared=False)
    assert current['table_digests']['meta']!=before['table_digests']['meta']
    assert current['platega_migration_meta']['remaining_digest']==before['table_digests']['meta']
    assert set(current['table_digests'])-set(before['table_digests'])=={s.PLATEGA_ATTEMPTS}
    assert current['counts']['meta']==before['counts']['meta']+1
    assert 'opaque-existing-value' not in json.dumps(current)
    with sqlite3.connect(database) as conn:
        assert conn.execute('SELECT value FROM meta WHERE key=?',('platega_transactions_v1',)).fetchone()==('1',)
        platega.install(conn)
    assert data.snapshot(str(database))['table_digests']==current['table_digests']
    stage.compare(current,cleared=False)


@pytest.mark.parametrize('mutation',[
    "UPDATE meta SET value='changed' WHERE key='docker_staging_sentinel'",
    "UPDATE meta SET value='' WHERE key='optional_setting'",
    "DELETE FROM meta WHERE key='old_setting'",
    "INSERT INTO meta VALUES('unrelated_new_key','1')",
])
def test_platega_marker_never_hides_other_meta_row_changes(platega_migration_snapshot,mutation):
    stage,before,database,_=platega_migration_snapshot
    with sqlite3.connect(database) as conn:conn.execute(mutation)
    with pytest.raises(s.StageError,match='changed=meta'):
        stage.compare(before,cleared=False)


@pytest.mark.parametrize('mutation',[
    "UPDATE meta SET value='2' WHERE key='platega_transactions_v1'",
    "DELETE FROM meta WHERE key='platega_transactions_v1'",
    "INSERT INTO platega_checkout_attempts(order_id,api,state,attempted_at) VALUES ('manual-order','link','legacy',123)",
    "ALTER TABLE platega_checkout_attempts ADD COLUMN unreviewed TEXT",
])
def test_platega_initial_fixture_requires_exact_marker_schema_and_no_attempts(platega_migration_snapshot,mutation):
    stage,before,database,_=platega_migration_snapshot
    with sqlite3.connect(database) as conn:conn.execute(mutation)
    with pytest.raises(s.StageError,match='Unexpected initial Platega attempts'):
        stage.compare(before,cleared=False)


@pytest.mark.parametrize('restore',[False,True])
@pytest.mark.parametrize('mutation,table',[
    ("UPDATE meta SET value='2' WHERE key='platega_transactions_v1'",'meta'),
    ("UPDATE meta SET value='changed' WHERE key='old_setting'",'meta'),
    ("UPDATE platega_checkout_attempts SET attempted_at=124",'platega_checkout_attempts'),
])
def test_existing_platega_marker_and_attempts_remain_strictly_protected(
        platega_migration_snapshot,mutation,table,restore):
    stage,_,database,data=platega_migration_snapshot
    with sqlite3.connect(database) as conn:
        conn.execute("INSERT INTO platega_checkout_attempts(order_id,api,state,attempted_at) VALUES ('manual-order','link','legacy',123)")
    before=data.snapshot(str(database))
    def compare():
        if restore:
            current=data.snapshot(str(database));current['counts'].update(sessions=0,tickets=0)
            return stage.compare_restored(before,current)
        return stage.compare(before,cleared=False)
    compare()
    with sqlite3.connect(database) as conn:conn.execute(mutation)
    with pytest.raises(s.StageError,match='changed='+table):compare()


def test_platega_exception_does_not_allow_unreviewed_tables(platega_migration_snapshot):
    stage,before,database,_=platega_migration_snapshot
    with sqlite3.connect(database) as conn:
        conn.execute('CREATE TABLE platega_unreviewed(id INTEGER PRIMARY KEY)')
    with pytest.raises(s.StageError,match='added=.*platega_unreviewed'):
        stage.compare(before,cleared=False)


@pytest.mark.parametrize('table',['vpn_renewal_choices','wg_client_platform'])
def test_upgrade_keeps_new_vpn_tables_empty(monkeypatch,table):
    stage=s.Staging(type('Args',(),{})())
    baseline={'table_digests':{'users':'same'},'counts':{'sessions':1,'tickets':1}}
    snapshot={'table_digests':{'users':'same',table:'empty'},'counts':{**baseline['counts'],table:0}}
    monkeypatch.setattr(stage,'snapshot',lambda:snapshot)
    stage.compare(baseline,cleared=False)
    snapshot['counts'][table]=1
    with pytest.raises(s.StageError,match='Unexpected VPN'):
        stage.compare(baseline,cleared=False)


@pytest.fixture
def fleet_migration_snapshot(tmp_path,monkeypatch):
    """Real legacy-shaped rows plus the production additive fleet migration."""
    from app import wg_fleet
    spec=importlib.util.spec_from_file_location('fleet_staging_data',Path(__file__).with_name('staging_data.py'))
    data=importlib.util.module_from_spec(spec);spec.loader.exec_module(data)
    database=tmp_path/'fleet-migration.db'
    with sqlite3.connect(database) as conn:
        conn.executescript('''
            CREATE TABLE users(id INTEGER PRIMARY KEY,email TEXT NOT NULL,password TEXT NOT NULL);
            CREATE TABLE servers(id TEXT PRIMARY KEY);
            CREATE TABLE subscriptions(id TEXT PRIMARY KEY);
            CREATE TABLE devices(id TEXT PRIMARY KEY);
            CREATE TABLE sessions(token TEXT PRIMARY KEY);
            CREATE TABLE tickets(token TEXT PRIMARY KEY);
            INSERT INTO users VALUES(1,'fixture@example.invalid','fixture-password-hash');
            INSERT INTO servers VALUES('existing-node');
            INSERT INTO subscriptions VALUES('existing-subscription');
            INSERT INTO devices VALUES('existing-device');
            INSERT INTO sessions VALUES('fixture-session');
            INSERT INTO tickets VALUES('fixture-ticket');
        ''')
    before=data.snapshot(str(database))
    with sqlite3.connect(database) as conn:
        wg_fleet.create_schema(conn)
    stage=s.Staging(type('Args',(),{})())
    monkeypatch.setattr(stage,'snapshot',lambda:data.snapshot(str(database)))
    def projected(command,payload=None):
        assert command=='snapshot_projected'
        return data.snapshot(str(database),projected_columns=payload['columns'])
    monkeypatch.setattr(stage,'data',projected)
    return stage,before,database,data


def compare_fleet_snapshot(stage,before,current,monkeypatch,restore):
    if restore:
        restored=copy.deepcopy(current)
        restored['counts'].update(sessions=0,tickets=0)
        return stage.compare_restored(before,restored)
    monkeypatch.setattr(stage,'snapshot',lambda:current)
    return stage.compare(before,cleared=False)


@pytest.mark.parametrize('restore',[False,True])
def test_fleet_migration_allows_only_reviewed_empty_tables_and_exact_disabled_policy(
        fleet_migration_snapshot,monkeypatch,restore):
    stage,before,database,data=fleet_migration_snapshot
    current=data.snapshot(str(database))
    assert set(current['table_digests'])-set(before['table_digests'])=={
        'wg_fleet_audit','wg_fleet_dns_records','wg_fleet_failures','wg_fleet_health',
        'wg_fleet_moves','wg_fleet_nodes','wg_fleet_operations','wg_fleet_placements',
        'wg_fleet_policy','wg_fleet_probe_tokens','wg_fleet_probes','wg_fleet_requests',
        'wg_fleet_revocations','sqlite_sequence',
        'wg_fleet_endpoint_alternates','wg_fleet_endpoint_probes',
        'wg_fleet_endpoint_probe_tokens','wg_fleet_endpoint_health',
        'wg_fleet_topology','wg_fleet_resilience_policy',
        'wg_observer_hosts','wg_observer_installations','wg_observer_jobs', 'wg_deploy_jobs',
    }
    with sqlite3.connect(database) as conn:
        assert conn.execute('SELECT * FROM wg_fleet_policy').fetchall()==[(1,0,1,1,0)]
        assert conn.execute('SELECT * FROM wg_fleet_resilience_policy').fetchall()==[(1,'any')]
        assert conn.execute('SELECT * FROM sqlite_sequence').fetchall()==[]
        assert conn.execute('SELECT * FROM wg_deploy_jobs').fetchall()==[]
    compare_fleet_snapshot(stage,before,current,monkeypatch,restore)


@pytest.mark.parametrize('restore',[False,True])
@pytest.mark.parametrize('table',sorted(s.WG_FLEET_EMPTY_TABLES))
def test_new_fleet_tables_and_sequence_must_stay_empty(
        fleet_migration_snapshot,monkeypatch,restore,table):
    stage,before,database,data=fleet_migration_snapshot
    current=data.snapshot(str(database))
    current['counts'][table]=1
    with pytest.raises(s.StageError,match='Unexpected initial WG fleet data.*'+table):
        compare_fleet_snapshot(stage,before,current,monkeypatch,restore)


@pytest.mark.parametrize('restore',[False,True])
@pytest.mark.parametrize('field,value',[('enabled',1),('version',2),('updated',1)])
def test_new_fleet_policy_rejects_nondefault_values(
        fleet_migration_snapshot,monkeypatch,restore,field,value):
    stage,before,database,data=fleet_migration_snapshot
    with sqlite3.connect(database) as conn:
        conn.execute('UPDATE wg_fleet_policy SET '+field+'=?',(value,))
    current=data.snapshot(str(database))
    assert current['counts']['wg_fleet_policy']==1
    with pytest.raises(s.StageError,match='Unexpected initial WG fleet policy'):
        compare_fleet_snapshot(stage,before,current,monkeypatch,restore)


@pytest.mark.parametrize('restore',[False,True])
@pytest.mark.parametrize('mutation',['missing_row','extra_row','wrong_columns'])
def test_new_fleet_policy_requires_one_row_with_the_exact_schema(
        fleet_migration_snapshot,monkeypatch,restore,mutation):
    stage,before,database,data=fleet_migration_snapshot
    current=data.snapshot(str(database))
    if mutation=='missing_row':current['counts']['wg_fleet_policy']=0
    elif mutation=='extra_row':current['counts']['wg_fleet_policy']=2
    else:current['table_columns']['wg_fleet_policy']=['id','enabled','reserve','version','updated']
    with pytest.raises(s.StageError,match='Unexpected initial WG fleet policy'):
        compare_fleet_snapshot(stage,before,current,monkeypatch,restore)


@pytest.mark.parametrize('restore',[False,True])
@pytest.mark.parametrize('mutation',['strict_policy','missing_row','extra_row','wrong_columns'])
def test_new_resilience_policy_must_preserve_legacy_selection_default(
        fleet_migration_snapshot,monkeypatch,restore,mutation):
    stage,before,database,data=fleet_migration_snapshot
    if mutation=='strict_policy':
        with sqlite3.connect(database) as conn:
            conn.execute("UPDATE wg_fleet_resilience_policy SET standby_separation='different_provider'")
    current=data.snapshot(str(database))
    if mutation=='missing_row':current['counts']['wg_fleet_resilience_policy']=0
    elif mutation=='extra_row':current['counts']['wg_fleet_resilience_policy']=2
    elif mutation=='wrong_columns':current['table_columns']['wg_fleet_resilience_policy']=['id','mode']
    with pytest.raises(s.StageError,match='Unexpected initial WG fleet resilience policy'):
        compare_fleet_snapshot(stage,before,current,monkeypatch,restore)


@pytest.mark.parametrize('restore',[False,True])
@pytest.mark.parametrize('table',['wg_fleet_unreviewed','unreviewed_table'])
def test_new_fleet_allowlist_never_accepts_unknown_tables(
        fleet_migration_snapshot,monkeypatch,restore,table):
    stage,before,database,data=fleet_migration_snapshot
    with sqlite3.connect(database) as conn:
        conn.execute('CREATE TABLE '+table+'(id TEXT PRIMARY KEY)')
    current=data.snapshot(str(database))
    with pytest.raises(s.StageError,match='added=.*'+table):
        compare_fleet_snapshot(stage,before,current,monkeypatch,restore)


@pytest.mark.parametrize('restore',[False,True])
@pytest.mark.parametrize('table',['wg_fleet_audit','wg_fleet_policy','wg_fleet_topology','wg_fleet_resilience_policy','sqlite_sequence'])
def test_existing_fleet_rows_and_sequence_are_preserved_instead_of_reset(
        fleet_migration_snapshot,monkeypatch,restore,table):
    stage,_,database,data=fleet_migration_snapshot
    with sqlite3.connect(database) as conn:
        conn.execute("INSERT INTO wg_fleet_audit VALUES(1,'fixture','created','existing-node',1)")
        conn.execute('UPDATE wg_fleet_policy SET enabled=1,version=3,updated=123')
        conn.execute("INSERT INTO wg_fleet_topology VALUES('existing-node','Provider','Region',123)")
        conn.execute("UPDATE wg_fleet_resilience_policy SET standby_separation='different_failure_domain'")
        conn.execute("INSERT INTO wg_fleet_nodes(server_id,created) VALUES('existing-node',1)")
    before=data.snapshot(str(database))
    compare_fleet_snapshot(stage,before,before,monkeypatch,restore)
    with sqlite3.connect(database) as conn:
        if table=='wg_fleet_audit':conn.execute("UPDATE wg_fleet_audit SET action='changed'")
        elif table=='wg_fleet_policy':conn.execute('UPDATE wg_fleet_policy SET enabled=0')
        elif table=='wg_fleet_topology':conn.execute("UPDATE wg_fleet_topology SET provider='Changed'")
        elif table=='wg_fleet_resilience_policy':conn.execute("UPDATE wg_fleet_resilience_policy SET standby_separation='any'")
        else:conn.execute("UPDATE sqlite_sequence SET seq=2 WHERE name='wg_fleet_nodes'")
    current=data.snapshot(str(database))
    with pytest.raises(s.StageError,match='changed='+table):
        compare_fleet_snapshot(stage,before,current,monkeypatch,restore)
    current['table_digests'].pop(table)
    with pytest.raises(s.StageError,match='missing='+table):
        compare_fleet_snapshot(stage,before,current,monkeypatch,restore)


def test_fleet_allowlist_still_projects_and_protects_historical_columns(fleet_migration_snapshot):
    stage,before,database,data=fleet_migration_snapshot
    with sqlite3.connect(database) as conn:
        conn.execute("ALTER TABLE users ADD COLUMN label TEXT NOT NULL DEFAULT 'legacy'")
    assert stage.compare(before,cleared=False)['table_digests']['users']!=before['table_digests']['users']
    with sqlite3.connect(database) as conn:
        conn.execute("UPDATE users SET email='changed@example.invalid' WHERE id=1")
    with pytest.raises(s.StageError,match='changed=users'):
        stage.compare(before,cleared=False)
    with sqlite3.connect(database) as conn:
        conn.execute('ALTER TABLE users RENAME COLUMN email TO replaced')
    with pytest.raises(ValueError,match='Historical staging schema is missing columns'):
        stage.compare(before,cleared=False)


def test_restore_fleet_allowlist_keeps_session_cleanup_and_business_digest_checks(
        fleet_migration_snapshot):
    stage,before,database,data=fleet_migration_snapshot
    current=data.snapshot(str(database))
    with pytest.raises(s.StageError,match='Backup restore mismatch'):
        stage.compare_restored(before,current)
    with sqlite3.connect(database) as conn:
        conn.execute('DELETE FROM sessions')
        conn.execute("UPDATE users SET email='changed@example.invalid' WHERE id=1")
    with pytest.raises(s.StageError,match='changed=users'):
        stage.compare_restored(before,data.snapshot(str(database)))


OBSERVER_TABLES = ('wg_observer_hosts', 'wg_observer_installations', 'wg_observer_jobs')


def seed_observer_control(conn, server_id='existing-node'):
    host_id = 'cd93cc3b-9cb8-4b27-921c-f368845ffb7c'
    job_id = '173fe36c-1c88-4302-b266-3b953f199165'
    binding = {'server_id': server_id, 'server_version': 3, 'probe_id': 'fixture-probe', 'generation': 2}
    delivery = {'id': job_id, 'installation_id': 'fixture-slot', 'action': 'upgrade', 'release': 'v2.035',
                'state': 'delivered', 'error_code': None, 'created': 100, 'updated': 110,
                'fingerprint': 'c' * 64, 'binding': binding, 'assignment': binding,
                'host_id': host_id, 'generation': 4}
    response = {'schema_version': 1, 'host_id': host_id, 'generation': 4, 'sequence': 17,
                'ack_job_id': None, 'job': delivery}
    conn.execute('''INSERT INTO wg_observer_hosts
        (id,name,version,generation,status,token_hash,created,updated,last_seen,last_sequence,request_hash,response)
        VALUES (?, 'Existing observer',7,4,'active',?,100,110,110,17,?,?)''',
        (host_id, 'a' * 64, 'b' * 64, json.dumps(response, sort_keys=True)))
    conn.execute('''INSERT INTO wg_observer_installations
        (host_id,id,kind,name,binding,fingerprint,status,release,timer_enabled,timer_active,
         error_code,reported_at,present,owner_key) VALUES (?, 'fixture-slot','server','fixture',?,?,'installed',
         'v2.034',1,1,NULL,110,1,?)''',
        (host_id, json.dumps(binding, sort_keys=True), 'c' * 64, json.dumps(['server', server_id, 'fixture-probe', 2])))
    conn.execute('''INSERT INTO wg_observer_jobs
        (id,host_id,generation,installation_id,action,release,fingerprint,kind,binding,state,
         error_code,created,updated,delivery) VALUES (?,?,4,'fixture-slot','upgrade','v2.035',?,'server',?,
         'delivered',NULL,100,110,?)''',
        (job_id, host_id, 'c' * 64, json.dumps(binding, sort_keys=True), json.dumps(delivery, sort_keys=True)))


@pytest.mark.parametrize('restore', [False, True])
@pytest.mark.parametrize('table', OBSERVER_TABLES)
def test_populated_observer_rows_survive_repeat_migration_and_digest_gates_detect_reset(
        fleet_migration_snapshot, monkeypatch, restore, table):
    from app import wg_fleet
    stage, _, database, data = fleet_migration_snapshot
    with sqlite3.connect(database) as conn:
        seed_observer_control(conn)
    before = data.snapshot(str(database))
    with sqlite3.connect(database) as conn:
        conn.execute('BEGIN IMMEDIATE')
        wg_fleet.create_schema(conn)
        assert conn.in_transaction
        assert conn.execute('PRAGMA foreign_key_check').fetchall() == []
    current = data.snapshot(str(database))
    assert all(current['counts'][name] == 1 for name in OBSERVER_TABLES)
    assert all(current['table_digests'][name] == before['table_digests'][name] for name in OBSERVER_TABLES)
    compare_fleet_snapshot(stage, before, current, monkeypatch, restore)
    with sqlite3.connect(database) as conn:
        if table == 'wg_observer_hosts':
            conn.execute('UPDATE wg_observer_hosts SET last_sequence=0,response=NULL')
        elif table == 'wg_observer_installations':
            conn.execute('UPDATE wg_observer_installations SET owner_key=NULL,present=0')
        else:
            conn.execute("UPDATE wg_observer_jobs SET state='queued',delivery=NULL")
    changed = data.snapshot(str(database))
    with pytest.raises(s.StageError, match='changed=' + table):
        compare_fleet_snapshot(stage, before, changed, monkeypatch, restore)
    changed['table_digests'].pop(table)
    with pytest.raises(s.StageError, match='missing=' + table):
        compare_fleet_snapshot(stage, before, changed, monkeypatch, restore)


def test_real_encrypted_backup_restore_preserves_host_fence_inventory_and_delivered_job(client, tmp_path, monkeypatch):
    from app import config as c
    from app.db import init_db
    from test_backup import b
    with sqlite3.connect(c.DB) as conn:
        seed_observer_control(conn, 'test-wg')
        before = {table: conn.execute('SELECT * FROM ' + table).fetchall() for table in OBSERVER_TABLES}
    archive = tmp_path / 'observer-host-control.pvb'
    b.create(c.DB, ('ENCRYPTION_KEY=' + os.environ['ENCRYPTION_KEY'] + '\n').encode(),
             archive, 'observer-fixture-backup-password')
    restored = tmp_path / 'restored-observer-control'
    b.restore(archive, 'observer-fixture-backup-password', restored)
    monkeypatch.setattr(c, 'DB', restored / 'shop.db')
    init_db()
    with sqlite3.connect(c.DB) as conn:
        after = {table: conn.execute('SELECT * FROM ' + table).fetchall() for table in OBSERVER_TABLES}
        assert conn.execute('PRAGMA foreign_key_check').fetchall() == []
    assert after == before


@pytest.mark.parametrize('restore',[False,True])
def test_approved_deploy_offer_survives_repeated_migration_and_reset_is_detected(
        fleet_migration_snapshot,monkeypatch,restore):
    from app import wg_fleet
    stage,_,database,data=fleet_migration_snapshot
    with sqlite3.connect(database) as conn:
        conn.execute("""INSERT INTO wg_deploy_jobs
            (id,ip,name,location,capacity,image,caddy_image,fingerprint,decision,stage,version,created,updated)
            VALUES ('fixture-deploy','8.8.4.4','Fixture','Test',100,?,?,?,'approved','tls_pending',4,10,20)""",
            ('ghcr.io/wgdashboard/wgdashboard@sha256:'+'a'*64,
             'docker.io/library/caddy@sha256:'+'b'*64,'c'*64))
    before=data.snapshot(str(database))
    with sqlite3.connect(database) as conn:
        wg_fleet.create_schema(conn)
    compare_fleet_snapshot(stage,before,data.snapshot(str(database)),monkeypatch,restore)
    with sqlite3.connect(database) as conn:
        conn.execute("UPDATE wg_deploy_jobs SET decision='pending',stage=NULL,version=1")
    with pytest.raises(s.StageError,match='changed=wg_deploy_jobs'):
        compare_fleet_snapshot(stage,before,data.snapshot(str(database)),monkeypatch,restore)
