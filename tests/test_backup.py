import importlib.util
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import uuid
import zipfile
import pytest
from cryptography.fernet import Fernet
from app import config as c
from app.db import db,execute,one,init_db
from test_shop import client

spec=importlib.util.spec_from_file_location('backup',Path(__file__).parents[1]/'scripts/backup.py')
b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
PASSWORD='a-long-separate-backup-passphrase'

@pytest.fixture
def source(client,tmp_path,monkeypatch):
    uid=execute('INSERT INTO users(email,created) VALUES (?,0)',('private@example.com',))
    sid=str(uuid.uuid4())
    execute("INSERT INTO subscriptions(id,user_id,protocol,expires,state,secret,credential_id,server_id) VALUES (?,?,'xui',2000000000,'active',?,?,'test-xui')",(sid,uid,c.encrypt('vless://sensitive-key'),c.encrypt(sid)))
    execute('INSERT INTO sessions VALUES (?,?,2000000000)',('old-session-hash',uid))
    execute('INSERT INTO tickets VALUES (?,?,2000000000)',('old-ticket-hash',uid))
    env=('PUBLIC_URL=https://pushok.shop/shop\nENCRYPTION_KEY='+os.environ['ENCRYPTION_KEY']+'\nADMIN_TOKEN=private-admin-token\nBOT_TOKEN=private-bot-token\n').encode()
    return c.DB,env,tmp_path/'copy.pvb',sid


def create(source):
    database,env,output,sid=source;b.create(database,env,output,PASSWORD);return output


def test_round_trip_encrypts_env_checks_key_and_resets_logins(source,tmp_path,monkeypatch):
    database,env,output,sid=source;report=b.create(database,env,output,PASSWORD)
    assert report['encrypted_values']>=4
    raw=output.read_bytes()
    for secret in (b'private@example.com',b'private-admin-token',b'private-bot-token',b'vless://',os.environ['ENCRYPTION_KEY'].encode()):assert secret not in raw
    verified=b.verify(output,PASSWORD);assert verified['release']==b.VERSION
    target=tmp_path/'restored';restored=b.restore(output,PASSWORD,target)
    assert restored['sessions_cleared']==restored['tickets_cleared']==1
    assert (target/'.env').read_bytes()==env
    assert target.stat().st_mode&0o777==0o700
    for file in target.iterdir():assert file.stat().st_mode&0o777==0o600
    assert output.stat().st_mode&0o777==0o600
    with sqlite3.connect(target/'shop.db') as conn:
        assert conn.execute('SELECT count(*) FROM sessions').fetchone()[0]==0
        assert conn.execute('SELECT count(*) FROM tickets').fetchone()[0]==0
        assert c.decrypt(conn.execute('SELECT secret FROM subscriptions WHERE id=?',(sid,)).fetchone()[0])=='vless://sensitive-key'
    assert one('SELECT count(*) AS n FROM sessions')['n']==1  # original installation untouched
    monkeypatch.setattr(c,'DB',target/'shop.db');init_db();init_db()
    assert one('SELECT count(*) AS n FROM subscriptions')['n']==1


def test_sqlite_backup_includes_uncheckpointed_wal(source):
    database,env,output,sid=source
    conn=sqlite3.connect(database);conn.execute('PRAGMA journal_mode=WAL');conn.execute('PRAGMA wal_autocheckpoint=0')
    conn.execute('INSERT INTO users(email,created) VALUES (?,0)',('committed-in-wal@example.com',));conn.commit()
    assert Path(str(database)+'-wal').stat().st_size>0
    create(source);files,_=b.read_archive(output,PASSWORD)
    check=output.parent/'check.db';check.write_bytes(files['shop.db'])
    with sqlite3.connect(check) as copy:assert copy.execute("SELECT count(*) FROM users WHERE email='committed-in-wal@example.com'").fetchone()[0]==1
    conn.close()


@pytest.mark.parametrize('corruption',['wrong_password','modified','truncated','unknown_header'])
def test_corrupt_or_wrong_password_does_not_create_target(source,tmp_path,corruption):
    output=create(source);password=PASSWORD
    if corruption=='wrong_password':password='another-long-backup-password'
    else:
        raw=bytearray(output.read_bytes())
        if corruption=='modified':raw[-8]^=1
        elif corruption=='truncated':raw=raw[:30]
        else:raw[:8]=b'UNKNOWN!'
        output.write_bytes(raw)
    target=tmp_path/'must-not-exist'
    with pytest.raises(b.BackupError):b.restore(output,password,target)
    assert not target.exists()


def test_wrong_env_key_and_runtime_mismatch_rejected(source,monkeypatch):
    database,env,output,sid=source;wrong=env.replace(os.environ['ENCRYPTION_KEY'].encode(),Fernet.generate_key())
    with pytest.raises(b.BackupError,match='процесса'):b.create(database,wrong,output,PASSWORD)
    monkeypatch.delenv('ENCRYPTION_KEY')
    with pytest.raises(b.BackupError,match='расшифровывает'):b.create(database,wrong,output,PASSWORD)
    assert not output.exists()


@pytest.mark.parametrize('table,column',[(t,col) for t,cols in b.ENCRYPTED.items() for col in cols])
def test_checks_every_encrypted_field(source,table,column):
    database,env,output,sid=source
    # A populated representative row of each encrypted table.
    device='device-id';job=str(uuid.uuid4())
    if table=='devices':
        execute("INSERT INTO devices(id,subscription_id,request_id,name,created,secret,credential_id) VALUES (?,?,?,'Phone',0,?,?)",(device,sid,job,c.encrypt('old'),c.encrypt(device)))
    elif table=='subscription_links':execute('INSERT INTO subscription_links(subscription_id,token_secret,created) VALUES (?,?,0)',(sid,c.encrypt('token')))
    elif table=='primary_rotations':execute('INSERT INTO primary_rotations(id,subscription_id,request_id,old_credential_id,new_credential_id,created) VALUES (?,?,?,?,?,0)',(job,sid,job,c.encrypt('old'),c.encrypt('new')))
    elif table=='device_rotations':
        execute("INSERT INTO devices(id,subscription_id,request_id,name,created) VALUES (?,?,?,'Phone',0)",(device,sid,job))
        execute('INSERT INTO device_rotations(id,device_id,request_id,old_credential_id,new_credential_id,created) VALUES (?,?,?,?,?,0)',(job,device,job,c.encrypt('old'),c.encrypt('new')))
    execute('UPDATE '+table+' SET '+column+'=?',('broken-encrypted-data',))
    with pytest.raises(b.BackupError,match='расшифровывает'):create(source)
    assert not output.exists()


def test_no_overwrite_of_archive_or_existing_directory(source,tmp_path):
    output=create(source);before=output.read_bytes()
    with pytest.raises(FileExistsError):create(source)
    assert output.read_bytes()==before
    target=tmp_path/'existing';target.mkdir();(target/'keep').write_text('do not change')
    with pytest.raises(FileExistsError):b.restore(output,PASSWORD,target)
    assert [p.name for p in target.iterdir()]==['keep']


def test_symlinks_are_not_overwritten(source,tmp_path):
    database,env,output,sid=source;original=tmp_path/'original';original.write_text('keep');output.symlink_to(original)
    with pytest.raises(b.BackupError):create(source)
    assert original.read_text()=='keep'
    output.unlink();create(source);target=tmp_path/'target';target.symlink_to(tmp_path/'absent',target_is_directory=True)
    with pytest.raises(FileExistsError):b.restore(output,PASSWORD,target)
    assert not (tmp_path/'absent').exists()


def test_missing_database_does_not_create_empty_file(source,tmp_path):
    database,env,output,sid=source;missing=tmp_path/'absent.db'
    with pytest.raises(b.BackupError):b.create(missing,env,output,PASSWORD)
    assert not missing.exists() and not output.exists()


def test_broken_foreign_keys_or_schema_rejected(source):
    database,env,output,sid=source
    with sqlite3.connect(database) as conn:conn.execute('UPDATE subscriptions SET user_id=9999')
    with pytest.raises(b.BackupError,match='связи'):create(source)
    with sqlite3.connect(database) as conn:conn.execute('DROP TABLE subscriptions')
    with pytest.raises(b.BackupError):create(source)


def test_wrong_internal_hash_version_or_path(source):
    database,env,output,sid=source
    with __import__('tempfile').TemporaryDirectory() as temp:
        copy=Path(temp)/'shop.db';b.snapshot(database,copy);raw=b.pack(copy,env)
    def archive(change):
        with zipfile.ZipFile(io.BytesIO(raw)) as z:files={i.filename:z.read(i) for i in z.infolist()}
        change(files);buf=io.BytesIO()
        with zipfile.ZipFile(buf,'w') as z:
            for name,value in files.items():z.writestr(name,value)
        return buf.getvalue()
    def manifest_change(files,field,value):
        m=json.loads(files['manifest.json']);m[field]=value;files['manifest.json']=json.dumps(m).encode()
    for bad in (archive(lambda f:f.update({'.env':env+b'#changed'})),archive(lambda f:manifest_change(f,'release','v0.000')),archive(lambda f:f.update({'../outside':b'bad'}))):
        with pytest.raises(b.BackupError):b.unpack(bad)


@pytest.mark.parametrize('raw',[b'',b'ENCRYPTION_KEY=invalid\n',b'ENCRYPTION_KEY="unterminated\n'])
def test_invalid_env_is_rejected(raw):
    with pytest.raises(b.BackupError):b.environment(raw)


def test_duplicate_env_rejected(source):
    with pytest.raises(b.BackupError):b.environment(source[1]+source[1])


def test_password_file_permissions_and_no_cli_secret_output(source,tmp_path):
    password=tmp_path/'password';password.write_text(PASSWORD);password.chmod(0o644)
    args=type('Args',(),{'password_file':str(password),'command':'create'})()
    with pytest.raises(b.BackupError):b.read_password(args)
    password.chmod(0o600);assert b.read_password(args)==PASSWORD
    database,env,output,sid=source;envfile=tmp_path/'env';envfile.write_bytes(env)
    command=[sys.executable,str(Path(b.__file__)),'create','--database',str(database),'--env',str(envfile),'--output',str(output),'--password-file',str(password)]
    result=subprocess.run(command,text=True,capture_output=True)
    assert result.returncode==0,result.stderr
    assert json.loads(result.stdout)['ok']
    assert PASSWORD not in result.stdout+result.stderr and 'private-admin-token' not in result.stdout+result.stderr
    invalid=subprocess.run(command,text=True,capture_output=True)
    assert invalid.returncode==1 and PASSWORD not in invalid.stderr and 'Traceback' not in invalid.stderr


def test_database_size_limit_and_short_password(source,monkeypatch):
    database,env,output,sid=source
    with pytest.raises(b.BackupError):b.create(database,env,output,'short')
    monkeypatch.setattr(b,'MAX_DB',1)
    with pytest.raises(b.BackupError,match='128 MiB'):create(source)
    assert not output.exists()


def test_restore_failure_removes_only_new_staging_directory(source,tmp_path,monkeypatch):
    output=create(source);target=tmp_path/'staging';real_publish=b.publish
    def failing(path,raw):
        if Path(path).name=='.env':raise OSError('disk full')
        return real_publish(path,raw)
    monkeypatch.setattr(b,'publish',failing)
    with pytest.raises(OSError):b.restore(output,PASSWORD,target)
    assert not target.exists() and output.exists()
    assert one('SELECT count(*) AS n FROM sessions')['n']==1


def test_no_terminal_never_reads_password_from_env_stdin(source):
    env=os.environ.copy();env.pop('PUSHOK_BACKUP_PASSWORD',None)
    result=subprocess.run([sys.executable,b.__file__,'create','--env-stdin','--output',str(source[2])],input=source[1],capture_output=True,env=env,timeout=10)
    assert result.returncode==1 and not source[2].exists()
    assert b'private-admin-token' not in result.stderr and b'private-admin-token' not in result.stdout


def test_password_env_removed_and_runtime_backup_uses_saved_env(source,monkeypatch):
    monkeypatch.setenv('PUSHOK_BACKUP_PASSWORD',PASSWORD)
    args=type('Args',(),{'password_file':None,'command':'create'})()
    assert b.read_password(args)==PASSWORD and 'PUSHOK_BACKUP_PASSWORD' not in os.environ
    create(source)
    assert b.verify(source[2],PASSWORD)['encrypted_values']>=4


@pytest.mark.parametrize('table,column',[
    ('flow_wireguard_links','token_secret'),
    ('wgdashboard_keys','private_key'),
])
def test_new_wireguard_secrets_checked_in_backups(source,table,column):
    database,env,output,sid=source
    # Values are synthetic fixtures; no real peer or bearer token is used.
    if table=='flow_wireguard_links':
        execute("INSERT INTO flow_wireguard_links(subscription_id,token_hash,token_secret,enabled,version) VALUES (?,?,?,1,1)",
                (sid,'fixture-hash',c.encrypt('fixture-token')))
    else:
        execute("INSERT INTO wgdashboard_keys(server_id,credential_id,private_key) VALUES (?,?,?)",
                ('test-wg','fixture-credential',c.encrypt('fixture-key')))
    assert b.validate(database,env)['encrypted_values']>=5
    execute('UPDATE '+table+' SET '+column+'=?',('invalid-encrypted-fixture',))
    with pytest.raises(b.BackupError,match='расшифровывает'):
        create(source)
    assert not output.exists()


def test_older_backups_without_optional_flow_tables_still_validate(source,tmp_path):
    database,env,_,_=source
    older=tmp_path/'older.db'
    b.snapshot(database,older)
    with sqlite3.connect(older) as conn:
        conn.execute('DROP TABLE flow_wireguard_links')
        conn.execute('DROP TABLE wgdashboard_keys')
    assert b.validate(older,env)['encrypted_values']>=4


def test_device_links_backup_validation_and_restore_policy(source,tmp_path):
    database,env,output,sid=source
    did=str(uuid.uuid4())
    execute("INSERT INTO devices(id,subscription_id,request_id,name,created) VALUES (?,?,?,?,0)",
            (did,sid,str(uuid.uuid4()),'Fixture device'))
    execute("INSERT INTO flow_wireguard_device_links(device_id,token_hash,token_secret,enabled,version) VALUES (?,?,?,1,1)",
            (did,'synthetic-hash',c.encrypt('synthetic-token')))
    execute("INSERT INTO flow_wireguard_device_versions VALUES (?,?,?)",(did,'synthetic-fingerprint',7))
    execute("UPDATE flow_wireguard_device_links SET token_secret='invalid'")
    with pytest.raises(b.BackupError,match='расшифровывает'):
        create(source)
    execute("UPDATE flow_wireguard_device_links SET token_secret=?",(c.encrypt('synthetic-token'),))
    create(source)
    recovered=tmp_path/'device-recovered'
    b.restore(output,PASSWORD,recovered)
    with sqlite3.connect(recovered/'shop.db') as conn:
        assert conn.execute('SELECT enabled,token_hash,token_secret,version FROM flow_wireguard_device_links').fetchone()==(0,None,None,2)
        assert conn.execute('SELECT revision FROM flow_wireguard_device_versions').fetchone()==(7,)
    managed=tmp_path/'device-managed'
    b.restore(output,PASSWORD,managed,preserve_device_links=True)
    with sqlite3.connect(managed/'shop.db') as conn:
        assert conn.execute('SELECT enabled,version FROM flow_wireguard_device_links').fetchone()==(1,1)
    assert one('SELECT enabled,version FROM flow_wireguard_device_links')=={'enabled':1,'version':1}


def test_runtime_configuration_and_role_limits_survive_encrypted_backup(source,tmp_path):
    from app import runtime_settings,staff_permissions
    runtime_settings.update('appearance',runtime_settings.AppearanceUpdate(version=0,brand_name='Backup Shop',
        headline='',description='',announcement='Fixture',theme='graphite'))
    staff_id=execute("INSERT INTO staff_users(email,password,role,enabled,created,updated) VALUES (?,?,'support',0,1,1)",
                     ('restricted@example.com','fixture-hash'))
    execute("INSERT INTO staff_role_assignments VALUES (?,'moderator',1)",(staff_id,))
    staff_permissions.individual_update(staff_id,staff_permissions.IndividualUpdate(
        version=0,role_version=0,role='moderator',inherit=False,permissions=[]))
    create(source);target=tmp_path/'runtime-restored'
    b.restore(source[2],PASSWORD,target)
    with sqlite3.connect(target/'shop.db') as conn:
        content,version=conn.execute("SELECT content,version FROM shop_runtime_settings WHERE section='appearance'").fetchone()
        assert json.loads(content)['brand_name']=='Backup Shop' and version==1
        assert conn.execute('SELECT permissions,version FROM staff_permission_limits WHERE staff_id=?',(staff_id,)).fetchone()==('[]',1)
        assert conn.execute('PRAGMA foreign_key_check').fetchall()==[]


def test_shop_finance_and_payment_policy_survive_encrypted_restore(source,tmp_path):
    from app import payment_policy,shop_finance
    import time
    payment_policy.update(payment_policy.Update(version=0,web_mode='manual',web_enabled=False,
        stars_enabled=True,manual_text='Fixture instructions'))
    saved=shop_finance.record(shop_finance.Entry(operation_id=uuid.uuid4(),kind='expense',
        category='server',currency='RUB',amount_minor=12550,occurred_at=int(time.time())-1,
        reference='fixture-server',note='Confirmed fixture',verified=True),{'id':None})
    create(source);target=tmp_path/'finance-restored'
    b.restore(source[2],PASSWORD,target)
    with sqlite3.connect(target/'shop.db') as conn:
        assert conn.execute('SELECT web_enabled,version FROM shop_payment_policy').fetchone()==(0,1)
        assert conn.execute('SELECT amount_minor,state FROM shop_finance_entries WHERE id=?',(saved['id'],)).fetchone()==(12550,'recorded')
        assert conn.execute('SELECT count(*) FROM shop_finance_actions').fetchone()==(1,)
        assert conn.execute('PRAGMA foreign_key_check').fetchall()==[]


def test_routing_policy_and_probe_history_survive_backup(source,tmp_path):
    from app import server_routing as routing
    data={k:v for k,v in routing.DEFAULT.items() if k!='updated'}
    routing.update_policy(routing.PolicyUpdate(**(data|{'strategy':'utilization','monitor_enabled':True})))
    routing.update_node('test-wg',routing.NodeUpdate(version=0,server_version=1,priority=400,reserve=True,accept_new=True))
    execute("INSERT INTO server_probe_history(server_id,server_version,checked_at,status,duration_ms,source) VALUES ('test-wg',1,1,'ok',50,'manual')")
    create(source);target=tmp_path/'routing-restored'
    b.restore(source[2],PASSWORD,target)
    with sqlite3.connect(target/'shop.db') as conn:
        assert conn.execute('SELECT strategy,monitor_enabled,version FROM server_routing_policy').fetchone()==('utilization',1,1)
        assert conn.execute('SELECT priority,reserve,version FROM server_routing_nodes').fetchone()==(400,1,1)
        assert conn.execute('SELECT status,duration_ms FROM server_probe_history').fetchone()==('ok',50)
        assert conn.execute('PRAGMA foreign_key_check').fetchall()==[]


def test_id_restore_preserves_identity_but_clears_all_transient_approvals_and_sessions(source,tmp_path):
    uid=one('SELECT id FROM users')['id']
    execute('UPDATE users SET telegram_id=777 WHERE id=?',(uid,))
    execute("INSERT INTO shop_id_policy VALUES (1,1,0,1,1,'fixture-config-hash')")
    execute('INSERT INTO shop_id_links VALUES (?,?,?,?)',('57c00362-45d4-4aae-8b3d-c2bc23172b71',uid,777,1))
    execute("INSERT INTO shop_web_checkout_sessions VALUES ('old-session-hash')")
    execute("INSERT INTO shop_id_sessions VALUES ('old-session-hash',?,?)",(uid,'fixture-config-hash'))
    execute("""INSERT INTO shop_id_requests(request_hash,browser_hash,mode,policy_version,config_hash,created,expires,subject,telegram_id,approved_at)
        VALUES ('fixture-request-hash','fixture-browser-hash','signin',1,'fixture-config-hash',1,2000000000,?,777,1)""",
        ('57c00362-45d4-4aae-8b3d-c2bc23172b71',))
    create(source);target=tmp_path/'identity-restored'
    b.restore(source[2],PASSWORD,target)
    with sqlite3.connect(target/'shop.db') as conn:
        assert conn.execute('SELECT count(*) FROM shop_id_links').fetchone()==(1,)
        assert conn.execute('SELECT count(*) FROM shop_id_policy').fetchone()==(1,)
        for table in ('sessions','shop_id_requests','shop_id_sessions','shop_web_checkout_sessions'):
            assert conn.execute('SELECT count(*) FROM '+table).fetchone()==(0,)
        assert conn.execute('PRAGMA foreign_key_check').fetchall()==[]


def test_primary_and_device_wireguard_urls_do_not_resurrect_after_restore(source,tmp_path):
    database,env,output,sid=source
    did=str(uuid.uuid4())
    execute("INSERT INTO devices(id,subscription_id,request_id,name,created) VALUES (?,?,?,?,0)",
            (did,sid,str(uuid.uuid4()),'Fixture device'))
    execute("INSERT INTO flow_wireguard_links VALUES (?,?,?,1,3)",(sid,'primary-fixture',c.encrypt('old-primary')))
    execute("INSERT INTO flow_wireguard_device_links VALUES (?,?,?,1,5)",(did,'device-fixture',c.encrypt('old-device')))
    execute("INSERT INTO flow_wireguard_versions VALUES (?,?,?)",(sid,'primary-revision',7))
    execute("INSERT INTO flow_wireguard_device_versions VALUES (?,?,?)",(did,'device-revision',9))
    execute("INSERT INTO flow_wireguard_v2_versions VALUES (?,?,?)",(sid,'primary-v2-revision',11))
    execute("INSERT INTO flow_wireguard_device_v2_versions VALUES (?,?,?)",(did,'device-v2-revision',13))
    execute("INSERT INTO flow_wireguard_v3_versions VALUES (?,?,?)",(sid,'primary-v3-revision',15))
    execute("INSERT INTO flow_wireguard_device_v3_versions VALUES (?,?,?)",(did,'device-v3-revision',17))
    create(source)
    recovered=tmp_path/'wireguard-recovered'
    b.restore(output,PASSWORD,recovered)
    with sqlite3.connect(recovered/'shop.db') as conn:
        assert conn.execute('SELECT enabled,version FROM flow_wireguard_links').fetchone()==(0,4)
        assert conn.execute('SELECT enabled,version,token_hash,token_secret FROM flow_wireguard_device_links').fetchone()==(0,6,None,None)
        assert conn.execute('SELECT revision FROM flow_wireguard_versions').fetchone()==(7,)
        assert conn.execute('SELECT revision FROM flow_wireguard_device_versions').fetchone()==(9,)
        assert conn.execute('SELECT revision FROM flow_wireguard_v2_versions').fetchone()==(11,)
        assert conn.execute('SELECT revision FROM flow_wireguard_device_v2_versions').fetchone()==(13,)
        assert conn.execute('SELECT revision FROM flow_wireguard_v3_versions').fetchone()==(15,)
        assert conn.execute('SELECT revision FROM flow_wireguard_device_v3_versions').fetchone()==(17,)
        assert conn.execute('PRAGMA foreign_key_check').fetchall()==[]
    managed=tmp_path/'wireguard-managed'
    b.restore(output,PASSWORD,managed,preserve_device_links=True)
    with sqlite3.connect(managed/'shop.db') as conn:
        assert conn.execute('SELECT enabled,version FROM flow_wireguard_links').fetchone()==(1,3)
        assert conn.execute('SELECT enabled,version FROM flow_wireguard_device_links').fetchone()==(1,5)
    assert one('SELECT enabled,version FROM flow_wireguard_links')=={'enabled':1,'version':3}
    assert one('SELECT enabled,version FROM flow_wireguard_device_links')=={'enabled':1,'version':5}
