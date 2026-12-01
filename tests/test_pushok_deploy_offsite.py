"""Offsite transport: bounded framed ciphertext, independent digest, no plaintext."""
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
try:
    import pushok_deploy_offsite as offsite
finally:
    sys.path.pop(0)

IP='8.8.4.4'
DAY='2026-11-30'
IMAGE='ghcr.io/wgdashboard/wgdashboard@sha256:'+'a'*64
RECIPIENT='age1'+'q'*58
PAYLOAD=b'age-encryption.org/v1\nsynthetic-ciphertext'
ROW={'status':'encrypted_online_snapshot','ip':IP,'image':IMAGE,
     'recipient':RECIPIENT,'capture_mode':'online_sqlite','cross_database_atomic':False,
     'ciphertext_bytes':len(PAYLOAD),'ciphertext_sha256':hashlib.sha256(PAYLOAD).hexdigest()}


def wire(row=None,payload=PAYLOAD):
    raw=json.dumps(ROW if row is None else row).encode()
    return io.BytesIO(struct.pack('!IQ',len(raw),len(payload))+raw+payload)


def test_receive_publishes_only_ciphertext_and_safe_receipt(tmp_path):
    result=offsite.receive(wire({**ROW,'unexpected':'never-copy-raw-response'}).read,tmp_path,IP,DAY)
    assert result['ciphertext_sha256']==ROW['ciphertext_sha256']
    assert (tmp_path/'snapshot.age').read_bytes()==PAYLOAD
    assert (tmp_path/'snapshot.age').stat().st_mode&0o777==0o600
    saved=json.loads((tmp_path/'receipt.json').read_text())
    assert saved['status']=='offsite_ciphertext_verified'
    assert saved['restore_verified'] is False
    assert saved['day']==DAY
    assert 'unexpected' not in saved


@pytest.mark.parametrize('row',[{**ROW,'ip':'1.1.1.1'},
    {**ROW,'cross_database_atomic':True},{**ROW,'ciphertext_bytes':True},
    {**ROW,'ciphertext_sha256':'invalid'},{**ROW,'recipient':'bad'}])
def test_bad_receipt_fails_before_writing(tmp_path,row):
    with pytest.raises((offsite.TransferFailure,offsite.backup.BackupFailure)):
        offsite.receive(wire(row).read,tmp_path,IP,DAY)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize('kind',['digest','truncated','extra','plaintext','oversize'])
def test_bad_ciphertext_never_receipted(tmp_path,kind):
    data=wire().getvalue()
    if kind=='digest': data=data[:-1]+b'X'
    elif kind=='truncated': data=data[:-1]
    elif kind=='extra': data+=b'extra'
    elif kind=='plaintext':
        payload=b'private configuration'
        data=wire({**ROW,'ciphertext_bytes':len(payload),
                    'ciphertext_sha256':hashlib.sha256(payload).hexdigest()},payload).getvalue()
    else: data=struct.pack('!IQ',offsite.MAX_RECEIPT+1,1)
    with pytest.raises(offsite.TransferFailure):
        offsite.receive(io.BytesIO(data).read,tmp_path,IP,DAY)
    assert not (tmp_path/'receipt.json').exists()


def test_source_command_is_pinned_and_fixed(monkeypatch):
    monkeypatch.setattr(offsite.ctrl,'key_files',lambda *_:{
        'identity':'/root/recovery/key','known_hosts':'/root/recovery/known_hosts'})
    argv=offsite.ssh_args(IP,DAY,Path('/key'),Path('/hosts'))
    assert argv[-2]=='root@'+IP
    assert argv[-1]=='python3 -I -B - '+IP+' '+DAY
    assert 'StrictHostKeyChecking=yes' in argv and 'ForwardAgent=no' in argv
    assert 'GlobalKnownHostsFile=/dev/null' in argv
    assert 'os.unlink' not in offsite.REMOTE


@pytest.mark.parametrize('ip,day',[('127.0.0.1',DAY),(IP,'2026-02-31'),(IP,'../secret')])
def test_reject_invalid_target(ip,day):
    with pytest.raises((offsite.TransferFailure,ValueError)):
        offsite.target(ip,day)
