"""One bounded two-way TCP sample through the existing WG0 technical peer."""
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import time

SERVER = '10.20.0.1'
PEER = '10.20.0.2'
PORT = 45222
SAMPLE = 16 * 1024 * 1024
BLOCK = bytes(65536)
SID = '46c38c06-cd2f-46cd-afb7-2053592a2b11'


def receive(sock, size):
    remaining = size
    start = time.monotonic()
    while remaining:
        block = sock.recv(min(remaining, len(BLOCK)))
        if not block:
            raise ConnectionError('Incomplete sample')
        remaining -= len(block)
    return 8 * size / (time.monotonic() - start) / 1_000_000


def transmit(sock):
    for _ in range(SAMPLE // len(BLOCK)):
        sock.sendall(BLOCK)


def listen():
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'wg0\0')
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((SERVER, PORT))
        server.listen(1)
        print('WG2 готов. Теперь запустите замер на Shop.', flush=True)
        while True:
            client, remote = server.accept()
            with client:
                if remote[0] != PEER:
                    continue
                client.settimeout(8)
                if client.recv(1) != b'U':
                    continue
                rate = receive(client, SAMPLE)
                client.sendall(struct.pack('!d', rate))
                if client.recv(1) != b'D':
                    raise ConnectionError('Invalid sample')
                transmit(client)
                return


def sample():
    with socket.create_connection((SERVER, PORT), timeout=6, source_address=(PEER, 0)) as client:
        client.settimeout(8)
        client.sendall(b'U')
        transmit(client)
        reply = client.recv(8, socket.MSG_WAITALL)
        if len(reply) != 8:
            raise ConnectionError('Incomplete result')
        up, = struct.unpack('!d', reply)
        start = time.monotonic()
        client.sendall(b'D')
        receive(client, SAMPLE)
        down = 8 * SAMPLE / (time.monotonic() - start) / 1_000_000
        return {'shop_to_wg2_mbps': round(up, 2), 'wg2_to_shop_mbps': round(down, 2),
                'working_capacity_mbps': int(min(up, down))}


def child(mode):
    return [sys.executable, '-I', str(Path(__file__).resolve()), mode]


def require_host(address):
    info = subprocess.check_output(['ip', '-j', '-4', 'addr', 'show', 'dev', 'ens3'])
    if not any(a['local'] == address for i in json.loads(info) for a in i['addr_info']):
        raise SystemExit('Открыта другая VPS')


def shop():
    require_host('45.90.57.136')
    sys.path.insert(0, '/opt/pushok-wg0-observer')
    import wg0_registered_observer as observer
    for directory in (observer.RUNTIME, observer.CONFIG, observer.STATE):
        observer.secure_dir(directory)
    with observer.locked():
        profile = observer.read_profile()
        if profile['assignment']['server_id'] != SID:
            raise SystemExit('Неверная привязка узла')
        ns = 'wg0-measure-' + secrets.token_hex(4)
        iface = 'wg0m' + secrets.token_hex(4)
        with observer.wg0.isolated_peer(profile['peer'], ns, iface):
            raw = subprocess.check_output(['ip', 'netns', 'exec', ns, *child('sample')], timeout=60)
        result = json.loads(raw)
        print(json.dumps(result), flush=True)
        if result['working_capacity_mbps'] < 1:
            raise SystemExit('Замер ниже 1 Мбит/с')
        if (observer.CONFIG / 'bandwidth-bps.json').exists():
            print('Ранее сохранённая скорость оставлена в настройках.')
        else:
            observer.prepare(SID, result['working_capacity_mbps'])
    print(json.dumps(observer.run()), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    mode, = sys.argv[1:]
    if mode == 'wg2':
        require_host('46.28.71.99')
        pid = int(subprocess.check_output(['docker','inspect','-f','{{.State.Pid}}','wgdashboard']))
        if pid <= 1:
            raise SystemExit('WGDashboard не запущен')
        subprocess.run(['nsenter', '-t', str(pid), '-n', *child('listen')], check=True, timeout=300)
    elif mode == 'listen':
        listen()
    elif mode == 'sample':
        print(json.dumps(sample()))
    elif mode == 'shop':
        shop()
    else:
        raise SystemExit('Укажите wg2 или shop')
