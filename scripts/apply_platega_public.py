#!/usr/bin/env python3
"""Apply the approved Shop public particulars on the existing Pushok edge installation."""
import inspect
import json
import os
import signal
from pathlib import Path
import sys
import tempfile

import edge_auto_update as auto
import upgrade_mtproxy_edge as edge

PUBLIC = {
    'LEGAL_ENTITY_NAME': 'Костеров Алексей Александрович (SOO Pushok)',
    'LEGAL_ENTITY_STATUS': 'ИП',
    'LEGAL_SUPPORT_TELEGRAM': 'mrkoster',
    'LEGAL_DOCUMENT_DATE': '2026-12-03',
    'BANK_REVIEW_CODE': 'ПЛАТЕГА',
}


def fields_in_source(source, keys):
    """Run with Shop's bundled dotenv parser. Return only character offsets."""
    import io
    import re
    from dotenv.parser import parse_stream

    spans = {}
    offset = 0
    for binding in parse_stream(io.StringIO(source)):
        raw = binding.original.string
        key = binding.key
        if binding.error or key in spans:
            raise ValueError('Некорректная или повторная запись в .env')
        if key in keys:
            prefix = re.match(r"\s*(?:export[ \t]+)?(?:'" + key + "'|" + key + r")([ \t]*=[ \t]*)?", raw)
            if not prefix:
                raise ValueError('Неподдерживаемая запись в .env')
            start = end = prefix.end()
            if prefix[1] is not None:
                tail = raw[start:]
                value = re.match(r"""'(?:\\'|[^'])*'|"(?:\\"|[^"])*"|[^\r\n]*?(?=[ \t]+#|[\r\n]|\Z)""", tail)
                if value is None:
                    raise ValueError('Неподдерживаемое значение .env')
                end += value.end()
            spans[key] = (offset + start, offset + end, prefix[1] is None)
        offset += len(raw)
    if offset != len(source):
        raise ValueError('Не удалось разобрать весь .env')
    return spans


def replace_fields(source, spans):
    changes = []
    missing = []
    newline = '\r\n' if '\r\n' in source else '\n'
    for key, value in PUBLIC.items():
        quoted = "'" + value + "'"
        if key in spans:
            start, end, needs_equals = spans[key]
            changes.append((start, end, ('=' if needs_equals else '') + quoted))
        else:
            missing.append(key + '=' + quoted + newline)
    for start, end, replacement in sorted(changes, reverse=True):
        source = source[:start] + replacement + source[end:]
    if missing and not source.endswith(('\n', '\r')):
        source += newline
    return (source + ''.join(missing)).encode()


def effective(command):
    return json.loads(edge.run(command + ['config', '--format', 'json']))


def check_pages():
    # HTTP inside the real Shop process checks routing, effective settings and DB fallbacks.
    code = """
import os, urllib.request
from urllib.parse import urlsplit
prefix = urlsplit(os.environ['PUBLIC_URL']).path.rstrip('/')
for route in ('/legal/', '/vpn/legal/'):
    for doc in ('terms', 'privacy', 'support'):
        with urllib.request.urlopen('http://127.0.0.1:8000' + prefix + route + doc, timeout=5) as response:
            page = response.read(256 * 1024).decode()
        required = ['https://t.me/mrkoster', 'Код проверки: ПЛАТЕГА']
        if doc == 'support':
            required.append('href="https://t.me/mrkoster"')
        else:
            required.extend(['Костеров Алексей Александрович (SOO Pushok)', 'статус: ИП', 'Редакция: 2026-12-03'])
        if not all(text in page for text in required):
            raise SystemExit(1)
"""
    edge.run(['docker', 'exec', edge.CONTAINER, 'python', '-c', code], timeout=45)


def compatible(before, after):
    for name in ('image_id', 'volume', 'runtime_version', 'compose_files'):
        if after[name] != before[name]:
            raise edge.Rejected('Изменились версия, образ, том или файлы Compose')


def apply(root):
    path = edge.required_file(root / '.env', private=True)
    if path.stat().st_uid != os.geteuid():
        raise edge.Rejected('Файл .env должен принадлежать root')
    if edge.status(root)['state'] not in auto.ALLOWED_PREVIOUS:
        raise edge.Rejected('Сначала завершите текущее обновление Shop')
    before = edge.probe(root)
    if (auto.version(before['runtime_version']) < auto.version('v2.050')
            or before['compose_files'] != ['compose.mtproxy-edge.yaml', 'compose.wg-ip.yaml']):
        raise edge.Rejected('Нужен Shop v2.050 или новее с рабочим WG overlay')
    command = edge.compose(root, edge.compose_files(root))
    baseline = effective(command)
    environment = baseline['services']['shop']['environment']
    if environment.get('PUBLIC_URL', '').rstrip('/') != 'https://shop.pushok.shop':
        raise edge.Rejected('Ожидался сайт shop.pushok.shop')
    if (environment.get('LEGAL_SUPPORT_EMAIL') or '').strip():
        raise edge.Rejected('LEGAL_SUPPORT_EMAIL имеет приоритет у кнопки поддержки. Согласуйте его изменение отдельно.')
    if all(environment.get(k) == v for k, v in PUBLIC.items()):
        check_pages()
        return 'Реквизиты уже действуют. Проверены шесть страниц Shop и Mini App.'
    old = path.read_bytes()
    source = old.decode('utf-8')
    reader = inspect.getsource(fields_in_source) + '\nimport sys,json\nprint(json.dumps(fields_in_source(sys.stdin.buffer.read().decode(), sys.argv[1:])))'
    spans = json.loads(edge.run(['docker', 'exec', '-i', edge.CONTAINER, 'python', '-c', reader, *PUBLIC], input=old))
    new = replace_fields(source, spans)
    backup_dir = Path(tempfile.mkdtemp(prefix='public-settings-', dir=auto.STATE))
    backup = backup_dir / 'shop.env'
    auto.write_private(backup, old)
    print('Закрытая копия исходного .env: ' + str(backup), flush=True)
    edge.unchanged(before, edge.probe(root))
    up = command + ['up', '-d', '--no-deps', '--no-build', '--pull', 'never', '--force-recreate',
                    '--wait', '--wait-timeout', '150', 'shop']
    started = False
    try:
        auto.write_private(path, new)
        # Compare the complete resolved Compose project, including every other env variable.
        environment.update(PUBLIC)
        if effective(command) != baseline:
            raise edge.Rejected('Compose изменил другие значения или переопределил реквизиты')
        started = True
        edge.run(up, timeout=210)
        compatible(before, edge.probe(root))
        check_pages()
    except BaseException:
        if path.read_bytes() not in (old, new):
            raise edge.Rejected('Обнаружено стороннее изменение .env. Для восстановления используйте закрытую копию.') from None
        try:
            auto.write_private(path, old)
            if started:
                edge.run(up, timeout=210)
            compatible(before, edge.probe(root))
        except (OSError, ValueError):
            raise edge.Rejected('Требуется восстановление Shop. Закрытая копия исходного .env: ' + str(backup)) from None
        print('Исходные настройки восстановлены, Shop healthy.', file=sys.stderr)
        raise
    return 'Применено. Shop healthy, реквизиты, дата, контакт и код проверены на шести страницах.'


def stop(signum, frame):
    raise KeyboardInterrupt


def main():
    signal.signal(signal.SIGTERM, stop)
    auto.check_root(auto.ROOT)
    auto.guarded_state()
    with auto.process_lock(), edge.exclusive(auto.ROOT):
        print(apply(auto.ROOT))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyboardInterrupt) as exc:
        print(str(exc) if isinstance(exc, edge.Rejected) else 'Применение не завершено. Проверьте Shop и закрытую копию .env.', file=sys.stderr)
        sys.exit(1)
