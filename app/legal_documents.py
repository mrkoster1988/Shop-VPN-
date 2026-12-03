"""Owner-supplied legal particulars and plain-text VPN service documents.

This module does not publish documents, read customer records, or contact any
service. ``ready`` means that the required particulars passed local validation;
it is not identity verification or a legal/bank approval. Renderers must escape
the returned plain text. The revision is supplied by the owner, never the clock.
"""
import os
import re
import unicodedata
from datetime import date
from urllib.parse import quote, urlsplit

from . import config as c


MAX_TERMS_LENGTH = 5000
_REQUIRED = {
    'LEGAL_ENTITY_NAME': 240,
    'LEGAL_ENTITY_STATUS': 100,
    'LEGAL_DOCUMENT_DATE': 10,
}
_OPTIONAL = {
    'LEGAL_COUNTRY': 80,
    'LEGAL_ADDRESS': 500,
    'LEGAL_REGISTRATION_ID': 64,
}
_USERNAME = re.compile(r'[A-Za-z][A-Za-z0-9_]{4,31}\Z', re.ASCII)
_TELEGRAM_ROUTES = {
    'addemoji', 'addlist', 'addstickers', 'addtheme', 'boost', 'confirmphone',
    'giftcode', 'invoice', 'joinchat', 'login', 'oauth', 'proxy', 'setlanguage',
    'share', 'socks',
}
_CONTACT_CHOICE = 'LEGAL_SUPPORT_EMAIL or LEGAL_SUPPORT_TELEGRAM'


def _plain(value, *, multiline=False):
    return all(not unicodedata.category(ch).startswith('C')
               and unicodedata.category(ch) not in ('Zl', 'Zp')
               or multiline and ch in '\n\t' for ch in value)


def _field(name, limit):
    raw = os.getenv(name, '')
    value = raw.strip()
    return value, len(value) <= limit and _plain(raw)


def _email(value):
    if not value or len(value) > 254 or value.count('@') != 1:
        return None
    local, domain = value.rsplit('@', 1)
    if (len(local) > 64 or not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+", local)
            or local.startswith('.') or local.endswith('.') or '..' in local):
        return None
    labels = domain.split('.')
    if len(labels) < 2 or any(not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',
                                            label) for label in labels):
        return None
    return local + '@' + domain.lower()


def _telegram(value):
    if not value:
        return None
    if '://' in value:
        try:
            parsed = urlsplit(value)
            if (parsed.scheme != 'https' or parsed.netloc.lower() != 't.me'
                    or parsed.query or parsed.fragment):
                return None
            username = parsed.path.removeprefix('/').removesuffix('/')
        except ValueError:
            return None
    else:
        username = value.removeprefix('@')
    if not _USERNAME.fullmatch(username) or username.lower() in _TELEGRAM_ROUTES:
        return None
    return 'https://t.me/' + username


def _unready(missing):
    return {'ready': False, 'missing': list(dict.fromkeys(missing)),
            'terms': None, 'privacy': None, 'support': None,
            'support_url': None, 'revision': None}


def _owner_text(value):
    if not isinstance(value, str):
        return None
    value = value.replace('\r\n', '\n').strip()
    return value if _plain(value, multiline=True) else None


def build(terms_summary='', support_text=''):
    """Build a complete set, or return missing/invalid field names and no text.

    Optional owner text is retained in full, never silently truncated. A terms
    document exceeding the store's 5000-character limit fails closed with
    ``terms_summary`` in ``missing``, so the caller can keep its published text.
    No fallback identity, support account, date, or legal identifier is used.
    """
    missing, values = [], {}
    for name, limit in _REQUIRED.items():
        value, valid = _field(name, limit)
        values[name] = value
        if not value or not valid:
            missing.append(name)
    for name, limit in _OPTIONAL.items():
        value, valid = _field(name, limit)
        values[name] = value
        if not valid:
            missing.append(name)
    # The owner explicitly excludes their tax ID from public documents.
    # Do not read, validate, or render LEGAL_TAX_ID, even if it is configured.
    revision = values['LEGAL_DOCUMENT_DATE']
    try:
        if not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', revision):
            raise ValueError()
        date.fromisoformat(revision)
    except ValueError:
        missing.append('LEGAL_DOCUMENT_DATE')

    email_raw, valid_email = _field('LEGAL_SUPPORT_EMAIL', 254)
    telegram_raw, valid_telegram = _field('LEGAL_SUPPORT_TELEGRAM', 128)
    email = _email(email_raw) if valid_email else None
    telegram = _telegram(telegram_raw) if valid_telegram else None
    if email_raw and not email or not valid_email:
        missing.append('LEGAL_SUPPORT_EMAIL')
    if telegram_raw and not telegram or not valid_telegram:
        missing.append('LEGAL_SUPPORT_TELEGRAM')
    if not email and not telegram:
        missing.append(_CONTACT_CHOICE)

    # Config validates PUBLIC_URL at startup; also fail closed if a caller has
    # replaced it with a malformed URL. Preserve its configured mount path.
    site = c.PUBLIC_URL.rstrip('/')
    try:
        parsed = urlsplit(site)
        if (parsed.scheme not in ('http', 'https') or not parsed.netloc
                or parsed.username or parsed.password or parsed.query or parsed.fragment
                or not _plain(site) or any(ch.isspace() for ch in site)):
            raise ValueError()
    except ValueError:
        missing.append('PUBLIC_URL')

    bot = None
    for name in ('VPN_MINIAPP_BOT_USERNAME', 'BOT_USERNAME'):
        raw, valid = _field(name, 33)
        if raw:
            username = raw.removeprefix('@')
            if not valid or not _USERNAME.fullmatch(username):
                missing.append(name)
            else:
                bot = 'https://t.me/' + username
            break

    summary, extra_support = _owner_text(terms_summary), _owner_text(support_text)
    if summary is None or len(summary) > MAX_TERMS_LENGTH:
        missing.append('terms_summary')
    if extra_support is None or len(extra_support) > 1000:
        missing.append('support_text')
    if missing:
        return _unready(missing)

    identity = f"{values['LEGAL_ENTITY_NAME']}; статус: {values['LEGAL_ENTITY_STATUS']}."
    location = ' '.join(text for text in (
        f"Страна: {values['LEGAL_COUNTRY']}." if values['LEGAL_COUNTRY'] else '',
        f"Адрес: {values['LEGAL_ADDRESS']}." if values['LEGAL_ADDRESS'] else '',
    ) if text)
    if location:
        identity += '\n' + location
    registration = values['LEGAL_REGISTRATION_ID']
    if registration:
        identity += '\nРегистрационный номер: ' + registration + '.'
    contacts = '; '.join(item for item in (email, telegram) if item)
    support_url = 'mailto:' + quote(email, safe='@.-_+') if email else telegram
    locations = f'Сайт: {site}.' + (f' Бот: {bot}.' if bot else '')

    terms = f'''Пользовательское соглашение Pushok VPN
Редакция: {revision}

1. Исполнитель и сервис
{identity}
{locations}
Контакт для поддержки и обращений: {contacts}.
Условия относятся к покупке и использованию VPN-доступа. До подтверждения заказа ознакомьтесь с ними и параметрами тарифа. Подтверждение заказа означает принятие условий покупки.

2. Предмет и срок доступа
Услуга предоставляет возможность VPN-подключения на оплаченный срок. Срок, цена, валюта, протокол, число дополнительных профилей и ограничения выбранного тарифа показываются при оформлении заказа. Настройки подключения предоставляются в аккаунте после активации.
Магазин Shop, Mini App и Pushok Flow используют общий учет оплаченного доступа для связанного аккаунта. Состояние оплаты и срок подписки определяет сервер магазина; приложение отображает эти сведения.

3. Оплата и продление
Доступные способы и итоговая сумма указываются до оплаты. В Telegram покупка цифровой подписки производится за Stars; способы оплаты самостоятельного веб-магазина показываются в его форме заказа.
Платная подписка активируется или продлевается после серверного подтверждения платежа и выдачи доступа. Возврат на сайт после оплаты сам по себе не подтверждает зачисление. При продлении действующей подписки оплаченные дни добавляются к оставшемуся сроку; при истекшем доступе срок рассчитывается с начала обработки продления. Актуальная дата окончания показана в аккаунте.
Автоматических повторных платных списаний нет: для следующего платного периода пользователь оформляет новый заказ. Бесплатные и бонусные периоды предоставляются по условиям соответствующего предложения.

4. Использование
Пользователь соблюдает применимое законодательство и ограничения тарифа, не использует сервис для противоправных действий и не передает посторонним учетные данные и персональные ссылки доступа. При сбое подключения следует обратиться в поддержку. Доступ может быть ограничен после окончания срока или при нарушении условий; спорные случаи рассматриваются через поддержку с сохранением обязательных прав пользователя.

5. Поддержка и возвраты
По вопросам оплаты, непредоставленного или ненадлежащего доступа и возврата обращайтесь: {contacts}. Укажите номер заказа, дату и сумму платежа, а также суть обращения.
Обращения рассматриваются по обстоятельствам заказа и применимому законодательству. Сам факт предоставления доступа не означает безусловного отказа в возврате. При прекращении услуги учитываются оказанная услуга и расходы лишь в той мере, в которой это допускает применимое право. Эти условия не сокращают обязательные сроки обращений и не ограничивают законные способы защиты прав пользователя.

6. Данные и изменения условий
Политика обработки данных: {site}/legal/privacy. Поддержка: {site}/legal/support.
Новая редакция публикуется с датой действия. Изменение опубликованного текста само по себе не меняет оплаченные параметры ранее оформленного заказа.
'''.strip()
    if summary:
        terms += '\n\nДополнительные условия, предоставленные владельцем\n' + summary
    if len(terms) > MAX_TERMS_LENGTH:
        return _unready(['terms_summary'])

    privacy = f'''Политика конфиденциальности Pushok VPN
Редакция: {revision}

1. Оператор и область действия
{identity}
{locations}
Контакт по вопросам данных: {contacts}.
Политика описывает работу с данными аккаунта VPN в магазине Shop, Mini App и Pushok Flow, включая связанные заказы и доступы.

2. Данные и цели обработки
Для входа и связи используются идентификатор аккаунта, Telegram ID, имя, username, аватар и выбранное имя профиля, если эти данные доступны; при веб-регистрации, оформлении платежа или чека — предоставленный email и данные авторизации.
Для исполнения заказов учитываются тариф, сумма, валюта, способ и состояние платежа, идентификаторы заказа и платежа, даты, срок и состояние подписки. Для подключения и диагностики обрабатываются сведения об устройствах, параметры доступа, данные активности соединения и счетчики переданного трафика, когда они доступны от VPN-узлов.
Для работы интерфейса и защиты доступа используются cookie сеанса и технические данные запросов, включая сетевой адрес и сведения о клиенте. Для поддержки обрабатываются содержание обращений и сведения, которые пользователь сообщает в них. Учитываются приглашения, бонусы, настройки профиля и отметки прочтения уведомлений. Эти данные нужны для работы аккаунта, предоставления услуги, проверки платежей, поддержки и предотвращения злоупотреблений.

3. Добровольные функции
При запросе проверки контакта пользователь передает свой контакт через Telegram. Номер проверяется для подтверждения принадлежности контакта; в профиле сохраняются результат и время проверки, а не сам номер. Переданное сообщение обрабатывается также Telegram.
Участие в публичном рейтинге включается пользователем отдельно и может быть отключено в профиле. Участникам показываются имя, аватар, место, число приглашений и отметка проверки контакта. Эта отметка не является верификацией аккаунта самим Telegram.

4. Получатели данных
Telegram участвует во входе, получении данных профиля и доставке сообщений бота. Для предоставления VPN-доступа соответствующим VPN-узлам передаются необходимые технические параметры аккаунта и подключения.
При оплате через Platega передаются сведения о заказе, сумме, валюте и услуге, внутренний идентификатор аккаунта и идентификатор покупателя в формате email. Для связанного Telegram-аккаунта это его подтвержденный числовой Telegram ID с суффиксом @telegram.org, даже если в аккаунте указан другой email; такой адрес служит идентификатором, а не почтовым ящиком для переписки. Для остальных аккаунтов используется email аккаунта или указанный при оформлении платежа. Ранее созданные платежные ссылки могут содержать только сведения о заказе. При другом способе оплаты платежный сервис получает данные, необходимые для выбранного способа и чека; в частности, при оформлении чека через ЮKassa передается email. Для Stars платеж обрабатывает Telegram.
Платежные реквизиты вводятся у соответствующего платежного сервиса. Его собственная обработка данных регулируется также его документами. Сведения доступны уполномоченным сотрудникам в пределах задач обслуживания; раскрытие уполномоченным органам осуществляется при наличии применимого законного основания.

5. Хранение и защита
Продолжительность хранения определяется целями обработки: работой аккаунта и доступа, исполнением заказов, рассмотрением обращений и споров, обязательным учетом. После прекращения оснований данные подлежат удалению или обезличиванию; записи, необходимые по закону или для незавершенных обязательств, сохраняются на соответствующем основании. Срок действия сеансов ограничен.
Для защиты доступа применяются проверка входа и разграничение полномочий. Пользователю следует сохранять конфиденциальность паролей, ключей и персональных ссылок подключения.

6. Запросы пользователя
Запросить сведения об обработке, уточнение данных, удаление, ограничение обработки или отзыв согласия на добровольные функции можно по контакту: {contacts}. Для защиты аккаунта может потребоваться подтверждение принадлежности данных. Запрос рассматривается с учетом применимых прав, сроков и оснований продолжения хранения. Удаление данных, необходимых для доступа, может сделать дальнейшее предоставление услуги невозможным.
Актуальная редакция политики: {site}/legal/privacy.
'''.strip()

    support = (f'Поддержка Pushok VPN\n{contacts}\n\n'
               'Помогаем с подключением, доступом, платежами и возвратами. '
               'Укажите номер заказа, дату и сумму платежа, если обращение связано с оплатой, '
               'и опишите вопрос. Не отправляйте пароли, ключи и персональные ссылки подключения. '
               'Запросы по персональным данным принимаются по тому же контакту.')
    if extra_support:
        support += '\n\n' + extra_support
    return {'ready': True, 'missing': [], 'terms': terms, 'privacy': privacy,
            'support': support, 'support_url': support_url, 'revision': revision}
