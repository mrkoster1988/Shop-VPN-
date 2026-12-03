"""Legal text requires explicit particulars; no invented seller or publication."""
from datetime import date

import pytest

from app import legal_documents


@pytest.fixture(autouse=True)
def isolated_legal_environment(monkeypatch):
    for name in (*legal_documents._REQUIRED, *legal_documents._OPTIONAL, 'LEGAL_TAX_ID',
                 'LEGAL_SUPPORT_EMAIL', 'LEGAL_SUPPORT_TELEGRAM',
                 'VPN_MINIAPP_BOT_USERNAME', 'BOT_USERNAME'):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(legal_documents.c, 'PUBLIC_URL', 'https://vpn.test/shop')
    # A config default is deliberately not an explicit legal support contact.
    monkeypatch.setattr(legal_documents.c, 'BOT_USERNAME', 'default_account')


@pytest.fixture
def particulars(monkeypatch):
    values = {
        'LEGAL_ENTITY_NAME': 'Тестовый оператор',
        'LEGAL_ENTITY_STATUS': 'ИП',
        'LEGAL_TAX_ID': '123456789012',
        'LEGAL_COUNTRY': 'Россия',
        'LEGAL_ADDRESS': 'Адрес из тестовой фикстуры, 12',
        'LEGAL_SUPPORT_EMAIL': 'support@operator.test',
        'LEGAL_DOCUMENT_DATE': '2026-12-03',
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    return values


def assert_unready(result, field):
    assert result['ready'] is False
    assert field in result['missing']
    assert all(result[key] is None for key in ('terms', 'privacy', 'support',
                                              'support_url', 'revision'))


def test_missing_identity_never_generates_documents_or_uses_bot_default():
    result = legal_documents.build('Уже опубликованный текст владельца', 'Помощь владельца')
    assert_unready(result, 'LEGAL_ENTITY_NAME')
    assert set(legal_documents._REQUIRED) <= set(result['missing'])
    assert 'LEGAL_SUPPORT_EMAIL or LEGAL_SUPPORT_TELEGRAM' in result['missing']
    assert len(result['missing']) == len(set(result['missing']))
    assert 'default_account' not in str(result)


def test_explicit_particulars_produce_complete_vpn_documents(particulars):
    result = legal_documents.build()
    assert result['ready'] and result['missing'] == []
    assert result['revision'] == '2026-12-03'
    assert result['support_url'] == 'mailto:support@operator.test'
    for key in ('terms', 'privacy'):
        for field in ('LEGAL_ENTITY_NAME', 'LEGAL_ENTITY_STATUS', 'LEGAL_ADDRESS',
                      'LEGAL_SUPPORT_EMAIL', 'LEGAL_DOCUMENT_DATE'):
            assert particulars[field] in result[key]
        assert 'https://vpn.test/shop' in result[key]
        assert 'default_account' not in result[key]
        assert 'Костеров' not in result[key]
    assert len(result['terms']) <= 5000
    assert 'обучающие программы' not in result['terms']
    assert 'Shop' in result['terms'] and 'Pushok Flow' in result['terms']
    assert 'Автоматических повторных платных списаний нет' in result['terms']
    assert 'серверного подтверждения платежа' in result['terms']
    assert 'https://vpn.test/shop/legal/privacy' in result['terms']
    assert '24 часов' not in result['terms']
    assert 'возврат денежных средств после предоставления доступа не осуществляется' not in result['terms']
    assert 'Platega' in result['privacy'] and 'ЮKassa' in result['privacy']
    assert 'не почтовым ящиком' in result['privacy']
    assert 'даже если в аккаунте указан другой email' in result['privacy']
    assert 'проверки, а не сам номер' in result['privacy']
    assert 'счетчики переданного трафика' in result['privacy']
    assert 'публичном рейтинге включается пользователем отдельно' in result['privacy']


@pytest.mark.parametrize('country', ['RU', ' ru ', 'Россия', 'РФ', 'Российская Федерация', 'Russia'])
def test_russian_operator_does_not_require_a_public_tax_id(particulars, monkeypatch, country):
    monkeypatch.setenv('LEGAL_COUNTRY', country)
    monkeypatch.delenv('LEGAL_TAX_ID')
    result = legal_documents.build()
    assert result['ready'] and result['missing'] == []
    assert 'ИНН:' not in result['terms']


@pytest.mark.parametrize('tax', ['123456789012', 'PRIVATE-TAX-ID', 'never\npublish\u202e'])
def test_configured_tax_id_is_never_validated_or_published(particulars, monkeypatch, tax):
    monkeypatch.delenv('LEGAL_TAX_ID')
    without_tax = legal_documents.build()
    monkeypatch.setenv('LEGAL_TAX_ID', tax)
    result = legal_documents.build()
    assert result['ready'] and result == without_tax
    for text in (result['terms'], result['privacy'], result['support'], result['support_url']):
        assert tax not in text
        assert 'ИНН:' not in text
        assert 'Налоговый идентификатор:' not in text


def test_country_address_and_registration_are_not_required_or_invented(particulars, monkeypatch):
    for name in legal_documents._OPTIONAL:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv('LEGAL_TAX_ID')
    result = legal_documents.build()
    assert result['ready'] and result['missing'] == []
    for document in ('terms', 'privacy'):
        assert particulars['LEGAL_ENTITY_NAME'] in result[document]
        assert 'Страна:' not in result[document]
        assert 'Адрес:' not in result[document]
        assert 'Регистрационный номер:' not in result[document]


def test_optional_public_particulars_only_appear_when_explicit(particulars, monkeypatch):
    monkeypatch.setenv('LEGAL_COUNTRY', 'GE')
    monkeypatch.setenv('LEGAL_REGISTRATION_ID', 'REG-456')
    result = legal_documents.build()
    assert result['ready']
    assert 'Страна: GE.' in result['terms']
    assert particulars['LEGAL_ADDRESS'] in result['privacy']
    assert 'Регистрационный номер: REG-456.' in result['privacy']


@pytest.mark.parametrize('contact', ['@support_fixture', 'support_fixture',
                                   'https://t.me/support_fixture', 'https://t.me/support_fixture/'])
def test_direct_telegram_contact_is_canonical(particulars, monkeypatch, contact):
    monkeypatch.delenv('LEGAL_SUPPORT_EMAIL')
    monkeypatch.setenv('LEGAL_SUPPORT_TELEGRAM', contact)
    result = legal_documents.build()
    assert result['ready']
    assert result['support_url'] == 'https://t.me/support_fixture'
    assert result['support_url'] in result['support']


@pytest.mark.parametrize('contact', [
    'https://evil.test/support_fixture', 'http://t.me/support_fixture',
    'https://t.me@evil.test/support_fixture', 'https://t.me/support_fixture?start=promo',
    'https://t.me/support_fixture#fragment', 'https://t.me/share',
    'https://t.me/joinchat', 'https://t.me/+invite', 'https://t.me/support_fixture/123',
    'https://t.me/support_fixture\nInjected', '@@support_fixture', 'javascript:alert(1)',
])
def test_telegram_contact_rejects_non_contact_links(particulars, monkeypatch, contact):
    monkeypatch.delenv('LEGAL_SUPPORT_EMAIL')
    monkeypatch.setenv('LEGAL_SUPPORT_TELEGRAM', contact)
    assert_unready(legal_documents.build(), 'LEGAL_SUPPORT_TELEGRAM')


@pytest.mark.parametrize('email', [
    'missing-domain', 'person@localhost', 'person@@operator.test', '.person@operator.test',
    'person..name@operator.test', 'person@-operator.test', 'person@operator..test',
    'mailto:person@operator.test', 'person@operator.test?subject=private',
    'person@operator.test\r\nBcc: other@operator.test',
])
def test_email_contact_rejects_invalid_addresses(particulars, monkeypatch, email):
    monkeypatch.setenv('LEGAL_SUPPORT_EMAIL', email)
    assert_unready(legal_documents.build(), 'LEGAL_SUPPORT_EMAIL')


def test_email_link_quotes_local_part_and_preserves_a_valid_alternate_contact(particulars, monkeypatch):
    monkeypatch.setenv('LEGAL_SUPPORT_EMAIL', 'Help#billing@OPERATOR.TEST')
    monkeypatch.setenv('LEGAL_SUPPORT_TELEGRAM', '@support_fixture')
    result = legal_documents.build()
    assert result['ready']
    assert result['support_url'] == 'mailto:Help%23billing@operator.test'
    assert 'https://t.me/support_fixture' in result['support']


def test_invalid_optional_contact_is_not_silently_discarded(particulars, monkeypatch):
    monkeypatch.setenv('LEGAL_SUPPORT_TELEGRAM', 'https://t.me/share')
    assert_unready(legal_documents.build(), 'LEGAL_SUPPORT_TELEGRAM')


@pytest.mark.parametrize('revision', ['2026-02-29', '2026-13-03', '20261203', '03.12.2026',
                                    '2026-1-3', '2026-12-03T00:00:00', ''])
def test_revision_requires_an_explicit_iso_calendar_date(particulars, monkeypatch, revision):
    monkeypatch.setenv('LEGAL_DOCUMENT_DATE', revision)
    assert_unready(legal_documents.build(), 'LEGAL_DOCUMENT_DATE')


def test_revision_does_not_depend_on_the_current_clock(particulars, monkeypatch):
    class NoClock(date):
        @classmethod
        def today(cls):
            raise AssertionError('Document revisions must be explicit')

    monkeypatch.setattr(legal_documents, 'date', NoClock)
    monkeypatch.setenv('LEGAL_DOCUMENT_DATE', '2001-02-03')
    first = legal_documents.build()
    assert first['ready'] and first['revision'] == '2001-02-03'
    assert legal_documents.build() == first


def test_only_explicit_bot_username_is_added(particulars, monkeypatch):
    assert 'https://t.me/' not in legal_documents.build()['terms']
    monkeypatch.setenv('BOT_USERNAME', '@shop_fixture')
    assert 'https://t.me/shop_fixture' in legal_documents.build()['terms']
    monkeypatch.setenv('VPN_MINIAPP_BOT_USERNAME', 'vpn_fixture')
    result = legal_documents.build()
    assert 'https://t.me/vpn_fixture' in result['terms']
    assert 'https://t.me/shop_fixture' not in result['terms']


def test_invalid_configured_bot_username_fails_closed(particulars, monkeypatch):
    monkeypatch.setenv('VPN_MINIAPP_BOT_USERNAME', 'https://evil.test')
    assert_unready(legal_documents.build(), 'VPN_MINIAPP_BOT_USERNAME')


def test_owner_text_is_preserved_in_full_as_plain_text(particulars):
    summary = 'Условие владельца: <дословный текст>.\nВторая строка.'
    support = 'Ответы: часы, указанные владельцем.'
    result = legal_documents.build(summary, support)
    assert result['ready']
    assert result['terms'].endswith(summary)
    assert result['support'].endswith(support)
    assert '&lt;' not in result['terms']  # Escaping belongs to the HTML renderer.
    assert 'Дополнительные условия' not in legal_documents.build()['terms']


def test_long_owner_terms_fail_closed_instead_of_truncating(particulars):
    assert_unready(legal_documents.build('Условие. ' * 500), 'terms_summary')


@pytest.mark.parametrize('field,value', [
    ('LEGAL_ENTITY_NAME', 'Имя\nДругая строка'),
    ('LEGAL_ENTITY_STATUS', 'ИП\u202e'),
    ('LEGAL_ADDRESS', 'а' * 501),
    ('LEGAL_REGISTRATION_ID', 'REG\x1fID'),
])
def test_invalid_particulars_never_produce_a_partial_document(particulars, monkeypatch, field, value):
    monkeypatch.setenv(field, value)
    assert_unready(legal_documents.build(), field)
