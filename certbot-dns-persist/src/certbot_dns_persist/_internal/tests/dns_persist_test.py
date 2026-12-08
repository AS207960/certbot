"""Tests for certbot_dns_persist._internal.dns_persist."""
import sys
import time
from typing import cast
import unittest
from unittest import mock

import dns.resolver
import josepy as jose
import pytest

from acme import challenges
from acme import messages
from certbot import achallenges
from certbot import errors
from certbot._internal.auth_handler import challb_to_achall
from certbot_dns_persist._internal import dns_persist
from certbot_dns_persist._internal.challenge import DNSPersist01
import certbot.tests.util as test_util

KEY = cast(jose.jwk.JWK, jose.jwk.JWK.from_json({
    'kty': 'RSA', 'e': 'AQAB',
    'n': '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6t'
         'Soc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-'
         '65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08'
         'qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8a'
         'wapJzKnqDKgw'}))
ACCOUNT = 'https://ca.example/acct/123'
DIGEST = 'sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw'
WANTED = f'authority.example; accountdigest={DIGEST}'


def _achall(name: str = 'example.com',
            issuers: tuple[str, ...] = ('authority.example', 'ca.example.net')
            ) -> achallenges.AnnotatedChallenge:
    challb = messages.ChallengeBody(
        chall=DNSPersist01(issuer_domain_names=issuers),
        uri='https://ca.example/chall/1', status=messages.STATUS_PENDING)
    ident = messages.Identifier(typ=messages.IDENTIFIER_FQDN, value=name)
    return challb_to_achall(challb, KEY, ident)


@pytest.mark.parametrize('found,wanted,ok', [
    (WANTED, WANTED, True),
    (f'authority.example;accountdigest={DIGEST};policy=WILDCARD', WANTED, True),
    (f'other.example; accountdigest={DIGEST}', WANTED, False),
    ('authority.example; accountdigest=sha-256/x', WANTED, False),
    (WANTED, WANTED + '; policy=wildcard', False),
    (WANTED + '; policy=wildcard', WANTED + '; policy=wildcard', True),
    (WANTED + '; persistUntil=1', WANTED, False),
    (WANTED + f'; persistUntil={int(time.time()) + 3600}', WANTED, True),
    (WANTED + '; accountdigest=x', WANTED, False),
    (WANTED + '; junk', WANTED, False),
])
def test_record_satisfies(found, wanted, ok):
    assert dns_persist.record_satisfies(found, wanted) is ok


class AuthenticatorTest(test_util.ConfigTestCase):
    """Tests for the dns-persist Authenticator."""

    def setUp(self):
        super().setUp()
        self.config.dns_persist_hook = None
        self.config.dns_persist_wildcard = False
        self.config.dns_persist_any_domain = False
        self.config.dns_persist_propagation_seconds = 0
        self.config.dns_persist_legacy_accounturi = 'never'
        self.config.noninteractive_mode = False
        self.auth = dns_persist.Authenticator(self.config, 'dns-persist')
        self.txt: dict[str, list[str]] = {}
        patcher = mock.patch.object(dns_persist.Authenticator, '_lookup',
                                    side_effect=lambda name: self.txt.get(name, []))
        patcher.start()
        self.addCleanup(patcher.stop)
        account_patcher = mock.patch.object(dns_persist.Authenticator, '_get_account',
                                            return_value=(KEY, ACCOUNT))
        account_patcher.start()
        self.addCleanup(account_patcher.stop)

    def test_get_chall_pref(self):
        assert self.auth.get_chall_pref('example.com') == [DNSPersist01]

    def test_records(self):
        records = self.auth.records_for(_achall())
        assert [r.value for r in records] == [
            WANTED, f'ca.example.net; accountdigest={DIGEST}']
        assert {r.name for r in records} == {'_validation-persist.example.com'}

    def test_records_wildcard_and_any_domain(self):
        self.config.dns_persist_any_domain = True
        record = self.auth.records_for(_achall('*.example.com'))[0]
        assert record.name == '_validation-persist.example.com'
        assert record.value == ('authority.example; accountdigest=sha-256/'
                                'NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug; policy=wildcard')

    def test_records_legacy(self):
        self.config.dns_persist_legacy_accounturi = 'auto'
        directory = {'meta': {'accountHashPrefix': 'https://ca.example/account-hash/'}}
        with mock.patch.object(self.auth, '_get_directory', return_value=directory):
            records = self.auth.records_for(_achall(issuers=('authority.example',)))
        assert [r.value for r in records] == [
            WANTED, 'authority.example; accounturi=https://ca.example/account-hash/'
                    'sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw']
        assert [r.sufficient for r in records] == [False, True]

    def test_perform_legacy_ignores_accountdigest_record(self):
        # Against a -02/-03 CA, an existing accountdigest= record is not enough.
        self.config.dns_persist_legacy_accounturi = 'auto'
        self.txt['_validation-persist.example.com'] = [WANTED]
        directory = {'meta': {'accountHashPrefix': 'https://ca.example/account-hash/'}}
        with mock.patch.object(self.auth, '_get_directory', return_value=directory), \
                mock.patch('certbot_dns_persist._internal.dns_persist.display_util') as display:
            self.auth.perform([_achall(issuers=('authority.example',))])
        shown = display.notification.call_args_list[0][0][0]
        assert 'accounturi=https://ca.example/account-hash/sha-256/' in shown

    def test_records_legacy_unavailable(self):
        directory: dict[str, dict[str, str]] = {'meta': {}}
        for mode, raises in (('auto', False), ('always', True)):
            self.config.dns_persist_legacy_accounturi = mode
            with mock.patch.object(self.auth, '_get_directory', return_value=directory):
                if raises:
                    with pytest.raises(errors.PluginError):
                        self.auth.records_for(_achall())
                else:
                    assert len(self.auth.records_for(_achall())) == 2
        self.config.dns_persist_legacy_accounturi = 'auto'
        with mock.patch.object(self.auth, '_get_directory', side_effect=OSError):
            assert len(self.auth.records_for(_achall())) == 2

    def test_bad_issuers(self):
        with pytest.raises(errors.PluginError):
            self.auth.records_for(_achall(issuers=()))

    def test_perform_reuses_existing_record(self):
        self.txt['_validation-persist.example.com'] = [f'ca.example.net; accountdigest={DIGEST}']
        with mock.patch('certbot_dns_persist._internal.dns_persist.display_util') as display:
            responses = self.auth.perform([_achall()])
        assert [r.to_partial_json() for r in responses] == [{}]
        display.notification.assert_not_called()

    def test_perform_manual(self):
        with mock.patch('certbot_dns_persist._internal.dns_persist.display_util') as display:
            def publish(*unused_args, **kwargs):
                if kwargs.get('pause'):
                    self.txt['_validation-persist.example.com'] = [WANTED]
            display.notification.side_effect = publish
            self.auth.perform([_achall()])
        shown = display.notification.call_args_list[0][0][0]
        assert f'_validation-persist.example.com. IN TXT "{WANTED}"' in shown
        assert 'ca.example.net' not in shown

    def test_perform_noninteractive_missing(self):
        self.config.noninteractive_mode = True
        self.auth.prepare()
        with pytest.raises(errors.PluginError, match='_validation-persist.example.com'):
            self.auth.perform([_achall()])

    def test_perform_hook(self):
        self.config.dns_persist_hook = 'publish'
        with mock.patch('certbot_dns_persist._internal.dns_persist.misc.'
                        'execute_command_status', return_value=(0, '', '')) as execute, \
                mock.patch('certbot_dns_persist._internal.dns_persist.time.sleep'):
            self.auth.perform([_achall()])
        env = execute.call_args[1]['env']
        assert env['CERTBOT_VALIDATION_NAME'] == '_validation-persist.example.com'
        assert env['CERTBOT_VALIDATION'] == WANTED
        assert env['CERTBOT_DOMAIN'] == 'example.com'

    def test_perform_hook_fails(self):
        self.config.dns_persist_hook = 'publish'
        with mock.patch('certbot_dns_persist._internal.dns_persist.misc.'
                        'execute_command_status', return_value=(1, 'err', '')):
            with pytest.raises(errors.PluginError):
                self.auth.perform([_achall()])

    def test_perform_rejects_other_challenges(self):
        with pytest.raises(errors.PluginError):
            self.auth.perform([mock.MagicMock(chall=challenges.DNS01(token=b'x' * 16))])

    def test_wait_for_polls(self):
        self.config.dns_persist_propagation_seconds = 60
        record = self.auth.records_for(_achall())[0]
        calls = []

        def sleep(_):
            calls.append(1)
            self.txt[record.name] = [record.value]
        with mock.patch('certbot_dns_persist._internal.dns_persist.time.sleep',
                        side_effect=sleep), \
                mock.patch('certbot_dns_persist._internal.dns_persist.display_util'):
            self.auth._wait_for([record])  # pylint: disable=protected-access
        assert calls == [1]

    def test_cleanup_and_more_info(self):
        self.auth.cleanup([_achall()])
        assert 'dns-persist-01' in self.auth.more_info()


class GetAccountTest(test_util.ConfigTestCase):
    """Tests for looking up the ACME account the record binds."""

    def setUp(self):
        super().setUp()
        self.auth = dns_persist.Authenticator(self.config, 'dns-persist')

    def test_loads_selected_account(self):
        self.config.account = 'acct-id'
        acc = mock.MagicMock(key=KEY)
        acc.regr.uri = ACCOUNT
        with mock.patch('certbot_dns_persist._internal.dns_persist.account.'
                        'AccountFileStorage') as storage:
            storage.return_value.load.return_value = acc
            assert self.auth._get_account() == (KEY, ACCOUNT)  # pylint: disable=protected-access
            assert self.auth._get_account() == (KEY, ACCOUNT)  # pylint: disable=protected-access
        storage.return_value.load.assert_called_once_with('acct-id')

    def test_no_account(self):
        self.config.account = None
        with pytest.raises(errors.PluginError):
            self.auth._get_account()  # pylint: disable=protected-access

    def test_account_without_uri(self):
        self.config.account = 'acct-id'
        acc = mock.MagicMock(key=KEY)
        acc.regr.uri = None
        with mock.patch('certbot_dns_persist._internal.dns_persist.account.'
                        'AccountFileStorage') as storage:
            storage.return_value.load.return_value = acc
            with pytest.raises(errors.PluginError):
                self.auth._get_account()  # pylint: disable=protected-access

    def test_get_directory(self):
        with mock.patch('certbot_dns_persist._internal.dns_persist.acme_client.'
                        'ClientNetwork') as net:
            net.return_value.get.return_value.json.return_value = {'meta': {}}
            assert self.auth._get_directory() == {'meta': {}}  # pylint: disable=protected-access
            self.auth._get_directory()  # pylint: disable=protected-access
        net.return_value.get.assert_called_once_with(self.config.server)


class DNSPersist01Test(unittest.TestCase):
    """Tests for the challenge type."""

    def setUp(self):
        self.jmsg = {'type': 'dns-persist-01',
                     'issuerDomainNames': ['authority.example', 'ca.example.net']}
        self.msg = DNSPersist01.from_json(self.jmsg)

    def test_registered(self):
        assert isinstance(challenges.Challenge.from_json(self.jmsg), DNSPersist01)
        assert isinstance(messages.ChallengeBody.from_json(
            {**self.jmsg, 'url': 'u', 'status': 'pending'}).chall, DNSPersist01)
        assert list(self.msg.issuer_domain_names) == ['authority.example', 'ca.example.net']

    def test_validate_issuer_domain_names(self):
        assert self.msg.validate_issuer_domain_names() == ['authority.example', 'ca.example.net']
        with pytest.raises(ValueError):
            DNSPersist01.from_json({'type': 'dns-persist-01'}).validate_issuer_domain_names()
        with pytest.raises(ValueError):
            DNSPersist01(issuer_domain_names=('a',) * 11).validate_issuer_domain_names()

    def test_validation_domain_name(self):
        assert self.msg.validation_domain_name('*.Example.COM.') == \
            '_validation-persist.example.com'

    def test_account_digest_draft_vectors(self):
        # draft-ietf-acme-dns-persist-04 Section 13.2, using the RFC 7638 key
        assert DNSPersist01.account_digest(KEY, ACCOUNT, 'example.com') == DIGEST
        assert DNSPersist01.account_digest(KEY, ACCOUNT, None) == \
            'sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug'
        with pytest.raises(ValueError):
            DNSPersist01.account_digest(KEY, ACCOUNT, 'a' * 256)

    def test_record_value(self):
        assert DNSPersist01.record_value('authority.example', KEY, ACCOUNT, 'example.com',
                                         wildcard=True, persist_until=1924992000) == \
            f'authority.example; accountdigest={DIGEST}; policy=wildcard; persistUntil=1924992000'

    def test_response(self):
        assert self.msg.response().to_partial_json() == {}
        assert self.msg.response('example.com').to_partial_json() == \
            {'ancestorDomain': 'example.com'}


def test_lookup():
    rdata = mock.MagicMock(strings=[b'authority.example; ', b'accountdigest=x'])
    with mock.patch('dns.resolver.resolve', return_value=[rdata]):
        assert dns_persist.Authenticator._lookup('n') == [  # pylint: disable=protected-access
            'authority.example; accountdigest=x']
    for exc in (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        with mock.patch('dns.resolver.resolve', side_effect=exc):
            assert dns_persist.Authenticator._lookup('n') == []  # pylint: disable=protected-access


if __name__ == '__main__':
    sys.exit(pytest.main(sys.argv[1:] + [__file__]))  # pragma: no cover
