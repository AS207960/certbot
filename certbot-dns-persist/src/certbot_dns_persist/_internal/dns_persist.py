"""Authenticator for ACME dns-persist-01 (draft-ietf-acme-dns-persist-04)."""
import dataclasses
import logging
import time
from typing import Any
from typing import Callable
from typing import Iterable
from typing import Optional

import dns.exception
import dns.resolver
import josepy as jose

from acme import challenges
from acme import client as acme_client
from acme import messages
from certbot import achallenges
from certbot import errors
from certbot import interfaces
from certbot import util
from certbot._internal import account
from certbot.compat import misc
from certbot.display import ops as display_ops
from certbot.display import util as display_util
from certbot.plugins import common
from certbot_dns_persist._internal.challenge import DNSPersist01

logger = logging.getLogger(__name__)

_LEGACY_CHOICES = ('auto', 'always', 'never')


@dataclasses.dataclass(frozen=True)
class Record:
    """One TXT record to publish."""
    name: str
    value: str
    issuer: str
    domain: str
    #: Whether finding this record alone in DNS is enough to skip publishing.
    sufficient: bool = True


def parse_record(value: str) -> tuple[str, dict[str, str]]:
    """Split a dns-persist-01 TXT value into its issuer and lowercased parameters.

    :raises ValueError: if the record is malformed (e.g. a parameter repeats).
    """
    issuer, *rest = [p.strip() for p in value.split(';')]
    params: dict[str, str] = {}
    for part in rest:
        if not part:
            continue
        tag, sep, val = part.partition('=')
        if not sep:
            raise ValueError(f'parameter without "=": {part!r}')
        tag = tag.strip().lower()
        if tag in params:
            raise ValueError(f'repeated parameter {tag!r}')
        params[tag] = val.strip()
    return issuer, params


def record_satisfies(found: str, wanted: str) -> bool:
    """Does the published value ``found`` validate wherever ``wanted`` would?"""
    try:
        f_issuer, f_params = parse_record(found)
        w_issuer, w_params = parse_record(wanted)
    except ValueError:
        return False
    if f_issuer != w_issuer:
        return False
    for key in ('accountdigest', 'accounturi'):
        if key in w_params and f_params.get(key) != w_params[key]:
            return False
    if w_params.get('policy', '').lower() == 'wildcard' and \
            f_params.get('policy', '').lower() != 'wildcard':
        return False
    persist_until = f_params.get('persistuntil')
    if persist_until is not None and (not persist_until.isdigit()
                                      or int(persist_until) < time.time()):
        return False
    return True


class Authenticator(common.Plugin, interfaces.Authenticator):
    """dns-persist-01 Authenticator.

    Publishes (or asks you to publish) a persistent ``_validation-persist`` TXT
    record per name and issuer. Records already in DNS are reused, so after the
    first issuance renewals need no DNS changes.
    """

    description = ('Obtain certificates using persistent DNS TXT records '
                   '(dns-persist-01). Publish once, renew without DNS changes.')

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._directory: Optional[dict[str, Any]] = None
        self._account: Optional[tuple[jose.jwk.JWK, str]] = None

    @classmethod
    def add_parser_arguments(cls, add: Callable[..., None]) -> None:  # pylint: disable=arguments-differ
        add('hook', help='Command that publishes one TXT record. It receives '
            'CERTBOT_DOMAIN, CERTBOT_VALIDATION_NAME and CERTBOT_VALIDATION. '
            'Without it, the records are displayed for you to publish.')
        add('wildcard', action='store_true', default=False,
            help='Add policy=wildcard so the record also covers subdomains.')
        add('any-domain', action='store_true', default=False,
            help='Bind the record only to the ACME account, not also to the domain.')
        add('propagation-seconds', type=int, default=600,
            help='Seconds to wait for new records to resolve before giving up.')
        add('legacy-accounturi', choices=_LEGACY_CHOICES, default='auto',
            help='Also publish the draft -02/-03 "accounturi=" record form. '
                 '"auto" does so when the ACME directory advertises accountHashPrefix.')

    def more_info(self) -> str:  # pylint: disable=missing-function-docstring
        return ('This plugin answers dns-persist-01 challenges with long-lived '
                '_validation-persist TXT records bound to your ACME account.')

    def prepare(self) -> None:  # pylint: disable=missing-function-docstring
        if self.config.noninteractive_mode and not self.conf('hook'):
            logger.debug('No --%s: missing records will be reported, not published.',
                         self.option_name('hook'))

    def get_chall_pref(self, identifier: str) -> Iterable[type[challenges.Challenge]]:  # pylint: disable=unused-argument
        return [DNSPersist01]

    def perform(self, achalls: list[achallenges.AnnotatedChallenge]
                ) -> list[challenges.ChallengeResponse]:  # pylint: disable=missing-function-docstring
        responses: list[challenges.ChallengeResponse] = []
        missing: list[Record] = []
        for achall in achalls:
            if not isinstance(achall.chall, DNSPersist01):
                raise errors.PluginError(f'Unexpected challenge {achall.chall.typ}')
            if achall.identifier.typ != messages.IDENTIFIER_FQDN:
                raise errors.PluginError(
                    f'dns-persist-01 for {achall.identifier.typ} identifiers is not supported')
            records = self.records_for(achall)
            found = next((r for r in records if r.sufficient and self._published(r)), None)
            if found is not None:
                logger.info('Reusing existing record for %s at %s', found.issuer, found.name)
            else:
                # Any one of the CA's issuer names will do; publish for the first.
                missing.extend(r for r in records if r.issuer == records[0].issuer)
            responses.append(achall.chall.response())

        if missing:
            self._publish(missing)
            self._wait_for(missing)
        return responses

    def cleanup(self, achalls: list[achallenges.AnnotatedChallenge]) -> None:  # pylint: disable=missing-function-docstring
        # The records are persistent by design: leave them for later orders.
        pass

    def records_for(self, achall: achallenges.AnnotatedChallenge) -> list[Record]:
        """All records that would validate ``achall`` (one or two per issuer)."""
        chall = achall.chall
        assert isinstance(chall, DNSPersist01)
        try:
            issuers = chall.validate_issuer_domain_names()
        except ValueError as e:
            raise errors.PluginError(str(e))
        identifier = achall.identifier.value
        wildcard = identifier.startswith('*.') or bool(self.conf('wildcard'))
        name = chall.validation_domain_name(identifier)
        domain = name[len(chall.LABEL) + 1:]
        bound = None if self.conf('any-domain') else domain
        key, uri = self._get_account()

        prefix = self._legacy_prefix()
        records = []
        for issuer in issuers:
            # A CA advertising accountHashPrefix follows draft -02/-03 and checks only
            # the accounturi= form; the -04 accountdigest= record is then just extra.
            records.append(Record(name, chall.record_value(issuer, key, uri, bound, wildcard),
                                  issuer, identifier, sufficient=prefix is None))
            if prefix is not None:
                # draft -02/-03 Section 4.1: <accountHashPrefix><hash-alg>/<digest>
                value = (f'{issuer}; accounturi={prefix}'
                         + chall.account_digest(key, uri, bound))
                if wildcard:
                    value += '; policy=wildcard'
                records.append(Record(name, value, issuer, identifier))
        return records

    def _legacy_prefix(self) -> Optional[str]:
        mode = self.conf('legacy-accounturi')
        if mode == 'never':
            return None
        try:
            prefix: Optional[str] = self._get_directory().get('meta', {}).get('accountHashPrefix')
        except (errors.Error, OSError, ValueError) as e:
            if mode == 'always':
                raise errors.PluginError(f'Could not read the ACME directory: {e}')
            logger.debug('Could not read the ACME directory: %s', e, exc_info=True)
            return None
        if prefix is None and mode == 'always':
            raise errors.PluginError('The ACME directory has no accountHashPrefix, so the '
                                     'legacy accounturi= record form cannot be built.')
        return prefix

    def _get_directory(self) -> dict[str, Any]:
        """The raw ACME directory (acme.messages.Directory drops unknown meta fields)."""
        if self._directory is None:
            net = acme_client.ClientNetwork(None, verify_ssl=not self.config.no_verify_ssl,
                                            user_agent='CertbotACMEClient')
            self._directory = net.get(self.config.server).json()
        return self._directory

    def _get_account(self) -> tuple[jose.jwk.JWK, str]:
        """Key and URL of the ACME account in use, which the record must bind.

        Certbot selects the account (and records it in ``config.account``)
        before asking authenticators to perform challenges.
        """
        if self._account is None:
            account_id = self.config.account
            if not account_id:
                raise errors.PluginError('dns-persist-01 needs to know the ACME account, '
                                         'but none has been selected.')
            acc = account.AccountFileStorage(self.config).load(account_id)
            if acc.regr.uri is None:
                raise errors.PluginError(f'ACME account {account_id} has no account URL.')
            self._account = (acc.key, acc.regr.uri)
        return self._account

    @staticmethod
    def _lookup(name: str) -> list[str]:
        try:
            answer = dns.resolver.resolve(name, 'TXT')
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except dns.exception.DNSException as e:
            logger.debug('TXT lookup for %s failed: %s', name, e)
            return []
        return [b''.join(rdata.strings).decode('utf-8', 'replace') for rdata in answer]

    def _published(self, record: Record) -> bool:
        return any(record_satisfies(found, record.value) for found in self._lookup(record.name))

    def _publish(self, records: list[Record]) -> None:
        hook = self.conf('hook')
        if hook:
            for record in records:
                env = util.env_no_snap_for_external_calls()
                env.update({
                    'CERTBOT_DOMAIN': record.domain,
                    'CERTBOT_VALIDATION_NAME': record.name,
                    'CERTBOT_VALIDATION': record.value,
                })
                returncode, err, out = misc.execute_command_status(
                    self.option_name('hook'), hook, env=env)
                display_ops.report_executed_command(
                    f"Hook '--{self.option_name('hook')}' for {record.name}",
                    returncode, out, err)
                if returncode != 0:
                    raise errors.PluginError(f'Hook failed for {record.name}')
            return

        lines = '\n'.join(f'{r.name}. IN TXT "{r.value}"' for r in records)
        if self.config.noninteractive_mode:
            raise errors.PluginError(
                'These dns-persist-01 records are missing. Publish them (they can stay '
                f'in place for later renewals), or pass --{self.option_name("hook")}:\n'
                + lines)
        display_util.notification(
            'Please publish the following persistent DNS TXT record(s). They bind '
            'this ACME account and can stay in place: later orders and renewals reuse '
            'them.\n\n' + lines + '\n\nEach name may hold other TXT records (for '
            'example for other CAs); add these alongside them.',
            wrap=False, force_interactive=True)
        display_util.notification('Press Enter once the records are published.',
                                  pause=True, force_interactive=True)

    def _wait_for(self, records: list[Record]) -> None:
        deadline = time.monotonic() + self.conf('propagation-seconds')
        pending = list(records)
        while pending:
            pending = [r for r in pending if not self._published(r)]
            if not pending:
                return
            if time.monotonic() >= deadline:
                break
            display_util.notify(f'Waiting for {len(pending)} TXT record(s) to resolve...')
            time.sleep(10)
        # A resolver may cache the old answer while the CA's does not: let the CA decide.
        logger.warning('Could not see %s in DNS yet; asking the CA to validate anyway.',
                       ', '.join(sorted({r.name for r in pending})))
