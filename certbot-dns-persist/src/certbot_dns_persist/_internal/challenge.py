"""The dns-persist-01 ACME challenge (draft-ietf-acme-dns-persist-04).

Registered with `acme.challenges.Challenge` when this module is imported, so
authorizations parsed afterwards yield `DNSPersist01` objects.
"""
import hashlib
from typing import Optional

from cryptography.hazmat.primitives import hashes
import josepy as jose

from acme import challenges


class DNSPersist01Response(challenges.ChallengeResponse):
    """dns-persist-01 challenge response.

    :ivar str ancestor_domain: When validating at a proper ancestor ``R`` of the
        identifier (via a ``policy=wildcard`` record), the ancestor's name.
    """
    typ = "dns-persist-01"
    ancestor_domain: Optional[str] = jose.json_util.field('ancestorDomain', omitempty=True)


@challenges.Challenge.register
class DNSPersist01(challenges.Challenge):
    """dns-persist-01 challenge.

    The client proves control by publishing a long-lived TXT record that names
    the CA and binds the ACME account, instead of a per-order token.

    :ivar issuer_domain_names: Issuer domain names the CA accepts in the record.
    """
    response_cls = DNSPersist01Response
    typ = response_cls.typ

    LABEL = "_validation-persist"
    """Label clients prepend to the domain name being validated."""

    #: Upper bound on ``issuerDomainNames`` entries (draft Section 3.1).
    MAX_ISSUER_DOMAIN_NAMES = 10

    issuer_domain_names: tuple[str, ...] = jose.json_util.field('issuerDomainNames', omitempty=True,
                                                      default=())

    def validate_issuer_domain_names(self) -> list[str]:
        """Return the issuer domain names, rejecting a malformed list.

        :raises ValueError: if the list is empty or longer than allowed.
        """
        names = list(self.issuer_domain_names or ())
        if not 1 <= len(names) <= self.MAX_ISSUER_DOMAIN_NAMES:
            raise ValueError(
                f"dns-persist-01 challenge has {len(names)} issuerDomainNames; "
                f"expected 1 to {self.MAX_ISSUER_DOMAIN_NAMES}")
        return names

    def validation_domain_name(self, name: str) -> str:
        """Name of the TXT record for validating at ``name`` (``*.`` is stripped)."""
        name = name.lower().rstrip('.')
        if name.startswith('*.'):
            name = name[2:]
        return f"{self.LABEL}.{name}"

    @staticmethod
    def account_digest(account_key: jose.jwk.JWK, account_uri: str,
                       domain: Optional[str]) -> str:
        """Compute the ``accountdigest`` value (draft Section 4.1).

        :param account_key: the ACME account's current key
        :param account_uri: the ACME account URL
        :param domain: the validated name ``R``, or None to bind to no
            particular domain (the ``*`` form)
        :returns: e.g. ``sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw``
        """
        name = b'*' if domain is None else domain.lower().rstrip('.').encode('ascii')
        if len(name) > 255:
            raise ValueError("domain name too long")
        thumbprint = jose.b64.b64encode(account_key.thumbprint(hash_function=hashes.SHA256))
        digest = hashlib.sha256(
            bytes([len(name)]) + name + thumbprint + account_uri.encode('ascii')).digest()
        return "sha-256/" + jose.b64.b64encode(digest).decode('ascii')

    @classmethod
    def record_value(cls, issuer_domain_name: str, account_key: jose.jwk.JWK,
                     account_uri: str, domain: Optional[str], wildcard: bool = False,
                     persist_until: Optional[int] = None) -> str:
        """Build the TXT record value for one issuer.

        :param str issuer_domain_name: one of `issuer_domain_names`
        :param domain: see `account_digest`
        :param bool wildcard: add ``policy=wildcard`` (needed for wildcard
            identifiers and for validating subdomains of ``domain``)
        :param persist_until: optional UNIX time after which the CA must ignore the record
        """
        parts = [issuer_domain_name,
                 "accountdigest=" + cls.account_digest(account_key, account_uri, domain)]
        if wildcard:
            parts.append("policy=wildcard")
        if persist_until is not None:
            parts.append(f"persistUntil={int(persist_until)}")
        return "; ".join(parts)

    def response(self, ancestor_domain: Optional[str] = None) -> DNSPersist01Response:
        """Response to POST once the record is published."""
        return DNSPersist01Response(ancestor_domain=ancestor_domain)
