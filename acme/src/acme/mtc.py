"""Support for Merkle Tree Certificates (MTCs) and certificate properties.

Implements the client side of:

* draft-ietf-plants-merkle-tree-certs, Section 9 (Using ACME with MTCs): the
  ``acme-optional-alternate`` link relation, which an MTC CA uses to point at the
  landmark-relative certificate once the standalone certificate has been issued.
* draft-ietf-tls-trust-anchor-ids, Section 7: the
  ``application/pem-certificate-chain-with-properties`` media type, whose
  ``CERTIFICATE PROPERTIES`` PEM block carries a ``CertificatePropertyList``
  (notably the chain's trust anchor ID).
"""
import base64
import binascii
import dataclasses
import datetime
import re
from typing import Optional

#: Media type for a PEM chain preceded by a CertificatePropertyList.
PEM_CHAIN_WITH_PROPERTIES = 'application/pem-certificate-chain-with-properties'
#: Plain RFC 8555 certificate chain media type.
PEM_CHAIN = 'application/pem-certificate-chain'
#: Accept header to send when downloading certificates. Servers that do not
#: know the properties media type fall back to a plain chain.
CERTIFICATE_ACCEPT = f'{PEM_CHAIN_WITH_PROPERTIES}, {PEM_CHAIN};q=0.9'

#: Link relation for optional alternate chains (MTC draft, Section 9.1).
OPTIONAL_ALTERNATE_REL = 'acme-optional-alternate'

#: CertificatePropertyType code points (trust anchor IDs draft, Section 7).
PROPERTY_TRUST_ANCHOR_ID = 0
PROPERTY_TRUST_ANCHOR_GROUPS = 1

_PROPERTIES_PEM_RE = re.compile(
    r'-----BEGIN CERTIFICATE PROPERTIES-----\r?\n(?P<b64>.*?)'
    r'-----END CERTIFICATE PROPERTIES-----\r?\n?',
    re.DOTALL)


class PropertiesError(ValueError):
    """A CertificatePropertyList could not be parsed."""


@dataclasses.dataclass(frozen=True)
class CertificateProperty:
    """One entry of a CertificatePropertyList."""
    type: int
    data: bytes


@dataclasses.dataclass(frozen=True)
class ChainWithProperties:
    """A downloaded certificate chain, split from its properties.

    :ivar str fullchain_pem: the certificates only, as a plain PEM chain.
    :ivar properties_pem: the ``CERTIFICATE PROPERTIES`` block, if any.
    :ivar raw: the response body exactly as received.
    """
    fullchain_pem: str
    properties_pem: Optional[str]
    raw: str

    @property
    def properties(self) -> list[CertificateProperty]:
        """Decoded CertificatePropertyList (empty if there was none)."""
        if self.properties_pem is None:
            return []
        match = _PROPERTIES_PEM_RE.search(self.properties_pem)
        assert match is not None
        try:
            der = base64.b64decode(match.group('b64'), validate=False)
        except binascii.Error as e:
            raise PropertiesError(f'bad base64 in CERTIFICATE PROPERTIES: {e}') from e
        return parse_property_list(der)

    @property
    def trust_anchor_id(self) -> Optional[str]:
        """The chain's trust anchor ID in dotted text form, if the server sent one."""
        for prop in self.properties:
            if prop.type == PROPERTY_TRUST_ANCHOR_ID:
                return trust_anchor_id_to_text(prop.data)
        return None


@dataclasses.dataclass(frozen=True)
class OptionalAlternate:
    """Result of fetching an ``acme-optional-alternate`` URL.

    Exactly one of ``chain`` (ready) and ``retry_after`` (not yet ready) is set.
    """
    url: str
    chain: Optional[ChainWithProperties] = None
    retry_after: Optional[datetime.datetime] = None


def chain_from_response(body: str, content_type: Optional[str]) -> ChainWithProperties:
    """Interpret a certificate download according to its ``Content-Type``.

    Only a ``pem-certificate-chain-with-properties`` body is split; any other
    body is passed through untouched, as RFC 8555 clients always have.
    """
    media_type = (content_type or '').split(';')[0].strip().lower()
    if media_type == PEM_CHAIN_WITH_PROPERTIES:
        return split_chain_with_properties(body)
    return ChainWithProperties(fullchain_pem=body, properties_pem=None, raw=body)


def split_chain_with_properties(body: str) -> ChainWithProperties:
    """Split a (possibly) ``pem-certificate-chain-with-properties`` body.

    Plain ``pem-certificate-chain`` bodies pass through unchanged. Only the first
    certification path's properties are kept; an ACME certificate URL serves one path.
    """
    match = _PROPERTIES_PEM_RE.search(body)
    if match is None:
        return ChainWithProperties(fullchain_pem=body, properties_pem=None, raw=body)
    certs = body[:match.start()] + body[match.end():]
    return ChainWithProperties(fullchain_pem=certs.lstrip('\r\n'),
                               properties_pem=match.group(0), raw=body)


def parse_property_list(data: bytes) -> list[CertificateProperty]:
    """Parse a TLS-encoded ``CertificateProperty CertificatePropertyList<0..2^16-1>``."""
    if len(data) < 2:
        raise PropertiesError('CertificatePropertyList too short')
    total = int.from_bytes(data[:2], 'big')
    body = data[2:]
    if total != len(body):
        raise PropertiesError('CertificatePropertyList length mismatch')
    props: list[CertificateProperty] = []
    pos = 0
    while pos < len(body):
        if pos + 4 > len(body):
            raise PropertiesError('truncated CertificateProperty')
        ptype = int.from_bytes(body[pos:pos + 2], 'big')
        plen = int.from_bytes(body[pos + 2:pos + 4], 'big')
        pos += 4
        if pos + plen > len(body):
            raise PropertiesError('truncated CertificateProperty data')
        if props and ptype <= props[-1].type:
            raise PropertiesError('CertificatePropertyList not sorted or has duplicates')
        props.append(CertificateProperty(ptype, body[pos:pos + plen]))
        pos += plen
    return props


def trust_anchor_id_to_text(data: bytes) -> str:
    """Convert a binary TrustAnchorID (relative OID contents octets) to dotted text."""
    if not 1 <= len(data) <= 32:
        raise PropertiesError('TrustAnchorID must be 1 to 32 bytes')
    if data[-1] & 0x80:
        raise PropertiesError('TrustAnchorID ends mid-arc')
    arcs: list[int] = []
    value = 0
    arc_start = True
    for byte in data:
        if arc_start and byte == 0x80:
            raise PropertiesError('TrustAnchorID arc has a leading 0x80')
        value = (value << 7) | (byte & 0x7f)
        arc_start = not byte & 0x80
        if arc_start:
            arcs.append(value)
            value = 0
    return '.'.join(str(a) for a in arcs)


def trust_anchor_id_from_text(text: str) -> bytes:
    """Convert a dotted-text TrustAnchorID (e.g. ``32473.1``) to its binary form."""
    out = bytearray()
    for arc_str in text.split('.'):
        arc = int(arc_str)
        if arc < 0:
            raise ValueError(f'negative arc in {text!r}')
        enc = [arc & 0x7f]
        arc >>= 7
        while arc:
            enc.insert(0, 0x80 | (arc & 0x7f))
            arc >>= 7
        out.extend(enc)
    if not 1 <= len(out) <= 32:
        raise ValueError('TrustAnchorID must encode to 1 to 32 bytes')
    return bytes(out)
