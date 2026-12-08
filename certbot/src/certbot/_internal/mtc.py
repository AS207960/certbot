"""Merkle Tree Certificate (MTC) extras for certificate lineages.

An MTC CA (draft-ietf-plants-merkle-tree-certs) returns a *standalone*
certificate from the order's certificate URL, and later, once the next landmark
is allocated, a smaller *landmark-relative* certificate from an
``acme-optional-alternate`` URL. Both may come with a ``CERTIFICATE PROPERTIES``
block carrying their trust anchor IDs.

Certbot's lineage layout (cert/chain/fullchain/privkey) is unchanged. The extras
live beside it, versioned like the rest of the archive::

    archive/NAME/properties{N}.pem           standalone cert's properties block
    archive/NAME/landmark{N}.pem             landmark-relative certificate
    archive/NAME/landmark-properties{N}.pem  its properties block
    archive/NAME/landmark-privkey{N}.pem     copy of the key landmark{N}.pem certifies
    archive/NAME/landmark{N}.json            pending landmark URL and next retry

with ``properties.pem``, ``landmark.pem``, ``landmark-properties.pem`` and
``landmark-privkey.pem`` symlinks in ``live/NAME``. A landmark that is not ready
at issuance is fetched by later ``certbot renew`` runs, after which the deploy
hooks run so the server can pick it up.

Until then the previous landmark stays linked as long as it has not expired, so
a server can keep offering it. It may belong to an older key than
``privkey.pem``: always pair ``landmark.pem`` with ``landmark-privkey.pem``.
"""
import datetime
import json
import logging
from typing import Optional

from cryptography import x509

from acme import client as acme_client
from acme import errors as acme_errors
from acme import messages
from acme import mtc as acme_mtc

from certbot import configuration
from certbot import errors
from certbot import util
from certbot._internal import account
from certbot._internal import hooks
from certbot._internal import storage
from certbot.compat import filesystem
from certbot.compat import os

logger = logging.getLogger(__name__)

PROPERTIES = 'properties'
LANDMARK = 'landmark'
LANDMARK_PROPERTIES = 'landmark-properties'
LANDMARK_PRIVKEY = 'landmark-privkey'
#: Files linked from the live directory.
LIVE_KINDS = (PROPERTIES, LANDMARK, LANDMARK_PROPERTIES, LANDMARK_PRIVKEY)
_LANDMARK_KINDS = (LANDMARK, LANDMARK_PROPERTIES, LANDMARK_PRIVKEY)
_PENDING = 'landmark'  # pending state: landmark{N}.json


def _archive_path(lineage: storage.RenewableCert, kind: str, version: int,
                  ext: str = 'pem') -> str:
    return os.path.join(lineage.archive_dir, f'{kind}{version}.{ext}')


def _live_path(lineage: storage.RenewableCert, kind: str) -> str:
    return os.path.join(lineage.live_dir, f'{kind}.pem')


def _write(path: str, data: str, mode: int = 0o644) -> None:
    tmp = path + '.new'
    if os.path.lexists(tmp):
        os.remove(tmp)
    with util.safe_open(tmp, 'w', chmod=mode) as f:
        f.write(data)
    filesystem.replace(tmp, path)


def _link(lineage: storage.RenewableCert, kind: str, version: int) -> None:
    link = _live_path(lineage, kind)
    target = os.path.relpath(_archive_path(lineage, kind, version), lineage.live_dir)
    tmp = link + '.new'
    if os.path.lexists(tmp):
        os.remove(tmp)
    os.symlink(target, tmp)
    filesystem.replace(tmp, link)


def _unlink(lineage: storage.RenewableCert, kind: str) -> None:
    link = _live_path(lineage, kind)
    if os.path.lexists(link):
        os.remove(link)


def remove_live_links(live_dir: str) -> None:
    """Remove MTC symlinks from a lineage's live directory (used on delete)."""
    for kind in LIVE_KINDS:
        link = os.path.join(live_dir, f'{kind}.pem')
        if os.path.lexists(link):
            os.remove(link)
            logger.debug('Removed %s', link)


def _pending_state(lineage: storage.RenewableCert, version: int) -> Optional[dict]:
    path = _archive_path(lineage, _PENDING, version, 'json')
    if not os.path.exists(path):
        return None
    with open(path) as f:
        return json.load(f)


def _save_pending(lineage: storage.RenewableCert, version: int, url: str,
                  retry_after: datetime.datetime) -> None:
    _write(_archive_path(lineage, _PENDING, version, 'json'),
           json.dumps({'url': url, 'retry_after': retry_after.isoformat()}))


def _save_landmark(lineage: storage.RenewableCert, version: int,
                   chain: acme_mtc.ChainWithProperties) -> None:
    # Keep our own copy of the matching key: lineage.truncate() may delete
    # privkey{version}.pem while this landmark is still in use.
    with open(lineage.version('privkey', version)) as f:
        _write(_archive_path(lineage, LANDMARK_PRIVKEY, version), f.read(), mode=0o600)
    _write(_archive_path(lineage, LANDMARK, version), chain.fullchain_pem)
    _link(lineage, LANDMARK_PRIVKEY, version)
    _link(lineage, LANDMARK, version)
    if chain.properties_pem:
        _write(_archive_path(lineage, LANDMARK_PROPERTIES, version), chain.properties_pem)
        _link(lineage, LANDMARK_PROPERTIES, version)
    else:
        _unlink(lineage, LANDMARK_PROPERTIES)
    pending = _archive_path(lineage, _PENDING, version, 'json')
    if os.path.exists(pending):
        os.remove(pending)
    tai = _trust_anchor_id(chain)
    logger.info('Saved landmark-relative certificate at %s%s',
                _live_path(lineage, LANDMARK),
                f' (trust anchor ID {tai})' if tai else '')


def _unlink_landmark(lineage: storage.RenewableCert) -> None:
    for kind in _LANDMARK_KINDS:
        _unlink(lineage, kind)


def prune_expired_landmark(lineage: storage.RenewableCert,
                           now: Optional[datetime.datetime] = None) -> bool:
    """Unlink the live landmark if it has expired (or is unreadable).

    Returns True if it was removed.
    """
    link = _live_path(lineage, LANDMARK)
    if not os.path.lexists(link):
        return False
    try:
        with open(link, 'rb') as f:
            not_after = x509.load_pem_x509_certificate(f.read()).not_valid_after_utc
    except (OSError, ValueError) as e:
        logger.warning('Removing unreadable landmark certificate %s: %s', link, e)
        _unlink_landmark(lineage)
        return True
    if not_after > (now or datetime.datetime.now(datetime.timezone.utc)):
        return False
    logger.info('Landmark-relative certificate for %s expired at %s; removing it.',
                lineage.lineagename, not_after)
    _unlink_landmark(lineage)
    return True


def _trust_anchor_id(chain: acme_mtc.ChainWithProperties) -> Optional[str]:
    try:
        return chain.trust_anchor_id
    except acme_mtc.PropertiesError as e:
        logger.warning('Could not parse certificate properties: %s', e)
        return None


def _try_fetch(acme: acme_client.ClientV2, lineage: storage.RenewableCert, version: int,
               url: str) -> bool:
    """Fetch the landmark once. Returns True if it was saved."""
    result = acme.fetch_optional_alternate(url)
    if result.chain is not None:
        _save_landmark(lineage, version, result.chain)
        return True
    assert result.retry_after is not None
    _save_pending(lineage, version, url, result.retry_after)
    logger.info('Landmark-relative certificate for %s is not available yet; '
                '"certbot renew" will fetch it after %s.',
                lineage.lineagename, result.retry_after.strftime('%Y-%m-%d %H:%M:%S'))
    return False


def record_issuance(acme: acme_client.ClientV2, lineage: storage.RenewableCert,
                    orderr: messages.OrderResource) -> None:
    """Save the MTC extras of a freshly issued certificate into ``lineage``.

    Call after the new version has been saved and linked. Never raises for a
    landmark that cannot be fetched: per the MTC draft it must not block deployment.
    """
    version = lineage.latest_common_version()
    if orderr.certificate_properties_pem:
        _write(_archive_path(lineage, PROPERTIES, version), orderr.certificate_properties_pem)
        _link(lineage, PROPERTIES, version)
        tai = _trust_anchor_id(acme_mtc.split_chain_with_properties(
            orderr.certificate_properties_pem))
        if tai:
            logger.info('Standalone certificate trust anchor ID: %s', tai)
    else:
        _unlink(lineage, PROPERTIES)
    # Keep the previous version's landmark (with its own key) until this
    # version's arrives, unless it has already expired.
    prune_expired_landmark(lineage)

    for url in orderr.optional_alternate_urls or ():
        try:
            _try_fetch(acme, lineage, version, url)
        except (errors.Error, messages.Error, acme_errors.Error, OSError) as e:
            logger.warning('Could not fetch landmark-relative certificate from %s: %s', url, e)
            _save_pending(lineage, version, url, datetime.datetime.now())
        # Lineages hold one landmark certificate; the MTC draft defines one per order.
        break


def update_landmark(config: configuration.NamespaceConfig,
                    lineage: storage.RenewableCert) -> bool:
    """Drop an expired landmark and fetch a pending one, if due.

    ``config`` must be the lineage's reconstituted configuration. Runs the deploy
    hooks if the live landmark changed. Returns True if it did.
    """
    changed = prune_expired_landmark(lineage)
    try:
        changed = _fetch_pending(config, lineage) or changed
    finally:
        if changed and not config.dry_run:
            hooks.deploy_hook(config, lineage.sans(), lineage.live_dir)
    return changed


def _fetch_pending(config: configuration.NamespaceConfig,
                   lineage: storage.RenewableCert) -> bool:
    version = lineage.latest_common_version()
    state = _pending_state(lineage, version)
    if state is None:
        return False
    if datetime.datetime.now() < datetime.datetime.fromisoformat(state['retry_after']):
        logger.debug('Landmark for %s not due until %s', lineage.lineagename,
                     state['retry_after'])
        return False

    account_id = lineage.configuration['renewalparams'].get('account')
    if not account_id:
        raise errors.Error(f'No ACME account recorded for {lineage.lineagename}')
    # Imported here: certbot._internal.client calls record_issuance.
    from certbot._internal import client  # pylint: disable=import-outside-toplevel
    acc = account.AccountFileStorage(config).load(account_id)
    acme = client.create_acme_client(config, acc.key, acc.regr)
    return _try_fetch(acme, lineage, version, state['url'])
