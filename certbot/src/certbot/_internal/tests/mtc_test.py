"""Tests for certbot._internal.mtc."""
import base64
import datetime
import json
import sys
from unittest import mock

import pytest

from acme import messages
from acme import mtc as acme_mtc
from certbot import crypto_util
from certbot import errors
from certbot._internal import mtc
from certbot._internal import storage
from certbot.compat import filesystem
from certbot.compat import os
import certbot.tests.util as test_util

MTC_CERT = test_util.load_vector('cert_mtc_mldsa65.pem')
MLDSA65_KEY = test_util.load_vector('mldsa65_key.pem')
TAI = bytes([0x81, 0xfd, 0x59, 0x01])  # 32473.1
LANDMARK_URL = 'https://ca.example/cert/1/landmark'


def _props(tai: bytes = TAI) -> str:
    der = (4 + len(tai)).to_bytes(2, 'big') + b'\x00\x00' + len(tai).to_bytes(2, 'big') + tai
    return ('-----BEGIN CERTIFICATE PROPERTIES-----\n' + base64.b64encode(der).decode()
            + '\n-----END CERTIFICATE PROPERTIES-----\n')


class MTCLineageTest(test_util.ConfigTestCase):
    """Tests for recording and fetching MTC extras in a lineage."""

    def setUp(self):
        super().setUp()
        self.lineage = storage.RenewableCert.new_lineage(
            'example.com', MTC_CERT, MLDSA65_KEY, b'', self.config)
        self.lineage.configuration['renewalparams']['account'] = 'acct-id'
        self.acme = mock.MagicMock()
        self.orderr = mock.MagicMock(certificate_properties_pem=_props(),
                                     optional_alternate_urls=[LANDMARK_URL])

    def _live(self, kind):
        return os.path.join(self.lineage.live_dir, f'{kind}.pem')

    def _read(self, kind):
        with open(self._live(kind)) as f:
            return f.read()

    def test_record_issuance_landmark_ready(self):
        self.acme.fetch_optional_alternate.return_value = acme_mtc.OptionalAlternate(
            url=LANDMARK_URL,
            chain=acme_mtc.split_chain_with_properties(_props() + MTC_CERT.decode()))
        mtc.record_issuance(self.acme, self.lineage, self.orderr)
        assert self._read(mtc.PROPERTIES) == _props()
        assert self._read(mtc.LANDMARK) == MTC_CERT.decode()
        assert self._read(mtc.LANDMARK_PROPERTIES) == _props()
        assert self._read(mtc.LANDMARK_PRIVKEY) == MLDSA65_KEY.decode()
        assert os.path.islink(self._live(mtc.LANDMARK))
        assert not os.path.exists(os.path.join(self.lineage.archive_dir, 'landmark1.json'))

    def test_record_issuance_landmark_pending_then_fetched(self):
        retry = datetime.datetime.now() + datetime.timedelta(hours=1)
        self.acme.fetch_optional_alternate.return_value = acme_mtc.OptionalAlternate(
            url=LANDMARK_URL, retry_after=retry)
        mtc.record_issuance(self.acme, self.lineage, self.orderr)
        assert not os.path.lexists(self._live(mtc.LANDMARK))
        with open(os.path.join(self.lineage.archive_dir, 'landmark1.json')) as f:
            assert json.load(f)['url'] == LANDMARK_URL

        # Not due yet: nothing is fetched.
        assert not mtc.update_landmark(self.config, self.lineage)

        # Due: fetched with the lineage's account, then deploy hooks run.
        mtc._save_pending(self.lineage, 1, LANDMARK_URL,  # pylint: disable=protected-access
                          datetime.datetime.now() - datetime.timedelta(seconds=1))
        self.acme.fetch_optional_alternate.return_value = acme_mtc.OptionalAlternate(
            url=LANDMARK_URL, chain=acme_mtc.split_chain_with_properties(MTC_CERT.decode()))
        with mock.patch('certbot._internal.mtc.account.AccountFileStorage') as storage_cls, \
                mock.patch('certbot._internal.client.create_acme_client',
                           return_value=self.acme) as create, \
                mock.patch('certbot._internal.mtc.hooks.deploy_hook') as deploy_hook:
            assert mtc.update_landmark(self.config, self.lineage)
        storage_cls.return_value.load.assert_called_once_with('acct-id')
        create.assert_called_once()
        deploy_hook.assert_called_once_with(self.config, mock.ANY, self.lineage.live_dir)
        assert self._read(mtc.LANDMARK) == MTC_CERT.decode()
        assert not os.path.lexists(self._live(mtc.LANDMARK_PROPERTIES))
        # Nothing left pending.
        assert not mtc.update_landmark(self.config, self.lineage)

    def test_record_issuance_fetch_error_is_pending(self):
        self.acme.fetch_optional_alternate.side_effect = messages.Error(detail='boom')
        mtc.record_issuance(self.acme, self.lineage, self.orderr)
        assert os.path.exists(os.path.join(self.lineage.archive_dir, 'landmark1.json'))

    def _ready(self):
        return acme_mtc.OptionalAlternate(
            url=LANDMARK_URL, chain=acme_mtc.split_chain_with_properties(MTC_CERT.decode()))

    def _renew(self, key: bytes) -> None:
        self.lineage.save_successor(self.lineage.latest_common_version(), MTC_CERT, key, b'',
                                    self.config)
        self.lineage.update_all_links_to(self.lineage.latest_common_version())
        self.lineage.configuration['renewalparams']['account'] = 'acct-id'

    def test_new_version_keeps_old_landmark_until_new_one(self):
        self.acme.fetch_optional_alternate.return_value = self._ready()
        mtc.record_issuance(self.acme, self.lineage, self.orderr)

        # Renew with a new key; its landmark is not ready yet.
        new_key = crypto_util.make_key(key_type='mldsa')
        self._renew(new_key)
        self.acme.fetch_optional_alternate.return_value = acme_mtc.OptionalAlternate(
            url=LANDMARK_URL, retry_after=datetime.datetime.now() - datetime.timedelta(seconds=1))
        mtc.record_issuance(self.acme, self.lineage, self.orderr)
        # The old landmark stays, paired with the old key.
        assert filesystem.realpath(self._live(mtc.LANDMARK)).endswith('landmark1.pem')
        assert self._read(mtc.LANDMARK_PRIVKEY) == MLDSA65_KEY.decode()
        with open(self.lineage.privkey) as f:
            assert f.read() == new_key.decode()

        # It survives truncation of the old version's key.
        self.lineage.truncate(num_prior_certs_to_keep=0)
        assert not os.path.exists(self.lineage.version('privkey', 1))
        assert self._read(mtc.LANDMARK_PRIVKEY) == MLDSA65_KEY.decode()

        # Once the new landmark arrives, everything moves to version 2.
        self.acme.fetch_optional_alternate.return_value = self._ready()
        with mock.patch('certbot._internal.mtc.account.AccountFileStorage'), \
                mock.patch('certbot._internal.client.create_acme_client',
                           return_value=self.acme), \
                mock.patch('certbot._internal.mtc.hooks.deploy_hook'):
            assert mtc.update_landmark(self.config, self.lineage)
        assert filesystem.realpath(self._live(mtc.LANDMARK)).endswith('landmark2.pem')
        assert self._read(mtc.LANDMARK_PRIVKEY) == new_key.decode()

    def test_expired_landmark_is_removed(self):
        self.acme.fetch_optional_alternate.return_value = self._ready()
        mtc.record_issuance(self.acme, self.lineage, self.orderr)
        now = datetime.datetime(2026, 12, 2, tzinfo=datetime.timezone.utc)
        assert not mtc.prune_expired_landmark(self.lineage, now)
        assert os.path.lexists(self._live(mtc.LANDMARK))
        later = datetime.datetime(2200, 1, 1, tzinfo=datetime.timezone.utc)
        assert mtc.prune_expired_landmark(self.lineage, later)
        for kind in (mtc.LANDMARK, mtc.LANDMARK_PROPERTIES, mtc.LANDMARK_PRIVKEY):
            assert not os.path.lexists(self._live(kind))
        assert os.path.lexists(self._live(mtc.PROPERTIES))
        assert not mtc.prune_expired_landmark(self.lineage, later)

    def test_unreadable_landmark_is_removed(self):
        self.acme.fetch_optional_alternate.return_value = self._ready()
        mtc.record_issuance(self.acme, self.lineage, self.orderr)
        with open(os.path.join(self.lineage.archive_dir, 'landmark1.pem'), 'w') as f:
            f.write('junk')
        assert mtc.prune_expired_landmark(self.lineage)
        assert not os.path.lexists(self._live(mtc.LANDMARK))

    def test_update_landmark_runs_hooks_after_pruning(self):
        with mock.patch('certbot._internal.mtc.prune_expired_landmark', return_value=True), \
                mock.patch('certbot._internal.mtc.hooks.deploy_hook') as deploy_hook:
            assert mtc.update_landmark(self.config, self.lineage)
        deploy_hook.assert_called_once()

    def test_new_version_without_landmark_keeps_unexpired_one(self):
        self.acme.fetch_optional_alternate.return_value = self._ready()
        mtc.record_issuance(self.acme, self.lineage, self.orderr)
        self._renew(MLDSA65_KEY)
        plain = mock.MagicMock(certificate_properties_pem=None, optional_alternate_urls=[])
        mtc.record_issuance(self.acme, self.lineage, plain)
        assert not os.path.lexists(self._live(mtc.PROPERTIES))
        assert filesystem.realpath(self._live(mtc.LANDMARK)).endswith('landmark1.pem')

    def test_fetch_pending_without_account(self):
        mtc._save_pending(self.lineage, 1, LANDMARK_URL,  # pylint: disable=protected-access
                          datetime.datetime.now() - datetime.timedelta(seconds=1))
        del self.lineage.configuration['renewalparams']['account']
        with pytest.raises(errors.Error):
            mtc.update_landmark(self.config, self.lineage)

    def test_delete_removes_live_links(self):
        self.acme.fetch_optional_alternate.return_value = acme_mtc.OptionalAlternate(
            url=LANDMARK_URL, chain=acme_mtc.split_chain_with_properties(MTC_CERT.decode()))
        mtc.record_issuance(self.acme, self.lineage, self.orderr)
        live_dir = self.lineage.live_dir
        storage.delete_files(self.config, 'example.com')
        assert not os.path.exists(live_dir)

    def test_unparseable_properties_do_not_fail(self):
        bad = ('-----BEGIN CERTIFICATE PROPERTIES-----\nAA==\n'
               '-----END CERTIFICATE PROPERTIES-----\n')
        self.orderr.certificate_properties_pem = bad
        self.orderr.optional_alternate_urls = []
        mtc.record_issuance(self.acme, self.lineage, self.orderr)
        assert self._read(mtc.PROPERTIES) == bad


class WiringTest(test_util.ConfigTestCase):
    """ML-DSA, MTC and dns-persist-01 wiring in the rest of certbot."""

    def test_private_key_type_mldsa(self):
        lineage = storage.RenewableCert.new_lineage(
            'example.com', MTC_CERT, MLDSA65_KEY, b'', self.config)
        assert lineage.private_key_type == 'MLDSA'
        assert lineage.mldsa_parameter_set == 'ml-dsa-65'
        assert lineage.rsa_key_size is None
        assert lineage.elliptic_curve is None

    def test_update_renewal_params_from_key(self):
        from certbot._internal.renewal import _update_renewal_params_from_key
        _update_renewal_params_from_key(test_util.vector_path('mldsa65_key.pem'), self.config)
        assert self.config.key_type == 'mldsa'
        assert self.config.mldsa_parameter_set == 'ml-dsa-65'

    def test_reuse_key_conflict(self):
        from certbot._internal.renewal import _avoid_reuse_key_conflicts
        lineage = mock.MagicMock(reuse_key=True, private_key_type='MLDSA',
                                 mldsa_parameter_set='ml-dsa-65')
        self.config.reuse_key = True
        self.config.new_key = False
        self.config.key_type = 'mldsa'
        self.config.mldsa_parameter_set = 'ml-dsa-65'
        _avoid_reuse_key_conflicts(self.config, lineage)
        self.config.mldsa_parameter_set = 'ml-dsa-87'
        with pytest.raises(errors.Error, match='--mldsa-parameter-set'):
            _avoid_reuse_key_conflicts(self.config, lineage)

    def test_fetch_pending_landmark_swallows_errors(self):
        from certbot._internal.renewal import _fetch_pending_landmark
        with mock.patch('certbot._internal.mtc.update_landmark', side_effect=ValueError('x')):
            _fetch_pending_landmark(self.config, mock.MagicMock())

    def test_client_save_mtc_extras(self):
        from certbot._internal import client
        le_client = client.Client(self.config, mock.MagicMock(), None, None,
                                  acme=mock.MagicMock())
        lineage = mock.MagicMock()
        with mock.patch('certbot._internal.mtc.record_issuance') as record:
            le_client.save_mtc_extras(lineage)
            record.assert_not_called()
            le_client.last_order = mock.MagicMock()
            le_client.save_mtc_extras(lineage)
        record.assert_called_once_with(le_client.acme, lineage, le_client.last_order)


if __name__ == '__main__':
    sys.exit(pytest.main(sys.argv[1:] + [__file__]))  # pragma: no cover
