"""
The `~certbot_dns_persist.dns_persist` plugin answers ``dns-persist-01``
challenges (draft-ietf-acme-dns-persist): a long-lived
``_validation-persist.<domain>`` TXT record names the CA and binds your ACME
account, so it is published once and reused by every later order.

Named Arguments
---------------

=========================================  =====================================
``--dns-persist-hook``                     Command that publishes one TXT record.
                                           Gets ``CERTBOT_DOMAIN``,
                                           ``CERTBOT_VALIDATION_NAME`` and
                                           ``CERTBOT_VALIDATION``. Without it the
                                           records are shown for you to publish.
``--dns-persist-wildcard``                 Add ``policy=wildcard`` so the record
                                           also covers subdomains (always added
                                           for wildcard identifiers).
``--dns-persist-any-domain``               Bind the record to the account only,
                                           not also to the domain name.
``--dns-persist-propagation-seconds``      How long to wait for new records to
                                           resolve (default: 600).
``--dns-persist-legacy-accounturi``        auto|always|never: also publish the
                                           draft -02/-03 ``accounturi=`` form.
                                           "auto" does so when the directory
                                           advertises ``accountHashPrefix``.
=========================================  =====================================

Examples
--------

.. code-block:: bash

   certbot certonly --server https://acme.mtc-staging.trustasia.com/acme/v2/directory \\
     --preferred-profile mtc-7d-07 --key-type mldsa65 \\
     -a dns-persist -d example.com
"""
