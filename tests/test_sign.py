# vim: expandtab shiftwidth=4 softtabstop=4 tabstop=17 filetype=python :
from textwrap import dedent
import datetime

from caramel.models import (
    CSR,
    SigningCert,
    Certificate,
)

from . import ModelTestCase, fixtures


class TestCaSignatures(ModelTestCase):
    TEST_CA_CERT = dedent("""\
        -----BEGIN CERTIFICATE-----
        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
        uUjLjt+GX/sL87gS273Prz4OL+H1Bs8WFwoQ
        -----END CERTIFICATE-----
        """).encode("utf8")

    TEST_CA_KEY = dedent("""\
        -----BEGIN PRIVATE KEY-----
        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
        XOOyGYFjfU/7lbnDE6qQV3YcCnhkag==
        -----END PRIVATE KEY-----
        """).encode("utf8")

    def test_sign_cert(self):
        ca = SigningCert(self.TEST_CA_CERT, self.TEST_CA_KEY)
        ca.get_ca_prefix()
        first = CSR.all()[0]
        assert first
        res = Certificate.sign(first, ca)
        assert res.not_before > ca.not_before

    def test_sign_cert_backdate(self):
        ca = SigningCert(self.TEST_CA_CERT, self.TEST_CA_KEY)
        ca.get_ca_prefix()
        first = CSR.all()[0]
        assert first
        res = Certificate.sign(first, ca, backdate=True)
        assert res.not_before == ca.not_before

    def test_sign_cert_lifetime(self):
        ca = SigningCert(self.TEST_CA_CERT, self.TEST_CA_KEY)
        ca.get_ca_prefix()
        first = CSR.all()[0]
        assert first
        diff = datetime.timedelta(hours=1)
        res = Certificate.sign(first, ca, lifetime=diff)
        # Need to drop the microsecond precision
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)

        assert res.not_after == now + diff, f"{res.not_before!r} {now!r} {diff}"
        assert res.not_before == now

    def test_sign_cert_lifetime_and_backdate(self):
        ca = SigningCert(self.TEST_CA_CERT, self.TEST_CA_KEY)
        ca.get_ca_prefix()
        first = CSR.all()[0]
        assert first
        diff = datetime.timedelta(hours=3)
        res = Certificate.sign(first, ca, lifetime=diff, backdate=True)
        # Need to drop the microsecond precision
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)

        assert res.not_after == now + diff, f"{res.not_before!r} {now!r} {diff}"
        assert res.not_before == ca.not_before

    def test_sign_cert_lifetime_ranges(self):
        ca = SigningCert(self.TEST_CA_CERT, self.TEST_CA_KEY)
        ca.get_ca_prefix()
        first = CSR.all()[0]
        assert first
        for diff in [
            # Some ranges we want to test
            datetime.timedelta(hours=3),
            datetime.timedelta(days=1),
            datetime.timedelta(days=3),
            datetime.timedelta(days=7),
            datetime.timedelta(days=14),
            datetime.timedelta(days=30),
            datetime.timedelta(days=33),
            datetime.timedelta(days=90),
            # Why do I even allow this?
            datetime.timedelta(days=9999),
        ]:
            # Need to drop the microsecond precision
            now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
            res = Certificate.sign(first, ca, lifetime=diff)
            assert res.not_after == now + diff, f"{res.not_before!r} {now!r} {diff}"


    def test_mldsa_req(self):
        mldsa = fixtures.CSRData.mldsa()
        mldsa.save()
        ca = SigningCert(self.TEST_CA_CERT, self.TEST_CA_KEY)
        res = Certificate.sign(mlkem, ca)
