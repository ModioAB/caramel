#! /usr/bin/env python
# vim: expandtab shiftwidth=4 softtabstop=4 tabstop=17 filetype=python :

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
import datetime as _datetime
import uuid
from typing import List

import sqlalchemy as _sa
import sqlalchemy.orm as _orm
from pyramid.decorator import reify as _reify
from sqlalchemy.ext.declarative import declared_attr
from sqlalchemy.orm import as_declarative
from zope.sqlalchemy import register

X509_V3 = 0x2  # RFC 2459, 4.1.2.1

# Bitlength to Hash Strength lookup table.
HASH = {1024: "sha1", 2048: "sha256", 4096: "sha512"}

# These parts of the subject _must_ match our CA key
CA_SUBJ_MATCH = (b"C", b"ST", b"L", b"O")


class SigningCert(object):
    """Data class to wrap signing key + cert, to help refactoring"""

    def __init__(self, cert, key=None):
        if key:
            self.key = serialization.load_pem_private_key(key, None)
        self.cert = x509.load_pem_x509_certificate(cert)

    @classmethod
    def from_files(cls, certfile, keyfile=None):
        key = None
        if keyfile:
            with open(keyfile, "rt") as f:
                key = f.read()
        with open(certfile, "rt") as f:
            cert = f.read()

        return cls(cert, key)

    @_reify
    def not_before(self):
        return self.cert.not_valid_before_utc

    @_reify
    def pem(self):
        pem = self.cert.public_bytes(serialization.Encoding.PEM)
        return pem

    def get_ca_prefix(self, subj_match=CA_SUBJ_MATCH):
        # Decode but keep order as it is important
        nsubj_match = (x.decode("utf8") for x in subj_match)
        # Map component attr name to value
        comps = {c.rfc4514_attribute_name: c.value for c in self.cert.subject}
        # Ensure the output is in same order as subj_match
        matches = tuple((n, comps[n]) for n in nsubj_match if n in comps)
        return matches


# XXX: probably error prone for cases where things are specified by string
def _fkcolumn(referent, *args, **kwargs):
    refcol = referent.property.columns[0]
    return _sa.Column(refcol.type, _sa.ForeignKey(referent), *args, **kwargs)


DBSession = _orm.scoped_session(_orm.sessionmaker())
register(DBSession)


@as_declarative()
class Base:
    __name__: str

    @declared_attr  # type: ignore
    def __tablename__(cls) -> str:  # pylint: disable=no-self-argument
        return cls.__name__.lower()  # pylint: disable=no-member

    id = _sa.Column(_sa.Integer, primary_key=True)

    def save(self):
        DBSession.add(self)
        DBSession.flush()

    @classmethod
    def query(cls):
        return DBSession.query(cls)

    @classmethod
    def all(cls):
        return cls.query().all()


# XXX: not the best of names
def init_session(engine, create=False):
    DBSession.configure(bind=engine)
    if create:
        Base.metadata.create_all(engine)
    else:
        Base.metadata.bind = engine


# Upper bounds from RFC 5280
_UB_CN_LEN = 64
_UB_OU_LEN = 64

# Length of hex digest of a sha256 checksum
_SHA256_LEN = 64


class CSR(Base):
    sha256sum = _sa.Column(_sa.CHAR(_SHA256_LEN), unique=True, nullable=False)
    pem: bytes = _sa.Column(_sa.LargeBinary, nullable=False)
    orgunit = _sa.Column(_sa.String(_UB_OU_LEN))
    commonname = _sa.Column(_sa.String(_UB_CN_LEN))
    rejected = _sa.Column(_sa.Boolean(create_constraint=True))
    accessed: List["AccessLog"] = _orm.relationship(
        "AccessLog",
        backref="csr",
        cascade_backrefs=False,
        order_by="AccessLog.when.desc()",
    )
    certificates: List["Certificate"] = _orm.relationship(
        "Certificate",
        backref="csr",
        cascade_backrefs=False,
        order_by="Certificate.not_after.desc()",
        lazy="dynamic",
        cascade="all, delete-orphan",
    )

    def __init__(self, sha256sum, reqtext):
        # XXX: assert sha256(reqtext).hexdigest() == sha256sum ?
        self.sha256sum = sha256sum
        self.pem = reqtext
        if not self.req.is_signature_valid:
            raise ValueError("invalid PEM reqtext (invalid signature)")
        # Check for and reject reqtext with trailing content
        pem = self.req.public_bytes(serialization.Encoding.PEM)
        if pem != self.pem:
            raise ValueError("invalid PEM reqtext (serialization text mismatch)")

        self.orgunit = self.subject.get_attributes_for_oid(
            x509.oid.NameOID.ORGANIZATIONAL_UNIT_NAME
        )[0].value
        self.commonname = self.subject.get_attributes_for_oid(
            x509.oid.NameOID.COMMON_NAME
        )[0].value
        self.rejected = False

    @_reify
    def req(self) -> x509.CertificateSigningRequest:
        nreq = x509.load_pem_x509_csr(self.pem)
        _npkey = nreq.public_key()
        if not nreq.is_signature_valid:
            raise ValueError("Invalid Request (no valid signature)")
        return nreq

    @_reify
    def subject(self):
        return self.req.subject

    @_reify
    def subject_components(self):
        new = tuple((c.rfc4514_attribute_name, c.value) for c in self.subject)
        return new

    @classmethod
    def valid(cls):
        return cls.query().filter_by(rejected=False).all()

    @classmethod
    def list_csr_printable(cls):
        return (
            DBSession.query(
                CSR.id,
                CSR.commonname,
                CSR.sha256sum,
                _sa.func.max(Certificate.not_after),
            )
            .outerjoin(CSR.certificates)
            .group_by(CSR.id)
            .filter(CSR.rejected.is_(False))
            .order_by(CSR.id)
            .all()
        )

    @classmethod
    def refreshable(cls):
        """Using "valid" and looking at csr.certificates doesn't scale.
        Better to do it in the Query."""

        # Options subqueryload is to prevent thousands of small queries and
        # instead batch load the certificates at once
        all_signed = _sa.select(Certificate.csr_id)
        return (
            cls.query().filter_by(rejected=False).filter(CSR.id.in_(all_signed)).all()
        )

    @classmethod
    def unsigned(cls):
        all_signed = _sa.select(Certificate.csr_id)
        return (
            cls.query()
            .filter_by(rejected=False)
            .filter(CSR.id.notin_(all_signed))
            .all()
        )

    @classmethod
    def by_sha256sum(cls, sha256sum):
        return cls.query().filter_by(sha256sum=sha256sum).one()

    def __json__(self, request):
        url = request.route_url("cert", sha256=self.sha256sum)
        return dict(sha256=self.sha256sum, url=url)

    def __str__(self):
        return (
            "<{0.__class__.__name__} "  # auto-concatenation (no comma)
            "sha256sum={0.sha256sum:8.8}... "
            "rejected: {0.rejected!r} "
            "OU={0.orgunit!r} CN={0.commonname!r}>"
        ).format(self)

    def __repr__(self):
        return (
            "<{0.__class__.__name__} id={0.id} "  # (no comma)
            "sha256sum={0.sha256sum}>"
        ).format(self)


def utcnow() -> _datetime.datetime:
    return _datetime.datetime.now(_datetime.UTC).replace(tzinfo=None)


class AccessLog(Base):
    # XXX: name could be better
    when = _sa.Column("when", _sa.DateTime, default=utcnow)
    # XXX: name could be better, could perhaps be limited length,
    #      might not want this nullable
    addr = _sa.Column(_sa.Text)
    csr_id = _fkcolumn(CSR.id, nullable=False)

    # @property
    # def when(self) -> _datetime.datetime:
    #     return self._when.replace(tzinfo=_datetime.UTC)

    # @when.setter
    # def when(self, value: _datetime.datetime) -> None:
    #     if value.tzinfo:
    #         print(value, repr(value))
    #     self._when = value.replace(tzinfo=None)

    def __init__(self, csr, addr):
        self.csr = csr
        self.addr = addr

    def __str__(self):
        return (
            "<{0.__class__.__name__} id={0.id} " "csr={0.csr.sha256sum} when={0.when}>"
        ).format(self)

    def __repr__(self):
        return "<{0.__class__.__name__} id={0.id}>".format(self)


class Extension(object):
    """Convenience class to make validating Extensions a bit easier"""

    critical = False
    name = None
    data = None
    text = None

    def __init__(self, ext):
        self.name = ext.get_short_name()
        self.critical = bool(ext.get_critical())
        self.data = ext.get_data()
        self.text = str(ext)


class Certificate(Base):
    pem = _sa.Column(_sa.LargeBinary, nullable=False)
    # XXX: not_after might be enough
    not_before = _sa.Column("not_before", _sa.DateTime, nullable=False)
    not_after = _sa.Column("not_after", _sa.DateTime, nullable=False)
    csr_id = _fkcolumn(CSR.id, nullable=False)

    def __init__(self, CSR, pem, *args, **kws):
        self.pem = pem
        self.csr_id = CSR.id

        req = CSR.req
        ncert = x509.load_pem_x509_certificate(self.pem)

        if ncert.public_key() != req.public_key():
            raise ValueError("Public key of cert does not match request")

        self.not_before = self.cert.not_valid_before_utc
        self.not_after = self.cert.not_valid_after_utc

    @_reify
    def cert(self):
        ncert = x509.load_pem_x509_certificate(self.pem)
        if ncert.version != x509.Version.v3:
            raise ValueError("Not a x509.v3 certificate")

        basic = ncert.extensions.get_extension_for_class(x509.BasicConstraints)
        if not basic:
            raise ValueError("Missing Basic Constraints")
        if not basic.critical:
            raise ValueError("Basic Constraints not critical")

        extended = ncert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        if not extended:
            raise ValueError("Missing Extended Key Usage extension")
        if not extended.critical:
            raise ValueError("Extended Key Usage not critical")

        if x509.oid.ExtendedKeyUsageOID.SERVER_AUTH in extended.value:
            pass

        if x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH in extended.value:
            pass
        return ncert

    def __repr__(self):
        return "<{0.__class__.__name__} id={0.id}>".format(self)

    @staticmethod
    def _sign_crypto(CSR, ca, serial, not_before, not_after):
        """Sign a CSR with cryptography, without care for logic about times and backdating."""
        assert isinstance(ca, SigningCert)
        ncert = (
            x509.CertificateBuilder()
            .subject_name(CSR.req.subject)
            .serial_number(serial)
            .issuer_name(ca.cert.subject)
            .public_key(CSR.req.public_key())
            .not_valid_before(
                not_before,
            )
            .not_valid_after(
                not_after,
            )
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .add_extension(
                x509.ExtendedKeyUsage(
                    [
                        x509.ExtendedKeyUsageOID.CLIENT_AUTH,
                        x509.ExtendedKeyUsageOID.SERVER_AUTH,
                    ]
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(CSR.commonname)]),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(CSR.req.public_key()),
                critical=False,
            )
        )
        # This was a bit hairy to get right. I am not sure this is agood idea.
        # The recommended way is to use the subject key identifier if it
        # exists, like this
        #
        # ncert = ncert.add_extension(
        #     x509.AuthorityKeyIdentifier
        #     .from_issuer_subject_key_identifier(ca.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value),
        #     critical=False
        # )
        # However, we want the Authority issuer and serial as part of the data
        # (because we have always done it that way)
        # So we have to dig that out manually:
        authid = x509.AuthorityKeyIdentifier(
            ca.cert.extensions.get_extension_for_class(
                x509.SubjectKeyIdentifier
            ).value.digest,
            ca.cert.extensions.get_extension_for_class(
                x509.AuthorityKeyIdentifier
            ).value.authority_cert_issuer,
            ca.cert.serial_number,
        )
        ncert = ncert.add_extension(authid, critical=False)
        pkey = CSR.req.public_key()
        nhashs = {
            1024: hashes.SHA1,
            2048: hashes.SHA256,
            4096: hashes.SHA512,
        }
        nsigned = ncert.sign(ca.key, nhashs[pkey.key_size]())
        npem = nsigned.public_bytes(serialization.Encoding.PEM)
        return npem

    @classmethod
    def sign(cls, CSR, ca, lifetime=_datetime.timedelta(30 * 3), backdate=False):
        """Takes a CSR, signs it, generating and returning a Certificate.
        backdate causes the CA to set "notBefore" of signed certificates to
        match that of the CA Certificate. This is an ugly workaround for a
        timekeeping bug in some firmware.
        """
        assert isinstance(ca, SigningCert)
        now = _datetime.datetime.now(tz=_datetime.timezone.utc)
        serial = int(uuid.uuid1())

        not_before = now
        not_after = not_before + lifetime

        if backdate and ca.not_before:
            not_before = ca.not_before

        # Check that our signatures become exaclty equal.
        pem = cls._sign_crypto(CSR, ca, serial, not_before, not_after)
        return cls(CSR=CSR, pem=pem)
