#! /usr/bin/env python
# vim: expandtab shiftwidth=4 softtabstop=4 tabstop=17 filetype=python :

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
import datetime as _datetime
import uuid
from typing import List

import dateutil.parser
import OpenSSL.crypto as _crypto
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
            self.key = _crypto.load_privatekey(_crypto.FILETYPE_PEM, key)
            self.nkey = serialization.load_pem_private_key(key, None)
        self.cert = _crypto.load_certificate(_crypto.FILETYPE_PEM, cert)
        self.ncert = x509.load_pem_x509_certificate(cert)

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
        ts = self.cert.get_notBefore()
        if not ts:
            return None
        return dateutil.parser.parse(ts)

    @_reify
    def pem(self):
        return _crypto.dump_certificate(_crypto.FILETYPE_PEM, self.cert)

    # Returns the parts we _care_ about in the subject, from a ca
    def get_ca_prefix(self, subj_match=CA_SUBJ_MATCH):
        subject = self.cert.get_subject()
        components = dict(subject.get_components())
        matches = tuple(
            (n.decode("utf8"), components[n].decode("utf8"))
            for n in subj_match
            if n in components
        )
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
        # FIXME: Below 4 lines (try/except) are duped in the req() function.
        try:
            self.req.verify(self.req.get_pubkey())
        except _crypto.Error:
            raise ValueError("invalid PEM reqtext")
        if not self.nreq.is_signature_valid:
            raise ValueError("invalid PEM reqtext (invalid signature)")
        # Check for and reject reqtext with trailing content
        pem = _crypto.dump_certificate_request(_crypto.FILETYPE_PEM, self.req)
        if pem != self.pem:
            raise ValueError("invalid PEM reqtext")
        npem = self.nreq.public_bytes(serialization.Encoding.PEM)
        if npem != self.pem:
            raise ValueError("invalid PEM reqtext (serialization text mismatch)")

        self.orgunit = self.subject.OU
        self.commonname = self.subject.CN
        self.rejected = False

    @_reify
    def nreq(self) -> x509.CertificateSigningRequest:
        nreq = x509.load_pem_x509_csr(self.pem)
        _npkey = nreq.public_key()
        if not nreq.is_signature_valid:
            raise ValueError("Invalid Request (no valid signature)")
        return nreq

    @_reify
    def req(self):
        nreq = x509.load_pem_x509_csr(self.pem)
        _npkey = nreq.public_key()
        if not nreq.is_signature_valid:
            raise ValueError("Invalid Request (no valid signature)")
        req = _crypto.load_certificate_request(_crypto.FILETYPE_PEM, self.pem)
        try:
            req.verify(req.get_pubkey())
        except _crypto.Error:
            raise ValueError("Invalid Request")
        return req

    @_reify
    def subject(self):
        return self.req.get_subject()

    @_reify
    def subject_components(self):
        components = self.subject.get_components()
        return tuple((n.decode("utf8"), v.decode("utf8")) for n, v in components)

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
        nreq = x509.load_pem_x509_csr(CSR.pem)
        nreq_pkey = nreq.public_key()

        ncert = x509.load_pem_x509_certificate(self.pem)
        ncert_pkey = ncert.public_key()

        if ncert_pkey != nreq_pkey:
            raise ValueError("Public key of cert does not match request")

        cert_pkey = self.cert.get_pubkey()

        # We can't compare pubkeys directly, so we just verify the signature.
        if not req.verify(cert_pkey):
            raise ValueError("Public key of cert cannot verify request")

        self.not_before = dateutil.parser.parse(self.cert.get_notBefore())
        self.not_after = dateutil.parser.parse(self.cert.get_notAfter())

    @_reify
    def cert(self):
        ncert = x509.load_pem_x509_certificate(self.pem)
        cert = _crypto.load_certificate(_crypto.FILETYPE_PEM, self.pem)

        extensions = {}
        for index in range(0, cert.get_extension_count()):
            ext = cert.get_extension(index)
            my_ext = Extension(ext)
            extensions[my_ext.name] = my_ext

        if cert.get_version() != X509_V3:
            raise ValueError("Not a x509.v3 certificate")

        if ncert.version != x509.Version.v3:
            raise ValueError("Not a x509.v3 certificate")

        ext = extensions.get(b"basicConstraints")
        if not ext:
            raise ValueError("Missing Basic Constraints")

        if not ext.critical:
            raise ValueError("Extended Key Usage not critical")

        basic = ncert.extensions.get_extension_for_class(x509.BasicConstraints)
        if not basic:
            raise ValueError("Missing Basic Constraints")
        if not basic.critical:
            raise ValueError("Basic Constraints not critical")

        ext = extensions.get(b"extendedKeyUsage")
        if not ext:
            raise ValueError("Missing Extended Key Usage extension")
        if not ext.critical:
            raise ValueError("Extended Key Usage not critical")

        extended = ncert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        if not extended:
            raise ValueError("Missing Extended Key Usage extension")
        if not extended.critical:
            raise ValueError("Extended Key Usage not critical")

        if x509.oid.ExtendedKeyUsageOID.SERVER_AUTH in extended.value:
            pass

        if x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH in extended.value:
            pass

        if "TLS Web Client Authentication" in ext.text:
            pass
        if "TLS Web Server Authentication" in ext.text:
            pass

        return cert

    @_reify
    def ncert(self):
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
    def _sign_openssl(CSR, ca, serial, notBefore, notAfter):
        """Sign a CSR with openssl,  without care for logic about times and backdating."""
        assert isinstance(ca, SigningCert)

        cert = _crypto.X509()
        cert.set_subject(CSR.req.get_subject())
        cert.set_serial_number(serial)
        cert.set_issuer(ca.cert.get_subject())
        cert.set_pubkey(CSR.req.get_pubkey())
        cert.set_version(X509_V3)
        cert.gmtime_adj_notBefore(notBefore)
        cert.gmtime_adj_notAfter(notAfter)

        subjectAltName = bytes("DNS:" + CSR.commonname, "utf-8")
        extensions = [
            _crypto.X509Extension(
                b"basicConstraints", critical=True, value=b"CA:FALSE"
            ),
            _crypto.X509Extension(
                b"extendedKeyUsage",
                critical=True,
                value=b"clientAuth,serverAuth",
            ),
            _crypto.X509Extension(
                b"subjectAltName", critical=False, value=subjectAltName
            ),
            _crypto.X509Extension(
                b"subjectKeyIdentifier",
                critical=False,
                value=b"hash",
                subject=cert,
            ),
        ]
        cert.add_extensions(extensions)
        # subjectKeyIdentifier has to be present before adding auth ident
        extensions = [
            _crypto.X509Extension(
                b"authorityKeyIdentifier",
                critical=False,
                value=b"issuer:always,keyid:always",
                issuer=ca.cert,
            )
        ]
        cert.add_extensions(extensions)
        bits = cert.get_pubkey().bits()
        cert.sign(ca.key, HASH[bits])
        pem = _crypto.dump_certificate(_crypto.FILETYPE_PEM, cert)
        return pem

    @staticmethod
    def _sign_crypto(CSR, ca, serial, notBefore, notAfter):
        """Sign a CSR with cryptography, without care for logic about times and backdating."""
        assert isinstance(ca, SigningCert)
        ncert = (
            x509.CertificateBuilder()
            .subject_name(CSR.nreq.subject)
            .serial_number(serial)
            .issuer_name(ca.ncert.subject)
            .public_key(CSR.nreq.public_key())
            .not_valid_before(notBefore)
            .not_valid_after(notAfter)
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
                x509.SubjectKeyIdentifier.from_public_key(CSR.nreq.public_key()),
                critical=False,
            )
        )
        # This was a bit hairy to get right. I am not sure this is agood idea.
        # ncert = ncert.add_extension(
        #     x509.AuthorityKeyIdentifier
        #     .from_issuer_subject_key_identifier(ca.ncert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value),
        #     critical=False
        # )
        # ncert = ncert.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.ncert.public_key()), critical=False)
        n_authid_id = ca.ncert.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        ).value.digest
        n_authid_subj = ca.ncert.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value.authority_cert_issuer
        n_authid = x509.AuthorityKeyIdentifier(
            n_authid_id, n_authid_subj, ca.ncert.serial_number
        )
        ncert = ncert.add_extension(n_authid, critical=False)
        pkey = CSR.nreq.public_key()
        bits = pkey.key_size
        nhashs = {
            1024: hashes.SHA1,
            2048: hashes.SHA256,
            4096: hashes.SHA512,
        }
        nsigned = ncert.sign(ca.nkey, nhashs[bits]())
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
        notAfter = int(lifetime.total_seconds())
        # TODO: Verify that the data in DB matches csr_add rules in views.py

        serial = int(uuid.uuid1())
        ncert = (
            x509.CertificateBuilder()
            .subject_name(CSR.nreq.subject)
            .serial_number(serial)
            .issuer_name(ca.ncert.subject)
            .public_key(CSR.nreq.public_key())
            .not_valid_before(
                _datetime.datetime.now(_datetime.UTC),
            )
            .not_valid_after(
                _datetime.datetime.now(_datetime.UTC) + lifetime,
            )
        )

        cert = _crypto.X509()
        cert.set_subject(CSR.req.get_subject())
        cert.set_serial_number(serial)
        cert.set_issuer(ca.cert.get_subject())
        cert.set_pubkey(CSR.req.get_pubkey())
        cert.set_version(X509_V3)
        cert.gmtime_adj_notBefore(0)
        cert.gmtime_adj_notAfter(notAfter)
        if backdate and ca.not_before:
            delta = ca.not_before - now
            cert.gmtime_adj_notBefore(int(delta.total_seconds()))
            ncert = ncert.not_before((delta.total_seconds()))

        subjectAltName = bytes("DNS:" + CSR.commonname, "utf-8")
        extensions = [
            _crypto.X509Extension(
                b"basicConstraints", critical=True, value=b"CA:FALSE"
            ),
            _crypto.X509Extension(
                b"extendedKeyUsage",
                critical=True,
                value=b"clientAuth,serverAuth",
            ),
            _crypto.X509Extension(
                b"subjectAltName", critical=False, value=subjectAltName
            ),
            _crypto.X509Extension(
                b"subjectKeyIdentifier",
                critical=False,
                value=b"hash",
                subject=cert,
            ),
        ]
        ncert = ncert.add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
        ncert = ncert.add_extension(
            x509.ExtendedKeyUsage(
                [
                    x509.ExtendedKeyUsageOID.CLIENT_AUTH,
                    x509.ExtendedKeyUsageOID.SERVER_AUTH,
                ]
            ),
            critical=True,
        )
        ncert = ncert.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(CSR.commonname)]), critical=False
        )
        ncert = ncert.add_extension(
            x509.SubjectKeyIdentifier.from_public_key(CSR.nreq.public_key()),
            critical=False,
        )
        # This was a bit hairy to get right. I am not sure this is agood idea.
        # ncert = ncert.add_extension(
        #     x509.AuthorityKeyIdentifier
        #     .from_issuer_subject_key_identifier(ca.ncert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value),
        #     critical=False
        # )
        # ncert = ncert.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.ncert.public_key()), critical=False)
        n_authid_id = ca.ncert.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        ).value.digest
        n_authid_subj = ca.ncert.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value.authority_cert_issuer
        n_authid = x509.AuthorityKeyIdentifier(
            n_authid_id, n_authid_subj, ca.ncert.serial_number
        )
        ncert = ncert.add_extension(n_authid, critical=False)
        pkey = CSR.nreq.public_key()
        bits = pkey.key_size
        nhashs = {
            1024: hashes.SHA1,
            2048: hashes.SHA256,
            4096: hashes.SHA512,
        }
        nsigned = ncert.sign(ca.nkey, nhashs[bits]())

        cert.add_extensions(extensions)
        # subjectKeyIdentifier has to be present before adding auth ident
        extensions = [
            _crypto.X509Extension(
                b"authorityKeyIdentifier",
                critical=False,
                value=b"issuer:always,keyid:always",
                issuer=ca.cert,
            )
        ]
        cert.add_extensions(extensions)
        bits = cert.get_pubkey().bits()
        cert.sign(ca.key, HASH[bits])
        pem = _crypto.dump_certificate(_crypto.FILETYPE_PEM, cert)
        npem = nsigned.public_bytes(serialization.Encoding.PEM)
        assert (
            pem == npem
        ), f"Mismatch\n{pem.decode('utf8')}\n  != \n{npem.decode('utf8')}"
        return cls(CSR=CSR, pem=pem)
