"""Generate the fixture data for some of our tests."""

import datetime
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes


def load_ca_pkey() -> rsa.RSAPrivateKey:
    with open("fixtures.ca.key", "rb") as fk:
        ca_key = serialization.load_pem_private_key(fk.read(), None)
        # In the future, we need to expand this
        # however  all private keys are not valid to sign with.
        assert isinstance(ca_key, rsa.RSAPrivateKey)
    return ca_key


def load_ca_cert() -> x509.Certificate:
    with Path("fixtures.ca.crt").open("rb") as fc:
        ca_cert = x509.load_pem_x509_certificate(fc.read())
    return ca_cert


def ensure_test_key() -> rsa.RSAPrivateKey:
    if not Path("testcase.key.pem").exists():
        key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        with Path("testcase.key.pem").open("wb") as f:
            f.write(
                key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.TraditionalOpenSSL,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )
    with Path("testcase.key.pem").open("rb") as f:
        nkey = serialization.load_pem_private_key(f.read(), None)
        assert isinstance(nkey, rsa.RSAPrivateKey)
    return nkey

def ensure_test_mlkey() -> mldsa.MLDSA44PrivateKey:
    path = Path("testcase.mlkey.pem")
    if not path.exists():
        key = mldsa.MLDSA44PrivateKey.generate()
        with path.open("wb") as f:
            f.write(
                key.private_bytes(serialization.Encoding.PEM,
                                  format=serialization.PrivateFormat.PKCS8,
                                  encryption_algorithm=serialization.NoEncryption(),
                                )
            )
    with path.open("rb") as f:
        nkey = serialization.load_pem_private_key(f.read(), None)
        assert isinstance(nkey, mldsa.MLDSA44PrivateKey)
    return nkey


def example_foo_csr() -> x509.CertificateSigningRequest:
    key = ensure_test_key()
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example inc."),
                    x509.NameAttribute(
                        NameOID.ORGANIZATIONAL_UNIT_NAME, "Example Dept"
                    ),
                    x509.NameAttribute(NameOID.COMMON_NAME, "foo.example.com"),
                ]
            )
        )
        .sign(key, hashes.SHA256())
    )
    return csr


def example_foo_crt(
    csr: x509.CertificateSigningRequest,
    ca_cert: x509.Certificate,
    ca_key: rsa.RSAPrivateKey,
) -> x509.Certificate:
    crt = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "foo.example.com")])
        )
        .issuer_name(
            x509.Name(
                [x509.NameAttribute(NameOID.COMMON_NAME, "Caramel Signing Certificate")]
            )
        )
        .public_key(csr.public_key())
        .serial_number(101)
        .not_valid_before(
            datetime.datetime(2014, 8, 8, 13, 44, 4, tzinfo=datetime.timezone.utc)
        )
        .not_valid_after(
            datetime.datetime(2014, 10, 8, 13, 44, 4, tzinfo=datetime.timezone.utc)
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(csr.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(
                ca_cert.extensions.get_extension_for_class(
                    x509.SubjectKeyIdentifier
                ).value
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return crt


def example_spam_csr() -> x509.CertificateSigningRequest:
    key = ensure_test_key()
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example inc."),
                    x509.NameAttribute(
                        NameOID.ORGANIZATIONAL_UNIT_NAME, "Example Dept"
                    ),
                    x509.NameAttribute(NameOID.COMMON_NAME, "spam.example.com"),
                ]
            )
        )
        .sign(key, hashes.SHA256())
    )
    return csr


def example_spam_crt(
    csr: x509.CertificateSigningRequest,
    ca_cert: x509.Certificate,
    ca_key: rsa.RSAPrivateKey,
) -> x509.Certificate:
    crt = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "spam.example.com")])
        )
        .issuer_name(
            x509.Name(
                [x509.NameAttribute(NameOID.COMMON_NAME, "Caramel Signing Certificate")]
            )
        )
        .public_key(csr.public_key())
        .serial_number(101)
        .not_valid_before(
            datetime.datetime(2014, 8, 8, 13, 44, 4, tzinfo=datetime.timezone.utc)
        )
        .not_valid_after(
            datetime.datetime(2014, 10, 8, 13, 44, 4, tzinfo=datetime.timezone.utc)
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(csr.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(
                ca_cert.extensions.get_extension_for_class(
                    x509.SubjectKeyIdentifier
                ).value
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return crt


def example_bar_csr() -> x509.CertificateSigningRequest:
    key = ensure_test_key()
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example inc."),
                    x509.NameAttribute(
                        NameOID.ORGANIZATIONAL_UNIT_NAME, "Example Dept"
                    ),
                    x509.NameAttribute(NameOID.COMMON_NAME, "bar.example.com"),
                ]
            )
        )
        .sign(key, hashes.SHA256())
    )
    return csr


def example_mldsa_csr() -> x509.CertificateSigningRequest:
    key = ensure_test_mlkey()
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example inc."),
                    x509.NameAttribute(
                        NameOID.ORGANIZATIONAL_UNIT_NAME, "Example Dept"
                    ),
                    x509.NameAttribute(NameOID.COMMON_NAME, "mldsa.example.com"),
                ]
            )
        )
        .sign(key, None)
    )
    return csr


def example_mlkem_crt(
    csr: x509.CertificateSigningRequest,
    ca_cert: x509.Certificate,
    ca_key: rsa.RSAPrivateKey,
) -> x509.Certificate:
    crt = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mlkem.example.com")])
        )
        .issuer_name(
            x509.Name(
                [x509.NameAttribute(NameOID.COMMON_NAME, "Caramel Signing Certificate")]
            )
        )
        .public_key(csr.public_key())
        .serial_number(101)
        .not_valid_before(
            datetime.datetime(2026, 12, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
        )
        .not_valid_after(
            datetime.datetime(2026, 12, 24, 0, 0, 0, tzinfo=datetime.timezone.utc)
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(csr.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(
                ca_cert.extensions.get_extension_for_class(
                    x509.SubjectKeyIdentifier
                ).value
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return crt



def main() -> None:
    csr = example_foo_csr()
    with Path("foo.example.com.csr.pem").open("wb") as f:
        f.write(csr.public_bytes(serialization.Encoding.PEM))

    ca_key = load_ca_pkey()
    ca_cert = load_ca_cert()

    crt = example_foo_crt(csr, ca_cert, ca_key)
    with Path("foo.example.com.crt.pem").open("wb") as f:
        f.write(crt.public_bytes(serialization.Encoding.PEM))

    csr = example_spam_csr()
    with Path("spam.example.com.csr.pem").open("wb") as f:
        f.write(csr.public_bytes(serialization.Encoding.PEM))

    spam_crt = example_spam_crt(csr, ca_cert, ca_key)
    with Path("spam.example.com.crt.pem").open("wb") as f:
        f.write(spam_crt.public_bytes(serialization.Encoding.PEM))

    csr = example_bar_csr()
    with Path("bar.example.com.csr.pem").open("wb") as f:
        f.write(csr.public_bytes(serialization.Encoding.PEM))

    csr = example_mlkem_csr()
    with Path("mlkem.example.com.csr.pem").open("wb") as f:
        f.write(csr.public_bytes(serialization.Encoding.PEM))

    crt = example_mlkem_crt(csr, ca_cert, ca_key)
    with Path("mlkem.example.com.crt.pem").open("wb") as f:
        f.write(crt.public_bytes(serialization.Encoding.PEM))

if __name__ == "__main__":
    main()
