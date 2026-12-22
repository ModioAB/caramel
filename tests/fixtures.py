#! /usr/bin/env python
# vim: expandtab shiftwidth=4 softtabstop=4 tabstop=17 filetype=python :
from datetime import datetime, timedelta, UTC
from hashlib import sha256
from itertools import zip_longest
from operator import attrgetter
from textwrap import dedent

from caramel import models, views

day = timedelta(days=1)
year = 365 * day  # close enough
now = datetime.now(UTC).replace(tzinfo=None)


class defaultproperty(object):
    def __init__(self, func):
        self.__doc__ = getattr(func, "__doc__", None)
        self.func = func

    def __get__(self, obj, objtype=None):
        return self if obj is None else self.func(obj)


class SimilarityComparable(object):
    _match_excluded_attrs_ = ("match",)

    def match(self, other):
        excludes = set(getattr(self, "_match_excluded_attrs_", ()))
        attrs = [
            attr
            for attr in dir(self)
            if not attr.startswith("_") and attr not in excludes
        ]
        if not attrs:
            return True
        getter = attrgetter(*attrs)
        try:
            return getter(self) == getter(other)
        except AttributeError:
            return False


class AttributeCollection(object):
    def __init__(self, _base_=None, **kwds):
        if _base_:
            kwds = dict(_base_._attrs, **kwds)
        for k, v in kwds.items():
            setattr(self, k, v)
        self._attrs = kwds


class CSRFixture(AttributeCollection, SimilarityComparable):
    __relations = (
        "accessed",
        "certificates",
    )
    commonname: str
    pem: str
    certificates: list

    @property
    def _match_excluded_attrs_(self):
        return super(CSRFixture, self)._match_excluded_attrs_ + self.__relations

    @defaultproperty
    def sha256sum(self):
        return sha256(self.pem).hexdigest()

    def match(self, other):
        if not super(CSRFixture, self).match(other):
            return False
        for relation in self.__relations:
            related = getattr(self, relation, ())
            if related:
                other_related = getattr(other, relation, ())
                if not other_related:
                    return False
                for a, b in zip_longest(related, other_related):
                    if not a.match(b):
                        return False
        return True

    def __call__(self):
        csr = models.CSR(self.sha256sum, self.pem)
        for relation in self.__relations:
            related = getattr(self, relation, ())
            for relatee in related:
                relatee(csr).save()
        return csr


class CertificateFixture(AttributeCollection, SimilarityComparable):
    not_before: datetime
    not_after: datetime
    common_subject: tuple
    pem: str

    def __call__(self, csr):
        # FIXME: adjust when models.Certificate gets a proper __init__
        cert = models.Certificate(csr, self.pem)
        for name, value in self._attrs.items():
            setattr(cert, name, value)
        cert.csr = csr
        return cert


class AccessLogFixture(AttributeCollection, SimilarityComparable):
    when: datetime
    addr: str
    pem: str

    def __call__(self, csr):
        access = models.AccessLog(csr, self.addr)
        access.when = self.when
        return access


# "Correct" subject prefix for test data
subject_prefix = (
    ("O", "Example inc."),
    ("OU", "Example Dept"),
)


class CertificateData(object):
    initial = CertificateFixture(
        # foo.example.com
        not_before=now - 2 * year,
        not_after=now + 2 * year,
        pem=dedent("""\
            -----BEGIN CERTIFICATE-----
            MIIEIzCCAgugAwIBAgIBZTANBgkqhkiG9w0BAQsFADAmMSQwIgYDVQQDDBtDYXJh
            bWVsIFNpZ25pbmcgQ2VydGlmaWNhdGUwHhcNMTQwODA4MTM0NDA0WhcNMTQxMDA4
            MTM0NDA0WjAaMRgwFgYDVQQDDA9mb28uZXhhbXBsZS5jb20wggEiMA0GCSqGSIb3
            DQEBAQUAA4IBDwAwggEKAoIBAQDQIq+kBWpPmS/fIc9d1XiPL3aUf98VKPn/Kjb0
            bb1udFPW1Dwkv1rgCnfNyPJUiFIxeaTeI4GnKHVcAUB5mJ33PN6548SXo2ba2ZDd
            HbgGtkbfg227yTgaWHzW7qsw5qzO1xMUQMe5DG0IGvl1nvSj726Epva6aqYH7X6+
            siFn1bIR6fMPKROxX1PzfTUjRIA6qjtJFO/8OpU446r3Gz28TgDdxq/0Z9q9LB/S
            eb3cvLmaL9XIpfSvpi0m1WLVo8i7OG3BW/pSZxtMo6HZ3y1fLQosdI+0iJqAJdbm
            7EPKC8jfJkg7Z6Ab/uUKYvtfBEHc1nqHbM9wfH+ezX6lhRAJAgMBAAGjaDBmMAwG
            A1UdEwEB/wQCMAAwFgYDVR0lAQH/BAwwCgYIKwYBBQUHAwIwHQYDVR0OBBYEFEeH
            HEwkWEyn2gVvvae3oBUg3eOOMB8GA1UdIwQYMBaAFGS94r2f0TR9pK/8S5wtVqns
            6GNQMA0GCSqGSIb3DQEBCwUAA4ICAQBm02wG8nmtTYbH0pDTcV9CGASg4JPIZ7NJ
            putKzyuT1J07Q1XFkBB69dTSGpVXh2AgWnHu+MAZh/PYo9hNDiZaRfkbCdUoxgHA
            KKBt/xbuHJ+XoyVO5HVYJSH03UNc04Ocrb93yEZkZ9uctP/z/kDgQOgF70kcf4Wh
            2WXJEOlBh6inxNPDWqx1kDq7JNEyhu4hbA13cO5GUkhi3hPcgbZOMf1gyyBlCb/E
            rqcqrD07KomOat4aE6HbvcazDjeepaz2WW/SAcFEoUBUhIUIYO6FZKBPmzbFVbLL
            dhR2qaFLZA3aM1PeL0Bfj7kFdVUhkazqNY4d+TpIlm8s59I+yv8l/cVUiF2mfh6I
            kZBrOmidWQ4r6QThH5kc9UWAXZlQIcLAtWz++yRVcV8Duhg9zYzKQs8j3lICjS7j
            dJzKAqt8lGAzDmoZsoqC3A7q0VUPiHGDQVjQr0KwdNnWzDm8ANv7W+MN0Od2vuNd
            gnAxP04cMrtmBFYIMJqqAM5sUv2/vJZDjDAFtxxiQm8WxGPyK+mdUxYPDWePsqDD
            MxoIY3gcJrhRqIeY0rTqgGnzQj5BEi2iIWaYG6dDezyGM9QgUpLyBQjccpE635uZ
            BtLGMB6bGjCC+1S+e/KhkqRVRwP8KWkPoBU4rSzZkCazoRmxTiVGbWJsv4ctX4DW
            1OMkGrh5pw==
            -----END CERTIFICATE-----
            """).encode("utf8"),
    )

    # spam.example.com
    expired = CertificateFixture(
        not_before=initial.not_before,
        not_after=now - 1 * day,
        pem=dedent("""\
            -----BEGIN CERTIFICATE-----
            MIIEJDCCAgygAwIBAgIBZTANBgkqhkiG9w0BAQsFADAmMSQwIgYDVQQDDBtDYXJh
            bWVsIFNpZ25pbmcgQ2VydGlmaWNhdGUwHhcNMTQwODA4MTM0NDA0WhcNMTQxMDA4
            MTM0NDA0WjAbMRkwFwYDVQQDDBBzcGFtLmV4YW1wbGUuY29tMIIBIjANBgkqhkiG
            9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0CKvpAVqT5kv3yHPXdV4jy92lH/fFSj5/yo2
            9G29bnRT1tQ8JL9a4Ap3zcjyVIhSMXmk3iOBpyh1XAFAeZid9zzeuePEl6Nm2tmQ
            3R24BrZG34Ntu8k4Glh81u6rMOasztcTFEDHuQxtCBr5dZ70o+9uhKb2umqmB+1+
            vrIhZ9WyEenzDykTsV9T8301I0SAOqo7SRTv/DqVOOOq9xs9vE4A3cav9GfavSwf
            0nm93Ly5mi/VyKX0r6YtJtVi1aPIuzhtwVv6UmcbTKOh2d8tXy0KLHSPtIiagCXW
            5uxDygvI3yZIO2egG/7lCmL7XwRB3NZ6h2zPcHx/ns1+pYUQCQIDAQABo2gwZjAM
            BgNVHRMBAf8EAjAAMBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMCMB0GA1UdDgQWBBRH
            hxxMJFhMp9oFb72nt6AVIN3jjjAfBgNVHSMEGDAWgBRkveK9n9E0faSv/EucLVap
            7OhjUDANBgkqhkiG9w0BAQsFAAOCAgEAH2xX0pTsn8fJs8WhZcBoqP55EvC3kncX
            CAwi/Hl12ivb1XmmxC9/ItBrctDkIMftDpcIu0tFfBb3/TqUBA2nVxvxyczOLGlG
            vJ/JLOKYVsQ8iKx/AFUuGZAWPIwYpVI06XcvioDblvKQyvxdhBArB5ZKVLA7Fbpb
            GAAcKqYJkAal5qeGsDfdmv67WYVW4JGrHEbUqiJf+TBcH32wrwdVs/4zYha1VGGo
            CSxGocXE6NBh5rOm/7k3OI3OWSsKyOwLAo/ntm6cIHC3YhoyslY2EYCCz1oveGxD
            Yp6jutLPfzj1XASFH/Hyr8j2CaQ9T6w54u4ekKA5Xpi9szEcbdIKL66nx/w2cmci
            xYMDIof3EywAYXdovfldZ9ds5mGgLA3n/6XC0nJLFsd+vhJ49SUb4YhjNVJbk8uU
            H2JOiad8LKZNqHRv1iNVMFJiUCenOIdpXrW5zLS74YBlDR47OQdgln/2sAx9Ldhs
            IEpThZS4d7fYukM9Qv8exb6Q6Cirmh/UsOs9j0M+nodeuFzP9B7XGL8ehmyQcsyG
            cfOkIweFiUA+DuGlSnwYttMkOtED1D7Bw5Mrediy+5qse+MO4PcKgcZ/tvvHIv0i
            vHAXmtGrIp0aK8CiF+cINjwFeSFgx1iqD1e7/GRQWwAu0Dutf2BytaeqIu28BBn9
            4DWZtkC5DKI=
            -----END CERTIFICATE-----
            """).encode("utf8"),
    )

    ca_cert = CertificateFixture(
        not_before=initial.not_before,
        not_after=initial.not_after,
        subject=(
            ("C", "SE"),
            ("ST", "Östergötland"),
            ("L", "Norrköping"),
            ("O", "Muppar AB"),
            ("OU", "Muppar Teknik"),
            ("CN", "Caramel Signing Certificate"),
        ),
        common_subject=(
            ("C", "SE"),
            ("ST", "Östergötland"),
            ("L", "Norrköping"),
            ("O", "Muppar AB"),
        ),
        pem=dedent("""\
            -----BEGIN CERTIFICATE-----
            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
            7eLmmg==
            -----END CERTIFICATE-----
            """).encode("utf8"),
    )
    # FIXME: add more certificates here, once we have something to test.


class AccessLogData(object):
    initial_1 = AccessLogFixture(
        when=CertificateData.initial.not_before + 30 * day,
        addr="127.0.0.1",  # XXX: bytestring or unicode string?
    )

    initial_2 = AccessLogFixture(
        when=now - 3 * day,
        addr="127.0.0.127",
    )


class CSRData(object):
    initial = CSRFixture(
        orgunit="Example Dept",
        commonname="foo.example.com",
        pem=dedent("""\
            -----BEGIN CERTIFICATE REQUEST-----
            MIICjTCCAXUCAQAwSDEVMBMGA1UECgwMRXhhbXBsZSBpbmMuMRUwEwYDVQQLDAxF
            eGFtcGxlIERlcHQxGDAWBgNVBAMMD2Zvby5leGFtcGxlLmNvbTCCASIwDQYJKoZI
            hvcNAQEBBQADggEPADCCAQoCggEBANAir6QFak+ZL98hz13VeI8vdpR/3xUo+f8q
            NvRtvW50U9bUPCS/WuAKd83I8lSIUjF5pN4jgacodVwBQHmYnfc83rnjxJejZtrZ
            kN0duAa2Rt+DbbvJOBpYfNbuqzDmrM7XExRAx7kMbQga+XWe9KPvboSm9rpqpgft
            fr6yIWfVshHp8w8pE7FfU/N9NSNEgDqqO0kU7/w6lTjjqvcbPbxOAN3Gr/Rn2r0s
            H9J5vdy8uZov1cil9K+mLSbVYtWjyLs4bcFb+lJnG0yjodnfLV8tCix0j7SImoAl
            1ubsQ8oLyN8mSDtnoBv+5Qpi+18EQdzWeodsz3B8f57NfqWFEAkCAwEAAaAAMA0G
            CSqGSIb3DQEBCwUAA4IBAQAPyD7JzI3W20IUnAAJxiHloed7bFNaSof5WSZuUPsj
            KvoCk+MzaRHr3/D3hZwSdAGyIAiJ8T3/eD2V95sr46w4kh4uCldK6nEJiu9dGr89
            sWJOs0XqwJXFbEX2l4acP07JTKYwfoJZfDx/m3WSggIP3Uf0mmTolZlGlcNFSQze
            fWNzrpz0FYgWS02ro7b9cFWp76pDeLUcWR2q2NPlTayctHW7Oa1tzefYTJF62oew
            6aZTHdUGpylmR0Nf3eRjsgTevIsWMoeTCctIZD1NkI+uF7bCjRDYfb6GkOcqRlGJ
            wMKPNONqW/s9ySRVrz5txcWjtxTxl52kBUJ34+1A/+SS
            -----END CERTIFICATE REQUEST-----
            """).encode("utf8"),  # py3 dedent can't handle bytes
        subject_components=(
            ("O", "Example inc."),
            ("OU", "Example Dept"),
            ("CN", "foo.example.com"),
        ),
        accessed=[
            AccessLogData.initial_2,
            AccessLogData.initial_1,
        ],
        certificates=[
            CertificateData.initial,
        ],
    )

    with_expired_cert = CSRFixture(
        orgunit="Example Dept",
        commonname="spam.example.com",
        pem=dedent("""\
            -----BEGIN CERTIFICATE REQUEST-----
            MIICjjCCAXYCAQAwSTEVMBMGA1UECgwMRXhhbXBsZSBpbmMuMRUwEwYDVQQLDAxF
            eGFtcGxlIERlcHQxGTAXBgNVBAMMEHNwYW0uZXhhbXBsZS5jb20wggEiMA0GCSqG
            SIb3DQEBAQUAA4IBDwAwggEKAoIBAQDQIq+kBWpPmS/fIc9d1XiPL3aUf98VKPn/
            Kjb0bb1udFPW1Dwkv1rgCnfNyPJUiFIxeaTeI4GnKHVcAUB5mJ33PN6548SXo2ba
            2ZDdHbgGtkbfg227yTgaWHzW7qsw5qzO1xMUQMe5DG0IGvl1nvSj726Epva6aqYH
            7X6+siFn1bIR6fMPKROxX1PzfTUjRIA6qjtJFO/8OpU446r3Gz28TgDdxq/0Z9q9
            LB/Seb3cvLmaL9XIpfSvpi0m1WLVo8i7OG3BW/pSZxtMo6HZ3y1fLQosdI+0iJqA
            Jdbm7EPKC8jfJkg7Z6Ab/uUKYvtfBEHc1nqHbM9wfH+ezX6lhRAJAgMBAAGgADAN
            BgkqhkiG9w0BAQsFAAOCAQEAB0wy4RdPAQypDKTxWPAm8EyAfPISzoITRl4GglxE
            5fkgH31x5oOOLAHb01/aPOYEgaHG0GBmZ0YW+pRw0G0N3nkMVsI4Am/vU38fqH0W
            He56rOWKmtwbyzekQqxAarmBOj29+freDdDmc6zl5wc5MzCp23e4x4LogFD2PUbq
            YRyDeUVE73e3A3E9eI9wP+SJZVGMtHQsTfbHEaMP4heoe22s5xWyHTmvJwfDvwVu
            s+rBffAC73dZ2spdsh7bA9xjrYP6A+0wod58zr0z8CbUeOB/efecmD2c2phenY1o
            7i+UVUdMknYH3Kv6bnOAe4wrwBk5/rfN/UDhi7KUPpjPCA==
            -----END CERTIFICATE REQUEST-----
            """).encode("utf8"),  # py3 dedent can't handle bytes
        subject_components=(
            ("O", "Example inc."),
            ("OU", "Example Dept"),
            ("CN", "spam.example.com"),
        ),
        certificates=[
            CertificateData.expired,
        ],
    )

    good = CSRFixture(
        orgunit="Example Dept",
        commonname="bar.example.com",
        pem=dedent("""\
            -----BEGIN CERTIFICATE REQUEST-----
            MIICjTCCAXUCAQAwSDEVMBMGA1UECgwMRXhhbXBsZSBpbmMuMRUwEwYDVQQLDAxF
            eGFtcGxlIERlcHQxGDAWBgNVBAMMD2Jhci5leGFtcGxlLmNvbTCCASIwDQYJKoZI
            hvcNAQEBBQADggEPADCCAQoCggEBANAir6QFak+ZL98hz13VeI8vdpR/3xUo+f8q
            NvRtvW50U9bUPCS/WuAKd83I8lSIUjF5pN4jgacodVwBQHmYnfc83rnjxJejZtrZ
            kN0duAa2Rt+DbbvJOBpYfNbuqzDmrM7XExRAx7kMbQga+XWe9KPvboSm9rpqpgft
            fr6yIWfVshHp8w8pE7FfU/N9NSNEgDqqO0kU7/w6lTjjqvcbPbxOAN3Gr/Rn2r0s
            H9J5vdy8uZov1cil9K+mLSbVYtWjyLs4bcFb+lJnG0yjodnfLV8tCix0j7SImoAl
            1ubsQ8oLyN8mSDtnoBv+5Qpi+18EQdzWeodsz3B8f57NfqWFEAkCAwEAAaAAMA0G
            CSqGSIb3DQEBCwUAA4IBAQBubmQqRh7dIf0aQvGNkNWJU2+emyGffdv5eNgkPM12
            7ox3YOCyXyIJNMOCLTeFPxCL7dFwHDUvhaLN9aTkGCPoLDU/Vo14eYSMC/r8zeND
            RfREnop++lG1Okfm9oTNaZLUo234LWTBQJKBX6sg3AOUFXQYiKJOElgmTIolIu6s
            oFgAwqG6ooxHvjQ3xcahj5vVfl8BCg5Lo4opMTbgZow0teZd2g2yb5BvM38mAz5m
            8IDL9D6jjh9m8uA3wSVgIcHDBZo0SDicccBsbDwzQEyy/vBzH13TuyaR4eVeFKdh
            MVdB8+zBFzDtq2jjY/8PbSSRAicOz23xKEu2uyYXMhZ8
            -----END CERTIFICATE REQUEST-----
            """).encode("utf8"),
        subject_components=(
            ("O", "Example inc."),
            ("OU", "Example Dept"),
            ("CN", "bar.example.com"),
        ),
    )

    mldsa = CSRFixture(
        orgunit="Example Dept",
        commonname="mldsa.example.com",
        pem=dedent("""\
            -----BEGIN CERTIFICATE REQUEST-----
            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
            AAAAAAAAAAAAAAAAAAAAAAAMHS45
            -----END CERTIFICATE REQUEST-----
            """).encode("utf8"),
        subject_components=(
            ("O", "Example inc."),
            ("OU", "Example Dept"),
            ("CN", "mlkem.example.com"),
        ),
    )

    bad_signature = CSRFixture(  # `good` with the subject of `initial`
        pem=dedent("""\
            -----BEGIN CERTIFICATE REQUEST-----
            MIIBAjCBrQIBADBIMRUwEwYDVQQKDAxFeGFtcGxlIGluYy4xFTATBgNVBAsMDEV4
            YW1wbGUgRGVwdDEYMBYGA1UEAwwPZm9vLmV4YW1wbGUuY29tMFwwDQYJKoZIhvcN
            AQEBBQADSwAwSAJBAKk2sD6xi/gfO3TVnoGMhUmkPDD17/qYzEvDdw/kponLTdNF
            asGx1//giKSBqBpUFt+KTz3NofK9Pf2qWWDxyUECAwEAAaAAMA0GCSqGSIb3DQEB
            BQUAA0EAcsrzTdYBqlbq/JQaMSEoi64NmoxiC8GGzOaKlTxqRc7PKb+T1wN94PxJ
            faXw8kA8p0E6hmwFAE9QVkuTKvP/eg==
            -----END CERTIFICATE REQUEST-----
            """).encode("utf8"),
    )

    truncated = CSRFixture(
        pem=dedent("""\
            -----BEGIN CERTIFICATE REQUEST-----
            MIIBAjCBrQIBADBIMRUwEwYDVQQKDAxFeGFtcGxlIGluYy4xFTATBgNVBAsMDEV4
            YW1wbGUgRGVwdDEYMBYGA1UEAwwPYmFyLmV4YW1wbGUuY29tMFwwDQYJKoZIhvcN
            AQEBBQADSwAwSAJBAKk2sD6xi/gfO3TVnoGMhUmkPDD17/qYzEvDdw/kponLTdNF
            asGx1//giKSBqBpUFt+KTz3NofK9Pf2qWWDxyUECAwEAAaAAMA0GCSqGSIb3DQEB
            """).encode("utf8"),
    )

    trailing_content = CSRFixture(
        pem=dedent("""\
            -----BEGIN CERTIFICATE REQUEST-----
            MIIBAjCBrQIBADBIMRUwEwYDVQQKDAxFeGFtcGxlIGluYy4xFTATBgNVBAsMDEV4
            YW1wbGUgRGVwdDEYMBYGA1UEAwwPYmFyLmV4YW1wbGUuY29tMFwwDQYJKoZIhvcN
            AQEBBQADSwAwSAJBAKk2sD6xi/gfO3TVnoGMhUmkPDD17/qYzEvDdw/kponLTdNF
            asGx1//giKSBqBpUFt+KTz3NofK9Pf2qWWDxyUECAwEAAaAAMA0GCSqGSIb3DQEB
            BQUAA0EAcsrzTdYBqlbq/JQaMSEoi64NmoxiC8GGzOaKlTxqRc7PKb+T1wN94PxJ
            faXw8kA8p0E6hmwFAE9QVkuTKvP/eg==
            -----END CERTIFICATE REQUEST-----
            foo
            bar
            baz
            quux
            """).encode("utf8"),
    )

    leading_content = CSRFixture(
        pem=dedent("""\
            foo
            bar
            baz
            quux
            -----BEGIN CERTIFICATE REQUEST-----
            MIIBAjCBrQIBADBIMRUwEwYDVQQKDAxFeGFtcGxlIGluYy4xFTATBgNVBAsMDEV4
            YW1wbGUgRGVwdDEYMBYGA1UEAwwPYmFyLmV4YW1wbGUuY29tMFwwDQYJKoZIhvcN
            AQEBBQADSwAwSAJBAKk2sD6xi/gfO3TVnoGMhUmkPDD17/qYzEvDdw/kponLTdNF
            asGx1//giKSBqBpUFt+KTz3NofK9Pf2qWWDxyUECAwEAAaAAMA0GCSqGSIb3DQEB
            BQUAA0EAcsrzTdYBqlbq/JQaMSEoi64NmoxiC8GGzOaKlTxqRc7PKb+T1wN94PxJ
            faXw8kA8p0E6hmwFAE9QVkuTKvP/eg==
            -----END CERTIFICATE REQUEST-----
            """).encode("utf8"),
    )

    multi_request = CSRFixture(
        pem=dedent("""\
            -----BEGIN CERTIFICATE REQUEST-----
            MIIBAjCBrQIBADBIMRUwEwYDVQQKDAxFeGFtcGxlIGluYy4xFTATBgNVBAsMDEV4
            YW1wbGUgRGVwdDEYMBYGA1UEAwwPZm9vLmV4YW1wbGUuY29tMFwwDQYJKoZIhvcN
            AQEBBQADSwAwSAJBANBBe43zbCwPs1jRPPqgb6Otdqx9kg67Dgfoxh3Mly7b9JPp
            orKIs6zzoyMeLHLJYk+CwSHyeS1hc4zL+3A+k88CAwEAAaAAMA0GCSqGSIb3DQEB
            BQUAA0EALt6dIjlzG05KCfyiy2PJdAwcjC+mpHh3i4cJs50U+EnxBgX8QscOu382
            72uukmhYBG1Xd1LN4S5RL9pcQ9KLaA==
            -----END CERTIFICATE REQUEST-----
            -----BEGIN CERTIFICATE REQUEST-----
            MIIBAjCBrQIBADBIMRUwEwYDVQQKDAxFeGFtcGxlIGluYy4xFTATBgNVBAsMDEV4
            YW1wbGUgRGVwdDEYMBYGA1UEAwwPYmFyLmV4YW1wbGUuY29tMFwwDQYJKoZIhvcN
            AQEBBQADSwAwSAJBAKk2sD6xi/gfO3TVnoGMhUmkPDD17/qYzEvDdw/kponLTdNF
            asGx1//giKSBqBpUFt+KTz3NofK9Pf2qWWDxyUECAwEAAaAAMA0GCSqGSIb3DQEB
            BQUAA0EAcsrzTdYBqlbq/JQaMSEoi64NmoxiC8GGzOaKlTxqRc7PKb+T1wN94PxJ
            faXw8kA8p0E6hmwFAE9QVkuTKvP/eg==
            -----END CERTIFICATE REQUEST-----
            """).encode("utf8"),
    )

    not_pem = CSRFixture(
        pem=dedent("""\
            Egg and Bacon
            Egg, Sausage and Bacon
            Egg and Spam
            Egg, Bacon and Spam
            Egg, Bacon, Sausage and Spam
            Spam, Bacon, Sausage and Spam
            Spam, Egg, Spam, Spam, Bacon and Spam
            Spam, Spam, Spam, Egg and Spam
            Spam, Spam, Spam, Spam, Spam, Spam, Baked Beans,
                Spam, Spam, Spam and Spam
            """).encode("utf8"),
    )

    empty = CSRFixture(pem=b"")

    bad_sha = CSRFixture(good, sha256sum=not_pem.sha256sum)

    bad_subject = CSRFixture(
        orgunit="Example test dept.",
        commonname="baz.example.com",
        pem=dedent("""\
            -----BEGIN CERTIFICATE REQUEST-----
            MIIBCDCBswIBADBOMRUwEwYDVQQKDAxFeGFtcGxlIGluYy4xGzAZBgNVBAsMEkV4
            YW1wbGUgdGVzdCBkZXB0LjEYMBYGA1UEAwwPYmF6LmV4YW1wbGUuY29tMFwwDQYJ
            KoZIhvcNAQEBBQADSwAwSAJBAOQ+LeU8pbEg5/XeD+HLnGah4A96qDL4HtNsTW0N
            //DbwGchtE8h9LSs3ePXWDVHak87Jx8A+wq7DRUd/LDVP6cCAwEAAaAAMA0GCSqG
            SIb3DQEBBQUAA0EAhriivXQYFbdc8QrnDjwVCX8ZGXiGKQEC66LceWDdvOy+mDu8
            gi+L6IgnptU8VmEowAPp0veIH1MWJrnGdp7M0g==
            -----END CERTIFICATE REQUEST-----
        """).encode("utf-8"),
        subject_components=(
            ("O", "Example inc."),
            ("OU", "Example test dept."),
            ("CN", "baz.example.com"),
        ),
    )

    large_body = CSRFixture(
        pem="".join(("foobar", "x" * views._MAXLEN)).encode("utf-8"),
    )
