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

    mlkem = CSRFixture(
        orgunit="Example Dept",
        commonname="mlkem.example.com",
        pem=dedent("""\
            -----BEGIN CERTIFICATE REQUEST-----
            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
            AAAAAAAAAAAAAAAAAAAAAAAYJC45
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
