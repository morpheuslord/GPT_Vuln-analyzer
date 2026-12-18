"""Mozilla Server Side TLS profiles (guidelines 5.7), the yardstick every TLS finding names."""

from __future__ import annotations

from typing import ClassVar

from pydantic import BaseModel, ConfigDict

from gva.errors import ConfigError

GUIDELINE_VERSION = "5.7"

# Protocols RFC 8996 retired; they are findings under every profile, "old" included.
RFC_8996_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1")

TLS13_SUITES = ("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256")

_INTERMEDIATE_12 = (
    "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305",
    "DHE-RSA-AES128-GCM-SHA256", "DHE-RSA-AES256-GCM-SHA384", "DHE-RSA-CHACHA20-POLY1305",
)  # fmt: skip
_OLD_EXTRA = (
    "ECDHE-ECDSA-AES128-SHA256", "ECDHE-RSA-AES128-SHA256", "ECDHE-ECDSA-AES128-SHA", "ECDHE-RSA-AES128-SHA",
    "ECDHE-ECDSA-AES256-SHA384", "ECDHE-RSA-AES256-SHA384", "ECDHE-ECDSA-AES256-SHA", "ECDHE-RSA-AES256-SHA",
    "DHE-RSA-AES128-SHA256", "DHE-RSA-AES256-SHA256", "AES128-GCM-SHA256", "AES256-GCM-SHA384", "AES128-SHA256",
    "AES256-SHA256", "AES128-SHA", "AES256-SHA", "DES-CBC3-SHA",
)  # fmt: skip

# OpenSSL name -> IANA name for every suite we name anywhere (profiles and well-known weak ones).
OPENSSL_TO_IANA = {
    "ECDHE-ECDSA-AES128-GCM-SHA256": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384": "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305": "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "ECDHE-RSA-CHACHA20-POLY1305": "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "DHE-RSA-AES128-GCM-SHA256": "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    "DHE-RSA-AES256-GCM-SHA384": "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    "DHE-RSA-CHACHA20-POLY1305": "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "ECDHE-ECDSA-AES128-SHA256": "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    "ECDHE-RSA-AES128-SHA256": "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    "ECDHE-ECDSA-AES128-SHA": "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    "ECDHE-RSA-AES128-SHA": "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "ECDHE-ECDSA-AES256-SHA384": "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    "ECDHE-RSA-AES256-SHA384": "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    "ECDHE-ECDSA-AES256-SHA": "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    "ECDHE-RSA-AES256-SHA": "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    "DHE-RSA-AES128-SHA256": "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
    "DHE-RSA-AES256-SHA256": "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    "AES128-GCM-SHA256": "TLS_RSA_WITH_AES_128_GCM_SHA256",
    "AES256-GCM-SHA384": "TLS_RSA_WITH_AES_256_GCM_SHA384",
    "AES128-SHA256": "TLS_RSA_WITH_AES_128_CBC_SHA256",
    "AES256-SHA256": "TLS_RSA_WITH_AES_256_CBC_SHA256",
    "AES128-SHA": "TLS_RSA_WITH_AES_128_CBC_SHA",
    "AES256-SHA": "TLS_RSA_WITH_AES_256_CBC_SHA",
    "DES-CBC3-SHA": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    "RC4-SHA": "TLS_RSA_WITH_RC4_128_SHA",
    "RC4-MD5": "TLS_RSA_WITH_RC4_128_MD5",
    "ECDHE-RSA-RC4-SHA": "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    "NULL-SHA": "TLS_RSA_WITH_NULL_SHA",
    "NULL-MD5": "TLS_RSA_WITH_NULL_MD5",
    "EXP-RC4-MD5": "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
    "ADH-AES128-SHA": "TLS_DH_anon_WITH_AES_128_CBC_SHA",
    "DES-CBC-SHA": "TLS_RSA_WITH_DES_CBC_SHA",
}  # fmt: skip
IANA_TO_OPENSSL = {iana: name for name, iana in OPENSSL_TO_IANA.items()}
IANA_TO_OPENSSL.update({name: name for name in TLS13_SUITES})


class MozillaProfile(BaseModel):
    """One named profile of the Mozilla Server Side TLS guidelines."""

    model_config = ConfigDict(frozen=True)

    name: str
    version: str
    protocols: frozenset[str]
    tls12_ciphers: tuple[str, ...]
    tls13_ciphers: tuple[str, ...]
    min_rsa_bits: int
    min_ec_bits: int
    dh_min_bits: int | None
    cert_max_days: int
    ocsp_stapling: bool
    hsts_min_age: int
    expects_tls13: bool

    def allows_suite(self, name: str) -> bool:
        """True if the suite (OpenSSL or IANA spelling) is on this profile's list."""
        openssl = IANA_TO_OPENSSL.get(name, name)
        return openssl in self.tls12_ciphers or openssl in self.tls13_ciphers


class ProfileCatalog:
    """Looks profiles up by name. An unknown name is a configuration error, never a silent default."""

    _PROFILES: ClassVar[dict[str, MozillaProfile]] = {
        "modern": MozillaProfile(
            name="modern", version=GUIDELINE_VERSION, protocols=frozenset({"TLSv1.3"}), tls12_ciphers=(),
            tls13_ciphers=TLS13_SUITES, min_rsa_bits=2048, min_ec_bits=256, dh_min_bits=None, cert_max_days=90,
            ocsp_stapling=True, hsts_min_age=63_072_000, expects_tls13=True,
        ),
        "intermediate": MozillaProfile(
            name="intermediate", version=GUIDELINE_VERSION, protocols=frozenset({"TLSv1.2", "TLSv1.3"}),
            tls12_ciphers=_INTERMEDIATE_12, tls13_ciphers=TLS13_SUITES, min_rsa_bits=2048, min_ec_bits=256,
            dh_min_bits=2048, cert_max_days=366, ocsp_stapling=True, hsts_min_age=63_072_000, expects_tls13=True,
        ),
        "old": MozillaProfile(
            name="old", version=GUIDELINE_VERSION,
            protocols=frozenset({"TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"}),
            tls12_ciphers=_INTERMEDIATE_12 + _OLD_EXTRA, tls13_ciphers=TLS13_SUITES, min_rsa_bits=2048,
            min_ec_bits=256, dh_min_bits=1024, cert_max_days=366, ocsp_stapling=True, hsts_min_age=63_072_000,
            expects_tls13=False,
        ),
    }  # fmt: skip

    @classmethod
    def get(cls, name: str) -> MozillaProfile:
        try:
            return cls._PROFILES[name]
        except KeyError:
            raise ConfigError(f"unknown TLS profile {name!r}; choose one of {', '.join(cls.names())}") from None

    @classmethod
    def names(cls) -> list[str]:
        return list(cls._PROFILES)
