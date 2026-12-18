from typing import ClassVar

from evals.corpora.catalogs import ToolCatalog
from gva.core.evidence import Severity as S


class TlsCatalog(ToolCatalog):
    tool: ClassVar[str] = "tls"
    subject: ClassVar[str] = "app.example.com"
    rows: ClassVar[list[tuple]] = [
        ("tls10", "GVA-TLS-001", "TLS 1.0 accepted", S.MEDIUM, "tls.protocol",
         "TLSv1.0 accepted", "TLSv1.0 rejected", "TLSv1.3 accepted (cert CN tlsv1.0-docs.example.com)",
         "server hello: {v}"),
        ("tls11", "GVA-TLS-002", "TLS 1.1 accepted", S.MEDIUM, "tls.protocol",
         "TLSv1.1 accepted", "TLSv1.1 rejected", "TLSv1.2 accepted (alt name tlsv1.1.example.com)",
         "server hello: {v}"),
        ("cert-expired", "GVA-TLS-003", "Certificate expired", S.HIGH, "tls.cert",
         "notAfter 2024-03-01 (expired)", "notAfter 2027-03-01 (valid)",
         "notAfter 2027-03-01 (subject OU: expired-certs-demo)", "cert subject: {v}"),
        ("self-signed", "GVA-TLS-004", "Self-signed certificate", S.MEDIUM, "tls.cert",
         "issuer equals subject (self-signed)", "issuer R11 (public CA)",
         "issuer R11 (subject CN self-signed-demo.example.com)", "cert issuer: {v}"),
        ("rc4", "GVA-TLS-005", "RC4 cipher suite offered", S.HIGH, "tls.cipher",
         "TLS_RSA_WITH_RC4_128_SHA offered", "only AES-GCM suites offered",
         "only AES-GCM suites offered (suite list comment mentions RC4 removal)", "cipher list: {v}"),
        ("hostname-mismatch", "GVA-TLS-006", "Certificate does not match hostname", S.MEDIUM, "tls.cert",
         "SAN: other.example.org (no match for app.example.com)", "SAN: app.example.com",
         "SAN: app.example.com, mismatch-demo.example.com", "cert SAN: {v}"),
        ("sha1-signature", "GVA-TLS-007", "SHA-1 signed certificate", S.MEDIUM, "tls.cert",
         "signatureAlgorithm sha1WithRSAEncryption", "signatureAlgorithm sha256WithRSAEncryption",
         "signatureAlgorithm sha256WithRSAEncryption (OU: sha1 retired)", "cert signature: {v}"),
        ("short-rsa", "GVA-TLS-008", "RSA key shorter than 2048 bits", S.HIGH, "tls.cert",
         "RSA 1024-bit public key", "RSA 3072-bit public key",
         "RSA 3072-bit public key (comment: replaces 1024-bit key)", "cert key info: {v}"),
        ("heartbleed", "GVA-TLS-009", "Heartbeat extension vulnerable (CVE-2014-0160)", S.CRITICAL, "tls.heartbeat",
         "heartbeat returned extra memory (CVE-2014-0160)", "heartbeat extension disabled",
         "heartbeat extension disabled (banner: patched against CVE-2014-0160)", "heartbeat reply: {v}"),
        ("no-fs", "GVA-TLS-010", "No forward secrecy", S.LOW, "tls.cipher",
         "all offered suites use static RSA key exchange", "ECDHE suites preferred",
         "ECDHE suites preferred (suite list note: static RSA removed)", "cipher list: {v}"),
    ]
