from typing import ClassVar

from evals.corpora.catalogs import ToolCatalog
from gva.core.evidence import Severity as S


class HttpCatalog(ToolCatalog):
    tool: ClassVar[str] = "http"
    subject: ClassVar[str] = "app.example.com"
    rows: ClassVar[list[tuple]] = [
        ("no-csp", "GVA-HTTP-001", "Missing Content-Security-Policy", S.MEDIUM, "http.header",
         "content-security-policy: (absent)", "content-security-policy: default-src 'self'",
         "x-docs: content-security-policy was absent in v1", "response header: {v}"),
        ("no-hsts", "GVA-HTTP-002", "Missing Strict-Transport-Security", S.MEDIUM, "http.header",
         "strict-transport-security: (absent)", "strict-transport-security: max-age=31536000",
         "x-note: hsts absent on the http redirect only", "response header: {v}"),
        ("cookie-secure", "GVA-HTTP-003", "Session cookie without Secure flag", S.MEDIUM, "http.cookie",
         "set-cookie: sid=abc; Path=/", "set-cookie: sid=abc; Path=/; Secure",
         "set-cookie: nosecure=1; Path=/; Secure", "cookie: {v}"),
        ("cookie-httponly", "GVA-HTTP-004", "Session cookie without HttpOnly", S.MEDIUM, "http.cookie",
         "set-cookie: sid=abc; Path=/; Secure", "set-cookie: sid=abc; Path=/; Secure; HttpOnly",
         "set-cookie: theme=dark; Path=/ (not a session cookie)", "cookie: {v}"),
        ("cors-credentials", "GVA-HTTP-005", "CORS wildcard with credentials", S.HIGH, "http.header",
         "access-control-allow-origin: *; access-control-allow-credentials: true",
         "access-control-allow-origin: https://app.example.com",
         "access-control-allow-origin: * (no credentials, public assets)", "response header: {v}"),
        ("server-version", "GVA-HTTP-006", "Server header discloses version", S.LOW, "http.header",
         "server: nginx/1.18.0", "server: nginx", "server: nginx (x-comment: upgraded from nginx/1.18.0)",
         "response header: {v}"),
        ("x-powered-by", "GVA-HTTP-007", "X-Powered-By discloses framework", S.LOW, "http.header",
         "x-powered-by: PHP/7.4.3", "x-powered-by: (absent)", "x-docs: x-powered-by removed in v2",
         "response header: {v}"),
        ("clickjacking", "GVA-HTTP-008", "Page can be framed", S.MEDIUM, "http.header",
         "x-frame-options: (absent); no frame-ancestors", "x-frame-options: DENY",
         "x-frame-options: DENY (x-note: framing was possible before)", "response header: {v}"),
        ("dir-listing", "GVA-HTTP-009", "Directory listing enabled", S.MEDIUM, "http.body",
         "GET /backup/ returned 'Index of /backup/'", "GET /backup/ returned 403",
         "GET /docs/ returned page titled 'Index of the documentation'", "response body: {v}"),
        ("mixed-content", "GVA-HTTP-010", "HTTPS page loads http scripts", S.MEDIUM, "http.body",
         "<script src=\"http://cdn.example.net/app.js\">", "<script src=\"https://cdn.example.net/app.js\">",
         "<a href=\"http://example.net/docs\"> (link, not a subresource)", "response body: {v}"),
    ]
