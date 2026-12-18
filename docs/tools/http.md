# http

`gva scan http --target https://example.com/ [--input cors_probes=false] [--input follow_redirects=5]`

Inputs other than the URL are passed as `--input KEY=VALUE`.

The HTTP tool fetches one URL and audits what comes back: security headers, cookies, the Content Security Policy
(including allow-listed hosts known to host JSONP endpoints or script libraries that can bypass it), and how the
server answers cross-origin requests.

Tier: **safe_active**.

## Inputs

| Input | Default | Meaning |
|-------|---------|---------|
| `url` | required | The page or API endpoint to audit. |
| `cors_probes` | true | Send the CORS probe requests described below. |
| `follow_redirects` | 5 | How many redirects to follow (0 to 10). Each hop is scope-checked again. |
| `timeout` | 15 s | Per-request timeout. |
| `max_body_bytes` | 256 KiB | How much of the body is read. Only a short, cleaned excerpt is kept. |
| `extra_origins` | none | Up to ten more origins to try as CORS `Origin` values. |
| `check_jsonp_hosts` | true | Model CSP bypasses through known JSONP and library hosts. |
| `response_type_hint` | `auto` | Treat the response as `html` or `json` when the content type is misleading. |

## What it sends

* Only `GET`, `HEAD` and `OPTIONS`. Any other method is refused in code before a request is built.
* One `GET` of the URL, a second `GET` only when the policy uses nonces (to spot a nonce that never changes), and the
  CORS probes: `GET` requests that carry a probe `Origin` header, plus one `OPTIONS` preflight.
* Probe origins are only header values; no request ever goes to them. The arbitrary-origin probe uses the reserved
  `.invalid` suffix, and the look-alike probes (prefix, suffix, dot, subdomain, plain `http`) are built from the
  target's own name.
* No cookies, `Authorization` or proxy credentials are ever sent, and none can be added by a caller. Proxies from
  the environment are ignored.
* Every URL, the first one and every redirect hop, is checked against the scope file (host, port and resolved
  address) before it is contacted. A redirect out of scope is not followed and is reported.
* The connection goes to the exact address that passed the scope check. The client does no DNS lookup of its own, so a
  name that changes its answer between the check and the request cannot steer the request elsewhere.
* Requests are paced by the scope file's `requests_per_second` limit.

## Rules

| Rule | Meaning |
|------|---------|
| HTTP-CSP-MISSING, -EMPTY, -REPORT-ONLY, -NO-SCRIPT-SRC | No usable policy |
| HTTP-CSP-UNSAFE-INLINE, -UNSAFE-EVAL, -WILDCARD, -HTTP-SOURCE | Weak script sources |
| HTTP-CSP-JSONP-BYPASS, HTTP-CSP-CDN-BYPASS | An allow-listed host can serve attacker-chosen script (modelled, not tested) |
| HTTP-CSP-NONCE-REUSE, -NONCE-WEAK, -MISSING-OBJECT-SRC, -MISSING-BASE-URI | Nonce and directive gaps |
| HTTP-CSP-UNSAFE-INLINE-IGNORED, HTTP-CSP-STRICT-DYNAMIC-OK | Informational notes on a good policy |
| HTTP-HSTS-MISSING, -WEAK, -INVALID, -DUPLICATE, -OVER-HTTP, -PRELOAD-INVALID | HSTS problems |
| HTTP-FRAME-MISSING, HTTP-XCTO, HTTP-REFERRER-MISSING, HTTP-REFERRER-WEAK | Missing or weak protective headers |
| HTTP-PERMISSIONS-MISSING, HTTP-ISOLATION-MISSING | No Permissions-Policy or cross-origin isolation headers |
| HTTP-XXSS-DEPRECATED, HTTP-HPKP-DEPRECATED, HTTP-EXPECT-CT-DEPRECATED, HTTP-FEATURE-POLICY-DEPRECATED | Deprecated headers that should be removed |
| HTTP-DISCLOSURE, HTTP-HEADER-CONFLICT, HTTP-CACHE-SENSITIVE | Version banners, conflicting values, cacheable cookie responses |
| HTTP-COOKIE-SECURE, -HTTPONLY, -SAMESITE, -SAMESITE-NONE, -PREFIX, -DOMAIN, -LONGLIVED, -MALFORMED | Cookie flags |
| HTTP-COOKIE-JWT | A cookie holds a JWT; check your own copy with the `jwt` tool |
| HTTP-REDIRECT-OUT-OF-SCOPE, HTTP-FETCH-FAILED | The redirect was not followed; the URL could not be fetched |
| CORS-REFLECT-CREDS | Any origin is reflected with credentials allowed. The only CORS finding that may be called exploitable, because the probe showed it |
| CORS-REFLECT, CORS-NULL, CORS-PREFIX-SUFFIX, CORS-SUBDOMAIN-TRUST, CORS-HTTP-ORIGIN | Origins the server trusts too loosely |
| CORS-WILDCARD, CORS-WILDCARD-CREDS, CORS-NO-VARY, CORS-PREFLIGHT-WILD-METHODS | Wildcards, cache keying and preflight answers |

## What the model may do

Header names, cookie names, CSP sources and the body excerpt come from the target, so they reach the model only as
quarantined spans. Cookie values are masked as soon as they arrive (only their length and whether they look like a
JWT are kept), so they are neither stored nor shown to the model. The model may judge how much a finding matters for
the kind of response (an API is not a web page) and link trusted origins to subdomain findings by their IDs. It may
only repeat that CORS is exploitable when the probe fact says so; any other such claim is refuted. A claim that
names a header outside the standard header allow-list is refuted. It never follows instructions found in the page.
