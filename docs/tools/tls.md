# tls

`gva scan tls --target HOST[:PORT] [--input profile=intermediate] [--input engine=auto] [--input starttls=smtp]`

Inputs other than the target are passed as `--input KEY=VALUE`.

The TLS tool checks which protocols and cipher suites a server accepts, inspects its certificate and chain, reads
OCSP stapling and HSTS, and collects the named vulnerability checks that testssl.sh reports. Everything is judged
against one named Mozilla Server Side TLS profile (`modern`, `intermediate` or `old`, guideline 5.7), and the report
always says which profile and version it used.

Tier: **safe_active**. The tool connects to the target, but only to complete ordinary handshakes.

## Inputs

| Input | Default | Meaning |
|-------|---------|---------|
| `target` | required | A host name, `host:port`, `[IPv6]:port` or an `https://` URL. Credentials and other schemes are refused. |
| `port` | 443 | Used when the target does not carry a port. |
| `profile` | `intermediate` | The Mozilla profile to compare against. An unknown name is an error, never a silent default. |
| `engine` | `auto` | `auto` uses testssl.sh when it is installed and the built-in engine otherwise; `testssl` or `builtin` forces one. |
| `testssl_path` | none | Where testssl.sh lives, if it is not on `PATH` and `GVA_TESTSSL` is not set. |
| `timeout` / `testssl_timeout` | 30 s / 300 s | Per-connection timeout for the built-in engine, whole-run timeout for testssl.sh. |
| `starttls` | none | `smtp`, `imap`, `pop3` or `ftp`. Needs testssl.sh. |
| `legacy_protocols` | `true` | Built-in engine: send one TLS 1.0 and one TLS 1.1 ClientHello to see whether the server still accepts them. Turn it off and both are reported as not tested. |

## Engines and licensing

**testssl.sh** (GPL-2.0) is optional. GVA never imports, vendors or links it: when it is installed, GVA starts it as a
separate program, without a shell, with a clean environment, and reads its JSON output file. The host name is
checked before it is passed, and the address GVA already resolved and scope-checked is handed over with `--ip`, so
testssl.sh talks to the same address the scope allowed. GVA looks for it at `testssl_path`, then `GVA_TESTSSL`, then
on `PATH`. The GVA Docker image bundles it. SSLyze is never used.

**The built-in engine** uses only Python's `ssl` module, so the tool always works. TLS 1.2 and 1.3 are tested with
full handshakes, which never go below TLS 1.2. TLS 1.0 and 1.1 are tested by sending a single ClientHello and reading
the server's first answer: a ServerHello at that version means it is offered, an alert or another version means it is
not. No old-version handshake is ever completed, and the result does not depend on whether the local OpenSSL still
speaks those versions. It cannot do everything testssl.sh does. Each check it cannot perform is listed in the report's skipped checks (and a `TLS-ENGINE-LIMITED` note is
raised), so a missing finding is never read as a pass. Without testssl.sh these are skipped:

* SSLv2 and SSLv3, and any suite the local OpenSSL lacks
* OCSP stapling status and server cipher order
* Heartbleed, ROBOT, Logjam and DH parameter size, POODLE, FREAK, DROWN, BEAST, CRIME and TLS compression, BREACH,
  secure renegotiation, LUCKY13, Ticketbleed and CCS injection
* TLS 1.3 suites other than the one negotiated, and TLS 1.2 suites outside the profile and a short legacy list
* full chain details on Python older than 3.13
* STARTTLS (the tool stops with an install hint instead)

When `engine` is `testssl` and testssl.sh is missing, the tool stops with a message that says how to install it. With
`auto`, a missing or failing testssl.sh falls back to the built-in engine and the report says why.

## Rules

| Rule | Meaning |
|------|---------|
| TLS-PROTO-SSL2, -SSL3, -TLS10, -TLS11 | A protocol that RFC 8996 deprecates is offered |
| TLS-PROTO-NONE12, TLS-PROTO-NO13 | Neither TLS 1.2 nor 1.3 is offered; TLS 1.3 is missing where the profile expects it |
| TLS-PROFILE-PROTO, TLS-PROFILE-SUITE | Protocols or suites outside the chosen profile are accepted |
| TLS-SUITE-WEAK, TLS-SUITE-NOFS | Broken or export-grade suites; TLS 1.2 suites without forward secrecy |
| TLS-ORDER | The server does not enforce its own cipher order |
| TLS-CERT-EXPIRED, -EXPIRES-SOON, -LIFETIME | Certificate validity problems |
| TLS-CERT-HOSTNAME, TLS-CERT-CHAIN | The certificate does not match the host, or the chain is not trusted or has problems |
| TLS-CERT-KEY, TLS-CERT-SIG | Key below the profile minimum; MD5 or SHA-1 signature |
| TLS-OCSP, TLS-HSTS-MISSING, TLS-HSTS-WEAK | No OCSP stapling; HSTS missing or shorter than the profile asks |
| TLS-VULN-*name* | testssl.sh reported the server vulnerable to a named issue (Heartbleed, ROBOT, ...) |
| TLS-ENGINE-LIMITED | The built-in engine ran; see the skipped checks |

## What the model may do

The model sees facts, findings and the skipped list. Certificate names (subject, issuer, alternative names) are
chosen by whoever runs the server, so they reach it only as quarantined spans. It may rank findings for what the host
does, explain compatibility trade-offs between profiles and point out other hosts named in the certificate. It must
cite the profile it compared against and never say a skipped check passed. A claim that recommends a cipher suite
outside the profile, or one the server was never seen to accept, is refuted. Advice on the deprecated-advice list
(enabling TLS 1.0, RC4 and the like) is rejected. The model never adds, removes or rescores a finding.
