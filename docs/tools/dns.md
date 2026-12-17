# dns

Safety tier: `safe_active` (DNS queries, one HTTPS GET for the MTA-STS policy). Run it with `gva scan dns --target example.com`.

## Inputs

| Field | Default | Meaning |
|---|---|---|
| `domain` | required | Bare domain. Lowercased, converted to A-labels, IPs and URLs refused. |
| `dkim_selectors` | `[]` | Extra selectors to probe (lowercase letters, digits, `.`, `-`, up to 50). |
| `probe_dkim` | `true` | Also probe common selectors (`default`, `google`, `selector1`, `selector2`, `k1`, `s1`, ...). |
| `zone_transfer` | `true` | Try AXFR against every in-scope name server address. |
| `check_mta_sts` | `true` | Fetch `https://mta-sts.<domain>/.well-known/mta-sts.txt` when the TXT record exists. |

## What code decides

| Rule | Check |
|---|---|
| `GVA-DNS-SPF-001..012` | Missing or multiple records, more than 10 lookups (counted over the whole include tree), more than 2 void lookups, `+all`, `?all`, `~all`, `ptr`, huge ranges, syntax errors. |
| `GVA-DNS-DMARC-001..008` | Missing, `p=none` (reported as INFO "monitoring", never as vulnerable), `pct`, weaker `sp`, no `rua`, external `rua`/`ruf` without a `_report._dmarc` authorisation record, multiple records. |
| `GVA-DNS-DKIM-001..007` | Key under 1024 bits (HIGH), under 2048 (LOW), `h=sha1`, `t=y`, revoked key, unparsable key, no selector found. Selectors cannot be listed in DNS, so only probed names are checked. |
| `GVA-DNS-MTASTS-001..006` | Policy unreachable, `testing`/`none` mode, `max_age` under one day, MX not covered, malformed policy, not configured. |
| `GVA-DNS-DNSSEC-001..006` | Unsigned, DS that matches no DNSKEY, forbidden or discouraged algorithms (RFC 8624), NSEC3 iterations above 0 and salt (RFC 9276), SHA-1 only DS. The chain check is structural (tag, algorithm, digest); it does not walk signatures to the root. |
| `GVA-DNS-AXFR-001` | A name server handed over the zone. The record count comes from code. |
| `GVA-DNS-DELEG-001..003`, `GVA-DNS-CAA-001` | Lame or unresolvable name servers, weak NS diversity, NS aliases, missing CAA. |

## What the model may do

Judge the overall mail-spoofing picture from SPF, DKIM, DMARC and MTA-STS together, and infer third-party services from TXT tokens and include chains. It cannot change a pass/fail, a count or a severity. All TXT, MX and policy text is untrusted: it travels only as quarantined spans keyed by fact ID.

## Scope and limits

The domain itself must pass the scope guard. Service records under it (`_dmarc`, `_mta-sts`, `<selector>._domainkey`) are asked through your normal resolver without a separate scope check: they are records of the domain you already allowed, and they are built only from fixed prefixes, never from anything read in DNS. SPF include targets and DMARC report domains are other organisations' zones; they are only looked up through the resolver, never contacted directly.

Direct contact needs more. Name servers are asked for SOA and AXFR only when port 53 is allowed and their address passes `check_resolved`; a name server outside the scope is listed as not contacted, not as lame. The MTA-STS policy is fetched only when `https://mta-sts.<domain>/` passes `check_target`, so an apex-only scope (`example.com` without `*.example.com`) skips it with a warning instead of a finding.

Questions about the target's zone and every direct contact wait on the scope's `limits.requests_per_second`; at most `limits.max_hosts` name servers (and never more than 10) are checked.

A failed query is a warning and a skipped check, never a finding. The MTA-STS policy is capped at 64 KB and redirects are not followed. AXFR stops counting at 5000 records and never stores them.
