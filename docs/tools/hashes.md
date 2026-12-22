# hashes: password hash and password strength triage

`gva scan hashes` reviews how passwords are stored. It reads files you already have, works out
which hashing scheme each entry uses, and flags weak schemes, missing salts, low cost settings
and legacy formats. It can also rate a list of candidate passwords against NIST SP 800-63B-4.
It never contacts a host, so it is a `passive` tool.

This is triage of hash *strength*. GVA does not crack, brute-force or guess passwords. The only
way it ever learns a plaintext is the opt-in wordlist audit below, which runs on your machine,
against hashes you say you own, using a wordlist you supply.

```
gva scan hashes --input hashes_file=/path/to/shadow
gva scan hashes --input passwords_file=candidates.txt --input mfa=true
gva scan hashes --input hashes_file=dump.txt --input audit_wordlist=rockyou.txt --input i_own_these_hashes=true
```

## Inputs

| Input | Meaning |
|---|---|
| `hashes_file` | Hash file to review (at most 64 MiB, 200 000 entries; the rest is counted in `checks_skipped`) |
| `passwords_file` | One plaintext password per line to rate (at most 16 MiB, 20 000 passwords) |
| `audit_wordlist` | Wordlist for the opt-in local audit; needs `hashes_file` and `i_own_these_hashes` |
| `i_own_these_hashes` | Your statement that you are entitled to test these hashes; the audit refuses to run without it |
| `mfa` | The passwords are one factor of several, which lowers the NIST minimum length from 15 to 8 |
| `extra_blocklist` | Extra blocklist file, for example an offline breach corpus (at most 5 million lines) |
| `workers` | Processes for the audit (1 to 16) |

At least one of `hashes_file` and `passwords_file` is required.

## Hash file formats

- bare hashes, one per line
- `user:hash`
- `/etc/shadow` lines; locked or disabled accounts (`!`, `*`, `!!`, ...) are counted and skipped
- pwdump `user:rid:LM:NT:::`; the NT hash and any non-empty LM hash are both reviewed
- `hash:salt` for raw hex digests

Usernames are dropped as soon as a line is read. Everything after that refers to an entry by
`file:line` only. Lines longer than 4096 characters are skipped and counted.

## Schemes and rules

Recognised: bcrypt (`$2a$`, `$2b$`, `$2y$`), argon2i/d/id, yescrypt, scrypt, PBKDF2 (passlib and
Django formats), sha512crypt, sha256crypt, md5crypt, apr1, phpass, DES crypt, MySQL (old and
`*` form), LDAP `{SHA}`/`{SSHA}`/`{MD5}`/`{SMD5}`/`{SHA256}`/... and `{CRYPT}`, Django
`md5$`/`sha1$`, and raw hex digests of 16 to 128 characters. A 32-character hex string could
be MD5, NTLM or LM, so all three are listed, with MD5 first.

| Rule | Severity | Meaning |
|---|---|---|
| `GVA-HASH-001` | HIGH | Fast general-purpose hash (MD5, SHA-1, SHA-2, NTLM, MySQL, LDAP `{SHA}` ...) |
| `GVA-HASH-002` | HIGH | No salt: equal passwords give equal hashes |
| `GVA-HASH-003` | MEDIUM | Cost below the floor in the table below |
| `GVA-HASH-004` | LOW to CRITICAL | Legacy scheme (LM is CRITICAL; md5crypt, apr1, DES crypt, old MySQL are HIGH) |
| `GVA-HASH-005` | LOW | No adjustable cost factor, which NIST SP 800-63B-4 asks for |
| `GVA-HASH-006` | LOW | Cost parameters are malformed or implausible (bcrypt cost 99, negative rounds, ...) |
| `GVA-HASH-007` | HIGH | Several entries share exactly the same stored hash |
| `GVA-HASH-010` | CRITICAL | The opt-in audit found the password in your wordlist |

Findings are grouped per rule, scheme and parameter set, so 10 000 unsalted MD5 hashes are one
finding with a count and the first 50 line numbers.

### Cost floors

| Scheme | Floor | Source |
|---|---|---|
| argon2id | m=19 MiB, t=2, p=1 (or an equivalent OWASP pair such as 46 MiB, t=1) | OWASP Password Storage Cheat Sheet |
| scrypt | N=2^17, r=8, p=1 | OWASP |
| bcrypt | cost 10 | OWASP |
| PBKDF2-HMAC-SHA256 | 600 000 iterations | OWASP |
| PBKDF2-HMAC-SHA512 | 210 000 iterations | OWASP |
| PBKDF2-HMAC-SHA1 | 1 300 000 iterations | OWASP |
| sha512crypt / sha256crypt | 100 000 rounds | GVA heuristic; OWASP gives no figure |
| phpass | 2^13 rounds | GVA heuristic |

These are policy numbers and they age. Every finding states the floor it compared against.

## Password checks (NIST SP 800-63B-4)

| Rule | Check |
|---|---|
| `GVA-PW-001` | Shorter than the minimum: 15 characters for a password used alone, 8 when it is one factor of several (`mfa=true`) |
| `GVA-PW-002` | On the blocklist of commonly used passwords (built in, plus `extra_blocklist`) |
| `GVA-PW-003` | Contains the account name or another context word |
| `GVA-PW-010` | zxcvbn rates it 0 or 1 out of 4 |

The two length figures are parameters of `NistPolicy`. Check them against the published text
of SP 800-63B-4 before relying on them for compliance, because the figures changed between
drafts. GVA never complains about missing character classes: NIST says not to impose
composition rules. zxcvbn only sees the first 72 characters, which is far past "strong".

## The opt-in wordlist audit

The audit tries each word of your wordlist against your hashes, in order, and reports how far
down the list each password was. It exists to answer "would a common wordlist open these
accounts?" for hashes you are responsible for.

- It does not run unless `i_own_these_hashes` is set.
- It only tries the words you give it. It does not generate candidates, mutate words or
  brute-force character sets.
- Supported: raw MD5, SHA-1 and SHA-2 digests (unsalted, or `hash:salt` with the salt before or
  after the password), NTLM (with GVA's own MD4, so it works whether or not OpenSSL has MD4), PBKDF2 in passlib and Django
  formats (up to 5 million iterations), and bcrypt up to cost 14 when the `bcrypt` package is
  installed. Everything else, including malformed hashes, is skipped with a reason in
  `checks_skipped`.
- It stops after 5 million candidates or 300 seconds, whichever comes first, and says so.
  Lines longer than 256 bytes are skipped, so binary files cannot exhaust memory.
- It runs no network code at all.
- A recovered password is turned into numbers on the spot (rank in the wordlist, zxcvbn score,
  NIST rule IDs) and dropped. GVA never prints, stores or returns it.

## Privacy guarantees

- Hashes, salts, plaintext passwords and usernames are read inside `collect` and never leave
  it. The observation, the report, the findings database and every report format hold scheme
  names, parameters, counts and line numbers only.
- Nothing about these files is ever sent to a model except counts, scheme names, cost
  parameters and line numbers. Before the evidence pack is built, every fact is rebuilt from an
  allow-list of keys, and any string that looks like a digest is removed.
- Error messages name the file, never its contents.
- The model is told not to guess, estimate or recover passwords. It explains the findings, maps
  them to your written policy and NIST SP 800-63B-4, and proposes a migration plan. It cannot
  add password claims, because there is nothing it could check them against.

## What changed from the old `passbeaker`

The 1.x `passbeaker` helper cracked a single hash with a wordlist or by brute force. In 2.0.0:

- brute-force generation (every combination of a character set) is gone;
- the complexity filter is gone (NIST advises against composition rules);
- wordlist checking survives only as the opt-in audit above, many hashes at once, with limits,
  and without ever showing the password;
- identification, cost review, strength rating and NIST checks are new.
