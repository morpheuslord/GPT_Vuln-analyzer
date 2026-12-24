# jwt

`gva scan jwt --target "$TOKEN"`

Pass the token from a variable rather than typing it, so it does not end up in shell history.

The JWT tool decodes a JSON Web Token in code and checks what it declares against RFC 8725 (JWT best current
practice) and the JOSE RFCs: the algorithm, key references in the header, lifetime claims, missing standard claims
and, for encrypted tokens, the PBES2 iteration count and salt.

Tier: **passive**. Nothing is contacted: not the issuer, not a key URL named in the token.

## Inputs

| Input | Meaning |
|-------|---------|
| `token` | One compact JWS (three parts) or JWE (five parts), at most 16 KiB. Held as a secret value and never logged. |

There is nothing else to set. In particular there is no wordlist.

## Triage only

GVA reads the token; it never verifies, forges, re-signs, modifies or cracks one. It does not try to guess an HMAC
secret, so an HS256 token gets an informational note that the key strength was not tested, not a verdict.

## How the token is handled

* The token is decoded strictly (Base64url without padding, a JSON object header, bounded size and nesting, duplicate
  keys refused) and then dropped. The raw token and the signature bytes are never stored, logged, put in a report or
  shown to a model. Only a short fingerprint of the signed part identifies the token in reports.
* Any token found inside a claim or header (a nested or embedded JWT) is blanked before anything is recorded.
* Header and claim values are capped in length and reach the model only as quarantined spans.

* In the [web UI](../interfaces/web.md#what-the-browser-keeps) the token is hidden as you type, sent once and not kept in
  the browser. Versions 2.0.0 and 2.0.1 kept it in the tab until the tab closed.

## Rules

| Rule | Meaning |
|------|---------|
| JWT-ALG-NONE, JWT-NONE-SIG | The token declares the `none` algorithm (and may still carry a signature) |
| JWT-ALG-MISSING, JWT-ALG-UNKNOWN | No algorithm, or one that is not registered |
| JWT-ALG-HS | Shared-secret HMAC algorithm (informational; the key is not tested) |
| JWT-ALG-CONFUSION | An HMAC token that also names a public key source |
| JWT-ALG-RSA15 | RSA1_5 key encryption, which is open to padding oracles |
| JWT-KID-INJECTION | `kid` holds path, SQL or control characters |
| JWT-JKU, JWT-X5U, JWT-JWK-EMBEDDED | The header points at a remote key or embeds its own |
| JWT-CRIT, JWT-ZIP, JWT-TYP | Critical extensions, compression, missing `typ` |
| JWT-EXP-MISSING, -EXPIRED, -FAR, -TYPE | Lifetime problems |
| JWT-NBF, JWT-IAT | Time claims that contradict each other or lie in the future |
| JWT-ISS-MISSING, JWT-AUD-MISSING, JWT-SUB-MISSING | Missing standard claims |
| JWT-SENSITIVE-CLAIM | A claim name suggests secret data in a readable token |
| JWT-P2C-HIGH, JWT-P2C-LOW, JWT-P2C-INVALID, JWT-P2S | PBES2 iteration count and salt out of bounds |
| JWT-DECODE-ERROR, JWT-DECODE-NONJSON | The token could not be decoded, or its payload is not a JSON object |

## What the model may do

It sees the decoded header and claims as facts, never the token. It may suggest what custom claims (roles, scopes,
tenant or user identifiers) could mean for access control, labelled as needing server-side verification. It must not
suggest forging or re-signing a token. Claims about `alg none`, missing expiry, `kid` injection or algorithm confusion
are checked against the rules that fired; claims that the secret is weak or was cracked are marked unverifiable,
because the tool deliberately never tests the key.
