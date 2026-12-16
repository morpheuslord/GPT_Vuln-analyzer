# config: network and host configuration audit

`gva scan config --target <file>` audits configuration files you already have. It never
contacts a host, so it is a `passive` tool and needs no scope entry for a network target.

```
gva scan config --target /etc/iptables/rules.v4
gva scan config --target nft.conf --target /etc/ssh/sshd_config
```

## What it reads

| Format | Source | Notes |
|---|---|---|
| `iptables` | `iptables-save` / `ip6tables-save` | tables, chains, policies, `-s -d -p --sport --dport -i -o`, `multiport`, `state`/`conntrack`, negation |
| `nftables` | `nft list ruleset` | families, base chains and policies, `ip saddr/daddr`, `tcp/udp dport`, sets, `ct state`, `iif/oif` |
| `sshd` | `sshd_config` | first value wins, `Match` blocks, `Include` is noted but not followed |
| `batfish` | Cisco, Juniper and other vendor configs | optional, needs `pybatfish` and a Batfish service |

The format is detected from the content; pass `kind` to force it. Anything a parser cannot
model (rate limits, string matches, set references, ...) makes that rule *opaque*: it is still
analysed, but it is never trusted to cover another rule, so opaque rules cannot create false
anomalies.

## Firewall anomaly taxonomy

Rules are compared per chain with first-match semantics. Every rule gets an effective region
(what it matches minus what earlier terminal rules already took), so anomalies that need
several rules are found by the same arithmetic as pairwise ones.

| Finding | Meaning | Example |
|---|---|---|
| `GVA-FW-001` shadowing | A rule never fires because earlier rules take everything it matches and act differently (a shadowed `DROP` is HIGH) | `ACCEPT tcp from 10.0.0.0/8` before `DROP tcp from 10.2.0.0/16 dport 80` |
| `GVA-FW-002` redundancy | Removing the rule changes nothing: earlier rules, later rules or the chain policy already do the same | an `ACCEPT` rule in a chain whose policy is `ACCEPT` |
| `GVA-FW-003` correlation | Two rules overlap partially and disagree, so order decides | `DROP tcp from 10/8` then `ACCEPT tcp dport 80` |
| `GVA-FW-004` generalisation | A broad rule follows a narrow rule that does the opposite | `DROP tcp 10.1.1.0/24 dport 23` then `ACCEPT tcp dport 20:30` |

Multi-rule shadowing (a rule covered only by the union of several earlier rules) is reported
with several rules in the finding. Irrelevance (rules that cannot match any traffic that reaches
this device) needs the topology and is not performed; the report says so in `checks_skipped`.

Limits: a chain with more than 2000 rules (`max_rules_per_chain`) is skipped with a note,
because the analysis compares rules against earlier rules. Fragment and anomaly budgets also
end in a note, never a crash.

## sshd checks

`GVA-SSH-001` to `GVA-SSH-021` cover the CIS OpenSSH topics: root login, password and empty
password authentication, host-based authentication, `IgnoreRhosts`, `MaxAuthTries`,
`LoginGraceTime`, `MaxSessions`, keep-alives, X11 and TCP forwarding, user environment, log
level, banner, `StrictModes`, protocol 1, weak `Ciphers`/`MACs`/`KexAlgorithms` (CBC, RC4,
3DES, MD5, SHA-1) and the absence of an allow list. `GVA-SSH-030` flags a `Match` block that
undoes a global hardening setting. When a directive is not set, the OpenSSH default is used
and the finding is marked as defaulted with lower confidence. Findings name CIS topics, not
section numbers, because numbering differs between benchmark editions.

## Batfish (optional)

Install `pybatfish` and start a Batfish service (`docker run -p 9996:9996 batfish/allinone`),
then use `--kind batfish`. GVA calls `filterLineReachability` and converts the answer into
shadowing and redundancy findings. Without the module the tool reports how to install it.

## What the LLM sees

Only the rules or directives named by a finding, as facts, plus the rule text of those rules
(quarantined, with IPs pseudonymised). A 500-rule file with one anomalous pair sends two rules.
The model explains intent and risk, and its claims about anomalies are checked again by the
analyser (`recheck`). It never receives the rest of the file, never finds anomalies itself, and
fixes are never applied automatically.
