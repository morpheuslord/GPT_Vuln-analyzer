# config: network and host configuration audit

`gva scan config` audits configuration files you already have. It never contacts a host, so
it is a `passive` tool and needs no scope entry for a network target.

```
gva scan config --input paths=/etc/iptables/rules.v4
gva scan config --input paths=nft.conf:/etc/ssh/sshd_config
gva scan config --input paths=edge.cfg --input kind=batfish --input batfish_host=127.0.0.1
```

`paths` takes up to 50 files; on the command line, separate them with the OS path separator
(`:` on Linux and macOS, `;` on Windows). Each file must be a regular file of at most 16 MiB.
Directories, pipes and devices are refused, and `Include` lines are never followed, so a
config cannot pull other files into the audit.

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
because the analysis compares rules against earlier rules. The whole analysis also has a fixed
work budget (a count of rule comparisons, not a timer, so results are repeatable): a policy
with many large chains is analysed until the budget is spent, and the chains left over are
listed in `checks_skipped`. Anomalies already proven are kept. Fragment and anomaly budgets
also end in a note, never a crash.

Table and chain names are reduced to letters, digits, `_`, `.` and `-` before they appear in
rule IDs such as `filter/INPUT#3`, so a hostile name cannot smuggle text into findings.

## sshd checks

`GVA-SSH-001` to `GVA-SSH-022` cover the CIS OpenSSH topics: root login, password and empty
password authentication, host-based authentication, `IgnoreRhosts`, `MaxAuthTries`,
`LoginGraceTime`, `MaxSessions`, keep-alives, X11 and TCP forwarding, user environment, log
level, banner, `StrictModes`, protocol 1, weak `Ciphers`/`MACs`/`KexAlgorithms` (CBC, RC4,
3DES, MD5, SHA-1), the absence of an allow list (`GVA-SSH-021`) and `UsePAM` (`GVA-SSH-022`). `GVA-SSH-030` flags a `Match` block that
undoes a global hardening setting. When a directive is not set, the OpenSSH default is used
and the finding is marked as defaulted with lower confidence. Findings name CIS topics, not
section numbers, because numbering differs between benchmark editions.

## Batfish (optional)

Install `pybatfish` and start a Batfish service (`docker run -p 9996:9996 batfish/allinone`),
then use `kind=batfish`. GVA copies the files (base names only) into a temporary snapshot,
calls `filterLineReachability` and converts the answer into shadowing and redundancy findings.
Without the module, or when the service cannot be reached, the tool reports how to set it up.

The configs are sent to the Batfish service at `batfish_host` (default `localhost`). Vendor
configs often hold secrets such as enable passwords or SNMP communities, so point it only at a
Batfish service you run yourself. Batfish names unreachable lines by their text; GVA calls them
`bf<row>.<n>` in findings and passes the text to a model only as quarantined evidence.

## What the LLM sees

Only the rules or directives named by a finding, as facts, plus the rule text of those rules
(quarantined, with IPs pseudonymised). A 500-rule file with one anomalous pair sends two rules.
The model explains intent and risk, and its claims about anomalies are checked again by the
analyser (`recheck`). It never receives the rest of the file, never finds anomalies itself, and
fixes are never applied automatically.

## Limitations

- Irrelevance (rules no traffic can reach because of the topology) is not analysed.
- Matches the model cannot represent (`recent`, `string`, `limit`, `icmp` types, nftables set
  references, interface wildcards such as `eth+`) make a rule opaque. Opaque rules are never
  trusted to cover others, so they can hide an anomaly but never invent one.
- Addresses are compared in one 128-bit space with IPv4 mapped into `::ffff:0:0/96`. A rule
  with no address limit covers both families, so two IPv4 rules that together cover all of
  IPv4 do not count as covering it.
- `REJECT` and `DROP` are both treated as "deny" when deciding redundancy.
- `Include` in `sshd_config` is reported in `checks_skipped`, not followed; audit the included
  files by listing them in `paths`.
