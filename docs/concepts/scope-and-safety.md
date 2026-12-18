# Scope and safety tiers

GVA triages. It does not exploit. Two mechanisms keep it inside what you have permission to touch: a scope
file and three safety tiers. Both are enforced by `ScopeGuard`, which every tool's `collect` step and every
workflow step (and each item of a `for_each` fan-out) must pass before anything is sent to a target.

## Safety tiers

| Tier | Meaning | Examples |
|---|---|---|
| `passive` | No packets to the target | CT logs, offline files, geo and intel APIs, local logs, cloud log reads, JWT decoding |
| `safe_active` | Benign contact | DNS queries, TCP connect, TLS handshake, HTTP GET, HEAD and OPTIONS, nmap profiles 1 to 4 |
| `intrusive` | Anything that could disturb a target | Root scans, NSE `vuln` scripts (nmap profiles 5 to 10), state-changing API tests |

Intrusive runs need **two** opt-ins: `--allow-intrusive` on the command line **and** `allow_intrusive: true`
in the scope file. Neither alone is enough.

## The scope file

```yaml
# scope.yaml
allow:
  cidrs: [10.0.0.0/24]
  domains: ["example.com", "*.example.com"]
  urls: ["https://api.example.com/"]
  ports: [1-65535]
deny:
  cidrs: [10.0.0.1/32]
  domains: ["vpn.example.com"]
safety:
  allow_intrusive: false          # nmap profiles 5-10, NSE vuln, state-changing API tests
  allow_state_changing_api: false
  non_production: false           # must be true for state-changing API tests
limits:
  requests_per_second: 5
  max_hosts: 256
```

Deny rules win over allow rules. Check a target before you scan it:

```bash
gva scope check api.example.com --scope scope.yaml
```

## No scope file

Running without a scope file is allowed only for `passive` tools and for single explicit targets given on the
command line (`--target`), which become an implicit one-target scope.

## Resolution is checked, not just the name

A name that resolves (DNS) to an address outside the scope is rejected after resolution. A subdomain that points at
someone else's address does not become in scope because its name looks right.

## State-changing API tests

The `api` tool sends safe methods only unless the scope explicitly allows state-changing tests, which also
requires `non_production: true` and identities you own. The model has no HTTP tool at all: replays go through a
scope-enforcing executor that the deterministic layer controls.

## Why the model is outside this boundary

Agents that read target data get no shell, no outbound network, no file writes, and no way to start a scan.
If the model suggests a follow-up, the suggestion becomes a typed plan with scope-validated slots, executed by
code. See the [injection model](injection-model.md).
