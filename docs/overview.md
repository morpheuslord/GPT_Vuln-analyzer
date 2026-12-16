# Overview

GVA (GPT Vuln-analyzer) started as "run a scan, paste the output into an LLM". Version 3 is a different
product: a **security triage and bug-hunting toolkit** where code establishes the facts and a model adds
context, and where you can always see which of the two said what.

It is not a penetration testing tool. It finds, verifies, scores and explains problems. It never exploits them.

## The idea in four sentences

1. Every tool produces a **deterministic analysis**: parsed facts, rule-based findings, computed severity.
2. The same tool then asks one or more LLMs for their own view. The model sees the deterministic *facts*
   first and commits to its claims before it sees any deterministic *verdicts*.
3. The model then reconciles its claims against the verdicts, one claim at a time, and every claim has to
   cite evidence.
4. The result is a ledger. Deterministic and LLM analyses sit side by side, each finding carries a
   [reconciliation state](concepts/reconciliation.md), and the model can flag a problem but never clear one.

The reasoning behind this, with the evidence it rests on, is in the [research summary](research.md).

## What you can do with it

| You want to | Use |
|---|---|
| Triage one target or data source | `gva scan <tool>` ([tools](tools/nmap.md)) |
| Run a multi-step recon pipeline, in CI or on a schedule | `gva run workflow.yaml` ([workflows](workflows/index.md)) |
| Triage cloud or local logs | `gva ingest s3://...` ([ingest](ingest/index.md)) |
| Look at results interactively | `gva tui`, `gva gui` or `gva serve` ([interfaces](interfaces/cli.md)) |
| Gate a pull request on new findings | The [GitHub Action](integrations/github-action.md) or [GitLab template](integrations/gitlab.md) |
| Drive GVA from an automation platform | The [n8n node](integrations/n8n.md) |

## The tools

Fourteen tools share one contract and one pipeline: `nmap`, `dns`, `subdomains`, `tls`, `http`, `jwt`, `geo`,
`pcap`, `logs`, `config`, `hashes`, `api`, `score` and `correlate`. Each one implements only the parts that
are specific to it: how to collect data, how to analyse it deterministically, and what the model may see.
Quarantine, the blind pass, reconciliation, verification, aggregation and output are inherited from the
shared [hybrid pipeline](concepts/hybrid-pipeline.md).

## Design commitments

- **Works offline and without a model.** `--llm-mode off` is fully functional for every tool. Intel
  snapshots are downloaded once with `gva intel update` and used locally afterwards ([intel store](intel.md)).
- **The model never mints facts.** Identifiers (CVE, CPE, CWE, ATT&CK IDs), counts, scores, hosts and
  locations come from code or the local intel store, never from the model.
- **Nothing runs out of scope.** Every collection step passes a [scope guard](concepts/scope-and-safety.md)
  first, including each item of a workflow fan-out.
- **Attacker text is treated as hostile.** Banners, headers, DNS records, log lines and packet payloads are
  quarantined before a model sees them ([injection model](concepts/injection-model.md)).
- **Secrets stay local.** Raw JWTs, password hashes and credentials are never sent to a hosted model.

## Where to go next

- [Install with pip](quickstart/pip.md) or [run the container](quickstart/docker.md)
- [Understand the pipeline](concepts/hybrid-pipeline.md)
- [See how GVA measures its own model contribution](evaluation.md)
