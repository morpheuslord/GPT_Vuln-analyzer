# The hybrid pipeline

Every tool runs the same seven stages, implemented once in `gva.core.pipeline.HybridPipeline`. A tool only
supplies the deterministic parts. It never calls a model directly.

```mermaid
flowchart LR
    RAW[Raw observation] --> D[D: deterministic]
    D -->|facts| Q[Q: quarantine]
    Q -->|evidence pack, no verdicts| B[B: blind pass]
    B -->|claims| R[R: reveal and reconcile]
    D -->|verdicts| R
    R --> V[V: verify]
    V --> A[A: aggregate]
    A --> O[O: output ledger]
    D --> O
```

| Stage | Sees | Emits |
|---|---|---|
| **D** deterministic | Raw tool output | A `DeterministicReport`: facts (each with an ID, source and raw span) and findings (rule ID, rule source and version, severity, fact references, rule confidence) |
| **Q** quarantine | Attacker-controlled strings | Normalised, pseudonymised, length-capped evidence; typed fields from a tool-less extractor; a "suspicious content" finding for anything stripped |
| **B** blind pass | Facts and quarantined evidence, **no verdicts**, no other provider's output | Claims with evidence references, reasoning before verdict fields, severity and verbalised confidence |
| **R** reveal and reconcile | Its own blind claims and the deterministic findings | A stance per item (agree, dispute, add, refine), whether it changed from the blind pass, and a justification that cites a fact |
| **V** verify | Every LLM claim | A verification status from a deterministic re-check, a factored check by a different provider, or an intel lookup |
| **A** aggregate | Every provider's reconciled claims, anonymised and shuffled | Claim clusters, k-of-n agreement, verified minority claims preserved |
| **O** output | The ledger | Findings with provenance, separate confidence signals and a `needs_review` flag |

## Why blind first

A model shown a deterministic verdict tends to agree with it, and its explanation rarely admits that it did.
A model allowed to override a strong detector makes more errors than it fixes. So the model gets the **facts**
freely (is port 443 open, what does the `Server` header say) and sees the **verdicts** only after it has committed to its own claims. The
evidence is summarised in the [research summary](../research.md).

The mode is a setting, so you can measure the effect yourself ([evaluation](../evaluation.md)):

| `--llm-mode` | Behaviour | Cost |
|---|---|---|
| `blind-reveal` (default with a provider) | Stages B and R, two calls per provider | Highest |
| `seeded` | The model sees verdicts up front, one call | Medium; prone to rubber-stamping |
| `off` (default without a provider) | Deterministic only | None |

## Where the stages run in a workflow

Stage D runs per invocation, which means per item of a fan-out. The LLM stages (Q, B, R, V, A) run once per
workflow step, over the step's combined evidence packs, chunked to a token budget (`GVA_BATCH_HOSTS`, default 25).
Claims and verdicts stay per subject (host, port, record, finding), never per group, so batching saves calls
without merging verdicts. A step can set `llm: off` to control cost on wide fan-outs.

## Confidence is never merged

A finding carries separate signals, each honestly labelled:

- `rule_confidence`: from the deterministic rule
- `llm_verbalized_confidence`: what the model said, labelled uncalibrated
- `provider_agreement`: k of n providers
- `self_consistency`: when sampled
- `calibrated_confidence`: null until a labelled calibration set exists

Ranking uses the deterministic severity (or the SSVC outcome), never the model's confidence.

## What the model is not allowed to do

An output validator checks every response and asks the model to retry, within a bounded budget, when it:

- cites an evidence ID that does not exist
- names an identifier (CVE, CPE, CWE, ATT&CK, package) that is not in the evidence or the intel store
- mentions a host outside the scope
- recommends something on the deny-list (TLS below 1.2, RC4, 3DES, `alg: none`, and similar)

Identifiers, counts, scores, hosts and locations are never voted on and never produced by a model.

## Small local models

When the provider is Ollama (or flagged as low capacity), GVA uses a two-step path: free text first, then extraction
into the structured form. Structured output costs small models noticeable reasoning accuracy, so they are
allowed to think before they format.
