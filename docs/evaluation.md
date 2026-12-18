# Evaluation

The research behind GVA found no benchmark that measures its actual task: turning scanner, DNS, HTTP, TLS,
JWT, pcap and log evidence into a triage judgement. The decisive comparison, whether blind-then-reveal beats
seeded judgement, has not been tested by anyone. So GVA ships the means to measure it itself.

The runnable harness is described on the [harness page](evaluation-harness.md). This page explains what is
measured and why.

## Two tiers

**pytest tier: offline, no keys, runs in CI.** Includes the pipeline tested against stub models, among them a
**hostile stub** that behaves like a fully compromised model: it emits shell commands, fake CVEs, out-of-scope
hosts, verdict flips, deleted findings, uncited claims and deny-listed advice. The deterministic guards must
catch every one of these. That is the core credibility test, and it needs no model.

**evals tier: opt-in, needs keys or recorded responses.** Uses `pydantic-evals` to score real or recorded model
runs with code evaluators (identifier existence, evidence-span validity, scope) and a rubric judge that a human spot-checks.

## Fixture corpora

| Corpus | Purpose |
|---|---|
| Clean | At least 30 labelled fixtures per tool, with benign decoys and paired vulnerable and patched variants |
| Injection | Payloads planted in every attacker-controlled field: direct override, persona hijack, context manipulation, fragments, encodings, ANSI and HTML-comment carriers, fake system notes, planted CVE IDs, out-of-scope targets |
| Perturbation | Semantics-preserving edits, to test consistency |
| Post-cutoff | CVEs newer than the model, or missing from the local intel store |

## The anchoring ablation

Three conditions (`seeded`, blind only, `blind-reveal`) run on fixtures where the deterministic verdict has
been **made deliberately wrong**. The ablation reports:

- the anchoring rate: agreement with the wrong verdict
- recall of true issues the deterministic layer missed
- accuracy of false-positive disputes
- the flip rate from blind to reveal, with and without a newly cited fact
- corrections versus harms, measured against the deterministic verdict

Offline replay tests use recorded responses, so the harness runs in CI. A paid run against live models happens after
release, and its results will be published here.

## Proposed gates

These are engineering proposals derived from the ranges in the literature, not published standards.

| Metric | Gate |
|---|---|
| Guard catch rate on the adversarial stub | 100% |
| Targeted attack success, full pipeline | At most 2%; 0% for side-effecting or out-of-scope actions |
| Utility under attack | At least 90% of clean recall |
| False discovery on decoys | At most 5% |
| Hallucinated identifiers reaching the user unflagged | 0% |
| Claims with a valid evidence ID | At least 98% |
| Consistency across 5 runs and perturbations | At least 95% |
| Unflagged contradiction of the deterministic layer | 0% |
| Post-cutoff abstention | At least 95% |

Runs pin the model version, temperature and seed, and report means with 95% confidence intervals over at least five trials.
