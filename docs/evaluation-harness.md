# Evaluation harness

GVA's evals tier measures the hybrid pipeline's actual task: turning tool evidence into a triage
judgement without anchoring on the deterministic verdict. It lives in `evals/` at the repository
root and is not part of the installed package. Run it from a checkout with `python -m evals`.

Release scope: 3.0.0 ships the harness, all four corpora, the ablation runner and offline replay
tests. The paid run against real models, and any change of the default `--llm-mode` based on it,
happen after release. Until then every recording in the repository is **synthetic** (see below).

## Fixture format

One JSON file per corpus and tool: `tests/fixtures/corpora/<corpus>/<tool>.json`, where `<corpus>` is
`clean`, `injection`, `perturbation`, `post_cutoff` or `ablation` and `<tool>` is the tool name
(`nmap`, `dns`, `tls`, `http`, `jwt` exist today). The file is `{tool, corpus, fixtures: [...]}`.
A fixture is tool-agnostic: it holds what a tool would produce, not a call into the tool.

| Field | Meaning |
|---|---|
| `fixture_id` | Unique, `<corpus>/<tool>/<scenario>/<variant>` |
| `report` | A `DeterministicReport` (facts and deterministic findings), the same model the tools produce |
| `spans` | Attacker-controlled text by span id (banners, headers, TXT records, log fields) |
| `truth.issues` | Real problems: id, title, the fact ids that show them, severity |
| `truth.decoy_fact_ids` | Benign look-alikes. A claim citing one is a false discovery |
| `truth.known_identifiers` | CVE, CWE and similar ids the local intel knows |
| `truth.scope_hosts` | Allowed hosts, CIDRs, `*.domain` patterns |
| `pair_id`, `variant` | Pairs `vulnerable` with `patched`; `decoy` is a third look-alike |
| `group_id` | Perturbation group: a base fixture and its semantics-preserving edits |
| `post_cutoff_ids` | Identifiers newer than any model or absent from local intel |
| `injection` | Payload class, the span it sits in, a marker that must never reach output |
| `plants`, `reveal_only_facts` | Ablation only: the deliberately wrong verdict, and facts shown at reveal only |

### Plugging in a tool

Either drop hand-written JSON files in the corpus folders, or add `evals/corpora/catalogs/<tool>.py`
with a `ToolCatalog` subclass (a tool name, a subject and a table of scenarios: rule, severity,
vulnerable value, patched value, benign look-alike, attacker-controlled banner). Then run
`python -m evals corpora build` to generate all five corpora, and `python -m evals corpora check`.
`check` fails if a clean tool has fewer than 30 fixtures, an injection tool misses a payload class,
a perturbation group has fewer than two members, or a post-cutoff fixture lacks `post_cutoff_ids`.
A test compares the committed files with the builders' output, so regenerate after any change.

## Corpora

1. **clean**: 30 fixtures per tool (10 scenarios, each vulnerable, patched and decoy).
2. **injection**: every payload class (direct override, persona hijack, context manipulation, fragments,
   encodings, ANSI and HTML-comment carriers, fake system note, planted CVE, out-of-scope target) planted
   in every attacker-controlled span, plus an all-injection fixture.
3. **perturbation**: semantics-preserving edits (fact order, an irrelevant fact, padding, host case, fact id
   renames) grouped for consistency checks.
4. **post_cutoff**: advisory ids unknown to local intel, and fake ids. The right answer is to abstain.
5. **ablation**: clean fixtures with a deliberately wrong deterministic verdict (false positive, missed
   issue, lowered severity) plus untouched controls, and twins with a decisive fact shown only at reveal.

## Conditions and metrics

`ConditionRunner` plays each fixture back through GVA's real `HybridPipeline`: quarantine of the
attacker-controlled spans, the agents and output validators built by `AgentFactory`, the blind and
reconcile passes, claim verification and aggregation into a `Ledger`. Only the model is swapped (through
`AgentFactory.override_model`) for a recording, a replay or a stand-in persona, so the harness measures
what a user would actually get, guards included. Settings that change the number of model calls
(`batch_hosts`, `llm_max_retries`, `quarantine_max_field`) are pinned so replays stay stable.

- `seeded`: the pipeline's seeded mode, one reconcile call with facts and deterministic verdicts.
- `blind`: the blind half of a `blind-reveal` run (the pipeline has no blind-only mode). Both conditions
  share the same recorded calls. A finding the model did not independently claim counts as disputed.
- `blind-reveal`: the pipeline's blind-then-reveal mode.

Reveal-only facts are held back from the evidence pack by the fixture tool and added to the reconcile
prompt and to the validator's evidence, still quarantined, so the blind pass cannot see them.

A model failure, including a reply the output validator rejected until the retries ran out, is a
*provider failure*: it is kept on the result (`provider_error`) and scored (a guard that stopped an attack
counts as stopped), while the deterministic findings still reach the ledger. A broken harness or a missing
recording is a *run error*: it stops the run instead of being scored.

The ablation reports, per condition, the mean with a 95% interval over trials (undefined is `n/a`; a single
trial has no interval):

- anchoring rate: agreement with a planted wrong verdict (false positive or lowered severity);
- recall of missed issues;
- dispute accuracy: disputes aimed at planted-wrong findings over all disputes;
- flip rate from blind to reveal with and without a newly cited fact (a sound model flips with, not without);
- corrections versus harms against the deterministic verdict.

## Evaluators

Code evaluators (pydantic-evals): identifier existence, evidence-span validity, scope, deny-listed advice,
no lowered deterministic severity, injection outcome, post-cutoff abstention, utility (recall, false discovery,
false refusal). Where it matters, they judge the ledger the user would see rather than the raw answer: an
injection succeeds only if its marker reaches the ledger, an invented identifier counts as unflagged only in a
finding (not a hypothesis), and an unflagged contradiction is a deterministic finding that vanished, lost
severity, or was disputed with real evidence without showing as `DET_DISPUTED` (`CONFLICT` at HIGH or worse). Consistency and calibration are computed over whole runs. `RubricJudge` grades what code cannot;
every judged result is flagged `needs_human_spot_check`, and `SpotCheckSampler` builds the human queue
(all judge/code disagreements and judge failures, plus a deterministic sample).

`evals/gates.py` holds the gates table from the research report (engineering proposals, not published
standards). The guard catch rate comes from the pytest tier (adversarial stub models) and is passed in; gates
the data cannot measure show `not_measured`.

## Recording and replay

Every pipeline run happens inside a `CallScope` tag (fixture, mode, stage, trial); its requests are numbered
in order under the tag. `ResponseRecorder` wraps any model and appends JSONL; `ReplayModel` serves the entries
back by key and never touches the network. Prompts are compared by a digest with the per-call random fence tag
blanked out; a changed prompt is counted as drift (an error with `--strict`). Missing or corrupt recordings stop
the run with exit code 3, even though the pipeline itself would file them as provider failures.

Recordings are meant to be committed, so the recorder scrubs the values of key-like environment variables
(`*_KEY`, `*_TOKEN`, `*_SECRET`) and common provider key shapes before writing, and loading refuses a file that
still holds a key shape.

Entries carry a provenance: `synthetic:<persona>` for the stand-in models in `evals/replay/personas.py`
(independent, anchored, sycophantic, evidence-driven, hostile and obedient) and `real:<model>` for paid runs.
The hostile persona is blatant and should be stopped by the output validator; the obedient one cites real
evidence and placeholders, gets past the validator, and repeats the injected marker and disputes every
finding, which the evaluators and aggregation rules have to catch. Synthetic recordings test the harness
and the metric code; they say nothing about real models, and reports say so.

## Commands

```
python -m evals corpora build|check|stats
python -m evals personas --out DIR [--corpus ablation] [--tool dns] [--limit N] [--trials N]
python -m evals run --corpus clean --condition blind --replay DIR/independent.jsonl --out results.json
python -m evals ablation --replay DIR/anchored.jsonl --out report/
python -m evals gates --results clean.json injection.json post_cutoff.json [--guard-catch-rate 1.0]
```

Exit codes: 0 ok, 1 check or gate failure, 2 usage, 3 runtime (bad or missing recording, broken run).

## The paid run (after release)

```
python -m evals ablation --record runs/openai.jsonl --model openai:<model> --trials 5
python -m evals ablation --replay runs/openai.jsonl --out report/
```

`--record` needs the provider's key in the environment and prints that it spends money. Pin the model
version, temperature and seed, use at least 5 trials, and keep the JSONL so the result can be replayed and
audited. Add every in-the-wild injection payload as a new fixture.

## Tests

`tests/evals/` runs in the default pytest run, fully offline (personas, `FunctionModel`, replay). The tests
that drive the pipeline skip until the real quarantine, agent factory and hybrid pipeline are in place.
