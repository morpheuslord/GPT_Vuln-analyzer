# Reconciliation states

After the reveal stage, each claim ends in exactly one state. The state tells you who said what and how far
to trust it. The model's view is recorded beside the deterministic one and never silently replaces it.

| State | Meaning | How it is shown | Gates CI |
|---|---|---|---|
| <span class="gva-state gva-state--ok">AGREE</span> | Both layers assert it | A normal finding | Yes |
| <span class="gva-state gva-state--ok">DET_ONLY</span> | Only the deterministic layer asserts it; the model was silent | A normal finding, origin deterministic | Yes |
| <span class="gva-state gva-state--warn">DET_DISPUTED</span> | The model argues it is a false positive and cites a contradicting fact | Stays visible with a "disputed" badge; never deleted | Yes |
| <span class="gva-state gva-state--ok">LLM_ONLY_SUPPORTED</span> | The model added it and a deterministic re-check confirmed it | A finding, origin LLM, verified | Yes |
| <span class="gva-state gva-state--warn">LLM_ONLY_UNVERIFIED</span> | The model added it with reasoning only | A hypothesis, never a finding; high-severity ones go to review | No |
| <span class="gva-state gva-state--bad">CONFLICT</span> | The layers contradict each other on the same subject | GVA abstains and sends it to review with both sides shown | Only with `fail_on_conflict` |

## The rules behind the states

1. **The model may add, but must cite.** A claim with no reference to a fact ID or evidence span is a hypothesis.
2. **The model may dispute, but must cite a contradicting fact.** Opinion alone does not move a finding.
3. **The model may flag, never clear.** Only a deterministic check confirms or closes a finding.
4. **Upgrades need stronger evidence; downgrades never alter the deterministic record.** A "benign" model
   verdict on a deterministic "malicious" finding becomes a `CONFLICT`, not a quiet downgrade. Models tend to
   overestimate severity, and attackers who plant text in a log or banner are usually trying to suppress a detection.
5. **Identifiers and numbers are looked up, not generated.** They come from facts or the local intel store.

## What the diff and gates see

- Fingerprints use the deterministic subject and rule or check key only. Model wording never creates churn.
- `LLM_ONLY_UNVERIFIED` hypotheses live in a separate "hypotheses" section and stay out of the new/resolved diff.
- Severity uses one scale, `info < low < medium < high < critical`, set by the deterministic layer:
  SSVC `Act` is critical, `Attend` high, `Track*` medium, `Track` low. Tools without SSVC use their rule severity.

## In code

The states are the `ReconciliationState` enum in `gva.core.findings`; see the [API reference](../api-reference.md).
