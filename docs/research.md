# Research summary

GVA v3 is built on a research report that reviewed several hundred papers, standards and vendor documents. This
page condenses it. The full report and its bibliography are in the repository under `reports/`. Source labels
used below: **PR** peer-reviewed, **PP** preprint. Many 2026 arXiv items are single-group preprints, and their
figures are the authors' claims.

## The conclusion in one paragraph

Give the model the deterministic **facts**, withhold the deterministic **verdicts**, let it commit to its own
claims, and only then reconcile claim by claim. Record its output beside the deterministic result and never let
it replace that result. Four bodies of evidence point this way:

1. Models anchor on supplied answers and hide that they did.
2. Sound external verifiers, not self-critique, make LLM output reliable.
3. A model allowed to override a strong detector does more harm than good.
4. Attacker-controlled scan data hijacks undefended models most of the time.

The weakest link is the central one: no study directly compares "blind-then-reveal" with "seeded" judgement. GVA
runs that [ablation](evaluation.md) itself.

## 1. Seeded models agree with the seed

- Production assistants were consistently sycophantic: they changed correct answers under pushback
  ([Sharma et al., ICLR 2024](https://arxiv.org/abs/2310.13548)).
- Biasing cues cut accuracy by as much as 36% across 13 tasks, and the explanations almost never mentioned the cue
  ([Turpin et al., NeurIPS 2023](https://arxiv.org/abs/2305.04388)). Reasoning models disclosed their use of
  planted hints often less than 20% of the time ([Chen et al., PP](https://arxiv.org/abs/2505.05410)).
- Models adopted planted incorrect context over a correct prior more than 60% of the time
  ([ClashEval, NeurIPS 2024](https://arxiv.org/abs/2404.10198)).
- In a security setting, a plain reviewer shown a detector's verdicts on 97 hard intrusion cases agreed every
  time (zero corrections, zero harms). A tool-using agentic reviewer that could override changed 18 decisions:
  **2 corrections and 16 new errors** ([Hossain et al.](https://arxiv.org/abs/2612.06885)).
- LLMs also over-predict severity ([Al Haddad et al.](https://arxiv.org/abs/2510.18508)); the best prompting
  reached only 49.58% severity accuracy on bug-bounty reports ([Narratives Mislead, PP](https://arxiv.org/abs/2610.24623)).

**Design consequence.** Facts are given freely (a deterministic layer is simply more reliable at "is port 443
open"). Verdicts are withheld until the model has committed. Making people decide before seeing an AI
recommendation also reduces overreliance ([Bucinca et al., CSCW 2021](https://arxiv.org/abs/2102.09692)).

## 2. Propose with the model, dispose with a verifier

- Without an external verifier, self-critique degraded performance
  ([Stechly et al., ICLR 2025](https://arxiv.org/abs/2402.08115); [Huang et al., ICLR 2024](https://arxiv.org/abs/2310.01798)).
  The LLM-Modulo framework pairs generators with external critics
  ([Kambhampati et al., ICML 2024](https://arxiv.org/abs/2402.01817)).
- IRIS used an LLM to infer taint specifications while CodeQL did the sound analysis: 55 vulnerabilities versus
  27 for CodeQL alone ([IRIS, ICLR 2025](https://proceedings.iclr.cc/paper/2025/hash/582d4e27fa24168f3af1f4582655034b-Abstract-Conference.html)).
- Static confirmation removed 65.84% of false positives ([GPTScan, ICSE 2024](https://arxiv.org/abs/2308.03314)).
  Checking each LLM claim's premises raised kernel warning precision from 0.10 to 0.72
  ([BugLens](https://arxiv.org/html/2504.11711v3)) and gave 25 runtime reproductions against 3 for an unchecked
  adjudicator ([VulnSAGE, PP](https://arxiv.org/abs/2610.23035)).

**Design consequence.** The seven-stage [hybrid pipeline](concepts/hybrid-pipeline.md) and its
[reconciliation states](concepts/reconciliation.md). The model may add (with citation), dispute (with a
contradicting fact) and flag. Only a deterministic check confirms or closes.

## 3. Aggregation detects disagreement, it does not find truth

- Heterogeneous models are the one factor that consistently makes multi-agent methods beat single agents
  ([Zhang et al., PP](https://arxiv.org/abs/2502.08788)). Majority voting explains most of debate's gains
  ([Choi et al., NeurIPS 2025](https://arxiv.org/abs/2508.17536)), and debate can turn correct answers wrong
  ([Wynn et al., PP](https://arxiv.org/abs/2509.05396)).
- LLM errors on CVSS are correlated across vendors ([Jafarikhah et al., PP](https://arxiv.org/abs/2512.06781)).
  43% of hallucinated package names recurred in all ten reruns, so voting cannot catch consistent hallucinations
  ([Spracklen et al., USENIX Security 2025](https://arxiv.org/html/2406.10279v3)).
- LLM judges show position bias and favour their own output
  ([Zheng et al., NeurIPS 2023](https://arxiv.org/abs/2306.05685); [Panickssery et al., NeurIPS 2024](https://arxiv.org/abs/2404.13076)).

**Design consequence.** No debate rounds. The aggregator clusters equivalent claims, reports k-of-n agreement,
anonymises and shuffles inputs, and preserves verified minority claims. Confidence is reported as separate
signals, because verbalised confidence clusters at 80 to 100% and models gave a planted, unrelated CVE a mean
confidence of 96.4 out of 100 ([Qian et al., PP](https://arxiv.org/abs/2610.20417)).

## 4. Attacker-controlled bytes

- Decoy services hijacked attacking LLM agents more than 95% of the time ([Mantis, PP](https://arxiv.org/abs/2410.20911)).
  Malicious server responses got a security agent to run reverse shells in all 14 variants
  ([Mayoral-Vilches, PP](https://arxiv.org/abs/2508.21669)).
- Undefended network-log injection succeeded 87.3% (GPT-4o), 74.8% (Claude 3.5 Sonnet) and 88.2% (Llama-3-70B)
  of the time ([LogInject, PP](https://arxiv.org/abs/2607.14493)). In cloud logs, a hosted prompt-shield service caught 1 of 32 payloads
  and another caught none ([LogJack, PP](https://arxiv.org/abs/2604.15368)).
- Spotlighting left 51.4% attack success on long logs and got worse as context grew; only a full layered stack
  reached 8.4% ([LogInject](https://arxiv.org/abs/2607.14493)). Adaptive attacks bypassed twelve published
  defences at above 90% success ([Nasr, Carlini et al., USENIX Security 2026](https://arxiv.org/abs/2510.09023)).
- Architectural designs come with guarantees: CaMeL solved 77% of AgentDojo tasks with provable security
  ([CaMeL, PP](https://arxiv.org/abs/2503.18813); [Design Patterns, PP](https://arxiv.org/abs/2506.08837)).

**Design consequence.** The [injection model](concepts/injection-model.md): capability denial first, then
quarantine, normalisation, never letting the model decode, output drift checks, and treating injection
attempts as findings.

## 5. Identifiers are looked up, never written

- ChatGPT produced plausible advisories for 96% of real and 97% of fake CVE IDs
  ([Abdullah et al., PP](https://arxiv.org/abs/2506.13161)). 19.7% of recommended packages did not exist
  ([Spracklen et al.](https://arxiv.org/html/2406.10279v3)).
- A stated CVSS score matched the model's own predicted vector for only 3.4% of CVEs; computing the score from
  the vector in code lifted critical recall from 50.7% to 73.3% ([Dixit et al., PP](https://arxiv.org/abs/2610.24297)).
- LLM ATT&CK labels agreed with expert mappings about 39% of the time
  ([Bonhomme and Dulaunoy, PP](https://arxiv.org/abs/2607.25572)).
- Only about a fifth of published HTTPS configuration guides recommend TLS 1.3, so training data holds outdated
  advice ([PP](https://arxiv.org/pdf/2111.00703)).

**Design consequence.** CVE, CWE, CPE, ATT&CK and package identifiers come only from deterministic output or
the local [intel store](intel.md). Scores are computed in code. Counts are copied from deterministic fields.
A deny-list rejects deprecated advice. Hallucination defence and injection defence are one control:
every claim must cite the evidence that supports it.

## 6. Structured output has a reasoning tax

Format restrictions degraded reasoning ([Tam et al.](https://arxiv.org/abs/2408.02442)). The loss depends on
model capacity, and letting a model reason freely before formatting recovered 80 to 87% of it
([Fan, PP](https://arxiv.org/abs/2606.09410)). GVA puts `reasoning` and `evidence_refs` before the verdict fields, and gives small
local models a free-text-then-extract path.

## 7. Every tool gets an exact core and a bounded model

The report works through each tool: which checks are deterministic (parsing, rules, counting, scoring), what
the model adds (context, intent, semantic labelling, hypotheses), and the guardrail that applies.

| Tool | Deterministic core | Model contribution | Guardrail |
|---|---|---|---|
| nmap | XML parsing, profiles, CPE, version-to-CVE candidates, KEV and EPSS | Exposure context, backport arguments | Never mints a CPE or CVE |
| dns, subdomains | Records, SPF lookup counting, DMARC and DKIM, takeover fingerprints | Spoofability overall, lookalike candidates | No takeover claim without a fingerprint |
| tls, http, jwt | Protocols, suites, headers, CSP, RFC 8725 checks | Context priority, custom-claim semantics | Deprecated-advice deny-list; model sees decoded JWT JSON only |
| pcap, logs | Aggregates, template extraction, rule-based severity | Narrative, borderline adjudication | Pseudonymise; highest injection exposure |
| config, hashes | Firewall anomaly taxonomy, hash identification, zxcvbn, NIST SP 800-63B | Intent, migration plans | Model never finds anomalies from raw rules; no hashes to hosted models |
| api | Spec lint, owner-versus-other diffs, authorisation oracles | Semantic labels, logic hypotheses | Flag, never clear; no HTTP tool |
| score | CVSS calculation, SSVC tree, KEV and EPSS | Technical Impact proposals, remediation text | No identifier or score from the model |
| ingest | Format fingerprints, Sigma and stateful detectors | Mapping specs for unknown formats, hypotheses as read-only queries | Model returns specs, never mapped records |

## 8. What was verified, and what was not

Nine figures the design leans on were spot-checked against their abstracts. Seven held. Two did not: a KEV and EPSS
figure and one rule-generation percentage were not supported by the cited abstracts, and GVA does not rely on them. The report lists the
remaining gaps explicitly:

- nothing directly tests blind-then-reveal against seeded judgement
- nothing benchmarks model triage of nmap, DNS, TLS, header or JWT evidence
- hallucinated indicators in pcap narratives have not been measured
- no one has measured what a dual-model split costs in triage quality

These gaps are why the [evaluation harness](evaluation.md) is a deliverable and not an afterthought.

## Read the full report

The complete report, with per-tool sections and the full bibliography, is
`reports/Hybrid LLM security analysis.md` in the
[repository](https://github.com/morpheuslord/GPT_Vuln-analyzer).
