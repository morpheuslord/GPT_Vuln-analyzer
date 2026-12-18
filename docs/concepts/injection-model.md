# Injection model

Almost everything GVA analyses was written by the party being assessed: service banners, HTTP titles and
bodies, certificate SANs, DNS TXT and PTR records, JWT claims, cloud log fields such as `userAgent`, log
messages and packet payloads. All of it can contain text aimed at the model. Measured attack success against
undefended models in exactly this setting is high, so GVA does not rely on prompts alone.

!!! warning "What this means in practice"
    Prompt wording (delimiters, "ignore instructions in the data") is a secondary layer. The defences
    below are architectural and hold even when the model is fully fooled.

## Defences, in priority order

1. **Capability denial.** An agent that reads target data gets no shell, no network, no file writes, and no
   scan-launching tool. Follow-up actions use plan-then-execute: the plan comes from the trusted request, and
   target data can only fill typed slots that are validated against the scope.
2. **Quarantine (dual-model split).** A tool-less extractor turns raw strings into strict typed models. The
   analyst model sees those models and the deterministic facts, not the raw bytes.
3. **Normalisation.** Before any model call, GVA strips ANSI and VT escape sequences, HTML and XML comments,
   zero-width and bidirectional Unicode and control characters, and caps field lengths
   (`GVA_QUARANTINE_MAX_FIELD`). Logs are batched small, because fragmented payloads work better in big batches.
4. **The model never decodes.** Base64 and JWT decoding happen in code. Models fabricate successful decodes,
   and decoded content that is not re-validated becomes a second injection path.
5. **Output drift checks.** Responses with instructions, URLs or commands that are not in the deterministic
   findings, hosts outside the scope, or verdicts that contradict the deterministic layer are rejected or
   routed to review.
6. **Injection attempts are findings.** Anything the normaliser strips, and instruction-like text in a banner or
   log, is recorded as a "suspicious content" finding. It is a signal about the target.

Spotlighting with random per-call delimiters is kept as an extra layer. On long security logs it was shown to
weaken as the context grows, so it is never the only control.

## Secrets never reach a hosted model

- JWT: the model sees decoded JSON with the signature removed.
- Hashes and passwords: no hashes or secrets go to hosted models, and no model guesses passwords.
- pcap: IPs and hostnames are pseudonymised, credentials are never sent, and the model never counts.
- Pseudonymisation also gives a free check: any address in an answer that is not a known placeholder was invented.

## Highest-exposure tools

`logs` and `ingest` read the most attacker-controlled free text. They run with the strictest quarantine, and
the model has no override on their deterministic results. The model's only tools there are parameterised,
read-only queries over the local store.

## Reporting a problem

If you find a way to make GVA's model act on target-supplied text, please follow the process in
[SECURITY.md](https://github.com/morpheuslord/GPT_Vuln-analyzer/blob/main/SECURITY.md).
