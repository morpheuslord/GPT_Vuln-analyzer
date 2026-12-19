# Log triage

GVA already recognises each object's log format on its own (see [formats](formats.md)). Log
triage adds detection rules that read what those formats hold beyond API calls: network and
flow logs, web and load balancer logs, DNS logs, sign-in and host logs, and application logs.
Every rule runs on the read-only store like the other [detectors](detectors.md), and every
rule can be switched off or tuned.

!!! note "Plan (branch `log-triage`)"
    1. `gva.ingest.triage`: one module with the rule catalogue, each rule with typed options.
    2. `[settings.triage]`: rules on or off, per-rule options, format overrides by key pattern.
    3. CLI: `--disable-rule`, `--rule-option RULE.key=value`, `--format-map 'glob=format'`,
       `--list-rules`.
    4. New formats picked up by auto-detection: `json_app` (structured JSON app logs),
       `firewall_kv` (iptables, ufw, nftables lines), `web_error` (nginx and Apache error logs).
    5. Rules wired into `gva ingest` and listed in the "what was analysed" block.
    6. One quick run per rule on generated sample logs; docs updated.
