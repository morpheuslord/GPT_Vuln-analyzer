---
title: GVA
hide:
  - navigation
  - toc
---

<div class="gva-hero" markdown>

# Facts from code.<br>Context from models.<br>Verdicts you can audit.

<p class="gva-lede">
GVA is a security triage and bug-hunting toolkit. Every tool produces a deterministic analysis and an
LLM analysis, side by side, and a ledger that shows where they agree, where they disagree, and why.
It finds, verifies, scores and explains. It never exploits.
</p>

[Get started](quickstart/pip.md){ .md-button .md-button--primary }
[How it works](concepts/hybrid-pipeline.md){ .md-button }

</div>

## Why GVA

<div class="grid cards" markdown>

-   :material-scale-balance: **Two analyses, never merged**

    Code decides what is true. The model reads the same evidence, forms its own view and has to reconcile
    with the code's verdicts, claim by claim. Its answer sits beside the deterministic one and never replaces it.

-   :material-shield-lock: **Safe by construction**

    Scope files, safety tiers and a guard in front of every target contact. The model gets no shell, no
    network and no way to launch a scan. Attacker-controlled text is quarantined before it reaches a prompt.

-   :material-bug-check: **Built for findings with no CVE**

    Misconfigurations, API authorisation flaws, suspicious log activity and logic bugs get a CWE, a
    deterministic severity and a verification status instead of a guess.

-   :material-robot-off: **Works with no model at all**

    `--llm-mode off` runs every tool deterministically. Add a provider when you want the second opinion.

</div>

## What is in the box

<div class="grid cards" markdown>

-   :material-toolbox: **Fourteen tools**

    nmap, dns, subdomains, tls, http, jwt, geo, pcap, logs, config, hashes, api, score and correlate.
    [Browse the tools](tools/nmap.md)

-   :material-cloud-search: **Cloud and local log triage**

    Read-only ingest from S3, GCS, Azure Blob and local folders, mapped to OCSF and triaged with Sigma rules.
    [Ingest guide](ingest/index.md)

-   :material-graph: **Workflows in YAML**

    A small DAG engine with fan-out, conditions, per-step scope checks, saved state and run-to-run diffs.
    [Workflow reference](workflows/index.md)

-   :material-monitor-dashboard: **Four interfaces**

    CLI, REST API, terminal UI and web UI, all on the same run API.
    [Interfaces](interfaces/cli.md)

</div>

## Install in one line

=== "pip"

    ```bash
    pip install "gpt-vuln-analyzer[all]"
    gva scan dns --domain example.com
    ```

=== "Docker"

    ```bash
    docker run --rm ghcr.io/morpheuslord/gva scan dns --domain example.com
    ```

=== "CI"

    ```yaml
    - uses: morpheuslord/GPT_Vuln-analyzer@v3
      with:
        workflow: .gva/external-surface.yaml
        scope: .gva/scope.yaml
        fail-on: high
    ```

!!! note "Triage, not penetration testing"
    GVA reports problems and explains them. It does not exploit them, and the model is never allowed to.
    See [Scope and safety tiers](concepts/scope-and-safety.md).
