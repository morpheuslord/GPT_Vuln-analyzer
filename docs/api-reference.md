# API reference

Python API for the shared core. Interfaces (CLI, REST, TUI, web) call the same `Runner`, so this is the layer to
use when you embed GVA or write a tool. The REST API has its own page: [REST API](interfaces/api.md).

## Writing a tool

A tool declares a `ToolSpec` and implements `collect`, `analyse` and `evidence_pack`. Everything after that is inherited from the pipeline.

::: gva.core.tool

## Findings and the ledger

::: gva.core.findings

## Evidence packs

::: gva.core.evidence

## The hybrid pipeline

::: gva.core.pipeline

## Running tools

::: gva.core.run

## Results

::: gva.core.results

## Scope and safety tiers

::: gva.scope

## Settings

::: gva.settings

## Errors

::: gva.errors
