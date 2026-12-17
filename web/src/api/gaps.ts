/*
 * Things the views would like that the REST API contract does not provide (yet).
 * Each sentence is shown in the view it affects, so the UI explains the gap instead of
 * guessing or inventing data. Remove an entry when the API grows the capability.
 */
export const CONTRACT_GAPS = {
  intelSources:
    "This server reports one intel age. Per-source snapshot dates (NVD, OSV, KEV, EPSS and the rest) are shown by gva intel status on the server.",
  providerDetails:
    "Provider keys and model names are set on the server, in environment variables or gva.toml. This page only shows which providers the server can use.",
  scopeStore:
    "Your scope draft is kept in this browser and sent with each tool run. The server checks it again when the run starts.",
  diffBaseline:
    "The server compares a run with the previous run of the same name. Pick a different run to compare a different pair.",
  factValues:
    "The API lists which facts a finding cites but not their values. Open the run's report on the server to read the raw evidence.",
} as const;

export type ContractGap = keyof typeof CONTRACT_GAPS;
