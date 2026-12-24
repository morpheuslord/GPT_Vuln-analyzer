# Web UI

GVA ships a small single-page web UI for launching runs and reading their results. It
talks only to the REST API (`gva serve`), so everything it shows can also be fetched with
`curl`, and it has no state of its own on the server.

![A finished run: the severity bar, the ledger of findings and the drawing that explains the seal](../assets/web/run-light.png#only-light){ width="1440" }
![A finished run: the severity bar, the ledger of findings and the drawing that explains the seal](../assets/web/run-dark.png#only-dark){ width="1440" }

## Starting it

```bash
pip install 'gva-analyzer[web]'
gva gui                 # starts the API and the UI on 127.0.0.1:8000 and opens a browser
gva gui --port 9000     # try another port first (the next free one is used if it is busy)
gva gui --no-browser    # print the address instead of opening it
```

`gva gui` only ever binds to this machine (127.0.0.1). To reach GVA from another machine,
use `gva serve`, which refuses a non-loopback address unless an API token is set:

```bash
GVA_API_TOKEN=... gva serve --host 0.0.0.0 --port 8000
```

The UI is served from the same origin as the API, at `/`. API routes keep their own paths
(`/runs`, `/tools`, ...); the UI uses hash routes (`/#/runs/r-...`), so the two never clash.

## Pages

| Page | What it shows |
| --- | --- |
| Runs | Every run, newest first: state and how long it took, when it started, finding counts by seal, hypotheses, exit code. A strip on top counts the runs shown, running and failed, the conflicts to review and the hypotheses. Filter by state and kind. |
| Launch | Run one tool or a workflow. The tool's inputs come from its JSON Schema. Choose a scope (one target, or your scope draft), model analysis mode and providers, and an optional MFA code. A "This run" slip beside the form says in words what will be sent. |
| Run | The run's facts in one block. Live progress as a stage-by-provider matrix (D, Q, B, R, V, A, O), a bar for each task that is counting (hosts, records, downloads, model batches; a sweeping bar while the total is unknown), finished tasks folded into one line, and a timed activity log of tool steps, provider results, warnings and errors, all fed by the run's event stream (see [Live progress](../concepts/progress.md)). Once the run ends, a "What was analysed" panel per report: its summary, the counts behind it, masked sample lines and a dry-run badge; an empty run reads "No findings in ..." (see [What was analysed](../concepts/coverage.md)). Then the ledger, the hypotheses and the disagreements on separate tabs. A bar shows how the findings spread over the severities; press a part to filter by it. Until a finding is open, a drawing explains the seal and filters by state. |
| Finding detail | The measured result and each model's view side by side, the facts both cite, and the confidence numbers. |
| Diff | How much is new, resolved and unchanged as one bar, then the lists: new, resolved and unchanged findings of a run compared with the previous run of the same name. Hypotheses are never part of a diff. |
| Scope | Write a scope file with line-numbered checks against the same schema the server uses. The draft stays in this browser and goes out with each tool run. |
| Intel | How old the server's vulnerability intel snapshot is, on a ruler with the 7-day limit marked, and the command to update it. |
| Settings | The API token for this tab, what the server can do, how the UI looks (theme, row height, motion, sidebar), shortcut and live progress preferences (show the activity log, show every detail). |

The pages are listed in a sidebar that folds to icons; on a phone they are in a menu in the top bar.

Where the REST API does not offer something a page would want (per-source intel dates,
provider model names, fact values), the page says so in a short note instead of guessing.

### Launching a run

![The Launch page, with the form on the left and the This run slip on the right](../assets/web/launch-light.png#only-light){ width="1440" }
![The Launch page, with the form on the left and the This run slip on the right](../assets/web/launch-dark.png#only-dark){ width="1440" }

Inputs that a tool marks as secret, such as the token `jwt` reads, are hidden as you type. Cloud sources that ask
for an MFA code take it in the "MFA code" field under Model analysis, which is hidden too. Both go out once, with
that run.

### Reading a finding

![A finding with the measured result on the left and the models' views on the right](../assets/web/finding-light.png#only-light){ width="1440" }
![A finding with the measured result on the left and the models' views on the right](../assets/web/finding-dark.png#only-dark){ width="1440" }

## Colour and motion

The UI is black and white, in a light and a dark theme. Colour is kept for two things: how severe a
finding is, and how a run or a check is doing. It always comes with a word or a shape, so nothing depends
on seeing it. Animations are short, move things only into the place they already have, and stop when the
system asks for reduced motion or when Motion is Off in Settings.

## The reconciliation seal

Every finding carries a split seal, drawn in ink. The left half is the measured (deterministic)
result; the right half is the model. Side and shape carry the meaning, so the seal reads the same in
both themes, and every seal has its state in words for screen readers. The finding page follows the same
rule: measured on the left with a solid line, the model on the right with a dashed one.

| Seal | State | Meaning | Fails a build |
| --- | --- | --- | --- |
| Both halves solid, pulled apart | Conflict, needs review | The measured result and the model disagree in a way only a person can settle. | Only with `fail_on_conflict` |
| Left solid, right hatched | Measured, disputed | A rule raised it and a model disputes it, citing a fact. The rule's result stands. | Yes |
| Both halves solid | Both agree | A rule raised it and the model analysis agrees. | Yes |
| Left solid, right empty | Measured only | A rule raised it; no model added to it. | Yes |
| Left checked, right solid | Model, verified | A model raised it and a deterministic re-check confirmed it. | Yes |
| Left empty, right dashed | Hypothesis | A model claim no check confirmed. Kept off the ledger. | Never |

The model's confidence is shown as "Model, uncalibrated" and is never used to sort.

## Keyboard

| Keys | Does |
| --- | --- |
| `Ctrl+K` (`Cmd+K` on a Mac) | Search pages, runs and actions |
| `?` | List the shortcuts |
| `g` then `r`, `l`, `d`, `s`, `i`, `,` | Go to Runs, Launch, Diff, Scope, Intel, Settings |
| `j` / `k` or the arrow keys | Next / previous finding in the ledger |
| `Home` / `End`, `Page Up` / `Page Down` | First, last, or a screen up or down in the ledger |
| `Enter` or `Space` | Open the focused finding |
| `/` | Filter the ledger |
| `Escape` | Close the palette or a dialog |

Single-key shortcuts can be switched off in Settings if they clash with a screen reader or
speech input; `Ctrl+K` and `Escape` always work. Shortcuts never fire while you type in a field.

## The API token

When the server has `GVA_API_TOKEN` set, the UI asks for it on the Settings page. The token
is kept in this browser tab's `sessionStorage` only: it is never written to `localStorage`,
a cookie or a URL, is sent only as `Authorization: Bearer ...`, and is forgotten when the tab
closes. The field never shows a saved token back.

## What the browser keeps

| Where | What | Until |
| --- | --- | --- |
| `sessionStorage` | The API token, if the server needs one | The tab closes, or you forget it in Settings |
| `sessionStorage` | What you picked for the last launch: the tool, its choices and switches, the scope, the models | The tab closes |
| The page's memory | What you typed for the last launch, without its secrets, so a repeat run needs little retyping | You reload or close the page |
| `localStorage` | Theme, row height, motion, sidebar and shortcut choices, the two live progress switches, and the scope draft (a scope file is not a secret) | You clear the site's data |

Nothing you type or paste on the Launch page is ever stored. It is sent with that run, and what the page remembers
until you reload it leaves out:

- the MFA code, and every input the tool marks as secret, such as the token `jwt` reads
- workflow inputs named like a secret (`api_key`, `password`, `clientSecret` and so on), which are hidden as you type
- any target, input or pasted workflow that looks like it holds a credential: a sign-in or a signed link in an
  address, a JWT, a bearer or basic header, a private key or a well-known kind of API key

The last two go by names and shapes, so they can miss an unusual secret; reload the page to clear it. Keep secrets out of
workflow files: name an environment variable instead, as the [api tool](../tools/api.md) does with `token_env`.

!!! warning "Before 2.2.0"
    Once a run had started, 2.0.0 and 2.0.1 kept the `jwt` token, and any secret in a workflow's inputs or pasted
    YAML, in the tab's `sessionStorage` until the tab closed. 2.2.0 removes that copy as soon as it loads in the
    tab. If you used a live secret there on a shared computer, revoke it or let it expire.

Everything a finding contains comes from scanned targets or from models that read them, so
the UI renders it as plain, bidi-isolated text: no HTML, no links, no Markdown.

## Building the assets

The built UI lives in `src/gva/interfaces/web/static/` and is not committed. Build it
before `uv build` or a release:

```bash
cd web && npm ci && npm run build
```

`gva gui` says so, with this command, when the assets are missing.

## Keeping the types in step with the API

`web/src/api/contract.schema.json` is exported from the API's Pydantic models, and
`web/src/api/contract.ts` mirrors it by hand. After changing `gva.interfaces.api.schemas`:

```bash
uv run python -m gva.interfaces.web.contract web/src/api/contract.schema.json
```

then update `contract.ts` to match. `tests/interfaces/web/test_contract.py` fails while
either file is behind the models.

## Tests

```bash
cd web
npm test            # Vitest: components, views and the mocked API (msw)
npm run e2e         # Playwright smoke test in Chromium against npm run dev:mock
npm run dev:mock    # the whole UI on http://127.0.0.1:5179 with fixture data, no server needed
cd .. && uv run pytest tests/interfaces/web
```

`npm run dev:mock` accepts `?mock=auth` (as in `http://127.0.0.1:5179/?mock=auth#/`) to
simulate a server that needs the token `demo-token`.

CI needs a web job for changes under `web/**`: `npm ci && npm run lint && npm run typecheck
&& npm test && npm run build && npm run e2e`, and the release job must build the UI before
`uv build`.
