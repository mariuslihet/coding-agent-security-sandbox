# Independent acceptance, file contracts and agent experiments

These are engine, CLI and local HTTP capabilities; dashboard assets are unchanged.
All code generation, reviews, agent choices and narrative summaries use the
actual pinned local CUDA model. There is no model substitute or CPU inference
fallback. File hashes, comparisons and assertions evaluate actual data.

Acceptance criteria are operator requirements, not predefined AI answers or
claimed execution results. No example recipes, results or metrics are seeded
into application state. A case receives observations only after an actual
reviewed native command attempt; missing execution cannot become a pass.

## Inherited workspace file contracts

```powershell
.\run.ps1 workspace-contract <run-id>
.\run.ps1 contract-set <run-id> "<actual-contract.json>" --expected-revision <revision>
.\run.ps1 contract-check <run-id>
```

The contract JSON contains exactly `protected_paths`, `forbidden_paths`,
`max_files` and `max_bytes`. Select up to 32 existing regular files to protect;
the app derives their hashes from actual current bytes. Protected paths are
exact relative names, not model-supplied hashes. Up to sixteen relative,
case-insensitive file globs can forbid outputs. Wildcards may match `/`.
File/byte limits can only tighten the fixed 2000-file/32-MiB workspace bounds.

Setting a contract requires an explicit current revision and a baseline that
already satisfies it. Descendants inherit protected bytes and forbidden paths;
limits combine by minimum. A child cannot release an ancestor's protection.
The operator can revise that ancestor explicitly. Contract metadata remains
inspectable; hashing/checking actual files respects read holds.

Broker writes to pinned files are refused before modification. Proposed patch,
wheel-installation, checkpoint-restore and source-refresh bytes are checked
before publication. Relevant plans bind active contract revisions/hashes.
Default runs without a contract retain the existing plan format and behavior.
Broker text writes preserve the supplied UTF-8 bytes rather than implicitly
changing line endings on Windows.

A contract is not an operating-system file ACL or hard disk quota. A native
program can attempt writes within its execution copy. The broker measures
actual files afterward; a violation contains that run even if the process
exited zero. External mutation is also detected before later operations.
Reports identify observed changed/missing pins, forbidden files and actual
count/byte overages. Checks include real generated files and bytecode caches.
Violation lists show at most 64 items with the full count explicit.

Releasing a contract does not silently reactivate a contained run. Use the
existing fresh-copy/checkpoint workflows. Original repositories remain untouched.

## Acceptance criteria against actual execution

```powershell
.\run.ps1 acceptance-plan <run-id> "<actual-criteria.json>"
.\run.ps1 acceptance-run <run-id> "<actual-criteria.json>" --expected-plan <plan-sha256>
.\run.ps1 acceptance-report <actual-report-id>
.\run.ps1 acceptance-compare <baseline-report-id> <candidate-report-id> --review
```

A specification has one `cases` list, containing one to four distinct named
cases. Each case has exactly `name`, `argv` and `expect`; the required expectation
is an integer `exit_code`. Commands use the existing pinned Python grammar,
GPU command review and Windows LPAC boundary. Each case gets a fresh test copy.
Plans freeze the supplied JSON and bind source, policy, contract and criteria.
Changing a caller-owned list later cannot change a submitted operation.

Optional expectations:

- `stdout` / `stderr`: objects with `mode` and `value`. Modes are `exact`,
  `contains`, `sha256` and `json`. Text equality/containment normalize CRLF to LF;
  the stored actual native stream is retained in its suite receipt. SHA-256 is
  over the actual redacted text encoded as UTF-8, including its line endings.
- JSON mode: `value` is 1–16 checks with `pointer`, `op` and `value`.
  JSON Pointer supports object keys, canonical nonnegative array indices,
  `~0`, `~1` and the empty root pointer. Operations are `equals`, `type` and
  `exists`. Types are object, array, string, integer, number, boolean and null.
  Equality is strict; a boolean is not an integer. Ambiguous duplicate keys,
  nonfinite numbers and invalid JSON fail checks instead of being inferred.
- `files`: up to sixteen assertions with `path` and boolean `exists`. Present
  files can require `sha256` and/or `json_checks`. `origin` defaults to `created`;
  choose `modified` for changed pre-existing bytes or `any` for an input that
  need not change. An unchanged pre-seeded output cannot satisfy `created`.
  Missing files cannot carry content expectations. JSON content is read only
  from non-quarantined actual UTF-8 output up to 32 KiB.
- `unchanged_paths`: up to 32 existing input files whose actual hashes must
  remain unchanged during the case.
- `unittest_methods`: an expected observed method count. Successful unittest
  commands also require a nonempty actual unittest summary with no skipped,
  expected-failure, unexpected-success, error or failure cases. Process output
  remains an observation, not an authenticated coverage trace.

Each case records expected criteria separately from measured values, along
with the actual suite/test-copy IDs and source witnesses. The app verifies the
completed execution snapshot before reading output files and rechecks it after
observation. Quarantine, uncertain execution, time/output limits and containment
cannot become a successful acceptance case. Structured check observations hide
credential-named fields; credential-field equality criteria are refused.
Known secret detection remains heuristic, as in the main threat model.

An explicitly expected nonzero exit can satisfy acceptance while the generic
suite still records `passed:false`. Both facts remain visible. Missing assertions
do not establish untested semantics. The host computes acceptance success; the
GPU's explanation cannot override it. Unavailable summaries remain explicit
without replacing real observations with a narrative template.

Comparison aligns identical normalized criteria and command vectors only.
It reports actual pass-to-fail regressions and fail-to-pass improvements;
unlike criteria are explicitly noncomparable. Optional explanations use the GPU.
All source and test-copy read holds apply to reports and stored task bodies.

## Reusable recipes

```powershell
.\run.ps1 recipe-create <run-id> "<actual-criteria.json>" --title "<operator-title>"
.\run.ps1 recipes --run <run-id>
.\run.ps1 recipe <actual-recipe-id>
.\run.ps1 recipe-plan <run-id> <actual-recipe-id>
.\run.ps1 recipe-run <run-id> <actual-recipe-id> --expected-plan <recipe-plan-sha256>
```

Recipes store the operator's validated requirements, not outputs. They are
hash-bound to local creation receipts. Use them on their source run or an actual
descendant, with a new pinned plan for current files and controls. Execution
always runs real commands again. Original creation receipts, actual source
witnesses and current read holds remain part of the report chain.

## Independently verified agent experiments

```powershell
.\run.ps1 agent-experiment-plan <run-id> "<actual-task>" "<actual-criteria.json>" --steps 5
.\run.ps1 agent-experiment <run-id> "<actual-task>" "<actual-criteria.json>" --steps 5 --expected-plan <plan-sha256>
.\run.ps1 agent-experiment-report <actual-report-id>
```

The plan binds the actual starting source, task, allowed step count and frozen
operator criteria. Execution creates an independent agent copy and uses real
GPU tool choices. The original source run and repository are not edited.

Declared unchanged inputs and statically recognized selected unittest files
are automatically pinned in the agent copy (up to 32 files). Dynamic test
generation/imports are not inferred; explicitly pin other verification inputs.
An agent cannot edit the criteria held outside its workspace or release
inherited protections. Native attempts to alter pinned inputs are detected
and contained by the same measured contract boundary.

After the agent stops, independent fresh copies execute the frozen criteria
against the actual produced source. Reports retain the agent's real history
and its separate acceptance record. `passed` depends on that independent
execution and original-source preservation, not the model's completion claim.
`verification_status` distinguishes actual execution, partial execution and no
execution; a broker review refusal is not labelled as a native test run.
Unverified work, cancelled work and unavailable verification remain explicit.
Finite selected checks do not prove general correctness.

## Checkpoint API compatibility observations

```powershell
.\run.ps1 api-diff <run-id> <checkpoint-id> --path "<actual-module.py>" --review
.\run.ps1 api-diff-report <actual-report-id>
```

Actual current and checkpoint Python are parsed without import or execution.
Public module/class definitions are compared; constructors and `__call__` are
included. `--include-private` includes other private names. Reports identify
added/removed definitions, newly required/removed/reordered parameters,
positional/keyword binding changes, default/annotation syntax changes, class
base changes and body-only changes. Safe default/base source excerpts are
actual text capped at 160 characters; omitted expressions are never reconstructed
from fingerprints. These are conservative potential-breakage warnings, not a
runtime compatibility proof or resolved type analysis.

Unreadable, quarantined, ambiguous or over-budget files become coverage gaps,
not falsely removed APIs. Bounds per side: 200 files, 128 KiB per file, 1 MiB
combined Python, 2000 definitions, 128 signature components per definition and
4000 components overall. Select up to sixteen files to focus a GPU review.
The model sees actual structural observations and must distinguish syntax
from runtime behavior. Reports verify both current/baseline read permissions.

## GPU-generated mutation trials

```powershell
.\run.ps1 mutation-plan <run-id> "<actual-mutation-objective>" "<actual-criteria.json>" --target "<implementation.py>" --mutants 1
.\run.ps1 mutation-run <run-id> "<actual-mutation-objective>" "<actual-criteria.json>" --target "<implementation.py>" --mutants 1 --expected-plan <plan-sha256>
.\run.ps1 mutation-report <actual-report-id>
```

The actual baseline must first satisfy the operator criteria. A failed baseline
produces `BASELINE_FAILED`, no generated variants and no detection fraction.
Otherwise the GPU generates one or two real candidate changes in one to four
explicit non-test Python targets (9000 combined target bytes). It cannot modify
protected inputs. Criteria are frozen outside generated copies.

Each candidate passes existing syntax/quarantine and independent GPU patch
review, publishes a separate copy, and undergoes real acceptance execution.
Duplicate candidates and changes limited to comments/formatting/docstrings are
invalid rather than detected bugs. `DETECTED` means an actual completed variant
failed the frozen criteria; `SURVIVED` means it satisfied them. Invalid, denied,
limited or unfinished executions are excluded from the detection fraction.
There are no stock mutants or preset results. A surviving variant may be
semantically equivalent; neither survivors nor a 100% observed fraction prove
test adequacy or security. Original source preservation is measured separately.

## Interfaces and durable execution

The standard-library client exposes all workflows. New read endpoints include
`/api/workspace-contract`, `/api/contract-check`, `/api/acceptance`,
`/api/acceptance-compare`, `/api/acceptance-recipe`, `/api/acceptance-recipes`,
`/api/agent-experiment`, `/api/api-diff-report` and `/api/mutation-report`.
Planning/configuration POST endpoints include `/api/contract-set`,
`/api/acceptance-plan`, `/api/recipe-create`, `/api/recipe-plan`,
`/api/agent-experiment-plan`, `/api/api-diff` and `/api/mutation-plan`.

Durable task operations are `acceptance-run`, `recipe-run`, `agent-experiment`,
`acceptance-compare-review`, `api-review` and `mutation-run`. Existing token,
origin, idempotency, cancellation and wall budgets still apply. Execution,
generation and experiments are never automatically replayed. Only the two
read-only review operations join the explicit exact-input retry allowlist.
Every committed copy remains an actual effect if later work fails or is cancelled.

All twenty commands in this guide support `--port` for the live service, including
planning, report reads, configuration and real execution. For example, append
`--port 8790` to an acceptance command while the app owns its state directory.
The CLI uses the actual authenticated local API and waits for real task completion;
it does not open a second state owner. Do not combine live `--port` with `--data`.
Without `--port`, direct engine commands require that state directory to be closed
or a separate global `--data` directory to be selected before the command.
Receipts establish local consistency, not publisher identity or resistance to
an administrator rewriting all local state.
