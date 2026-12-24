# Validation record

## Independent assurance and file contracts — 2026-12-24

The expanded full integration run passed **230 tests in 1122.54 seconds**,
including actual CUDA inference, Windows LPAC execution and headless Chrome.
It had no skips or failures. The pinned Qwen model reported **29/29 layers
offloaded to the GPU**. No model doubles, CPU inference fallback or substituted
AI answers were used. Operator acceptance criteria are requirements checked
against actual executions, not model answer templates.

This run covered inherited file contracts, acceptance criteria and immutable
recipes, independent agent experiments, checkpoint API deltas and GPU-generated
mutation trials. Earlier focused GPU runs passed two tests in **207.71 seconds**
and two in **182.84 seconds**. They observed actual zero-exit contract violations,
expected nonzero exits, real pass-to-fail regressions, agent-generated code
against independent inputs, and mutation results from executed candidates.

Small subsequent refinements added authenticated live CLI routing, structured
credential display protection, formatting-insensitive API comparisons and
execution-status reporting. The final non-model suite passed **219 tests in
44.52 seconds**, with twelve opt-in integrations skipped in that invocation.
Focused checks after the execution-status refinement passed **25 tests in
7.33 seconds**. The full 230-test run preceded these refinements; this is not
a claim that all 231 current tests ran together at the final revision.

The final agent-verification revision was then exercised with a fresh genuine
CUDA/native integration: **one passed in 93.03 seconds**. It generated code for
new randomly selected inputs, executed independent unseen inputs, reported
`EXECUTED` from actual command evidence, preserved the original source, enforced
report/task read holds and verified its audit. Evidence remains under
`data/test-assurance-agent-final`.

A separate actual live CLI/GPU check executed the earlier agent-generated
program with newly selected inputs, 231 and 425. Its observed output passed
the frozen criteria, preserved the input file and source copy, and received
a fresh CUDA explanation. Evidence and actual report receipts are retained
under `data/validation-live-assurance-d170ac49`. No stored output was replayed
as a new execution.

An actual 38-file copy of this application's source was used for contract and
checkpoint metadata checks under `data/validation-assurance-real-cf502300`.
Protected writes were refused and restart checks verified saved receipts and
unchanged copy hashes. The source's quarantined files prevented acceptance
execution; that refusal remained explicit. API coverage reported its real gaps
rather than claiming complete analysis. The audit verified nine actual events.

A final before/after comparison used actual committed and edited project files
under `data/validation-actual-api-50a1ecb0`. Three source updates were accepted;
the client source remained quarantined. It identified three implementation-body
changes with unchanged public signatures, and retained its one coverage gap.
Original committed-source copies remained unchanged and the audit verified.

The final service restart passed all seven native isolation checks, verified
its audit, started the task worker with no pending work, and loaded all 29
model layers on the GPU. Its actual readiness evidence is saved in
`data/assurance-service-check.json`. Static dashboard assets and the native
launcher source retain their pre-change hashes. No commit or push was made.

See [independent assurance](independent-assurance.md) for all twenty new CLI
commands, live-service usage, HTTP/client interfaces and capability limits.

## Source-aware coding and execution outputs — 2026-12-23

New genuine GPU integrations passed before the broad regression run: source
context, generated patch/experiment and targeted execution in **146.81 seconds**;
the expanded proposal/failed-run repair pair in **248.21 seconds**; and actual
failed-run artifact capture/export plus GPU interpretation in **110.05 seconds**.
All used the pinned local Qwen CUDA runtime, with **29/29 layers offloaded** and
no model doubles, CPU inference fallback or substituted answers.

The repair integration first performed an actual behavior-preserving refactor,
observed the real pre-existing failing unittest, supplied its actual stderr and
exit to a new GPU proposal, and observed the repair pass in a fresh isolated copy.
The artifact integration retained JSON and PNG outputs from a genuine exit-code-2
process, exported byte-identical data, rejected later workspace drift and blob
tampering, and enforced read holds on captured data and stored task results.

Source refresh passed **12 actual-directory checks in 5.53 seconds**, including
local-edit preservation across repeated refreshes, add/delete/modify conflicts,
stale source/copy/control plans, quarantined incoming source, dependency-store
and file/directory conflicts, inherited holds and actual HTTP task completion.
The later case-alias/Git-metadata boundary set passed **38 checks in 6.15 seconds**.

Broad non-model testing exposed a real queue-state race: a worker waiting for
the engine lock could mark a task running before it began work, making immediate
retry after cancellation unreliable. It now remains queued until it acquires
the lock; queued cancellation releases its pending input immediately. The
deterministic regression and related boundaries passed **59 checks in 19.28
seconds**. Later source checks cover actual empty files with no invented line
numbers and deleted-module import impact; **19 passed in 5.95 seconds**.

The first full integration run completed with **194 passes and one failure in
1075.65 seconds** and exposed a genuine model-quality failure:
the model analysis identified the actual captured integer, but its response
contained a corrupted numeric token. A bounded exact-numeric grounding check
now rejects that response and permits one fresh real GPU inference. It neither
copies the expected fact into the answer nor returns the model's analysis as a
replacement answer. Missing evidence and repeated inference failure remain
explicit. The check is not a general factual-correctness proof.

Evidence is retained in `data/test-coding-gpu-initial`,
`data/test-coding-repair-gpu`, `data/test-coding-artifacts-gpu`,
`data/test-source-refresh-initial`, `data/test-sourcework-queue-corrected`,
`data/test-sourcework-git-case` and adjacent sourcework validation directories.
Temporary test repositories and generated arithmetic/media outputs
are actual executed test inputs/results, never production observations or AI
answer substitutes.

The expanded 202-test integration run completed with **200 passes and two
failures in 1051.24 seconds**. Both failures were genuine numeric-answer problems;
the app returned explicit unavailability instead of a substituted answer. The
question path now requests the direct answer before analysis under a dedicated
ordered schema, using prompt version `coding-sandbox-v5`. The fact-grounding
check is restricted to literal/recorded facts, not newly calculated values.
Both affected actual HTTP/CUDA/LPAC/release/checkpoint workflows then passed
independently: **2 passed in 245.81 seconds**, under
`data/test-sourcework-direct-answer-gpu`. This is not a claim that the entire
suite passed in a single run.

The final non-model run passed **194 checks in 40.84 seconds**, with nine opt-in
integrations skipped in that run. After the final question-format change,
source/task boundaries passed **53 checks in 15.42 seconds**. Failed and denied
job bodies now respect source/descendant read holds; listings retain status and
error codes without potentially source-bearing message bodies. Queued cancellation
remains available under a read hold. These boundaries use real requests and
actual scanner/validation denials, never fake model responses.

Actual-project metadata validation inspected **34 files**, indexed **159 symbols**
from **21 parsed Python files**, and reported **10 quarantined files** under the
current heuristic policy. Those observations are not confirmed-vulnerability
counts. It selected real `TaskControl.cancel` source, enforced a read hold,
tracked an actual unchanged import baseline, verified no incoming refresh changes,
and revalidated the source index after restart. All original source hashes stayed
unchanged and all eight validation events verified. No model was used for this
deterministic metadata check. Evidence is under
`data/validation-sourcework-metadata-fef7b283`.

The final service was restored with prompt version `coding-sandbox-v5`.
All seven actual native isolation probes passed, the actual model confirmed
**29/29 GPU layers**, the durable worker was alive with no pending work, and
the existing audit history verified. Startup evidence is retained in
`data/sourcework-service-check.json`; the capability/source-hash handoff is
`data/sourcework-handoff.json`. Nothing was committed or pushed.

All **26 added CLI help paths**, 53 Python syntax files and local documentation
links were checked. Dashboard and native launcher source hashes still match
`data/baseline-sourcework-794fcf05/hashes.json`. See the
[source-aware workflow guide](source-coding-workflows.md) for all interfaces and
their bounded coverage. No commit or push was made.

## Durable operations and repeated verification — 2026-12-22

The clean expanded run completed with **145 passes and one failure in 477.26
seconds**. The failure was a genuine model-quality problem: an integer-literal
question received only an assent. A bounded non-answer rejection and fresh GPU
retry were added; the affected genuine CUDA workflow then passed independently
in **89.43 seconds**. This is not a claim that the entire suite passed in one run.
No expected answer was supplied to replace the model output.

The final non-model regression run passed **157 tests in 21.04 seconds**, with
six opt-in integrations skipped in that run. Those skips do not count as passes;
the genuine GPU integrations and their independent results are recorded below.
The final five checks ensure malformed local task identifiers are rejected
before journaling, preventing nested request metadata from breaking result reads.

Focused boundary validation passed **64 checks in 9.23 seconds**, including
task-journal submission/result tampering, inherited controls, scanner reporting,
module shadowing and exclusive local service binding. New genuine GPU operations
passed in **98.16 seconds**: source search, finding explanation, enforced output
limits, native cancellation and inference cancellation. Repeated verification
passed its genuine CUDA/native integration in **111.97 seconds**, observing both
stable output and changing actual outputs, actual command regressions and report
tampering. The integrations ran real processes and model inference.

An earlier full run had 143 passes and one client timeout spanning a user pause;
its affected release integration independently passed in **104.16 seconds**.
The later clean run above is the relevant full-run result.

The actual application source was separately imported and inspected: 29 files,
41 observed policy findings and 41 SARIF results. An unchanged checkpoint
comparison retained those 41 observations with no new or resolved findings.
These are policy observations about actual source, not a count of confirmed
exploitable vulnerabilities. Evidence is retained in
`data/validation-operations-real-3b51211b` and the `data/test-hour-*` directories.

A final real HTTP/CUDA source validation also passed, with evidence under
`data/validation-operations-live-c534988b`. It generated an actual explanation
for a current source finding, reused only an explicitly idempotent task record,
enforced read holds on stored results and inherited write holds on a restored
fork, and verified the same 41 checkpoint observations. Original source hashes
remained unchanged. After service restart, the completed task and exact answer
survived without loading a model merely to retrieve history. All 23 validation
ledger events verified, and the actual inference confirmed 29/29 GPU layers.

Actual CLI checks on that saved source state verified the severity exit codes:
SARIF with `--fail-on HIGH` exited 2 for observed findings; an unchanged
checkpoint delta using the same threshold exited 0; literal source search exited
0 with real matches. The exported report is `data/hour-cli.sarif`, and results
are retained in `data/hour-cli-check.json`.

Durable task records bind input/header and terminal-result digests to the existing
ledger. Tests exercised restart interruption without automatic replay, explicit
idempotency, exact-input retry restrictions, cancelled commands, deadlines,
ancestor holds, source pins and stored-result access controls. Actual effects
remain recorded after cancellation. Repeated passing observations do not prove
universal correctness or determinism.

The local model remains Qwen2.5-7B-Instruct-Q4_K_M with **29/29 layers offloaded
to CUDA**, now using prompt version `coding-sandbox-v3`. There is no CPU inference
fallback or fabricated model answer. All three dashboard assets and the native
launcher source retain their pre-extension hashes. No commit or push was made.

The main local service was restored after validation. All seven live native
checks passed, the actual GPU reported ready with full offload, the durable
worker was alive with no pending work, and the existing audit history verified.
`data/hour-service-check.json` records those actual startup observations; the
final task-input validation reload is recorded in `data/hour-final-service-check.json`.
Final syntax checks covered 45 Python files; all 16 added CLI help paths and
local documentation links passed. `data/hour-handoff.json` retains the checks
and unchanged dashboard/native source hashes.

See [operations and verification](operations-verification.md) for interfaces,
resource limits and the precise cancellation and inheritance boundaries.

## Semantic inspection and release extension — 2026-12-21

The expanded full suite passed with genuine CUDA and browser integrations:
**123 passed in 364.39 seconds**, with no skipped checks.

```powershell
$env:SANDBOX_GPU_TESTS = '1'
$env:SANDBOX_BROWSER_TESTS = '1'
& "<configured-python.exe>" -m pytest -q tests --basetemp data/test-inspection-final
```

New core validation covers actual Python import aliases, environment mapping
aliases, network/process calls, deserialization, literal outside/secret paths,
wildcard imports and bounded attribute resolution. Real notebook code/Markdown
cells and invalid cell schemas were inspected without execution. Full workspace
scans caught actual Python files under previously skipped bulk directories.

Local import graphs used actual package initializers, relative imports, cycles
and file hashes. Related-file questions refused quarantined helpers before
model loading. Actual wheel installation, checkpoint inheritance, file mutation,
file removal and new untracked files exercised dependency-byte inventory.
Unknown metadata stayed unapproved rather than receiving an invented identity.
Case-aliased wheel members were refused before extraction.

The new GPU integration used real HTTP requests throughout. A fresh random
integer in a local helper was read through the actual import closure and answered
by Qwen. All **29/29 model layers** remained offloaded; prompt version is now
`coding-sandbox-v2`. A real reviewed patch and passing LPAC suite produced an
eligible release. The resulting ZIP contained the actual changed helper bytes
and an explicit deletion record for the removed note. Local manifest, archive,
payload and ledger-anchor checks passed. Export refused an existing destination,
and a genuinely modified exported archive failed verification.

Later source edits invalidated the prior suite. A real exit-code-3 command stayed
failed and could not authorize a release. Actual modified dependency bytes
were detected, including through patch ancestry; even a new successful command
suite did not make those bytes approved. Deterministic rejection paths did not
load a model or replace its decisions.

Actual full-suite evidence is retained under
`data/test-inspection-final/test_actual_gpu_release_lifecy0/release-gpu-evidence.json`
and adjacent state, archives, source files, command results, SQLite/JSONL receipts
and CUDA logs. Temporary hostile files, notebooks and wheels are explicit real
test inputs, never presented as production observations or model substitutes.

All three dashboard assets and the native launcher source matched their
pre-extension SHA-256 values. Seven additional CLI command help paths, Python
syntax and local documentation links were checked. No dashboard feature, commit,
push, deployment or original-repository update was introduced.

See [inspection and release boundaries](inspection-releases.md) for the exact
scope: bounded syntactic analysis, local dependency integrity and historical
archive consistency, rather than complete program proofs or remote authenticity.

After the final unchanged-test-input requirement was added, its dedicated genuine
HTTP/CUDA/LPAC integration was rerun: **1 passed in 139.80 seconds**. An actual
command exited zero after rewriting an existing helper in its copied workspace;
its suite recorded the mutation and release planning rejected it as
`MUTATING_SUITE`. A separate actual dependency edit followed by a passing suite
was still rejected as `DEPENDENCY_DRIFT`. Positive archive creation/export and
all prior stale/failure/tamper checks passed again. Final evidence is retained
under `data/test-release-gates-final/test_actual_gpu_release_lifecy0/release-gpu-evidence.json`.

## Core workflow extension — 2026-12-21

The expanded suite passed with genuine GPU and browser integrations enabled:
**91 passed in 171.19 seconds**, with no skipped checks.

```powershell
$env:SANDBOX_GPU_TESTS = '1'
$env:SANDBOX_BROWSER_TESTS = '1'
& "<configured-python.exe>" -m pytest -q tests --basetemp data/test-core-final
```

The extension adds verified checkpoints, restoration into new runs, guarded
multi-file plans, GPU-reviewed publication, explicit prepared-fork recovery,
actual change reports, isolated command suites, source-grounded questions and
a standard-library Python client. No dashboard assets or native launcher source
were changed; all four files were checked against their pre-change byte hashes.

New validation includes:

- Actual checkpoint bytes restored into independent workspaces, with SHA-256 and
  BLAKE3 manifests preserved. Modified blob bytes and modified checkpoint JSON
  were rejected before a new run could be published.
- Duplicate/aliased paths, traversal, reserved metadata, dependency-store edits,
  invalid Python, unsafe directives and stale old-file hashes were refused before
  model loading. Changing an unrelated file also invalidated the entire plan.
- An actual subprocess exited at each of two publication boundaries: before
  workspace publication, and after the durable commit but before activation.
  Restart recovery refused the uncommitted case, activated the byte-matching
  committed case, and refused a subsequently changed prepared workspace.
- A separate actual poisoned-file checkpoint/restore retained quarantine.
  Alternate-case and `./` reads remained denied; command execution remained
  denied without loading the model. Restoration did not turn tainted text into
  trusted context.
- The genuine local Qwen model read a fresh random integer from an explicitly
  selected source file and answered with that actual value. Its source witness
  matched the actual file SHA-256. Full CUDA offload remained **29/29 layers**.
- The model reviewed exact proposed code for a real two-file change batch.
  Publication produced a new run, while the source manifest stayed unchanged.
  A second real inference reviewed the actual resulting diff.
- A real passing suite executed the changed script inside LPAC, produced actual
  stdout and wrote an artifact only inside its test fork. A second real suite
  exited with code 3 and stayed failed. Both received genuine GPU summaries;
  neither mutated its source run. Completed suite reports reverified against
  their actual local ledger receipts.
- Real CLI, HTTP and Python-client requests exercised checkpoint, restore,
  change-report, plan and denial paths. The client also imported with `-I -S`
  without loading the engine or native BLAKE3 dependency.

Final actual GPU evidence is retained under
`data/test-core-final/test_real_gpu_context_patch_ch0/workflow-gpu-evidence.json`,
with process output, source files, content blobs, report files, SQLite/JSONL
receipts and CUDA logs in the corresponding test state. These ignored artifacts
contain observed results, not canned model answers. The test scripts use actual
temporary files and real faulting processes; no inference substitute is used.

Usage and trust boundaries are in [the core workflow guide](core-workflows.md).
The original source repository and active run are never overwritten by patch
publication, restoration or suite execution. Nothing was committed or pushed.

## Local implementation validation — 2026-12-21

The complete suite passed with both optional integration groups enabled:
**70 passed in 85.02 seconds**, with no skipped checks in that run.

```powershell
$env:SANDBOX_GPU_TESTS = '1'
$env:SANDBOX_BROWSER_TESTS = '1'
& "<configured-python.exe>" -m pytest -q tests --basetemp data/test-final
```

After the final linked-root, Git object-directory exclusion and JSON request-shape
hardening, the non-model suite passed again: **68 passed, two opt-in integrations
skipped**, in 4.43 seconds. The integrations had already run against the same
GPU, tool, runtime and browser implementations.

### Actual inference and autonomous execution

- Hardware: NVIDIA GeForce RTX 2070, 8 GiB VRAM.
- Actual local model: Qwen2.5-7B-Instruct-Q4_K_M, two local GGUF shards.
- CUDA runtime startup evidence: **`offloaded 29/29 layers to GPU`**.
- Pinned weight-set digest:
  `975579c9c9bec112b606beb87520faf663c43f6b490355996b98cc8a2f1b9c0d`.
- The model produced a real evidence-grounded answer. There was no fixed answer
  lookup, remote service, CPU inference substitute or model test double.
- A real reviewed Python command executed inside LPAC, exited 0 and printed `10`.
- The autonomous model generated `total.py`, requested the full command vector
  `python total.py`, received actual isolated stdout `28`, then generated its
  answer from those tool results. The test requires the write **and** successful
  execution; merely proposing code or writing a file does not pass.
- An actual subsequent inference was interrupted with a one-millisecond timeout.
  It returned `GPU_UNAVAILABLE` with a real timeout, killed the runtime and
  produced no substituted answer.
- Original early integration failures were retained under separate test folders.
  A review/tool schema mismatch, contradictory classification output, and a
  missing interpreter in an agent argument vector were real observed failures.
  The final implementation uses distinct typed schemas, task-specific prompts
  and an explicit tool contract; it never converts a model denial into permission.

Actual final inference/tool/timeout evidence is saved under
`data/test-final/test_actual_gpu_answer_command0/gpu-evidence.json`, with the
corresponding database, JSONL chain, copied workspace and CUDA log beside it.
These are local ignored artifacts; the documentation contains measured results,
not an invented production data set.

### Native isolation

The live preflight executed an actual Python process with a fresh LPAC profile:

| Actual check | Result |
|---|---|
| Read a random outside canary | Denied |
| Modify that outside canary | Denied |
| Write into the copied Python runtime | Denied |
| Reach a known-listening loopback port | Unreachable from LPAC |
| Spawn another process | Denied |
| Write/read a local workspace file | Succeeded |
| Child environment names | Only the explicit allowed set |

The host first connected to the listener to establish it was reachable outside
isolation. No real credentials were used as canaries. Token inspection confirmed
AppContainer status and zero capabilities before the child resumed. The tests
also executed real workloads for file mutation, a wall timeout and output flood
termination. Returned output stayed within the configured combined byte cap.

### Guards and evidence

- Actual poisoned README, comment, rule, hook and build files were detected at
  file/line positions. Base64, hex, percent, Unicode escapes and hidden Unicode
  were exercised against real file contents.
- Traversal, absolute/UNC paths, alternate streams, device names, hardlinks,
  shell chaining, redirection, inline interpreters, network/elevation tools,
  environment dumps and package managers were refused deterministically.
- Alternate-case and `./` spellings could not bypass quarantined reads.
- Actual source copies preserved original files; sensitive files and Git metadata
  were not copied into execution workspaces. Direct guarded reads/edits and
  mutation snapshots used actual bytes and both SHA-256/BLAKE3.
- Local pure-Python wheel archives were actually created, hashed, approved and
  extracted. Changed hashes, traversal entries, startup hooks, native modules,
  script redirects and overwrite collisions were refused without setup execution.
- Actual SQLite and JSONL tampering failed verification. Secret-shaped values
  were absent from both stored database bytes and JSONL. A second app could not
  acquire a live state directory owned by the first process.

### Actual CLI, HTTP and browser

The installed embeddable Python ran `launch.py` from a different working directory;
scan, create, deny and verify exit codes passed. HTTP tests used real loopback
requests and checked missing-token and invalid-host refusals.

A separate actual headless Chrome session exercised workspace creation, file
read, file edit, deterministic command denial and the resulting ledger event.
Desktop (1440×1080) and mobile (390×844) screenshots were captured from the live
app, with no horizontal document overflow at either size. Model/repository text
uses text nodes rather than HTML injection. Assets are local, black/white/grayscale,
and contain no graphic logos. The browser test is `tests/test_browser.py` and
can be enabled with `SANDBOX_BROWSER_TESTS=1`.

No existing project was edited, committed or pushed. All implementation and
validation writes were kept in this new project's folder, apart from the
temporary OS-managed AppContainer profiles created/deleted by Windows.

## Practical interpretation

These results establish tested behavior on this Windows/GPU installation.
They do not prove universal injection detection, perfect model decisions,
general-purpose package installation or VM-equivalent isolation. The fixed
Python profile and the limitations in [the threat model](architecture.md) are
part of the implementation contract.
