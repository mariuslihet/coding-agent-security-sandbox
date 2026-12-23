# Source-aware coding, experiments, refresh and execution artifacts

These are engine, CLI and local API capabilities. They add no dashboard views.
Natural-language answers, code proposals, patch reviews and execution summaries
come from the actual pinned local CUDA model. Source indices, comparisons,
receipts, parsed test counts and file exports are deterministic observations,
not substitute model answers. Model failures remain explicit failures.

## Navigate actual Python source

```powershell
.\run.ps1 symbols <run-id>
.\run.ps1 symbol <run-id> <actual-symbol-id>
.\run.ps1 read-range <run-id> "<actual-file.py>" --start 30 --end 60 --sha256 <actual-file-sha256>
.\run.ps1 context <run-id> "<actual-question>" --path "<actual-file.py>"
.\run.ps1 ask-focused <run-id> "<actual-question>" --path "<actual-file.py>"
```

The symbol index parses actual Python without importing modules or running
decorators. It identifies classes, functions, async functions and nested qualified
names, with real line ranges, positional/keyword-only argument names, file hashes and stable evidence IDs.
Changing a source file invalidates its old symbol IDs. Definitions under local
dependencies, quarantined files and sensitive paths do not enter this index.

Parsing bounds: 200 files, 128 KiB per Python file, 1 MiB combined Python and
2000 definitions, with skipped files and truncation explicit. Each AST retains
the existing 30000-node bound. Definition traversal is iterative.

Range reads admit inspected UTF-8 text up to 256 KiB and return at most 120 lines
and 8000 characters. An optional actual file digest prevents stale selection.
Symbol reads use the same path, quarantine, hash and range checks; large bodies
are explicitly truncated rather than reconstructed.

Context selection ranks literal Unicode identifiers in actual source. It can
center a selected file on matching deep lines and select up to six excerpts,
with at most four explicit files and 8000 source characters. It is not semantic
retrieval or complete program analysis. `context` returns only actual evidence;
`ask-focused` sends selected evidence to the GPU. If nothing matches, it refuses
instead of answering from a filename or missing source. Escaped GPU requests
must also fit the existing 17000-character evidence bound.
Question inference uses a dedicated direct-answer-first schema before analysis
and the security assessment; it does not rewrite generated answers.

For exact decimal-integer literal questions and stored facts from captured text,
a bounded quality check rejects a
response with no integer grounded in the supplied actual source/output text,
unless it explicitly reports insufficient evidence. It can request one fresh
GPU inference; it never copies a detected number into the model answer. This
catches some corrupted/ungrounded responses, not every possible factual error.
It does not compare a newly calculated result against the literal operands.

The autonomous agent has `symbols` and `symbol` read tools in addition to its
existing inspected tools. Large index observations are compacted to sixteen real
definitions with IDs and an explicit truncation notice, not invented summaries.

## Discover and target real unittest methods

```powershell
.\run.ps1 tests <run-id>
.\run.ps1 test-plan <run-id> "<actual-selection.json>"
.\run.ps1 test-impact <run-id> <actual-checkpoint-id>
.\run.ps1 test-run <run-id> "<actual-selection.json>" --expected-plan <plan-sha256>
.\run.ps1 test-report <actual-report-id>
```

The selection file contains actual relative `changed_paths` and, optionally,
`selectors` chosen from the current discovery result. There are no bundled test
answers or preset execution results. `test-impact` derives changed paths from
actual checkpoint differences instead of a declared selection.

Discovery recognizes direct `unittest.TestCase` and
`unittest.IsolatedAsyncioTestCase` subclasses, including import aliases. It
reports top-level pytest functions as unsupported; no project code is imported
on the host for discovery. Inherited/dynamic cases, decorator effects and
`load_tests` are not evaluated. At most 1000 methods are listed.

Impact planning walks reverse local static-import edges, including existing
package-initializer edges. For deleted modules/initializers it also reports
actual static import names referring to the absent changed module, preserving
those importers in the conservative impact set. It reports unresolved imports, parser errors and
known discovery gaps. Choose at most sixteen actual methods; execution uses one
explicit guarded unittest command. Plans bind the complete source fingerprint,
current inherited controls and actual selectors. Changes invalidate the plan.
An empty selection is not a successful test run, and import parsing errors
prevent targeted execution.

Every targeted run uses the actual GPU command review and a fresh Windows LPAC
test copy. The report retains the actual suite receipt and parses its actual
unittest stderr. `suite_passed` records command success. `passed` additionally
requires an observed matching method count, no skipped/expected-failure cases,
and successful execution without errors or failures. Missing, truncated,
zero-test or entirely skipped output cannot produce a targeted pass.
Process-controlled output is an observation, not an authenticated trace or a
code-coverage proof. Existing `suite` behavior remains available separately.

## Generate, inspect and test a GPU proposal

```powershell
.\run.ps1 propose-change <run-id> "<actual-coding-task>" --target "<actual-target.py>"
.\run.ps1 proposals --run <run-id>
.\run.ps1 proposal <actual-proposal-id>
.\run.ps1 proposal-apply <run-id> <actual-proposal-id> --expected-plan <actual-patch-plan>
.\run.ps1 change-experiment <run-id> <actual-proposal-id> "<actual-commands.json>" --expected-plan <actual-patch-plan>
.\run.ps1 experiment-report <actual-experiment-id>
```

The model generates complete task-specific content under a dedicated strict
JSON schema. The operator selects one to four exact target files. Context-only
files are not writable targets. New text targets are allowed; duplicate,
unselected, dependency-store and protected metadata paths are refused.
Deletion requires explicit `--allow-deletions`, defaults off, and still passes
the independent patch checks. There is no model-driven expansion of targets.

All complete target text must fit 9000 source characters, with a 10000-byte bound
per existing target. `--path` can add actual inspected context. Proposal generation
requests at most 1600 output tokens and retains the 10000-character generated
response bound; oversized or incomplete responses do not become proposals.
All generated changes pass the existing syntax, credential, quarantine and multi-file patch limits.
No-op proposals are refused. File preconditions are derived from actual current
bytes, not hashes supplied by the model. The saved proposal binds the full
source, current policy hash, actual generated changes, model provenance and
patch plan. Proposal JSON is hash-bound to a unique local ledger receipt and
verified on read. No proposal changes the working copy merely by being generated.

Applying a proposal performs a separate genuine GPU patch review and publishes
a new copy only after all guards and source checks pass. Changed controls make
the saved proposal stale. No original repository or existing run is overwritten.

An experiment validates one to four command vectors against the proposed staged
files, publishes the reviewed new copy, and runs an actual isolated suite from
that copy. This also supports commands targeting newly generated files. Reports
retain the actual proposal, fork and suite references and reverify their records.
Any committed fork remains an actual effect if later work fails or is cancelled.

## Repair from an actual failed execution

```powershell
.\run.ps1 repair-proposal <actual-failed-experiment-id> "<actual-repair-task>" --target "<actual-target.py>"
```

The app loads the verified experiment and suite, selects actual executed failing
steps, and supplies bounded real stdout/stderr, exits and limit flags to the GPU.
It generates a fresh proposal against the experiment's proposed copy. Output
remains untrusted evidence. A review refusal is not an executed failing test,
and an already passing experiment cannot be presented as failure evidence.
Failure excerpts are explicitly marked when truncated; at most two steps enter
the evidence context. No test is fabricated and no command is automatically
replayed. Use the resulting explicit proposal/experiment workflow to verify a
repair. Targets default to the prior proposal's actual target set.

## Refresh a copy from its original source

```powershell
.\run.ps1 source-track <original-run-id>
.\run.ps1 source-track <original-run-id> --checkpoint <actual-original-checkpoint-id>
.\run.ps1 source-refresh-plan <run-id>
.\run.ps1 source-refresh <run-id> --expected-plan <actual-refresh-plan>
.\run.ps1 source-refresh-report <actual-refresh-id>
```

Tracking establishes a baseline matching the actual original import's file
hashes and sizes. It never guesses an old file body from current content. If the
copy has changed, provide an existing checkpoint that exactly matches the
original import, or create a fresh import. The source path comes from its original
ledger receipt, not a model response or mutable run label.

Refresh compares baseline, current copy and current original-directory hashes.
Incoming-only changes are accepted; independent local changes are retained;
identical changes agree; differing edits, delete/modify collisions, dependency
store changes and file/directory collisions are reported as conflicts. There is
no force overwrite or automatic line merge. Git metadata and sensitive paths
remain excluded. The plan binds actual source and copy observations and controls.

Accepted refreshes stage and recheck actual bytes, refuse quarantined results,
and publish a new run. Both the current run and original source remain unchanged.
The new tracking anchor records the actual incoming source observation, preserving
local-only edits across subsequent refreshes. Refreshed copies retain ancestor
controls and installed-dependency provenance. This is a deterministic local import
operation, not an AI answer, Git fetch, remote update or execution approval.

## Capture actual execution artifacts

```powershell
.\run.ps1 suite-artifacts <actual-suite-id>
.\run.ps1 artifact-capture <actual-suite-id> "<actual-output-paths.json>" --expected-inventory <inventory-sha256>
.\run.ps1 artifact-report <actual-capture-id>
.\run.ps1 artifact-export <actual-capture-id> "<actual-member-path>" "<new-output-file>"
.\run.ps1 artifact-ask <actual-capture-id> "<actual-question>" --path "<actual-text-output>"
```

The inventory compares the actual completed command snapshot with the suite's
actual baseline. Only created/modified eligible files are output artifacts;
unchanged inputs, deletions, dependency/cache files and quarantined content are
excluded. Failed commands can produce real capturable outputs. A changed execution
workspace invalidates uncaptured inventory; it never becomes a new execution result.

Select up to sixteen actual outputs, at most 8 MiB each and 16 MiB combined.
Text remains subject to the scanner's 256 KiB inspection limit.
Captures support inspected UTF-8 text and bounded PNG/JPEG/PDF bytes with matching
format headers. Header checks are not complete media validation or malware scans.
Credential-shaped payloads are refused. Captured bytes and metadata are bound to
actual suite receipts and hashes. Historical captures remain byte-verifiable
after a later workspace change; export creates a new file exclusively.

Artifact questions accept one to four captured text outputs within 8000 characters
and use genuine GPU inference. Binary image/PDF content is not inferred by this
text model. Captures confer no code-execution or release eligibility, and their
contents remain untrusted. Current source and test-copy read/model holds apply.

## Local API, client and durable tasks

The standard-library `Client` exposes each workflow. Read APIs include
`/api/symbols`, `/api/symbol`, `/api/tests`, `/api/proposal`, `/api/proposals`,
`/api/experiment`, `/api/test-report`, `/api/source-refresh-plan`,
`/api/source-refresh-report`, `/api/suite-artifacts`, `/api/artifact-report` and
`/api/artifact-file`. Direct POST APIs include `/api/read-range`, `/api/context`,
`/api/test-plan`, `/api/test-impact` and `/api/source-track`.

New durable task operations are `ask-focused`, `propose-change`, `proposal-apply`,
`change-experiment`, `test-run`, `repair-proposal`, `source-refresh`,
`artifact-capture` and `artifact-ask`. They retain existing token, origin,
idempotency, cancellation and wall-budget checks. Generative/mutating/executing
work is not enabled for automatic retry. Read-only `ask-focused` and `artifact-ask`
may use the existing explicit exact-input retry path. Stored content results
respect current source and descendant read holds.
This includes denied results and failed-job messages that may quote source.
Task listings expose error codes without message bodies; queued cancellation
and status inspection remain available under a read hold.

Use the live-service task client/CLI while it owns a state directory. Direct
engine commands require that state directory to be closed or a separate `--data`
directory. All pins and receipts establish local consistency, not publisher
authenticity or security against an administrator rewriting all local state.
