# Checkpoints, reviewed change batches and isolated verification

These are engine, CLI, HTTP and Python-client capabilities. They add no dashboard
features. AI explanations and decisions come from the pinned local CUDA model;
deterministic metadata, hashes and denials are not represented as AI answers.

One process owns a state directory at a time. While the web service is running,
use the Python client or HTTP API for that state. CLI examples assume the service
for that state is stopped; alternatively choose a separate state directory with
`--data "<actual-state-directory>"` before the CLI subcommand.

## Capability contract

- A checkpoint captures actual bounded workspace bytes and file metadata, with
  SHA-256/BLAKE3 witnesses, content-addressed blobs and a local creation receipt.
- Restoring a checkpoint creates a new run. It never rewinds or overwrites the
  original run, the source repository or a contained execution workspace.
- A multi-file batch explicitly declares the expected old SHA-256 for each path.
  New files require `before_sha256:null`. Deletion requires `content:null` and an
  existing matching file. Path rules, syntax checks and quarantine cannot be
  relaxed by model output.
- Plans bind the source run, its entire current file manifest, exact proposed
  text and the complete resulting file manifest. Applying requires that exact
  plan digest plus a real GPU review. A changed unrelated file also invalidates
  the plan. There is no "force" flag or model-free apply.
- All batch edits occur in a separate staged copy. Only a fully validated result
  is published as a new run. The GPU sees exact proposed new text and bounded,
  explicitly marked old excerpts. It never receives fabricated original text.
- A new fork stays `PREPARED` until a durable local commit receipt exists. A
  process crash before activation may be recovered only when the committed
  manifest and actual files match. Uncommitted or changed forks stay inactive.
- Test suites execute real approved commands in another checkpoint-derived fork.
  Every command goes through the existing GPU review, guard and Windows LPAC.
  Output, exit codes, mutations and failures are actual process observations.
  The source run is checked again afterward and remains untouched.

Implementation scope: local operator-owned state; no remote checkpoint import,
host repository updates, commits, dependency-store edits or automatic command
replay. A local digest is a consistency witness, not publisher authentication.

## Create and restore checkpoints

```powershell
.\run.ps1 checkpoint <run-id> --label "Before my change"
.\run.ps1 checkpoints
.\run.ps1 restore <checkpoint-id>
.\run.ps1 changes <run-id> <checkpoint-id>
.\run.ps1 changes <run-id> <checkpoint-id> --review
```

The first four operations are deterministic file/evidence workflows. `--review`
requests a real GPU interpretation of the actual diff; it does not invent test
results. A change report can inspect a contained run for forensic purposes,
provided its files still pass snapshot bounds. Credential-shaped paths never
return file bodies in a diff. Binary and large-file changes retain real hashes
without an invented text diff.

Checkpoints live under `data/checkpoints`. `checkpoint_created` binds the JSON
document digest to the local ledger. Restore verifies that receipt, every blob's
actual SHA-256 and length, and the reconstructed full file manifest before
publishing. Modified documents, missing blobs and mismatched bytes are refused.
Checkpoint listing reports creation receipts, not an assertion that all blobs
remain present; restoration performs that verification.

## Preview and apply a multi-file batch

Create an actual UTF-8 JSON file containing your intended changes. This is the
input schema; replace the path, digest and contents with the actual values:

```json
[
  {
    "path": "src/calculation.py",
    "before_sha256": "<actual-current-file-sha256>",
    "content": "<complete-proposed-file-text>"
  },
  {
    "path": "tests/test_calculation.py",
    "before_sha256": null,
    "content": "<complete-new-test-file-text>"
  }
]
```

Use the digest returned by an actual inspected read for an existing file:

```powershell
.\run.ps1 read <run-id> src/calculation.py
.\run.ps1 patch-plan <run-id> "<actual-changes.json>"
.\run.ps1 patch-apply <run-id> "<actual-changes.json>" --expected-plan <plan-sha256>
```

The result includes the new run ID, actual changes, GPU explanation and durable
publication/patch receipts. The source run is unchanged. Up to 16 regular files
and 12000 combined UTF-8 bytes of proposed text are supported, subject also to
the 17000-character escaped GPU request budget. Submit a smaller batch if that
budget cannot fit the exact proposed text. Proposed Python is parsed with `ast`
without executing it. Syntax errors, duplicate paths, unsafe text, reserved paths,
stale preconditions and `.packages` changes fail before model inference.

Remaining quarantined files in the result block publication. A batch may replace
or delete a flagged ordinary file using its exact hash; that is an explicit
operator proposal, not automatic trust promotion. Any later command still goes
through the full command gate and native isolation.

## Run a real test suite without changing the source run

Supply a JSON array of one to four actual command vectors, for example commands
for test scripts that already exist in your working copy:

```json
[["python", "tests/run_tests.py"], ["python", "-m", "unittest", "discover", "-s", "tests"]]
```

```powershell
.\run.ps1 suite <run-id> "<actual-commands.json>"
.\run.ps1 suite-report <suite-id>
```

Unsafe commands are rejected before creating a checkpoint or loading the model.
The suite creates an exact baseline and test fork, executes sequentially and
stops on the first failure. `passed:true` requires every requested command to
have actually executed, exited zero, stayed within time/output bounds, left its
fork usable, and preserved the original run's manifest. A command that prints a
passing claim but exits nonzero remains a failure.

A genuine GPU summary interprets the recorded outcome. If summary inference
fails, actual command results remain saved with `summary_status:UNAVAILABLE`;
there is no replacement answer. Results under `data/suites` are bound to a local
completion receipt and reverified when loaded through `suite-report`.
Interrupted or unreceipted reports are not presented as completed suites.

## Ask about explicitly selected source files

```powershell
.\run.ps1 ask <run-id> "Explain the actual calculation and its edge cases." --path src/calculation.py --path tests/test_calculation.py
```

Up to six distinct inspected files and 10000 source characters may enter the
model request. The total request must still fit the GPU context budget. Path
aliases cannot duplicate a file or bypass quarantine. Returned `context` lists
the actual read paths and byte hashes; these are broker witnesses, separate from
the generated natural-language answer. The full workspace manifest is rechecked
after inference. A changed workspace invalidates the response as current evidence.

## Recovery and interfaces

```powershell
.\run.ps1 recover <prepared-run-id>
```

Recovery never repeats a patch review or executes code. It activates only an
already committed, byte-matching fork. It cannot release a contained run.
Inspect the existing run inventory for `PREPARED` states after an interruption.

| Interface | New operation |
|---|---|
| `POST /api/checkpoint` | `{run,label?}` |
| `GET /api/checkpoints` | Local checkpoint creation receipts |
| `POST /api/restore` | `{checkpoint}`; returns a new run |
| `POST /api/recover` | `{run}`; explicit prepared-fork recovery |
| `POST /api/patch-plan` | `{run,changes}` |
| `GET /api/changes?run=…&checkpoint=…` | Actual changes, no model |
| `GET /api/suite?id=…` | Verified completed suite report |
| `POST /api/task` | New `patch-apply`, `change-review` and `suite` jobs |

`patch-apply` takes `run`, `changes` and `expected_plan`; `change-review` takes
`run` and `checkpoint`; `suite` takes `run` and `commands`. Existing `ask` tasks
also accept `paths`. All routes retain the existing token/origin checks. No
request makes the service read a caller-chosen JSON file on the server; file
arguments are CLI-only and HTTP carries the actual structured data.

The new standard-library client performs no inference itself:

```python
from sandbox_app.client import Client

client = Client()
checkpoint = client.checkpoint(actual_run_id, "Before change")
plan = client.patch_plan(actual_run_id, actual_changes)
result = client.patch_apply(actual_run_id, actual_changes, plan["sha256"])
report = client.suite(result["run"], actual_test_commands)
answer = client.ask(result["run"], actual_question, paths=actual_source_paths)
```

Client timeouts stop waiting, not the real job. Inspect its ID before resubmitting
anything. Failed GPU decisions stay failed; no client method supplies a canned
answer or rewrites a model denial into permission.
