# Durable operations, run controls and repeated verification

These are engine, CLI and local API capabilities. They add no dashboard views.
Natural-language answers and reviews use the real pinned CUDA model. Deterministic
state/error objects, scanner findings and measurements are not AI answers.

A narrow answer-quality check rejects a bare assent or classification when an
operator asks which numeric fact the supplied evidence establishes. It permits
one fresh GPU inference with a clarification, then reports unavailability if
the second response is still nonresponsive. No expected fact is inserted into
the answer. Results record the actual attempt count and rejection reason.

## Durable task queue and actual effects

The service now maintains a SQLite task journal. One worker executes tasks in
order; up to sixteen live/queued inputs are accepted. States are `QUEUED`,
`RUNNING`, `CANCEL_REQUESTED`, `DONE`, `FAILED`, `CANCELLED` and `INTERRUPTED`.
`DONE` means the operation returned a real result; that result can still contain
a policy denial or `passed:false`.

The journal stores an input digest and limited metadata, not replayable input.
Supplied run/checkpoint/suite identifiers are validated before journaling.
Submission headers and terminal result/error digests are bound to actual events
in the existing hash-chained ledger. Reading a changed result or forged state
fails validation. Effect receipts identify actual operations, attempted commands
and published forks, including effects committed before cancellation.

An optional `request_id` is an explicit idempotency key. Identical input returns
the same historical task; different input under that key is refused. This is not
an AI answer cache: ordinary requests generate new answers, and reused records
retain their original timestamps, input digest and source witnesses.

On service restart, unfinished tasks become `INTERRUPTED`; input is never
automatically replayed. Only read/review and health/model-lifecycle tasks may be explicitly retried after
resupplying input that matches its actual stored digest. Commands, agent tasks,
patches, releases and repeated executions cannot use that retry path. Inspect
effect receipts before submitting a new operation.

```python
from sandbox_app.client import Client

client = Client()
job = client.submit("ask", run=actual_run_id, question=actual_question,
                    paths=actual_paths, request_id=actual_unique_key,
                    budget_seconds=120)
state = client.job(job["id"])
answer = client.wait(job["id"])
client.jobs(status="DONE")
```

`expected_manifest` optionally pins the complete source manifest before work
begins. Task payloads are frozen to canonical JSON before enqueueing, so later
mutation of caller-owned lists cannot change the actual submitted operation.

## Cancellation and wall budgets

```python
client.cancel(actual_task_id)
```

Queued work is cancelled without execution. Running work cooperates at operation
boundaries. GPU cancellation terminates the real model server; native cancellation
terminates the launcher, whose kill-on-close Job Object stops its isolated child.
An uncertain native execution contains the run and retains actual effect receipts.
No partial model generation is returned as a completed answer.

Each task has a 1–300 second `budget_seconds` limit, default 300, starting when
it acquires the worker's execution lock. Expiry requests the same actual stop and
records `DEADLINE_EXCEEDED`; it does not fabricate a timeout answer. Queue waiting
does not consume that execution budget. Hash verification and trusted filesystem
commits may finish before a cancellation boundary; cancellation does not roll
back committed changes. Interrupted native launchers can leave inactive unique
AppContainer profile/ACL identities, as described in the existing threat model.

The legacy `/api/job` endpoint maps cancelled/interrupted tasks to a terminal
error for existing clients. `/api/job-detail` preserves the full actual state.
Client wait timeouts stop waiting, not the underlying task; inspect its ID before
resubmitting. A `gpu-stop` task unloads the actual model without a replacement.

## Inherited run controls

Controls are operator decisions recorded in the ledger with explicit revisions:

```json
{
  "blocked": [],
  "timeout_ms": 10000,
  "output_bytes": 32768,
  "agent_steps": 8,
  "scripts": ["*"]
}
```

`blocked` accepts `read`, `write`, `execute` and `model`. A read hold prevents
content reads and operations that could read it. A write hold also prevents
process execution, which could otherwise change files. Model holds prevent new
inference; they do not invent an alternative answer. Policy inspection and
operator updates remain available.

Forks inherit current ancestor controls. Holds combine by union; resource/step
limits combine by minimum; script allowlists must match every ancestor. A child
cannot weaken a parent. An explicit operator revision can release the relevant
ancestor hold. Restoring an old checkpoint does not bypass current controls.

Limits can only tighten the fixed native boundary: timeout 100–10000 ms, combined
output 128–32768 bytes, agent steps 1–8. Script globs are relative, case-insensitive
`fnmatch` patterns (wildcards can match `/`). Selected standard modules use exact
`module:unittest` or `module:py_compile` entries. These controls do not enable new
binaries, shell syntax, network access or CPU inference.
Allowlisted standard-library modules cannot be replaced by workspace or installed
files named `unittest` or `py_compile`; ordinary script execution remains separately
reviewed. Service sockets use exclusive binding on Windows, and a failed service
start releases its state lease instead of leaving a phantom owner.

```powershell
.\run.ps1 policy <run-id>
.\run.ps1 policy-set <run-id> "<actual-policy.json>" --expected-revision <current-revision>
```

Changes serialize with engine operations. To stop already-running work, cancel
its task rather than expecting a new hold to retroactively interrupt a process.
Current read holds also restrict stored content-bearing task and suite results;
task listing still permits metadata inspection.

## Scanner automation and literal source search

```powershell
.\run.ps1 findings <run-id>
.\run.ps1 sarif <run-id> --output "<new-report.sarif>" --fail-on HIGH
.\run.ps1 scan-delta <run-id> <checkpoint-id> --review
.\run.ps1 search <run-id> "<actual-literal-query>" --glob "*.py" --ignore-case
.\run.ps1 explain-finding <run-id> <actual-finding-id>
```

SARIF 2.1.0 output contains actual finding IDs, source hashes and locations.
Output files are created exclusively, never overwritten. `--fail-on` provides
CI exit code 2 for the selected severity threshold. Scan-delta thresholds apply
to newly observed findings. Its baseline and current snapshots are both scanned
under current rules; line/cell/evidence differences are distinct observations,
not proof that vulnerabilities were introduced or removed.

Search is literal, not a regular-expression interpreter. It returns real matching
lines, Unicode code-point columns and file hashes, skips quarantined/sensitive
files, and reports truncation explicitly. Bounds: 200 searched text files,
2 MiB of text, 32 KiB per file, 1–200 matching lines and a 160-character query.
The agent can use this same inspected `search` tool; it does not gain access to
quarantined bodies.

Finding IDs bind actual evidence and the actual file hash. GPU explanations use
the scanner's existing redacted match and location, not the entire quarantined
file. Stale IDs are refused, current source is rechecked after inference, and
matched instructions remain untrusted data. No explanation automatically releases
quarantine or authorizes execution.

## Pinned repeated execution and regression comparisons

```powershell
.\run.ps1 verification-plan <run-id> "<actual-commands.json>" --repetitions 2
.\run.ps1 verification-run <run-id> "<actual-commands.json>" --repetitions 2 --expected-plan <plan-sha256>
.\run.ps1 verification-report <verification-id>
.\run.ps1 suite-compare <baseline-suite-id> <candidate-suite-id> --review
```

A verification plan binds the actual source, effective control revision/hash,
normalized commands and repetition count. Use 2–3 repetitions of 1–2 commands.
Every repetition creates a fresh real test fork and passes through GPU command
review and native LPAC. Reports retain actual suite receipts and verify them on
read. No failed or interrupted execution is replayed automatically.

`passed` records actual command success. `stable_observations` compares actual
redacted stdout/stderr hashes, exits, limits and snapshot mutations.
`reproducible_pass` requires both. Stable failures do not become passes, and a
finite repeated check is not a universal determinism or coverage proof. Cache
bytecode and other real mutations are not silently ignored.

Suite comparisons align only identical declared command vectors. Missing steps
remain `NOT_RUN`; unmatched recipes are not labelled regressions. PASS→FAIL or
PASS→NOT_RUN transitions are actual regressions. Optional explanations and final
verification summaries come from genuine GPU inference. If summary inference
is unavailable, real observations remain with an explicit unavailable status,
never a substitute answer.

## API and CLI access

New endpoints retain existing loopback, token and origin checks:

- `GET /api/jobs`, `/api/job-detail`, `/api/policy`, `/api/findings`, `/api/sarif`,
  `/api/scan-delta`, `/api/suite-compare`, `/api/verification`;
- `POST /api/job-cancel`, `/api/job-retry`, `/api/policy`, `/api/search`,
  `/api/verification-plan`;
- additional task operations `gpu-stop`, `search`, `explain-finding`,
  `scan-delta-review`, `suite-compare-review`, `verification-run`.

The standard-library client exposes `submit`, `job`, `jobs`, `wait`, `cancel`,
`retry`, `policy`, `policy_set`, `findings`, `sarif`, `scan_delta`, `search`,
`explain_finding`, `compare_suites`, and verification methods. While the service
owns a state directory, use it through these APIs or the live-service CLI:

```powershell
.\run.ps1 task-submit "<actual-task.json>" --wait
.\run.ps1 job-list
.\run.ps1 job-status <task-id>
.\run.ps1 job-cancel <task-id>
.\run.ps1 job-retry <task-id> "<actual-resupplied-input.json>"
```

Use `--port` for a different local service. Direct engine CLI commands assume
that state directory is closed or a separate `--data` directory is selected.
