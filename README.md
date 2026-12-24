# Coding Agent Security Sandbox

Run a real local coding agent against a copied repository while Windows enforces
process isolation. Repository inspection, command interception, secret-path
blocking, an offline dependency gate, file mutation evidence and a verifiable
execution ledger surround the agent. AI answers and decisions use actual local
CUDA inference. There are no predefined AI responses, cloud services, seeded
metrics or CPU inference fallback.

## Start locally

Requirements: Windows 10/11 x64 with AppContainer support, NVIDIA CUDA GPU,
an embeddable Python 3.11+ runtime with its standard-library ZIP, a local
CUDA-enabled `llama-server.exe`, local GGUF weights, and their pinned manifest.
The host Python needs `blake3` (a local Windows build is included in `vendor`).
Tests additionally use pytest. No packages or weights are downloaded on startup.

```powershell
.\setup.ps1 -Python "<your-python-directory>\python.exe" -GpuManifest "<your-local-gpu-manifest.json>"
.\run.ps1
```

Open [the local app](http://127.0.0.1:8790). Enter an actual source repository
directory, create an isolated copy, and ask a question or submit a coding task.
The original repository is never edited. Existing local machine configuration
is held in ignored `local-runtime.json` and `local-gpu.json` files.

Setup verifies model/runtime digests, builds the native launcher with the
Windows .NET Framework compiler, copies a minimal read-only Python runtime and
runs seven actual isolation probes. A failed probe prevents command execution.
GPU startup independently verifies full layer offload before accepting answers.

## What works

- Scan README files, agent rules, source comments, build scripts, Git hooks,
  dependency manifests and bounded encoded/Unicode-obfuscated instructions.
  Findings have file/line evidence, severity, a content manifest and quarantine.
- Import a bounded real repository into a fresh execution copy. Sensitive paths
  and Git metadata are excluded; symlinks, junctions and hardlinks are refused.
- Ask the local model questions grounded in actual repository evidence. The
  autonomous agent can list, search and read inspected files, write inspected edits and
  request approved commands under a finite step budget.
- Intercept shell grammar, network/elevation/destructive tools, environment
  dumps, credential paths, inline interpreters and package managers. The enabled
  execution profile is pinned Python scripts, `py_compile` and `unittest`.
- Run under a fresh capability-free Windows LPAC token. Assign the process to a
  kill-on-close Job Object before resuming it: one process, 256 MiB, ten seconds
  CPU time, ten seconds wall time and 32 KiB combined output by default.
- Capture real SHA-256/BLAKE3 snapshots, text diffs, created/deleted/modified
  files, possible hash-equivalent renames and hidden/executable/hook warnings.
  New unsafe content contains the run and prevents further agent operations.
- Gate local pure-Python wheels by exact approved digest and metadata. No pip,
  remote resolution, setup code, `.pth` hooks or native extensions are executed.
- Persist events to SQLite and a hash-chained JSONL mirror; verify both, detect
  tampering and explicitly repair only a stale mirror from a verified database.
- Submit durable jobs with explicit idempotency, actual effect receipts,
  cancellation and execution deadlines. Interrupted work is never replayed
  automatically; completed results remain verifiable after a restart.
- Apply revisioned run controls inherited by copied descendants: operation
  holds, script allowlists and tighter output, execution and agent-step limits.
- Export actual scanner observations as SARIF, compare checkpoint findings,
  search inspected source and ask the GPU to explain a current finding.
- Repeat real commands in fresh isolated copies using a pinned verification
  plan; compare actual outputs, exits and mutations and identify regressions.
- Navigate actual Python symbols and source ranges, select bounded evidence for
  GPU questions, discover unittest methods and plan tests from real import impact.
- Generate target-restricted patches with the GPU, inspect pinned proposals,
  test them in separate copies and request repairs from actual failed executions.
- Refresh a copy from its original directory using a recorded three-way baseline,
  retaining independent local edits and refusing conflicts or stale plans.
- Capture actual execution outputs, export their verified bytes and ask the GPU
  about captured text. Failed commands can retain real debugging artifacts.
- Enforce inherited workspace file contracts and contain actual violations,
  including protected-file changes made by a process that exits zero.
- Evaluate operator acceptance criteria against real command streams, JSON and
  output files; reuse pinned recipes and compare actual regressions.
- Run agent experiments with protected verification inputs and independent
  acceptance copies; inspect checkpoint API changes and GPU-generated mutants.
- Use a local black-and-white workbench, CLI or token-protected loopback HTTP
  service. All displayed outcomes and timings come from actual operations.

## CLI

See [independent assurance workflows](docs/independent-assurance.md) for workspace
contracts, actual acceptance checks, recipes, verified agent experiments, API
compatibility observations and GPU-generated mutation trials.

See [source-aware coding workflows](docs/source-coding-workflows.md) for symbol
navigation, targeted tests, GPU proposals/repairs, source refresh and artifact
capture through the CLI, Python client and local HTTP API.

Additional core workflows include verified checkpoints, restoration into new
workspaces, pinned multi-file batches with real GPU review, actual isolated test
suites, source-grounded questions and change reports. See the
[core workflow guide](docs/core-workflows.md) for CLI, HTTP and Python usage.

Python AST and notebook inspection, local import tracing, dependency-byte audits
and GPU-reviewed release archives are covered in the
[inspection and release guide](docs/inspection-releases.md). These use actual
files, installation receipts and isolated command results, with no dashboard additions.

Durable task queues, cancellation and deadlines, inherited run controls, SARIF,
literal source search, finding explanations, scanner deltas and repeated real
verification are covered in the [operations guide](docs/operations-verification.md).

```powershell
.\run.ps1 doctor
.\run.ps1 scan "<actual-repository>"
.\run.ps1 create "<actual-repository>"
# Use the returned run ID in the following commands.
.\run.ps1 files <run-id>
.\run.ps1 read <run-id> src/main.py
.\run.ps1 ask <run-id> "Explain the actual findings and their limits."
.\run.ps1 check <run-id> python src/main.py
.\run.ps1 run <run-id> python src/main.py
.\run.ps1 agent <run-id> "Inspect and improve the existing unit tests, then run them." --steps 6
.\run.ps1 write <run-id> src/main.py --file "<actual-edited-file.py>"
.\run.ps1 verify
```

Commands return structured JSON. A denial or failed live probe exits with code 2.
Scanning also exits 2 when it quarantines files. The explicit `check` command
reviews without executing; `run` performs real isolated execution after review.

## Offline wheel approval

Create your own JSON allowlist from the actual wheel and its actual SHA-256:

```json
{
  "your_package-1.0.0-py3-none-any.whl": {
    "name": "your-package",
    "version": "1.0.0",
    "sha256": "<actual-64-character-wheel-sha256>"
  }
}
```

Place the approved wheel in the working copy, then use:

```powershell
.\run.ps1 wheel-plan <run-id> your_package-1.0.0-py3-none-any.whl --allowlist "<actual-allowlist.json>"
.\run.ps1 wheel-install <run-id> your_package-1.0.0-py3-none-any.whl --allowlist "<actual-allowlist.json>"
```

Packages are extracted under `.packages` and available only inside the isolated
Python entry point. Installation refuses collisions rather than overwriting
existing files. Requirements inspection demands exact versions and SHA-256
pins; npm inspection flags version ranges, absent lockfiles and lifecycle hooks.
No arbitrary package manager is enabled.

## Verify it

```powershell
& "<your-python.exe>" -m pytest -q tests
$env:SANDBOX_GPU_TESTS = '1'
& "<your-python.exe>" -m pytest -q tests/test_gpu.py
```

Tests use actual temporary repositories, actual processes, actual HTTP requests
and real SQLite/JSONL files. Hostile test files and random disposable canaries
are explicitly security test inputs, never presented as production observations.
The opt-in GPU test loads real weights and checks a real answer, an actual
command and an autonomous coding task; it has no model stub.

See [architecture and threat model](docs/architecture.md),
[interfaces and limits](docs/interfaces.md), and [validation](docs/validation.md).

## Security boundaries

This is a Windows process sandbox, not a virtual machine. Windows system
resources and the temporary AppContainer profile remain OS-managed resources;
application file APIs restrict access to the working copy. Host users with the
same or greater privileges can modify state and are outside the threat model.
The GPU model and broker run outside the untrusted process boundary and never
execute repository code. A model's optimistic answer cannot override a denial.
Static scanning and secret redaction have bounded, heuristic coverage.
The hash chain detects inconsistency; it does not authenticate a remote sender
or resist an administrator rewriting all evidence.
