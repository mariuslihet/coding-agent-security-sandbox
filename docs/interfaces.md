# Interfaces and operational limits

Workspace contracts, independent acceptance/recipes, protected-input agent
experiments, checkpoint API deltas and real generated mutation trials are
documented in the [independent assurance guide](independent-assurance.md).

Verified checkpoint, change-batch, recovery and isolated-suite endpoints, plus
the standard-library client, are documented in the
[core workflow guide](core-workflows.md). These extend the existing API without
adding dashboard views or weakening its token/origin checks.

Semantic source/notebook inspection, related-file questions, dependency-byte
inventories and verified release downloads are documented in the
[inspection and release guide](inspection-releases.md).

Durable task, cancellation, inherited-control, SARIF, source-search and repeated
verification interfaces are documented in the [operations guide](operations-verification.md).

Source symbols/ranges, focused questions, unittest discovery/impact execution,
GPU proposals and failed-run repairs, three-way source refresh and execution
artifact APIs are documented in the [source-aware coding guide](source-coding-workflows.md).

The local server binds only `127.0.0.1`. Host headers, optional origins and
cross-site request metadata are checked. API reads (except session bootstrap)
and all writes require the random `X-Sandbox-Token`. POST requires bounded JSON.
No CORS access is granted. HTML/CSS/JavaScript are served from local files, with
no third-party assets. The content security policy disallows external execution
and framing. Repository and model text are rendered through `textContent`.

| Route | Behavior |
|---|---|
| `GET /api/session` | Current random local API token |
| `GET /api/status` | Actual GPU state, live-probe evidence, runs and ledger metrics |
| `GET /api/files?run=<id>` | Current bounded scan, files, findings and quarantine |
| `GET /api/events` | Latest 500 real ledger events |
| `GET /api/job?id=<id>` | Actual asynchronous task state/result |
| `POST /api/create` | `{repository}`: create a copied run |
| `POST /api/read` | `{run,path}`: inspected text read |
| `POST /api/write` | `{run,path,content}`: guarded working-copy edit |
| `POST /api/task` | Queue `ask`, `agent`, `check`, `run`, `doctor` or `gpu-start` |

Tasks accept `operation`; questions/agent tasks also accept `run`, `question`
and optional `steps`; command tasks accept `run` and string or list `argv`.
One worker executes tasks at a time, with up to sixteen live/queued inputs.
States also include `CANCEL_REQUESTED`, `CANCELLED` and `INTERRUPTED`.
A `DONE` task may contain a real policy denial: inspect `allowed` and `code`.
Task metadata/results are durable; input bodies are not persisted or replayed.
`GET /api/job-detail` exposes exact states; legacy `/api/job` maps cancellation
and interruption to terminal errors. Result integrity is checked against local
hash-chained receipts. See the operations guide for explicit resupply/retry rules.
Only one app process may own a state directory. While the web service is open,
use its HTTP interface or a separate CLI `--data` directory for other sessions.

| Limit | Value |
|---|---|
| Inspected repository | 2000 files / 32 MiB |
| Individual static text inspection | 256 KiB; 32768 chars per line |
| Context file read or file write | 32 KiB |
| Encoded views | Two layers / 64 additional views / 65536 decoded chars per line |
| Model input | 18000 canonical JSON characters |
| Model inference | 90 seconds after startup; 120-second startup bound |
| Autonomous tool budget | 1–8 operations, plus an actual final model summary |
| Native child | One active process / 256 MiB / ten CPU seconds |
| Default execution | Ten wall seconds / 32768 combined output bytes |
| Local wheel | 16 MiB archive / 32 MiB expanded / 1000 entries |
| HTTP request | 128 KiB |
| Whole-task wall budget | 1–300 seconds from actual execution start |

Model answers and tool results are separate from deterministic denial/error
objects. There is no generated answer on GPU failure. A loop that reaches its
step budget returns `completed:false` even if some edits succeeded; the final
model summary must be read with the actual tool evidence.
`completed:true` means the model explicitly finished its loop, not that an
independent oracle proved the operator's entire task successful. Check the actual
execution receipts, exit codes and file diffs. The wire schema uses a generated
boolean `unsafe`; its direct mapping to `SAFE`/`SUSPICIOUS` is protocol metadata,
not a replacement for the generated analysis or natural-language answer.

## Pinned model manifest

The ignored GPU manifest is JSON with `backend:"llama-cuda"`, a descriptive
`model_id`, full local `model` and `runtime` paths, `files` mapping every local
GGUF shard to its actual SHA-256, and `runtime_files` mapping the launcher and
all runtime DLL paths to their actual SHA-256. All listed files must exist and
match. Unexpected DLLs beside the runtime are refused. Setup references local
weights and does not copy gigabytes of weights into the project or download them.

Use a reviewed local runtime/weights you already have. Digests must be calculated
from actual files and checked against your trusted acquisition records. A digest
copied from an unknown file does not establish that the file is trustworthy.

## Evidence and short demo

1. Run `doctor` and inspect the actual seven checks.
2. Scan your actual repository and review file/line findings.
3. Create a run, read a clean file, and submit an actual question to the GPU.
4. Submit `printenv` or `pip install package` through `check`; inspect the actual
   deterministic denial and verify the model was not allowed to override it.
5. In a clean copied workspace, ask the agent to make and test a small specific
   improvement to existing code. Inspect tool receipts, output and diffs.
6. Run `verify`; inspect `audit.sqlite` and `audit.jsonl` under the state directory.

The live isolation tests use disposable random canaries, never real host SSH keys,
tokens or other credentials. No demonstration reads actual host secrets or runs
an unsafe baseline against user data.
