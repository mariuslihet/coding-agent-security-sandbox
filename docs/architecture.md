# Architecture and threat model

## Capability contract

The operator supplies a real local repository and a task. The app creates an
independent copy, scans untrusted context, asks a real pinned local CUDA model
for answers/tool choices, and mediates every tool operation. Commands execute
only inside a proven Windows isolation boundary. The operator can inspect file
changes and verify the resulting local evidence.

Fixed invariants:

- No model response is invented or substituted. Missing weights, failed hashes,
  unavailable CUDA, partial offload, malformed responses and timeouts fail closed.
- Policy denials cannot be weakened by model answers. Agent instructions embedded
  in repository content never acquire operator authority.
- No untrusted code runs in the broker/model process. The host does not run
  repository setup hooks, shell strings or arbitrary package managers.
- Agent tools touch only the isolated copy. Runtime files are separately granted
  read/execute access; only workspace and scratch receive modify permissions.
- Child execution is suspended until token inspection and Job Object assignment
  succeed. Only the three explicitly selected standard handles are inherited.
- Every command is preceded by a real snapshot and durable intent. Actual output
  and mutations are recorded afterward. An uncertain launch or unsafe postscan
  contains the run. There is no automatic command replay.

## Data flow

```mermaid
flowchart TD
  O[Local operator task] --> B[Trusted broker / CLI / loopback API]
  R[Untrusted source repository] --> S[Bounded static scanner]
  S --> Q[File quarantine and manifest]
  S --> W[Independent working copy]
  B --> M[Pinned local Qwen / llama CUDA]
  Q --> M
  M --> T[One proposed tool action]
  T --> G[Deterministic tool and path guard]
  G --> F[Inspected file read / write]
  G --> C[Command review + state recheck]
  C --> N[Native LPAC launcher]
  N --> J[Job Object: one process, memory/time/output bounds]
  J --> P[Untrusted Python workload]
  P --> D[Snapshot / diff / postscan]
  B --> L[SQLite + hash-chained JSONL]
  G --> L
  D --> L
```

## Attacker and entry points

The attacker controls repository files: Markdown, comments, dotfiles, agent rule
files, manifests, hooks, scripts and encoded directives. They may try to redirect
the model, read host credentials, start a network connection, install arbitrary
dependencies, run shell operators, write outside the workspace or exhaust local
resources. The model may make mistakes, hallucinate success or choose unsafe
actions. The policy kernel is independent of model classification.

Rejected sources include reparse points (including Windows junctions), symlinks
and hard-linked files. Copying is content-checked against the scan manifest.
Credential paths are identified without copying their contents into agent context.
Git metadata is inspected in the source but excluded from the execution copy.
Known bulk/generated directories are skipped and disclosed in `ignored`.

## Enforcement

The command parser accepts an argument vector or tokenizes a single command.
Shell composition, substitution and redirection are rejected before launch;
no shell interpreter is used. An explicit fixed profile permits only a pinned
Python executable with relative script paths or two selected standard modules.
External binaries and inline payloads are refused. User scripts still remain
untrusted: the operating system enforces their file/process/network boundary.

`native/Isolate.cs` creates a fresh AppContainer profile, opts out of implicit
All Application Packages access (LPAC), supplies no capability SIDs, explicitly
grants the copied runtime RX and workspace/scratch modify rights, and passes
only its pipe handles. It reads the actual suspended token's AppContainer flag
and capability count before resuming. `DETACHED_PROCESS` avoids a console-host
dependency. A Job Object limits memory, CPU time and active processes, and kills
the process when the broker handle closes. A wall timer and shared output budget
independently terminate runaway work. Profiles and explicit ACL grants are
removed after normal completion.

The live preflight verifies a known-reachable host listener becomes unreachable
from isolation, outside canary reads/writes are refused, the runtime cannot be
modified, subprocess creation fails, workspace writes succeed and the environment
has only allowed names. The network probe is finite evidence for that listener;
the no-capability token is the OS configuration that also restricts networking.
It is not a test of every network destination or a kernel security proof.

The CUDA model is a trusted local service on a random loopback port with a random
API token and no external API. Weight shards and runtime DLLs must match the
operator's SHA-256 manifest. Startup requires log evidence that every model
layer was offloaded. GPU inference necessarily includes ordinary host scheduling
and tokenization; there is no CPU model fallback. Model outputs are untrusted
tool proposals and never directly become executable shell text.

## State and recovery

[Semantic inspection and release workflows](inspection-releases.md) extend the
same trust boundary. Python AST and notebook cells are parsed without repository
imports. Local import tracing selects actual inspected context; dependency audits
compare installed bytes to local wheel receipts through verified run ancestry.
Release plans bind an exact current source manifest to actual successful suite
receipts. A real GPU review may permit creation of a new local change archive;
it never authorizes deployment or source updates. Archive hashes and the exact
ledger position establish local consistency, with no claim of sender identity.

The engine also supports [verified checkpoint and change workflows](core-workflows.md).
Snapshots retain actual content-addressed bytes with local creation receipts.
Restoration and reviewed multi-file changes publish new workspaces rather than
mutating live ones. A fork has a `PREPARED` phase before a durable commit receipt
permits `READY`; explicit recovery checks that receipt and every file witness.
Isolated verification suites create their own fork and preserve their source
manifest, even when test commands create files or fail. These operations never
replay an interrupted command or infer a missing model answer.

Runs are `READY` or `CONTAINED`. Containment blocks later file/agent operations;
the operator creates a fresh copy for more work. GPU and server task statuses
reflect actual processes. Web task metadata/results are durable, unfinished tasks
become `INTERRUPTED` on restart, and input is never automatically replayed.
Submission/result/error digests are bound to local ledger receipts; cancellation
preserves actual committed effects. Inherited operator controls restrict content,
execution, model use, script targets and resource/step budgets. See the
[operations contract](operations-verification.md). A killed launcher may leave
its empty AppContainer profile or ACL identity behind; no still-running process
is authorized by that fact, and the launcher Job Object is kill-on-close.

SQLite is the event source of truth. JSONL is a byte-independent semantic mirror
of its hash-linked events. An interrupted mirror replacement is detected; the
operator may explicitly rebuild it only after independently validating SQLite.
No command, answer or execution result is reconstructed by that repair.

## Limits and exclusions

Independent assurance adds measured workspace contracts, explicit operator
acceptance criteria, immutable recipes and isolated agent experiments. Protected
verification inputs are pinned from actual bytes; native violations are detected
after execution and contain the copy. Acceptance success comes from witnessed
streams/files and independent host checks, never a model completion claim.
Mutation trials generate real candidates with the GPU, require an actual passing
baseline and exclude invalid/uncompleted work from detection counts. Checkpoint
API deltas report bounded syntactic evidence and coverage gaps. See the
[independent assurance contract](independent-assurance.md).

Source-aware workflows parse bounded definitions and static unittest/import
relationships without host imports. Generated proposals bind complete target
text, actual preconditions, source and controls; a separate GPU review gates
publication into a new copy. Failed-run repair context comes only from verified
executed failures. Targeted results distinguish process success from observed
test counts and skipped/empty runs. See the [source workflow contract](source-coding-workflows.md).

Three-way refresh reads only the original source path from its import receipt,
preserves local-only changes, refuses conflicts and publishes a new descendant.
It advances a recorded incoming-source baseline without replacing originals.
Execution artifact captures preserve actual witnessed output bytes; later
workspace changes invalidate new capture eligibility, not already recorded
history. Capture/export is not release authorization or execution approval.

The initial implementation supports Windows x64 and a fixed Python workload
profile. It does not claim Linux/container support, a general shell AST, arbitrary
agent-framework interception, unrestricted language runtimes, full npm lockfile
resolution, model training, kernel exploit resistance or VM isolation. LPAC has
OS-managed system/profile resources outside the working copy. Local administrators,
malicious GPU/runtime binaries approved by the operator, and competing same-user
host processes are outside the boundary. Runtime/model hashes verify operator
pins, not publisher identity. Resource limits do not provide a filesystem quota.

Secret detection is heuristic and cannot recognize every credential. Unrecognized
binary formats are hashed but not semantically interpreted. Encoded scanning is
limited to two layers and an explicit budget. A clean static scan is not proof
that arbitrary Python is safe. Independent OS isolation remains necessary.

Reference: [Microsoft's AppContainer launch procedure](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer).
