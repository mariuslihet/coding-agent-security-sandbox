# Semantic inspection and evidence-backed release archives

This extension adds engine, CLI, HTTP and Python-client capabilities. Dashboard
assets are unchanged. Static findings and integrity results are deterministic
measurements; natural-language answers and release reviews come from the actual
pinned local CUDA model. There is no canned-answer path or CPU inference fallback.

## Constraints and trust boundaries

- Python and notebook inspection parses actual bytes without importing or
  executing repository code in the host process.
- Import tracing reports syntactic local relationships and actual file hashes.
  It does not claim that external modules are installed or that an import cycle
  is a runtime failure.
- Dependency inventory compares actual `.packages` bytes against actual local
  installation receipts, including verified checkpoint/patch ancestry. It never
  invents package versions, vulnerabilities, registry results or transitive
  dependency resolution.
- Release creation requires an unchanged current source manifest, a genuinely
  passing local suite, unchanged existing test inputs, a clean static scan,
  consistent dependency bytes, an exact reviewed plan and a real GPU decision.
- Release packaging creates a new local ZIP. It never deploys, executes, extracts,
  edits the source repository, commits or pushes anything.
- Archive verification proves consistency with a local creation receipt and its
  ledger position. It is not sender authentication or current eligibility of a
  workspace that may have changed afterward.

## Python AST and notebook inspection

The normal scanner now inspects Python AST nodes in addition to literal and
encoded-text rules. It follows syntactic import aliases for subprocess calls,
environment access, network-capable calls, dynamic execution, unsafe object
deserialization and native-library loading. It recognizes constant credential,
absolute and traversal file paths in common file APIs. Wildcard imports and
nonliteral dynamic imports have explicit incomplete-resolution findings.

```powershell
.\run.ps1 scan "<actual-repository-directory>"
```

Python findings use actual source line numbers and `encoding:python-ast`.
Notebook findings identify the actual file plus one-based `cell` and `cell_line`;
`line:1` is the enclosing JSON document location, not a fabricated JSON-to-code
line mapping. Code cells receive AST inspection; Markdown/raw cells and the raw
document receive instruction scanning. Malformed, unsupported or oversized
cells are quarantined with an explicit incomplete-inspection finding. Cells
are never executed by this inspection.

Import-time scanning still discloses and skips configured bulk directories.
Full working-copy scans now actually inspect those directories too, including
`data`, `vendor`, `node_modules` and `.venv`; generated files cannot silently
escape the full-scan path. Unknown binary formats remain hash-only evidence.

AST analysis is conservative and bounded: it is not whole-program dataflow,
runtime alias analysis, a complete Python semantics model, or proof of safety.
Reassignment, reflection, dynamically constructed paths and arbitrary encodings
can exceed its coverage. Parsing uses a 30000-node per-file budget and bounded
attribute resolution. Independent LPAC isolation and command guards remain active.

## Trace actual local imports and ask about related source

```powershell
.\run.ps1 import-graph <run-id> --entry src/main.py
.\run.ps1 ask-related <run-id> src/main.py "Explain how this entry uses its local helpers."
```

The graph includes workspace and `.packages` Python source, package initializers,
relative import edges, unresolved module names, parse errors and cycle nodes.
Limits: 200 Python files, 1 MiB combined parsed source, 128 KiB per file and 5000
reported relationships. Ambiguous local module identities are reported as errors.
Conditional imports are syntactic edges regardless of runtime condition truth.
`sys.path` mutation and runtime imports are not executed or treated as resolved.

`ask-related` supplies the actual reachable local files through the existing
inspected-file question path. Quarantine, duplicate-path protections, current
manifest checks, six-file and model-context bounds still apply. Incomplete graph
parsing refuses automatic context assembly. The answer includes actual source
hash witnesses and the graph receipt, separately from model-generated prose.

## Audit actual dependency bytes

```powershell
.\run.ps1 dependencies <run-id>
```

The report contains observed package names, versions and `Requires-Dist` headers
from installed metadata, plus real wheel approval receipts. It reports `MISSING`,
`MODIFIED`, `UNTRACKED`, metadata errors and conflicting approved paths. Unknown
files remain unknown; they do not receive a made-up package identity. The CLI
exits 2 for an inconsistent inventory. Wheel installation also refuses duplicate
case-aliased members and case-aliased wheel redirect directories.

`consistent:true` means only that the installed file set matches the recorded
local approvals. It does not assert vulnerability freedom, satisfied dependency
constraints, license suitability or publisher identity. Generated bytecode or
other new files inside `.packages` are untracked bytes until explicitly handled;
they are not silently approved as harmless. No network resolver or advisory API
is contacted. A restored or patched run inherits approval evidence only through
its actual local, verifiable ancestry.

## Create a release from real verified changes

Use the [checkpoint and test workflow](core-workflows.md) first:

1. Capture the actual baseline checkpoint.
2. Make a reviewed change in a new run.
3. Execute an actual isolated suite against that exact run.
4. Plan and review a release using the returned IDs.

```powershell
.\run.ps1 release-plan <changed-run-id> <baseline-checkpoint-id> <passing-suite-id>
.\run.ps1 release-create <changed-run-id> <baseline-checkpoint-id> <passing-suite-id> --expected-plan <actual-plan-sha256>
.\run.ps1 release-check <release-id>
.\run.ps1 release-export <release-id> "<new-output.zip>"
.\run.ps1 release-check <release-id> --file "<actual-exported-output.zip>"
```

A plan binds the source run, full current manifest, baseline checkpoint, actual
suite receipt, changed files and explicit deletions. A suite for another run,
an outdated source manifest, a failed/denied command, a timeout or output-limit
termination cannot authorize packaging. A suite that modified/deleted any existing
source file inside its test fork is rejected as `MUTATING_SUITE`; newly created
outputs such as artifacts and bytecode are recorded separately. Snapshots do not
prove that a process never temporarily changed and restored a file during one
command; that and comprehensive test coverage remain outside this check's claim.

The GPU receives exact new text, actual changed-file witnesses and actual command
exit/limit receipts. This text-only release path supports at most 10000 changed
source characters and a 17000-character escaped review request. Changed binary
payloads cannot use this review path. A model denial or unavailable GPU prevents
archive creation. There is no override or substituted review.

The archive contains:

- `manifest.json`: actual plan, source/checkpoint/suite IDs, GPU review and local
  ledger anchor, with explicit limitations;
- `files/<relative-path>`: actual created/modified file bytes with SHA-256 witnesses;
- deletion records in the manifest, rather than misleading empty replacement files.

The archive is bounded to 40 MiB, with up to 32 MiB of payload. Verification checks
the actual ZIP digest against its local receipt, the manifest and plan digests,
each payload's size and SHA-256, the exact member set, canonical paths and the receipt's
actual ledger position. Export creates a new file exclusively and refuses to
overwrite an existing destination. No archive is automatically extracted or run.

Release verification remains a historical consistency check after later source
changes. New packaging requires a fresh eligible suite and plan. A passing suite
only establishes successful execution of the recorded commands; a script can
still have incomplete assertions or coverage. The GPU is a reviewer, not a
correctness oracle or authority to bypass deterministic gates.

## HTTP and Python

All endpoints retain loopback binding, token/origin checks and bounded JSON input.
The HTTP API never accepts a caller-selected server export path.

| Interface | Operation |
|---|---|
| `GET /api/import-graph?run=…&entry=…` | Actual local import graph |
| `GET /api/dependencies?run=…` | Actual installed-byte inventory |
| `POST /api/release-plan` | `{run,checkpoint,suite}` |
| `GET /api/release?id=…` | Verify local release and report its evidence |
| `GET /api/release-file?id=…` | Verified ZIP bytes |
| `POST /api/task` with `ask-related` | `{run,entry,question}` |
| `POST /api/task` with `release-create` | `{run,checkpoint,suite,expected_plan}` |

```python
from sandbox_app.client import Client

client = Client()
graph = client.import_graph(actual_run_id, entry=actual_entry_path)
answer = client.ask_related(actual_run_id, actual_entry_path, actual_question)
inventory = client.dependencies(actual_run_id)
plan = client.release_plan(actual_run_id, baseline_id, passing_suite_id)
release = client.release_create(actual_run_id, baseline_id, passing_suite_id, plan["sha256"])
verified = client.release_check(release["id"])
client.release_export(release["id"], actual_new_output_path)
```

The client uses only the standard library and writes downloaded bytes only after
checking the server's actual archive digest. While the web service owns a state
directory, use the API/client; CLI examples assume that state is closed or a
separate `--data` directory is selected.
