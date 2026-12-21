# Loom design

Loom is the runtime slice between a public manifest standard (Keel) and a small
work kernel (Weft). It exists to answer one question deterministically:

> Given this checkout, this `keel/v1` manifest, and this action, what input tree,
> capability grant, command run, output tree, and signed verdict result?

The answer must be reproducible on another machine and must never turn an
infrastructure failure into a reusable verdict.

## Data flow

```
keel.json ──▶ Manifest validation ──▶ content tree digest
                                            │
                                            ▼
                                    action key (sha256)
                                            │
                        ┌───────────────────┼───────────────────┐
                        ▼                   ▼                   ▼
                 proof cache lookup   capability map      Weft JobSpec
                        │                   │                   │
                        │                   ▼                   ▼
                        │            grants missing?     signed event log
                        │              refuse │         sandbox + process group
                        │                     │                 │
                        └──── hit: restore ───┴──── miss: run ──┘
                                  │                         │
                                  │             success ──▶ output tree + CAS
                                  │                         │
                                  ▼                         ▼
                              proof summary       signed proof record + index
```

Loom depends only on public Weft modules (`Kernel`, `executor::execute_job`,
`capability`, `hash`, `models`, `sign`, `cas`, `scheduler`, `sandbox`) and on
Keel's documented JSON contracts. It records model-registry and trace events
through public kernel operations rather than hand-writing event payloads.

## Manifest loading and validation

Loom validates the subset of `keel/v1` it executes before touching state:
top-level `keel == "v1"`, absolute `id`, non-empty name/version/summary, unique
lowercase dotted action names, non-empty argv, purity/cache/proof enums,
relative paths without `..` or backslashes, capability alias references, and
positive timeouts. The manifest digest is SHA-256 of RFC 8785 canonical JSON
with top-level `provenance` removed, matching Keel exactly.

Keel's reference validator remains the authority for the full manifest. Loom's
validator is deliberately small so it can run without a Python toolchain while
rejecting anything unsafe to execute.

## Content trees and action keys

A content tree is a deterministic list of regular files matched by an action's
`inputs` globs relative to the workspace root. VCS directories (`.git`, `.hg`,
`.svn`) are pruned; symlinks, non-regular files, and paths escaping the root are
errors. Entries are sorted by POSIX relative path and contain:

```json
{ "executable": false, "hash": "sha256:<bytes>", "path": "src/a.txt", "size": 6 }
```

The tree digest is `sha256:<hex>` of RFC 8785 canonical JSON of the entry array.
The action key is `sha256:<hex>` of RFC 8785 canonical JSON of:

```json
{
  "action": "test",
  "command": ["sh", "scripts/check.sh"],
  "cwd": ".",
  "environment": {},
  "outputs": ["proofs/test.json"],
  "purity": "effectful",
  "repository": "https://example.org/acme/scanner",
  "toolchain": ["scanner@0.4.0"],
  "tree": "sha256:..."
}
```

`environment` is the declared environment map: public entries appear as
`{ "value": "..." }`, secret entries as `{ "secret": "<logical name>" }`.
Secret values are resolved by the host at execution time and never enter the
manifest, action key, proof, event log, or summary. An absent `environment`
normalizes to `{}`. The fixture tested in both Python and Rust produces tree
`sha256:abd706510564c75bac30966229feaed5684db93675715f54ed6c8c5df214a3cc`
and action key
`sha256:18461703daa66ef47e8440b47e475fcc408a9ef635f2541f699e527dabc8643c`.

Changing any key field must invalidate reuse. The manifest digest is not part
of the action key because the key already pins the repository id and all
execution-relevant action fields; it is bound in the proof body instead.

## Capability mapping and admission

Each action requirement alias resolves through `manifest.capabilities` to a
Weft `CapabilityRequest`. Before a job is enqueued Loom asks the kernel for
missing requirements.

`grant_action` creates grants only when no active grant of the same kind
already covers the requested scope. This makes `--grant` idempotent and avoids
silently replenishing an exhausted budget on every run. Budget leases, scope
containment, and admission semantics stay in Weft.

## Job execution

Loom builds a Weft `JobSpec`:

- command/cwd/inputs from the action
- `requires` from mapped capability requests
- `environment` declared bindings; Weft resolves `{ "secret": "<name>" }`
  bindings from the configured secret directory or prefixed environment and
  clears inherited variables before applying declared bindings plus `PATH`
- `timeout_ms` from `--timeout-ms` or `timeoutSeconds * 1000`
- `sandbox` from `--sandbox` (default `auto`)
- `limits` from the action's `limits` object, with any runtime
  `--cpu-seconds`/`--memory-bytes`/`--file-size-bytes`/`--open-files`/`--processes`
  (daemon `limits` parameter) overriding matching fields; limits are POSIX
  rlimits applied in the child before exec and do not change action keys
- one attempt, no retry backoff (retry policy is not part of the action
  contract in v1)

Execution uses `execute_job`, which starts the named job without consuming
other queued work in the shared kernel. Output stdout/stderr hashes and a
result bundle stay in Weft's CAS and a failed attempt remains inspectable in
the job's attempt history and event log.

## Failure classes

| Class | Job created? | Proof published? | Cache written? |
| --- | --- | --- | --- |
| Unknown action / invalid manifest / tree | no | no | no |
| Missing capability grants | no | no | no |
| Sandbox policy or backend refusal | yes, Weft marks it failed | no | no |
| Action exits nonzero or times out | yes, failed verdict | yes when proof mode includes it (`ok: false`) | no |
| Action succeeds | yes | yes when proof mode includes it (`ok: true`) | yes when cache enabled |

Sandbox policy refusals are infrastructure errors returned by `execute_job`;
Loom propagates the error without publishing a verdict. Action failures are
ordinary reports with `exit_code`/`error` and become signed failed proofs so a
consumer can distinguish "checked and failed" from "never checked".

## Output recording and cache restore

On success Loom hashes the declared `outputs` globs from the workspace, puts
every output file into the CAS (verifying its bytes and size against the tree
entry), and stores an output manifest:

```json
{
  "format": "loom/v1/outputs",
  "tree": "sha256:...",
  "files": [{ "path": "out/result.txt", "hash": "sha256:...", "size": 6, "executable": false }]
}
```

Cache lookup scans the proof index newest-first for a successful entry for the
action key and verifies everything before touching the workspace:

1. the record is present in CAS and its bytes match its `sha256:` name;
2. the signed envelope and digest verify through Weft;
3. the signer key id matches the current kernel identity;
4. the action key recomputed from the proof's key fields matches;
5. the output manifest tree digest matches its entry list and the proof;
6. every file matches the current action's declared `outputs`;
7. every CAS object's bytes and size match its tree entry and no output path
   is absolute, contains `..`, or traverses a symlink.

Only after all checks pass are temporary files written and renamed into place.
Any missing or invalid cache data falls through to a rerun. Failed proof
entries never shadow earlier successful entries for the same action key.

## Signed proof records

A proof body uses camelCase JSON:

```json
{
  "format": "loom/v1/proof",
  "actionKey": "sha256:...",
  "keyFields": { "...": "exact hashed key fields" },
  "manifest": { "id": "https://...", "name": "scanner", "version": "0.4.0", "digest": "sha256:..." },
  "ok": true,
  "exitCode": 0,
  "error": null,
  "run": {
    "jobId": "...",
    "attempt": 1,
    "exitCode": 0,
    "error": null,
    "stdout": "sha256:...",
    "stderr": "sha256:...",
    "output": "sha256:...",
    "sandbox": "none",
    "sandboxEnforced": false,
    "sandboxNote": "..."
  },
  "outputs": { "tree": "sha256:...", "manifest": "sha256:..." },
  "recordedAtMs": 0
}
```

Loom signs the body with Weft's `sign_manifest` (Ed25519, `weft/v1/manifest`
envelope), stores the signed envelope bytes in CAS, and records the envelope
hash as the proof record id. `verify_record` checks the record name against the
bytes, the envelope digest/signature, the proof format, and that `actionKey`
equals the hash of `keyFields`. `loom/v1/proof` is Loom's own versioned schema;
it intentionally composes with Weft's generic signing envelope rather than
inventing new cryptography.

## State and identity

Weft state lives under `--dir`; the manifest checkout is the workspace root, and
Loom never writes cache/proof metadata inside the workspace except declared
outputs. The proof index is append-only JSON Lines under `<state>/loom/`. A
per-workspace default state directory prevents grants issued for one checkout
from silently covering another.

## Daemon and remote clients

Loom reuses Weft's newline-delimited JSON protocol and request/response
envelope rather than introducing a second framing, error model, or crypto
stack. `dependsOn` in a manifest forms an acyclic action graph; `loom plan` /
`graph` shows nodes dependencies-first with per-node keys and an aggregate
graph digest, and `loom run` executes each node in order, re-planning after
dependencies produce inputs so each node caches and proves under its own key.
`loom serve --socket PATH` owns a single `Workbench` under a mutex for writes
and serves `plan`/`graph`/`requires` from disk plus a fresh read-only `status`
view without blocking on a running action, with optional constant-time token
authentication from `--token-file` or `LOOM_TOKEN_FILE` / `LOOM_TOKEN`. It
dispatches the same `ops::dispatch` vocabulary used by the local client.
Read-only local `plan` and `requires` go through `dispatch_read_only` so they
never open a kernel or create state. Remote requests reuse the same operations
and response DTOs, which keeps local and remote output shapes aligned.

The daemon binds a Unix socket with mode `0600`, refuses a live socket, removes
a stale one, and reloads the manifest per operation so edits are visible
without restart. Without a configured token it relies on socket permissions;
with `--token-file` / `LOOM_TOKEN_FILE` / `LOOM_TOKEN` it checks the request's
token in constant time before dispatch and answers `unauthorized` otherwise.
Mutating operations serialize through one workbench; `plan`, `graph`, and
`requires` dispatch read-only from disk and `status` replays a fresh kernel
view, so reads do not block while a long action runs.

## Work-only appliance

`scripts/build-appliance.sh` packages the runtime into a gzip/newc initramfs.
`appliance/init.rs` is a static `no_std` PID 1 using raw x86_64 syscalls: it
mounts devtmpfs, proc, and sysfs, opens `/dev/console`, parses the kernel
command line for `weft.action=` and `weft.halt`, runs the bundled Loom through
`run` and `proof`, prints a pass/fail marker, then powers off or stays alive
reaping children. `appliance/workprobe.rs` is a static `no_std` action binary
that reads `/work/input.txt`, checks the declared `APPLIANCE` environment
binding, and writes `/work/out/result.txt` so Loom records a cacheable output
tree and signed proof. The initramfs also carries release Loom with its dynamic
loader and libc, `/etc/loom/keel.json`, and the input file. The archive writer
is deterministic and the integration test inspects newc entries, static ELF
program headers, the manifest, gzip output, and the SHA-256 sidecar. A live
QEMU boot remains to be exercised on a host with QEMU and a kernel image.

## Solve ladder

`loom solve REQUEST.json` (or `-` for stdin) runs a task through an ordered
ladder of cheap rungs and stops at the first verified answer. The request is a
camelCase JSON document:

```json
{
  "task": "math",
  "input": "what is three plus four?",
  "privacy": { "label": "local", "egress": "approved" },
  "budget": { "maxUsd": 0.25, "maxModelCalls": 2, "maxLatencyMs": 5000 },
  "verifier": { "kind": "equals", "expected": "7" },
  "rungs": [
    { "kind": "action", "action": "add", "outputPath": "out/answer.txt" },
    { "kind": "retrieve", "libraryPath": "library.jsonl", "minScore": 0.4 },
    { "kind": "reflex", "name": "scout", "endpoint": "http://127.0.0.1:8080/infer" },
    { "kind": "model", "name": "conductor", "model": "flagship", "endpoint": "http://127.0.0.1:8080/infer" },
    { "kind": "teacher", "name": "teacher", "endpoint": "http://127.0.0.1:8080/infer", "estimatedCostUsd": 0.05 }
  ]
}
```

`cache` defaults to `true` and `grant` to `false`; `--no-cache` and `--grant`
override them from the CLI. Rung kinds are:

- `action`: runs a manifest action with the solve input written to
  `.loom/managed/input.txt`. The action must declare that managed path in its
  `inputs` so its action key binds the input. `outputPath`, when present, must
  match a declared output and is read as the candidate answer.
- `retrieve`: lexical lookup over a JSONL library (`{task,text,answer}` lines).
  The default library is `<state>/loom/library.jsonl`; `minScore` defaults to
  `0.5`.
- `reflex`, `model`, `teacher`: local HTTP JSON adapters. Requests carry
  `task`, `input`, `kind`, `role`, `model`, `privacy`, and
  `budgetRemainingUsd`; responses accept `answer`, `score`, `abstain` (alias
  `abstained`), `costUsd`, `tokensIn`, `tokensOut`, and `model`. Only
  `http://` endpoints are accepted, and `host`-rank egress resolves to loopback
  only. Approved egress requires an explicit `estimatedCostUsd`.

Verifiers are `equals` (`expected`), `contains` (`needle`), `json`
(`requiredKeys`), `numeric` (`expected`, optional `tolerance`), and `action`
(`action` must declare `.loom/managed/candidate.txt` in its `inputs`). Every
rung's candidate is verified; a failed candidate escalates to the next rung.
A rung whose score is below `minScore` is recorded as `below_threshold` and
escalates without being verified.

Privacy labels cap egress (`confidential` and `private` cap at `none`, `local`
at `host`, `public` at the requested allowance). A rung whose required egress
exceeds the effective allowance is skipped before any call. Budgets are checked
before and after each adapter call; paid rungs above the remaining `maxUsd`,
missing/zero `maxModelCalls` headroom, and elapsed `maxLatencyMs` are skipped or
stopped. All skips and rejections are recorded in the result.

An accepted solve is cached by a digest of the task, input digest, filtered
workspace tree, verifier digest, pipeline digest (manifest, rung specs, and
library contents), and effective privacy. Managed files are excluded from the
tree digest and cleaned up around runs. On a cache hit Loom returns the stored
answer and existing solve proof without rerunning any rung.

Every solve publishes two signed artifacts in CAS and two JSONL indexes under
`<state>/loom/`: a `loom/v1/solve-proof` body wrapped in Weft's manifest
envelope (`solves.jsonl`), and a Keel `trace/v1` document (`traces.jsonl`)
signed with `keel/v1/trace\n<digest>`. Trace bodies conform to Keel's trace
schema (actor/role, task digests, decision source and score, outcome, privacy,
provenance) and verify with `keel contract validate` / `keel contract verify`.
Floating-point fields in signed documents are rounded to six decimal places
before signing so serde_json's parser cannot drift a digest by one ULP on
reload. Each solve also calls Weft's `Kernel::record_trace` with the same
rounded values, role/model/source, verification outcome, prompt and proof
digests, trace digest, and privacy labels, appending a signed `trace.recorded`
event so Foundry and Sentinel can consume verified traces from the Weft log.
`loom solve --json` prints the summary; non-zero exit status means the task was
not accepted.

## Open design questions

- Action-level scheduling across concurrent graph runs on top of Weft's
  priority queue, and whether a daemon serves multiple workbenches/workspaces
  concurrently.
- Loom-owned policy profiles separate from `--grant` convenience.
- Boot verification and service supervision for the appliance, plus tighter
  seccomp/cgroup ceilings and non-wildcard network policy.
