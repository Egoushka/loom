# Loom

Loom is a console-first work OS shell over the [Weft](../weft) kernel. It turns
[Keel](../keel) `keel/v1` manifests into reproducible actions: content trees and
cache keys, capability-gated Weft jobs, content-addressed outputs, and signed
proof records.

Loom is not an image or a GUI yet. It is the local runtime layer that proves the
contract between a manifest, the kernel, and a verdict before a bootable
console shell is built on top.

## Relationship to Keel and Weft

- **Keel** declares actions, inputs, outputs, purity, capability requests, and
  proof requirements in `keel.json`.
- **Weft** provides the signed event log, CAS, capability grants with budget
  leases, sandbox planning, and the process-group job executor.
- **Loom** computes content trees and action keys, maps action capability
  aliases to Weft requests, runs one action job, caches successful outputs,
  and signs pass/fail proofs.

Loom adds no secrets and no host assumptions. Manifests, proofs, and cache
entries are environment-agnostic; paths come from the working checkout and the
state directory.

## Build and quickstart

Rust stable; the crate depends on the sibling `../weft` checkout.

```bash
cargo build --offline
cargo test --offline
cargo clippy --offline --all-targets -- -D warnings
```

Run the included example:

```bash
export LOOM=$(pwd)/target/debug/loom
$LOOM --manifest examples/hello/keel.json plan build
$LOOM --manifest examples/hello/keel.json --dir /tmp/loom-hello-state run build
# error: action build is missing capability grants: ...
$LOOM --manifest examples/hello/keel.json --dir /tmp/loom-hello-state run build --grant
cat examples/hello/out/hello.txt
rm -rf examples/hello/out
$LOOM --manifest examples/hello/keel.json --dir /tmp/loom-hello-state run build
# cache: hit; out/hello.txt is restored from CAS
$LOOM --manifest examples/hello/keel.json --dir /tmp/loom-hello-state proof build
$LOOM --manifest examples/hello/keel.json --dir /tmp/loom-hello-state console
```

Interactive console commands mirror the CLI: `plan`, `requires`, `grant`, `run`,
`proof`, `verify`, `status`, `help`, `quit`. Piped input suppresses prompts.

## CLI

```
loom [--dir DIR] [--manifest FILE] [--workspace DIR] <command> [options]
```

Global options must precede the command. Defaults:

- workspace: the manifest directory (or the working directory when
  `--manifest` is omitted)
- manifest: `keel.json` in the workspace
- state: `$XDG_STATE_HOME/loom/workspace-<hash>` or
  `~/.local/state/loom/workspace-<hash>`; `<hash>` derives from the canonical
  workspace path, so each checkout gets its own event log and grants. If no
  state directory can be resolved, Loom falls back to `<workspace>/.loom`.
  Pass `--dir` outside the inputs to keep state out of the checkout.

| Command | Purpose |
| --- | --- |
| `init [--json]` | Create/open state and print identity, head, manifest |
| `status [--json]` | Kernel head, event/job counts, grants, leases, proof count |
| `plan ACTION [--json]` | Input tree digest, action key, key fields, requirements |
| `requires ACTION [--json]` | List capability aliases and mapped Weft requests |
| `grant ACTION [--json]` | Provision missing grants for an action |
| `run ACTION [--json]` | Run one action job; options below |
| `proof ACTION [--json]` | Verify the latest signed proof for current inputs |
| `verify RECORD [--json]` | Verify a signed proof record in CAS |
| `console` | Line console over the same commands |

`run` options:

- `--sandbox none|auto|required` (default `auto`, matching Weft). Policy
  refusals are errors in `auto` and `required`; `auto` only falls back to
  direct execution when no sandbox backend is available.
- `--grant` provision missing grants for this action before admission
- `--no-cache` ignore cached outputs and run the command again
- `--timeout-ms N` override the action's `timeoutSeconds` for this attempt
- `--job-id ID` choose the Weft job id
- `--json` emit a machine-readable summary

`run` exits 0 when the action succeeds and 1 when it fails, is refused, or hits
an infrastructure error.

## Capability model

Action `requires` entries name aliases in `capabilities`; each alias maps to a
Weft request `{ kind, scope, max }`. `run` refuses with a list of missing
capabilities before creating a job unless grants cover every request.

`grant ACTION` (or `run --grant`) creates a grant only when no active grant of
the same kind already covers the requested scope. Existing grants are never
duplicated or widened, so an exhausted budget stays exhausted. Revoke or inspect
grants through Weft; Loom does not invent a second policy store.

## Cache, outputs, and proofs

- Inputs are hashed as a Keel content tree (regular files matched by `inputs`
  globs, VCS metadata excluded, symlinks refused).
- The action key covers repository id, action name, command, cwd, purity,
  sorted outputs, sorted toolchain, and input tree. It matches Keel's reference
  implementation byte for byte.
- A successful run with `cache: content` (or default cache for `pure`/`read`)
  stores every declared output file in Weft's CAS plus an output manifest that
  binds the output tree digest to the exact file entries.
- Cache restore is verified end to end before writing anything: signed proof
  from the current kernel identity, output manifest digest, declared output
  globs, CAS object bytes/size, and symlink/escape checks. Writes use temporary
  files renamed into place.
- `proof: required` and `proof: optional` produce a signed `loom/v1/proof`
  record for both pass and fail verdicts. `proof: none` records no verdict.
  Every proof is stored as a signed manifest envelope in CAS and indexed in
  `<state>/loom/proofs.jsonl`.
- Infrastructure and sandbox-policy failures are never recorded as proof
  verdicts and never populate the cache. A later failed action verdict does not
  hide an earlier successful cached output set.
- If a proof record or output CAS object is tampered with, Loom refuses the
  cache hit and reruns the action. Weft's CAS repairs a corrupt object on the
  next `put`.

## State layout

```
<dir>/identity.key                 Weft Ed25519 PKCS#8 identity (0600)
<dir>/events.jsonl                 signed event log (jobs, grants, budgets)
<dir>/cas/objects/ab/<sha256>      CAS objects (proofs, outputs, manifests)
<dir>/loom/proofs.jsonl            append-only proof index
```

## Current scope and non-goals

Implemented: local manifest planning, capability provisioning and refusal,
single-action execution through Weft, content caching/restore, signed proof
records and verification, CLI and console.

Not yet: a Loom daemon or remote client (Weft already has a Unix-socket
daemon), multi-action build graphs, declared environment maps in Keel actions,
network policy beyond Weft capability kinds, and the Loom boot image or
minimal Linux init. A live OS sandbox needs `bwrap` or usable user namespaces;
on a host without either, `auto` records the fallback in the run report.
