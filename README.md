<picture>
  <source media="(max-width: 600px)" srcset=".github/readme/welcome-phone.svg">
  <img alt="A loom weaves a cloth that reads HELLO, LOOM. First run: weave, cache miss. Second run: the finished cloth comes off the shelf, cache hit, with a signed seal that proves what made it." src=".github/readme/welcome.svg" width="100%">
</picture>

<p>
  <a href="LICENSE"><img alt="Licence: MIT" src="https://img.shields.io/badge/licence-MIT-5f5a51"></a>
</p>

Loom runs Keel action graphs over the Weft kernel with content caching, signed proofs, a Unix-socket daemon and a minimal work-only appliance.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/readme/demo-dark.svg">
  <img alt="Terminal recording: plan a Keel action, run it, and verify its signed proof" src=".github/readme/demo-light.svg">
</picture>

<sub>Recorded from the CLI on <code>examples/hello/keel.json</code>.</sub>

## Quickstart

You need Rust stable and git; Cargo fetches the pinned [Weft](https://github.com/Egoushka/weft) release tag, so there is no sibling checkout to manage. This runs the included example and prints its signed proof.

```sh
git clone --depth 1 https://github.com/Egoushka/loom
cd loom
cargo build --locked --quiet
./target/debug/loom --manifest examples/hello/keel.json --dir /tmp/loom-quickstart run build --grant --sandbox none
cat examples/hello/out/hello.txt
./target/debug/loom --manifest examples/hello/keel.json --dir /tmp/loom-quickstart proof build
```

### Install a release

Prebuilt Linux x86_64, Linux arm64 and macOS arm64 archives are attached to each [release](https://github.com/Egoushka/loom/releases). Its `install.sh` downloads the archive for your platform and verifies its checksum:

```sh
curl -fsSL https://github.com/Egoushka/loom/releases/latest/download/install.sh -o /tmp/loom-install.sh
sh /tmp/loom-install.sh
```

## What it does

Loom is a console-first work OS shell over the Weft kernel. It turns Keel `keel/v1` manifests into reproducible actions: content trees and cache keys, capability-gated Weft jobs, content-addressed outputs, and signed proof records. It also runs a `solve` ladder that tries compiled actions, the library, local reflex/model adapters, and a teacher in order, verifying every candidate and emitting a signed solve proof plus a Keel `trace/v1` record.

Loom is not a desktop GUI. It is the runtime layer that proves the contract between a manifest, the kernel, and a verdict, plus a minimal work-only appliance artifact around it. A local daemon exposes the same operations to remote CLI and console clients over a Unix socket.

- **Keel** declares actions, inputs, outputs, purity, capability requests, and proof requirements in `keel.json`.
- **Weft** provides the signed event log, CAS, capability grants with budget leases, sandbox planning, and the process-group job executor.
- **Loom** computes content trees and action keys, maps action capability aliases to Weft requests, plans and runs dependency graphs where each node has its own cache entry and signed proof, and signs pass/fail proofs.

Loom manifests carry no secret values. Action environment bindings name public literals or logical host secrets, and proofs and cache entries stay environment-agnostic; paths come from the working checkout and the state directory.

## What it does not do

- It does not boot the appliance under QEMU or hardware: this repository is tested structurally on a host without QEMU or a kernel image.
- It does not supervise appliance services beyond the boot action.
- It does not provide network policy beyond Weft capability kinds, seccomp filters, cgroup accounting, or per-user authorization beyond one shared daemon token.
- It does not replace Weft's kernel policy store: revoke or inspect grants through Weft.
- On a host without `bwrap`, usable user namespaces, or Landlock, `sandbox=auto` records the direct-execution fallback in the run report.

## Build and CLI

Rust stable; the crate fetches the Weft release tag pinned in `Cargo.toml`:

```bash
cargo build --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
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

Interactive console commands mirror the CLI: `plan`, `requires`, `grant`, `run`, `proof`, `verify`, `status`, `help`, `quit`. Piped input suppresses prompts.

Run the daemon and point another client at it:

```bash
$LOOM --manifest examples/hello/keel.json --dir /tmp/loom-hello-state \
  serve --socket /tmp/loom-hello.sock &
$LOOM --socket /tmp/loom-hello.sock status
$LOOM --socket /tmp/loom-hello.sock run build --grant
$LOOM --socket /tmp/loom-hello.sock console
```

`loom [--dir DIR] [--manifest FILE] [--workspace DIR] [--socket PATH] <command> [options]`. Global options must precede the command. Defaults:

- workspace: the manifest directory (or the working directory when `--manifest` is omitted)
- manifest: `keel.json` in the workspace
- state: `$XDG_STATE_HOME/loom/workspace-<hash>` or `~/.local/state/loom/workspace-<hash>`; `<hash>` derives from the canonical workspace path, so each checkout gets its own event log and grants. If no state directory can be resolved, Loom falls back to `<workspace>/.loom`. Pass `--dir` outside the inputs to keep state out of the checkout.

| Command | Purpose |
| --- | --- |
| `init [--json]` | Create/open state and print identity, head, manifest |
| `status [--json]` | Kernel head, event/job counts, grants, leases, proof count |
| `plan ACTION [--json]` | Input tree digest, action key, key fields, dependencies, requirements |
| `graph ACTION [--json]` | Dependency-ordered action nodes, per-node keys, and aggregate graph digest |
| `requires ACTION [--json]` | List capability aliases and mapped Weft requests |
| `grant ACTION [--json]` | Provision missing grants for an action |
| `run ACTION [--json]` | Run one action job; options below |
| `proof ACTION [--json]` | Verify the latest signed proof for current inputs |
| `verify RECORD [--json]` | Verify a signed proof record in CAS |
| `serve --socket PATH` | Listen as a daemon for remote clients |
| `console` | Line console over the same commands |

The global `--socket PATH` option connects any other command (including `console`) to a running `loom serve` daemon. On `serve`, use the command-level `--socket PATH`; global `--socket` selects a daemon to connect to. Global `--secrets-dir PATH` supplies the host secret directory for action environment bindings (default: Weft's `WEFT_SECRETS_DIR` and prefixed environment fallback). Secret values are read at execution time only and never appear in manifests, action keys, events, proofs, or summaries.

`run` options:

- `--sandbox none|auto|required` (default `auto`, matching Weft). Policy refusals are errors in `auto` and `required`; `auto` only falls back to direct execution when no sandbox backend is available.
- `--grant` provision missing grants for this action before admission
- `--no-cache` ignore cached outputs and run the command again
- `--timeout-ms N` override the action's `timeoutSeconds` for this attempt
- `--cpu-seconds N`, `--memory-bytes N`, `--file-size-bytes N`, `--open-files N`, `--processes N` override or add POSIX resource ceilings (`RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, `RLIMIT_NPROC`) for this attempt
- `--job-id ID` choose the Weft job id
- `--json` emit a machine-readable summary

`run` exits 0 when the action succeeds and 1 when it fails, is refused, or hits an infrastructure error.

## Work-only appliance

`scripts/build-appliance.sh` builds `target/appliance/initramfs.cpio.gz`: a gzip/newc initramfs containing a static no-libc Rust PID 1 at `/init`, a static `/usr/bin/workprobe`, the release Loom binary with the dynamic loader and libc it needs, `/etc/loom/keel.json`, and `/work/input.txt`. The root and archive are deterministic (mtime 0, uid/gid 0). Building needs Rust stable, `ldd`, Python 3, and bash; `LOOM_BIN=/path/to/loom` reuses an existing binary.

The init mounts `devtmpfs`, `proc`, and `sysfs`, opens `/dev/console`, runs `loom run hello --grant --sandbox auto --json`, verifies the result with `loom proof hello --json`, then stays alive as a reaping PID 1. Kernel command line options are `weft.halt` (power off after the action) and `weft.action=NAME` (default `hello`). Example QEMU boot:

```bash
qemu-system-x86_64 -m 256M \
  -kernel /path/to/vmlinuz \
  -initrd target/appliance/initramfs.cpio.gz \
  -append "console=ttyS0 weft.halt" \
  -nographic -no-reboot
```

Boot requirements are an x86_64 Linux kernel with gzip initramfs, procfs, sysfs, and devtmpfs; Landlock ABI 4+ gives the action child filesystem and TCP restrictions (older ABIs restrict filesystem only). The host used to build this repository has no QEMU or kernel image, so `tests/appliance.rs` verifies the static ELF headers, archive structure, packaged manifest, gzip round-trip, and SHA-256 sidecar instead of a live boot.

## Capability model

Action `requires` entries name aliases in `capabilities`; each alias maps to a Weft request `{ kind, scope, max }`. `run` refuses with a list of missing capabilities before creating a job unless grants cover every request.

`grant ACTION` (or `run --grant`) creates a grant only when no active grant of the same kind already covers the requested scope. Existing grants are never duplicated or widened, so an exhausted budget stays exhausted. Revoke or inspect grants through Weft; Loom does not invent a second policy store.

## Cache, outputs, and proofs

- Inputs are hashed as a Keel content tree (regular files matched by `inputs` globs, VCS metadata excluded, symlinks refused).
- The action key covers repository id, action name, command, cwd, declared environment bindings (public values and logical secret names), sorted outputs, sorted toolchain, and input tree. It matches Keel's reference implementation byte for byte. Rotating a secret value keeps the key; changing the binding or logical name changes it.
- A successful run with `cache: content` (or default cache for `pure`/`read`) stores every declared output file in Weft's CAS plus an output manifest that binds the output tree digest to the exact file entries.
- Cache restore is verified end to end before writing anything: signed proof from the current kernel identity, output manifest digest, declared output globs, CAS object bytes/size, and symlink/escape checks. Writes use temporary files renamed into place.
- `proof: required` and `proof: optional` produce a signed `loom/v1/proof` record for both pass and fail verdicts. `proof: none` records no verdict. Every proof is stored as a signed manifest envelope in CAS and indexed in `<state>/loom/proofs.jsonl`.
- Infrastructure and sandbox-policy failures are never recorded as proof verdicts and never populate the cache. A later failed action verdict does not hide an earlier successful cached output set.
- If a proof record or output CAS object is tampered with, Loom refuses the cache hit and reruns the action. Weft's CAS repairs a corrupt object on the next `put`.

## Daemon protocol

`loom serve --socket PATH` owns one manifest-backed workbench (state, kernel, manifest) and serializes mutating requests through a mutex. Read-only `plan`, `graph`, and `requires` load the manifest without taking the lock, and `status` replays a fresh read-only kernel view so it reports an active run immediately. Optional token auth (`--token-file`, or `LOOM_TOKEN_FILE` / `LOOM_TOKEN`; the remote CLI sends the same sources or global `--token-file`) compares token hashes in constant time and rejects unauthenticated requests with `unauthorized` before dispatch. It reuses Weft's newline-delimited JSON protocol over a Unix domain socket:

- Request: `{ "id"?: <json>, "op": "<name>", "params"?: <json> }`
- Response: `{ "id"?: <json>, "ok": true, "result": ... }` or `{ "id"?: <json>, "ok": false, "error": { "kind": "...", "message": "..." } }`

Operations are `status`, `plan`, `graph`, `requires`, `grant`, `run`, `proof`, and `verify`. Parameters mirror the CLI (`action`, `record`, and for `run`: `sandbox`, `timeoutMs`, `limits`, `cache`, `grant`, `jobId`). Responses use the same JSON shapes as `--json` commands. On startup the daemon prints one JSON line announcing `listening`, `dir`, `workspace`, `manifest`, `protocol`, `auth`, and `operations`.

The socket is created with mode `0600`; any client that can open it has the daemon's workbench authority (running manifest actions, verifying proofs, and provisioning declared grants). A stale socket left by a dead process is replaced, while a live socket is refused. The manifest is reloaded from disk per operation, so edits to `keel.json` take effect without restarting the daemon. Local `plan` and `requires` still read only the manifest and do not create state, whether direct or remote.

## State layout

```
<dir>/identity.key                 Weft Ed25519 PKCS#8 identity (0600)
<dir>/events.jsonl                 signed event log (jobs, grants, budgets)
<dir>/cas/objects/ab/<sha256>      CAS objects (proofs, outputs, manifests)
<dir>/loom/proofs.jsonl            append-only proof index
```

## Current scope and non-goals

Implemented: local manifest planning, dependency graph planning and execution, capability provisioning and refusal, execution through Weft, declared environment and host secret resolution, content caching/restore, signed proof records and verification, CLI and console, a Unix-socket daemon with local/remote clients, non-blocking read-only/status operations, optional token authentication, and a static-init gzip/newc work-only appliance archive (verified structurally on this host). Weft enforces declared filesystem and TCP capabilities through Landlock when namespaces are unavailable.

Not yet: booting the appliance under QEMU or hardware (this host has no QEMU or kernel image), appliance service supervision beyond the boot action, network policy beyond Weft capability kinds, seccomp/cgroup accounting, or per-user authorization beyond one shared daemon token. On a host without `bwrap`, usable user namespaces, or Landlock, `sandbox=auto` records the direct-execution fallback in the run report.

## Help and feedback

Questions, bug reports and ideas go to [issues](https://github.com/Egoushka/loom/issues). Paste the command you ran, the manifest if it is public, and the full output; add `--json` for the machine-readable result. There is no separate `doctor` command in Loom; run `scripts/check.sh` from a checkout (or `loom --version` for the installed binary) as a diagnostic.
