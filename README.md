<picture>
  <source media="(max-width: 600px)" srcset=".github/readme/welcome-phone.svg">
  <img alt="A loom weaves a cloth that reads HELLO, LOOM. First run: weave, cache miss. Second run: the finished cloth comes off the shelf, cache hit, with a signed seal that proves what made it." src=".github/readme/welcome.svg" width="100%">
</picture>

<p>
  <a href="LICENSE"><img alt="Licence: MIT" src="https://img.shields.io/badge/licence-MIT-5f5a51"></a>
</p>

Loom runs the actions a project declares: once per set of inputs, only with the rights they asked for, and with a signed proof of the result.

## Run it once, prove it, reuse it

- **Try the cheap way first and trust only a checked answer.** `loom solve` walks a ladder: a script, a lookup in past answers, a small local model, a larger one. A checker you choose tests every answer, and the first that passes wins. The wrong ones never reach you.
- **Skip builds and tests that already ran.** The key of a result is the content of its inputs, the command and its settings. Same key, and the files come back from the store, even after you delete them.
- **Show a proof in place of a rerun.** Each result is signed with what went in, what came out and which sandbox held it. A reviewer or an agent runs `loom proof` and gets a yes, or "no proof" if one input has changed.
- **Let an agent work in a repo without the keys to the machine.** An action lists the rights it needs in `keel.json`. Without a grant it does not start, and in the sandbox it can do nothing it did not list.
- **Give several tools one door.** `loom serve` keeps the project open on a Unix socket, so an editor, a script and an agent share the same cache and proofs.

## An answer that has to pass a check

[examples/factor](examples/factor) splits a number into two factors. Finding them takes a search; checking them takes one multiplication. The [request](examples/factor/request.json) has two steps, `quick` and `search`, and a checker that multiplies the answer back.

```sh
cargo build --locked --quiet
./target/debug/loom --manifest examples/factor/keel.json --dir /tmp/loom-factor solve examples/factor/request.json --grant
./target/debug/loom --manifest examples/factor/keel.json --dir /tmp/loom-factor solve examples/factor/request.json
```

The first run, shortened:

```
accepted: true (action:search)
answer: 101 x 103
cache: miss
rung: action:quick [rejected] - verifier action check failed: exit 1
rung: action:search [accepted] - verifier action check passed
```

The second run asks the same question and runs no step:

```
accepted: true (cache:cache)
answer: 101 x 103
cache: hit
```

A step can also be a model behind a local HTTP address. The request then sets the most it may spend, how many model calls it may make, and whether the text may leave the machine. [docs/design.md](docs/design.md#solve-ladder) has the full format.

## Quickstart

You need Rust stable and git. Cargo fetches the right version of [Weft](https://github.com/Egoushka/weft), the kernel under Loom.

```sh
git clone --depth 1 https://github.com/Egoushka/loom
cd loom
cargo build --locked --quiet
./target/debug/loom --manifest examples/hello/keel.json --dir /tmp/loom-quickstart run build --grant
cat examples/hello/out/hello.txt
./target/debug/loom --manifest examples/hello/keel.json --dir /tmp/loom-quickstart proof build
```

Delete `examples/hello/out` and run the build line again: it prints `cache: hit` and the file is back.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/readme/demo-dark.svg">
  <img alt="Terminal recording: plan a Keel action, run it, and verify its signed proof" src=".github/readme/demo-light.svg">
</picture>

<sub>Recorded from the CLI on <code>examples/hello/keel.json</code>.</sub>

### Install a release

Prebuilt Linux x86_64, Linux arm64 and macOS arm64 archives are attached to each [release](https://github.com/Egoushka/loom/releases). Its `install.sh` downloads the archive for your platform and verifies its checksum:

```sh
curl -fsSL https://github.com/Egoushka/loom/releases/latest/download/install.sh -o /tmp/loom-install.sh
sh /tmp/loom-install.sh
```

## What it does

Three small projects, one job each:

- [Keel](https://github.com/Egoushka/keel) is the file: `keel.json` says what each action reads, writes, needs and must prove.
- [Weft](https://github.com/Egoushka/weft) is the kernel: it holds the rights and budgets, runs the job in a sandbox and signs the log.
- Loom is the part you use: it works out the key of each action, runs whole graphs in order, stores the outputs, and signs a proof for each step.

A failed run gets a proof too, so "it failed with these inputs" is also a fact you can check. Secret values are read when the action runs and are never written to a key, a log or a proof.

## What it does not do

- It has no graphical screen. There is a command line, a line console and a socket.
- The sandbox controls files, commands and the network as a whole. It does not filter single addresses or system calls.
- On a machine with no sandbox at all, the default setting runs the action directly and says so in the result. Use `--sandbox required` to refuse instead.
- Everyone who can open the socket has the same rights; one shared token is the only login.
- `solve` inside `loom console` can hang ([issue 12](https://github.com/Egoushka/loom/issues/12)). Use `loom solve`.

## Where it is going

| | State | Source |
|---|---|---|
| A small boot image that starts, runs one Loom action and proves it | In progress: the image builds and its contents are checked, but it has not been started on a machine yet | [docs/reference.md](docs/reference.md#work-only-appliance) |
| That image keeps services running after the first action | Planned | [docs/reference.md](docs/reference.md#current-scope-and-non-goals) |
| Limits on single system calls and per-user rights on the socket | Planned | [docs/reference.md](docs/reference.md#current-scope-and-non-goals) |

## Read more

- [docs/reference.md](docs/reference.md): every command, the daemon protocol and the state files
- [docs/design.md](docs/design.md): how keys, proofs and the ladder work

## Help and feedback

Questions, bug reports and ideas go to [issues](https://github.com/Egoushka/loom/issues). Paste the command you ran, the manifest if it is public, and the full output; add `--json` for the machine-readable result. There is no separate `doctor` command in Loom; run `scripts/check.sh` from a checkout as a diagnostic.

## Licence

[MIT](LICENSE)
