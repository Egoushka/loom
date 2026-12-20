#!/usr/bin/env bash
# Clean-install check: acts as a stranger on a bare machine (fresh HOME, an empty working directory, a bare PATH, nothing
# from this checkout). loom is a library with no release, so a stranger gets the default branch archives of loom and its
# sibling weft. It checks the README and licence, builds the crate, runs the included example, and verifies its
# signed proof. Exit 0 only when every step worked.
set -euo pipefail

repo=Egoushka/loom
sibling=Egoushka/weft

fail() { echo "OUTSIDER-FAIL: $*" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

export HOME="$work/home"
mkdir -p "$HOME" "$work/cwd"
cd "$work/cwd"
export PATH=/usr/local/bin:/usr/bin:/bin
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_STATE_HOME

command -v curl >/dev/null || fail "curl is required on the machine"
command -v tar >/dev/null || fail "tar is required on the machine"
if ! command -v cargo >/dev/null; then
  [ -x /usr/local/cargo/bin/cargo ] || fail "cargo is required on the machine"
  export PATH=/usr/local/cargo/bin:$PATH
  if [ -d /usr/local/rustup ]; then export RUSTUP_HOME=/usr/local/rustup; fi
fi
export CARGO_TARGET_DIR="$work/target"

echo "== fetch the default branches of $sibling and $repo"
mkdir -p "$HOME/weft" "$HOME/loom"
curl -fsSL "https://github.com/$sibling/archive/HEAD.tar.gz" -o "$HOME/weft.tar.gz" \
  || fail "cannot download the default branch archive of $sibling"
tar -xzf "$HOME/weft.tar.gz" -C "$HOME/weft" --strip-components=1
curl -fsSL "https://github.com/$repo/archive/HEAD.tar.gz" -o "$HOME/loom.tar.gz" \
  || fail "cannot download the default branch archive of $repo"
tar -xzf "$HOME/loom.tar.gz" -C "$HOME/loom" --strip-components=1
cd "$HOME/loom"

echo "== README and licence"
[ -s README.md ] || fail "README.md is missing or empty"
[ -f LICENSE ] || fail "LICENSE is missing"
[ -f examples/hello/keel.json ] || fail "examples/hello/keel.json is missing"

echo "== build"
cargo build --locked --quiet

echo "== run the example and verify its signed proof"
"$CARGO_TARGET_DIR/debug/loom" --manifest examples/hello/keel.json --dir "$work/state" \
  run build --grant --sandbox none >/dev/null
grep -qx 'HELLO, LOOM' examples/hello/out/hello.txt || fail "the example did not write its greeting"
"$CARGO_TARGET_DIR/debug/loom" --manifest examples/hello/keel.json --dir "$work/state" proof build \
  | grep -q '^ok: true$' || fail "loom proof build did not report ok"

echo "OUTSIDER-OK: $repo builds and proves its example from the default branch"
