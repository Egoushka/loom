#!/usr/bin/env bash
# Clean-install check: installs the latest published release as a stranger would (fresh HOME, empty working directory,
# bare PATH, nothing from this checkout), runs the example from the release tag, and verifies its signed proof.
# No published release is a failure, not a skip. No token and no GitHub API call: a stranger has neither.
set -euo pipefail

repo=Egoushka/loom
binary=loom

fail() { echo "OUTSIDER-FAIL: $*" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export HOME="$work/home"
mkdir -p "$HOME" "$work/cwd" "$work/app/src"
cd "$work/cwd"
export PATH=/usr/local/bin:/usr/bin:/bin
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_STATE_HOME

command -v curl >/dev/null || fail "curl is required on the machine"

echo "== latest release of $repo"
final=$(curl -sSL -o /dev/null -w '%{http_code} %{url_effective}' "https://github.com/$repo/releases/latest") \
  || fail "could not reach github.com"
code=${final%% *}
url=${final#* }
case "$url" in
  */releases/tag/*) tag=${url##*/releases/tag/} ;;
  *) fail "$repo has no published release yet; there is nothing to install (HTTP $code, $url)" ;;
esac
[ -n "$tag" ] || fail "the latest release has no tag"
echo "latest: $tag"

echo "== install"
curl -fsSL "https://github.com/$repo/releases/download/$tag/install.sh" -o "$work/install.sh" \
  || fail "release $tag has no install.sh asset"
INSTALL_DIR="$HOME/.local/bin" VERSION="$tag" sh "$work/install.sh"
bin="$HOME/.local/bin/$binary"
[ -x "$bin" ] || fail "$binary is not installed at $bin"

echo "== fetch the example from $tag"
curl -fsSL "https://raw.githubusercontent.com/$repo/$tag/examples/hello/keel.json" \
  -o "$work/app/keel.json" || fail "could not download examples/hello/keel.json from $tag"
curl -fsSL "https://raw.githubusercontent.com/$repo/$tag/examples/hello/src/hello.txt" \
  -o "$work/app/src/hello.txt" || fail "could not download examples/hello/src/hello.txt from $tag"

echo "== run the example and verify its signed proof"
cd "$work/app"
"$bin" --manifest keel.json --dir "$work/state" run build --grant --sandbox none >/dev/null \
  || fail "loom run build failed"
grep -qx 'HELLO, LOOM' out/hello.txt || fail "the example did not write its greeting"
"$bin" --manifest keel.json --dir "$work/state" proof build | grep -q '^ok: true$' \
  || fail "loom proof build did not report ok"

echo "OUTSIDER-OK: $repo $tag installs, runs the example and verifies its proof"
