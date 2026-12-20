#!/usr/bin/env bash
# Validate estate manifests through Loom's planner, optionally with Keel's
# schema validator when KEEL_DIR points at a Keel checkout.
# Usage: scripts/validate-estate.sh ACTION REPO [REPO...]
set -euo pipefail
cd "$(dirname "$0")/.."
if [ "$#" -lt 2 ]; then
  echo "usage: $0 ACTION REPO [REPO...]" >&2
  exit 2
fi
action="$1"
shift
loom_bin="${LOOM_BIN:-target/debug/loom}"
if [ ! -x "$loom_bin" ]; then
  cargo build --offline --quiet --bin loom
fi
for repo in "$@"; do
  repo=$(cd "$repo" && pwd)
  manifest="$repo/keel.json"
  if [ ! -f "$manifest" ]; then
    echo "missing $manifest" >&2
    exit 1
  fi
  if [ -n "${KEEL_DIR:-}" ]; then
    PYTHONPATH="$KEEL_DIR/src" PYTHONDONTWRITEBYTECODE=1 \
      python3 -m keel validate "$manifest" --json >/dev/null
  fi
  graph=$("$loom_bin" --manifest "$manifest" --workspace "$repo" graph "$action" --json)
  digest=$(printf '%s' "$graph" | python3 -c 'import json, sys; print(json.load(sys.stdin)["digest"])')
  echo "$(basename "$repo"): $action $digest"
done
