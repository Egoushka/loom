#!/usr/bin/env bash
# Build the Loom work-only appliance: a static Rust PID 1, a static work probe,
# the release Loom binary with its runtime libraries, and a gzip/newc initramfs.
# Usage: scripts/build-appliance.sh [OUT_DIR]
# Set LOOM_BIN to reuse an existing Loom binary instead of building release.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

out="${1:-target/appliance}"
case "$out" in
  /*) ;;
  *) out="$PWD/$out" ;;
esac

if [ -n "${LOOM_BIN:-}" ]; then
  loom="$LOOM_BIN"
else
  cargo build --offline --release --bin loom
  loom="$PWD/target/release/loom"
fi
if [ ! -x "$loom" ]; then
  echo "build-appliance: Loom binary is not executable: $loom" >&2
  exit 1
fi
rustc_bin="${RUSTC:-rustc}"

rm -rf "$out"
root="$out/root"
mkdir -p \
  "$root/dev" \
  "$root/etc/loom" \
  "$root/proc" \
  "$root/run" \
  "$root/sys" \
  "$root/tmp" \
  "$root/usr/bin" \
  "$root/var/lib/loom" \
  "$root/work"

compile_static() {
  local source="$1" dest="$2"
  "$rustc_bin" --edition=2021 \
    -C opt-level=2 \
    -C panic=abort \
    -C relocation-model=static \
    -C strip=symbols \
    -A linker_messages \
    -A suspicious_runtime_symbol_definitions \
    -C link-arg=-static \
    -C link-arg=-nostdlib \
    "$source" -o "$dest"
  chmod 0755 "$dest"
}

compile_static appliance/init.rs "$root/init"
compile_static appliance/workprobe.rs "$root/usr/bin/workprobe"
cp -L "$loom" "$root/usr/bin/loom"
chmod 0755 "$root/usr/bin/loom"

# Package the dynamic loader and libraries Loom needs on the initramfs root.
while read -r lib; do
  if [ -f "$lib" ]; then
    mkdir -p "$root$(dirname "$lib")"
    cp -L "$lib" "$root$lib"
    chmod 0755 "$root$lib"
  fi
done < <(
  ldd "$loom" | awk '
    $2 == "=>" && $3 ~ /^\// { print $3; next }
    $1 ~ /^\// && $2 ~ /^\(0x/ { print $1 }
  ' | sort -u
)

cp appliance/keel.json "$root/etc/loom/keel.json"
cp appliance/input.txt "$root/work/input.txt"
chmod 0644 "$root/etc/loom/keel.json" "$root/work/input.txt"

python3 - "$root" "$out/initramfs.cpio" "$out/initramfs.cpio.gz" <<'PY'
import gzip
import hashlib
import os
import stat
import sys

root, raw_path, gz_path = sys.argv[1:4]
entries = []

for dirpath, dirnames, filenames in os.walk(root):
    dirnames.sort()
    filenames.sort()
    rel_dir = os.path.relpath(dirpath, root)
    if rel_dir != ".":
        entries.append((rel_dir, True))
    for name in filenames:
        rel = name if rel_dir == "." else os.path.join(rel_dir, name)
        entries.append((rel, False))

entries.sort(key=lambda item: (item[0].count("/"), item[0]))
archive = bytearray()
inode = 1


def append_entry(name, mode, data=b"", nlink=1):
    global inode
    encoded = name.encode("utf-8") + b"\0"
    header = (
        "070701"
        f"{inode:08x}{mode:08x}{0:08x}{0:08x}{nlink:08x}{0:08x}"
        f"{len(data):08x}{0:08x}{0:08x}{0:08x}{0:08x}"
        f"{len(encoded):08x}{0:08x}"
    ).encode("ascii")
    if len(header) != 110:
        raise SystemExit("bad newc header length")
    inode += 1
    archive.extend(header)
    archive.extend(encoded)
    archive.extend(b"\0" * ((-len(archive)) % 4))
    archive.extend(data)
    archive.extend(b"\0" * ((-len(archive)) % 4))


for rel, is_dir in entries:
    path = os.path.join(root, rel)
    info = os.lstat(path)
    if is_dir or stat.S_ISDIR(info.st_mode):
        append_entry(rel, stat.S_IFDIR | 0o755, nlink=2)
    else:
        if not stat.S_ISREG(info.st_mode):
            raise SystemExit(f"unsupported appliance file type: {rel}")
        with open(path, "rb") as handle:
            data = handle.read()
        append_entry(rel, stat.S_IFREG | (info.st_mode & 0o777), data)

# newc trailer
trailer = b"TRAILER!!!\0"
header = (
    "070701"
    f"{0:08x}{0:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
    f"{0:08x}{0:08x}{0:08x}{0:08x}{0:08x}"
    f"{len(trailer):08x}{0:08x}"
).encode("ascii")
archive.extend(header)
archive.extend(trailer)
archive.extend(b"\0" * ((-len(archive)) % 4))

raw = bytes(archive)
compressed = gzip.compress(raw, compresslevel=9, mtime=0)
with open(raw_path, "wb") as handle:
    handle.write(raw)
with open(gz_path, "wb") as handle:
    handle.write(compressed)
digest = hashlib.sha256(compressed).hexdigest()
with open(gz_path + ".sha256", "w", encoding="ascii") as handle:
    handle.write(f"{digest}  initramfs.cpio.gz\n")
print(f"appliance: {len(entries)} entries, {len(raw)} cpio bytes, {len(compressed)} gz bytes")
print(f"initramfs: {gz_path}")
print(f"sha256: {digest}")
PY
