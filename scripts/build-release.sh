#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd -P)
VER=$(grep '^version' Cargo.toml | head -1 | cut -d'"' -f2)
DIR="versions/$VER"
TARGETS=${TARGETS:-"x86_64-unknown-linux-musl riscv64gc-unknown-linux-musl"}
die() { echo "error: $*" >&2; exit 1; }

[[ -f keys/release-signing.pub ]] || echo "note: keys/release-signing.pub is missing; scripts/make-github-release.sh will create the signing key, then ask you to rebuild."
python3 scripts/regen-help.py
build=(cargo build)
command -v cargo-zigbuild >/dev/null && build=(cargo zigbuild)
args=()
for t in $TARGETS; do args+=(--target "$t"); done
"${build[@]}" --release --locked "${args[@]}"
mkdir -p "$DIR"
for t in $TARGETS; do
  case "$t" in
    x86_64-*) name=foilgw-x86_64 ;;
    riscv64*) name=foilgw-riscv64 ;;
    *) die "no release name for target $t" ;;
  esac
  cp -f "${CARGO_TARGET_DIR:-target}/$t/release/foilgw" "$DIR/$name"
done
mtime=$(git log -1 --format=@%ct 2>/dev/null || echo @0)
(cd assets && tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="$mtime" -czf "$ROOT/$DIR/foilgw-web.tar.gz" -- *)
exec scripts/make-github-release.sh "$DIR"
