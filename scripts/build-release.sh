#!/usr/bin/env bash
# Build everything a GitHub release needs, from a clean clone, then sign it.
#
#   scripts/build-release.sh
#
# 1. scripts/regen-help.py writes the help bundle and assets/manual.html.
# 2. Static musl binaries for x86_64 and riscv64 (cargo zigbuild; needs zig,
#    cargo-zigbuild and `rustup target add x86_64-unknown-linux-musl
#    riscv64gc-unknown-linux-musl`), copied to versions/<ver>/.
# 3. foilgw-web.tar.gz from assets/.
# 4. scripts/make-github-release.sh writes versions/<ver>/release/ and signs
#    SHA256SUMS (see that script for the signing key).
# TARGETS overrides the target list (space separated) for a local test.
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
