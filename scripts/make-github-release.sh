#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd -P)
VER=$(grep '^version' Cargo.toml | head -1 | cut -d'"' -f2)
SRC=${1:-"versions/$VER"}
OUT="$SRC/release"
KEY=${FOILGW_SIGNING_KEY:-"$HOME/.config/foilgateway/release-signing.key"}
PUB="keys/release-signing.pub"
PASSIN=()
[[ -n "${FOILGW_SIGNING_PASSIN:-}" ]] && PASSIN=(-passin "$FOILGW_SIGNING_PASSIN")

die() { echo "error: $*" >&2; exit 1; }
need() { [[ -f "$1" ]] || die "missing $1"; }
command -v openssl >/dev/null || die "openssl is needed to sign the release"
openssl version | grep -qE '^OpenSSL [3-9]' || die "OpenSSL 3 or newer is needed for Ed25519 signing ($(openssl version))"

mkdir -p "$(dirname "$KEY")"
case "$(cd "$(dirname "$KEY")" && pwd -P)/" in
  "$ROOT"/*) die "the signing key $KEY is inside the repository; keep it outside (set FOILGW_SIGNING_KEY)" ;;
esac
if [[ ! -f "$KEY" ]]; then
  echo "No signing key at $KEY: creating a new Ed25519 key pair."
  (
    umask 077
    if [[ "${FOILGW_SIGNING_NO_PASSPHRASE:-}" == 1 ]]; then
      openssl genpkey -algorithm ed25519 -out "$KEY"
    else
      echo "Choose a passphrase for the signing key (asked again each release):"
      openssl genpkey -algorithm ed25519 -aes-256-cbc -out "$KEY"
    fi
  )
  mkdir -p keys
  openssl pkey -in "$KEY" -pubout -out "$PUB"
  cat <<MSG

New signing key: $KEY
  - Back it up somewhere offline (and remember the passphrase). If it is lost,
    every installed gateway needs a manual reinstall to trust a new key.
  - Never copy it into the repository.
Public key written to $PUB. Next:
  1. git add $PUB && git commit -m "Release signing public key"
  2. Rebuild both binaries (scripts/build-release.sh) so they carry this key.
  3. Run this script again to sign the release.
MSG
  exit 2
fi
chmod 600 "$KEY" 2>/dev/null || true
want_pub=$(openssl pkey -in "$KEY" "${PASSIN[@]}" -pubout)
if [[ ! -f "$PUB" ]]; then
  mkdir -p keys
  printf '%s\n' "$want_pub" > "$PUB"
  die "$PUB was missing and has been written from $KEY. Commit it, rebuild the binaries, then run again."
fi
[[ "$(cat "$PUB")" == "$want_pub" ]] || die "$PUB does not match the private key $KEY. Use the matching key (FOILGW_SIGNING_KEY) or, for a deliberate key change, replace $PUB, commit and rebuild."
pub_body=$(grep -v -- '-----' "$PUB" | tr -d '\n')

if git rev-parse --git-dir >/dev/null 2>&1; then
  ignored=$(git ls-files -ci --exclude-standard)
  [[ -z "$ignored" ]] || die "these tracked files match .gitignore (remove or move them first): $ignored"
fi

need "$SRC/foilgw-x86_64"
need "$SRC/foilgw-riscv64"
need "scripts/install.sh"
for b in foilgw-x86_64 foilgw-riscv64; do
  grep -qaF "$pub_body" "$SRC/$b" || die "$SRC/$b was built without the key in $PUB. Rebuild it (scripts/build-release.sh), then run again."
done
mkdir -p "$OUT"
if [[ ! -f "$SRC/foilgw-web.tar.gz" ]]; then
  echo "Making $SRC/foilgw-web.tar.gz from assets/"
  mtime=$(git log -1 --format=@%ct 2>/dev/null || echo @0)
  (cd assets && tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="$mtime" -czf "$ROOT/$SRC/foilgw-web.tar.gz" -- *)
fi
MANUAL=""
for cand in "$SRC/FoilGateway-Manual.html" "assets/manual.html" "dist/FoilGateway-Manual.html" "assets/FoilGateway-Manual.html"; do
  if [[ -f "$cand" ]]; then MANUAL=$cand; break; fi
done
[[ -n "$MANUAL" ]] || die "missing the manual (run scripts/regen-help.py to write assets/manual.html)"
cp -f "$SRC/foilgw-x86_64" "$SRC/foilgw-riscv64" "$SRC/foilgw-web.tar.gz" "$OUT/"
cp -f "$MANUAL" "$OUT/FoilGateway-Manual.html"
awk -v pubfile="$PUB" '
  /^# BEGIN RELEASE PUBLIC KEY$/ { print; printf "RELEASE_PUBKEY='\''"; while ((getline l < pubfile) > 0) { printf "%s%s", sep, l; sep = "\n" } print "'\''"; skip = 1; next }
  /^# END RELEASE PUBLIC KEY$/ { skip = 0 }
  /^RELEASE_PUBKEY='\'''\''$/ { printf "RELEASE_PUBKEY='\''"; while ((getline l < pubfile) > 0) { printf "%s%s", sep, l; sep = "\n" } print "'\''"; next }
  !skip { print }
' scripts/install.sh > "$OUT/install.sh"
grep -qF "$pub_body" "$OUT/install.sh" || die "could not put the public key into install.sh"
sh -n "$OUT/install.sh" || die "the release install.sh does not parse"
chmod 755 "$OUT/install.sh"
(
  cd "$OUT"
  rm -f SHA256SUMS SHA256SUMS.sig
  sha256sum foilgw-x86_64 foilgw-riscv64 foilgw-web.tar.gz install.sh FoilGateway-Manual.html > SHA256SUMS
)
echo "Signing SHA256SUMS with $KEY"
openssl pkeyutl -sign -inkey "$KEY" "${PASSIN[@]}" -rawin -in "$OUT/SHA256SUMS" -out "$OUT/SHA256SUMS.sig"
openssl pkeyutl -verify -pubin -inkey "$PUB" -rawin -in "$OUT/SHA256SUMS" -sigfile "$OUT/SHA256SUMS.sig" >/dev/null \
  || die "the new signature does not verify"
if [[ "$(uname -m)" == x86_64 ]]; then
  "$OUT/foilgw-x86_64" verify-release "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.sig" >/dev/null \
    || die "foilgw-x86_64 does not accept this signature; rebuild it with $PUB"
fi
echo "Release assets in $OUT:"
ls -la "$OUT"
echo "---- SHA256SUMS ----"
cat "$OUT/SHA256SUMS"
echo "Upload every file in $OUT to the GitHub release, including SHA256SUMS.sig."
