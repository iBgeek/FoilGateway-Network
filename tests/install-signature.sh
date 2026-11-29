#!/bin/sh
# Checks install.sh's release signature step (verify_signature) without
# installing anything: good signature passes; tampered files with a
# recomputed SHA256SUMS, a missing signature, another key's signature and an
# installer with no key are all refused.
#
#   sh tests/install-signature.sh
#
# Optional: BIN=<foilgw built with FOILGW_RELEASE_PUBKEY_FILE=$BIN_PUB>
# BIN_KEY=<matching private key> also tests the no-OpenSSL fallback that
# asks an installed foilgw to check the signature.
# Needs OpenSSL 3. Uses only a temporary folder; never runs as root.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT INT TERM
fails=0
ok() { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fails=$((fails + 1)); }

# install.sh without its final `main "$@"`, so its functions can be called.
sed '$d' "$here/scripts/install.sh" > "$t/lib.sh"
grep -q '^verify_signature()' "$t/lib.sh" || { echo "install.sh has no verify_signature"; exit 1; }

key=${BIN_KEY:-$t/k.key}
[ -f "$key" ] || openssl genpkey -algorithm ed25519 -out "$key" 2>/dev/null
openssl pkey -in "$key" -pubout -out "$t/k.pub"
openssl genpkey -algorithm ed25519 -out "$t/other.key" 2>/dev/null

release() { # dir: a signed release with stand-in files
  mkdir -p "$1"
  printf 'binary\n' > "$1/foilgw-x86_64"
  printf 'web\n' > "$1/foilgw-web.tar.gz"
  (cd "$1" && sha256sum foilgw-x86_64 foilgw-web.tar.gz > SHA256SUMS)
  openssl pkeyutl -sign -inkey "${2:-$key}" -rawin -in "$1/SHA256SUMS" -out "$1/SHA256SUMS.sig"
}
# run <dir> <pubkey-or-empty> <BIN_DST> [PATH]: verify_signature in a subshell
run() {
  ( RELEASE_PUBKEY_OVERRIDE=$2; BIN_DST_OVERRIDE=$3; PATH=${4:-$PATH}
    . "$t/lib.sh"
    RELEASE_PUBKEY=$RELEASE_PUBKEY_OVERRIDE; BIN_DST=$BIN_DST_OVERRIDE
    verify_signature "$1" && verify_sums "$1" x86_64 ) > "$t/out" 2>&1
}
pub=$(cat "$t/k.pub")

release "$t/good"
if run "$t/good" "$pub" /nonexistent; then ok "good signature accepted (OpenSSL)"; else bad "good signature: $(cat "$t/out")"; fi

release "$t/tamper"
printf 'evil\n' > "$t/tamper/foilgw-x86_64"
(cd "$t/tamper" && sha256sum foilgw-x86_64 foilgw-web.tar.gz > SHA256SUMS)
if run "$t/tamper" "$pub" /nonexistent; then bad "tampered release accepted"; elif grep -q "tampered" "$t/out"; then ok "tampered binary with recomputed SHA256SUMS refused"; else bad "tampered: $(cat "$t/out")"; fi

release "$t/nosig"; rm "$t/nosig/SHA256SUMS.sig"
if run "$t/nosig" "$pub" /nonexistent; then bad "missing signature accepted"; elif grep -q "no signature" "$t/out"; then ok "missing SHA256SUMS.sig refused"; else bad "nosig: $(cat "$t/out")"; fi

release "$t/other" "$t/other.key"
if run "$t/other" "$pub" /nonexistent; then bad "other key accepted"; elif grep -q "tampered" "$t/out"; then ok "signature from another key refused"; else bad "other: $(cat "$t/out")"; fi

if run "$t/good" "" /nonexistent; then bad "installer without key accepted"; elif grep -q "no publisher key" "$t/out"; then ok "installer without a key refuses"; else bad "nokey: $(cat "$t/out")"; fi

# No OpenSSL on PATH: only the commands install.sh needs.
mkdir "$t/bin"
for c in sha256sum grep cat printf rm mkdir sed; do p=$(command -v "$c" 2>/dev/null) && ln -s "$p" "$t/bin/$c"; done
if run "$t/good" "$pub" /nonexistent "$t/bin"; then bad "no checker but accepted"; elif grep -q "needs OpenSSL 3" "$t/out"; then ok "no OpenSSL and no installed foilgw: refused with how to fix"; else bad "noopenssl: $(cat "$t/out")"; fi

if [ -n "${BIN:-}" ]; then
  if run "$t/good" "$pub" "$BIN" "$t/bin"; then ok "no OpenSSL: installed foilgw accepts a good signature"; else bad "foilgw fallback good: $(cat "$t/out")"; fi
  if run "$t/tamper" "$pub" "$BIN" "$t/bin"; then bad "foilgw fallback accepted tampering"; elif grep -q "tampered" "$t/out"; then ok "no OpenSSL: installed foilgw refuses tampering"; else bad "foilgw fallback tamper: $(cat "$t/out")"; fi
fi

[ "$fails" -eq 0 ] && echo "all passed" || { echo "$fails failed"; exit 1; }
