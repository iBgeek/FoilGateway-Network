#!/bin/bash
set -eu
B=${ROLLBACK_BACKUP:-/root/foilgw-prev-backup}
BIN=${FOILGW_BIN_PATH:-/usr/local/bin/foilgw}
ROOT=${ROLLBACK_ROOT:-/}
[ -f "$B/foilgw" ] && [ -f "$B/state.tgz" ] || { echo "No backup in $B"; exit 1; }
[ "$(sha256sum "$B/foilgw" | cut -d' ' -f1)" = "$(cat "$B/foilgw.sha256")" ] || { echo "Backup binary is damaged"; exit 1; }
systemctl stop foilgw 2>/dev/null || pkill -x foilgw || true
for t in $(nft list tables 2>/dev/null | awk '{print $2" "$3}' | tr ' ' ':'); do
  grep -qx "table ${t/:/ }" "$B/nft-tables.txt" 2>/dev/null || nft delete table ${t/:/ } 2>/dev/null || true
done
install -m 0755 "$B/foilgw" "$BIN.new" && mv -f "$BIN.new" "$BIN"
KEEP=$(mktemp)
(cd "$ROOT" && find etc/foilgateway var/lib/foilgateway -type f -newer "$B/foilgw.sha256" 2>/dev/null) > "$KEEP.list" || true
[ -s "$KEEP.list" ] && tar -C "$ROOT" -czf "$KEEP" -T "$KEEP.list"
while read -r p; do [ -n "$p" ] && rm -rf "${ROOT%/}/$p"; done < "$B/paths.txt"
tar -C "$ROOT" -xzf "$B/state.tgz"
[ -s "$KEEP.list" ] && tar -C "$ROOT" -xzf "$KEEP"
rm -f "$KEEP" "$KEEP.list"
systemctl daemon-reload 2>/dev/null || true
grep -qx etc/systemd/network "$B/paths.txt" && { systemctl restart systemd-networkd 2>/dev/null || true; }
systemctl start foilgw 2>/dev/null || true
sleep 10
systemctl is-active foilgw 2>/dev/null || true
sha256sum "$BIN"
