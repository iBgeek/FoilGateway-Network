#!/bin/bash
set -eu
IN=${DEPLOY_IN:-/root/foilgw-routerbuild}
B=${ROLLBACK_BACKUP:-/root/foilgw-prev-backup}
ROOT=${DEPLOY_ROOT:-/}
KIT=${DEPLOY_KIT_DIR:-/root}
WAIT=${DEPLOY_WAIT:-15}
BIN=${FOILGW_BIN_PATH:-/usr/local/bin/foilgw}
WEB=${FOILGW_WEB_PATH:-/usr/share/foilgateway/web}
cd "$IN"
sha256sum -c SHA256SUMS
rm -rf "$B.new"; mkdir -p "$B.new/stage"
cp -a "$BIN" "$B.new/foilgw"
sha256sum "$BIN" | cut -d' ' -f1 > "$B.new/foilgw.sha256"
set --
for p in etc/foilgateway var/lib/foilgateway usr/share/foilgateway/web etc/systemd/system/foilgw.service etc/systemd/system/foilgw.service.d etc/systemd/network; do [ -e "${ROOT%/}/$p" ] && set -- "$@" "$p"; done
tar -C "$ROOT" --exclude='*.db' --exclude='*.db-wal' --exclude='*.db-shm' --exclude='*.db-journal' -cf - "$@" | tar -C "$B.new/stage" -xf -
for p in "$@"; do
  [ -d "${ROOT%/}/$p" ] || continue
  (cd "$ROOT" && find "$p" -type f -name '*.db') | while IFS= read -r f; do
    mkdir -p "$B.new/stage/$(dirname "$f")"
    python3 -c 'import sqlite3,sys; s=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True,timeout=30); d=sqlite3.connect(sys.argv[2]); s.backup(d); d.close(); s.close()' "${ROOT%/}/$f" "$B.new/stage/$f" \
      || cp -a "${ROOT%/}/$f" "$B.new/stage/$f"
  done
done
tar -C "$B.new/stage" -czf "$B.new/state.tgz" "$@"
rm -rf "$B.new/stage"
printf '%s\n' "$@" > "$B.new/paths.txt"
tar tzf "$B.new/state.tgz" > /dev/null
nft list tables > "$B.new/nft-tables.txt" 2>/dev/null || true
if [ -d "$B" ]; then old=$(cut -c1-12 "$B/foilgw.sha256" 2>/dev/null || echo old); mv "$B" "$B-$old-$(date +%Y%m%d%H%M)"; fi
mv "$B.new" "$B"
echo "Backup made in $B ($(cat "$B/foilgw.sha256")) with the service running"
install -m 0755 rollback-to-prev.sh "$KIT/rollback-to-prev.sh"
install -m 0755 foilgw-netwatch.sh "$KIT/foilgw-netwatch.sh"
install -m 0755 foilgw-riscv64 "$BIN.new"
rm -rf "$WEB.new"; mkdir -p "$WEB.new"
tar -C "$WEB.new" -xzf foilgw-web.tar.gz
"$BIN.new" sandbox || true
systemctl daemon-reload
mv -f "$BIN.new" "$BIN"
rm -rf "$WEB.old"; mv "$WEB" "$WEB.old" 2>/dev/null || true; mv "$WEB.new" "$WEB"; rm -rf "$WEB.old"
echo "restart $(date +%s.%N)"
systemctl restart foilgw
echo "restarted $(date +%s.%N)"
rm -f "$KIT/foilgw-netwatch.kept" "$KIT/foilgw-netwatch.rolledback"
setsid "$KIT/foilgw-netwatch.sh" > "$KIT/foilgw-netwatch.log" 2>&1 < /dev/null &
echo "watcher started"
sleep "$WAIT"
systemctl is-active foilgw
sha256sum "$BIN"
