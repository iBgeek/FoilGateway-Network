SANDBOX_CONF=/etc/systemd/system/foilgw.service.d/10-foilgw-sandbox.conf
sandbox_write() {
  mkdir -p /etc/systemd/system
  gw env -u FOILGW_NO_SANDBOX $BIN sandbox >/dev/null 2>&1
  [ -s $SANDBOX_CONF ] || { echo "SANDBOX: $BIN sandbox wrote no drop-in"; return 1; }
  SB_RW=$(sed -n 's/^ReadWritePaths=//p' $SANDBOX_CONF)
  SB_RD=$(sed -n 's/^RuntimeDirectory=//p' $SANDBOX_CONF)
  echo "  sandbox: ReadWritePaths=$SB_RW RuntimeDirectory=${SB_RD:-<none>}"
}
serve_sandboxed() {
  [ -n "$SB_RD" ] && gw mkdir -p "/run/$SB_RD"
  gw unshare --mount --propagation private env SB_RW="$SB_RW" SB_RD="$SB_RD" BIN="$BIN" sh -c '
    rw=""; for p in $SB_RW; do p=${p#-}; [ -e "$p" ] && rw="$rw $p"; done
    [ -n "$SB_RD" ] && rw="$rw /run/$SB_RD"
    mps=$(awk '"'"'$3!~/^(proc|sysfs|devtmpfs|devpts|cgroup2?|mqueue|debugfs|tracefs|securityfs|bpf|hugetlbfs|pstore|configfs|fusectl|binfmt_misc)$/ && $2!~/^\/(dev|proc|sys)(\/|$)/ {print $2}'"'"' /proc/self/mounts | sort -u)
    under() { for p in $rw; do case "$1/" in "$p"/*) return 0;; esac; done; return 1; }
    for m in $mps; do under "$m" && continue; mount -o remount,bind,ro "$m" 2>/dev/null; done
    for p in $rw; do echo "$mps" | grep -qx "$p" && continue; mount --rbind "$p" "$p" && mount -o remount,bind,rw "$p"; done
    echo "sandbox: $(awk '"'"'$4~/^ro/'"'"' /proc/self/mounts | wc -l) read-only mounts, rw:$rw"
    exec $BIN serve' </dev/null >> $ST/serve.log 2>&1 &
}
