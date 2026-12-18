#!/bin/bash
WINDOW=${NETWATCH_WINDOW:-900}; EVERY=${NETWATCH_EVERY:-20}; FAILS=${NETWATCH_FAILS:-3}; GRACE=${NETWATCH_GRACE:-30}
PROBES=${NETWATCH_PROBES:-"1.1.1.1:443 8.8.8.8:443 9.9.9.9:443 208.67.222.222:443"}
PORT=${NETWATCH_PORT:-}
ROLLBACK=${NETWATCH_ROLLBACK:-/root/rollback-to-prev.sh}
STAMP=${NETWATCH_STAMP:-/root/foilgw-netwatch}
CONF=${NETWATCH_CONF:-/etc/foilgateway/gateway.conf}
UNDO=${NETWATCH_UNDO:-/var/lib/foilgateway/pending-undo.json}
say() { echo "$(date '+%F %T') $*"; }
net_ok() { for p in $PROBES; do timeout 3 bash -c "</dev/tcp/${p%:*}/${p#*:}" 2>/dev/null && return 0; done; return 1; }
port() {
  [ -n "$PORT" ] && { echo "$PORT"; return; }
  local c; c=$(grep -h '^admin_port=' "$CONF" 2>/dev/null | tail -1 | cut -d= -f2); echo "${c:-8443}"
}
code() { curl -sk -o /dev/null -m 5 -w '%{http_code}' "https://127.0.0.1:$(port)$1" 2>/dev/null; }
page_ok() {
  if command -v curl >/dev/null; then
    [ "$(code /login)" = 200 ] && [ "$(code /api/me)" = 401 ] && [ "$(code /api/update-pending)" = 200 ]
  else
    timeout 3 bash -c "</dev/tcp/127.0.0.1/$(port)" 2>/dev/null
  fi
}
mode() { grep -h '^mode' "$CONF" 2>/dev/null | tail -1; }
net_changed() { [ -e "$UNDO" ] || [ "$(mode)" != "$mode0" ]; }
svc_ok() { if command -v systemctl >/dev/null && [ -z "${NETWATCH_NO_SYSTEMD:-}" ]; then systemctl is-active -q foilgw; else pgrep -x foilgw >/dev/null; fi; }
say "watching for ${WINDOW}s (every ${EVERY}s, ${FAILS} misses in a row roll back)"
sleep "$GRACE"
mode0=$(mode)
start=$(date +%s); miss=0
while [ $(( $(date +%s) - start )) -lt "$WINDOW" ]; do
  if net_changed; then
    say "a network change was made on the gateway; new build kept, the change's own countdown takes over"
    touch "$STAMP.kept"; exit 0
  fi
  why=""
  net_ok || why="$why internet"
  svc_ok || why="$why service"
  page_ok || why="$why sign-in-page"
  if [ -z "$why" ]; then
    [ "$miss" -gt 0 ] && say "all good again"
    miss=0
  else
    miss=$((miss + 1)); say "miss $miss of $FAILS:$why"
    if [ "$miss" -ge "$FAILS" ]; then
      say "rolling back to the previous build"
      if bash -c "$ROLLBACK"; then say "rolled back"; touch "$STAMP.rolledback"; else say "ROLLBACK FAILED"; fi
      exit 0
    fi
  fi
  sleep "$EVERY"
done
say "new build kept: everything worked for ${WINDOW}s"
touch "$STAMP.kept"
