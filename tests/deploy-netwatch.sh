#!/bin/bash
set -u
L=${L:-/workspace/pm6-updlab}; K=${K:-/workspace/pm6-deploy}
pass=0; fail=0
ok() { if [ "$2" = "$3" ]; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1 (got '$2', want '$3')"; fail=$((fail+1)); fi; }
W=$(mktemp -d /tmp/deplab.XXXX)
ip link set lo up
ip link add eth0 type dummy; ip link add eth1 type dummy; ip link set eth0 up; ip link set eth1 up
ip netns add inet; ip link add vin type veth peer name vout; ip link set vout netns inet
ip addr add 10.77.0.2/24 dev vin; ip link set vin up
ip netns exec inet ip addr add 10.77.0.1/24 dev vout; ip netns exec inet ip link set vout up
ip netns exec inet python3 -c "
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0',443)); s.listen(50)
while True:
    c,_=s.accept(); c.close()" &
sleep 1
HASH=$("$L/venv/bin/python" -c "from argon2 import PasswordHasher as P;print(P(time_cost=2,memory_cost=19456,parallelism=1).hash('lab-pass-1'))")
U=https://127.0.0.1:18843
login() { curl -sk -c $C/jar -H 'X-FG: 1' -H 'Content-Type: application/json' -d '{"user":"tester","password":"lab-pass-1"}' -o /dev/null -w '%{http_code}' $U/api/login; }
waitup() { for i in $(seq 1 60); do [ "$(curl -sk -o /dev/null -w '%{http_code}' $U/login)" = 200 ] && return 0; sleep 1; done; return 1; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
fresh() {
  C=$W/$1; mkdir -p $C/state $C/lib $C/bin $C/web
  cp "$L/t130/release/foilgw" $C/bin/foilgw; cp -r "$L/src130/assets/." $C/web/
  printf 'lan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2\nadmin_port=18843\n' > $C/state/gateway.conf
  echo '{"mode":"normal"}' > $C/state/policy.json
  echo "[{\"name\":\"tester\",\"hash\":\"$HASH\",\"role\":\"admin\",\"web\":true}]" > $C/state/users.json
  export FOILGW_STATE=$C/state FOILGW_CONF=$C/state/gateway.conf FOILGW_LIB=$C/lib FOILGW_BIN=$C/bin/foilgw FOILGW_WEB=$C/web
  export FOILGW_ALLOW_NO_SYSTEMD=1 FOILGW_SUPERVISED=1
  touch $C/run
  ( while [ -f $C/run ]; do "$FOILGW_BIN" serve >> $C/serve.log 2>&1; sleep 1; done ) &
  SUP=$!
  OLD=$(sha $C/bin/foilgw)
}
stopc() { rm -f $C/run; pkill -x foilgw; wait $SUP 2>/dev/null; }
deploy() {
  B=$C/backup; mkdir -p $B
  cp -a $C/bin/foilgw $B/foilgw; sha $C/bin/foilgw > $B/foilgw.sha256
  pkill -x foilgw
  rel=${C#/}; printf '%s\n' "$rel/state" "$rel/web" > $B/paths.txt
  tar -C / -czf $B/state.tgz "$rel/state" "$rel/web"
  nft list tables > $B/nft-tables.txt 2>/dev/null || true
  install -m 0755 "$1" $C/bin/foilgw.new; mv -f $C/bin/foilgw.new $C/bin/foilgw
  rm -rf $C/web; mkdir -p $C/web; cp -r "$L/srcnew/assets/." $C/web/
  sleep 2
  NETWATCH_NO_SYSTEMD=1 NETWATCH_PORT=18843 NETWATCH_WINDOW=${WIN:-45} NETWATCH_EVERY=5 NETWATCH_GRACE=3 \
    NETWATCH_PROBES=10.77.0.1:443 NETWATCH_STAMP=$C/watch NETWATCH_CONF=$C/state/gateway.conf NETWATCH_UNDO=$C/state/pending-undo.json NETWATCH_ROLLBACK="env ROLLBACK_BACKUP=$B FOILGW_BIN_PATH=$C/bin/foilgw $K/rollback-to-prev.sh" \
    setsid "$K/foilgw-netwatch.sh" > $C/watch.log 2>&1 < /dev/null &
  WPID=$!
}
NEW=$(sha "$L/tnew/release/foilgw")

echo "--- case A: internet stays up"
fresh a; waitup
ok "A: previous build signs in" "$(login)" 200
deploy "$L/tnew/release/foilgw"; waitup
ok "A: new build running" "$(sha $C/bin/foilgw)" "$NEW"
ok "A: sign-in on the new build (same account)" "$(login)" 200
wait $WPID; echo "  watch log:"; sed "s/^/    /" $C/watch.log
ok "A: watcher kept the new build" "$([ -f $C/watch.kept ] && echo yes)" yes
ok "A: no rollback" "$([ -f $C/watch.rolledback ] && echo yes || echo no)" no
ok "A: still the new build" "$(sha $C/bin/foilgw)" "$NEW"
ok "A: sign-in after the window" "$(login)" 200
stopc

echo "--- case B: internet cut after the install"
fresh b; waitup
echo '{"mode":"normal","lab_marker":1}' > $C/state/policy.json.mark
deploy "$L/tnew/release/foilgw"; waitup
ok "B: new build running" "$(sha $C/bin/foilgw)" "$NEW"
echo "made by the new build" > $C/state/storage.json
ip link set vin down
wait $WPID; echo "  watch log:"; sed "s/^/    /" $C/watch.log
ok "B: watcher rolled back" "$([ -f $C/watch.rolledback ] && echo yes)" yes
ok "B: watch log names the internet" "$(grep -c 'internet' $C/watch.log | awk '{print ($1>=3)?"yes":"no"}')" yes
ok "B: previous build is back" "$(sha $C/bin/foilgw)" "$OLD"
waitup
ok "B: sign-in on the previous build" "$(login)" 200
ok "B: previous settings are back (files the new build made are gone)" "$([ -f $C/state/storage.json ] && echo no || echo yes)" yes
ok "B: account kept" "$(grep -c tester $C/state/users.json)" 1
ip link set vin up
stopc

echo "--- case C: the new build won't run"
fresh c; waitup
printf '#!/bin/sh\nexit 1\n' > $W/broken; chmod +x $W/broken
deploy $W/broken
wait $WPID; echo "  watch log:"; sed "s/^/    /" $C/watch.log
ok "C: watcher rolled back" "$([ -f $C/watch.rolledback ] && echo yes)" yes
ok "C: watch log names the service" "$(grep -q 'service' $C/watch.log && echo yes)" yes
ok "C: previous build is back" "$(sha $C/bin/foilgw)" "$OLD"
waitup
ok "C: sign-in on the previous build" "$(login)" 200
stopc
echo "--- case D: Router turned on after the install, then the internet drops (rewiring)"
fresh d; waitup
deploy "$L/tnew/release/foilgw"; waitup
sleep 6
echo "mode = router" >> $C/state/gateway.conf; echo '{}' > $C/state/pending-undo.json
ip link set vin down
wait $WPID; echo "  watch log:"; sed "s/^/    /" $C/watch.log
ok "D: no rollback under a network change" "$([ -f $C/watch.rolledback ] && echo yes || echo no)" no
ok "D: watcher hands over to the change's countdown" "$(grep -c 'network change' $C/watch.log)" 1
ok "D: still the new build" "$(sha $C/bin/foilgw)" "$NEW"
ip link set vin up
stopc
echo "passed $pass, failed $fail"
