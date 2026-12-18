#!/bin/bash
set -u
L=${L:-/workspace/pm6-updlab}
pass=0; fail=0
ok() { if [ "$2" = "$3" ]; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1 (got '$2', want '$3')"; fail=$((fail+1)); fi; }
W=$(mktemp -d /tmp/updlab.XXXX)
NEWV=$("$L/tnew/release/foilgw" version | awk '{print $2}')
echo "new build: $NEWV"
ip link set lo up
ip link add eth0 type dummy; ip link add eth1 type dummy; ip link set eth0 up; ip link set eth1 up
ip netns add inet; ip link add vin type veth peer name vout; ip link set vout netns inet
ip addr add 10.77.0.2/24 dev vin; ip link set vin up
ip netns exec inet ip addr add 10.77.0.1/24 dev vout; ip netns exec inet ip link set vout up; ip netns exec inet ip link set lo up
ip netns exec inet python3 -c "
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0',443)); s.listen(50)
while True:
    c,_=s.accept(); c.close()" &
sleep 1
F=$W/feed; mkdir -p $F
cp "$L/tnew/release/foilgw" $F/foilgw-x86_64
(cd "$L/srcnew/assets" && tar --owner=0 --group=0 -czf $F/foilgw-web.tar.gz -- *)
(cd $F && sha256sum foilgw-x86_64 foilgw-web.tar.gz > SHA256SUMS && openssl pkeyutl -sign -rawin -inkey "$L/test.key" -in SHA256SUMS -out SHA256SUMS.sig)
B=http://127.0.0.1:18990
cat > $F/latest.json <<EOF
{"tag_name":"v$NEWV","published_at":"2026-12-01T00:00:00Z","body":"lab","html_url":"","assets":[
{"name":"foilgw-x86_64","browser_download_url":"$B/foilgw-x86_64"},
{"name":"foilgw-web.tar.gz","browser_download_url":"$B/foilgw-web.tar.gz"},
{"name":"SHA256SUMS","browser_download_url":"$B/SHA256SUMS"},
{"name":"SHA256SUMS.sig","browser_download_url":"$B/SHA256SUMS.sig"}]}
EOF
python3 -m http.server 18990 --bind 127.0.0.1 -d $F >/dev/null 2>&1 &
HASH=$("$L/venv/bin/python" -c "from argon2 import PasswordHasher as P;print(P(time_cost=2,memory_cost=19456,parallelism=1).hash('lab-pass-1'))")
U=https://127.0.0.1:18843
login() { curl -sk -c $C/jar -H 'X-FG: 1' -H 'Content-Type: application/json' -d '{"user":"tester","password":"lab-pass-1"}' -o /dev/null -w '%{http_code}' $U/api/login; }
api() { curl -sk -b $C/jar -H 'X-FG: 1' -H 'Content-Type: application/json' "$@"; }
cur() { api $U/api/updates | python3 -c "import json,sys;print(json.load(sys.stdin).get('current',''))" 2>/dev/null; }
binv() { "$FOILGW_BIN" version 2>/dev/null | awk '{print $2}'; }
waitup() { for i in $(seq 1 60); do [ "$(curl -sk -o /dev/null -w '%{http_code}' $U/login)" = 200 ] && return 0; sleep 1; done; return 1; }
fresh() {
  C=$W/$1; mkdir -p $C/state $C/lib $C/bin $C/web
  cp "$L/t130/release/foilgw" $C/bin/foilgw; cp -r "$L/src130/assets/." $C/web/
  printf 'lan=eth1\nwan=eth0\nsafety_hosts=192.168.1.2\nadmin_port=18843\n' > $C/state/gateway.conf
  echo '{"mode":"normal"}' > $C/state/policy.json
  echo "[{\"name\":\"tester\",\"hash\":\"$HASH\",\"role\":\"admin\",\"web\":true}]" > $C/state/users.json
  export FOILGW_STATE=$C/state FOILGW_CONF=$C/state/gateway.conf FOILGW_LIB=$C/lib FOILGW_BIN=$C/bin/foilgw FOILGW_WEB=$C/web
  export FOILGW_UPDATE_FEED=$B/latest.json FOILGW_NET_PROBE=10.77.0.1:443 FOILGW_ALLOW_NO_SYSTEMD=1 FOILGW_SUPERVISED=1
  touch $C/run
  ( while [ -f $C/run ]; do echo "== start $(binv) $(date +%T)" >> $C/serve.log; "$FOILGW_BIN" serve >> $C/serve.log 2>&1; sleep 1; done ) &
  SUP=$!
}
stopc() { rm -f $C/run; pkill -f "$C/bin/foilgw serve"; wait $SUP 2>/dev/null; }
update() {
  api -X POST -d '{}' $U/api/updates/check -o /dev/null
  ok "$1: the feed offers $NEWV" "$(api $U/api/updates | python3 -c "import json,sys;print(json.load(sys.stdin).get('latest',''))")" "$NEWV"
  api -X POST -d '{}' $U/api/updates/install; echo
  for i in $(seq 1 60); do [ "$(binv)" = "$NEWV" ] && break; sleep 1; done
  sleep 2; waitup
}

echo "--- case A: internet up"
fresh a; waitup
ok "A: 1.3.0 running" "$(binv)" 1.3.0
ok "A: sign-in on 1.3.0" "$(login)" 200
ok "A: 1.3.0 reports itself" "$(cur)" 1.3.0
update A
ok "A: new build installed" "$(binv)" "$NEWV"
ok "A: sign-in on the new build" "$(login)" 200
ok "A: new build reports itself" "$(cur)" "$NEWV"
api -X POST -d '{}' $U/api/updates/ack -o /dev/null
sleep 60
ok "A: update kept (no pending left)" "$([ -f $C/state/update-pending.json ] && echo pending || echo kept)" kept
ok "A: still on the new build after 60 s" "$(binv)" "$NEWV"
ok "A: no rollback in the log" "$(grep -c 'rolling back' $C/serve.log)" 0
stopc

echo "--- case B: internet cut after the update"
fresh b; waitup
ok "B: 1.3.0 running" "$(binv)" 1.3.0
ok "B: sign-in on 1.3.0" "$(login)" 200
update B
ok "B: new build installed" "$(binv)" "$NEWV"
ip link set vin down
ok "B: sign-in on the new build with no internet" "$(login)" 200
ok "B: the page's ack does not keep it without internet" "$(api -X POST -d '{}' $U/api/updates/ack)" '{"cleared":false}'
for i in $(seq 1 150); do [ "$(binv)" = 1.3.0 ] && break; sleep 1; done
ok "B: rolled back to 1.3.0" "$(binv)" 1.3.0
ok "B: log says it lost the internet" "$(grep -c 'lost the internet; rolling back to 1.3.0' $C/serve.log)" 1
sleep 2; waitup
ok "B: sign-in on 1.3.0 after the rollback" "$(login)" 200
ok "B: 1.3.0 reports itself" "$(cur)" 1.3.0
ok "B: nothing left pending" "$([ -f $C/state/update-pending.json ] && echo pending || echo none)" none
ip link set vin up
stopc
echo "--- serve log B (tail)"; grep -E 'foilgw: (update|no internet|rolled|Put|put)|== start' $W/b/serve.log | tail -15
echo "passed $pass, failed $fail"
