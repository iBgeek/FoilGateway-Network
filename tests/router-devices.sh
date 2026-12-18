#!/bin/bash
set -u
pass=0 fail=0
ok() { echo "  ok   $1"; pass=$((pass+1)); }
no() { echo "  FAIL $1"; fail=$((fail+1)); }
NS="dsp dgw dsw dpa dpb dpc dpd"
cleanup() { for n in $NS; do ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null; ip netns del $n 2>/dev/null; done; }
cleanup; trap cleanup EXIT
for n in $NS; do ip netns add $n; ip -n $n link set lo up; done
ip link add eth2 netns dgw type veth peer name isp0 netns dsp
ip link add eth3 netns dgw type veth peer name up0 netns dsw
ip -n dgw link add br-fgw type bridge; ip -n dgw link set eth3 master br-fgw
ip -n dsw link add sw type bridge; ip -n dsw link set up0 master sw; ip -n dsw link set up0 up; ip -n dsw link set sw up
i=0
for p in a:0a:10 b:0b:20 c:0c:30; do
  IFS=: read x mac host <<<"$p"
  ip link add e0 netns dp$x address 02:00:00:00:00:$mac type veth peer name p$x netns dsw
  ip -n dsw link set p$x master sw; ip -n dsw link set p$x up
  ip -n dp$x link set e0 up
  printf 'table inet seen {\n chain i {\n  type filter hook input priority 0;\n  tcp flags syn tcp dport { 22, 3389 } counter\n }\n}\n' | ip netns exec dp$x nft -f -
  ip -n dp$x addr add 192.168.50.$host/24 dev e0; ip -n dp$x route add default via 192.168.50.1
  ip netns exec dp$x python3 -c '
import socket,threading
def serve(port):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",port)); s.listen()
    while True:
        c,a=s.accept(); c.sendall(b"open"); c.close()
for p in (22,3389): threading.Thread(target=serve,args=(p,),daemon=True).start()
threading.Event().wait()' &
done
for l in eth2 eth3 br-fgw; do ip -n dgw link set $l up; done
ip -n dsp link set isp0 up
ip -n dsp addr add 203.0.113.1/24 dev isp0
ip -n dgw addr add 203.0.113.9/24 dev eth2; ip -n dgw addr add 192.168.50.1/24 dev br-fgw
ip -n dgw route add default via 203.0.113.1
ip -n dsp route add 192.168.50.0/24 via 203.0.113.9
ip netns exec dgw sysctl -qw net.ipv4.ip_forward=1
ip netns exec dgw nft -f "$RULES" && ok "router-mode ruleset loads" || no "ruleset rejected"
sleep 1
reach() { ip netns exec dsp timeout 3 python3 -c "import socket;s=socket.create_connection(('192.168.50.$1',$2),2);print(s.recv(64).decode())" 2>/dev/null; }
[ "$(reach 20 22)" = open ] && ok "internet reaches the Trusted device's own open port" || no "Trusted device's port 22 not reached"
[ "$(reach 20 3389)" = open ] && ok "internet reaches a port open to every device" || no "port 3389 not reached on B"
[ -z "$(reach 10 3389)" ] && ok "a blocked device stays shut on a port open to everyone" || no "blocked device reached on 3389"
[ -z "$(reach 10 22)" ] && ok "a blocked device can't be reached on another device's port" || no "blocked device reached on 22"
syns() { ip netns exec dp$1 nft list table inet seen | grep -o 'packets [0-9]*' | cut -d' ' -f2; }
[ "$(syns a)" = 0 ] && ok "no connection attempt from the internet even reached the blocked device" || no "blocked device got $(syns a) connection attempts"
ip netns exec dpc ping -c1 -W1 192.168.50.1 >/dev/null
set=$(ip netns exec dgw nft list table inet foilgateway | grep -A6 'set rdev' | tr -d '\n')
echo "$set" | grep -q 192.168.50.30 && ok "the gateway learned the LAN-only device's address from its packets" || no "C's address not learned"
[ -z "$(reach 30 3389)" ] && [ "$(syns c)" = 0 ] && ok "the LAN-only device stays shut once its address is learned" || no "LAN-only device reached on 3389 ($(syns c) attempts got to it)"
ip netns exec dpa ping -c1 -W2 203.0.113.1 >/dev/null && no "blocked device reached the internet" || ok "blocked device can't reach the internet"
ip netns exec dpb ping -c1 -W2 203.0.113.1 >/dev/null && ok "Trusted device reaches the internet" || no "Trusted device can't reach the internet"
ip netns exec dgw nft list set inet foilgateway dev_down4 | grep -q '192.168.50.20 counter packets [1-9]' && ok "downloads are counted by the device's address" || no "no download count for B"
ip netns exec dgw nft list set inet foilgateway dev_down | grep -q 'elements' && no "downloads counted under the gateway's own MAC" || ok "nothing counted under the gateway's own MAC"
if [ -f "$RULES.lan" ] && ip netns exec dgw nft -f "$RULES.lan" 2>/dev/null; then
  ok "ruleset with the LAN table loads"
  ip netns exec dgw sh -c 'for f in bridge-nf-call-iptables bridge-nf-call-ip6tables; do [ -e /proc/sys/net/bridge/$f ] && echo 0 > /proc/sys/net/bridge/$f; done; true'
  ip netns add dpd; ip -n dpd link set lo up
  ip link add eth4 netns dgw address 02:00:00:00:00:0e type veth peer name e0 netns dpd address 02:00:00:00:00:0d
  ip -n dgw link set eth4 master br-fgw; ip -n dgw link set eth4 up; ip -n dpd link set e0 up
  ip -n dpd addr add 192.168.50.40/24 dev e0; ip -n dpd route add default via 192.168.50.1
  printf 'table inet seen {\n chain i {\n  type filter hook input priority 0;\n  tcp flags syn tcp dport { 22, 3389 } counter\n }\n}\n' | ip netns exec dpd nft -f -
  ip netns exec dpd python3 -c '
import socket,threading
def serve(port):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",port)); s.listen()
    while True:
        c,a=s.accept(); c.sendall(b"open"); c.close()
for p in (22,3389): threading.Thread(target=serve,args=(p,),daemon=True).start()
threading.Event().wait()' &
  for i in $(seq 20); do ip netns exec dpd sh -c 'ss -ltn | grep -q ":3389 "' && break; sleep 0.25; done
  lreach() { ip netns exec $1 timeout 3 python3 -c "import socket;s=socket.create_connection(('192.168.50.$2',$3),2);print(s.recv(64).decode())" 2>/dev/null; }
  b0=$(syns a)
  [ "$(lreach dpb 40 3389)" = open ] && ok "a LAN device reaches another across the gateway's ports" || no "B can't reach D across the gateway"
  [ "$(lreach dpd 20 3389)" = open ] && ok "and back the other way" || no "D can't reach B across the gateway"
  [ -z "$(lreach dpd 10 3389)" ] && ok "a LAN device can't reach the blocked device" || no "D reached blocked A"
  [ "$(syns a)" = "$b0" ] && ok "no connection attempt from the LAN even reached the blocked device" || no "blocked device got $(( $(syns a) - b0 )) attempts from the LAN"
  [ -z "$(lreach dpa 40 3389)" ] && ok "the blocked device can't reach other LAN devices" || no "blocked A reached D"
  [ "$(ip netns exec dgw nft list table bridge foilgateway | grep -c 'drop_devblock')" -ge 1 ] && ok "LAN-to-LAN block is in the bridge table" || no "no device block in the bridge table"
else
  echo "  skip LAN-to-LAN checks: no $RULES.lan or this kernel has no nftables bridge family"
fi
echo "passed $pass, failed $fail"
[ $fail = 0 ]
