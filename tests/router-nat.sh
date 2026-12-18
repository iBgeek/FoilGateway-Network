#!/bin/bash
set -u
pass=0 fail=0
ok() { echo "  ok   $1"; pass=$((pass+1)); }
no() { echo "  FAIL $1"; fail=$((fail+1)); }
cleanup() { for n in risp rgw rpc; do ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null; ip netns del $n 2>/dev/null; done; }
cleanup; trap cleanup EXIT
for n in risp rgw rpc; do ip netns add $n; ip -n $n link set lo up; done
ip link add eth0 netns rgw type veth peer name isp0 netns risp
ip link add eth2 netns rgw type veth peer name e0 netns rpc
ip -n rgw link add br-fgw type bridge; ip -n rgw link set eth2 master br-fgw
for l in eth0 eth2 br-fgw; do ip -n rgw link set $l up; done
ip -n risp link set isp0 up; ip -n rpc link set e0 up
ip -n risp addr add 203.0.113.1/24 dev isp0
ip -n rgw addr add 203.0.113.9/24 dev eth0; ip -n rgw addr add 192.168.50.1/24 dev br-fgw
ip -n rgw route add default via 203.0.113.1
ip -n rpc addr add 192.168.50.100/24 dev e0; ip -n rpc route add default via 192.168.50.1
ip -n risp route add 192.168.50.0/24 via 203.0.113.9
ip netns exec rgw sysctl -qw net.ipv4.ip_forward=1
ip netns exec rgw nft -f "$RULES" && ok "ruleset loads" || no "ruleset rejected"
sleep 1
ip netns exec risp python3 -c '
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",8080)); s.listen()
while True:
    c,a=s.accept(); c.sendall(a[0].encode()); c.close()' &
ip netns exec rpc python3 -c '
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",2222)); s.listen()
while True:
    c,a=s.accept(); c.sendall(b"open"); c.close()' &
sleep 0.5
seen=$(ip netns exec rpc timeout 3 python3 -c 'import socket;s=socket.create_connection(("203.0.113.1",8080),2);print(s.recv(64).decode())' 2>/dev/null)
[ "$seen" = "203.0.113.9" ] && ok "LAN device reaches the internet as the router's address" || no "internet saw '$seen'"
ip netns exec rpc ping -c1 -W2 203.0.113.1 >/dev/null && ok "ping out works" || no "ping out"
got=$(ip netns exec risp timeout 3 python3 -c 'import socket;s=socket.create_connection(("192.168.50.100",2222),2);print(s.recv(64).decode())' 2>/dev/null)
[ -z "$got" ] && ok "internet can't open a connection to a LAN device" || no "internet reached LAN: $got"
ip netns exec risp ping -c1 -W2 192.168.50.100 >/dev/null && no "internet pinged a LAN device" || ok "internet can't ping a LAN device"
echo "passed $pass, failed $fail"
[ $fail = 0 ]
