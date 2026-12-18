#!/bin/bash
set -u
pass=0 fail=0
ok() { echo "  ok   $1"; pass=$((pass+1)); }
no() { echo "  FAIL $1"; fail=$((fail+1)); }
cleanup() { for n in rsrv rc1 rc2; do ip netns del $n 2>/dev/null; done; }
cleanup
trap cleanup EXIT
D=$(mktemp -d)
ip netns add rsrv; ip netns add rc1; ip netns add rc2
ip -n rsrv link add br0 type bridge
for c in rc1 rc2; do
  ip link add v$c type veth peer name e0 netns $c
  ip link set v$c netns rsrv
  ip -n rsrv link set v$c master br0 up
  ip -n $c link set e0 up; ip -n $c link set lo up
done
ip -n rc2 link set e0 address 02:00:00:00:00:b2
ip -n rsrv addr add 192.168.50.1/24 dev br0
ip -n rsrv link set br0 up; ip -n rsrv link set lo up
sleep 1
start() { ip netns exec rsrv env FGW_DHCPD_IFACE=br0 FGW_DHCPD_DIR=$D FGW_DHCPD_SECS=$1 ${2:+FGW_DHCPD_RESERVE=$2} "$TESTBIN" --ignored --exact router::dhcpd::tests::live_server >/dev/null 2>&1 & SP=$!; sleep 0.5; }

start 40 02:00:00:00:00:b2=192.168.50.20
out=$(ip netns exec rc1 udhcpc -i e0 -n -q -t 4 -T 2 -s /bin/true -v 2>&1)
echo "$out" | grep -q "lease of 192.168.50.100 obtained" && ok "udhcpc gets 192.168.50.100" || { no "udhcpc lease"; echo "$out" | tail -5; }
echo "$out" | grep -q "lease time 86400" && ok "udhcpc sees a 24 hour lease" || no "lease time"
ip netns exec rc2 dhcpcd -4 -1 -t 15 --nohook resolv.conf -f /dev/null -j /tmp/rc2-dhcpcd.log e0 >/dev/null 2>&1
addr=$(ip -n rc2 -4 -o addr show e0 | awk '{print $4}')
[ "$addr" = "192.168.50.20/24" ] && ok "dhcpcd gets the reservation 192.168.50.20/24" || no "dhcpcd got '$addr'"
rt=$(ip -n rc2 route show default)
echo "$rt" | grep -q "via 192.168.50.1" && ok "dhcpcd default route via 192.168.50.1" || no "route '$rt'"
ip netns exec rc2 dhcpcd -k e0 >/dev/null 2>&1; sleep 1
grep -q '"192.168.50.100"' $D/leases.json && grep -q '"192.168.50.20"' $D/leases.json && ok "both leases saved to leases.json" || no "leases.json"
wait $SP 2>/dev/null

start 15
out=$(ip netns exec rc1 udhcpc -i e0 -n -q -t 4 -T 2 -s /bin/true -v 2>&1)
echo "$out" | grep -q "lease of 192.168.50.100 obtained" && ok "same address after server restart" || no "restart: $(echo "$out" | tail -1)"
out=$(ip netns exec rc2 udhcpc -i e0 -n -q -t 4 -T 2 -r 10.10.10.77 -s /bin/true -v 2>&1)
echo "$out" | grep -q "lease of 192.168.50.1[0-9][0-9] obtained" && ok "old router's address refused, new one given ($(echo "$out" | grep -o 'lease of [0-9.]*'))" || no "old addr: $(echo "$out" | tail -2)"
wait $SP 2>/dev/null
rm -rf $D
echo "passed $pass, failed $fail"
[ $fail = 0 ]
