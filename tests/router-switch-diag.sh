#!/bin/bash
set -u
HERE=$(realpath "$(dirname "$0")")
BIN=$(realpath "${BIN:-$HERE/../target/x86_64-unknown-linux-musl/release/foilgw}")
ST=$(mktemp -d /tmp/fgnet-rs.XXXX)
NS="fgs-rtr fgs-gw fgs-pc fgs-lpc fgs-l2"
PASS=0; FAIL=0
rtr() { ip netns exec fgs-rtr "$@"; }
pc() { ip netns exec fgs-pc "$@"; }
lpc() { ip netns exec fgs-lpc "$@"; }
gw() { nsenter --net=/run/netns/fgs-gw --mount=$ST/mnt/ns env FOILGW_CONF=$ST/gateway.conf FOILGW_STATE=$ST FOILGW_ALLOW_NO_SYSTEMD=1 FOILGW_VETH_PORTS=1 "$@"; }
cleanup() {
  for n in $NS; do ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null; done
  sleep 0.3; for n in $NS; do ip netns del $n 2>/dev/null; done
  umount $ST/mnt/ns 2>/dev/null; umount $ST/mnt 2>/dev/null
}
[ -z "${KEEP:-}" ] && trap cleanup EXIT
for n in $NS; do ip netns del $n 2>/dev/null; ip netns add $n; ip netns exec $n ip link set lo up; done
rtr ip link add rbr type bridge; rtr ip link set rbr up
ip link add eth3 netns fgs-gw type veth peer name r-gw netns fgs-rtr
ip link add p-lan netns fgs-pc type veth peer name r-pc netns fgs-rtr
ip link add eth2 netns fgs-gw type veth peer name l-lan netns fgs-lpc
for p in r-gw r-pc; do rtr ip link set $p master rbr; rtr ip link set $p up; done
rtr ip addr add 10.10.10.1/24 dev rbr
pc ip addr add 10.10.10.42/24 dev p-lan; pc ip link set p-lan up
lpc ip link set l-lan up
lpc sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.l-lan.rp_filter=0
sysctl -qw net.netfilter.nf_log_all_netns=1 2>/dev/null
rtr python3 -u "$HERE/router.py" rbr 10.10.10.1 >$ST/router.log 2>&1 &
lpc python3 -m http.server 3389 --bind 0.0.0.0 </dev/null >/dev/null 2>&1 &

mkdir -p $ST/mnt; mount --bind $ST/mnt $ST/mnt; mount --make-private $ST/mnt; touch $ST/mnt/ns
mkdir -p $ST/etcnet
nsenter --net=/run/netns/fgs-gw unshare --mount=$ST/mnt/ns --propagation private sh -c "
  mount -t sysfs -o ro none /sys; mkdir -p /run/systemd /run/dbus
  mount -t tmpfs none /run/systemd; mount -t tmpfs none /run/dbus; mount --bind $ST/etcnet /etc/systemd/network"
netd() {
  gw sh -c "mkdir -p /run/systemd/network /run/systemd/netif; chown -R systemd-network:systemd-network /run/systemd/netif
  printf '[Match]\nName=eth*\n\n[Network]\nDHCP=yes\nLinkLocalAddressing=ipv6\n\n[DHCP]\nRouteMetric=100\nUseMTU=true\n' > /run/systemd/network/10-netplan-all-eth-interfaces.network
  [ -S /run/dbus/system_bus_socket ] || dbus-daemon --system --fork
  /lib/systemd/systemd-networkd >>$ST/networkd.log 2>&1 &"
}
netd
up() { [ "$1" != 000 ] && echo yes || echo no; }
res() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); echo "  ok   $1"; else FAIL=$((FAIL+1)); echo "  FAIL $1 (expected $2, got $3)"; fi; }
wan_ip() { gw ip -4 -o addr show dev "$1" 2>/dev/null | awk '$4 ~ /^10\.10\.10\./ {sub("/.*","",$4); print $4; exit}'; }
for i in $(seq 30); do IP0=$(wan_ip eth3); [ -n "$IP0" ] && break; sleep 1; done
echo "networkd gave eth3 $IP0"
res "networkd leased the WAN port" yes "$([ -n "$IP0" ] && echo yes || echo no)"

serve() { gw $BIN serve </dev/null >> $ST/serve.log 2>&1 & }
serve; for i in $(seq 150); do gw ss -ltnH 2>/dev/null | grep -q ":8443 " && break; sleep 0.1; done
FLAPS0=$(lpc cat /sys/class/net/l-lan/carrier_changes)
U=https://$IP0:8443
c() { pc curl -sk -m 4 -H 'X-FG: 1' -H 'Content-Type: application/json' -c $ST/jar -b $ST/jar "$@"; }
res "page answers from the router side before setup" 200 "$(c -o /dev/null -w '%{http_code}' $U/api/setup/info)"
c -o /dev/null -d '{"user":"admin","password":"correct horse 42"}' $U/api/setup/state
c -o /dev/null -d '{"lan":["eth2"],"wan":"eth3","safety":true,"safety_hosts":"10.10.10.42","admin_port":8443,"rollback_secs":40,"step":"Review"}' $U/api/setup/state
cp $ST/gateway.conf $ST/gateway.conf.none 2>/dev/null

echo "Bridge setup, kept from the router side"
c -m 15 -o $ST/apply.json -d "{}" $U/api/setup
for i in $(seq 50); do r=$(c $U/api/setup/confirm -X POST 2>/dev/null); case $r in *'"kept":true'*) break;; esac; sleep 1; done
OLD=$IP0; for i in $(seq 30); do IP0=$(wan_ip br-fgw); [ -n "$IP0" ] && [ "$IP0" != "$OLD" ] && break; sleep 1; done
echo "  bridge moved from $OLD to $IP0"; U=https://$IP0:8443
res "bridge kept" yes "$(case $r in *'"kept":true'*) echo yes;; *) echo no;; esac)"
res "bridge files in /etc" 3 "$(gw sh -c 'ls /etc/systemd/network | grep -c foilgw')"
RB=$(gw grep -E '^rollback_secs' $ST/gateway.conf | awk -F= '{print $2+0}'); RB=${RB:-180}; echo "  undo window ${RB}s"
login() { pc curl -sk -m 5 -H 'X-FG: 1' -H 'Content-Type: application/json' -c $ST/jar -b $ST/jar -o /dev/null -d '{"user":"admin","password":"correct horse 42"}' "$1/api/login"; }
lc() { lpc curl -sk -m 8 -H 'X-FG: 1' -H 'Content-Type: application/json' -c $ST/ljar -b $ST/ljar "$@"; }
llogin() { lc -o /dev/null -d '{"user":"admin","password":"correct horse 42"}' "$1/api/login"; }
login $U
lan_dhcp() { lpc ip addr flush dev l-lan; lpc python3 "$HERE/dhcpc.py" l-lan "${1:-20}"; }
J() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1" 2>/dev/null; }

CK=$(c $U/api/router/check); echo "  check: $CK"
res "check sees the current router" 10.10.10.1 "$(echo "$CK" | J 'd["current_router"]["addr"]')"
res "check: no subnet clash" False "$(echo "$CK" | J 'd["clash"]["found"]')"
res "check: plan 192.168.50.1" 192.168.50.1 "$(echo "$CK" | J 'd["plan"]["lan_ip"]')"
res "check: ready" True "$(echo "$CK" | J 'd["ready"]')"
res "bridge mode: the gateway opens nothing on the internet side" "[]" "$(c $U/api/firewall | J 'json.dumps(d["gateway_wan_ports"])')"
PLAN='{"module":"router","on":true,"plan":{"wan":{"mode":"dhcp","ipv6":"pd"},"lan":{"lan_ip":"192.168.50.1","prefix_len":24,"start":"192.168.50.100","end":"192.168.50.200","lease_secs":3600}}}'
res "a LAN start outside the subnet is refused on its box" start "$(c -d "$(echo "$PLAN" | sed 's/192.168.50.100/10.0.0.5/')" $U/api/modules | J 'd["field"]')"
res "a LAN subnet that clashes with the router side is refused" z-lan_ip "$(c -d "$(echo "$PLAN" | sed 's/192\.168\.50\./10.10.10./g')" $U/api/modules | J 'd["field"]')"
ip netns add fgs-modem; rtr ip link set r-gw netns fgs-modem; ip netns exec fgs-modem ip link set r-gw up
lpc ip addr add 10.10.10.77/24 dev l-lan
llogin $U
lpc sh -c 'for i in $(seq 40); do ping -c1 -W1 10.10.10.99 >/dev/null 2>&1; done' &
NOISE=$!
MPLAN='{"module":"router","on":true,"plan":{"wan":{"mode":"pppoe","user":"lab"},"lan":{"lan_ip":"10.10.10.1","prefix_len":24,"start":"10.10.10.100","end":"10.10.10.200","lease_secs":3600}}}'
MR=$(lc -m 20 -d "$MPLAN" $U/api/modules); echo "  modem: $MR"
res "old router gone: the bridge's own 10.10.10 network is not a clash" z-pass "$(echo "$MR" | J 'd["field"]')"
kill $NOISE 2>/dev/null; wait $NOISE 2>/dev/null
ip netns exec fgs-modem ip link set r-gw netns fgs-rtr; ip netns del fgs-modem; rtr ip link set r-gw master rbr; rtr ip link set r-gw up
for i in $(seq 10); do rtr ping -c1 -W1 $IP0 >/dev/null 2>&1 && break; sleep 0.5; done
res "old router back: the same plan clashes again" z-lan_ip "$(lc -m 20 -d "$MPLAN" $U/api/modules | J 'd["field"]')"
lpc ip addr flush dev l-lan
LR=https://192.168.50.1:8443
here() { if gw test -e /sys/class/net/br-fgw/brif/eth3; then echo "https://$(wan_ip br-fgw):8443"; else echo $LR; fi; }
ask() { if [ "$(here)" = $LR ]; then lc "$@"; else c "$@"; fi; }
signin() { local u=$(here); for i in $(seq 20); do ask -o /dev/null $u/ && break; sleep 0.5; done; if [ $u = $LR ]; then llogin $u; else login $u; fi; }
router_to() {
  local u=$(here) R
  signin
  if [ $1 = on ]; then
    R=$(ask -m 60 -d "$PLAN" $u/api/modules)
    lan_dhcp 25 >/dev/null; lpc ip route replace default via 192.168.50.1
    signin; R=$(lc -d '{"module":"router","action":"keep"}' $LR/api/modules)
  else
    R=$(ask -m 60 -d '{"module":"router","on":false}' $u/api/modules)
    local red=$(echo "$R" | J 'd["redirect"]'); local new=${red%%/handoff*}
    for i in $(seq 40); do gw test -e /sys/class/net/br-fgw/brif/eth3 && break; sleep 0.5; done; sleep 3
    lan_dhcp 25 >/dev/null; lpc ip route replace default via 10.10.10.1
    rm -f $ST/ojar; oc() { lpc curl -sk -m 8 -H 'X-FG: 1' -H 'Content-Type: application/json' -c $ST/ojar -b $ST/ojar "$@"; }
    for i in $(seq 20); do [ "$(oc -o /dev/null -w '%{http_code}' $new/login)" = 200 ] && break; sleep 0.5; done
    oc -o /dev/null "$red"; R=$(oc -d '{"module":"router","action":"keep"}' $new/api/modules)
  fi
  [ "$(echo "$R" | J 'str(d.get("kept"))')" = True ] || echo "  router $1 not kept: $R"
}
dns_to() {
  signin; local u=$(here) R
  R=$(ask -m 30 -d "{\"module\":\"dns\",\"on\":$([ $1 = on ] && echo true || echo false)}" $u/api/modules)
  ask -d '{}' $u/api/confirm >/dev/null
  echo "$R" | grep -q error && echo "  dns $1: $R"
}
state_is() {
  local want_ports=$([ $1 = on ] && echo eth2 || echo "eth2 eth3")
  signin; local s=$(ask $(here)/api/settings)
  res "$3: ports" "$want_ports" "$(gw ls /sys/class/net/br-fgw/brif | sort | xargs)"
  res "$3: toggles" "$([ $1 = on ] && echo True || echo False) $([ $2 = on ] && echo True || echo False)" "$(echo "$s" | J 'str(d["modules"]["router"]["on"])+" "+str(d["modules"]["dns"]["on"])')"
  res "$3: nothing left waiting" "no no" "$(gw sh -c "test -e $ST/router-switch.json && echo yes || echo no; test -e $ST/pending-undo.json && echo yes || echo no" | xargs)"
  if [ $1 = on ]; then
    local d=$(lpc ip addr flush dev l-lan; lpc env DHCPC_DNS=1 python3 "$HERE/dhcpc.py" l-lan 20 | awk '/^dns/{print $2}')
    lpc ip route replace default via 192.168.50.1
    res "$3: LAN PC handed the $([ $2 = on ] && echo gateway || echo ISP) DNS" "$([ $2 = on ] && echo yes || echo no)" "$([ "$d" = 192.168.50.1 ] && echo yes || echo no)"
    res "$3: LAN PC still reaches out" ok "$(lpc ping -c1 -W2 10.10.10.1 >/dev/null && echo ok || echo no)"
  fi
}
orders() {
  echo "DNS and router in every order"
  local r=off d=off step
  for seq in "dns:on router:on dns:off router:off" "router:on dns:on router:off dns:off" \
             "dns:on router:on router:off dns:off" "router:on dns:on dns:off router:off" \
             "dns:on dns:off router:on router:off" "router:on router:off dns:on dns:off"; do
    echo "  order: $seq"
    for step in $seq; do
      local what=${step%%:*} to=${step##*:}
      if [ $what = router ]; then router_to $to; r=$to; else dns_to $to; d=$to; fi
      state_is $r $d "[$seq] $step"
    done
  done
}
[ -n "${ORDERS_ONLY:-}" ] && { lpc ip addr flush dev l-lan; orders; echo "passed $PASS, failed $FAIL"; exit 0; }
[ -n "${STOP_AFTER_CLASH:-}" ] && { echo "PASS $PASS FAIL $FAIL (stopped after the clash checks)"; exit 0; }

switch_on() {
  R=$(c -m 60 -d "$PLAN" $U/api/modules); echo "  on: $R"
  RED=$(echo "$R" | J 'd["redirect"]')
  res "the redirect carries a one-time sign-in" yes "$(case $RED in https://*/handoff\?t=*) echo yes;; *) echo no;; esac)"
}
echo "Router on, nobody keeps it"
switch_on
res "router-side browser sent to the WAN port's new address" yes "$(case $RED in https://10.10.10.*:8443/handoff\?t=*'&to=/router') echo yes;; *) echo no;; esac)"
res "bridge has the LAN address" 192.168.50.1 "$(gw ip -4 -o addr show dev br-fgw | awk '{sub("/.*","",$4); print $4}' | head -1)"
res "bridge uses the LAN port's MAC, not the WAN's" "$(gw cat /sys/class/net/eth2/address)" "$(gw cat /sys/class/net/br-fgw/address)"
res "eth3 out of the bridge" "eth2" "$(gw ls /sys/class/net/br-fgw/brif | xargs)"
W=$(for i in $(seq 20); do w=$(wan_ip eth3); [ -n "$w" ] && { echo $w; break; }; sleep 0.5; done)
res "eth3 leased from the upstream router" yes "$([ -n "$W" ] && echo yes || echo no)"
res "networkd files wait in /run, kept ones still bridge" "3 3" "$(gw sh -c 'echo $(ls /run/systemd/network | grep -c 04-foilgw) $(ls /etc/systemd/network | grep -c foilgw)')"
CIP=$(lan_dhcp 25); echo "  LAN PC got $CIP"
res "LAN PC got a router address" yes "$(case $CIP in 192.168.50.1[0-9][0-9]|192.168.50.200) echo yes;; *) echo no;; esac)"
lpc ip route replace default via 192.168.50.1
res "LAN PC reaches the upstream router through NAT" ok "$(lpc ping -c1 -W2 10.10.10.1 >/dev/null && echo ok || echo no)"
res "device rules count downloads by address in router mode" yes "$(gw nft list table inet foilgateway | grep -q 'update @dev_down4' && echo yes || echo no)"
login https://$W:8443
G=$(c https://$W:8443/api/router); echo "  router: $G"
res "Switch-Over panel data while waiting" pending "$(echo "$G" | J 'd["changeover"]["state"]')"
res "overview shows the WAN address" "$W" "$(echo "$G" | J 'd["wan"]["ip"]')"
res "overview flags double NAT behind the upstream router" True "$(echo "$G" | J 'd["wan"]["double_nat"]')"
res "overview doesn't call it CGNAT" False "$(echo "$G" | J 'd["wan"]["cgnat"]')"
res "overview shows the upstream gateway" 10.10.10.1 "$(echo "$G" | J 'd["wan"].get("gateway")')"
res "Port Forwards gets the same double-NAT flag" True "$(c https://$W:8443/api/router/forwards | J 'd["wan"]["double_nat"]')"
res "status says switching" switching "$(c https://$W:8443/api/settings | J 'd["modules"]["router"]["state"]')"
for i in $(seq $((RB+40))); do gw test -e /sys/class/net/br-fgw/brif/eth3 && break; sleep 1; done
sleep 3
res "undone after the wait: eth3 back in the bridge" "eth2 eth3" "$(gw ls /sys/class/net/br-fgw/brif | sort | xargs)"
for i in $(seq 30); do B=$(wan_ip br-fgw); [ "$B" = "$IP0" ] && break; sleep 1; done
res "bridge back on its old address" "$IP0" "$B"
res "bridge back on the WAN MAC" "$(gw cat /sys/class/net/eth3/address)" "$(gw cat /sys/class/net/br-fgw/address)"
res "no waiting files left, bridge files kept" "0 3" "$(gw sh -c 'echo $(ls /run/systemd/network | grep -c foilgw) $(ls /etc/systemd/network | grep -c foilgw)')"
echo "  after undo: br-fgw $(gw ip -4 -br addr show dev br-fgw | awk '{print $3,$4}'), conf $(grep -E '^mode' $ST/gateway.conf)"
res "router NAT table gone" no "$(gw nft list table inet foilgw_router >/dev/null 2>&1 && echo yes || echo no)"
res "device rules back to the bridge form after the undo" no "$(gw nft list table inet foilgateway | grep -q 'dev_down4' && echo yes || echo no)"
CIP=$(lan_dhcp 25); echo "  LAN PC after undo got: $CIP; br-fgw ports: $(gw bridge link show | awk '{print $2,$NF}' | xargs)"
res "LAN PC back on the upstream network" yes "$(case $CIP in 10.10.10.*) echo yes;; *) echo no;; esac)"
login $U
res "Settings says it was rolled back" yes "$(c $U/api/settings | J '"yes" if d["modules"]["router"].get("rolled_back") else "no"')"
res "router still off" False "$(c $U/api/settings | J 'd["modules"]["router"]["on"]')"
res "toggle matches the live ports after the undo (bridge)" "False off" "$(c $U/api/settings | J 'str(d["modules"]["router"]["live"])+" "+d["modules"]["router"]["state"]')"
res "bridge mode: no missing-port warning" no "$(c $U/api/status | J '"yes" if "missing" in str(d.get("path_note")) else "no"')"

echo "Power cut halfway through a switch"
switch_on
res "switch was waiting when the power went" "eth2" "$(gw ls /sys/class/net/br-fgw/brif | xargs)"
gw pkill -x foilgw; gw pkill -x systemd-network; sleep 0.5
gw sh -c 'rm -f /run/systemd/network/04-foilgw-*; rm -rf /run/systemd/netif/*'
gw ip link del br-fgw; gw ip addr flush dev eth3; gw ip addr flush dev eth2
gw nft delete table inet foilgw_router 2>/dev/null
gw sysctl -qw net.ipv4.ip_forward=0
netd; sleep 1; serve
for i in $(seq 60); do gw test -e $ST/router-switch.json || { c -o /dev/null $U/api/me 2>/dev/null && break; }; sleep 1; done
echo "  power cut: boot settled after ${i}s"
for i in $(seq 40); do B=$(wan_ip br-fgw); [ "$B" = "$IP0" ] && break; sleep 1; done
res "after the power cut: back in bridge mode on its old address" "$IP0" "$B"
res "after the power cut: both ports in the bridge" "eth2 eth3" "$(gw ls /sys/class/net/br-fgw/brif 2>/dev/null | sort | xargs)"
res "after the power cut: saved mode still bridge" bridge "$(gw grep -E '^mode' $ST/gateway.conf | awk -F= '{gsub(/ /,"",$2); print $2}')"
res "after the power cut: no switch left waiting" no "$(gw test -e $ST/router-switch.json && echo yes || echo no)"
res "after the power cut: no router NAT left" no "$(gw nft list table inet foilgw_router >/dev/null 2>&1 && echo yes || echo no)"
login $U
res "after the power cut: toggle off and matches the ports" "False False off" "$(c $U/api/settings | J 'str(d["modules"]["router"]["on"])+" "+str(d["modules"]["router"]["live"])+" "+d["modules"]["router"]["state"]')"

echo "Router on, kept from the LAN PC"
switch_on
CIP=$(lan_dhcp 25); echo "  LAN PC got $CIP"; lpc ip route replace default via 192.168.50.1
L=https://192.168.50.1:8443
llogin $L
K=$(lc -d '{"module":"router","action":"keep"}' $L/api/modules); echo "  keep: $K"
res "kept from the LAN PC" True "$(echo "$K" | J 'd["kept"]')"
res "router files kept in /etc, none waiting" "0 4" "$(gw sh -c 'echo $(ls /run/systemd/network | grep -c foilgw) $(ls /etc/systemd/network | grep -c foilgw)')"
res "status says on" on "$(lc $L/api/settings | J 'd["modules"]["router"]["state"]')"
sleep $((RB+10))
res "still a router after the undo window" 192.168.50.1 "$(gw ip -4 -o addr show dev br-fgw | awk '{sub("/.*","",$4); print $4}' | head -1)"
res "LAN PC still reaches out" ok "$(lpc ping -c1 -W2 10.10.10.1 >/dev/null && echo ok || echo no)"
echo "Router kept: what the pages say"
res "router mode: no missing-port warning" no "$(lc $L/api/status | J '"yes" if "missing" in str(d.get("path_note")) else "no"')"
res "Settings shows the live router LAN IP" 192.168.50.1 "$(lc $L/api/settings | J 'd["cfg"].get("router_lan_ip")')"
res "toggle matches the live ports (router)" "True True on" "$(lc $L/api/settings | J 'str(d["modules"]["router"]["on"])+" "+str(d["modules"]["router"]["live"])+" "+d["modules"]["router"]["state"]')"
gw ip link set eth3 master br-fgw; sleep 1
res "ports changed by hand: toggle shows the live bridge, says mismatch" "False mismatch" "$(lc $L/api/settings | J 'str(d["modules"]["router"]["on"])+" "+d["modules"]["router"]["state"]')"
res "ports changed by hand: router-mode warning names the WAN port" yes "$(lc $L/api/status | J '"yes" if "still on the bridge" in str(d.get("path_note")) else "no"')"
res "turning on again explains the mismatch" yes "$(lc -d "$PLAN" $L/api/modules | J '"yes" if "Restart" in str(d.get("error","")) else "no"')"
gw ip link set eth3 nomaster; sleep 1
res "ports put back: toggle on again" "True on" "$(lc $L/api/settings | J 'str(d["modules"]["router"]["on"])+" "+d["modules"]["router"]["state"]')"
echo "Router kept, upstream router unplugged"
rtr ip link set r-gw down
sleep 5
res "upstream gone: the router keeps its LAN address" 192.168.50.1 "$(gw ip -4 -o addr show dev br-fgw | awk '{sub("/.*","",$4); print $4}' | head -1)"
res "upstream gone: the LAN PC still reaches the web UI" 200 "$(lc -o /dev/null -w '%{http_code}' $L/api/me)"
res "upstream gone: the LAN PC renews its lease" yes "$(CIP=$(lan_dhcp 25); case $CIP in 192.168.50.*) echo yes;; *) echo no;; esac)"
lpc ip route replace default via 192.168.50.1
res "upstream gone: still in router mode, nothing undone" "eth2 router" "$(gw ls /sys/class/net/br-fgw/brif | xargs) $(lc $L/api/settings | J '"router" if d["modules"]["router"]["on"] else "bridge"')"
rtr ip link set r-gw up
for i in $(seq 30); do [ -n "$(wan_ip eth3)" ] && lpc ping -c1 -W2 10.10.10.1 >/dev/null && break; sleep 1; done
res "upstream back: the LAN PC reaches out again" ok "$(lpc ping -c1 -W2 10.10.10.1 >/dev/null && echo ok || echo no)"
echo "WAN settings page, router on"
WG=$(lc $L/api/router/wan)
res "WAN page reads DHCP on eth3" "dhcp eth3" "$(echo "$WG" | J 'd["mode"]+" "+d["port"]')"
res "WAN page lists the ports with link" yes "$(echo "$WG" | J '"yes" if any(p["name"]=="eth3" and p["link"] for p in d["ports"]) else "no"')"
res "WAN page never sends a password" False "$(echo "$WG" | J '"password" in d["pppoe"]')"
res "bad MTU refused with its field" mtu "$(lc -d '{"section":"wan","mode":"dhcp","mtu":"40"}' $L/api/router/wan | J 'd["field"]')"
res "multi-WAN says not built yet" multi "$(lc -d '{"section":"multi","on":true}' $L/api/router/wan | J 'd["field"]')"
WS=$(lc -d '{"section":"wan","mode":"dhcp","mtu":"1400"}' $L/api/router/wan); echo "  save: $WS"
res "MTU change saved from the LAN PC" True "$(echo "$WS" | J 'd["saved"]')"
res "MTU kept in /etc" yes "$(gw sh -c 'grep -qs MTUBytes=1400 /etc/systemd/network/*foilgw*' && echo yes || echo no)"
for i in $(seq 15); do [ "$(gw cat /sys/class/net/eth3/mtu)" = 1400 ] && break; sleep 1; done
res "eth3 runs at the new MTU live" 1400 "$(gw cat /sys/class/net/eth3/mtu)"
res "WAN page reads the new MTU" 1400 "$(lc $L/api/router/wan | J 'd["mtu"]')"
for i in $(seq 20); do [ -n "$(wan_ip eth3)" ] && lpc ping -c1 -W2 10.10.10.1 >/dev/null && break; sleep 1; done
res "LAN PC still reaches out after the change" ok "$(lpc ping -c1 -W2 10.10.10.1 >/dev/null && echo ok || echo no)"
WW=$(wan_ip eth3); login https://$WW:8443
res "WAN-side browser can't change the WAN" no "$(c -d '{"section":"wan","mode":"dhcp","mtu":""}' https://$WW:8443/api/router/wan | J 'str(d.get("saved",False)==True).replace("False","no")')"
res "WAN-side browser refused by the WAN-port guard" yes "$(c -d '{"section":"wan","mode":"dhcp","mtu":""}' https://$WW:8443/api/router/wan | grep -q 'through the WAN port' && echo yes || echo no)"
lc -o /dev/null -d '{"section":"wan","mode":"dhcp","mtu":""}' $L/api/router/wan
res "MTU back to default" no "$(gw sh -c 'grep -qs MTUBytes /etc/systemd/network/*foilgw*' && echo yes || echo no)"
echo "Port forwards"
for i in $(seq 20); do [ -n "$(wan_ip eth3)" ] && [ "$(lc $L/api/router/wan | J 'd.get("state","")' 2>/dev/null)" != down ] && break; sleep 1; done
LMAC=$(lpc cat /sys/class/net/l-lan/address)
FG=$(lc $L/api/router/forwards)
res "forwards page lists the LAN PC" yes "$(echo "$FG" | J '"yes" if any(x["id"]=="'$LMAC'" for x in d["devices"]) else "no"')"
res "forwards page sends the WAN address" "$WW" "$(echo "$FG" | J 'd["wan"]["ip"]')"
res "bad port refused with its field" ports "$(lc -d '{"action":"add","name":"x","proto":"tcp","ports":"0","device_id":"'$LMAC'"}' $L/api/router/forwards | J 'd["field"]')"
FA=$(lc -d '{"action":"add","name":"RDP test","proto":"tcp","ports":"18080","device_id":"'$LMAC'","int_port":"3389"}' $L/api/router/forwards); echo "  add: $FA"
res "forward added from the LAN PC" True "$(echo "$FA" | J 'd["saved"]')"
res "WAN side reaches the LAN PC through the forward" 200 "$(pc curl -s -m 4 -o /dev/null -w '%{http_code}' http://$WW:18080/)"
res "forward shows working" working "$(lc $L/api/router/forwards | J 'd["forwards"][0]["state"]')"
res "overlapping forward refused" ports "$(lc -d '{"action":"add","name":"y","proto":"both","ports":"18000-18100","device_id":"'$LMAC'"}' $L/api/router/forwards | J 'd["field"]')"
ip link add eth9 netns fgs-gw type veth peer name l2 netns fgs-l2; gw ip link set eth9 master br-fgw; gw ip link set eth9 up
ip netns exec fgs-l2 sh -c 'ip addr add 192.168.50.150/24 dev l2; ip link set l2 up; ip route add default via 192.168.50.1'
res "second LAN PC reaches it by the WAN address (NAT loopback)" 200 "$(ip netns exec fgs-l2 curl -s -m 4 -o /dev/null -w '%{http_code}' http://$WW:18080/)"
LIP=$(lpc ip -4 -o addr show dev l-lan | awk '{sub("/.*","",$4); print $4; exit}')
res "second LAN PC reaches the LAN PC directly" 200 "$(ip netns exec fgs-l2 curl -s -m 4 -o /dev/null -w '%{http_code}' http://$LIP:3389/)"
if gw nft list table bridge foilgateway >/dev/null 2>&1; then
  res "LAN-to-LAN traffic checked in the bridge table, br_netfilter off" 0 "$(gw cat /proc/sys/net/bridge/bridge-nf-call-iptables 2>/dev/null || echo 0)"
  res "the LAN PC reaches its own forward by the WAN address" 200 "$(lpc curl -s -m 4 -o /dev/null -w '%{http_code}' http://$WW:18080/)"
else
  echo "  skip own-forward loopback: this kernel has no nftables bridge family, so br_netfilter stays on"
  res "without the bridge family, br_netfilter stays on" 1 "$(gw cat /proc/sys/net/bridge/bridge-nf-call-iptables)"
fi
lc -o /dev/null -d '{"action":"loopback","on":false}' $L/api/router/forwards
res "loopback off: second LAN PC can't use the WAN address" 000 "$(ip netns exec fgs-l2 curl -s -m 3 -o /dev/null -w '%{http_code}' http://$WW:18080/)"
res "loopback off: WAN side still works" 200 "$(pc curl -s -m 4 -o /dev/null -w '%{http_code}' http://$WW:18080/)"
lc -o /dev/null -d '{"action":"loopback","on":true}' $L/api/router/forwards
FID=$(lc $L/api/router/forwards | J 'd["forwards"][0]["id"]')
res "forward removed" True "$(lc -d '{"action":"remove","id":'$FID'}' $L/api/router/forwards | J 'd["saved"]')"
res "removed forward closes the port" 000 "$(pc curl -s -m 3 -o /dev/null -w '%{http_code}' http://$WW:18080/)"
res "no forwards table left" no "$(gw nft list table inet foilgw_fwd >/dev/null 2>&1 && echo yes || echo no)"
echo "UPnP"
U="python3 $HERE/upnpc.py"
res "UPnP off: nothing answers discovery" none "$(lpc $U discover)"
res "UPnP turned on" True "$(lc -d '{"action":"upnp","on":true}' $L/api/router/forwards | J 'd["saved"]')"
res "the page shows UPnP on" True "$(lc $L/api/router/forwards | J 'd["upnp"]["on"]')"
res "LAN PC finds the gateway by discovery" "http://192.168.50.1:49152/rootDesc1.xml" "$(lpc $U discover)"
res "UPnP's page can't be reached from the WAN side" 000 "$(pc curl -s -m 3 -o /dev/null -w '%{http_code}' http://$WW:49152/rootDesc1.xml)"
res "UPnP reports the real WAN address" "$WW" "$(lpc $U ext)"
res "LAN PC opens a port to itself" ok "$(lpc $U add 18081 3389 TCP $LIP 600)"
res "WAN side reaches the LAN PC through the UPnP mapping" 200 "$(pc curl -s -m 4 -o /dev/null -w '%{http_code}' http://$WW:18081/)"
res "the page lists the mapping" "18081 to 3389" "$(lc $L/api/router/forwards | J 'd["upnp"]["mappings"][0]["port"]')"
res "second LAN PC reaches the mapping by the WAN address (loopback)" 200 "$(ip netns exec fgs-l2 curl -s -m 4 -o /dev/null -w '%{http_code}' http://$WW:18081/)"
res "a port to another device is refused" 606 "$(lpc $U add 18082 3389 TCP 192.168.50.150 600)"
res "a port below 1024 is refused" 606 "$(lpc $U add 80 3389 TCP $LIP 600)"
res "the gateway's own settings port is refused" 729 "$(lpc $U add 8443 3389 TCP $LIP 600)"
res "another device can't take the port" 718 "$(ip netns exec fgs-l2 python3 $HERE/upnpc.py add 18081 3389 TCP 192.168.50.150 600)"
res "another device can't remove it" 606 "$(ip netns exec fgs-l2 python3 $HERE/upnpc.py del 18081 TCP)"
res "IGD 2 gives the next free port when one is taken" 18082 "$(ip netns exec fgs-l2 python3 $HERE/upnpc.py any 18081 3389 TCP 192.168.50.150 600)"
sleep 3
res "the device removes its own mapping" ok "$(ip netns exec fgs-l2 python3 $HERE/upnpc.py del 18082 TCP)"
MID=$(lc $L/api/router/forwards | J 'd["upnp"]["mappings"][0]["id"]')
res "Close on the page ends a mapping" True "$(lc -d '{"action":"upnp_close","id":'$MID'}' $L/api/router/forwards | J 'd["saved"]')"
res "closed mapping shuts the port" 000 "$(pc curl -s -m 3 -o /dev/null -w '%{http_code}' http://$WW:18081/)"
lpc $U add 18083 3389 TCP $LIP 600 >/dev/null
res "UPnP turned off" True "$(lc -d '{"action":"upnp","on":false}' $L/api/router/forwards | J 'd["saved"]')"
res "turning UPnP off ends its mappings" 000 "$(pc curl -s -m 3 -o /dev/null -w '%{http_code}' http://$WW:18083/)"
res "UPnP off: discovery stops" none "$(lpc $U discover)"
res "UPnP off: no mappings listed" 0 "$(lc $L/api/router/forwards | J 'len(d["upnp"]["mappings"])')"
echo "WireGuard VPN"
VP() { lc -d "$1" $L/api/router/vpn; }
VG=$(lc $L/api/router/vpn)
res "VPN off at first, default port and subnet" "False 51820 10.99.0.0/24" "$(echo "$VG" | J 'str(d["on"])+" "+str(d["port"])+" "+d["subnet"]')"
res "a peer can't be added while the VPN is off" no "$(VP '{"action":"add","name":"x","allowed":"all"}' | J '"yes" if d.get("saved") else "no"')"
res "a port below 1024 is refused" port "$(VP '{"action":"settings","on":true,"port":80,"subnet":"10.99.0.0/24"}' | J 'd["field"]')"
res "a tunnel subnet on the main LAN is refused" subnet "$(VP '{"action":"settings","on":true,"port":51820,"subnet":"192.168.50.0/24"}' | J 'd["field"]')"
res "a public tunnel subnet is refused" subnet "$(VP '{"action":"settings","on":true,"port":51820,"subnet":"8.8.0.0/24"}' | J 'd["field"]')"
T0=$(date +%s%N); VON=$(lc -w ' HTTP%{http_code} %{time_total}s' -d '{"action":"settings","on":true,"port":51820,"subnet":"10.99.0.0/24"}' $L/api/router/vpn); echo "  DIAG VPN on raw ($(( ($(date +%s%N)-T0)/1000000 )) ms): [$VON]"
grep -v "DHCP " $ST/serve.log | tail -30 | sed 's/^/  DIAG /'; gw ps -eo pid,etime,cmd | grep -E "wg|networkctl|nft|ip " | grep -v grep | sed 's/^/  DIAGPS /'
res "VPN turned on" True "$(echo "${VON% HTTP*}" | J 'd["saved"]')"
sleep 5; grep -v "DHCP " $ST/serve.log | tail -10 | sed 's/^/  DIAG2 /'
for i in $(seq 10); do gw ip -4 -o addr show dev fgw-wg 2>/dev/null | grep -q 10.99.0.1/ && break; sleep 1; done
res "the WireGuard link has the tunnel address" yes "$(gw ip -4 -o addr show dev fgw-wg 2>/dev/null | grep -q 10.99.0.1/24 && echo yes || echo no)"
res "the kernel listens on UDP 51820" 51820 "$(gw wg show fgw-wg listen-port 2>/dev/null)"
res "UDP 51820 is open on the WAN" yes "$(gw nft list table inet foilgateway | grep -q 'udp dport 51820 accept comment "foilgw-vpn"' && echo yes || echo no)"
res "Firewall lists the VPN port it opened" "udp 51820 WireGuard VPN /router/vpn" "$(lc $L/api/firewall | J '" ".join(str(w[k]) for w in d["gateway_wan_ports"] if w["what"]=="WireGuard VPN" for k in ("proto","port","what","link"))')"
res "Firewall lists the settings page the internet side reaches" "tcp 8443" "$(lc $L/api/firewall | J '" ".join(str(w[k]) for w in d["gateway_wan_ports"] if w["what"]=="Settings Page" for k in ("proto","port"))')"
res "SSH from the internet side is off by default and not listed" no "$(lc $L/api/firewall | J '"yes" if any(w["what"]=="SSH" for w in d["gateway_wan_ports"]) else "no"')"
res "router mode answers SSH only on the LAN by default" yes "$(gw nft list table inet foilgateway | grep -q 'meta mark 0x00466720 tcp dport 22 accept' && echo yes || echo no)"
res "Settings shows SSH from the internet side Off" False "$(lc $L/api/settings | J 'd["cfg"]["ssh_from_wan"]')"
res "SSH from the internet side turned on (countdown)" yes "$(lc -d '{"action":"ssh_from_wan","ssh_from_wan":true}' $L/api/settings | J '"yes" if d.get("ok", True) and not d.get("error") else d.get("error")')"
lc -d '{}' $L/api/confirm >/dev/null
res "Settings shows SSH from the internet side On" True "$(lc $L/api/settings | J 'd["cfg"]["ssh_from_wan"]')"
res "Firewall lists SSH tcp 22 linking to Settings" "tcp 22 /settings" "$(lc $L/api/firewall | J '" ".join(str(w[k]) for w in d["gateway_wan_ports"] if w["what"]=="SSH" for k in ("proto","port","link"))')"
res "SSH answers from the internet side while on" yes "$(gw nft list table inet foilgateway | grep -q 'tcp dport { 22, 8443 } accept' && echo yes || echo no)"
lc -d '{"action":"ssh_from_wan","ssh_from_wan":false}' $L/api/settings >/dev/null; lc -d '{}' $L/api/confirm >/dev/null
res "SSH from the internet side back Off and not listed" "False no" "$(lc $L/api/settings | J 'str(d["cfg"]["ssh_from_wan"])') $(lc $L/api/firewall | J '"yes" if any(w["what"]=="SSH" for w in d["gateway_wan_ports"]) else "no"')"
res "SSH back to LAN only in nft" yes "$(gw nft list table inet foilgateway | grep -q 'meta mark 0x00466720 tcp dport 22 accept' && echo yes || echo no)"
res "router mode answers DHCP only on the LAN" yes "$(gw nft list table inet foilgateway | grep -q 'meta mark 0x00466720 udp dport { 67, 68 } accept' && echo yes || echo no)"
res "router mode answers mDNS only on the LAN" yes "$(gw nft list table inet foilgateway | grep -q 'meta mark 0x00466720 udp dport 5353 accept' && echo yes || echo no)"
PA=$(VP '{"action":"add","name":"Phone","allowed":"all"}')
res "peer added with its QR code" "data:image/png;base64" "$(echo "$PA" | J 'd["peer"]["qr_png"].split(",")[0]')"
res "the QR code is a real PNG" yes "$(echo "$PA" | J '"yes" if __import__("base64").b64decode(d["peer"]["qr_png"].split(",")[1])[:8]==b"\x89PNG\r\n\x1a\n" else "no"')"
PHONE=$(echo "$PA" | J 'd["peer"]["id"]')
LAP=$(VP '{"action":"add","name":"Laptop","allowed":"trusted"}' | J 'd["peer"]["id"]')
res "a second peer with the same name is refused" name "$(VP '{"action":"add","name":"phone","allowed":"all"}' | J 'd["field"]')"
VG=$(lc $L/api/router/vpn)
res "peers get the next tunnel addresses" "10.99.0.2 all 10.99.0.3 trusted" "$(echo "$VG" | J '" ".join(p["ip"]+" "+p["allowed"] for p in d["peers"])')"
res "the kernel holds both peers" 2 "$(gw wg show fgw-wg peers | wc -l)"
res "every peer has a preshared key" 0 "$(gw wg show fgw-wg preshared-keys | grep -c '(none)')"
res "the keys file is owner-only" 600 "$(stat -c %a $ST/vpn-keys.json)"
PK=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["peers"][sys.argv[2]]["key"])' $ST/vpn-keys.json $PHONE)
res "no private key in the router settings" no "$(grep -qF "$PK" $ST/router.json && echo yes || echo no)"
res "no private key in the log" no "$(grep -rqF "$PK" $ST/*.log $ST/*.db 2>/dev/null && echo yes || echo no)"
res "Show QR gives the code again" "data:image/png;base64" "$(VP '{"action":"qr","id":'$PHONE'}' | J 'd["qr_png"].split(",")[0]')"
res "a UDP forward on the VPN port is refused" ports "$(lc -d '{"action":"add","name":"wgx","proto":"udp","ports":"51820","device_id":"'$LMAC'"}' $L/api/router/forwards | J 'd["field"]')"
SPUB=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["server"])' $ST/vpn-keys.json | wg pubkey)
peer_as() {
  local k p
  if [ -z "${1:-}" ] || [ -z "${2:-}" ]; then res "remote peer ${2:-?} set up (peer id missing, an earlier VPN step failed)" yes no; return 1; fi
  k=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["peers"][sys.argv[2]]["key"])' $ST/vpn-keys.json $1)
  p=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["peers"][sys.argv[2]]["psk"])' $ST/vpn-keys.json $1)
  if [ -z "$k" ] || [ -z "$p" ]; then res "remote peer $2 has its keys in the keys file" yes no; return 1; fi
  wp ip link del wg0 2>/dev/null; wp ip link add wg0 type wireguard
  echo "$k" > $ST/wp.key; echo "$p" > $ST/wp.psk; chmod 600 $ST/wp.key $ST/wp.psk
  wp wg set wg0 private-key $ST/wp.key peer "$SPUB" preshared-key $ST/wp.psk endpoint $WW:51820 allowed-ips 0.0.0.0/0 persistent-keepalive 25
  rm -f $ST/wp.key $ST/wp.psk
  wp ip addr add $2/32 dev wg0; wp ip link set wg0 up; wp ip route replace default dev wg0
}
ip netns add fgs-wp; ip netns exec fgs-wp ip link set lo up
wp() { ip netns exec fgs-wp "$@"; }
ip link add w-wp netns fgs-wp type veth peer name r-wp netns fgs-rtr; rtr ip link set r-wp master rbr; rtr ip link set r-wp up
wp ip addr add 10.10.10.77/32 dev w-wp; wp ip link set w-wp up; wp ip route add $WW/32 dev w-wp
peer_as "${PHONE:-}" 10.99.0.2
for i in $(seq 10); do wp ping -c1 -W1 10.99.0.1 >/dev/null 2>&1 && break; sleep 1; done
res "remote peer reaches the gateway through the tunnel" ok "$(wp ping -c1 -W2 10.99.0.1 >/dev/null && echo ok || echo no)"
res "Everything peer reaches the LAN PC" 200 "$(wp curl -s -m 4 -o /dev/null -w '%{http_code}' http://$LIP:3389/)"
for i in $(seq 5); do wp ping -c1 -W2 10.10.10.1 >/dev/null 2>&1 && break; sleep 1; done
res "Everything peer uses the home internet" ok "$(wp ping -c1 -W2 10.10.10.1 >/dev/null && echo ok || echo no)"
res "Everything peer opens the settings page" yes "$(up "$(wp curl -sk -m 4 -o /dev/null -w '%{http_code}' https://192.168.50.1:8443/)")"
VG=$(lc $L/api/router/vpn)
res "the page shows the peer connected, with traffic" "True yes" "$(echo "$VG" | J '[str(p["connected"])+" "+("yes" if (p["bytes"] or 0)>0 else "no") for p in d["peers"] if p["name"]=="Phone"][0]')"
res "the page shows a never-connected peer as never" "False None" "$(echo "$VG" | J '[str(p["connected"])+" "+str(p["last_handshake"]) for p in d["peers"] if p["name"]=="Laptop"][0]')"
echo "H3: LAN-only when the firewall rules are missing (router mode)"
h3() { "$1" curl -sk -m 4 -o /dev/null -w '%{http_code}' "$2" 2>/dev/null | grep -qE '^[1-5][0-9][0-9]$' && echo ok || echo blocked; }
lc -d '{"action":"admin_from","admin_from":"lan"}' $L/api/settings >/dev/null; lc -d '{}' $L/api/confirm >/dev/null; sleep 1
res "H3 router: Settings shows the page answering from lan" lan "$(lc $L/api/settings | J 'd["cfg"]["admin_from"]')"
res "H3 router, rules on: LAN PC opens the page" ok "$(h3 lpc https://192.168.50.1:8443/)"
res "H3 router, rules on: internet side shut" blocked "$(h3 rtr https://$WW:8443/)"
h3dns() { "$1" python3 -c "
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3)
q=b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03nas\x04home\x00\x00\x01\x00\x01'
r=None
for _ in range(3):
  s.sendto(q,('$2',5335))
  try: r=s.recv(512); break
  except Exception: pass
print('shut (no reply)' if r is None else 'shut (refused)' if r[3]&15==5 else 'answers')"; }
shut_ok() { case "$1" in shut*) echo shut;; *) echo "$1";; esac; }
lc -d '{"module":"dns","on":true}' $L/api/modules >/dev/null; lc -d '{}' $L/api/confirm >/dev/null
for i in $(seq 15); do gw ss -lun | grep -q ':5335 ' && break; sleep 1; done
res "H3 router, rules on: LAN PC gets DNS answers" answers "$(h3dns lpc 192.168.50.1)"
res "H3 router, rules on: internet side gets no DNS" shut "$(shut_ok "$(h3dns rtr $WW)")"
gw nft flush chain inet foilgateway input
echo "  info: input hooks after flush: $(gw nft list ruleset | grep -E 'hook input' | sed 's/^ *//' | sort | uniq -c | xargs)"
echo "  info: tables: $(gw nft list tables | xargs)"
res "H3 router, rules gone: LAN PC gets DNS answers" answers "$(h3dns lpc 192.168.50.1)"
res "H3 router, rules gone: safety host gets DNS answers" answers "$(h3dns pc $WW)"
res "H3 router, rules gone: VPN peer gets DNS answers" answers "$(h3dns wp 192.168.50.1)"
res "H3 router, rules gone: internet side still gets no DNS" shut "$(shut_ok "$(h3dns rtr $WW)")"
res "H3 router, rules gone: LAN PC opens the page" ok "$(h3 lpc https://192.168.50.1:8443/)"
res "H3 router, rules gone: safety host opens the page" ok "$(h3 pc https://$WW:8443/)"
res "H3 router, rules gone: VPN peer opens the page" ok "$(h3 wp https://192.168.50.1:8443/)"
res "H3 router, rules gone: internet side still shut" blocked "$(h3 rtr https://$WW:8443/)"
lc -d '{"action":"safety","safety":false,"confirm_off":true}' $L/api/settings >/dev/null; lc -d '{}' $L/api/confirm >/dev/null
res "H1 router: safety off" False "$(lc $L/api/settings | J 'd["cfg"]["safety"]')"
links() { gw ss -ltnH 'sport = :8443' | awk '{a=$4; if (a ~ /%/) { sub(/.*%/, "", a); sub(/:[0-9]+$/, "", a); print a } else print "EVERY"}' | sort | xargs; }
for i in $(seq 10); do case " $(links) " in *" br-fgw "*) case " $(links) " in *" eth3 "*|*" EVERY "*) ;; *) break;; esac;; esac; sleep 1; done
res "H1 router, no safety hosts: page on the LAN bridge, not on the WAN port or every interface" "yes no" "$(case " $(links) " in *" br-fgw "*) echo -n yes;; *) echo -n no;; esac; case " $(links) " in *" eth3 "*|*" EVERY "*) echo " yes";; *) echo " no";; esac)"
echo "  info: listening on $(links)"
res "H1 router, no safety hosts: LAN PC opens the page" ok "$(h3 lpc https://192.168.50.1:8443/)"
lc -d '{"action":"safety","safety":true}' $L/api/settings >/dev/null; lc -d '{}' $L/api/confirm >/dev/null
res "H1 router: safety back on" True "$(lc $L/api/settings | J 'd["cfg"]["safety"]')"
lc -d '{"action":"admin_from","admin_from":"both"}' $L/api/settings >/dev/null; lc -d '{}' $L/api/confirm >/dev/null; sleep 1
res "H3 router: Settings shows the page answering from both" both "$(lc $L/api/settings | J 'd["cfg"]["admin_from"]')"
res "H3 router: input rules back after the change" yes "$(gw nft list chain inet foilgateway input | grep -q accept && echo yes || echo no)"
lc -d '{"module":"dns","on":false}' $L/api/modules >/dev/null; lc -d '{}' $L/api/confirm >/dev/null
res "H3 router: DNS module back off" False "$(lc $L/api/settings | J 'str(d["modules"]["dns"]["on"])')"
peer_as "${LAP:-}" 10.99.0.3
for i in $(seq 10); do wp ping -c1 -W1 10.99.0.1 >/dev/null 2>&1 && break; sleep 1; done
res "Trusted-only peer reaches the LAN PC" 200 "$(wp curl -s -m 4 -o /dev/null -w '%{http_code}' http://$LIP:3389/)"
res "Trusted-only peer can't use the internet" no "$(wp ping -c1 -W2 10.10.10.1 >/dev/null && echo ok || echo no)"
wp ip addr add 10.99.0.9/32 dev wg0
res "a peer can't use a tunnel address it wasn't given" no "$(wp ping -c1 -W2 -I 10.99.0.9 10.99.0.1 >/dev/null 2>&1 && echo ok || echo no)"
res "peer removed" True "$(VP '{"action":"remove","id":'$LAP'}' | J 'd["saved"]')"
res "a removed peer can't connect" no "$(wp ping -c1 -W2 10.99.0.1 >/dev/null && echo ok || echo no)"
res "its keys are gone" no "$(python3 -c 'import json,sys; print("yes" if sys.argv[2] in json.load(open(sys.argv[1]))["peers"] else "no")' $ST/vpn-keys.json $LAP)"
res "VPN turned off" True "$(VP '{"action":"settings","on":false,"port":51820,"subnet":"10.99.0.0/24"}' | J 'd["saved"]')"
res "the WireGuard link is gone" no "$(gw ip link show fgw-wg >/dev/null 2>&1 && echo yes || echo no)"
res "UDP 51820 is shut on the WAN" no "$(gw nft list table inet foilgateway | grep -q foilgw-vpn && echo yes || echo no)"
res "Firewall no longer lists the VPN port" no "$(lc $L/api/firewall | J '"yes" if any(w["what"]=="WireGuard VPN" for w in d["gateway_wan_ports"]) else "no"')"
res "no VPN table left" no "$(gw nft list table inet foilgw_vpn >/dev/null 2>&1 && echo yes || echo no)"
ip netns pids fgs-wp | xargs -r kill 2>/dev/null; ip netns del fgs-wp
echo "VLANs"
V() { lc -d "$1" $L/api/router/vlans; }
res "no VLANs at first" 0 "$(lc $L/api/router/vlans | J 'len(d["vlans"])')"
res "a tag of 1 is refused" tag "$(V '{"action":"add","name":"IoT","tag":1,"subnet":"192.168.20.0/24","dhcp_start":"192.168.20.100","dhcp_end":"192.168.20.200"}' | J 'd["field"]')"
res "a subnet inside the main LAN is refused" subnet "$(V '{"action":"add","name":"IoT","tag":20,"subnet":"192.168.50.0/25","dhcp_start":"192.168.50.10","dhcp_end":"192.168.50.20"}' | J 'd["field"]')"
res "a subnet on the WAN side is refused" subnet "$(V '{"action":"add","name":"IoT","tag":20,"subnet":"10.10.10.0/24","dhcp_start":"10.10.10.100","dhcp_end":"10.10.10.200"}' | J 'd["field"]')"
res "VLAN added" True "$(V '{"action":"add","name":"IoT","tag":20,"subnet":"192.168.20.0/24","dhcp_start":"192.168.20.100","dhcp_end":"192.168.20.200"}' | J 'd["saved"]')"
VG=$(lc $L/api/router/vlans)
res "page lists the main LAN first, untagged" "Main LAN True" "$(echo "$VG" | J 'd["vlans"][0]["name"]+" "+str(d["vlans"][0]["untagged"])')"
VID=$(echo "$VG" | J 'd["vlans"][1]["id"]')
res "new VLAN can't reach the main LAN by default" blocked "$(echo "$VG" | J 'd["rules"][str(d["vlans"][1]["id"])]["1"]')"
res "new VLAN reaches the internet by default" allowed "$(echo "$VG" | J 'd["rules"][str(d["vlans"][1]["id"])]["wan"]')"
for i in $(seq 20); do gw ip -4 -o addr show dev fgw-v20 2>/dev/null | grep -q 192.168.20.1/ && break; sleep 1; done
res "the VLAN interface has its address" yes "$(gw ip -4 -o addr show dev fgw-v20 2>/dev/null | grep -q 192.168.20.1/ && echo yes || echo no)"
res "the bridge filters by VLAN" 1 "$(gw cat /sys/class/net/br-fgw/bridge/vlan_filtering)"
res "the LAN port carries tag 20" yes "$(gw bridge vlan show dev eth2 | grep -qw 20 && echo yes || echo no)"
res "main LAN still gets DHCP with filtering on" yes "$(lan_dhcp 20 | grep -q '^192\.168\.50\.' && echo yes || echo no)"
lpc ip route replace default via 192.168.50.1
LIP=$(lpc ip -4 -o addr show dev l-lan | awk '{sub("/.*","",$4); print $4; exit}')
ip netns add fgs-t20; ip netns exec fgs-t20 ip link set lo up
lpc ip link add link l-lan name t20 type vlan id 20; lpc ip link set t20 netns fgs-t20
t20() { ip netns exec fgs-t20 "$@"; }
t20 ip link set t20 up
TIP=$(t20 python3 $HERE/dhcpc.py t20 20)
res "a tagged device gets an address on its VLAN" yes "$(echo "$TIP" | grep -q '^192\.168\.20\.' && echo yes || echo no)"
t20 ip route replace default via 192.168.20.1
pc sh -c 'python3 -m http.server 18090 --bind 10.10.10.42 >/dev/null 2>&1 &'; sleep 1
res "the VLAN's lease is kept in its own file" yes "$(gw sh -c "cat $ST/leases-v$VID.json" | grep -q "$TIP" && echo yes || echo no)"
res "VLAN device reaches the internet" 200 "$(t20 curl -s -m 4 -o /dev/null -w '%{http_code}' http://10.10.10.42:18090/ 2>/dev/null || true)"
res "VLAN device can't reach the main LAN" 000 "$(t20 curl -s -m 3 -o /dev/null -w '%{http_code}' http://$LIP:3389/)"
res "VLAN device can't open the settings page" 000 "$(t20 curl -sk -m 3 -o /dev/null -w '%{http_code}' https://192.168.20.1:8443/)"
res "VLAN device can't open the settings page by the main address" 000 "$(t20 curl -sk -m 3 -o /dev/null -w '%{http_code}' https://192.168.50.1:8443/)"
t20 sh -c 'python3 -m http.server 8088 >/dev/null 2>&1 &'; sleep 1
ip netns add fgs-m2; ip netns exec fgs-m2 ip link set lo up
lpc ip link add m2 link l-lan type macvlan mode bridge; lpc ip link set m2 netns fgs-m2
m2() { ip netns exec fgs-m2 "$@"; }
m2 ip link set m2 up
ip netns exec fgs-l2 sh -c 'python3 -m http.server 18091 --bind 192.168.50.150 >/dev/null 2>&1 &'; sleep 1
M2M=$(m2 cat /sys/class/net/m2/address)
PR=$(lc -d '{"mac":"'$M2M'","vlan_id":'$VID'}' $L/api/device); echo "  placement answer: $PR"
res "device placed in the VLAN by MAC" True "$(echo "$PR" | J 'd.get("saved")')"
sleep 3
MIP=$(m2 python3 $HERE/dhcpc.py m2 20)
res "the MAC-placed device gets a VLAN address" yes "$(echo "$MIP" | grep -q '^192\.168\.20\.' && echo yes || echo no)"
m2 ip route replace default via 192.168.20.1
res "the MAC-placed device can't reach the main LAN" 000 "$(m2 curl -s -m 3 -o /dev/null -w '%{http_code}' http://192.168.50.150:18091/)"
res "the MAC-placed device reaches the internet" 200 "$(m2 curl -s -m 4 -o /dev/null -w '%{http_code}' http://10.10.10.42:18090/)"
res "the MAC-placed device reaches the tagged device in its VLAN" 200 "$(m2 curl -s -m 4 -o /dev/null -w '%{http_code}' http://$TIP:8088/)"
lc -d '{"mac":"'$M2M'","vlan_id":1}' $L/api/device >/dev/null; sleep 3
m2 ip addr flush dev m2
MIP=$(m2 python3 $HERE/dhcpc.py m2 20)
res "moved back, it gets a main LAN address" yes "$(echo "$MIP" | grep -q '^192\.168\.50\.' && echo yes || echo no)"
m2 ip route replace default via 192.168.50.1
res "moved back, it reaches the main LAN again" 200 "$(m2 curl -s -m 4 -o /dev/null -w '%{http_code}' http://192.168.50.150:18091/)"
ip netns del fgs-m2
res "main LAN reaches the VLAN device (main to IoT allowed)" 200 "$(lpc curl -s -m 4 -o /dev/null -w '%{http_code}' http://$TIP:8088/)"
res "rules saved: IoT may reach the main LAN" True "$(V '{"action":"rules","rules":{"'$VID'":{"1":"allowed"}}}' | J 'd["saved"]')"
sleep 1
res "VLAN device now reaches the main LAN" 200 "$(t20 curl -s -m 4 -o /dev/null -w '%{http_code}' http://$LIP:3389/)"
res "with main allowed the settings page opens from the VLAN" yes "$(t20 curl -sk -m 4 -o /dev/null -w '%{http_code}' https://192.168.20.1:8443/ | grep -qE '^(200|30[0-9])$' && echo yes || echo no)"
V '{"action":"rules","rules":{"'$VID'":{"1":"blocked","wan":"blocked"}}}' >/dev/null; sleep 1
res "internet blocked for the VLAN" 000 "$(t20 curl -s -m 3 -o /dev/null -w '%{http_code}' http://10.10.10.42:18090/)"
res "a bad rule value is refused" yes "$(V '{"action":"rules","rules":{"'$VID'":{"1":"maybe"}}}' | grep -q error && echo yes || echo no)"
res "VLAN renamed" True "$(V '{"action":"edit","id":'$VID',"name":"Cameras","tag":20,"subnet":"192.168.20.0/24","dhcp_start":"192.168.20.100","dhcp_end":"192.168.20.200"}' | J 'd["saved"]')"
res "main LAN renamed on the VLANs page" True "$(V '{"action":"edit","id":1,"name":"Home","tag":1}' | J 'd["saved"]')"
res "new names shown" "Home Cameras" "$(lc $L/api/router/vlans | J 'd["vlans"][0]["name"]+" "+d["vlans"][1]["name"]')"
res "VLAN removed" True "$(V '{"action":"remove","id":'$VID'}' | J 'd["saved"]')"
for i in $(seq 15); do gw ip link show fgw-v20 >/dev/null 2>&1 || break; sleep 1; done
res "its interface is gone" no "$(gw ip link show fgw-v20 >/dev/null 2>&1 && echo yes || echo no)"
res "its rules table is gone" no "$(gw nft list table inet foilgw_vlan >/dev/null 2>&1 && echo yes || echo no)"
res "main LAN works after removing it" yes "$(lan_dhcp 20 | grep -q '^192\.168\.50\.' && echo yes || echo no)"
lpc ip route replace default via 192.168.50.1
res "bridge VLAN filtering off with no VLANs left" 0 "$(gw cat /sys/class/net/br-fgw/bridge/vlan_filtering)"
ip netns del fgs-t20
V '{"action":"edit","id":1,"name":"Main LAN","tag":1}' >/dev/null
echo "DHCP page and the device card"
DP() { lc -d "$1" $L/api/router/dhcp; }
DG=$(lc $L/api/router/dhcp); echo "  dhcp: $(echo "$DG" | J 'json.dumps({k:d[k] for k in ("lan_ip","prefix_len","start","end","lease_secs","dns","used","size")})')"
res "DHCP page shows the LAN settings" "192.168.50.1 24 3600" "$(echo "$DG" | J 'd["lan_ip"]+" "+str(d["prefix_len"])+" "+str(d["lease_secs"])')"
res "DHCP page lists the LAN PC's lease" yes "$(echo "$DG" | J '"yes" if any(x["mac"]=="'$LMAC'" and x["ip"]=="'$LIP'" and x["expires"] for x in d["leases"]) else "no"')"
res "DHCP page counts the pool" yes "$(echo "$DG" | J '"yes" if d["used"]>=1 and d["size"]==int(d["end"].split(".")[3])-int(d["start"].split(".")[3])+1 else "no"')"
SRC=$(echo "$DG" | J 'd["dns"]["source"]')
res "a range outside the subnet is refused on its box" start "$(DP '{"lan_ip":"192.168.50.1","prefix_len":24,"start":"192.168.51.10","end":"192.168.50.200","lease_secs":86400}' | J 'd["field"]')"
res "the router's own address in the range is refused" start "$(DP '{"lan_ip":"192.168.50.1","prefix_len":24,"start":"192.168.50.1","end":"192.168.50.200","lease_secs":86400}' | J 'd["field"]')"
res "a subnet on the WAN side is refused" lan_ip "$(DP '{"lan_ip":"10.10.10.200","prefix_len":24,"start":"10.10.10.210","end":"10.10.10.220","lease_secs":86400}' | J 'd["field"]')"
if [ "$SRC" != module ]; then
  res "a bad DNS server is refused on its box" dns "$(DP '{"lan_ip":"192.168.50.1","prefix_len":24,"start":"192.168.50.100","end":"192.168.50.250","lease_secs":86400,"dns_source":"custom","dns_servers":["1.1.1"]}' | J 'd["field"]')"
  res "custom DNS saved" "True custom 9.9.9.9" "$(DP '{"lan_ip":"192.168.50.1","prefix_len":24,"start":"192.168.50.100","end":"192.168.50.250","lease_secs":86400,"dns_source":"custom","dns_servers":["9.9.9.9"]}' | J 'str(d["saved"])')$(lc $L/api/router/dhcp | J '" "+d["dns"]["source"]+" "+d["dns"]["servers"][0]')"
  res "devices are handed the custom DNS" "dns 9.9.9.9" "$(lpc ip addr flush dev l-lan; lpc env DHCPC_DNS=1 python3 "$HERE/dhcpc.py" l-lan 20 | grep '^dns')"
  DP '{"lan_ip":"192.168.50.1","prefix_len":24,"start":"192.168.50.100","end":"192.168.50.250","lease_secs":86400,"dns_source":"isp"}' >/dev/null
else
  echo "  (DNS module on: the DNS choice is the module's, checked elsewhere)"
fi
lan_dhcp 20 >/dev/null; lpc ip route replace default via 192.168.50.1
LIP=$(lpc ip -4 -o addr show dev l-lan | awk '{sub("/.*","",$4); print $4; exit}')
DC() { lc "$L/api/devices?mac=$LMAC" | J "$1"; }
res "device card shows its router address" "$LIP False 1 normal" "$(DC 'd["detail"]["device"]["router"]["ip"]+" "+str(d["detail"]["device"]["router"]["reserved"])+" "+str(d["detail"]["device"]["router"]["vlan_id"])+" "+d["detail"]["device"]["router"]["qos"]')"
res "device card: reserve its address" True "$(lc -d '{"mac":"'$LMAC'","reserve":true}' $L/api/device | J 'd["saved"]')"
res "device card shows it reserved" True "$(DC 'str(d["detail"]["device"]["router"]["reserved"])')"
res "the reservation is saved" yes "$(grep -q "\"$LMAC\": \"$LIP\"" $ST/router.json && echo yes || echo no)"
res "device card: priority set to High" high "$(lc -d '{"mac":"'$LMAC'","qos":"high"}' $L/api/device >/dev/null; DC 'd["detail"]["device"]["router"]["qos"]')"
res "a made-up priority is refused" yes "$(lc -d '{"mac":"'$LMAC'","qos":"turbo"}' $L/api/device | J '"yes" if "error" in d else "no"')"
lc -d '{"mac":"'$LMAC'","qos":"normal"}' $L/api/device >/dev/null
res "shrinking the range under a reservation keeps the reservation" "$LIP" "$(DP '{"lan_ip":"192.168.50.1","prefix_len":24,"start":"192.168.50.150","end":"192.168.50.200","lease_secs":3600}' >/dev/null; lan_dhcp 20)"
res "device card: unreserve" False "$(lc -d '{"mac":"'$LMAC'","reserve":false}' $L/api/device >/dev/null; DC 'str(d["detail"]["device"]["router"]["reserved"])')"
NEW=$(lan_dhcp 20); lpc ip route replace default via 192.168.50.1
res "unreserved, the device gets an address in the new range" yes "$(echo "$NEW" | grep -qE '^192\.168\.50\.(1[5-9][0-9]|200)$' && echo yes || echo "no ($NEW)")"
echo "  moving the LAN to 192.168.60.0/24"
MV=$(DP '{"lan_ip":"192.168.60.1","prefix_len":24,"start":"192.168.60.100","end":"192.168.60.200","lease_secs":3600}'); echo "  move: $MV"
res "LAN moved" True "$(echo "$MV" | J 'd["saved"]')"
for i in $(seq 20); do gw ip -4 addr show dev br-fgw | grep -q 192.168.60.1/ && break; sleep 1; done
res "the bridge has the new address" yes "$(gw ip -4 addr show dev br-fgw | grep -q 'inet 192.168.60.1/24' && echo yes || echo no)"
res "and keeps the old one for devices still on it" yes "$(gw ip -4 addr show dev br-fgw | grep -q 'inet 192.168.50.1/24' && echo yes || echo no)"
res "the page still opens on the old address" 200 "$(lc -o /dev/null -w '%{http_code}' $L/api/router/dhcp)"
res "a device on the old address still reaches the internet" 200 "$(lpc curl -s -m 4 -o /dev/null -w '%{http_code}' http://10.10.10.42:18090/ 2>/dev/null || true)"
NEW=$(lan_dhcp 20)
res "a device asking again gets the new subnet" yes "$(echo "$NEW" | grep -qE '^192\.168\.60\.' && echo yes || echo "no ($NEW)")"
lpc ip route replace default via 192.168.60.1
res "on the new subnet it reaches the internet" 200 "$(lpc curl -s -m 4 -o /dev/null -w '%{http_code}' http://10.10.10.42:18090/ 2>/dev/null || true)"
res "the new address asks the browser to sign in" 401 "$(lc -o /dev/null -w '%{http_code}' https://192.168.60.1:8443/api/router/dhcp)"
llogin https://192.168.60.1:8443
res "and opens the page at the new address once signed in" 200 "$(lc -o /dev/null -w '%{http_code}' https://192.168.60.1:8443/api/router/dhcp)"
python3 -c 'import json,sys; p=sys.argv[1]; r=json.load(open(p)); [o.update(until=1) for o in r["old_lans"]]; json.dump(r,open(p,"w"))' $ST/router.json
for i in $(seq 20); do gw ip -4 addr show dev br-fgw | grep -q 'inet 192.168.50.1/' || break; sleep 1; done
res "the old address is dropped once its leases are over" no "$(gw ip -4 addr show dev br-fgw | grep -q 'inet 192.168.50.1/' && echo yes || echo no)"
res "and the page at the new address still works" 200 "$(lc -o /dev/null -w '%{http_code}' https://192.168.60.1:8443/api/router/dhcp)"
lc -d '{"lan_ip":"192.168.50.1","prefix_len":24,"start":"192.168.50.100","end":"192.168.50.250","lease_secs":86400}' https://192.168.60.1:8443/api/router/dhcp >/dev/null
for i in $(seq 20); do gw ip -4 addr show dev br-fgw | grep -q 'inet 192.168.50.1/' && break; sleep 1; done
python3 -c 'import json,sys; p=sys.argv[1]; r=json.load(open(p)); [o.update(until=1) for o in r["old_lans"]]; json.dump(r,open(p,"w"))' $ST/router.json
for i in $(seq 20); do gw ip -4 addr show dev br-fgw | grep -q 'inet 192.168.60.1/' || break; sleep 1; done
NEW=$(lan_dhcp 20); lpc ip route replace default via 192.168.50.1
res "moved back: the device is on 192.168.50.0/24 again" yes "$(echo "$NEW" | grep -qE '^192\.168\.50\.' && echo yes || echo "no ($NEW)")"
LIP=$(lpc ip -4 -o addr show dev l-lan | awk '{sub("/.*","",$4); print $4; exit}')
echo "WAN down and up, Retry Now"
ip -n fgs-rtr link set r-gw down
for i in $(seq 15); do [ "$(lc $L/api/router | J 'd["wan"]["state"]')" = down ] && break; sleep 1; done
sleep 3
WD=$(lc $L/api/router)
res "overview says the WAN is down" down "$(echo "$WD" | J 'd["wan"]["state"]')"
res "down since a real time" yes "$(echo "$WD" | J '"yes" if abs(d["wan"].get("error_since",0) - __import__("time").time()) < 30 else "no"')"
res "no NAT flags while down" "None None" "$(echo "$WD" | J 'str(d["wan"].get("double_nat"))+" "+str(d["wan"].get("cgnat"))')"
ip -n fgs-rtr link set r-gw up
for i in $(seq 30); do [ "$(lc $L/api/router | J 'd["wan"]["state"]')" = up ] && break; sleep 1; done
sleep 3
WU=$(lc $L/api/router)
res "WAN back up" up "$(echo "$WU" | J 'd["wan"]["state"]')"
res "up time counts from when it came back" yes "$(echo "$WU" | J '"yes" if 0 <= d["wan"].get("up_secs",-1) < 40 else "no"')"
res "Retry Now accepted" True "$(lc -d '{"action":"retry"}' $L/api/router/wan | J 'd["retried"]')"
for i in $(seq 20); do [ -n "$(wan_ip eth3)" ] && lpc ping -c1 -W2 10.10.10.1 >/dev/null && break; sleep 1; done
res "WAN has its address after Retry Now" yes "$([ -n "$(wan_ip eth3)" ] && echo yes || echo no)"

echo "Restart in router mode"
gw pkill -x foilgw; gw pkill -x systemd-network; sleep 0.5
gw ip link del br-fgw; gw ip addr flush dev eth3; gw ip addr flush dev eth2
gw nft delete table inet foilgw_router 2>/dev/null
gw sh -c 'rm -rf /run/systemd/netif/*'
gw sysctl -qw net.ipv4.ip_forward=0
netd; sleep 1; serve
for i in $(seq 30); do gw ip -4 -o addr show dev br-fgw 2>/dev/null | grep -q 192.168.50.1 && [ -n "$(wan_ip eth3)" ] && break; sleep 1; done
res "router address back after restart" yes "$(gw ip -4 -o addr show dev br-fgw 2>/dev/null | grep -q 192.168.50.1 && echo yes || echo no)"
res "WAN leased after restart" yes "$([ -n "$(wan_ip eth3)" ] && echo yes || echo no)"
sleep 3
CIP=$(lan_dhcp 25); lpc ip route replace default via 192.168.50.1
res "LAN PC leased after restart" yes "$(case $CIP in 192.168.50.*) echo yes;; *) echo no;; esac)"
res "NAT after restart" ok "$(lpc ping -c1 -W2 10.10.10.1 >/dev/null && echo ok || echo no)"

echo "Router off from the LAN PC"
for i in $(seq 20); do lc -o /dev/null $L/ && break; sleep 0.5; done
llogin $L
R=$(lc -m 60 -d '{"module":"router","on":false}' $L/api/modules); echo "  off: $R"
res "LAN browser sent to the bridge's address" yes "$(case $(echo "$R" | J 'd["redirect"]') in https://10.10.10.*:8443/handoff\?t=*'&to=/settings') echo yes;; *) echo no;; esac)"
for i in $(seq 40); do gw test -e /sys/class/net/br-fgw/brif/eth3 && break; sleep 0.5; done; sleep 5
res "eth3 back in the bridge" "eth2 eth3" "$(gw ls /sys/class/net/br-fgw/brif | sort | xargs)"
CIP=$(lan_dhcp 25); lpc ip route replace default via 10.10.10.1
res "LAN PC back on the upstream network" yes "$(case $CIP in 10.10.10.*) echo yes;; *) echo no;; esac)"
RED=$(echo "$R" | J 'd["redirect"]'); NEW=${RED%%/handoff*}
B=$(for i in $(seq 30); do b=$(wan_ip br-fgw); [ -n "$b" ] && { echo $b; break; }; sleep 1; done)
res "the redirect goes to the bridge's new address" "https://$B:8443" "$NEW"
hc() { lpc curl -sk -m 8 -H 'X-FG: 1' -H 'Content-Type: application/json' -c $ST/hjar -b $ST/hjar "$@"; }
for i in $(seq 20); do [ "$(hc -o /dev/null -w '%{http_code}' $NEW/login)" = 200 ] && break; sleep 0.5; done
H=$(hc -w '\n%{http_code}' "$RED")
res "the ticket signs the browser in" 200 "$(echo "$H" | tail -1)"
res "the ticket page sends it on to Settings" yes "$(echo "$H" | grep -q 'url=/settings' && echo yes || echo no)"
res "signed in at the new address" 200 "$(hc -o /dev/null -w '%{http_code}' $NEW/api/settings)"
res "a used ticket doesn't sign anyone in" 303 "$(lpc curl -sk -m 8 -o /dev/null -w '%{http_code}' "$RED")"
K=$(hc -d '{"module":"router","action":"keep"}' $NEW/api/modules); echo "  keep: $K"
res "router off kept" True "$(echo "$K" | J 'd["kept"]')"
res "bridge files back in /etc" "0 3" "$(gw sh -c 'echo $(ls /run/systemd/network | grep -c foilgw) $(ls /etc/systemd/network | grep -c foilgw)')"
res "no DHCP server on the bridge" no "$(gw ss -Hlun 'sport = :67' | grep -q . && echo yes || echo no)"

orders

echo "networkd log:"; grep -iE 'br-fgw|eth3|eth2' $ST/networkd.log | tail -15 | sed 's/^/  /'
echo "serve log:"; tail -25 $ST/serve.log | sed 's/^/  /'
echo "passed $PASS, failed $FAIL"
[ $FAIL = 0 ]
