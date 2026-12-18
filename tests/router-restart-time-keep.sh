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
. "$HERE/lib/sandboxed.sh"
sandbox_write || FAIL=$((FAIL+1))
serve() { serve_sandboxed; }
[ -n "${GEO_FILES:-}" ] && mkdir -p $ST/geo && cp "$GEO_FILES"/geo4.bin "$GEO_FILES"/geo6.bin $ST/geo/ && echo "  location database: $(du -sh $ST/geo | cut -f1) from $GEO_FILES"
serve; for i in $(seq 150); do gw ss -ltnH 2>/dev/null | grep -q ":8443 " && break; sleep 0.1; done
for i in $(seq 40); do grep -q 'settings port bound' $ST/serve.log && break; sleep 0.5; done
sed 's/^/    serve.log: /' $ST/serve.log | head -25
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

echo "Restart to first DHCP offer (router mode, plain restart, bug 21)"
ms() { echo $(( $(date +%s%N) / 1000000 )); }
DPROBE='
import socket,struct,time,os,sys
iface,out=sys.argv[1:3]
mac=bytes.fromhex(open("/sys/class/net/%s/address"%iface).read().strip().replace(":",""))
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1)
s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,iface.encode());s.bind(("0.0.0.0",68));s.settimeout(0.1)
end=time.time()+30
while time.time()<end:
    xid=os.urandom(4);p=bytearray(236);p[0:3]=b"\x01\x01\x06";p[4:8]=xid;p[10]=0x80;p[28:34]=mac
    s.sendto(bytes(p)+bytes([99,130,83,99,53,1,1,255]),("255.255.255.255",67))
    t=time.time()+0.1
    while time.time()<t:
        try: r,_=s.recvfrom(1500)
        except socket.timeout: break
        if len(r)>240 and r[0]==2 and r[4:8]==xid:
            open(out,"w").write("%d\n"%(time.time()*1000));sys.exit(0)
open(out,"w").write("never\n")
'
gen() { grep -o '0x00fffffc != 0x[0-9a-f]*' | head -1 | sed 's/.*!= //'; }
marks() { MA=$(gw cat /run/foilgateway/applied.nft 2>/dev/null | gen); MN=$(gw cat /run/foilgateway/applied.nft.next 2>/dev/null | gen); MK=$(gw nft list chain inet foilgateway pass 2>/dev/null | gen); }
for r in 1 2 3; do
  quiet=0; checks=0; prev=""
  while [ $checks -lt 120 ] && [ $quiet -lt 6 ]; do
    marks; checks=$((checks+1)); cur="$MA|$MN|$MK|$(grep -c '^rules:' $ST/serve.log)"
    if [ -n "$MA" ] && [ "$MA" = "$MK" ] && [ -z "$MN" ] && [ "$cur" = "$prev" ]; then quiet=$((quiet+1)); else quiet=0; fi
    prev=$cur; sleep 0.5
  done
  echo "SETTLE $r: $([ $quiet -ge 6 ] && echo settled || echo NOT-settled) after $checks checks, marker=$MA next=${MN:-none} kernel=$MK"
  marks; B_MA=$MA; B_MN=$MN; B_MK=$MK
  gw pkill -x foilgw; for i in $(seq 100); do gw pgrep -x foilgw >/dev/null || break; sleep 0.05; done
  sleep 0.5; cp $ST/serve.log "${SHOTS:-/tmp}/serve-before-restart$r.log"; gw nft list ruleset 2>/dev/null | md5sum > "${SHOTS:-/tmp}/ruleset-before-restart$r.md5"; : > $ST/serve.log; rm -f $ST/offer
  lpc python3 -c "$DPROBE" l-lan $ST/offer & PP=$!
  sleep 0.3; t0=$(ms); serve
  wait $PP
  off=$(cat $ST/offer); [ "$off" = never ] && d=never || d=$(( off - t0 ))
  echo "RESTART_DHCP_MS $r offer=$d"
  grep -E '^(startup:|rules:)' $ST/serve.log | grep -E 'begin|location|port bound|warm|DNS started|jobs started|router tick|accepting|rules loaded|kernel still' | sed 's/^/    /'
  res "restart $r: DHCP offers again within 30 s" yes "$([ "$d" != never ] && echo yes || echo no)"
  cp $ST/serve.log "${SHOTS:-/tmp}/serve-restart$r.log"
  res "restart $r: warm path under the service sandbox (bug 29)" yes "$(grep -q 'kernel still has the rules' $ST/serve.log && echo yes || echo no)"
  if ! grep -q 'kernel still has the rules' $ST/serve.log; then marks; echo "COLD_REASON $r: at the kill marker=${B_MA:-none} next=${B_MN:-none} kernel=${B_MK:-none}; the new run could adopt neither marker; now marker=${MA:-none} kernel=${MK:-none}"; grep -E '^rules:|slow job' "${SHOTS:-/tmp}/serve-before-restart$r.log" | tail -4 | sed 's/^/    before kill: /'; fi
done
if [ -n "${GEO_FILES:-}" ]; then
  echo "Location database and country blocks after a restart"
  llogin $L
  gl=""; for i in $(seq 60); do gl=$(lc $L/api/firewall | J 'd["geo"]["loaded"]'); [ "$gl" = True ] && break; sleep 0.5; done
  res "location database loaded after the restarts (background open finished)" True "$gl"
  gw pkill -x foilgw; for i in $(seq 100); do gw pgrep -x foilgw >/dev/null || break; sleep 0.05; done
  python3 -c "import json,sys; p=sys.argv[1]; d=json.load(open(p)); d['geo']=True; d['countries']=['NZ']; json.dump(d,open(p,'w'))" $ST/policy.json
  : > $ST/serve.log; serve
  n=0; for i in $(seq 120); do n=$(gw nft list set inet foilgateway country4 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | wc -l); [ "$n" -gt 0 ] && break; sleep 0.5; done
  echo "  country4 addresses in the kernel set: $n"; grep -E '^startup: (location|rules loaded)' $ST/serve.log | sed 's/^/    /'
  res "country blocking loads from the location database (NZ ranges in the kernel set)" yes "$([ "$n" -gt 100 ] && echo yes || echo no)"
  llogin $L
  res "location database loaded with country blocking on" True "$(lc $L/api/firewall | J 'd["geo"]["loaded"]')"
fi
res "LAN PC still reaches out after the restarts" ok "$(lpc ping -c1 -W2 10.10.10.1 >/dev/null && echo ok || echo no)"
echo "passed $PASS, failed $FAIL"
[ $FAIL = 0 ]
