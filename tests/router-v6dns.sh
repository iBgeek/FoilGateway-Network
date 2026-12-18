#!/bin/bash
set -u
HERE=$(realpath "$(dirname "$0")")
BIN=$(realpath "${BIN:-$HERE/../target/x86_64-unknown-linux-musl/release/foilgw}")
ST=$(mktemp -d /tmp/fgnet-v6.XXXX)
NS="fgv-rtr fgv-gw fgv-pc fgv-lpc fgv-l2"
PASS=0; FAIL=0
rtr() { ip netns exec fgv-rtr "$@"; }
pc() { ip netns exec fgv-pc "$@"; }
lpc() { ip netns exec fgv-lpc "$@"; }
gw() { nsenter --net=/run/netns/fgv-gw --mount=$ST/mnt/ns env FOILGW_CONF=$ST/gateway.conf FOILGW_STATE=$ST FOILGW_ALLOW_NO_SYSTEMD=1 FOILGW_VETH_PORTS=1 "$@"; }
cleanup() {
  for n in $NS; do ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null; done
  sleep 0.3; for n in $NS; do ip netns del $n 2>/dev/null; done
  umount $ST/mnt/ns 2>/dev/null; umount $ST/mnt 2>/dev/null
}
[ -z "${KEEP:-}" ] && trap cleanup EXIT
for n in $NS; do ip netns del $n 2>/dev/null; ip netns add $n; ip netns exec $n ip link set lo up; done
rtr ip link add rbr type bridge; rtr ip link set rbr up
ip link add eth3 netns fgv-gw type veth peer name r-gw netns fgv-rtr
ip link add p-lan netns fgv-pc type veth peer name r-pc netns fgv-rtr
ip link add eth2 netns fgv-gw type veth peer name l-lan netns fgv-lpc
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
nsenter --net=/run/netns/fgv-gw unshare --mount=$ST/mnt/ns --propagation private sh -c "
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
ip netns add fgv-modem; rtr ip link set r-gw netns fgv-modem; ip netns exec fgv-modem ip link set r-gw up
lpc ip addr add 10.10.10.77/24 dev l-lan
llogin $U
lpc sh -c 'for i in $(seq 40); do ping -c1 -W1 10.10.10.99 >/dev/null 2>&1; done' &
NOISE=$!
MPLAN='{"module":"router","on":true,"plan":{"wan":{"mode":"pppoe","user":"lab"},"lan":{"lan_ip":"10.10.10.1","prefix_len":24,"start":"10.10.10.100","end":"10.10.10.200","lease_secs":3600}}}'
MR=$(lc -m 20 -d "$MPLAN" $U/api/modules); echo "  modem: $MR"
res "old router gone: the bridge's own 10.10.10 network is not a clash" z-pass "$(echo "$MR" | J 'd["field"]')"
kill $NOISE 2>/dev/null; wait $NOISE 2>/dev/null
ip netns exec fgv-modem ip link set r-gw netns fgv-rtr; ip netns del fgv-modem; rtr ip link set r-gw master rbr; rtr ip link set r-gw up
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

echo "IPv6: router adverts name the gateway's link-local address as DNS (bug 60)"
lpc ip addr flush dev l-lan
lpc sysctl -qw net.ipv6.conf.l-lan.disable_ipv6=0
dns_to on
router_to on
RAF=/etc/systemd/network/05-foilgw-bridge.network
res "router mode with IPv6 delegation writes the LAN advert file" yes "$(gw test -s $RAF && echo yes || echo no)"
LL=$(for i in $(seq 20); do a=$(gw ip -6 -o addr show dev br-fgw scope link | awk '{sub("/.*","",$4); print $4; exit}'); [ -n "$a" ] && { echo $a; break; }; sleep 0.5; done)
echo "  gateway LAN link-local: $LL"
res "the LAN bridge has a link-local IPv6 address" yes "$([ -n "$LL" ] && echo yes || echo no)"
for i in $(seq 40); do
  gw ip -6 addr show dev br-fgw | grep -q '2001:db8:60::1/64' || gw ip -6 addr add 2001:db8:60::1/64 dev br-fgw 2>/dev/null
  gw grep -q '^DNS=_link_local' $RAF && break; sleep 1
done
gw sed 's/^/    advert file: /' $RAF | grep -A4 IPv6SendRA
res "with a LAN prefix the advert names the gateway as DNS" yes "$(gw grep -q '^EmitDNS=yes' $RAF && gw grep -q '^DNS=_link_local' $RAF && echo yes || echo no)"
lpc ip -6 addr show dev l-lan scope link | grep -q fe80 || lpc ip -6 addr add fe80::77/64 dev l-lan nodad
RA=$(lpc python3 "$HERE/ra6listen.py" l-lan 25 rdnss); echo "$RA" | sed 's/^/    /'
res "the LAN PC hears an advert from the gateway's link-local" "$LL" "$(echo "$RA" | awk '/^router/{print $2; exit}')"
res "the advert keeps the gateway as default router" yes "$(echo "$RA" | awk '/^router/{print ($4>0)?"yes":"no"; exit}')"
res "the advert's RDNSS is the gateway's link-local" "$LL" "$(echo "$RA" | awk '/^rdnss/{print $2; exit}')"
lpc ip -6 addr show dev l-lan scope link | grep -q fe80 || lpc ip -6 addr add fe80::77/64 dev l-lan nodad
res "the LAN PC has a link-local IPv6 address" yes "$(lpc ip -6 addr show dev l-lan scope link | grep -q fe80 && echo yes || echo no)"
DQ=$(lpc python3 "$HERE/dns6ll.py" "$LL" l-lan foilgateway.local); echo "    $DQ"
res "the gateway answers DNS on its link-local address" "$LL" "$(echo "$DQ" | awk '/^answer/{print $5}')"
signin
R=$(ask -d '{"block_ipv6":true}' $(here)/api/firewall); echo "  block_ipv6 on: $R"
ask -d '{}' $(here)/api/confirm >/dev/null
for i in $(seq 30); do gw grep -q '^RouterLifetimeSec=0' $RAF && gw grep -q '^Announce=no' $RAF && break; sleep 1; done
gw sed 's/^/    blocked advert file: /' $RAF | grep -E 'Announce=|IPv6SendRA|EmitDNS|RouterLifetimeSec'
res "with Block IPv6 on, RA is withdrawn and prefix announcement stops" yes "$(gw grep -q '^RouterLifetimeSec=0' $RAF && gw grep -q '^EmitDNS=no' $RAF && gw grep -q '^Announce=no' $RAF && echo yes || echo no)"
RA=$(lpc python3 "$HERE/ra6listen.py" l-lan 25 withdrawn); echo "$RA" | sed 's/^/    /'
res "with Block IPv6 on, LAN PC hears router lifetime 0" 0 "$(echo "$RA" | awk '/^router/{print $4; exit}')"
res "with Block IPv6 on, LAN PC hears no RDNSS" 0 "$(echo "$RA" | grep -c '^rdnss')"
R=$(ask -d '{"block_ipv6":false}' $(here)/api/firewall); echo "  block_ipv6 off: $R"
ask -d '{}' $(here)/api/confirm >/dev/null
for i in $(seq 30); do
  gw ip -6 addr show dev br-fgw | grep -q '2001:db8:60::1/64' || gw ip -6 addr add 2001:db8:60::1/64 dev br-fgw 2>/dev/null
  gw grep -q '^DNS=_link_local' $RAF && gw grep -q '^Announce=yes' $RAF && break; sleep 1
done
res "with Block IPv6 back off, RA and prefix announcement return" yes "$(gw grep -q '^EmitDNS=yes' $RAF && gw grep -q '^DNS=_link_local' $RAF && gw grep -q '^Announce=yes' $RAF && echo yes || echo no)"
gw ip -6 addr del 2001:db8:60::1/64 dev br-fgw 2>/dev/null
for i in $(seq 40); do gw grep -q '^RouterLifetimeSec=0' $RAF && break; sleep 1; done
res "without a LAN prefix the advert is withdrawn and names no DNS" yes "$(gw grep -q '^RouterLifetimeSec=0' $RAF && gw grep -q '^EmitDNS=no' $RAF && echo yes || echo no)"
RA=$(lpc python3 "$HERE/ra6listen.py" l-lan 25 withdrawn); echo "$RA" | sed 's/^/    /'
res "the LAN PC hears router lifetime 0" 0 "$(echo "$RA" | awk '/^router/{print $4; exit}')"
res "the withdrawn advert carries no RDNSS" 0 "$(echo "$RA" | grep -c '^rdnss')"
grep -E 'IPv6 adverts' $ST/serve.log | sed 's/^/    serve.log: /' | tail -4
echo "passed $PASS, failed $FAIL"
[ $FAIL = 0 ]

