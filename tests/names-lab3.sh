#!/bin/bash
set -u
HERE=$(realpath "$(dirname "$0")")
BIN=$(realpath "${BIN:-$HERE/../target/x86_64-unknown-linux-musl/release/foilgw}")
ST=$(mktemp -d /tmp/fgnet-nm.XXXX)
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
  rm -rf /etc/netns/fgs-lpc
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

PLAN='{"module":"router","on":true,"plan":{"wan":{"mode":"dhcp","ipv6":"pd"},"lan":{"lan_ip":"192.168.50.1","prefix_len":24,"start":"192.168.50.100","end":"192.168.50.200","lease_secs":3600}}}'
echo "Local names from DHCP leases (bug 47)"
router_to on
dns_to on
G=192.168.50.1
A() { lpc python3 "$HERE/dnsa.py" $G "$1" | grep -v '^rcode' | sort | xargs; }
lease_as() { lpc ip addr flush dev l-lan; lpc env DHCPC_HOST="$1" python3 "$HERE/dhcpc-host.py" l-lan 25; }
MACA=$(lpc cat /sys/class/net/l-lan/address)
A1=$(lease_as Tony-Carbon); lpc ip route replace default via $G
echo "  Wi-Fi adapter $MACA leased $A1"
res "the first adapter got a lease" yes "$(case $A1 in 192.168.50.*) echo yes;; *) echo no;; esac)"
for i in $(seq 30); do [ "$(A tony-carbon)" = "$A1" ] && break; sleep 1; done
res "one name, Wi-Fi adapter: exactly one A record, its lease" "$A1" "$(A tony-carbon)"
lpc ip link set l-lan down; lpc ip link set l-lan address 02:1a:c5:ff:2b:10; lpc ip link set l-lan up
A2=$(lease_as Tony-Carbon); lpc ip route replace default via $G
echo "  wired adapter 02:1a:c5:ff:2b:10 leased $A2 (Wi-Fi lease $A1 still live)"
res "the wired adapter got its own lease" yes "$(case $A2 in 192.168.50.*) [ "$A2" != "$A1" ] && echo yes || echo no;; *) echo no;; esac)"
for i in $(seq 30); do [ "$(A tony-carbon)" = "$A2" ] && break; sleep 1; done
res "moved to wired: exactly one A record, the new lease" "$A2" "$(A tony-carbon)"
res "the old Wi-Fi address is no longer answered" no "$(A tony-carbon | tr ' ' '\n' | grep -qx "$A1" && echo yes || echo no)"
for i in $(seq 10); do signin; DJ=$(ask $(here)/api/devices); echo "$DJ" | grep -q '"hostname": *"Tony-Carbon"' && break; sleep 1; done
res "the device list learned the wired adapter's DHCP hostname" Tony-Carbon "$(echo "$DJ" | python3 -c "import json,sys; d=json.load(sys.stdin); L=d if isinstance(d,list) else d.get('devices',[]); print(next((x.get('hostname','') for x in L if x.get('mac','').lower()=='02:1a:c5:ff:2b:10'),'missing'))" 2>&1 | tail -1)"
res "name.lan answers the same single address" "$A2" "$(A tony-carbon.lan)"
res "the local answer is not sent upstream (NOERROR from the gateway)" "rcode 0" "$(lpc python3 "$HERE/dnsa.py" $G tony-carbon | head -1)"
echo "Local CNAME records (bug 114)"
mkdir -p /etc/netns/fgs-lpc; echo "nameserver $G" > /etc/netns/fgs-lpc/resolv.conf
rec() { signin; local u=$(here) R; R=$(ask -d "$1" $u/api/dns/records); ask -d '{}' $u/api/confirm >/dev/null; echo "$R"; }
R1=$(rec '{"action":"record_add","name":"nas.home","type":"A","answer":"192.168.50.77"}'); echo "  nas.home A: $R1"
R2=$(rec '{"action":"record_add","name":"alias.home","type":"CNAME","answer":"nas.home"}'); echo "  alias.home CNAME: $R2"
R3=$(rec '{"action":"record_add","name":"pc.home","type":"CNAME","answer":"tony-carbon"}'); echo "  pc.home CNAME: $R3"
for i in $(seq 20); do [ "$(A alias.home)" = 192.168.50.77 ] && break; sleep 1; done
res "a CNAME to a local A record answers with the address too" 192.168.50.77 "$(A alias.home)"
res "a LAN client resolves the alias through its own resolver (getent hosts)" 192.168.50.77 "$(lpc getent hosts alias.home | awk '{print $1}' | sort -u | xargs)"
res "a CNAME to a leased name answers with that device's lease" "$A2" "$(A pc.home)"
res "a LAN client resolves the leased-name alias (getent hosts)" "$A2" "$(lpc getent ahostsv4 pc.home | awk '{print $1}' | sort -u | xargs)"
R4=$(rec '{"action":"record_add","name":"loop.home","type":"CNAME","answer":"loop.home"}')
res "a CNAME for itself is refused" yes "$(echo "$R4" | grep -q "for itself" && echo yes || echo no)"
R5=$(rec '{"action":"record_add","name":"nas2.home","type":"CNAME","answer":"alias.home"}')
R6=$(rec '{"action":"record_add","name":"alias2.home","type":"CNAME","answer":"nas2.home"}')
for i in $(seq 20); do [ "$(A alias2.home)" = 192.168.50.77 ] && break; sleep 1; done
res "a three-hop local chain still answers the address" 192.168.50.77 "$(A alias2.home)"
echo "passed $PASS, failed $FAIL"
[ $FAIL -eq 0 ]
