ST=$(mktemp -d /tmp/fgnet-nd.XXXX)
NS="fgn-rtr fgn-gw fgn-pc fgn-lpc"
PASS=0; FAIL=0
rtr() { ip netns exec fgn-rtr "$@"; }
pc() { ip netns exec fgn-pc "$@"; }
lpc() { ip netns exec fgn-lpc "$@"; }
gw() { nsenter --net=/run/netns/fgn-gw --mount=$ST/mnt/ns env FOILGW_CONF=$ST/gateway.conf FOILGW_STATE=$ST FOILGW_ALLOW_NO_SYSTEMD=1 FOILGW_VETH_PORTS=1 "$@"; }
cleanup() {
  for n in $NS; do ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null; done
  sleep 0.3; for n in $NS; do ip netns del $n 2>/dev/null; done
  umount $ST/mnt/ns 2>/dev/null; umount $ST/mnt 2>/dev/null
}
[ -z "${KEEP:-}" ] && trap cleanup EXIT
for n in $NS; do ip netns del $n 2>/dev/null; ip netns add $n; ip netns exec $n ip link set lo up; done
rtr ip link add rbr type bridge; rtr ip link set rbr up
ip link add eth3 netns fgn-gw type veth peer name r-gw netns fgn-rtr
ip link add p-lan netns fgn-pc type veth peer name r-pc netns fgn-rtr
ip link add eth2 netns fgn-gw type veth peer name l-lan netns fgn-lpc
for p in r-gw r-pc; do rtr ip link set $p master rbr; rtr ip link set $p up; done
rtr ip addr add 10.10.10.1/24 dev rbr
pc ip addr add 10.10.10.42/24 dev p-lan; pc ip link set p-lan up
lpc ip link set l-lan up
sysctl -qw net.netfilter.nf_log_all_netns=1 2>/dev/null
GWMAC=$(ip netns exec fgn-gw cat /sys/class/net/eth3/address); RESV=10.10.10.3
rtr python3 -u "$HERE/router.py" rbr 10.10.10.1 "$GWMAC=$RESV" >$ST/router.log 2>&1 &
lpc python3 -m http.server 3389 --bind 0.0.0.0 </dev/null >/dev/null 2>&1 &

mkdir -p $ST/mnt; mount --bind $ST/mnt $ST/mnt; mount --make-private $ST/mnt; touch $ST/mnt/ns
mkdir -p $ST/etcnet
nsenter --net=/run/netns/fgn-gw unshare --mount=$ST/mnt/ns --propagation private sh -c "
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
c -o /dev/null -d '{"lan":["eth2"],"wan":"eth3","safety":true,"safety_hosts":"10.10.10.42","admin_port":8443,"step":"Review"}' $U/api/setup/state
echo "Apply from the router side"
c -m 15 -o $ST/apply.json -d "{}" $U/api/setup; echo "  apply: $(cat $ST/apply.json)"
grep -q pending $ST/apply.json 2>/dev/null || { FAIL=$((FAIL+1)); echo "  FAIL apply answered"; }
KEPT=no
for i in $(seq 50); do
  r=$(c $U/api/setup/confirm -X POST 2>/dev/null)
  case $r in *'"kept":true'*) KEPT=yes; break;; esac
  sleep 1
done
echo "  confirm after ${i}s: $r"
res "browser on the router side confirmed on the same address" yes $KEPT
res "bridge is up" yes "$(gw test -d /sys/class/net/br-fgw/bridge && echo yes || echo no)"
res "kept bridge asks with its MAC" yes "$(gw grep -q '^ClientIdentifier=mac' /etc/systemd/network/05-foilgw-bridge.network && echo yes || echo no)"
for i in $(seq 30); do [ "$(wan_ip br-fgw)" = "$RESV" ] && break; sleep 1; done
BRIP=$(wan_ip br-fgw)
res "after the confirm, bridge moves to the router's MAC reservation" "$RESV" "$BRIP"
if [ "$BRIP" != "$RESV" ]; then
  echo "  diag: br-fgw $(gw ip -o link show br-fgw 2>&1 | awk '{print $2, $9, $(NF-2)}') eth3 mac $GWMAC"
  gw ip -o addr show 2>&1 | sed 's/^/  diag addr: /'
  tail -n 30 $ST/router.log | sed 's/^/  diag router: /'
  grep -E 'br-fgw|DHCP|dhcp|eth3' $ST/networkd.log | tail -n 40 | sed 's/^/  diag networkd: /'
  grep -E 'bridge|networkctl' $ST/serve.log | tail -n 20 | sed 's/^/  diag serve: /'
  gw cat /etc/systemd/network/05-foilgw-bridge.network 2>&1 | sed 's/^/  diag file: /'
fi
IP0=$(wan_ip br-fgw)
res "eth3 has no address of its own" "" "$(wan_ip eth3)"
res "networkd files moved to /etc" "0 3" "$(gw sh -c 'echo $(ls /run/systemd/network | grep -c foilgw) $(ls /etc/systemd/network | grep -c foilgw)')"

sleep 2
CIP=$(lpc python3 "$HERE/dhcpc.py" l-lan 15); lpc ip route replace default via 10.10.10.1 2>/dev/null
echo "LAN PC $CIP"
resolve() { "$1" python3 -c "
import socket,struct,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3)
q=b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'+b''.join(bytes([len(x)])+x.encode() for x in '$3'.split('.'))+b'\x00\x00\x01\x00\x01'
s.sendto(q,('$2',53))
try: r=s.recv(512); print(socket.inet_ntoa(r[-4:]) if r[7] else 'nx')
except Exception: print('blocked')"; }
