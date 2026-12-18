#!/bin/bash
set -u
HERE=$(realpath "$(dirname "$0")")
BIN=$(realpath "${BIN:-$HERE/../target/x86_64-unknown-linux-musl/release/foilgw}")
. "$HERE/lib/bridge-lab.sh"
J() { python3 -c "import json,sys
try: d=json.load(sys.stdin)
except Exception: print(''); sys.exit()
print($1)"; }
ljar() { lpc curl -sk -m 8 -H 'X-FG: 1' -H 'Content-Type: application/json' -c $ST/ljar -b $ST/ljar "$@"; }
llogin() { ljar -o /dev/null -d '{"user":"admin","password":"correct horse 42"}' "$1/api/login"; }
gwapi() { gw curl -sk -m 20 -H 'X-FG: 1' -H 'Content-Type: application/json' -c $ST/gjar -b $ST/gjar "$@"; }
OLD=https://10.10.10.3:8443 NEWU=https://10.10.10.1:8443

echo "Tony's start: fixed 10.10.10.3, DNS module on"
UP='{"id":"rt","name":"Router","proto":"plain","ip":"10.10.10.1","tls_name":"","path":"","on":true}'
gw pkill -x foilgw; sleep 1
printf '{"mode":"normal","dns_on":true,"dns":{"upstreams":[%s],"dnssec":false,"records":[]}}' "$UP" > $ST/policy.json
serve; for i in $(seq 40); do gw nft list table inet foilgateway_dns >/dev/null 2>&1 && break; sleep 0.5; done
gwapi -o /dev/null -d '{"user":"admin","password":"correct horse 42"}' https://127.0.0.1:8443/api/login
gwapi -o /dev/null -d '{"action":"address","ip_mode":"fixed","ip":"10.10.10.3","mask":"255.255.255.0","gateway":"10.10.10.1","dns":""}' https://127.0.0.1:8443/api/settings
for i in $(seq 30); do [ "$(wan_ip br-fgw)" = 10.10.10.3 ] && break; sleep 1; done
gwapi -o /dev/null -d '{}' https://127.0.0.1:8443/api/confirm
res "start: bridge on the fixed 10.10.10.3" 10.10.10.3 "$(wan_ip br-fgw)"
lpc ip addr flush dev l-lan; lpc ip addr add 10.10.10.77/24 dev l-lan; lpc ip route replace default via 10.10.10.1
res "start: the PC's DNS (10.10.10.3) answers through the old router" 10.10.10.1 "$(resolve lpc 10.10.10.3 router.test)"

echo "Old router unplugged, modem on the WAN port"
rtr pkill -f router.py; sleep 0.5
rtr ip addr flush dev rbr; rtr ip addr add 192.168.100.1/24 dev rbr
pc ip addr flush dev p-lan
rtr python3 -u "$HERE/router.py" rbr 192.168.100.1 >>$ST/router.log 2>&1 &
sleep 1
for i in $(seq 20); do ljar -o /dev/null $OLD/ && break; sleep 0.5; done
llogin $OLD
PLAN='{"module":"router","on":true,"plan":{"wan":{"mode":"dhcp","ipv6":"off"},"lan":{"lan_ip":"10.10.10.1","prefix_len":24,"start":"10.10.10.100","end":"10.10.10.200","lease_secs":3600,"dns_ip":"10.10.10.3"}}}'
R=$(ljar -m 60 -d "$PLAN" $OLD/api/modules); echo "  router on: $R"
res "Router on with 10.10.10.1 accepted" True "$(echo "$R" | J 'str(d.get("pending"))')"
res "the browser is sent to 10.10.10.1" yes "$(case $(echo "$R" | J 'd.get("redirect","")') in $NEWU/*) echo yes;; *) echo no;; esac)"
for i in $(seq 20); do ljar -o /dev/null $NEWU/ && break; sleep 0.5; done
for i in $(seq 5); do
  llogin $NEWU
  K=$(ljar -d '{"module":"router","action":"keep"}' $NEWU/api/modules)
  case $K in *'sign in'*) sleep 2;; *) break;; esac
done
echo "  keep: $K"
res "kept from the PC at 10.10.10.1" True "$(echo "$K" | J 'str(d.get("kept"))')"

check() {
  local W=$(gw ip -4 -o addr show dev eth3 | awk '{sub("/.*","",$4); print $4; exit}')
  echo "  $1: br-fgw $(gw ip -4 -br addr show dev br-fgw | awk '{$1=$2="";print}' | xargs), eth3 $W, routes: $(gw ip -4 route | tr '\n' ';')"
  res "$1: LAN side is 10.10.10.1" yes "$(gw ip -4 -o addr show dev br-fgw | grep -q ' 10.10.10.1/24' && echo yes || echo no)"
  res "$1: WAN leased from the modem" yes "$(case $W in 192.168.100.*) echo yes;; *) echo no;; esac)"
  res "$1: gateway's default route goes to the modem" "via 192.168.100.1 dev eth3" "$(gw ip -4 route show default | awk '{print $2,$3,$4,$5; exit}')"
  res "$1: no route left pointing at the old router" no "$(gw ip -4 route | grep -q 'via 10.10.10.1' && echo yes || echo no)"
  res "$1: gateway reaches the modem" ok "$(gw ping -c1 -W2 192.168.100.1 >/dev/null 2>&1 && echo ok || echo no)"
  res "$1: the hand-set PC reaches the internet side" ok "$(lpc ping -c1 -W2 192.168.100.1 >/dev/null && echo ok || echo no)"
  res "$1: the PC's DNS 10.10.10.3 answers, through the modem" 192.168.100.1 "$(resolve lpc 10.10.10.3 router.test)"
  res "$1: DNS on 10.10.10.1 answers, through the modem" 192.168.100.1 "$(resolve lpc 10.10.10.1 router.test)"
  res "$1: names resolve" 1.1.1.1 "$(resolve lpc 10.10.10.1 one.test)"
  local d=$(lpc sh -c 'ip addr flush dev l-lan; env DHCPC_DNS=1 python3 '"$HERE"'/dhcpc.py l-lan 20')
  echo "  $1: DHCP device got: $(echo $d | xargs)"
  res "$1: DHCP device gets a 10.10.10 address" yes "$(echo "$d" | grep -qE '^10\.10\.10\.(1[0-9][0-9]|200)' && echo yes || echo no)"
  res "$1: DHCP device is handed the gateway's DNS" "dns 10.10.10.3" "$(echo "$d" | grep '^dns')"
  lpc ip addr flush dev l-lan; lpc ip addr add 10.10.10.77/24 dev l-lan; lpc ip route replace default via 10.10.10.1
  for i in $(seq 10); do ljar -o /dev/null $NEWU/ && break; sleep 0.5; done
  llogin $NEWU
  local S=$(ljar $NEWU/api/settings) T=$(ljar $NEWU/api/status)
  echo "  $1: settings address: $(echo "$S" | J 'json.dumps({k:d["cfg"].get(k) for k in ("ip_mode","fixed","router_lan_ip")})')"
  res "$1: Settings shows 10.10.10.1 as the router LAN IP" 10.10.10.1 "$(echo "$S" | J 'd["cfg"].get("router_lan_ip")')"
  res "$1: Settings shows 10.10.10.3 as the DNS address" 10.10.10.3 "$(echo "$S" | J 'd["cfg"].get("router_dns_ip")')"
  res "$1: Settings marks the gateway address as not used" False "$(echo "$S" | J 'str(d["cfg"].get("address_used"))')"
  gwapi -o /dev/null -d '{"user":"admin","password":"correct horse 42"}' https://127.0.0.1:8443/api/login
  A=$(gwapi -d '{"action":"address","ip_mode":"dhcp"}' https://127.0.0.1:8443/api/settings)
  echo "  $1: address change answer: $A"
  res "$1: changing the gateway address is refused in Router mode" yes "$(case $A in *'Router mode'*) echo yes;; *) echo no;; esac)"
  D=$(gwapi https://127.0.0.1:8443/api/router/dhcp)
  res "$1: the DHCP page shows the DNS address" 10.10.10.3 "$(echo "$D" | J 'd.get("dns_ip")')"
  B=$(echo "$D" | J 'json.dumps({k: d[k] for k in ("lan_ip","prefix_len","start","end","lease_secs")} | {"dns_ip": "10.10.10.150"})')
  E=$(gwapi -d "$B" https://127.0.0.1:8443/api/router/dhcp)
  res "$1: a DNS address inside the DHCP range is refused on its field" dns_ip "$(echo "$E" | J 'd.get("field")')"
  res "$1: Router on, DNS on, ports match" "True on True" "$(echo "$S" | J 'str(d["modules"]["router"]["on"])+" "+d["modules"]["router"]["state"]+" "+str(d["modules"]["dns"]["on"])')"
  res "$1: DNS module running" running "$(echo "$S" | J 'd["modules"]["dns"]["state"]')"
  res "$1: dashboard says it's in the traffic path" True "$(echo "$T" | J 'str(d.get("in_path"))')"
  res "$1: nothing waiting to be kept" "no no" "$(gw sh -c "test -e $ST/router-switch.json && echo yes || echo no; test -e $ST/pending-undo.json && echo yes || echo no" | xargs)"
}
check "kept"
[ -z "${CHROME:-}" ] && CHROME=$(ls /workspace/labtools/chrome-headless-shell/*/chrome-headless-shell-linux64/chrome-headless-shell 2>/dev/null | tail -1) && export CHROME
echo "Browser on the PC at 10.10.10.77"
SHOTS=${SHOTS:-/tmp/rdns-shots}; mkdir -p $SHOTS
B=$(lpc env HOME=/tmp XDG_CONFIG_HOME=/tmp XDG_CACHE_HOME=/tmp NODE_PATH=${NODE_PATH:-/tmp/pt/node_modules} node "$HERE/router-dns-ui.js" $NEWU admin "correct horse 42" $SHOTS 2>&1)
echo "$B" | grep -v '^SHOT ' | sed 's/^/    /'
echo "$B" | grep '^SHOT ' || true
res "the Router-mode DNS pages work in a browser" 0 "$(echo "$B" | grep -c '^FAIL')"
if [ -n "${BROWSER_ONLY:-}" ]; then echo "passed $PASS, failed $FAIL"; exit 0; fi
RB=$(gw grep -E '^rollback_secs' $ST/gateway.conf | awk -F= '{print $2+0}'); RB=${RB:-180}
echo "Waiting out the ${RB}s undo window"; sleep $((RB+10))
check "after the undo window"

echo "Power cut"
gw pkill -x foilgw; gw pkill -x systemd-network; sleep 0.5
gw sh -c 'rm -rf /run/systemd/network/04-foilgw-* /run/systemd/netif/*'
gw ip link del br-fgw; gw ip addr flush dev eth3; gw ip addr flush dev eth2
gw nft delete table inet foilgw_router 2>/dev/null; gw nft delete table inet foilgateway_dns 2>/dev/null
gw sysctl -qw net.ipv4.ip_forward=0
netd; sleep 1; serve
for i in $(seq 60); do gw ip -4 -o addr show dev br-fgw 2>/dev/null | grep -q ' 10.10.10.1/' && gw ip -4 route show default | grep -q 192.168.100.1 && break; sleep 1; done
T0=$(date +%s.%N)
for i in $(seq 300); do [ "$(gw sysctl -n net.ipv4.ip_forward)" = 1 ] && gw nft list table inet foilgw_router >/dev/null 2>&1 && grep -q 'startup: jobs started' $ST/serve.log && break; sleep 0.1; done
echo "  forwarding and router rules ready $(awk -v a=$T0 -v b=$(date +%s.%N) 'BEGIN{printf "%.1f", b-a}') s after the address and route"
grep -E '^startup: (begin|rules loaded|jobs started|settings page accepting)' $ST/serve.log | tail -4 | sed 's/^/    /'
sleep 3
check "after the power cut"
echo "serve log:"; tail -12 $ST/serve.log | sed 's/^/  /'
echo "passed $PASS, failed $FAIL"
[ $FAIL = 0 ]
