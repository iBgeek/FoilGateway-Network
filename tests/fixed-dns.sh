#!/bin/bash
set -u
HERE=$(realpath "$(dirname "$0")")
BIN=$(realpath "${BIN:-$HERE/../target/x86_64-unknown-linux-musl/release/foilgw}")
. "$HERE/lib/bridge-lab.sh"
echo "DNS module on, then a fixed address"
UP='{"id":"rt","name":"Router","proto":"plain","ip":"10.10.10.1","tls_name":"","path":"","on":true}'
gw pkill -x foilgw; sleep 1
printf '{"mode":"normal","dns_on":true,"dns":{"upstreams":[%s],"dnssec":false,"records":[]}}' "$UP" > $ST/policy.json
serve
for i in $(seq 40); do gw nft list table inet foilgateway_dns >/dev/null 2>&1 && break; sleep 0.5; done
res "DNS module catching" y "$(gw nft list table inet foilgateway_dns >/dev/null 2>&1 && echo y || echo n)"
res "before: LAN PC asks the router's address" 1.1.1.1 "$(resolve lpc 10.10.10.1 one.test)"
res "before: LAN PC asks the gateway at its DHCP address" 1.1.1.1 "$(resolve lpc $IP0 one.test)"
NEW=10.10.10.150
gw curl -sk -m 10 -H "X-FG: 1" -H "Content-Type: application/json" -c $ST/gjar -b $ST/gjar -o /dev/null -d '{"user":"admin","password":"correct horse 42"}' https://127.0.0.1:8443/api/login
gw curl -sk -m 20 -H 'X-FG: 1' -H 'Content-Type: application/json' -b $ST/gjar -c $ST/gjar -o $ST/addr.json -w '%{http_code}\n' -d "{\"action\":\"address\",\"ip_mode\":\"fixed\",\"ip\":\"$NEW\",\"mask\":\"255.255.255.0\",\"gateway\":\"10.10.10.1\",\"dns\":\"\"}" https://127.0.0.1:8443/api/settings
echo "  address answer: $(cat $ST/addr.json)"
for i in $(seq 30); do [ "$(wan_ip br-fgw)" = "$NEW" ] && break; sleep 1; done
res "bridge has the fixed address" $NEW "$(wan_ip br-fgw)"
echo "  addresses: $(gw ip -4 -br addr show br-fgw)"; echo "  routes: $(gw ip route | tr '\n' ';')"
echo "  pending file:"; gw sh -c 'cat /run/systemd/network/*pending* 2>&1' | sed 's/^/    /'
sleep 3
res "gateway reaches the router" ok "$(gw ping -c1 -W2 10.10.10.1 >/dev/null 2>&1 && echo ok || echo no)"
res "fixed: LAN PC asks the router's address" 1.1.1.1 "$(resolve lpc 10.10.10.1 one.test)"
res "fixed: the old DHCP address is given back to the router" 0 "$(gw ip -4 -o addr show br-fgw | grep -c " $IP0/")"
res "fixed: nobody answers at the old address (no address clash)" blocked "$(resolve lpc $IP0 one.test)"
res "fixed: LAN PC asks the new address" 1.1.1.1 "$(resolve lpc $NEW one.test)"
res "fixed: DNS module still catching" y "$(gw nft list table inet foilgateway_dns >/dev/null 2>&1 && echo y || echo n)"
python3 - <<PY
import sqlite3
try:
    c=sqlite3.connect('$ST/dns/queries.db')
    print("  query log:", c.execute("select result,why,count(*) from q group by 1,2").fetchall())
except Exception as e: print("  query log:",e)
PY
echo "serve log:"; tail -8 $ST/serve.log | sed 's/^/  /'
echo "networkd log:"; grep -iE 'br-fgw' $ST/networkd.log | tail -8 | sed 's/^/  /'
echo "passed $PASS, failed $FAIL"
