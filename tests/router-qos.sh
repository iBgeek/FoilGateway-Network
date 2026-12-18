#!/bin/bash
set -u
HERE=$(realpath "$(dirname "$0")")
NS="fq-gw fq-mid fq-isp fq-pc fq-pc2"
PASS=0; FAIL=0
res() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); echo "  ok   $1"; else FAIL=$((FAIL+1)); echo "  FAIL $1 (expected $2, got $3)"; fi; }
cleanup() { for n in $NS; do ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null; done; sleep 0.3; for n in $NS; do ip netns del $n 2>/dev/null; done; }
cleanup; [ -z "${KEEP:-}" ] && trap cleanup EXIT
for n in $NS; do ip netns add $n; ip -n $n link set lo up; done
gw() { ip netns exec fq-gw "$@"; }
mid() { ip netns exec fq-mid "$@"; }
isp() { ip netns exec fq-isp "$@"; }
ip link add eth0 netns fq-gw type veth peer name m-gw netns fq-mid
ip link add m-isp netns fq-mid type veth peer name isp0 netns fq-isp
ip link add eth2 netns fq-gw type veth peer name e0 netns fq-pc
ip link add eth3 netns fq-gw type veth peer name e0 netns fq-pc2
mid ip link add mbr type bridge
for p in m-gw m-isp; do mid ip link set $p master mbr; mid ip link set $p up; done; mid ip link set mbr up
mid tc qdisc add dev m-gw root tbf rate 20mbit burst 20k limit 2500000
mid tc qdisc add dev m-isp root tbf rate 10mbit burst 20k limit 1250000
gw ip link add br-fgw type bridge
for l in eth2 eth3; do gw ip link set $l master br-fgw; gw ip link set $l up; done
gw ip link set eth0 up; gw ip link set br-fgw up
gw ip addr add 203.0.113.9/24 dev eth0; gw ip addr add 192.168.50.1/24 dev br-fgw
gw ip route add default via 203.0.113.1; gw sysctl -qw net.ipv4.ip_forward=1
isp ip link set isp0 up; isp ip addr add 203.0.113.1/24 dev isp0
isp ip route add 192.168.50.0/24 via 203.0.113.9
MAC=02:00:00:00:00:64
ip -n fq-pc link set e0 address $MAC; ip -n fq-pc2 link set e0 address 02:00:00:00:00:65
for n in fq-pc fq-pc2; do ip -n $n link set e0 up; done
ip -n fq-pc addr add 192.168.50.100/24 dev e0; ip -n fq-pc2 addr add 192.168.50.101/24 dev e0
for n in fq-pc fq-pc2; do ip -n $n route add default via 192.168.50.1; done
isp python3 -u - >/tmp/fq-server.log 2>&1 <<'PY' &
import http.server, socketserver, urllib.parse
Z = bytes(65536)
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        q = urllib.parse.urlparse(self.path)
        if q.path == "/__down":
            n = int(urllib.parse.parse_qs(q.query).get("bytes", ["0"])[0])
            self.send_response(200); self.send_header("Content-Length", str(n)); self.end_headers()
            try:
                while n > 0:
                    k = min(n, len(Z)); self.wfile.write(Z[:k]); n -= k
            except Exception: pass
        else:
            self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        try:
            while n > 0:
                b = self.rfile.read(min(n, 65536))
                if not b: break
                n -= len(b)
        except Exception: pass
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S(("0.0.0.0", 8080), H).serve_forever()
PY
isp nft -f - <<'NFT'
table ip seen {
  counter ef_from_pc2 {}
  counter af41 {}
  counter ef {}
  counter cs1 {}
  counter cs0 {}
  chain in {
    type filter hook prerouting priority 0; policy accept;
    ip saddr 192.168.50.101 ip dscp ef counter name ef_from_pc2
    ip dscp af41 counter name af41
    ip dscp ef counter name ef
    ip dscp cs1 counter name cs1
    ip dscp cs0 counter name cs0
  }
}
NFT
for i in $(seq 100); do isp ss -ltnH 2>/dev/null | grep -q ":8080 " && break; sleep 0.1; done
res "lab line works" 0 "$(gw curl -s -o /dev/null -m 5 http://203.0.113.1:8080/x; echo $?)"

echo "The gateway's checks, speed test and shaping"
gw env FGW_QOS_UP=eth0 FGW_QOS_MAC=$MAC FOILGW_QOS_URL=http://203.0.113.1:8080 FOILGW_QOS_PING=203.0.113.1 \
  timeout 120 "$TESTBIN" --ignored --exact router::qos::tests::lab_qos --nocapture --test-threads 1 > /tmp/fq-test.log 2>&1
res "QoS lab steps ran" 0 $?
grep -vE "^running|^$" /tmp/fq-test.log
v() { grep "^LAB $1 " /tmp/fq-test.log | awk -v f=$2 '{print $f}'; }
res "checks passed" yes "$(grep -q 'LAB prepared' /tmp/fq-test.log && echo yes || echo no)"
D=$(v measured 4); U=$(v measured 6)
inr() { awk -v x="$1" -v a="$2" -v b="$3" 'BEGIN{print (x>=a && x<=b) ? "yes" : "no ("x")"}'; }
res "download measured near 20 Mb/s" yes "$(inr "${D:-0}" 15 21)"
res "upload measured near 10 Mb/s" yes "$(inr "${U:-0}" 7 12)"
LD=$(v measured 8); LU=$(v measured 9)
res "limits are 90% of measured" yes "$(awk -v d="$D" -v u="$U" -v a="$LD" -v b="$LU" 'BEGIN{print (a==int(d*0.9) && b==int(u*0.9)) ? "yes" : "no"}')"
res "shaped reads back the limits" true "$(v shaped 3)"
res "shaped spots other limits" false "$(v shaped_other 3)"
res "turning shaping off takes it all off" true "$(v unshaped 3)"
OFF=$(v latency 6 | tr -dc '0-9.'); ON=$(v latency 8 | tr -dc '0-9.')
echo "  loaded lag without shaping ${OFF}ms, with ${ON}ms"
res "shaping cuts loaded lag by more than half" yes "$(awk -v a="${OFF:-0}" -v b="${ON:-99999}" 'BEGIN{print (b>0 && b*2<a) ? "yes" : "no"}')"
res "speed test leaves shaping off" true "$(v left_off 3)"
res "settings put shaping on" true "$(v synced 3)"
res "a missing shaper is put back" true "$(v repaired 3)"
res "download shaper on its own device" yes "$(gw tc qdisc show dev fgw-ifb root | grep -q "cake.*bandwidth ${LD}Mbit" && echo yes || echo no)"
res "upload shaper on the uplink" yes "$(gw tc qdisc show dev eth0 root | grep -q "cake.*bandwidth ${LU}Mbit" && echo yes || echo no)"
res "device priority is in the marking table" yes "$(gw nft list table inet foilgw_qos | grep -q "ether saddr $MAC" && echo yes || echo no)"

echo "Priority marks on the way out"
cnt() { isp nft -j list counter ip seen $1 | python3 -c 'import json,sys;print([x["counter"]["packets"] for x in json.load(sys.stdin)["nftables"] if "counter" in x][0])'; }
udp() { ip netns exec $1 python3 -c "import socket;s=socket.socket(2,2);[s.sendto(b'x',('203.0.113.1',$2)) for _ in range(5)]"; }
udp fq-pc2 3478; sleep 0.5
res "a call from a plain device goes out as Highest" 5 "$(cnt ef_from_pc2)"
B=$(cnt cs0); udp fq-pc2 9999; sleep 0.5
res "other traffic keeps no mark" 5 "$(( $(cnt cs0) - B ))"
B=$(cnt af41); udp fq-pc 3478; sleep 0.5
res "the High device's own priority wins over the call class" 5 "$(( $(cnt af41) - B ))"
B=$(cnt cs1); ip netns exec fq-pc2 curl -s -o /dev/null -m 60 "http://203.0.113.1:8080/__down?bytes=60000000"
res "a big download turns Low" yes "$([ $(( $(cnt cs1) - B )) -gt 100 ] && echo yes || echo no)"
tin() { gw tc -s -j qdisc show dev fgw-ifb root | python3 -c "import json,sys;q=[x for x in json.load(sys.stdin) if x['kind']=='cake'][0];print(q['tins'][$1]['sent_packets'])"; }
B=$(tin 2); ip netns exec fq-pc curl -s -o /dev/null -m 10 "http://203.0.113.1:8080/__down?bytes=2000000"
res "downloads to the High device use its priority" yes "$([ $(( $(tin 2) - B )) -gt 100 ] && echo yes || echo no)"
echo "passed $PASS, failed $FAIL"
[ $FAIL = 0 ]
