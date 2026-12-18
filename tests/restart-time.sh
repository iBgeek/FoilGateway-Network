#!/bin/bash
set -u
HERE=$(realpath "$(dirname "$0")")
BIN=$(realpath "${BIN:-$HERE/../target/x86_64-unknown-linux-musl/release/foilgw}")
. "$HERE/lib/bridge-lab.sh"
. "$HERE/lib/sandboxed.sh"
sandbox_write || FAIL=$((FAIL+1))
serve() { serve_sandboxed; }
echo "Restart to answering"
UP='{"id":"rt","name":"Router","proto":"plain","ip":"10.10.10.1","tls_name":"","path":"","on":true}'
gw pkill -x foilgw; sleep 1
NOW=$(date +%s)
DEVS=$(printf '"aa:bb:cc:00:00:01":{"ip":"%s","hostname":"pihole","last_seen":%d},"aa:bb:cc:00:00:02":{"ip":"10.10.10.60","hostname":"oldphone","last_seen":%d},"aa:bb:cc:00:00:03":{"ip":"10.10.10.61","hostname":"newphone","last_seen":%d}' "$IP0" $NOW $((NOW - 90000)) $NOW)
[ -n "${GEO_FILES:-}" ] && mkdir -p $ST/geo && cp "$GEO_FILES"/geo4.bin "$GEO_FILES"/geo6.bin $ST/geo/ && echo "  location database: $(du -sh $ST/geo | cut -f1) from $GEO_FILES"
printf '{"mode":"normal","dns_on":true,"dns":{"upstreams":[%s],"dnssec":false,"records":[]},"devices":{%s}}' "$UP" "$DEVS" > $ST/policy.json
serve
for i in $(seq 40); do [ "$(resolve lpc $IP0 one.test)" = 1.1.1.1 ] && break; sleep 0.5; done
res "DNS answers before the restarts" 1.1.1.1 "$(resolve lpc $IP0 one.test)"
ms() { echo $(( $(date +%s%N) / 1000000 )); }
PROBE='
import socket,ssl,sys,time
kind,ip,out=sys.argv[1:4]
ctx=ssl._create_unverified_context()
q=b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03one\x04test\x00\x00\x01\x00\x01"
last=None
while True:
    st="no"
    try:
        if kind=="dns":
            s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(0.1);s.sendto(q,(ip,53))
            r=s.recv(512);st="ok" if r[7] else "no";s.close()
        else:
            s=socket.create_connection((ip,8443),timeout=0.2);t=ctx.wrap_socket(s);t.settimeout(0.5)
            t.sendall(b"GET /login HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n\r\n")
            st="ok" if b" 200 " in t.recv(64) else "no";t.close()
    except Exception:
        pass
    if st!=last:
        open(out,"a").write("%d %s\n"%(time.time()*1000,st));last=st
    time.sleep(0.02)
'
: > $ST/dns.probe; : > $ST/ui.probe
lpc python3 -c "$PROBE" dns $IP0 $ST/dns.probe & DP=$!
gw python3 -c "$PROBE" ui 127.0.0.1 $ST/ui.probe & UP2=$!
sleep 2
first_ok() { awk -v t="$2" '$1>t && $2=="ok" {print $1-t; exit}' "$1"; }
echo "  cold start (first serve, no marker):"; grep -E '^startup: (begin|units|log database|DNS|settings page)' $ST/serve.log | sed 's/^/    COLD /'
for r in 1 2 3; do
  gw pkill -x foilgw; for i in $(seq 100); do gw pgrep -x foilgw >/dev/null || break; sleep 0.05; done
  sleep 0.5
  : > $ST/serve.log
  t0=$(ms); serve; dns=""; ui=""
  while [ $(( $(ms) - t0 )) -lt 30000 ] && { [ -z "$dns" ] || [ -z "$ui" ]; }; do
    dns=$(first_ok $ST/dns.probe $t0); ui=$(first_ok $ST/ui.probe $t0); sleep 0.1
  done
  wall=$(sed -n 's/^startup: begin +0 ms (wall \([0-9]*\) ms, process running \(-\?[0-9]*\) ms)/\1 \2/p' $ST/serve.log)
  set -- $wall
  echo "  restart $r: DNS answering after ${dns:-never} ms, settings page after ${ui:-never} ms"
  echo "RESTART_MS $r dns=${dns:-30000} ui=${ui:-30000} to_main=$(( ${1:-$t0} - t0 )) proc_age_at_main=${2:-?}"
  grep -E '^(startup:|rules:)' $ST/serve.log | sed 's/^/    /'
  res "restart $r: DNS answers again within 30 s" yes "$([ -n "$dns" ] && echo yes || echo no)"
  res "restart $r: settings page answers again within 30 s" yes "$([ -n "$ui" ] && echo yes || echo no)"
  res "restart $r: warm path under the service sandbox (bug 29)" yes "$(grep -q 'kernel still has the rules' $ST/serve.log && echo yes || echo no)"
done
kill $DP $UP2 2>/dev/null
echo "Reverse names (bug 23)"
ptr() { lpc python3 -c "
import socket,sys
ip=sys.argv[1].split('.')[::-1]
q=b'\x00\x07\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'+b''.join(bytes([len(p)])+p.encode() for p in ip+['in-addr','arpa'])+b'\x00\x00\x0c\x00\x01'
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(1);s.sendto(q,('$IP0',53))
try: r=s.recv(512)
except Exception: print('timeout');sys.exit()
if r[7]==0: print('none');sys.exit()
def name(i):
    out=[]
    while r[i]:
        if r[i]&0xc0: return out+name(((r[i]&0x3f)<<8)|r[i+1])
        out.append(r[i+1:i+1+r[i]].decode());i+=r[i]+1
    return out
i=len(q)+10;print('.'.join(name(i+2)).split('.')[0])" "$1"; }
HN=$(gw cat /proc/sys/kernel/hostname | tr 'A-Z_' 'a-z-' | cut -d. -f1)
for i in $(seq 20); do [ "$(ptr $IP0)" = "$HN" ] && [ "$(ptr 10.10.10.61)" = newphone ] && break; sleep 0.5; done
res "the gateway's own address answers its own hostname, not an old device record" "$HN" "$(ptr $IP0)"
res "a device seen within the lease time keeps its name" newphone "$(ptr 10.10.10.61)"
res "a device not seen within the lease time gets no name" none "$(ptr 10.10.10.60)"
echo "passed $PASS, failed $FAIL"
