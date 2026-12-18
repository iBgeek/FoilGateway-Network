#!/bin/bash
set -u
HERE=$(realpath "$(dirname "$0")")
BIN=$(realpath "${BIN:-$HERE/../target/x86_64-unknown-linux-musl/release/foilgw}")
. "$HERE/lib/bridge-lab.sh"
echo "Web check (items 9 and 10)"
UP='{"id":"rt","name":"Router","proto":"plain","ip":"10.10.10.1","tls_name":"","path":"","on":true}'
gw pkill -x foilgw; sleep 1
printf '{"mode":"normal","dns_on":true,"dns":{"upstreams":[%s],"dnssec":false,"records":[]},"devices":{}}' "$UP" > $ST/policy.json
serve
for i in $(seq 60); do [ "$(resolve lpc $IP0 one.test)" = 1.1.1.1 ] && break; sleep 0.5; done
res "DNS answers before the load" 1.1.1.1 "$(resolve lpc $IP0 one.test)"
U=https://$IP0:8443
c -o /dev/null -d '{"user":"admin","password":"correct horse 42"}' $U/api/login
res "signed in after the bridge moved" 200 "$(c -o /dev/null -w '%{http_code}' $U/api/dns)"
PAGE=$(c $U/)
[ -n "$(echo "$PAGE" | grep -o '/s/app.js?v=[^"]*')" ] || PAGE=$(c $U/login)
APP=$(echo "$PAGE" | grep -o '/s/app.js?v=[^"]*' | head -1)
res "pages ask for a versioned app.js" yes "$([ -n "$APP" ] && echo yes || echo no)"
H=$(c -D- -o /dev/null "$U$APP" | tr -d '\r' | tr 'A-Z' 'a-z')
res "versioned app.js is cached as immutable" yes "$(echo "$H" | grep -q '^cache-control:.*immutable' && echo yes || echo no)"
H2=$(c -D- -o /dev/null $U/api/dns | tr -d '\r' | tr 'A-Z' 'a-z')
res "API answers stay no-store" yes "$(echo "$H2" | grep -q '^cache-control: no-store' && echo yes || echo no)"
HZ=$(c --compressed -D- -o $ST/app.gz.out "$U$APP" | tr -d '\r' | tr 'A-Z' 'a-z')
c -H 'Accept-Encoding: identity' -o $ST/app.plain.out "$U$APP"
res "app.js is sent gzipped when asked" yes "$(echo "$HZ" | grep -q '^content-encoding: gzip' && echo yes || echo no)"
res "gzipped app.js unpacks to the same bytes" "$(sha256sum < $ST/app.plain.out | cut -c1-64)" "$(sha256sum < $ST/app.gz.out | cut -c1-64)"
echo "  app.js plain $(stat -c %s $ST/app.plain.out) B"
REUSE=$(c -v -o /dev/null -o /dev/null $U/login $U/login 2>&1 | grep -ci 're-using existing\|reusing existing')
res "two GETs share one connection (keep-alive)" yes "$([ "${REUSE:-0}" -ge 1 ] && echo yes || echo no)"
HP=$(c -D- -o /dev/null -X POST -d '{}' $U/api/setup/confirm | tr -d '\r' | tr 'A-Z' 'a-z')
res "POST answers close the connection" yes "$(echo "$HP" | grep -q '^connection: close' && echo yes || echo no)"
HELD='
import socket,ssl,sys,time
ip=sys.argv[1];ctx=ssl._create_unverified_context();held=[]
def get(s):
    s.sendall(b"GET /login HTTP/1.1\r\nHost: gw\r\n\r\n");d=b""
    while b"\r\n\r\n" not in d: d+=s.recv(4096)
    return b" 200 " in d.split(b"\r\n")[0]+b" "
for i in range(8):
    s=ctx.wrap_socket(socket.create_connection((ip,8443),timeout=3));s.settimeout(3)
    try:
        if get(s): held.append(s)
    except Exception: pass
t=time.time();ok=0
for i in range(4):
    try:
        s=ctx.wrap_socket(socket.create_connection((ip,8443),timeout=4));s.settimeout(4)
        if get(s): ok+=1
        s.close()
    except Exception: pass
print(len(held),ok,int((time.time()-t)*1000))
'
set -- $(pc python3 -c "$HELD" $IP0)
echo "  held-open connections: ${1:-?} kept, new ones answered ${2:-?}/4 in ${3:-?} ms"
res "new connections get in while 8 are held open from the same address" 4 "${2:-0}"
LOAD='
import socket,sys,struct
ip=sys.argv[1];s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(0.3)
import time
t=time.time();ok=0;ref=0;lost=0
for i in range(3000):
    n=("q%d"%i).encode();q=struct.pack(">HHHHHH",i&0xffff,0x0100,1,0,0,0)+bytes([len(n)])+n+b"\x04test\x00\x00\x01\x00\x01"
    try:
        s.sendto(q,(ip,53));d=s.recv(512)
        if d[3]&15==5: ref+=1
        else: ok+=1
    except Exception: lost+=1
print(ok,ref,lost,int(time.time()-t))
'
set -- $(lpc python3 -c "$LOAD" $IP0)
echo "  3000 queries: answered ${1:-?}, refused ${2:-?}, no answer in 0.3 s ${3:-?}, took ${4:-?} s"
res "the DNS service answered the 3000 queries (answered or refused)" yes "$([ $(( ${1:-0} + ${2:-0} )) -ge 2900 ] && echo yes || echo no)"
sleep 3
T=""; for i in 1 2 3 4 5; do T="$T $(c -o /dev/null -w '%{http_code}:%{time_total}' $U/api/dns/log)"; done
echo "  DNS log page fetches (code:seconds):$T"
res "DNS log page answers after 3000 queries" 0 "$(echo $T | tr ' ' '\n' | grep -vc '^200:')"
res "service still running" yes "$(gw pgrep -x foilgw >/dev/null && echo yes || echo no)"
echo "passed $PASS, failed $FAIL"
[ $FAIL = 0 ]
