#!/bin/bash
set -u
HERE=$(realpath "$(dirname "$0")")
BIN=$(realpath "${BIN:-$HERE/../target/x86_64-unknown-linux-musl/release/foilgw}")
. "$HERE/lib/bridge-lab.sh"
. "$HERE/lib/sandboxed.sh"
sandbox_write || FAIL=$((FAIL+1))
serve() { serve_sandboxed; }
SOAK=${SOAK_SECS:-240}
echo "Memory soak ($SOAK s)"
UP='{"id":"rt","name":"Router","proto":"plain","ip":"10.10.10.1","tls_name":"","path":"","on":true}'
gw pkill -x foilgw; sleep 1
NOW=$(date +%s)
DEVS=$(printf '"aa:bb:cc:00:00:01":{"ip":"%s","hostname":"pihole","last_seen":%d},"aa:bb:cc:00:00:03":{"ip":"10.10.10.61","hostname":"newphone","last_seen":%d}' "$IP0" $NOW $NOW)
[ -n "${GEO_FILES:-}" ] && mkdir -p $ST/geo && cp "$GEO_FILES"/geo4.bin "$GEO_FILES"/geo6.bin $ST/geo/ && echo "  location database: $(du -sh $ST/geo | cut -f1) from $GEO_FILES"
printf '{"mode":"normal","geo":true,"dns_on":true,"dns":{"upstreams":[%s],"dnssec":false,"records":[]},"devices":{%s}}' "$UP" "$DEVS" > $ST/policy.json
serve
for i in $(seq 60); do [ "$(resolve lpc $IP0 one.test)" = 1.1.1.1 ] && break; sleep 0.5; done
res "DNS answers at the start" 1.1.1.1 "$(resolve lpc $IP0 one.test)"
P=$(gw pgrep -x foilgw | head -1)
LOAD='
import socket,sys,time,struct,random
ip=sys.argv[1];gap=float(sys.argv[2]);out=sys.argv[3];i=0;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(0.2)
per={}
while True:
    m=int(time.monotonic()//60);per[m]=per.get(m,0)+1
    if i%50==0: open(out,"w").write(" ".join(str(v) for k,v in sorted(per.items())))
    i+=1;n=("n%d"%i if i%4==0 else "r%d"%random.randint(0,200)).encode()
    q=struct.pack(">HHHHHH",i&0xffff,0x0100,1,0,0,0)+bytes([len(n)])+n+b"\x04test\x00\x00\x01\x00\x01"
    try:
        s.sendto(q,(ip,53));s.recv(512)
    except Exception: pass
    time.sleep(gap)
'
GAP=${SOAK_GAP:-0.08}
echo "  load: one lookup every $GAP s from the LAN PC (DNS rate limit 1000 a minute per client)"
lpc python3 -c "$LOAD" $IP0 $GAP $ST/load.count & LP=$!
: > $ST/rss.log
up() { read -r u _ < /proc/uptime; echo ${u%.*}; }
rss() { local k v r=0; while read -r k v _; do [ "$k" = VmRSS: ] && r=$v && break; done < /proc/$P/status 2>/dev/null; echo $r; }
t0=$(up); w0=$(printf '%(%s)T' -1)
read -r -a st < /proc/$P/stat; echo "  trace: foilgw started at uptime $(( ${st[21]} / $(getconf CLK_TCK) )) s, soak clock 0 = uptime $t0 s"
while :; do
  read -r u _ < /proc/uptime; t=$(( ${u%.*} - t0 )); [ $t -ge $SOAK ] && break
  printf -v w '%(%s)T' -1
  read -r _ ps _ < /proc/pressure/memory 2>/dev/null; read -r _ pc _ < /proc/pressure/cpu 2>/dev/null
  echo "$t $(rss) $(( w - w0 )) ${ps:-mem=na} ${pc:-cpu=na}" >> $ST/rss.log; sleep 1
done
kill $LP 2>/dev/null
echo "  trace (soak s:rss kB, every 5 s): $(awk 'NR%5==1{printf "%s:%s ", $1, $2}' $ST/rss.log)"
awk '{m=int($1/60); if(!(m in lo)||$2<lo[m])lo[m]=$2; if($2>hi[m])hi[m]=$2} END{for(m=0;m in lo;m++) printf "  minute %d: floor %d kB, peak %d kB\n", m, lo[m], hi[m]}' $ST/rss.log
F0=$(awk '$1>=60&&$1<120{if(!m||$2<m)m=$2} END{print m+0}' $ST/rss.log)
FN=$(awk -v s=$SOAK '$1>=s-60{if(!m||$2<m)m=$2} END{print m+0}' $ST/rss.log)
echo "  floor minute 1: $F0 kB, last minute: $FN kB, change $((FN - F0)) kB"
F2=$(awk '$1>=120&&$1<180{if(!m||$2<m)m=$2} END{print m+0}' $ST/rss.log)
echo "  floor minute 2: $F2 kB, change from minute 2 to the last minute: $((FN - F2)) kB"
JUMP=$(awk '{d=$3-$1; if(d<0)d=-d; if(d>j)j=d} END{print j+0}' $ST/rss.log)
GAP_MAX=$(awk -v s=$SOAK 'NR>1&&$1-p>g{g=$1-p} {p=$1} END{if(s-p>g)g=s-p; print g+0}' $ST/rss.log)
awk -v s=$SOAK 'NR>1&&$1-p>5{print "  stall: no sample from " p " s to " $1 " s; pressure before: " q} {p=$1; q=$4" "$5} END{if(s-p>5)print "  stall: no sample from " p " s to the end (" s " s); pressure before: " q}' $ST/rss.log
LAST=$(awk 'END{print $1+0}' $ST/rss.log)
EMPTY=$(awk -v n=$((SOAK / 60)) '{h[int($1/60)]=1} END{c=0; for(m=0;m<n;m++) if(!(m in h)) c++; print c}' $ST/rss.log)
echo "  sampler: longest gap between samples $GAP_MAX s, last sample at $LAST s, minutes with no samples $EMPTY"
STALL=no; { [ "$EMPTY" -gt 0 ] || [ "$GAP_MAX" -gt 5 ]; } && STALL=yes
echo "  samples: $(wc -l < $ST/rss.log) over ${SOAK} s by the monotonic clock; wall clock moved apart from it by up to $JUMP s"
DRIFT=$(awk '{m=int($1/60); if(m<3) next; if(!(m in lo)||$2<lo[m])lo[m]=$2} END{for(k in lo){if(mn==""||lo[k]<mn)mn=lo[k]; if(lo[k]>mx)mx=lo[k]} print (mx-mn)+0}' $ST/rss.log)
echo "  floor spread from minute 3 to the end: $DRIFT kB"
echo "  service lines:"; grep -E 'mem:|slow job:' $ST/serve.log | sed 's/^/    /' | tail -40
echo "  slow job counts:"; grep -o 'slow job: [^ ]*' $ST/serve.log | sort | uniq -c | sed 's/^/    /'
res "service still running after the soak" yes "$(gw pgrep -x foilgw >/dev/null && echo yes || echo no)"
RC='
import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3)
q=b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03one\x04test\x00\x00\x01\x00\x01"
s.sendto(q,(sys.argv[1],53))
try:
    r=s.recv(512);rc=r[3]&15;print({0:"ok",3:"nxdomain",5:"refused",2:"servfail"}.get(rc,"rcode%d"%rc), socket.inet_ntoa(r[-4:]) if r[7] else "-")
except Exception: print("timeout -")
'
BUSY=$(tr ' ' '\n' < $ST/load.count | sort -n | tail -1)
echo "  lookups sent per minute (monotonic clock): $(cat $ST/load.count) (busiest $BUSY)"
AFTER=$(lpc python3 -c "$RC" $IP0)
echo "  lookup right after the soak: $AFTER"
res "soak load stayed under the DNS rate limit (busiest minute < 1000)" yes "$([ "${BUSY:-0}" -lt 1000 ] && echo yes || echo no)"
res "DNS answers after the soak" "ok 1.1.1.1" "$AFTER"
res "sampled the whole soak (one sample a second)" yes "$([ $(wc -l < $ST/rss.log) -ge $((SOAK * 9 / 10)) ] && echo yes || echo no)"
res "the VM did not stall (every minute has samples, no gap over 5 s)" no "$STALL"
if [ "$STALL" = yes ]; then
  echo "  INCONCLUSIVE: the lab VM stalled, so the memory floor checks were not judged; rerun on a quiet host"
else
  res "memory floor did not climb more than 8 MB from minute 2 (minute 1 is warm-up)" yes "$([ $((FN - F2)) -le 8192 ] && echo yes || echo no)"
  res "memory floor stays flat from minute 3 to the end (spread <= 2 MB)" yes "$([ "$DRIFT" -le 2048 ] && echo yes || echo no)"
fi
echo "passed $PASS, failed $FAIL"
