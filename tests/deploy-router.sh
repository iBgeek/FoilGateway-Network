#!/bin/bash
set -u
HERE=$(realpath "$(dirname "$0")")
PASS=0; FAIL=0
res() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); echo "  ok   $1"; else FAIL=$((FAIL+1)); echo "  FAIL $1 (expected $2, got $3)"; fi; }
T=$(mktemp -d /tmp/fgdeploy.XXXX); trap 'kill $WR 2>/dev/null; rm -rf $T' EXIT
R=$T/root; K=$T/kit; IN=$T/in; FB=$T/fakebin; mkdir -p $R/var/lib/foilgateway $R/etc/foilgateway $R/usr/local/bin $R/usr/share/foilgateway/web $K $IN $FB
echo old > $R/usr/share/foilgateway/web/v; echo "mode=router" > $R/etc/foilgateway/gateway.conf
printf '#!/bin/sh\necho old-build\n' > $R/usr/local/bin/foilgw; chmod 755 $R/usr/local/bin/foilgw
DB=$R/var/lib/foilgateway/dnslog.db
python3 -c 'import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute("pragma journal_mode=wal"); c.execute("create table q(id integer primary key, name text, pad blob)"); c.executemany("insert into q(name,pad) values(?,randomblob(400))",[("n%d"%i,) for i in range(20000)]); c.commit()' $DB
python3 -c '
import sqlite3,sys,time
c=sqlite3.connect(sys.argv[1],timeout=30); i=0
while True:
    c.execute("insert into q(name,pad) values(?,randomblob(400))",("live%d"%i,)); i+=1
    if i%50==0: c.commit()
    time.sleep(0.001)' $DB &
WR=$!
cat > $FB/systemctl <<F
#!/bin/sh
echo "\$(date +%s.%N) \$* writer=\$(kill -0 $WR 2>/dev/null && echo up || echo down)" >> $T/systemctl.log
case "\$1" in is-active) echo active;; esac
exit 0
F
chmod 755 $FB/systemctl
printf '#!/bin/sh\n[ "$1" = sandbox ] && exit 0\necho new-build\n' > $IN/foilgw-riscv64; chmod 755 $IN/foilgw-riscv64
mkdir -p $T/w; echo new > $T/w/v; tar -C $T/w -czf $IN/foilgw-web.tar.gz ./
cp $HERE/../deploy/deploy-router.sh $HERE/../deploy/rollback-to-prev.sh $IN/
printf '#!/bin/sh\nexit 0\n' > $IN/foilgw-netwatch.sh; chmod 755 $IN/*.sh
(cd $IN && sha256sum foilgw-riscv64 foilgw-web.tar.gz deploy-router.sh rollback-to-prev.sh foilgw-netwatch.sh > SHA256SUMS)
OLDSHA=$(sha256sum $R/usr/local/bin/foilgw | cut -d' ' -f1)
echo "Install while the service keeps writing its log"
out=$(PATH=$FB:$PATH DEPLOY_IN=$IN ROLLBACK_BACKUP=$T/backup DEPLOY_ROOT=$R DEPLOY_KIT_DIR=$K DEPLOY_WAIT=0 FOILGW_BIN_PATH=$R/usr/local/bin/foilgw FOILGW_WEB_PATH=$R/usr/share/foilgateway/web bash $IN/deploy-router.sh 2>&1); rc=$?
echo "$out" | sed 's/^/  | /'
res "deploy finished" 0 "$rc"
res "the service is never stopped, only restarted once" "0 1" "$(grep -c ' stop' $T/systemctl.log) $(grep -c ' restart foilgw' $T/systemctl.log)"
res "the restart comes after the backup is made" yes "$(echo "$out" | awk '/Backup made/{b=NR} /^restart /{r=NR} END{print (b && r>b) ? "yes" : "no"}')"
res "the log kept being written during the backup" up "$(grep ' daemon-reload' $T/systemctl.log | awk '{print $NF}' | cut -d= -f2)"
mkdir -p $T/check; tar -C $T/check -xzf $T/backup/state.tgz
res "the backed-up log database is whole" ok "$(python3 -c 'import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute("pragma integrity_check").fetchone()[0])' $T/check/var/lib/foilgateway/dnslog.db 2>&1)"
res "it holds the rows written before the backup" yes "$(python3 -c 'import sqlite3,sys; print("yes" if sqlite3.connect(sys.argv[1]).execute("select count(*) from q").fetchone()[0]>=20000 else "no")' $T/check/var/lib/foilgateway/dnslog.db 2>&1)"
res "settings are in the backup" "mode=router" "$(cat $T/check/etc/foilgateway/gateway.conf)"
res "backup binary is the old build" "$OLDSHA" "$(cat $T/backup/foilgw.sha256)"
res "new build installed" new-build "$($R/usr/local/bin/foilgw)"
res "new web files installed" new "$(cat $R/usr/share/foilgateway/web/v)"
res "no leftovers" "no no no" "$(for f in $T/backup.new $R/usr/local/bin/foilgw.new $R/usr/share/foilgateway/web.new; do [ -e $f ] && echo yes || echo no; done | xargs)"
kill $WR 2>/dev/null; wait $WR 2>/dev/null
echo "Roll back from that backup"
PATH=$FB:$PATH ROLLBACK_BACKUP=$T/backup ROLLBACK_ROOT=$R FOILGW_BIN_PATH=$R/usr/local/bin/foilgw bash $IN/rollback-to-prev.sh >/dev/null 2>&1
res "old build back" old-build "$($R/usr/local/bin/foilgw)"
res "old web files back" old "$(cat $R/usr/share/foilgateway/web/v)"
echo "passed $PASS, failed $FAIL"
[ $FAIL = 0 ]
