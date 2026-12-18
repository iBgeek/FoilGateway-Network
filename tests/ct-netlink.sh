#!/bin/bash
PASS=0; FAIL=0
res() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); echo "  ok   $1"; else FAIL=$((FAIL+1)); echo "  FAIL $1 (expected $2, got $3)"; fi; }
echo "Conntrack read over netlink vs conntrack -L"
modprobe nf_conntrack 2>/dev/null
sysctl -qw net.netfilter.nf_conntrack_acct=1 2>/dev/null
ip link set lo up
nft add table inet ctlab
nft add chain inet ctlab out '{ type filter hook output priority 0; }'
nft add rule inet ctlab out ct state new,established accept
for i in $(seq 1 20); do python3 -c "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.sendto(b'x',('127.0.0.1',$((5000+i))))"; done
python3 -c "import socket;s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM);s.sendto(b'x',('::1',6000))" 2>/dev/null
N=$(conntrack -L 2>/dev/null | wc -l)
echo "  conntrack -L entries: $N"
res "conntrack has entries to compare" yes "$([ "$N" -ge 10 ] && echo yes || echo no)"
$TESTBIN --ignored --exact nftnl::tests::netlink_conntrack_matches_the_conntrack_tool --nocapture 2>&1 | tail -4
res "netlink conntrack read matches conntrack -L" 0 "${PIPESTATUS[0]}"
echo "passed $PASS, failed $FAIL"
[ $FAIL = 0 ]
