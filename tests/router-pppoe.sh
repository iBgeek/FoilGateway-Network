#!/bin/bash
set -u
pass=0; fail=0
ok() { echo "PASS: $1"; pass=$((pass+1)); }
no() { echo "FAIL: $1"; fail=$((fail+1)); }
check() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else no "$d"; fi; }
modprobe pppoe; modprobe ppp_generic
[ -n "${PPPDEBUG:-}" ] && { busybox syslogd -n -O /tmp/syslog & sleep 0.5; }
ip link set lo up
ip netns add isp; ip netns add pc
ip link add wan0 type veth peer name isp0 netns isp
ip link add lan0 type veth peer name pc0 netns pc
ip link set wan0 up
[ -z "${NETD:-}" ] && ip addr add 192.168.50.1/24 dev lan0
ip link set lan0 up
ppp_ok() { ip -4 addr show dev ppp-fgw 2>/dev/null | grep -q 'inet 10.64.0' && ip route show default | grep -q 'dev ppp-fgw'; }
netd_start() {
	mkdir -p /run/systemd/network /run/systemd/netif; chown -R systemd-network:systemd-network /run/systemd/netif
	[ -S /run/dbus/system_bus_socket ] || { mkdir -p /run/dbus; dbus-daemon --system --fork; }
	/lib/systemd/systemd-networkd >>/tmp/networkd.log 2>&1 &
	NDP=$!
}
if [ -n "${NETD:-}" ]; then
	rm -f /etc/systemd/network/*; cp "$NETD"/* /etc/systemd/network/
	netd_start
	br() { for i in $(seq 1 20); do ip -4 addr show dev br-fgw 2>/dev/null | grep -q 192.168.50.1 && return 0; sleep 1; done; return 1; }
	check "networkd builds the LAN bridge with the router address" br
	check "lan0 is a bridge port" bash -c "ip link show lan0 | grep -q 'master br-fgw'"
fi
sysctl -qw net.ipv4.ip_forward=1
ip -n pc addr add 192.168.50.10/24 dev pc0; ip -n pc link set pc0 up; ip -n pc link set lo up
ip -n pc route add default via 192.168.50.1
ip -n isp link set isp0 up; ip -n isp link set lo up
ip -n isp addr add 203.0.113.5/32 dev lo
ip netns exec isp sysctl -qw net.ipv4.ip_forward=1
ip netns exec isp nft -f - <<'N'
table inet seen {
	chain in {
		type filter hook input priority 0; policy accept;
		tcp dport 80 tcp flags syn tcp option maxseg size > 1452 counter
		tcp dport 80 tcp flags syn tcp option maxseg size <= 1452 counter
	}
}
N
ip netns exec isp python3 -m http.server 80 --bind 203.0.113.5 >/dev/null 2>&1 &
mkdir -p /etc/ppp/plugins
ln -sf "$(ls /usr/lib/pppd/*/pppoe.so | head -1)" /etc/ppp/plugins/rp-pppoe.so
printf 'lab@isp * labpass *\n' > /etc/ppp/chap-secrets; chmod 600 /etc/ppp/chap-secrets
printf 'require-chap\nms-dns 9.9.9.9\nms-dns 1.1.1.1\nlcp-echo-interval 5\nlcp-echo-failure 3\nnoipv6\ndebug\nlogfile /tmp/srv.log\n' > /tmp/srv.opts
ip netns exec isp pppoe-server -k -I isp0 -L 10.64.0.1 -R 10.64.0.10 -N 4 -O /tmp/srv.opts
nft -f "$NFT"
nft -f - <<'N'
table netdev wanmark {
	chain in {
		type filter hook ingress device "wan0" priority -500;
		meta mark set 0x00466710
	}
}
table inet markseen {
	chain f {
		type filter hook forward priority -20; policy accept;
		iifname "ppp-fgw" meta mark 0x00466710 counter
	}
}
N
cp /etc/resolv.conf /tmp/resolv.before
mapfile -t A < "$ARGS"
printf 'labpass' | pppd "${A[@]}" ${PPPDEBUG:+debug logfile /tmp/pppd.dbg} >/tmp/pppd.out 2>&1 &
PPPD=$!
up() { for i in $(seq 1 "$1"); do ip -4 addr show dev ppp-fgw 2>/dev/null | grep -q 'inet 10.64.0' && return 0; sleep 1; done; return 1; }
check "pppd dials and ppp-fgw gets the ISP's address" up 20
check "the default route goes out ppp-fgw" bash -c "ip route show default | grep -q 'dev ppp-fgw'"
if [ -n "${NETD:-}" ]; then
	sleep 5
	echo "INFO: $(networkctl list --no-legend 2>&1 | tr -s ' ' | xargs)"
	check "networkd takes ppp-fgw and doesn't fail it" bash -c "networkctl list --no-legend | grep ppp-fgw | grep -vq -e unmanaged -e failed"
	check "networkd keeps pppd's address and default route" ppp_ok
	kill $NDP; sleep 1; netd_start; sleep 5
	check "a networkd restart keeps the PPPoE address and route" ppp_ok
fi
check "ppp-fgw MTU is 1492" bash -c "ip link show ppp-fgw | grep -q 'mtu 1492'"
check "provider DNS saved for the DHCP server" grep -q 'nameserver 9.9.9.9' /etc/ppp/resolv.conf
check "/etc/resolv.conf left alone" cmp -s /etc/resolv.conf /tmp/resolv.before
check "the password isn't on pppd's command line" bash -c "! tr '\0' ' ' < /proc/$PPPD/cmdline | grep -q labpass"
check "a LAN PC reaches the internet through PPPoE (NAT)" ip netns exec pc ping -c2 -W2 203.0.113.5
check "a LAN PC opens a web page through PPPoE" ip netns exec pc python3 -c "import urllib.request;urllib.request.urlopen('http://203.0.113.5/',timeout=5)"
big=$(ip netns exec isp nft list table inet seen | grep '> 1452' | grep -o 'packets [0-9]*' | awk '{print $2}')
small=$(ip netns exec isp nft list table inet seen | grep '<= 1452' | grep -o 'packets [0-9]*' | awk '{print $2}')
check "TCP MSS clamped to fit PPPoE (big=$big small=$small)" test "${big:-1}" = 0 -a "${small:-0}" -gt 0
m=$(nft list table inet markseen | grep -o 'packets [0-9]*' | awk '{print $2}')
echo "INFO: replies from the internet carrying the WAN mark after PPPoE: ${m:-0} packets"
check "WAN mark survives PPPoE (device rules see internet traffic as from WAN)" test "${m:-0}" -gt 0
ip netns exec isp pkill -f 'pppd.*rp-pppoe' ; sleep 1
redial() { for i in $(seq 1 40); do ip -4 addr show dev ppp-fgw 2>/dev/null | grep -q 'inet 10.64.0' && return 0; sleep 1; done; return 1; }
sleep 2
check "pppd dials again after the ISP drops the session" redial
[ -n "${NETD:-}" ] && { sleep 3; check "networkd keeps the address and route after the redial" ppp_ok; }
check "the PC is back online after the redial" ip netns exec pc ping -c2 -W2 203.0.113.5
kill $PPPD 2>/dev/null; sleep 2
check "stopping pppd removes ppp-fgw" bash -c "! ip link show ppp-fgw"
pkill pppoe-server; pkill -f http.server; pkill pppd
echo "RESULT: $pass passed, $fail failed"
[ "$fail" = 0 ]
