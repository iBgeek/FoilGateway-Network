#!/bin/sh
# B-29: the setup DHCP address moves off 192.168.30.1 when a device on the
# port already uses 192.168.30.x. Needs root. Usage: sudo sh tests/setup-subnet.sh TESTBIN
set -eu
T=${1:?test binary}
cleanup() { ip netns del fgs-gw 2>/dev/null || true; ip netns del fgs-dev 2>/dev/null || true; }
trap cleanup EXIT
cleanup
ip netns add fgs-gw; ip netns add fgs-dev
ip link add gport type veth peer name dport
ip link set gport netns fgs-gw; ip link set dport netns fgs-dev
ip netns exec fgs-gw ip link set gport up
ip netns exec fgs-dev sh -c 'ip link set dport up'
sleep 1
run() { ip netns exec fgs-gw env FG_BUSY_PORT=gport FG_BUSY_WANT=$1 "$T" --ignored --exact anyport::busy_tests::hears_a_static_device_on_the_setup_subnet -q; }
echo "== empty port: 192.168.30.1 is free"; run 0
echo "== silent device on 192.168.30.77"
ip netns exec fgs-dev ip addr add 192.168.30.77/24 dev dport
run 1
echo "setup-subnet: all passed"
