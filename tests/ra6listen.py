import socket, struct, sys, time
dev, secs = sys.argv[1], float(sys.argv[2])
want = sys.argv[3] if len(sys.argv) > 3 else ""
idx = socket.if_nametoindex(dev)
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, idx)
s.settimeout(1.0)
end = time.time() + secs
last_rs = 0.0
while time.time() < end:
    if time.time() - last_rs >= 3:
        try:
            s.sendto(struct.pack("!BBHI", 133, 0, 0, 0), ("ff02::2", 0, 0, idx))
        except OSError as e:
            print("rs-error", e)
        last_rs = time.time()
    try:
        b, a = s.recvfrom(2048)
    except socket.timeout:
        continue
    if len(b) < 16 or b[0] != 134:
        continue
    life = struct.unpack("!H", b[6:8])[0]
    rdnss = []
    o = 16
    while o + 2 <= len(b):
        t, l = b[o], b[o + 1] * 8
        if l == 0:
            break
        if t == 25 and l >= 24:
            for k in range(o + 8, o + l, 16):
                rdnss.append(socket.inet_ntop(socket.AF_INET6, b[k:k + 16]))
        o += l
    src = a[0].split("%")[0]
    if want == "withdrawn" and life != 0:
        continue
    if want == "rdnss" and not rdnss:
        continue
    print("router", src, "lifetime", life)
    for r in rdnss:
        print("rdnss", r)
    sys.exit(0)
print("no-ra")
sys.exit(1)
