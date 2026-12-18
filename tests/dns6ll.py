import socket, struct, sys, random
addr, dev, name = sys.argv[1], sys.argv[2], sys.argv[3]
idx = socket.if_nametoindex(dev)
qid = random.randrange(65536)
qn = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
pkt = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qn + struct.pack("!HH", 1, 1)
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.settimeout(3)
for _ in range(3):
    s.sendto(pkt, (addr, 53, 0, idx))
    try:
        b, a = s.recvfrom(4096)
    except socket.timeout:
        continue
    if len(b) >= 12 and struct.unpack("!H", b[:2])[0] == qid:
        print("answer rcode", b[3] & 15, "from", a[0].split("%")[0])
        sys.exit(0)
print("no-answer")
sys.exit(1)
