#!/usr/bin/env python3
import os, socket, struct, sys
srv, name = sys.argv[1], sys.argv[2]
qid = os.urandom(2)
q = qid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00\x00\x01\x00\x01"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(q, (srv, 53))
try:
    r, _ = s.recvfrom(4096)
except socket.timeout:
    print("timeout"); sys.exit(1)
if r[:2] != qid:
    print("badid"); sys.exit(1)
an = struct.unpack("!H", r[6:8])[0]
i = 12
while r[i] != 0:
    i += r[i] + 1
i += 5
def skip(i):
    while True:
        if r[i] == 0: return i + 1
        if r[i] & 0xC0 == 0xC0: return i + 2
        i += r[i] + 1
out = []
for _ in range(an):
    i = skip(i)
    t, _, _, ln = struct.unpack("!HHIH", r[i:i + 10]); i += 10
    if t == 1 and ln == 4:
        out.append(socket.inet_ntoa(r[i:i + 4]))
    i += ln
print("rcode %d" % (r[3] & 15))
for a in out:
    print(a)
