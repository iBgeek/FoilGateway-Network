#!/usr/bin/env python3
"""A small UPnP IGD client for the router lab, standard library only.
  upnpc.py discover            -> the description URL, or "none"
  upnpc.py ext                 -> the WAN address the gateway reports
  upnpc.py add EXT INT PROTO CLIENT LEASE  -> "ok" or the UPnP error code
  upnpc.py any EXT INT PROTO CLIENT LEASE  -> the port given, or the code (IGD 2)
  upnpc.py del EXT PROTO       -> "ok" or the code
"""
import re, socket, sys, urllib.request, urllib.error

def discover(st="urn:schemas-upnp-org:device:InternetGatewayDevice:1"):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    msg = f'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: {st}\r\n\r\n'
    s.sendto(msg.encode(), ("239.255.255.250", 1900))
    try:
        data, _ = s.recvfrom(2048)
    except socket.timeout:
        return None
    m = re.search(r"^LOCATION:\s*(\S+)", data.decode(errors="replace"), re.I | re.M)
    return m.group(1) if m else None

def control(v):
    loc = discover(f"urn:schemas-upnp-org:device:InternetGatewayDevice:{v}")
    if not loc:
        print("none"); sys.exit(0)
    desc = urllib.request.urlopen(loc, timeout=4).read().decode()
    ctl = re.search(r"WANIPConnection:%d</serviceType>.*?<controlURL>([^<]+)</controlURL>" % v, desc, re.S).group(1)
    base = re.match(r"(http://[^/]+)", loc).group(1)
    return base + ctl

def soap(v, action, args):
    url = control(v)
    inner = "".join(f"<{k}>{val}</{k}>" for k, val in args)
    svc = f"urn:schemas-upnp-org:service:WANIPConnection:{v}"
    body = f'<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:{action} xmlns:u="{svc}">{inner}</u:{action}></s:Body></s:Envelope>'
    req = urllib.request.Request(url, body.encode(), {"Content-Type": 'text/xml; charset="utf-8"', "SOAPACTION": f'"{svc}#{action}"'})
    try:
        return True, urllib.request.urlopen(req, timeout=4).read().decode()
    except urllib.error.HTTPError as e:
        t = e.read().decode()
        m = re.search(r"<errorCode>(\d+)</errorCode>", t)
        return False, m.group(1) if m else str(e.code)

def mapping(ext, int_, proto, client, lease):
    return [("NewRemoteHost", ""), ("NewExternalPort", ext), ("NewProtocol", proto), ("NewInternalPort", int_),
            ("NewInternalClient", client), ("NewEnabled", "1"), ("NewPortMappingDescription", "lab"), ("NewLeaseDuration", lease)]

a = sys.argv[1:]
if a[0] == "discover":
    print(discover() or "none")
elif a[0] == "ext":
    ok, t = soap(1, "GetExternalIPAddress", [])
    print(re.search(r"<NewExternalIPAddress>([^<]*)<", t).group(1) if ok else t)
elif a[0] == "add":
    ok, t = soap(1, "AddPortMapping", mapping(*a[1:6]))
    print("ok" if ok else t)
elif a[0] == "any":
    ok, t = soap(2, "AddAnyPortMapping", mapping(*a[1:6]))
    print(re.search(r"<NewReservedPort>(\d+)<", t).group(1) if ok else t)
elif a[0] == "del":
    ok, t = soap(1, "DeletePortMapping", [("NewRemoteHost", ""), ("NewExternalPort", a[1]), ("NewProtocol", a[2])])
    print("ok" if ok else t)
