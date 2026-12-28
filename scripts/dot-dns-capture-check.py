"""Read local pcapng only. Never print packets, addresses, labels, or capture paths."""
import sys, struct
from collections import defaultdict, Counter
path, token = sys.argv[1:]
need = [f"h{p}{stage}-{token}".encode() for p in "ut" for stage in "12"]
guest = [f"g{p}-{token}-".encode() for p in "utd"]
counts = defaultdict(Counter)
import ipaddress,os
uplinks=[line.split('/') for line in os.environ['ST_UPLINKS'].split(',')]
stats=Counter()
def classify(raw,packet):
    eth=raw[12:14]
    if eth!=b'\x08\x00' or len(raw)<38: return "other"
    src,dst=map(lambda b:str(ipaddress.ip_address(b)),(raw[26:30],raw[30:34]))
    origin='other'
    if any(src==a for m,a in uplinks):origin='host-egress'
    elif any(dst==a for m,a in uplinks):origin='host-ingress'
    elif src=='10.77.0.2':origin='vm-internal'
    elif dst=='10.77.0.2':origin='vm-return'
    elif src=='10.77.0.1':origin='vswitch'
    mac='uplink' if any(raw[6:12].hex()==m.lower() for m,a in uplinks) else 'different'
    o=14+4*(raw[14]&15)
    port='dns-out' if raw[o+2:o+4]==b'\0\x35' else 'dns-in' if raw[o:o+2]==b'\0\x35' else 'other'
    return origin+' '+mac+' '+port+' proto='+str(raw[23])
data = open(path, "rb").read()
i = 0
section = -1
endian = "<"
while i + 12 <= len(data):
    if data[i:i+4] == b"\x0a\x0d\x0d\x0a":
        section += 1
        magic = data[i+8:i+12]
        endian = "<" if magic == b"\x4d\x3c\x2b\x1a" else ">" if magic == b"\x1a\x2b\x3c\x4d" else None
        if not endian: raise SystemExit("BLOCKED invalid pcapng byte order")
    typ, size = struct.unpack_from(endian+"II", data, i)
    if size < 12 or i+size > len(data) or struct.unpack_from(endian+"I",data,i+size-4)[0] != size:
        raise SystemExit("BLOCKED malformed or truncated pcapng")
    if typ == 6 and size >= 32:
        iface, hi, lo, captured, original = struct.unpack_from(endian+"IIIII",data,i+8)
        if captured > size-32: raise SystemExit("BLOCKED malformed packet block")
        packet = data[i+28:i+28+captured].lower()
        row = counts[(section,iface)]
        for kind,markers in [('control',need),('guest',guest)]:
            if any(x in packet for x in markers):
                stats[(kind,classify(data[i+28:i+28+captured],packet))]+=1
        for idx, label in enumerate(need):
            if label in packet: row[f"host{idx}"] += 1
        for idx, label in enumerate(guest):
            if label in packet: row[f"guest{idx}"] += 1
    i += size
if i != len(data): raise SystemExit("BLOCKED incomplete pcapng")
for k,v in sorted(stats.items()):print("EVIDENCE",*k,v)
positive = [v for v in counts.values() if all(v[f"host{j}"] for j in range(4))]
if not positive:
    print("BLOCKED no NIC capture with before and after UDP/TCP DNS positive controls")
    print("DETAIL host positive marker packet counts", [sum(v[f"host{j}"] for v in counts.values()) for j in range(4)])
    sys.exit(2)
# Any interface with some host positive controls is an additional potential uplink.
witnesses = [v for v in counts.values() if any(v[f"host{j}"] for j in range(4))]
leaks = [sum(v[f"guest{j}"] for v in witnesses) for j in range(3)]
print("PASS host plaintext DNS positive controls at both ends; witnesses =",len(positive))
print("DETAIL guest UDP/TCP/default DNS canary packets on host-positive NICs =",leaks)
print("DETAIL other capture interface count =",len(counts)-len(witnesses))
if any(leaks):
    print("FAIL guest-labelled plaintext DNS visible on host-positive NIC")
    sys.exit(1)
print("PASS no guest-labelled plaintext DNS in continuous host-positive NIC capture")
