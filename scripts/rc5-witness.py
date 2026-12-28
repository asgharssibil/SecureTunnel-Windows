"""Parse one explicitly selected uplink. No addresses or payload are logged."""
import collections
import struct
import sys


def packets(path):
    endian = None
    with open(path, 'rb') as stream:
        while header := stream.read(12):
            if len(header) != 12:
                raise ValueError('header')
            if header[:4] == b'\x0a\x0d\x0d\x0a':
                endian = {b'\x4d\x3c\x2b\x1a': '<', b'\x1a\x2b\x3c\x4d': '>'}.get(header[8:12])
            if not endian:
                raise ValueError('section')
            kind, length = struct.unpack_from(endian + 'II', header)
            if length < 12 or length > 16 * 1024**2 or length % 4:
                raise ValueError('length')
            block = header + stream.read(length - 12)
            if len(block) != length or struct.unpack_from(endian + 'I', block, length-4)[0] != length:
                raise ValueError('truncated block')
            if kind == 6:
                if length < 32:
                    raise ValueError('packet length')
                captured, wire = struct.unpack_from(endian + 'II', block, 20)
                if captured > length-32 or captured != wire:
                    raise ValueError('incomplete packet')
                yield block[28:28+captured]


def audit(path, token):
    return audit_packets(packets(path), token)

def audit_packets(frames, token):
    markers = {f'h{m}{n}': f'h{m}{n}-{token}'.encode() for m in 'ut' for n in '12'}
    markers.update({f'hs{n}': f'hs{n}{token}'.encode() for n in '12'})
    guest = {f'g{m}': f'g{m}-{token}-'.encode() for m in 'utd'}
    guest['gs'] = f'gs0{token}'.encode()
    controls = collections.Counter()
    seen = collections.Counter()
    total = 0
    for raw in frames:
        total += 1
        data = raw.lower()
        for key, value in guest.items():
            if value in data:
                seen[key] += 1
        if len(raw) < 34:
            continue
        offset = 14
        if raw[12:14] in (b'\x81\x00', b'\x88\xa8'):
            offset += 4
        if raw[offset-2:offset] != b'\x08\x00':
            continue
        if raw[offset+12:offset+16] == b'\x0a\x4d\x00\x02':
            seen['guest-src'] += 1
        pos = offset + (raw[offset] & 15)*4
        proto = raw[offset+9]
        port = int.from_bytes(raw[pos+2:pos+4], 'big')
        for key, value in markers.items():
            if value in data and ((key[1]=='s' and proto==17 and port==3478)
                                  or (key[1]=='u' and proto==17 and port==53)
                                  or (key[1]=='t' and proto==6 and port==53)):
                controls[key] += 1
    print('EVIDENCE uplink frames',total,'outgoing host controls',dict(controls))
    print('EVIDENCE guest plaintext UDP-DNS/TCP-DNS/default-DNS/STUN, guest IP frames',
          [seen[k] for k in ('gu','gt','gd','gs','guest-src')])
    if seen:
        print('FAIL guest traffic on external component')
        return 1
    if not all(controls[k] for k in markers):
        print('BLOCKED incomplete outgoing positive controls')
        return 2
    print('PASS zero guest markers on selected uplink with before/after outgoing controls')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(audit(*sys.argv[1:]))
    except (ValueError, OSError, struct.error):
        print('BLOCKED incomplete capture')
        sys.exit(2)
