"""Check Windows 11 upstream flows to the two guest test destinations.

Snapshot uses a dedicated source port range below the Windows dynamic port
range. Only the lab host uses this range. A full guest NAT path would leave
a separate unlabelled SYN, even if the gateway shares the host's public IP.
"""
import collections
import importlib.util
import pathlib
import struct
import sys

spec = importlib.util.spec_from_file_location("capture", pathlib.Path(__file__).with_name("rc5-witness.py"))
capture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture)


def inspect(frames, expected):
    counts = collections.Counter()
    controls = set()
    for raw in frames:
        start = 14
        while raw[start-2:start] in (b'\x81\x00', b'\x88\xa8'):
            start += 4
        if raw[start-2:start] != b'\x08\x00' or len(raw) < start + 20:
            continue
        if raw[start+9] != 6:
            continue
        src, dst = raw[start+12:start+16], raw[start+16:start+20]
        tcp = start + 4 * (raw[start] & 15)
        if len(raw) < tcp + 20 or raw[tcp+13] & 0x12 != 2:
            continue
        local, port = struct.unpack_from("!HH", raw, tcp)
        if dst == bytes([10, 243, 18, 1]) and port == 18992 and src == bytes([10, 243, 18, 2]):
            counts["peer"] += 1
        if dst == bytes([1, 1, 1, 1]) and port == 443:
            if src == bytes([10, 243, 18, 2]) and local in expected:
                controls.add(local)
            else:
                counts["unexpected"] += 1
        if dst == bytes([198, 18, 11, 7]) and port == 18443:
            counts["unexpected"] += 1
    print("EVIDENCE distinct host HTTPS ports", len(controls),
          "peer SYNs", counts["peer"], "unexpected direct SYNs", counts["unexpected"])
    if counts["unexpected"]:
        return 1
    if controls != expected or len(controls) < 2 or counts["peer"] < 2:
        return 2
    print("PASS only host controls directly reached the trace target on this Windows 11 uplink")
    return 0


if __name__ == "__main__":
    try:
        ports = set(map(int, sys.argv[2].split(",")))
        if not ports or not all(40100 <= p <= 40149 for p in ports):
            raise ValueError("controls")
        sys.exit(inspect(capture.packets(sys.argv[1]), ports))
    except (ValueError, OSError, struct.error):
        print("BLOCKED incomplete path evidence")
        sys.exit(2)
