"""Calibration cases for the Windows 11 upstream path observer."""
import contextlib
import io
import importlib.util
import pathlib
import struct

spec = importlib.util.spec_from_file_location("path_observer", pathlib.Path(__file__).with_name("check-private-path.py"))
observer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observer)

def syn(address, source, dest, tags=0, flags=2, sender=0x0af31202):
    ether = bytes(12) + tags * b'\x81\x00\x00\x04' + b'\x08\x00'
    ipv4 = struct.pack("!BBHHHBBHII", 0x45, 0, 40, 0, 0, 64, 6, 0, sender, address)
    tcp = struct.pack("!HHIIBBHHH", source, dest, 0, 0, 0x50, flags, 0, 0, 0)
    return ether + ipv4 + tcp

control = [syn(0x01010101, p, 443) for p in (40101,40102)]
peer = [syn(0x0af31201, p, 18992) for p in (51001,51002)]
good = control + peer
tests = [
    (good,0),
    (peer,2),
    (control,2),
    (good[1:],2),
    (good[:-1],2),
    (good + [syn(0x01010101,40111,443)],1),
    (good + [syn(0x01010101,50111,443,1)],1),
    (good + [syn(0x01010101,50111,443,2)],1),
    (good + [syn(0xc6120b07,40102,18443)],1),
    (good + [syn(0x01010101,40101,443,sender=0x0a4d0002)],1),
    (good + [syn(0x01010101,50111,443,flags=0x12)],0),
    (good + [syn(0x01010101,50111,443,flags=0x10)],0),
]
for frames,expected in tests:
    with contextlib.redirect_stdout(io.StringIO()):
        actual=observer.inspect(frames,{40101,40102})
    if actual!=expected:
        raise RuntimeError("unexpected calibration result")
print("PASS", len(tests), "path checks including unexpected direct SYNs, control identity, VLAN and missing evidence")
