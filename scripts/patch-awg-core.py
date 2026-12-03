"""Reproduce a narrowly scoped local patch to pinned AWG Go v3.1.20260814.

The first blocked TUN read may have used an S4 offset captured before IPC
configuration was committed. Rebase the completed packet to current padding.
No peer parameters are removed and no fallback to regular WireGuard is allowed.
The original upstream tests remain mandatory.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

MODULE = "github.com/amnezia-vpn/amneziawg-go/v3"
VERSION = "v3.1.20260814"
OLD = """\t\t\telem := elems[i]
\t\t\telem.packet = bufs[i][offset : offset+sizes[i]]
\t\t\telem.padding = padding

\t\t\t// lookup peer"""
NEW = """\t\t\telem := elems[i]
\t\t\t// A blocking TUN read can straddle the initial UAPI S4 update.
\t\t\t// Use the actual read offset to locate the plaintext, then move it
\t\t\t// to the currently configured transport padding before encryption.
\t\t\tcurrentPadding := device.paddings.transport.Load()
\t\t\tpacket, ok := secureTunnelRebaseTUNPacket(bufs[i], offset, sizes[i], currentPadding)
\t\t\tif !ok {
\t\t\t\tcontinue
\t\t\t}
\t\t\telem.packet = packet
\t\t\telem.padding = currentPadding

\t\t\t// lookup peer"""
HELPER = """
// secureTunnelRebaseTUNPacket moves plaintext in place, safely handling
// overlapping source and destination. The encryption routine uses the new
// offset for both the authenticated header and the payload.
func secureTunnelRebaseTUNPacket(buffer []byte, readOffset, size int, currentPadding uint32) ([]byte, bool) {
    if readOffset < 0 || size <= 0 || readOffset > len(buffer) || size > len(buffer)-readOffset {
        return nil, false
    }
    next := uint64(MessageTransportHeaderSize) + uint64(currentPadding)
    if next > uint64(len(buffer)) || uint64(size) > uint64(len(buffer))-next {
        return nil, false
    }
    offset := int(next)
    if offset != readOffset {
        copy(buffer[offset:offset+size], buffer[readOffset:readOffset+size])
    }
    return buffer[offset:offset+size], true
}
"""
TEST = r'''package device

import ("bytes"; "testing")

func TestSecureTunnelRebaseTUNPacket(t *testing.T) {
    payload := []byte{0x45, 0, 0, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
    for _, c := range []struct { old, current uint32 }{{0,25},{25,0},{25,25},{20,25}} {
        b := make([]byte, 256)
        oldOffset := MessageTransportHeaderSize + int(c.old)
        copy(b[oldOffset:], payload)
        got, ok := secureTunnelRebaseTUNPacket(b, oldOffset, len(payload), c.current)
        if !ok || !bytes.Equal(got, payload) { t.Fatalf("rebase failed: %d to %d", c.old, c.current) }
        newOffset := MessageTransportHeaderSize + int(c.current)
        if !bytes.Equal(b[newOffset:newOffset+len(payload)], payload) { t.Fatal("wrong payload placement") }
    }
    if _, ok := secureTunnelRebaseTUNPacket(make([]byte, 32), 16, 20, 25); ok { t.Fatal("source overflow accepted") }
    if _, ok := secureTunnelRebaseTUNPacket(make([]byte, 32), 16, 12, 25); ok { t.Fatal("destination overflow accepted") }
}
'''

def main():
    root = Path(sys.argv[1]).resolve(strict=True)
    if not (root / "go.mod").is_file():
        raise SystemExit("missing AWG Windows module")
    expected = subprocess.check_output(["go", "list", "-m", "-json", MODULE], cwd=root, text=True)
    selected = json.loads(expected)
    if selected.get("Version") != VERSION or selected.get("Replace"):
        raise SystemExit("unexpected AWG dependency")
    download = json.loads(subprocess.check_output(["go", "mod", "download", "-json", MODULE+"@"+VERSION], cwd=root, text=True))
    if download.get("Error") or not download.get("Dir") or not download.get("Sum"):
        raise SystemExit("AWG module download failed")
    sumline = f"{MODULE} {VERSION} {download['Sum']}"
    if sumline not in (root / "go.sum").read_text().splitlines():
        raise SystemExit("AWG module sum mismatch")
    target = root.parent / "patched-awg-core"
    if target.exists():
        raise SystemExit("refusing to overwrite patched module")
    shutil.copytree(download["Dir"], target)
    path = target / "device" / "send.go"
    original = path.read_bytes()
    s = original.decode("utf-8")
    if s.count(OLD) != 1:
        raise SystemExit("pinned source context mismatch")
    path.chmod(path.stat().st_mode | stat.S_IWRITE)
    path.write_bytes((s.replace(OLD, NEW, 1)+HELPER).encode("utf-8"))
    test_path = target / "device" / "securetunnel_padding_test.go"
    test_path.write_text(TEST, encoding="utf-8", newline="\n")
    subprocess.run(["gofmt", "-w", str(path), str(test_path)], check=True)
    subprocess.run(["go", "mod", "edit", "-replace="+MODULE+"=../patched-awg-core"], cwd=root, check=True)
    print("Pinned AWG source:", VERSION, download["Sum"])
    print("Original send.go SHA256:", hashlib.sha256(original).hexdigest())
    print("Patched send.go SHA256:", hashlib.sha256(path.read_bytes()).hexdigest())

if __name__ == "__main__":
    main()
