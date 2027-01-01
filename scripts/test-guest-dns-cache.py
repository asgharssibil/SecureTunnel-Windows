"""Loopback-only regression for the guest DNS cache using the pinned engine.

Keep the resolver and the engine running independently. No TUN, OS resolver
or public network is used. The positive control must demonstrate that an
unexpired answer survives an upstream outage with the previous settings.
"""
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import threading
import time

HOST = "127.0.0.1"
A = b"\xc0\x00\x02\x07"
ENGINE = os.environ["ST_TEST_SING_BOX"]


def exact(sock, size):
    buf = bytearray()
    while len(buf) < size:
        data = sock.recv(size - len(buf))
        if not data:
            raise ConnectionError()
        buf.extend(data)
    return bytes(buf)


def serve(listener, closed, hits):
    listener.settimeout(.1)
    while not closed.is_set():
        try:
            stream, _ = listener.accept()
        except socket.timeout:
            continue
        with stream:
            stream.settimeout(1)
            try:
                length, = struct.unpack("!H", exact(stream, 2))
                query = exact(stream, length)
                # The upstream may have added an EDNS record. Only echo the question.
                end = query.index(b"\0", 12) + 5
                answer = query[:2] + bytes.fromhex("81800001000100000000") + query[12:end]
                answer += bytes.fromhex("c00c00010001000000b40004") + A
                hits.append(True)
                stream.sendall(struct.pack("!H", len(answer)) + answer)
            except (OSError, ValueError):
                continue


def ask(port, label, ident, timeout):
    query = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0)
    query += bytes([len(label)]) + label + b"\x04test\0\0\x01\0\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((HOST, port))
        sock.send(query)
        try:
            data = sock.recv(4096)
        except (socket.timeout, ConnectionResetError, ConnectionRefusedError):
            return False
    if len(data) < 12 or data[:2] != query[:2]:
        raise RuntimeError("Unexpected response")
    return int.from_bytes(data[6:8], "big") > 0


def check(disabled):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tmp:
        tmp.bind((HOST, 0))
        port = tmp.getsockname()[1]
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((HOST, 0))
        listener.listen()
        closed = threading.Event()
        hits = []
        responder = threading.Thread(target=serve, args=(listener, closed, hits), daemon=True)
        responder.start()
        cfg = {
            "log": {"disabled": True},
            "inbounds": [{"type": "direct", "network": "udp", "listen": HOST,
                          "listen_port": port, "override_address": HOST, "override_port": 53}],
            "dns": {"servers": [{"type": "tcp", "tag": "protected", "server": HOST,
                                 "server_port": listener.getsockname()[1], "detour": "relay"}],
                    "final": "protected", "disable_cache": disabled},
            "outbounds": [{"type": "direct", "tag": "relay", "inet4_bind_address": HOST}],
            "route": {"rules": [{"action": "hijack-dns"}], "final": "relay"},
        }
        proc = subprocess.Popen([ENGINE, "run", "-c", "stdin"], stdin=subprocess.PIPE)
        try:
            proc.stdin.write(json.dumps(cfg).encode())
            proc.stdin.close()
            for n in range(25):
                if proc.poll() is not None:
                    raise RuntimeError("Pinned engine exited")
                if ask(port, b"warm", 100+n, .7):
                    break
                time.sleep(.15)
            else:
                raise RuntimeError("No positive control")
            closed.set()
            responder.join(2)
            if not hits or responder.is_alive():
                raise RuntimeError("No controlled upstream shutdown")
            listener.close()
            warm = ask(port, b"warm", 201, 2)
            cold = ask(port, b"unused", 202, 2)
            print("OBSERVED disable_cache=%s after upstream stop warm=%s cold=%s" %
                  (disabled, warm, cold))
            if proc.poll() is not None or cold or warm == disabled:
                raise RuntimeError("Unexpected resolver behavior")
        finally:
            closed.set()
            responder.join(2)
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)


if __name__ == "__main__":
    source = (Path(__file__).resolve().parents[1] / "tools/vm-isolation/Guest-Operations.ps1").read_text()
    expected = "dns=@{disable_cache=$true;servers=@(@{type='tcp';tag='protected';server='1.1.1.1';server_port=53;detour='relay'});final='protected'}"
    if source.count(expected) != 1 or "port=53;action='hijack-dns'" not in source:
        raise RuntimeError("Expected protected guest DNS policy")
    check(False)
    check(True)
    print("PASS guest resolver cache control and fail-closed DNS on upstream loss")
