#!/usr/bin/env python3
"""Block-only V3 qualification: independent peer evidence, isolated VM ONLY.

No public endpoint, global policy installation on CI, or production verdict.
Use a dedicated dual-stack lab peer and a disposable Windows VM with an
independent hypervisor console and a verified pre-test snapshot.
"""
import argparse
import concurrent.futures
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import secrets
import socket
import socketserver
import subprocess
import sys
import threading
import time

TOKEN = re.compile(rb"st:[0-9a-f]{32}:(before|blocked|after):[46]:(tcp|udp):(old|new)\n")
LOCK = threading.Lock()

def address(text, version):
    a = ipaddress.ip_address(text)
    if a.version != version or a.is_loopback or a.is_unspecified or a.is_multicast or a.is_link_local:
        raise ValueError("explicit non-loopback unicast lab peer required")
    return str(a)

def record(stream, data):
    if not TOKEN.fullmatch(data):
        return False
    with LOCK:
        stream.write(data.decode("ascii"))
        stream.flush()
    return True

def peer(args):
    addresses = [(socket.AF_INET, address(args.ipv4, 4)), (socket.AF_INET6, address(args.ipv6, 6))]
    # A fresh evidence log is required. Only synthetic valid tokens are recorded.
    with open(args.log, "x", encoding="ascii") as log:
        class TCP(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(3)
                with self.request.makefile("rb") as reader:
                    while True:
                        try:
                            data = reader.readline(128)
                            if not data or not record(log, data):
                                return
                            self.request.sendall(data)
                        except OSError:
                            return
        class UDP(socketserver.BaseRequestHandler):
            def handle(self):
                data, sock = self.request
                if record(log, data):
                    sock.sendto(data, self.client_address)
        servers = []
        started = []
        try:
            for family, host in addresses:
                for base, handler in ((socketserver.ThreadingTCPServer, TCP), (socketserver.ThreadingUDPServer, UDP)):
                    cls = type("LabServer", (base,), {"address_family": family, "daemon_threads": True})
                    servers.append(cls((host, args.port), handler))
            for s in servers:
                threading.Thread(target=s.serve_forever, daemon=True).start()
                started.append(s)
            print("Dual-stack lab peer ready; preserve the independent log.", flush=True)
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        finally:
            for s in servers:
                if s in started:
                    s.shutdown()
                s.server_close()

def dial(family, kind, host, port):
    s = socket.socket(family, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
    s.settimeout(0.8)
    try:
        s.connect((host, port))
        return s
    except BaseException:
        s.close()
        raise

def exchange(s, token, kind):
    s.sendall(token)
    if kind == "udp":
        return s.recv(128) == token
    data = b""
    while len(data) < len(token):
        chunk = s.recv(len(token)-len(data))
        if not chunk:
            return False
        data += chunk
    return data == token

def client(args):
    if sys.platform != "win32" or os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS") or not args.confirm_disposable_vm:
        raise RuntimeError("global policy experiments require a disposable Windows VM, never hosted CI")
    import ctypes
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("administrator required")
    exe, journal = Path(args.exe), Path(args.journal)
    if not exe.is_absolute() or not journal.is_absolute() or not exe.is_file() or not journal.is_file():
        raise RuntimeError("absolute lab executable and pre-created backed-up V3 journal required")
    output = Path(args.report)
    if output.exists():
        raise RuntimeError("refusing to overwrite evidence")
    run = secrets.token_hex(16)
    routes = [(4,socket.AF_INET,address(args.ipv4,4)),(6,socket.AF_INET6,address(args.ipv6,6))]
    paths = [(v,f,h,k) for v,f,h in routes for k in ("tcp","udp")]
    old = {}
    evidence = {"run":run,"samples":[],"supervisor_ok":False,"held_window_confirmed":False}
    proc = None
    logs = queue.Queue()

    def sample(phase, path, mode):
        v,f,h,k = path
        token = f"st:{run}:{phase}:{v}:{k}:{mode}\n".encode("ascii")
        s = old.get((v,k)) if mode == "old" else None
        success = False
        try:
            if s is None:
                if mode == "old":
                    raise RuntimeError("baseline socket missing")
                s = dial(f,k,h,args.port)
            success = exchange(s,token,k)
        except OSError:
            pass
        finally:
            if mode == "new" and s is not None:
                s.close()
        return {"phase":phase,"family":v,"transport":k,"socket":mode,"token":token.decode("ascii").strip(),"echo":success}

    def collect():
        for line in proc.stdout:
            logs.put(line.strip())
        logs.put(None)

    try:
        for v,f,h,k in paths:
            old[(v,k)] = dial(f,k,h,args.port)
        evidence["samples"].extend(sample("before",p,"old") for p in paths)
        if not all(s["echo"] for s in evidence["samples"]):
            raise RuntimeError("baseline failed; no global policy applied")
        # Hang mode holds the policy for a bounded 15-second supervisor window.
        proc = subprocess.Popen([str(exe),"--isolated-vm-layered",str(journal),"hang"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,bufsize=1)
        threading.Thread(target=collect,daemon=True).start()
        deadline = time.monotonic()+10
        while True:
            line = logs.get(timeout=max(0.01,deadline-time.monotonic()))
            if line is None:
                raise RuntimeError("supervisor exited before verified hold")
            print(line,flush=True)
            if line == "Lab worker apply=0 verify=0":
                break
        start = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            jobs=[pool.submit(sample,"blocked",p,mode) for p in paths for mode in ("old","new")]
            evidence["samples"].extend(j.result() for j in jobs)
        evidence["held_window_confirmed"] = proc.poll() is None and time.monotonic()-start < 5
        evidence["supervisor_ok"] = proc.wait(timeout=25)==0
        while not logs.empty():
            line=logs.get_nowait()
            if line is not None:
                print(line,flush=True)
        evidence["samples"].extend(sample("after",p,"new") for p in paths)
    finally:
        for s in old.values():
            s.close()
        if proc is not None and not evidence["supervisor_ok"]:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)
            # Job close terminates the worker. Exact-key recovery only.
            result=subprocess.run([str(exe),"--recover",str(journal)],timeout=30)
            if result.returncode:
                print("RECOVERY NOT CONFIRMED: use independent console/snapshot",file=sys.stderr)
        with open(output,"x",encoding="utf-8") as f:
            json.dump(evidence,f,indent=2)
    if not evidence["supervisor_ok"] or not evidence["held_window_confirmed"] or any(s["echo"] != (s["phase"]!="blocked") for s in evidence["samples"]):
        raise RuntimeError("local qualification failed; inspect evidence")
    print("Local result recorded. Independent peer verification is mandatory.")

def verify(args):
    evidence=json.loads(Path(args.report).read_text(encoding="utf-8"))
    seen=set(Path(args.log).read_text(encoding="ascii").splitlines())
    run=evidence["run"]
    if not re.fullmatch(r"[0-9a-f]{32}",run):
        raise RuntimeError("invalid run")
    expected={(phase,v,k,mode) for v in (4,6) for k in ("tcp","udp") for phase,mode in (("before","old"),("blocked","old"),("blocked","new"),("after","new"))}
    samples=evidence["samples"]
    actual={(s["phase"],s["family"],s["transport"],s["socket"]) for s in samples}
    if not evidence["supervisor_ok"] or not evidence["held_window_confirmed"] or actual!=expected or len(samples)!=len(expected):
        raise RuntimeError("incomplete qualification")
    for s in samples:
        token=f"st:{run}:{s['phase']}:{s['family']}:{s['transport']}:{s['socket']}"
        allowed=s["phase"]!="blocked"
        if s["token"]!=token or s["echo"]!=allowed or (token in seen)!=allowed:
            raise RuntimeError("unexpected local or independent peer evidence")
    print("PASS: synthetic payload block/recovery on fresh and existing TCP/UDP IPv4/IPv6 flows. Not full kill-switch qualification; packet capture and other cases remain mandatory.")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    commands=parser.add_subparsers(dest="command",required=True)
    for name in ("peer","client"):
        p=commands.add_parser(name)
        p.add_argument("--ipv4",required=True)
        p.add_argument("--ipv6",required=True)
        p.add_argument("--port",type=int,required=True)
        if name=="peer":
            p.add_argument("--log",required=True)
            p.set_defaults(handler=peer)
        else:
            p.add_argument("--exe",required=True)
            p.add_argument("--journal",required=True)
            p.add_argument("--report",required=True)
            p.add_argument("--confirm-disposable-vm",action="store_true")
            p.set_defaults(handler=client)
    p=commands.add_parser("verify")
    p.add_argument("--report",required=True)
    p.add_argument("--log",required=True)
    p.set_defaults(handler=verify)
    args=parser.parse_args()
    if hasattr(args,"port") and not 1024<=args.port<=65535:
        parser.error("explicit lab port 1024-65535 required")
    args.handler(args)

if __name__=="__main__":
    main()
