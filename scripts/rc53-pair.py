"""Two ephemeral CI machines. Only the peer runs a VLESS server, loopback only.

The extra authenticated test link carries the unmodified Reality connection.
Its public bootstrap record omits all direct addresses. A run accepts only its
sibling endpoint, selected through the same GitHub run's immutable artifact.
Neither endpoint accepts a caller-supplied destination.
"""
import asyncio
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import urllib.request
import uuid

import iroh

ALPN = b"securetunnel/rc53-lab/1"
DIR = Path(os.environ["RUNNER_TEMP"]) / "rc53-pair"
ROLE = os.environ["ST_SIDE"]
SERVER = ROLE == "peer"
stage = "setup"
streams = 0


def put(name, value="ok"):
    tmp = DIR / (name + ".tmp")
    tmp.write_text(value, encoding="ascii")
    tmp.replace(DIR / name)


def trace():
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )
    url = "https://1.1.1.1/cdn-cgi/trace"
    with opener.open(url, timeout=10) as resp:
        if resp.status != 200 or resp.url != url:
            raise ValueError("unexpected trace")
        address, = [x[3:] for x in resp.read(8192).decode().splitlines() if x.startswith("ip=")]
    if not ipaddress.IPv4Address(address).is_global:
        raise ValueError("invalid trace")
    return address


def create_peer():
    path = Path(os.environ["ProgramFiles"]) / "SecureTunnel Development" / "sing-box.exe"
    keypair = subprocess.check_output(
        [str(path), "generate", "reality-keypair"], stderr=subprocess.DEVNULL, timeout=12
    ).decode()
    private = re.search(r"PrivateKey:\s*([a-zA-Z0-9_-]{43})", keypair)[1]
    public = re.search(r"PublicKey:\s*([a-zA-Z0-9_-]{43})", keypair)[1]
    user = str(uuid.uuid4())
    rules = []
    for port in (53, 443):
        rules.append(dict(ip_cidr=["1.1.1.1/32"], port=port, network="tcp",
                          action="route", outbound="test"))
    rules.append(dict(ip_cidr=["198.18.11.7/32"], port=18443, network="tcp",
                      action="route", outbound="test", override_address="1.1.1.1", override_port=443))
    rules.append({"action": "reject"})
    cfg = {
        "log": {"disabled": True},
        "inbounds": [{
            "type": "vless", "tag": "lab", "listen": "127.0.0.1", "listen_port": 18992,
            "users": [{"uuid": user}],
            "tls": {"enabled": True, "server_name": "cloudflare-dns.com", "reality": {
                "enabled": True, "handshake": {"server": "1.1.1.1", "server_port": 443},
                "private_key": private, "short_id": ["aabbccdd"],
            }},
        }],
        "outbounds": [{"type": "direct", "tag": "test"}],
        "route": {"rules": rules},
    }
    proc = subprocess.Popen([str(path), "run", "-c", "stdin"], stdin=subprocess.PIPE,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=path.parent)
    proc.stdin.write(json.dumps(cfg).encode())
    proc.stdin.close()
    return proc, public, user


async def wait_file(name, seconds):
    for _ in range(seconds * 2):
        if (DIR / "stop").exists():
            raise RuntimeError("stopping")
        if (DIR / name).is_file():
            return (DIR / name).read_text(encoding="utf-8-sig")
        await asyncio.sleep(.5)
    raise TimeoutError(name)


async def pipe(reader, writer, tx, rx):
    # An authenticated stream has one fixed destination and limited lifetime.
    global streams
    streams += 1

    async def send():
        while data := await reader.read(16384):
            await tx.write_all(data)
        await tx.finish()

    async def receive():
        while data := await rx.read(16384):
            writer.write(data)
            await writer.drain()

    tasks = [asyncio.create_task(f()) for f in (send, receive)]
    try:
        done, _ = await asyncio.wait(tasks, timeout=90, return_when=asyncio.FIRST_COMPLETED)
        for job in done:
            job.result()
        if tasks[1] in done:
            with contextlib.suppress(Exception):
                await tx.finish()
    finally:
        for job in tasks:
            job.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        writer.close()


async def answer(stream):
    with contextlib.suppress(Exception):
        reader, writer = await asyncio.open_connection("127.0.0.1", 18992)
        await pipe(reader, writer, stream.send(), stream.recv())


async def serve(ep, expected, proc, hello):
    global stage
    stage = "accept"
    while True:
        incoming = await ep.accept_next()
        accepting = await incoming.accept()
        conn = await accepting.connect()
        if conn.remote_id() == expected:
            break
        conn.close(1, b"wrong job")
    stage = "peer-control"
    control = await conn.accept_bi()
    rx, tx = control.recv(), control.send()
    if await rx.read_exact(4) != b"test" or proc.poll() is not None:
        raise RuntimeError()
    await tx.write_all(hello)
    await tx.finish()
    put("ready")
    stage = "peer-samples"
    pending = set()
    try:
        while True:
            stream = await asyncio.wait_for(conn.accept_bi(), 75)
            src = stream.recv()
            command = await asyncio.wait_for(src.read_exact(1), 10)
            if command == b"V":
                if proc.poll() is not None or len(pending) >= 64:
                    raise RuntimeError()
                task = asyncio.create_task(answer(stream))
                pending.add(task)
                task.add_done_callback(pending.discard)
            elif command in (b"P", b"Q"):
                reply = stream.send()
                await reply.write_all(b"ok")
                await reply.finish()
                if command == b"Q":
                    await asyncio.sleep(.5)
                    return
            else:
                raise ValueError()
    finally:
        for item in list(pending):
            item.cancel()


def seal_control(payload):
    # Only the signed-in test account may recover the one-use fixture details.
    command = "$ErrorActionPreference='Stop'; $x=[Console]::ReadLine(); ConvertFrom-SecureString (ConvertTo-SecureString $x -AsPlainText -Force)"
    sealed = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                            input=(payload+"\n").encode("ascii"), capture_output=True,
                            check=True, timeout=15).stdout.decode("ascii").strip()
    if not re.fullmatch("[0-9a-fA-F]{100,}", sealed):
        raise ValueError()
    put("control.dpapi", sealed)


async def call(conn, command, limit):
    st = await conn.open_bi()
    tx, rx = st.send(), st.recv()
    await tx.write_all(command)
    await tx.finish()
    return await asyncio.wait_for(rx.read_to_end(limit), 15)


async def client(ep, address, host_ip):
    global stage
    stage = "pairing"
    conn = await asyncio.wait_for(ep.connect(address, ALPN), 45)
    if conn.remote_id() != address.id():
        raise ValueError()
    stage = "distinct-exit"
    hello = await call(conn, b"test", 256)
    pub, user, remote = hello.decode("ascii").split(" ")
    if not re.fullmatch("[a-zA-Z0-9_-]{43}", pub) or str(uuid.UUID(user)) != user:
        raise ValueError()
    if not ipaddress.IPv4Address(remote).is_global or remote == host_ip:
        raise ValueError()
    stage = "seal"
    seal_control(hello.decode("ascii"))
    put("ready")
    stage = "wait-for-guest"

    async def local(reader, writer):
        # Listen only on the host side of the isolated test switch. Reject
        # anything other than the lab host's own TCP traffic.
        if writer.get_extra_info("peername")[0] != "10.77.0.1":
            writer.close()
            return
        try:
            st = await conn.open_bi()
            tx = st.send()
            await tx.write_all(b"V")
            await pipe(reader, writer, tx, st.recv())
        except Exception:
            writer.close()

    listener = None
    try:
        while not (DIR / "stop").exists():
            if (DIR / "activate").exists() and listener is None:
                stage = "local-test-socket"
                listener = await asyncio.start_server(local, "10.77.0.1", 18995)
                put("listening")
                stage = "active-test"
            if await call(conn, b"P", 16) != b"ok":
                raise ValueError()
            await asyncio.sleep(3)
        if await call(conn, b"Q", 16) != b"ok":
            raise ValueError()
    finally:
        if listener is not None:
            listener.close()
            await listener.wait_closed()


async def main():
    global stage
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError()
    if ROLE not in ("peer", "guest"):
        raise ValueError()
    stage = "baseline"
    public_ip = trace()
    stage = "bind"
    ep = await iroh.Endpoint.bind(iroh.EndpointOptions(alpns=[ALPN] if SERVER else None))
    proc = None
    try:
        stage = "online"
        await asyncio.wait_for(ep.online(), 55)
        if SERVER:
            stage = "restricted-peer"
            proc, pub, user = create_peer()
            await asyncio.sleep(2)
            if proc.poll() is not None:
                raise RuntimeError()
        # Only the public ephemeral identity and the developer relay URL
        # are exchanged as one-day Actions artifacts. No direct addresses.
        record = {"id": str(ep.id()), "relay": ep.addr().relay_url()}
        if not record["relay"] or not record["relay"].startswith("https://"):
            raise ValueError()
        put("public.json", json.dumps(record))
        stage = "rendezvous"
        other = json.loads(await wait_file("sibling.json", 360))
        expected = iroh.EndpointId.from_string(other["id"])
        if SERVER:
            await serve(ep, expected, proc, f"{pub} {user} {public_ip}".encode("ascii"))
        else:
            await client(ep, iroh.EndpointAddr(expected, other["relay"], []), public_ip)
        put("done", str(streams))
    finally:
        if proc is not None:
            proc.terminate()
            proc.wait(timeout=10)
        await ep.close()


if __name__ == "__main__":
    try:
        asyncio.run(asyncio.wait_for(main(), 70*60))
    except Exception as error:
        put("blocked", stage+" "+type(error).__name__)
        sys.exit(2)
