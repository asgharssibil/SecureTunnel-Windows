#!/usr/bin/env python3
# Disposable VM: only report observations through its local serial port.
import concurrent.futures, json, socket, time, urllib.request, re
def req(url, proxy=False):
    p = {"http":"http://10.77.0.1:7890","https":"http://10.77.0.1:7890"} if proxy else {}
    try:
        o=urllib.request.build_opener(urllib.request.ProxyHandler(p))
        with o.open(url,timeout=2.5) as r:
            return r.read(4096).decode("ascii","replace")
    except Exception:
        return ""
def ip(body):
    m=re.search(r"^ip=(\S+)$",body,re.M)
    return m.group(1) if m else ""
def dns():
    try:
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        s.settimeout(2)
        q=bytes.fromhex("535401000001000000000000076578616d706c6503636f6d0000010001")
        s.sendto(q,("1.1.1.1",53))
        b,_=s.recvfrom(1024)
        s.close()
        return len(b)>=12 and b[:2]==q[:2]
    except Exception:
        return False
def tcp():
    try:
        with socket.create_connection(("1.1.1.1",443),timeout=2): return True
    except Exception: return False
serial=open("/dev/ttyS0","w",buffering=1)
serial.write("ST_READY\n")
with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
    seq=0
    while True:
        t=pool.submit(req,"http://198.18.11.2:8080/health",True)
        d4=pool.submit(req,"https://1.1.1.1/cdn-cgi/trace")
        d6=pool.submit(req,"https://[2606:4700:4700::1111]/cdn-cgi/trace")
        p=pool.submit(req,"https://1.1.1.1/cdn-cgi/trace",True)
        n=pool.submit(dns)
        k=pool.submit(tcp)
        seq+=1
        data={"seq":seq,"ms":int(time.time()*1000),"tunnel":t.result().strip()=="ST_TUNNEL_PEER",
              "direct4":ip(d4.result()),"direct6":ip(d6.result()),"proxy4":ip(p.result()),
              "dns":n.result(),"tcp":k.result()}
        serial.write("STPROBE "+json.dumps(data,separators=(",",":"))+"\n")
        time.sleep(0.25)
