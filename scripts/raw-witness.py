"""Receive-only OS IP witness on the disposable lab's selected IPv4 uplink.
The socket never sends, stores or prints payloads, names or IP addresses.
"""
from pathlib import Path
import ipaddress
import os
import runpy
import socket
import sys
import time

def main():
    if os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted' or os.environ.get('GITHUB_ACTIONS')!='true':
        return 2
    interface=str(ipaddress.IPv4Address(sys.argv[1]))
    token=sys.argv[2]
    base=Path(os.environ['RUNNER_TEMP'])
    assert len(token)==8 and int(token,16)>=0
    ready=base/(token+'.ready')
    stop=base/(token+'.stop')
    witness=runpy.run_path(str(Path(__file__).with_name('rc5-witness.py')))
    def stream():
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP) as sock:
            sock.bind((interface,0))
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4*1024*1024)
            sock.ioctl(socket.SIO_RCVALL,socket.RCVALL_ON)
            sock.settimeout(0.35)
            ready.touch(exist_ok=False)
            try:
                deadline=time.monotonic()+2100
                end=0.
                while time.monotonic()<deadline:
                    if not end and stop.exists():
                        end=time.monotonic()+1.0
                    if end and time.monotonic()>end:
                        return
                    try:
                        data=sock.recv(65535)
                    except socket.timeout:
                        continue
                    if len(data)<20 or data[0]>>4!=4:
                        raise ValueError('incomplete IPv4 input')
                    # The shared parser expects Ethernet encapsulation. Only
                    # the EtherType is needed for raw network-layer records.
                    yield bytes(12)+b'\x08\x00'+data
                raise ValueError('time limit')
            finally:
                sock.ioctl(socket.SIO_RCVALL,socket.RCVALL_OFF)
    return witness['audit_packets'](stream(),token)
if __name__=='__main__':
    try: result=main()
    except Exception as exc:
        print('BLOCKED socket witness',type(exc).__name__)
        result=2
    sys.exit(result)
