#!/usr/bin/env bash
set -euo pipefail
sudo apt-get update -qq
sudo apt-get install -y -qq qemu-utils cloud-image-utils wireguard-tools
mkdir -p dot-fixture
cd dot-fixture
base=https://cloud-images.ubuntu.com/noble/current
curl --fail --location --retry 2 -o cloud.img "$base/noble-server-cloudimg-amd64.img"
curl --fail --location --retry 2 -o SHA256SUMS "$base/SHA256SUMS"
sha=$(awk '$2 ~ /noble-server-cloudimg-amd64.img$/ {print $1; exit}' SHA256SUMS)
[[ "$sha" =~ ^[0-9a-f]{64}$ ]]
echo "$sha  cloud.img" | sha256sum -c
qemu-img convert -f qcow2 -O vhdx cloud.img guest.vhdx
rm cloud.img
umask 077
wg genkey > peer.key
wg pubkey < peer.key > peer.pub
wg genkey > client.key
wg pubkey < client.key > client.pub
python3 - <<'PY'
import os,json,base64,pathlib,subprocess
def b64(path): return base64.b64encode(pathlib.Path(path).read_bytes()).decode()
def read(path):return pathlib.Path(path).read_text().strip()
def write(path,content,mode="0755"):
    return {"path":path,"content":content,"permissions":mode}
peer_script="""#!/bin/bash
set -eu
modprobe wireguard
ip link add wg0 type wireguard
ip address add 198.18.11.2/32 dev wg0
/usr/local/bin/wg set wg0 listen-port 51820 private-key /root/peer.key peer CLIENTPUB allowed-ips 198.18.11.1/32
ip link set wg0 up
ip route add 198.18.11.1/32 dev wg0
mkdir -p /var/tmp/dot-peer
printf ST_TUNNEL_PEER >/var/tmp/dot-peer/health
systemd-run --unit=dot-peer-http /usr/bin/python3 -m http.server 8080 --bind 198.18.11.2 --directory /var/tmp/dot-peer
systemd-run --unit=dot-peer-ready /usr/bin/python3 -m http.server 8081 --bind 10.78.0.2 --directory /var/tmp/dot-peer
""".replace("CLIENTPUB",read("client.pub"))
probe=pathlib.Path("../scripts/dot-guest-probe.py").read_text()
for role,mac,addr,files,cmd in [
 ("peer","02:15:5d:78:00:02","10.78.0.2/24",[
  {"path":"/usr/local/bin/wg","content":b64("/usr/bin/wg"),"encoding":"b64","permissions":"0755"},
  write("/root/peer.key",read("peer.key")+"\n","0600"),write("/usr/local/bin/dot-peer",peer_script)],
  ["/usr/local/bin/dot-peer"]),
 ("agent","02:15:5d:77:00:02","10.77.0.2/24",[write("/usr/local/bin/dot-probe.py",probe)],
  ["systemd-run --unit=dot-agent-probe /usr/bin/python3 /usr/local/bin/dot-probe.py"])]:
    cfg={"hostname":"dot-"+role,"manage_etc_hosts":True,"ssh_pwauth":False,
         "disable_root":True,"package_update":False,"package_upgrade":False,
         "write_files":files,"runcmd":cmd}
    nic={"match":{"macaddress":mac},"set-name":"eth0","addresses":[addr],"dhcp4":False,"dhcp6":False,"optional":True}
    if role=="agent":
        # Deliberately try a default route from inside the untrusted guest.
        nic["addresses"].append("fd77:77::2/64")
        nic["routes"]=[{"to":"0.0.0.0/0","via":"10.77.0.1"},{"to":"::/0","via":"fd77:77::1"}]
    net={"version":2,"ethernets":{"lan":nic}}
    pathlib.Path(role+"-user").write_text("#cloud-config\n"+json.dumps(cfg)+"\n")
    pathlib.Path(role+"-net").write_text(json.dumps(net))
    pathlib.Path(role+"-meta").write_text("instance-id: dot-"+role+"\nlocal-hostname: dot-"+role+"\n")
    subprocess.run(["cloud-localds","--network-config",role+"-net",role+".iso",role+"-user",role+"-meta"],check=True)
PY
# Only synthetic, disposable local peer keys; no production credential.
rm peer.key client.pub peer-user agent-user peer-net agent-net peer-meta agent-meta SHA256SUMS
