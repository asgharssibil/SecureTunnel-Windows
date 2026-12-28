import os,struct,tempfile,importlib.util,contextlib,io
i=importlib.util.spec_from_file_location('capture','scripts/rc5-witness.py')
probe=importlib.util.module_from_spec(i);i.loader.exec_module(probe)
def block(ty,data):
 data+=b'\0'*(-len(data)%4)
 n=12+len(data)
 return struct.pack('<II',ty,n)+data+struct.pack('<I',n)
sh=block(0x0a0d0d0a,struct.pack('<IHHQ',0x1a2b3c4d,1,0,2**64-1))+block(1,struct.pack('<HHI',1,0,65535))
t='dca762ff'
def make(marker,src=False,vlan=False,wire=0):
 mode=marker[1]
 b=marker.encode('ascii')+b'\0'
 proto=6 if mode=='t' else 17
 port=3478 if mode=='s' else 53
 head=b'X'*12+(b'\x81\0\0\1' if vlan else b'')+b'\x08\x00'
 ip=struct.pack('!BBHHHBBHII',69,0,28+len(b),0,0,64,proto,0,0x0a4d0002 if src else 0xc0000201,0x01010101)
 raw=head+ip+struct.pack('!HHHH',35100,port,8+len(b),0)+b
 return block(6,struct.pack('<IIIII',0,0,2,len(raw),wire or len(raw))+raw)
markers=[f'h{m}{n}-{t}.example.com.' for m in 'ut' for n in '12']+[f'hs{n}{t}0' for n in '12']
pos=[make(m,vlan=n%2) for n,m in enumerate(markers)]
def test(raw,code):
 with tempfile.TemporaryDirectory() as d:
  with open(os.path.join(d,'probe.pcapng'),'wb') as f:f.write(sh+raw)
  with contextlib.redirect_stdout(io.StringIO()):
   try:a=probe.audit(f.name,t)
   except ValueError:a=2
  assert a==code,(a,code)
allp=b''.join(pos)
test(allp,0)
for k in range(6):test(b''.join(pos[:k]+pos[k+1:]),2)
for m in [f'g{x}-{t}-711' for x in 'utd']+[f'gs0{t}0']:test(allp+make(m.upper()),1)
test(allp+make('xx',src=True,vlan=True),1)
test(allp[:-1],2);test(allp+make('tt',wire=1600),2)
print('14/14 synthetic controls, injected DNS and STUN, VLAN, guest source, truncation and missing controls')
