#!/usr/bin/env python3
"""Four real Bitcoin Core private-regtest nodes. No external peers/funds."""
from __future__ import annotations
import base64,hashlib,json,os,pathlib,socket,struct,subprocess,time,urllib.request,urllib.error
ROOT=pathlib.Path(__file__).resolve().parents[1]
def dh(b):return hashlib.sha256(hashlib.sha256(b).digest()).digest()
def vi(n):
 if n<253:return bytes([n])
 if n<65536:return b'\xfd'+struct.pack('<H',n)
 return b'\xfe'+struct.pack('<I',n)
def sn(n):
 if n==0:return b'\x00'
 if 1<=n<=16:return bytes([0x50+n])
 b=n.to_bytes(max(1,(n.bit_length()+7)//8),'little')
 if b[-1]&128:b+=b'\0'
 return bytes([len(b)])+b

def freeport():
 with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
class RpcError(Exception):pass
class Node:
 def __init__(self,idx,path):self.idx=idx;self.path=path;self.proc=None;self.rpcport=freeport();self.p2p=freeport();self.calls=[]
 def start(self):
  self.path.mkdir(parents=True,exist_ok=True)
  args=[str(ROOT/'dependencies/core/bitcoind'),'-regtest',f'-datadir={self.path}',f'-port={self.p2p}',f'-rpcport={self.rpcport}',
   '-server=1','-listen=1','-bind=127.0.0.1','-rpcbind=127.0.0.1','-rpcallowip=127.0.0.1','-connect=0','-dnsseed=0','-fixedseeds=0','-discover=0','-upnp=0','-natpmp=0',
   '-dbcache=24','-par=1','-txindex=1','-fallbackfee=0.00001','-printtoconsole=0']
  self.console=(self.path/'process.log').open('ab');self.proc=subprocess.Popen(args,stdout=self.console,stderr=self.console)
  for _ in range(200):
   if self.proc.poll() is not None:raise RuntimeError((self.path/'process.log').read_text()[-3000:])
   try:
    self.call('getblockchaininfo');return
   except Exception:time.sleep(.05)
  raise RuntimeError('Core startup deadline')
 def call(self,method,*params,wallet=None):
  cookie=(self.path/'regtest/.cookie').read_text().strip()
  url=f'http://127.0.0.1:{self.rpcport}/'+('wallet/'+wallet if wallet else '')
  req=urllib.request.Request(url,json.dumps({'jsonrpc':'2.0','id':1,'method':method,'params':params}).encode(),{'Authorization':'Basic '+base64.b64encode(cookie.encode()).decode(),'Content-Type':'application/json'})
  t=time.monotonic_ns()
  try:
   with urllib.request.urlopen(req,timeout=20) as r:x=json.loads(r.read())
  except urllib.error.HTTPError as e:x=json.loads(e.read())
  # Authentication and wallet private keys never enter evidence.
  self.calls.append({'method':method,'wall_ns':time.monotonic_ns()-t,'error':x.get('error')})
  if x.get('error'):raise RpcError(x['error'])
  return x['result']
 def cpu_ns(self):
  f=pathlib.Path(f'/proc/{self.proc.pid}/stat')
  if not f.exists():return 0
  a=f.read_text().split();return round((int(a[13])+int(a[14]))/os.sysconf('SC_CLK_TCK')*1e9)
 def stop(self):
  if self.proc and self.proc.poll() is None:
   try:self.call('stop')
   except Exception:pass
   try:self.proc.wait(15)
   except subprocess.TimeoutExpired:self.proc.terminate();self.proc.wait(5)
  if hasattr(self,'console'):self.console.close()
class Network:
 def __init__(self,path):self.path=path;self.nodes=[Node(i,path/f'node{i}') for i in range(4)];self.events=[];self.clock=1793560000
 def event(self,name,**data):
  r={'event':name,'utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),**data};self.events.append(r)
  with (self.path/'events.jsonl').open('a') as f:f.write(json.dumps(r)+'\n')
 def start(self):
  self.path.mkdir(parents=True,exist_ok=True)
  for n in self.nodes:n.start();n.call('setmocktime',self.clock)
  self.connect([(0,1),(1,2),(2,3),(3,0)])
  self.event('started',versions=[n.call('getnetworkinfo')['subversion'] for n in self.nodes],identities=[{'pid':n.proc.pid,'rpc':n.rpcport,'p2p':n.p2p} for n in self.nodes])
 def connect(self,edges):
  for a,b in edges:self.nodes[a].call('addnode',f'127.0.0.1:{self.nodes[b].p2p}','onetry')
  for _ in range(100):
   if all(n.call('getconnectioncount') for n in self.nodes):break
   time.sleep(.03)
 def sync(self,indices=None,expected=None):
  ix=list(range(4)) if indices is None else indices
  for _ in range(250):
   vals=[self.nodes[i].call('getbestblockhash') for i in ix]
   if len(set(vals))==1 and (expected is None or vals[0]==expected):return vals[0]
   time.sleep(.02)
  raise RuntimeError(('sync timeout',ix,vals,expected))
 def template(self,idx=0):
  self.clock+=1
  for n in self.nodes:n.call('setmocktime',self.clock)
  return self.nodes[idx].call('getblocktemplate',{'rules':['segwit']})
 def stop(self):
  for n in self.nodes:n.stop()
  (self.path/'RPC_COSTS.json').write_text(json.dumps([{'node':n.idx,'calls':n.calls,'exit':n.proc.returncode} for n in self.nodes],indent=2))

def coinbase(height,outputs,commitment=None,tag=b'NETWORK001'):
 ss=sn(height)+bytes([len(tag)])+tag
 vin=b'\x01'+bytes(32)+b'\xff'*4+vi(len(ss))+ss+b'\xff'*4
 out=list(outputs)
 if commitment:out.append((0,bytes.fromhex(commitment)))
 vout=vi(len(out))+b''.join(struct.pack('<Q',v)+vi(len(s))+s for v,s in out)
 stripped=struct.pack('<I',2)+vin+vout+bytes(4)
 full=struct.pack('<I',2)+b'\x00\x01'+vin+vout+b'\x01\x20'+bytes(32)+bytes(4) if commitment else stripped
 return full,dh(stripped)
def merkle(items):
 a=list(items)
 while len(a)>1:
  if len(a)%2:a.append(a[-1])
  a=[dh(a[i]+a[i+1]) for i in range(0,len(a),2)]
 return a[0]
def make_job(tpl,outputs,tag=b'NETWORK001'):
 cb,txid=coinbase(tpl['height'],outputs,tpl.get('default_witness_commitment'),tag)
 txs=tpl['transactions'];root=merkle([txid]+[bytes.fromhex(t['txid'])[::-1] for t in txs])
 prefix=struct.pack('<I',tpl['version'])+bytes.fromhex(tpl['previousblockhash'])[::-1]+root+struct.pack('<I',tpl['curtime'])+bytes.fromhex(tpl['bits'])[::-1]
 assert len(prefix)==76
 return {'template':tpl,'prefix':prefix,'body':vi(1+len(txs))+cb+b''.join(bytes.fromhex(t['data']) for t in txs),'coinbase':cb,'coinbase_txid':txid[::-1].hex(),'outputs':outputs,'target':int(tpl['target'],16)}
def solve(job,start=0):
 for n in range(start,start+100000):
  header=job['prefix']+struct.pack('<I',n);d=dh(header)
  if int.from_bytes(d,'little')<=job['target']:return header+job['body'],d[::-1].hex(),n
 raise RuntimeError('bounded regtest search')
def submit(net,job,idx=0,sync_indices=None):
 blob,bid,nonce=solve(job);r=net.nodes[idx].call('submitblock',blob.hex())
 if r is not None:raise RuntimeError(('rejected',r,job['template']))
 net.sync(sync_indices,bid)
 net.event('block',height=job['template']['height'],block=bid,nonce=nonce,node=idx,transactions=1+len(job['template']['transactions']))
 return blob,bid,nonce
if __name__=='__main__':
 net=Network(ROOT/'run/construction02')
 try:
  net.start();t=net.template();job=make_job(t,[(t['coinbasevalue'],b'\x51')]);blob,bid,n=submit(net,job)
  print(json.dumps({'block':bid,'height':[n.call('getblockcount') for n in net.nodes],'nonce':n}))
  (ROOT/'raw/FIRST_BLOCK.hex').write_text(blob.hex())
 finally:net.stop()
