#!/usr/bin/env python3
"""Current-time Vessel80/MFCL v3 stock-to-patched regtest P2P readback."""
from pathlib import Path
from hashlib import sha256
import base64, json, os, socket, subprocess, time, urllib.request, urllib.error
ROOT=Path(os.environ.get("MFCL_V3_OUT",str(Path(__file__).resolve().parent/"proof")))
ROOT.mkdir(parents=True,exist_ok=True)
FIX=Path(__file__).resolve().parents[2]/"circle014/mf01_vault_redemption_001/fixtures"
STOCK=Path(os.environ["MFCL_V3_STOCK_BITCOIND"])
PATCHED=Path(os.environ["MFCL_V3_PATCHED_BITCOIND"])
def free_port():
    s=socket.socket();s.bind(("127.0.0.1",0));p=s.getsockname()[1];s.close();return p
def blockhash(hexblock):
    data=bytes.fromhex(hexblock)
    return sha256(sha256(data[:80]).digest()).digest()[::-1].hex()
class Node:
    def __init__(self,name,binary):
        self.path=ROOT/name
        self.path.mkdir(exist_ok=False)
        self.rpc=free_port(); self.p2p=free_port()
        args=[str(binary),"-regtest","-datadir="+str(self.path),"-rpcport="+str(self.rpc),
              "-port="+str(self.p2p),"-server=1","-listen=1","-bind=127.0.0.1",
              "-dnsseed=0","-fixedseeds=0","-discover=0","-onlynet=ipv4",
              "-rpcbind=127.0.0.1","-rpcallowip=127.0.0.1","-dbcache=24","-par=1",
              "-logtimestamps=0","-printtoconsole=0"]
        self.log=(self.path/"process.log").open("wb")
        self.proc=subprocess.Popen(args,stdout=self.log,stderr=subprocess.STDOUT)
        for _ in range(300):
            if self.proc.poll() is not None:
                raise RuntimeError((self.path/"process.log").read_text()[-5000:])
            try:self.call("getblockchaininfo");break
            except (FileNotFoundError,ConnectionError,OSError,RuntimeError):time.sleep(.05)
        else:raise RuntimeError("start timeout")
    def call(self,method,*params):
        cookie=(self.path/"regtest/.cookie").read_text().strip()
        auth=base64.b64encode(cookie.encode()).decode()
        payload=json.dumps({"jsonrpc":"2.0","id":"v3-p2p","method":method,"params":list(params)}).encode()
        req=urllib.request.Request("http://127.0.0.1:"+str(self.rpc),payload,{"Content-Type":"application/json","Authorization":"Basic "+auth})
        try:
            with urllib.request.urlopen(req,timeout=40) as response:out=json.loads(response.read())
        except urllib.error.HTTPError as e:out=json.loads(e.read())
        if out.get("error"):raise RuntimeError(out["error"])
        return out["result"]
    def stop(self):
        if self.proc.poll() is None:
            try:self.call("stop");self.proc.wait(timeout=20)
            except Exception:self.proc.terminate();self.proc.wait(timeout=5)
        self.log.close()
def submit(node,hexblock):
    h=blockhash(hexblock)
    reply=node.call("submitblock",hexblock)
    try:exact=node.call("getblock",h,0)==hexblock
    except RuntimeError:exact=False
    return {"hash":h,"submitblock":reply,"height":node.call("getblockcount"),
            "tip":node.call("getbestblockhash"),"exact_block_readback":exact}
def await_tip(node,h,seconds=15):
    start=time.monotonic()
    while time.monotonic()-start<seconds:
        if node.call("getbestblockhash")==h:return time.monotonic()-start
        time.sleep(.05)
    return None
def run():
    result={"schema":"minefield.vessel80-mfcl-v3-connected-regtest.v1",
            "source_binary":str(STOCK),"receiver_binary":str(PATCHED),"blocks":[]}
    a=b=None
    try:
        a=Node("p2p-stock-"+str(int(time.time())),STOCK)
        b=Node("p2p-patched-"+str(int(time.time())),PATCHED)
        result["source_subversion"]=a.call("getnetworkinfo")["subversion"]
        result["receiver_subversion"]=b.call("getnetworkinfo")["subversion"]
        for i in range(1,5):
            raw=(FIX/f"block{i}.hex").read_text().strip()
            for node in (a,b):
                r=submit(node,raw)
                assert r["submitblock"] is None and r["height"]==i and r["exact_block_readback"],(i,r)
        result["preload_height_a"]=a.call("getblockcount")
        result["preload_height_b"]=b.call("getblockcount")
        b.call("addnode","127.0.0.1:"+str(a.p2p),"onetry")
        for _ in range(100):
            if a.call("getconnectioncount")>=1 and b.call("getconnectioncount")>=1:break
            time.sleep(.05)
        result["peers_before_submit"]={"a":a.call("getconnectioncount"),"b":b.call("getconnectioncount")}
        assert result["peers_before_submit"]["a"] and result["peers_before_submit"]["b"]
        for _ in range(100):
            pa=a.call("getpeerinfo"); pb=b.call("getpeerinfo")
            if pa and pb and all(p["version"]>=70016 for p in pa+pb):break
            time.sleep(.05)
        result["peer_protocols"]={"a":[p["version"] for p in pa],
                                  "b":[p["version"] for p in pb]}
        assert all(v>=70016 for versions in result["peer_protocols"].values() for v in versions)
        raw5=(ROOT/"valid-block5.hex").read_text().strip()
        sent5=submit(a,raw5)
        result["blocks"].append({"gate":"source-submit-h5","node":"stock",**sent5})
        assert sent5["submitblock"] is None and sent5["exact_block_readback"] and sent5["height"]==5,sent5
        result["source_ibd_after_h5"]=a.call("getblockchaininfo")["initialblockdownload"]
        elapsed5=await_tip(b,sent5["hash"],15)
        result["h5_transfer_s"]=elapsed5
        result["receiver_h5"]={"height":b.call("getblockcount"),"tip":b.call("getbestblockhash"),
                               "exact_block_readback":b.call("getblock",sent5["hash"],0)==raw5}
        assert elapsed5 is not None and result["receiver_h5"]["height"]==5 and result["receiver_h5"]["exact_block_readback"],result["receiver_h5"]
        raw6=(ROOT/"valid-block6.hex").read_text().strip()
        sent6=submit(a,raw6)
        result["blocks"].append({"gate":"source-submit-h6","node":"stock",**sent6})
        assert sent6["submitblock"] is None and sent6["exact_block_readback"] and sent6["height"]==6,sent6
        elapsed6=await_tip(b,sent6["hash"],15)
        result["h6_transfer_s"]=elapsed6
        result["receiver_h6"]={"height":b.call("getblockcount"),"tip":b.call("getbestblockhash"),
                               "exact_block_readback":b.call("getblock",sent6["hash"],0)==raw6}
        assert elapsed6 is not None and result["receiver_h6"]["height"]==6 and result["receiver_h6"]["exact_block_readback"],result["receiver_h6"]
        result["networkactive"]={"a":a.call("getnetworkinfo")["networkactive"],"b":b.call("getnetworkinfo")["networkactive"]}
        result["success"]=True
    except Exception as e:
        result["success"]=False;result["error"]=repr(e)
        raise
    finally:
        (ROOT/"p2p-result.json").write_text(json.dumps(result,indent=2)+"\n")
        if b:b.stop()
        if a:a.stop()
    print(json.dumps(result,indent=2))
if __name__=="__main__":run()
