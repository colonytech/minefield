#!/usr/bin/env python3
"""Live Core28 MFCL v1 continuity and v2 same-nonce cross-lane differential."""
from pathlib import Path
from hashlib import sha256
import base64,json,os,socket,subprocess,time,urllib.request,urllib.error
HERE=Path(__file__).resolve().parent
FIX=HERE.parents[1]/"circle014/mf01_vault_redemption_001/fixtures"
PROOF=Path(os.environ.get("MFCL_V2_OUT",str(HERE/"proof")))
BINARY=Path(os.environ["MFCL_V2_PATCHED_BITCOIND"])
STOCK=Path(os.environ["MFCL_V2_STOCK_BITCOIND"])
def port():
    s=socket.socket();s.bind(("127.0.0.1",0));p=s.getsockname()[1];s.close();return p
def dh(x):return sha256(sha256(x).digest()).digest()
class Node:
    def __init__(self,name,binary=BINARY):
        self.binary=binary
        self.path=PROOF/name; self.path.mkdir(parents=True,exist_ok=False)
        self.rpc=port(); self.p2p=port()
        args=[str(self.binary),"-regtest","-datadir="+str(self.path),"-rpcport="+str(self.rpc),"-port="+str(self.p2p),
              "-server=1","-listen=0","-connect=0","-dnsseed=0","-fixedseeds=0","-discover=0",
              "-rpcbind=127.0.0.1","-rpcallowip=127.0.0.1","-dbcache=24","-par=1",
              "-debug=bench","-logtimestamps=0","-printtoconsole=0"]
        self.log=(self.path/"process.log").open("wb")
        self.proc=subprocess.Popen(args,stdout=self.log,stderr=subprocess.STDOUT)
        for i in range(300):
            if self.proc.poll() is not None:raise RuntimeError((self.path/"process.log").read_text()[-5000:])
            try:
                self.info=self.call("getblockchaininfo");break
            except (FileNotFoundError,ConnectionError,OSError,RuntimeError):
                time.sleep(.05)
        else:raise RuntimeError("start timeout")
    def call(self,method,*params):
        cookie=(self.path/"regtest/.cookie").read_text().strip()
        auth=base64.b64encode(cookie.encode()).decode()
        data=json.dumps({"jsonrpc":"2.0","id":"v2","method":method,"params":list(params)}).encode()
        req=urllib.request.Request("http://127.0.0.1:"+str(self.rpc),data,{"Content-Type":"application/json","Authorization":"Basic "+auth})
        try:
            with urllib.request.urlopen(req,timeout=40) as response:out=json.loads(response.read())
        except urllib.error.HTTPError as e:out=json.loads(e.read())
        if out.get("error"):raise RuntimeError(out["error"])
        return out["result"]
    def stop(self):
        if self.proc.poll() is None:
            try:self.call("stop");self.proc.wait(timeout=15)
            except Exception:self.proc.terminate();self.proc.wait(timeout=5)
        self.log.close()
def submit(node,b):
    hh=dh(bytes.fromhex(b)[:80])[::-1].hex()
    response=node.call("submitblock",b)
    try:exact=node.call("getblock",hh,0)==b
    except RuntimeError:exact=False
    return {"hash":hh,"submitblock":response,"raw_readback":exact,"height":node.call("getblockcount"),"active_tip":node.call("getbestblockhash")}
def run():
    proof=json.loads((PROOF/"build-result.json").read_text())
    result={"schema":"minefield.mfcl-v2-live-regtest.v1","patched_binary":str(BINARY),"stock_binary":str(STOCK),"nodes":[],"blocks":[]}
    node=Node("patched-live3")
    try:
        result["nodes"].append({"client":node.call("getnetworkinfo")["subversion"],"networkactive":node.call("getnetworkinfo")["networkactive"],"initial_height":node.call("getblockcount")})
        for i in range(1,5):
            r=submit(node,(FIX/f"block{i}.hex").read_text().strip())
            assert r["submitblock"] is None and r["height"]==i and r["raw_readback"],(i,r)
            result["blocks"].append({"gate":"v1-height"+str(i),**r})
        bad=submit(node,proof["mutated_lane_block_hex"])
        assert bad["submitblock"]=="bad-mf01-root" and bad["height"]==4 and bad["active_tip"]!=bad["hash"],bad
        result["blocks"].append({"gate":"v2-lane-mutation",**bad})
        good=submit(node,proof["block_hex"])
        assert good["submitblock"] is None and good["height"]==5 and good["raw_readback"],good
        result["blocks"].append({"gate":"v2-two-lane-same-nonce",**good})
        assert node.call("getbestblockhash")==proof["block_hash"]
    finally:node.stop()
    node=Node("patched-v1-control2")
    try:
        for i in range(1,6):
            r=submit(node,(FIX/f"block{i}.hex").read_text().strip())
            assert r["submitblock"] is None and r["height"]==i and r["raw_readback"],(i,r)
            result["blocks"].append({"gate":"v1-control-height"+str(i),**r})
    finally:node.stop()
    node=Node("stock-mutated-control",STOCK)
    try:
        result["nodes"].append({"client":node.call("getnetworkinfo")["subversion"],"networkactive":node.call("getnetworkinfo")["networkactive"],"initial_height":node.call("getblockcount")})
        for i in range(1,5):
            r=submit(node,(FIX/f"block{i}.hex").read_text().strip())
            assert r["submitblock"] is None and r["height"]==i and r["raw_readback"],(i,r)
        r=submit(node,proof["mutated_lane_block_hex"])
        assert r["submitblock"] is None and r["height"]==5 and r["raw_readback"] and r["active_tip"]==r["hash"],r
        result["blocks"].append({"gate":"stock-v2-mutated-lane",**r})
    finally:node.stop()
    node=Node("stock-valid-control",STOCK)
    try:
        for i in range(1,5):
            r=submit(node,(FIX/f"block{i}.hex").read_text().strip())
            assert r["submitblock"] is None and r["height"]==i and r["raw_readback"],(i,r)
        r=submit(node,proof["block_hex"])
        assert r["submitblock"] is None and r["height"]==5 and r["raw_readback"] and r["active_tip"]==r["hash"],r
        result["blocks"].append({"gate":"stock-v2-valid",**r})
    finally:node.stop()
    (PROOF/"live-result.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))
if __name__=="__main__":run()
