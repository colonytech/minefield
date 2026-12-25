#!/usr/bin/env python3
"""Live Core 28.1 acceptance of coinbase-bound Vessel80 signal and MFCL v3 root."""
from pathlib import Path
from hashlib import sha256
import base64, json, os, socket, subprocess, time, urllib.request, urllib.error
HERE=Path(os.environ.get("MFCL_V3_OUT",str(Path(__file__).resolve().parent/"proof")))
HERE.mkdir(parents=True,exist_ok=True)
FIX=Path(__file__).resolve().parents[2]/"circle014/mf01_vault_redemption_001/fixtures"
STOCK=Path(os.environ["MFCL_V3_STOCK_BITCOIND"])
PATCHED=Path(os.environ["MFCL_V3_PATCHED_BITCOIND"])
def port():
    s=socket.socket();s.bind(("127.0.0.1",0));p=s.getsockname()[1];s.close();return p
def dh(x):return sha256(sha256(x).digest()).digest()
class Node:
    def __init__(self,name,binary):
        self.binary=binary
        self.path=HERE/"nodes"/(name+"-"+str(time.time_ns()))
        self.path.mkdir(parents=True)
        self.rpc=port();self.p2p=port()
        args=[str(binary),"-regtest","-datadir="+str(self.path),"-rpcport="+str(self.rpc),"-port="+str(self.p2p),
              "-server=1","-listen=0","-connect=0","-dnsseed=0","-fixedseeds=0","-discover=0",
              "-rpcbind=127.0.0.1","-rpcallowip=127.0.0.1","-dbcache=24","-par=1","-printtoconsole=0"]
        self.log=(self.path/"process.log").open("wb")
        self.proc=subprocess.Popen(args,stdout=self.log,stderr=subprocess.STDOUT)
        for _ in range(300):
            if self.proc.poll() is not None:raise RuntimeError((self.path/"process.log").read_text()[-5000:])
            try:self.info=self.call("getblockchaininfo");break
            except (FileNotFoundError,ConnectionError,OSError,RuntimeError):time.sleep(.05)
        else:raise RuntimeError("Core start timeout")
    def call(self,method,*params):
        cookie=(self.path/"regtest/.cookie").read_text().strip()
        auth=base64.b64encode(cookie.encode()).decode()
        payload=json.dumps({"jsonrpc":"2.0","id":"v3","method":method,"params":list(params)}).encode()
        req=urllib.request.Request("http://127.0.0.1:"+str(self.rpc),payload,{"Content-Type":"application/json","Authorization":"Basic "+auth})
        try:
            with urllib.request.urlopen(req,timeout=60) as response:out=json.loads(response.read())
        except urllib.error.HTTPError as e:out=json.loads(e.read())
        if out.get("error"):raise RuntimeError(out["error"])
        return out["result"]
    def stop(self):
        if self.proc.poll() is None:
            try:self.call("stop");self.proc.wait(timeout=15)
            except Exception:self.proc.terminate();self.proc.wait(timeout=5)
        self.log.close()
def submit(node,blob):
    hh=dh(bytes.fromhex(blob)[:80])[::-1].hex()
    response=node.call("submitblock",blob)
    try:exact=node.call("getblock",hh,0)==blob
    except RuntimeError:exact=False
    return {"hash":hh,"submitblock":response,"exact_block_readback":exact,"height":node.call("getblockcount"),"active_tip":node.call("getbestblockhash")}
def feed_h1_h4(node):
    for i in range(1,5):
        b=(FIX/f"block{i}.hex").read_text().strip()
        r=submit(node,b)
        assert r["submitblock"] is None and r["height"]==i and r["exact_block_readback"],(i,r)
def run_stock_signal(proof):
    out=[]
    for i,blob in enumerate(proof["signal_block_hexes"]):
        node=Node("stock-signal-"+str(i),STOCK)
        try:
            feed_h1_h4(node)
            result=submit(node,blob)
            assert result["submitblock"] is None and result["height"]==5 and result["exact_block_readback"],result
            out.append(result)
        finally:node.stop()
    return out
def run():
    proof=json.loads((HERE/"fixture-result.json").read_text())
    result={"schema":"minefield.vessel80-mfcl-v3-core-differential.v1","patched_binary":str(PATCHED),"stock_binary":str(STOCK),
            "native_engine_job":"native-job.json","native_emitted_seq":proof["native_emitted_signal"]["seq"],
            "immutable_job_template":"native-job.json:coinbase_template_hex",
            "source_commitment":"Source/v4(network, normalized version/time base76, immutable template74); packet/root are stripped in BaseCandidate",
            "no_circular_merkle":"Each share Merkle is SHA256d(template74 with seq at bytes48..51), independent of final MFCL packet and root in the parent block coinbase.",
            "same_lease_key":proof["same_lease_key"],"distinct_work_ids":proof["distinct_work_ids"],
            "signal_blocks":run_stock_signal(proof),"blocks":[]}
    if not PATCHED.exists():
        (HERE/"live-stock-result.json").write_text(json.dumps(result,indent=2)+"\n")
        print(json.dumps(result,indent=2));return
    node=Node("patched-v3",PATCHED)
    try:
        feed_h1_h4(node)
        bad=submit(node,proof["mutated_block_hex"])
        assert bad["submitblock"]=="bad-mf01-root" and bad["height"]==4,bad
        result["blocks"].append({"gate":"patched-mutated-full-signal",**bad})
        good=submit(node,proof["block_hex"])
        assert good["submitblock"] is None and good["height"]==5 and good["exact_block_readback"],good
        result["blocks"].append({"gate":"patched-v3-two-signals-same-lease",**good})
    finally:node.stop()
    for case,blob in (("stock-mutated-full-signal",proof["mutated_block_hex"]),("stock-v3-two-signals-same-lease",proof["block_hex"])):
        node=Node(case,STOCK)
        try:
            feed_h1_h4(node)
            r=submit(node,blob)
            assert r["submitblock"] is None and r["height"]==5 and r["exact_block_readback"],r
            result["blocks"].append({"gate":case,**r})
        finally:node.stop()
    (HERE/"live-result.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({"signal_blocks":result["signal_blocks"],"blocks":result["blocks"],"same_lease_key":result["same_lease_key"],"distinct_work_ids":result["distinct_work_ids"]},indent=2))
if __name__=="__main__":run()
