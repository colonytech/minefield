#!/usr/bin/env python3
"""Fresh connected custom signet Vessel80 -> MFCL v3 -> Core peer."""
import base64, hashlib, json, os, socket, struct, subprocess, sys, time, urllib.request, urllib.error
from pathlib import Path
from io import BytesIO
REPO=Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO/"research/circle013/mf01_mixed_q64_001"))
sys.path.insert(0, str(REPO/"research/circle010/consensus/source"))
sys.path.insert(0, os.environ.get("CORE_FUNCTIONAL_DIR", "/tmp/mfcl-v3-core28/test/functional"))

import mf01_bridge_journey as legacy
import mixed_journey as mixed
from field_codec import Member, Packet, Plan, allocate, frozen_weights, h, dh
from test_framework.messages import CBlock, CBlockHeader, CTransaction
from test_framework.key import ECKey
from test_framework.script import CScript, OP_CHECKSIG, OP_RETURN

BASE=Path(os.environ.get("MFCL_SIGNET_OUT", "/tmp/mfcl-v3-connected-signet-"+time.strftime("%Y%m%dT%H%M%S")))
BASE.mkdir(exist_ok=True)
FIX=REPO/"research/circle013/mf01_mixed_q64_001/proof/signet/blocks"
STOCK=Path(os.environ.get("MFCL_V3_STOCK_BITCOIND", "/tmp/mfcl-v2-exp-20261219/bitcoin-28.1/bin/bitcoind"))
PATCHED=Path(os.environ.get("MFCL_V3_PATCHED_BITCOIND", "/tmp/mfcl-v3-core28/src/bitcoind"))
VESSEL=Path(os.environ.get("PA_VESSEL80_BINARY", "/tmp/mfcl-v3-signal-20261219/pa_vessel80"))
TMPL=bytearray.fromhex("02000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0a510845b4193a00000000ffffffff010000000000000000046a024d4600000000")
assert len(TMPL)==74
TMPL[42]=0x55
TMPL[44:48]=b"MFV3"
VMASK=0x1fffffe0
LMASK=0x0001e000
R=5_000_000_000

def save(name, obj):
    (BASE/name).write_text(json.dumps(obj, indent=2)+"\n")
def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]
def target(bits):
    return (bits&0x007fffff) << (8*((bits>>24)-3))
def header(b):
    return CBlockHeader.serialize(b)
def block(raw):
    b=CBlock()
    b.deserialize(BytesIO(bytes.fromhex(raw)))
    return b
def bhash(raw):
    return dh(bytes.fromhex(raw[:160]))[::-1].hex()
def u32(x):
    return struct.pack("<I",x)
def u64(x):
    return struct.pack("<Q",x)
def script_push(payload):
    return bytes(CScript([OP_RETURN,payload]))
def lease(s):
    return (((s["version"]&LMASK)>>13)<<32)|s["nonce"]
def coinbase_for(template,seq):
    b=bytearray(template)
    b[48:52]=seq.to_bytes(4,"big")
    return bytes(b)
def signal_header(base,s,template):
    b=bytearray(base)
    b[0:4]=u32(s["version"])
    b[36:68]=dh(coinbase_for(template,s["seq"]))
    b[68:72]=u32(s["ntime"])
    b[76:80]=u32(s["nonce"])
    return bytes(b)
def packet(height,network,source,program,provider,members,template,signals):
    out=b"MFCL\x03"+u32(height)+network+source+program+bytes([len(provider)])+provider+struct.pack("<H",len(members))
    for first,count,script in members:
        out+=u64(first)+u64(count)+bytes([len(script)])+script
    out+=bytes(template)+struct.pack("<H",len(signals))
    for s in signals:
        out+=u32(s["seq"])+u32(s["version"])+u32(s["ntime"])+u32(s["nonce"])
    return out
def source_for(base,network,template):
    b=bytearray(base[:76])
    b[0:4]=u32(int.from_bytes(b[:4],"little")&~VMASK)
    b[68:72]=u32(int.from_bytes(b[68:72],"little")&~4095)
    return h(b"MineField/Source/v4\x00"+network+bytes(b)+bytes(template))
def leaf(base,s,template,script,network,nettarget):
    hd=signal_header(base,s,template)
    digest=dh(hd)
    wid=h(b"MineField/Work/v1\x00"+network+hd)
    achieved=int.from_bytes(digest,"little")
    weight=(1<<256)//(max(achieved,nettarget)+1)
    framed=b"\x00\x01"+wid+bytes([len(script)])+script+digest+weight.to_bytes(32,"little")
    return wid,dh(framed),dict(s,header=hd.hex(),sha256d=digest[::-1].hex(),work_id=wid.hex(),owner_script=script.hex(),weight=weight)
def root_for(base,signals,template,members,network,nettarget):
    all_leaves=[]
    rows=[]
    for s in signals:
        key=lease(s)
        owner=next(script for first,count,script in members if first<=key<first+count)
        wid,leafhash,entry=leaf(base,s,template,owner,network,nettarget)
        all_leaves.append((wid,leafhash))
        rows.append(entry)
    level=[leafhash for _,leafhash in sorted(all_leaves)]
    while len(level)>1:
        if len(level)&1: level.append(level[-1])
        level=[dh(b"\x01"+a+b) for a,b in zip(level[::2],level[1::2])]
    return level[0] if level else bytes(32),rows
class Node(legacy.Node):
    def start(self):
        self.path.mkdir(parents=True,exist_ok=False)
        args=[str(self.binary),"-signet","-signetchallenge="+self.challenge.hex(),
              "-datadir="+str(self.path),"-port="+str(self.p2p_port),"-rpcport="+str(self.rpc_port),
              "-server=1","-listen=1","-bind=127.0.0.1","-dnsseed=0","-fixedseeds=0",
              "-discover=0","-onlynet=ipv4","-rpcbind=127.0.0.1","-rpcallowip=127.0.0.1",
              "-dbcache=24","-par=1","-assumevalid=0","-logtimestamps=0","-printtoconsole=0"]
        self.log=(self.path/"process.log").open("wb")
        self.process=subprocess.Popen(args,stdout=self.log,stderr=subprocess.STDOUT)
        for _ in range(300):
            if self.process.poll() is not None:
                raise RuntimeError((self.path/"process.log").read_text()[-3000:])
            try:return self.call("getblockchaininfo")
            except (FileNotFoundError,ConnectionError,OSError,RuntimeError):time.sleep(.05)
        raise RuntimeError("node start timeout")
def submit(node,raw):
    hash_=bhash(raw)
    result=node.call("submitblock",raw)
    try: exact=node.call("getblock",hash_,0)==raw
    except RuntimeError: exact=False
    return {"hash":hash_,"submitblock":result,"height":node.call("getblockcount"),"tip":node.call("getbestblockhash"),"exact":exact}
def wait_tip(node,hash_,timeout=25):
    start=time.monotonic()
    while time.monotonic()-start<timeout:
        if node.call("getbestblockhash")==hash_:return time.monotonic()-start
        time.sleep(.1)
    return None
def complete_signal_from_native(item,base,template,nettarget):
    original=bytes.fromhex(item["header_hex"])
    seq=item["merkle_seq"]
    s={"seq":seq,"version":int.from_bytes(original[:4],"little"),
       "ntime":int.from_bytes(original[68:72],"little"),
       "nonce":int.from_bytes(original[76:80],"little")}
    assert signal_header(base,s,template)==original
    native_real=dh(original)[::-1].hex()
    start=s["nonce"]
    prefix=original[:76]
    checks=0
    for i in range(30_000_000):
        nonce=(start+i)&0xffffffff
        digest=dh(prefix+u32(nonce))
        checks+=1
        if int.from_bytes(digest,"little")<=nettarget:
            s["nonce"]=nonce
            return s,{"native_coordinate":dict(s,nonce=start),"native_advertised_digest":item["hash_be_hex"],
                      "native_exact_sha256d":native_real,"exact_nonce_checks":checks,"completed_sha256d":digest[::-1].hex()}
    raise RuntimeError("signal PoW continuation exhausted")
def main():
    started=time.monotonic()
    key=ECKey();key.set(legacy.PRIVATE_KEY,True)
    challenge=bytes(CScript([key.get_pubkey().get_bytes(),OP_CHECKSIG]))
    stock=patched=None
    receipt={"schema":"minefield.vessel80-mfcl-v3-connected-custom-signet.v1",
             "network":"custom signet, signer challenge scoped, local P2P 127.0.0.1",
             "stock_binary":str(STOCK),"patched_binary":str(PATCHED),"vessel_binary":str(VESSEL),
             "native_job":{},"peer":{},"blocks":[]}
    try:
        stock=Node(0,BASE/"stock",STOCK,challenge)
        patched=Node(1,BASE/"patched",PATCHED,challenge)
        stock.start();patched.start()
        genesis=stock.call("getblockhash",0)
        assert patched.call("getblockhash",0)==genesis
        network=bytes.fromhex(genesis)
        tip=genesis
        for height in range(1,5):
            raw=(FIX/f"block{height}.hex").read_text().strip()
            a=submit(stock,raw);b=submit(patched,raw)
            assert a["submitblock"] is None and b["submitblock"] is None,(height,a,b)
            assert a["exact"] and b["exact"],(height,a,b)
            tip=a["hash"]
        patched.call("addnode","127.0.0.1:"+str(stock.p2p_port),"onetry")
        for _ in range(200):
            if stock.call("getconnectioncount") and patched.call("getconnectioncount"):break
            time.sleep(.1)
        for _ in range(200):
            stock_peers=stock.call("getpeerinfo")
            patched_peers=patched.call("getpeerinfo")
            if stock_peers and patched_peers and all(
                p["version"] >= 70016 for p in stock_peers+patched_peers
            ): break
            time.sleep(.05)
        receipt["peer"]={"stock_connections":stock.call("getconnectioncount"),
                         "patched_connections":patched.call("getconnectioncount"),
                         "stock_protocols":[p["version"] for p in stock_peers],
                         "patched_protocols":[p["version"] for p in patched_peers]}
        assert receipt["peer"]["stock_connections"] and receipt["peer"]["patched_connections"],receipt["peer"]
        assert all(v>=70016 for versions in (
            receipt["peer"]["stock_protocols"],receipt["peer"]["patched_protocols"]
        ) for v in versions),receipt["peer"]
        gbt=patched.call("getblocktemplate",{"rules":["signet","segwit","minefield"]})
        assert gbt["height"]==5 and gbt["previousblockhash"]==tip
        bits=int(gbt["bits"],16)
        nettarget=target(bits)
        now=int(time.time())
        time_floor=max(now,int(gbt["curtime"]),int(gbt["mintime"]))
        base_time=((time_floor+4095)//4096)*4096
        block_time=base_time+100
        assert block_time<=now+7200
        plan_prev=Plan(h(b"CIRCLE011 signed signet program"),b"\x52",(Member(0,1<<32,b"\x51"),))
        prior=block((FIX/"block4.hex").read_text().strip())
        p4=Packet(4,network,bytes(32),plan_prev)
        payouts=allocate(plan_prev,frozen_weights(header(prior),p4),gbt["coinbasevalue"])
        owner_a=mixed.p2mr(b"v3-signet-owner-A")
        owner_b=mixed.p2mr(b"v3-signet-owner-B")
        provider=owner_a
        program=h(b"MF01 v3 Vessel80 connected custom signet")
        members=[(0,1<<32,owner_a),(1<<32,15*(1<<32),owner_b)]
        outputs=[(0,script_push(packet(5,network,bytes(32),program,provider,members,TMPL,[])))]
        outputs.extend((amount,script) for script,amount in payouts)
        outputs+=[(0,mixed.carrier_script(bytes(32),())),(0,legacy.mf01_script(bytes(32)))]
        base=legacy.make_unsigned(5,tip,block_time,bits,outputs,b"MFV3-SIGNET-5",gbt["version"])
        bh=bytearray(header(base))
        bh[:4]=u32(0x20000000)
        bh[36:68]=bytes(32)
        bh[68:72]=u32(base_time)
        bh[76:80]=bytes(4)
        cmd=[str(VESSEL),"--simd16","--header-hex",bh.hex(),
             "--regtest-coinbase-hex",TMPL.hex(),"--cavities","65536","--tensor-reps","64","--target-zeros","0"]
        native=json.loads(subprocess.check_output(cmd,text=True,timeout=90))
        save("native-raw.json",native)
        assert native["unique_real_merkle_roots"]==4194304
        assert native["state_uncompute_errors"]==0 and native["pass_h_decode_errors"]==0
        receipt["native_job"]={"genesis":genesis,"height":5,"previousblockhash":tip,"version":gbt["version"],
                               "bits":gbt["bits"],"target":str(nettarget),"template_header":bh.hex(),
                               "coinbase_template74":TMPL.hex(),"fused_ms":native["fused_onchip_pass_ms"],
                               "roots":native["unique_real_merkle_roots"],
                               "represented_yh_per_s":native["factored_256b_softspace_yh_per_s"],
                               "emitted":len(native["hits"])}
        baseheader=header(base)
        assert baseheader[4:36]==bh[4:36] and baseheader[72:76]==bh[72:76]
        selected=[]
        seen_lanes=set()
        for item in native["hits"]:
            s={"seq":item["merkle_seq"],"version":int.from_bytes(bytes.fromhex(item["header_hex"])[:4],"little")}
            lane=(s["version"]&LMASK)>>13
            if lane in seen_lanes or int.from_bytes(bytes.fromhex(item["header_hex"])[68:72],"little")>now+7200:continue
            selected.append(item);seen_lanes.add(lane)
            if len(selected)==2:break
        assert len(selected)==2
        signals=[];continuations=[]
        for item in selected:
            s,record=complete_signal_from_native(item,bh,TMPL,nettarget)
            assert int.from_bytes(dh(signal_header(baseheader,s,TMPL)),"little")<=nettarget
            signals.append(s);continuations.append(record)
        signals.sort(key=lambda s:(s["seq"],s["version"],s["ntime"],s["nonce"]))
        root,leaves=root_for(baseheader,signals,TMPL,members,network,nettarget)
        source=source_for(baseheader,network,TMPL)
        outputs[0]=(0,script_push(packet(5,network,source,program,provider,members,TMPL,signals)))
        outputs[-1]=(0,legacy.mf01_script(root))
        unsigned5=legacy.make_unsigned(5,tip,block_time,bits,outputs,b"MFV3-SIGNET-5",gbt["version"])
        pow_start=time.monotonic()
        solved5=legacy.sign_and_solve(unsigned5,challenge,key,limit=50_000_000)
        receipt["native_job"].update({"source":source.hex(),"mf01_root":root.hex(),
                                      "signals":signals,"continuations":continuations,"leaves":leaves,
                                      "h5_parent_nonce_checks":solved5["nonce"]+1,
                                      "h5_parent_solve_s":time.monotonic()-pow_start})
        (BASE/"block5.hex").write_text(solved5["block"]+"\n")
        save("checkpoint-h5.json",receipt)
        sent5=submit(stock,solved5["block"])
        assert sent5["submitblock"] is None and sent5["exact"] and sent5["height"]==5,sent5
        lag5=wait_tip(patched,sent5["hash"])
        peer5={"height":patched.call("getblockcount"),"tip":patched.call("getbestblockhash"),
               "exact":patched.call("getblock",sent5["hash"],0)==solved5["block"],"transfer_s":lag5}
        receipt["blocks"].append({"height":5,"source_stock":sent5,"receiver_patched":peer5})
        save("checkpoint-h5-relayed.json",receipt)
        assert lag5 is not None and peer5["height"]==5 and peer5["exact"],peer5
        gbt6=patched.call("getblocktemplate",{"rules":["signet","segwit","minefield"]})
        assert gbt6["height"]==6 and gbt6["previousblockhash"]==sent5["hash"]
        cb=CTransaction();cb.deserialize(BytesIO(bytes.fromhex(gbt6["minefield"]["coinbase"])))
        b6=CBlock()
        b6.nVersion=gbt6["version"]
        b6.hashPrevBlock=int(sent5["hash"],16)
        b6.nTime=max(block_time+1,int(gbt6["curtime"]),int(gbt6["mintime"]))
        b6.nBits=int(gbt6["bits"],16)
        b6.nNonce=0
        b6.vtx=[cb]
        b6.hashMerkleRoot=b6.calc_merkle_root()
        pow_start=time.monotonic()
        solved6=legacy.sign_and_solve(b6,challenge,key,limit=50_000_000)
        (BASE/"block6.hex").write_text(solved6["block"]+"\n")
        sent6=submit(stock,solved6["block"])
        assert sent6["submitblock"] is None and sent6["exact"] and sent6["height"]==6,sent6
        lag6=wait_tip(patched,sent6["hash"])
        peer6={"height":patched.call("getblockcount"),"tip":patched.call("getbestblockhash"),
               "exact":patched.call("getblock",sent6["hash"],0)==solved6["block"],"transfer_s":lag6}
        receipt["blocks"].append({"height":6,"source_stock":sent6,"receiver_patched":peer6,
                                  "parent_nonce_checks":solved6["nonce"]+1,
                                  "parent_solve_s":time.monotonic()-pow_start})
        assert lag6 is not None and peer6["height"]==6 and peer6["exact"],peer6
        receipt["elapsed_s"]=time.monotonic()-started
        receipt["success"]=True
        print(json.dumps({"success":True,"network":receipt["network"],"native_roots":receipt["native_job"]["roots"],
                          "represented_yh_per_s":receipt["native_job"]["represented_yh_per_s"],
                          "exact_signal_continuation_checks":[x["exact_nonce_checks"] for x in continuations],
                          "h5":sent5["hash"],"h6":sent6["hash"],"peer_h5":peer5,"peer_h6":peer6,
                          "elapsed_s":receipt["elapsed_s"],"receipt":str(BASE/"RESULT.json")},indent=2),flush=True)
    except Exception as e:
        receipt["success"]=False
        receipt["error"]=repr(e)
        raise
    finally:
        save("RESULT.json",receipt)
        if patched:patched.stop()
        if stock:stock.stop()
if __name__=="__main__":main()
