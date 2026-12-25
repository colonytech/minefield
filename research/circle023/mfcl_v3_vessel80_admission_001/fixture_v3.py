#!/usr/bin/env python3
"""Build MFCL v3 from one emitted Vessel80 signal and a colliding lease coordinate."""
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import json
import os
import struct
from test_framework.messages import CBlock, CBlockHeader, CTransaction
from test_framework.script import CScript, OP_RETURN

HERE=Path(os.environ.get("MFCL_V3_OUT",str(Path(__file__).resolve().parent/"proof")))
HERE.mkdir(parents=True,exist_ok=True)
FIX=Path(__file__).resolve().parents[2]/"circle014/mf01_vault_redemption_001/fixtures"
NET=bytes.fromhex("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206")
VMASK=0x1fffffe0
LANE_MASK=0x0001e000
def h(x): return sha256(x).digest()
def dh(x): return h(h(x))
def u32(x): return struct.pack("<I",x)
def u64(x): return struct.pack("<Q",x)
def target(bits): return (bits&0x007fffff)<<(8*((bits>>24)-3))
def block(n):
    b=CBlock()
    b.deserialize(BytesIO(bytes.fromhex((FIX/f"block{n}.hex").read_text())))
    return b
def sync(b):
    b.vtx[0].rehash()
    b.hashMerkleRoot=b.calc_merkle_root()
def header(b): return CBlockHeader.serialize(b)
def op_return(x): return bytes(CScript([OP_RETURN,x]))
def signal_wire(s): return u32(s["seq"])+u32(s["version"])+u32(s["ntime"])+u32(s["nonce"])
def packet(source,program,provider,members,template,signals):
    out=b"MFCL"+b"\x03"+u32(5)+NET+source+program+bytes([len(provider)])+provider+struct.pack("<H",len(members))
    for first,count,script in members: out+=u64(first)+u64(count)+bytes([len(script)])+script
    out+=template+struct.pack("<H",len(signals))
    for s in signals: out+=signal_wire(s)
    assert len(out)<=65535
    return out
def cb_for(template,seq):
    b=bytearray(template)
    b[48:52]=seq.to_bytes(4,"big")
    return bytes(b)
def header_for(base,s,template):
    buf=bytearray(base)
    struct.pack_into("<I",buf,0,s["version"])
    buf[36:68]=dh(cb_for(template,s["seq"]))
    struct.pack_into("<I",buf,68,s["ntime"])
    struct.pack_into("<I",buf,76,s["nonce"])
    return bytes(buf)
def source_for(base,template):
    norm=bytearray(base[:76])
    v=struct.unpack_from("<I",norm,0)[0]
    t=struct.unpack_from("<I",norm,68)[0]
    struct.pack_into("<I",norm,0,v&~VMASK)
    struct.pack_into("<I",norm,68,t&~4095)
    return h(b"MineField/Source/v4\x00"+NET+bytes(norm)+template)
def lease(s): return (((s["version"]&LANE_MASK)>>13)<<32)|s["nonce"]
def leaf(base,s,template,script,nettarget):
    hd=header_for(base,s,template)
    digest=dh(hd)
    wid=h(b"MineField/Work/v1\x00"+NET+hd)
    achieved=int.from_bytes(digest,"little")
    weight=((1<<256)//(max(achieved,nettarget)+1)).to_bytes(32,"little")
    framed=b"\x00\x01"+wid+bytes([len(script)])+script+digest+weight
    return wid,dh(framed),{"lease_key":lease(s),"header":hd.hex(),"coinbase":cb_for(template,s["seq"]).hex(),"sha256d":digest[::-1].hex(),"work_id":wid.hex(),"weight":int.from_bytes(weight,"little")}
def signal_block(parent_template,s,template):
    b=deepcopy(parent_template)
    tx=CTransaction()
    tx.deserialize(BytesIO(cb_for(template,s["seq"])))
    b.vtx=[tx]
    b.nVersion=s["version"]
    b.nTime=s["ntime"]
    b.nNonce=s["nonce"]
    sync(b)
    return b
def main():
    job=json.loads((HERE/"native-job.json").read_text())
    native=job["first_hits"][0]
    template=bytes.fromhex(job["coinbase_template_hex"])
    b=block(5)
    owner_a=bytes(block(6).vtx[0].vout[2].scriptPubKey)
    owner_b=bytes(block(6).vtx[0].vout[1].scriptPubKey)
    provider=owner_a
    members=[(0,1<<32,owner_a),(1<<32,15*(1<<32),owner_b)]
    program=bytes(32)
    empty=packet(bytes(32),program,provider,members,template,[])
    carrier=bytes(block(7).vtx[0].vout[4].scriptPubKey)
    assert carrier[:7]==b"\x6a\x27MFN1\x01"
    b.vtx[0].vout[0].scriptPubKey=op_return(empty)
    b.vtx[0].vout[2].scriptPubKey=carrier
    b.vtx[0].vout[3].scriptPubKey=b"\x6a\x24MF01"+bytes(32)
    b.nTime=job["base_time"]+100
    sync(b)
    base=header(b)
    assert base[4:36]==bytes.fromhex(native["header"])[4:36]
    assert base[72:76]==bytes.fromhex(native["header"])[72:76]
    nettarget=target(b.nBits)
    actual={k:native[k] for k in ("seq","version","ntime","nonce")}
    assert header_for(base,actual,template).hex()==native["header"]
    # Same lane+nonce, different coinbase root and time. This second coordinate
    # lies in the same Vessel80 job; the first was emitted by Metal.
    alias=None
    alias_checks=0
    for seq in range(actual["seq"]+1,actual["seq"]+200):
        for dt in range(1,8):
            t=actual["ntime"]+dt
            if (t&~4095)!=(actual["ntime"]&~4095): continue
            candidate={"seq":seq,"version":actual["version"],"ntime":t,"nonce":actual["nonce"]}
            alias_checks+=1
            if int.from_bytes(dh(header_for(base,candidate,template)),"little")<=nettarget:
                alias=candidate;break
        if alias:break
    assert alias is not None
    assert lease(actual)==lease(alias) and actual["seq"]!=alias["seq"] and actual["ntime"]!=alias["ntime"]
    signals=sorted([actual,alias],key=lambda s:(s["seq"],s["version"],s["ntime"],s["nonce"]))
    records=[leaf(base,s,template,owner_b,nettarget) for s in signals]
    assert records[0][0]!=records[1][0]
    root=dh(b"\x01"+b"".join(x[1] for x in sorted(records,key=lambda x:x[0])))
    source=source_for(base,template)
    b.vtx[0].vout[0].scriptPubKey=op_return(packet(source,program,provider,members,template,signals))
    b.vtx[0].vout[3].scriptPubKey=b"\x6a\x24MF01"+root
    sync(b)
    sha_checks=0
    for nonce in range(1000):
        b.nNonce=nonce;sha_checks+=1
        if int.from_bytes(dh(header(b)),"little")<=nettarget:break
    else:raise AssertionError("parent PoW")
    b.rehash()
    mutant=deepcopy(b)
    badsig=dict(alias)
    badsig["seq"]+=1
    mutant_share_checks=1
    if int.from_bytes(dh(header_for(base,badsig,template)),"little")>nettarget:
        for seq in range(alias["seq"]+2,alias["seq"]+1000):
            badsig["seq"]=seq
            mutant_share_checks+=1
            if int.from_bytes(dh(header_for(base,badsig,template)),"little")<=nettarget:break
        else:raise AssertionError("mutant share PoW")
    bads=sorted([actual,badsig],key=lambda s:(s["seq"],s["version"],s["ntime"],s["nonce"]))
    mutant.vtx[0].vout[0].scriptPubKey=op_return(packet(source,program,provider,members,template,bads))
    sync(mutant)
    mutant_nonce_checks=0
    for nonce in range(1000):
        mutant.nNonce=nonce
        mutant_nonce_checks+=1
        if int.from_bytes(dh(header(mutant)),"little")<=nettarget:break
    else:raise AssertionError("mutant block PoW")
    mutant.rehash()
    signal_blocks=[signal_block(b,s,template) for s in signals]
    for sb,s in zip(signal_blocks,signals):
        assert header(sb)==header_for(base,s,template)
        assert int.from_bytes(dh(header(sb)),"little")<=nettarget
    out={"schema":"minefield.mfcl-v3-signal-admission.v1","source":source.hex(),"root":root.hex(),"base_header_hex":base.hex(),"coinbase_template_hex":template.hex(),"source_commitment_fields":["network-genesis", "prevhash", "nBits", "version-outside-bits5..28", "time-high20", "immutable-coinbase-template74"],"no_circular_merkle":"share txid=SHA256d(template74 with seq BE at bytes48..51); template has no MFCL packet or MF01 root; source uses BaseCandidate with empty packet/root","job":job["native"],"native_emitted_signal":actual,"alias_signal":alias,"same_lease_key":lease(actual),"distinct_work_ids":records[0][0]!=records[1][0],"signals":[dict(s,**rec[2]) for s,rec in zip(signals,records)],"block_hash":dh(header(b))[::-1].hex(),"block_hex":b.serialize().hex(),"mutated_block_hash":dh(header(mutant))[::-1].hex(),"mutated_block_hex":mutant.serialize().hex(),"signal_block_hashes":[dh(header(sb))[::-1].hex() for sb in signal_blocks],"signal_block_hexes":[sb.serialize().hex() for sb in signal_blocks],"exact_sha_checks":{"native_egress":job["native"]["exact_sha_checks"],"alias_search":alias_checks,"h5_share_leaf_headers":2,"h5_parent_nonce":sha_checks,"mutant_share_search":mutant_share_checks,"mutant_parent_nonce":mutant_nonce_checks,"stock_signal_block_independent_headers":2,"core_validation":"Core internal SHA calls not counted here"}}
    (HERE/"fixture-result.json").write_text(json.dumps(out,indent=2)+"\n")
    for i,sb in enumerate(signal_blocks):
        (HERE/f"signal-block-{i}.hex").write_text(sb.serialize().hex()+"\n")
    (HERE/"valid-block5.hex").write_text(out["block_hex"]+"\n")
    (HERE/"mutated-block5.hex").write_text(out["mutated_block_hex"]+"\n")
    print(json.dumps({k:out[k] for k in ("source","root","same_lease_key","distinct_work_ids","block_hash","mutated_block_hash","signal_block_hashes")},indent=2))
if __name__=="__main__":main()
