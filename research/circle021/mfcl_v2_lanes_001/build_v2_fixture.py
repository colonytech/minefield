#!/usr/bin/env python3
"""Build one MFCL v2 regtest block with equal nonces in distinct BIP320 lanes."""
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import json, struct
from test_framework.messages import CBlock, CBlockHeader
from test_framework.script import CScript, OP_RETURN

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]/"circle014/mf01_vault_redemption_001/fixtures"
OUT=HERE/"proof"
OUT.mkdir(exist_ok=True)
NET=bytes.fromhex("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206")
MASK=0x0001e000
def h(x): return sha256(x).digest()
def dh(x): return h(h(x))
def target(bits):
    exponent=bits>>24;mantissa=bits&0x007fffff
    return mantissa<<(8*(exponent-3))
def raw_block(number):
    b=CBlock();b.deserialize(BytesIO(bytes.fromhex((ROOT/f"block{number}.hex").read_text())));return b
def script_push(payload):
    return bytes(CScript([OP_RETURN,payload]))
def u32(x):return struct.pack("<I",x)
def u64(x):return struct.pack("<Q",x)
def packet(height,source,program,provider,members,keys):
    b=b"MFCL"+b"\x02"+u32(height)+NET+source+program+bytes([len(provider)])+provider+struct.pack("<H",len(members))
    for first,count,script in members:b+=u64(first)+u64(count)+bytes([len(script)])+script
    b+=struct.pack("<H",len(keys))
    for key in keys:b+=u64(key)
    assert len(b)<=65535
    return b
def sync(block):
    block.vtx[0].rehash();block.hashMerkleRoot=block.calc_merkle_root()
def header(block):return CBlockHeader.serialize(block)
def versioned_header(base_prefix,lane,nonce):
    buf=bytearray(base_prefix)
    version=struct.unpack_from("<I",buf,0)[0]
    struct.pack_into("<I",buf,0,(version&~MASK)|(lane<<13))
    return bytes(buf)+u32(nonce)
def leaf_for(base_prefix,key,script,net_target):
    lane,nonce=key>>32,key&0xffffffff
    head=versioned_header(base_prefix,lane,nonce)
    digest=dh(head)
    work_id=h(b"MineField/Work/v1\x00"+NET+head)
    weight=((1<<256)//(max(int.from_bytes(digest,"little"),net_target)+1)).to_bytes(32,"little")
    leaf=b"\x01"+work_id+bytes([len(script)])+script+digest+weight
    return work_id,dh(b"\x00"+leaf),{"lane":lane,"nonce":nonce,"header":head.hex(),"bitcoin_sha256d":digest[::-1].hex(),"work_id":work_id.hex(),"weight":int.from_bytes(weight,"little")}
def build():
    b=raw_block(5)
    v1_p2mr=bytes(raw_block(5).vtx[0].vout[0].scriptPubKey)
    # The fixture's owner and node scripts are already normalized valid shapes.
    owner_a=bytes(raw_block(6).vtx[0].vout[2].scriptPubKey)
    owner_b=bytes(raw_block(6).vtx[0].vout[1].scriptPubKey)
    assert owner_a!=owner_b and len(owner_a)==len(owner_b)==34
    program=bytes(32)
    members=[(0,1<<32,owner_a),(1<<32,15*(1<<32),owner_b)]
    provider=owner_a
    empty=packet(5,bytes(32),program,provider,members,[])
    carrier=bytes(raw_block(7).vtx[0].vout[4].scriptPubKey)
    assert carrier[:7]==b"\x6a\x27MFN1\x01" and carrier[-2:]==b"\x00\x00"
    b.vtx[0].vout[0].scriptPubKey=script_push(empty)
    b.vtx[0].vout[2].scriptPubKey=carrier
    b.vtx[0].vout[3].scriptPubKey=b"\x6a\x24MF01"+bytes(32)
    sync(b)
    base=header(b)[:76]
    # v2 source identifies the lane-zero job and includes the canonical v2 packet.
    base_norm=bytearray(base)
    vv=struct.unpack_from("<I",base_norm,0)[0]
    struct.pack_into("<I",base_norm,0,vv&~MASK)
    source=h(b"MineField/Source/v3\x00"+NET+bytes(base_norm))
    net_target=target(b.nBits)
    n=None
    for candidate in range(10000):
        if all(int.from_bytes(dh(versioned_header(base,lane,candidate)),"little")<=net_target for lane in (0,1,2)):
            n=candidate;break
    assert n is not None
    keys=[n,(1<<32)|n]
    recs=[leaf_for(base,key,members[0 if key>>32==0 else 1][2],net_target) for key in keys]
    leaves=sorted((work_id,leaf_hash) for work_id,leaf_hash,_ in recs)
    root=dh(b"\x01"+leaves[0][1]+leaves[1][1])
    b.vtx[0].vout[0].scriptPubKey=script_push(packet(5,source,program,provider,members,keys))
    b.vtx[0].vout[3].scriptPubKey=b"\x6a\x24MF01"+root
    sync(b)
    selected=None
    for nn in range(1000):
        b.nNonce=nn
        if int.from_bytes(dh(header(b)),"little")<=net_target:
            selected=nn;break
    assert selected is not None
    b.rehash()
    result={"schema":"minefield.mfcl-v2-lane-regtest.v1","height":5,"parent":header(raw_block(4)).hex(),
            "base_header_prefix":base.hex(),"source":source.hex(),"root":root.hex(),"owner_scripts":[owner_a.hex(),owner_b.hex()],
            "shares":[rec[2] for rec in recs],"same_nonce":n,"different_work_ids":recs[0][0]!=recs[1][0],
            "block_hash":dh(header(b))[::-1].hex(),"block_hex":b.serialize().hex(),
            "header_hex":header(b).hex(),"selected_nonce":selected,"coinbase":b.vtx[0].serialize().hex()}
    (OUT/"valid-block5.hex").write_text(result["block_hex"])
    # Change lane1 share key to lane2 at the same nonce and keep the former root.
    bad=deepcopy(b)
    bad_keys=[n,(2<<32)|n]
    bad.vtx[0].vout[0].scriptPubKey=script_push(packet(5,source,program,provider,members,bad_keys))
    sync(bad)
    for nn in range(1000):
        bad.nNonce=nn
        if int.from_bytes(dh(header(bad)),"little")<=net_target:break
    else:raise AssertionError("mutant PoW")
    bad.rehash()
    result["mutated_lane_block_hash"]=dh(header(bad))[::-1].hex()
    result["mutated_lane_block_hex"]=bad.serialize().hex()
    (OUT/"mutated-lane-block5.hex").write_text(result["mutated_lane_block_hex"])
    (OUT/"build-result.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("source","root","shares","same_nonce","different_work_ids","block_hash","mutated_lane_block_hash")},indent=2))
if __name__=="__main__":build()
