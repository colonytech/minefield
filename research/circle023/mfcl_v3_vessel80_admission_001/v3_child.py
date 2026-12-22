#!/usr/bin/env python3
"""MFCL v3 h6 settlement from two full Vessel80 share headers."""
from copy import deepcopy
from io import BytesIO
from pathlib import Path
from hashlib import sha256
import json
from test_framework.messages import CBlock,CBlockHeader,CTransaction
from live_v3 import Node,submit,FIX,STOCK,PATCHED,HERE

Q=1<<64
R=5_000_000_000
def dh(x):return sha256(sha256(x).digest()).digest()
def h80(b):return CBlockHeader.serialize(b)
def target(bits): return (bits&0x007fffff)<<(8*((bits>>24)-3))
def solve(b):
    count=0
    for nonce in range(10000):
        b.nNonce=nonce;count+=1
        if int.from_bytes(dh(h80(b)),"little")<=target(b.nBits):
            b.rehash();return count
    raise AssertionError("regtest child PoW")
def get_parent(node,proof):
    for i in range(1,5):
        blob=(FIX/f"block{i}.hex").read_text().strip()
        r=submit(node,blob)
        assert r["submitblock"] is None and r["height"]==i,(i,r)
    r=submit(node,proof["block_hex"])
    assert r["submitblock"] is None and r["height"]==5 and r["active_tip"]==proof["block_hash"],r
def make_child(node,proof):
    tmpl=node.call("getblocktemplate",{"rules":["segwit","minefield"]})
    tx=CTransaction();tx.deserialize(BytesIO(bytes.fromhex(tmpl["minefield"]["coinbase"])))
    b=CBlock()
    b.nVersion=tmpl["version"];b.hashPrevBlock=int(proof["block_hash"],16)
    b.nTime=tmpl["curtime"];b.nBits=int(tmpl["bits"],16);b.nNonce=0
    b.vtx=[tx];b.hashMerkleRoot=b.calc_merkle_root()
    count=solve(b)
    return b,tmpl,count
def weight(display,bits):
    achieved=int.from_bytes(bytes.fromhex(display)[::-1],"little")
    return (1<<256)//(max(achieved,target(bits))+1)
def model(proof,bits):
    signals=proof["signals"]
    assert len(signals)==2 and proof["same_lease_key"]==signals[0]["lease_key"]==signals[1]["lease_key"]
    share_weights=[weight(s["sha256d"],bits) for s in signals]
    winner=weight(proof["block_hash"],bits)
    weights=[winner,sum(share_weights)]
    budget=R*Q
    products=[budget*w for w in weights]
    total=sum(weights)
    allocations=[v//total for v in products]
    remainders=[v%total for v in products]
    for i in sorted(range(2),key=lambda j:(-remainders[j],j))[:budget-sum(allocations)]:
        allocations[i]+=1
    direct=[v//Q for v in allocations]
    carry=[v-(s*Q) for v,s in zip(allocations,direct)]
    return {"share_weights":share_weights,"winner_weight":winner,"state_weights":weights,
            "direct_sats":direct,"carry_subunits":list(map(str,carry)),
            "vault_sats":R-sum(direct)}
def read_block(n):
    b=CBlock();b.deserialize(BytesIO(bytes.fromhex((FIX/f"block{n}.hex").read_text())));return b
def main():
    proof=json.loads((HERE/"fixture-result.json").read_text())
    result={"schema":"minefield.mfcl-v3-full-signal-child-regtest.v1","parent_h5":proof["block_hash"]}
    node=Node("patched-v3-child",PATCHED)
    try:
        get_parent(node,proof)
        child,tmpl,nonce_checks=make_child(node,proof)
        m=model(proof,child.nBits)
        owner_a=bytes(read_block(6).vtx[0].vout[2].scriptPubKey).hex()
        owner_b=bytes(read_block(6).vtx[0].vout[1].scriptPubKey).hex()
        expected={owner_a:m["direct_sats"][0],owner_b:m["direct_sats"][1]}
        positive=[(i,o.nValue,bytes(o.scriptPubKey).hex()) for i,o in enumerate(child.vtx[0].vout) if o.nValue]
        assert len(positive)==3,positive
        direct=positive[:2];vault=positive[2]
        observed={s:v for _,v,s in direct}
        assert observed==expected and vault[1]==m["vault_sats"],(observed,expected,vault,m)
        assert sum(v for _,v,_ in positive)==R
        valid=child.serialize().hex()
        mutated=deepcopy(child)
        mutated.vtx[0].vout[direct[0][0]].nValue-=1
        mutated.vtx[0].vout[direct[1][0]].nValue+=1
        mutated.vtx[0].rehash();mutated.hashMerkleRoot=mutated.calc_merkle_root()
        mutant_checks=solve(mutated)
        bad=mutated.serialize().hex()
        bad_r=submit(node,bad)
        assert bad_r["submitblock"]=="bad-mf-payout-amount" and bad_r["height"]==5 and bad_r["active_tip"]==proof["block_hash"],bad_r
        good_r=submit(node,valid)
        assert good_r["submitblock"] is None and good_r["height"]==6 and good_r["exact_block_readback"],good_r
        result.update({"template":{"height":tmpl["height"],"version":tmpl["version"],"bits":tmpl["bits"],"coinbase_hex":tmpl["minefield"]["coinbase"]},"model":m,"owner_scripts":[owner_a,owner_b],"observed_positive_outputs":positive,"patched_mutant":bad_r,"patched_valid":good_r,"exact_child_sha_checks":{"valid_nonce_search":nonce_checks,"mutation_nonce_search":mutant_checks},"valid_child_hex":valid,"mutated_child_hex":bad})
    finally:node.stop()
    for tag,blob in (("stock-mutant",bad),("stock-valid",valid)):
        stock=Node(tag+"-v3-child",STOCK)
        try:
            get_parent(stock,proof)
            r=submit(stock,blob)
            assert r["submitblock"] is None and r["height"]==6 and r["exact_block_readback"],(tag,r)
            result[tag]=r
        finally:stock.stop()
    (HERE/"child-result.json").write_text(json.dumps(result,indent=2)+"\n")
    (HERE/"valid-block6.hex").write_text(valid+"\n")
    (HERE/"mutated-block6.hex").write_text(bad+"\n")
    print(json.dumps({"parent_h5":result["parent_h5"],"model":result["model"],"positive":result["observed_positive_outputs"],"patched_mutant":result["patched_mutant"],"patched_valid":result["patched_valid"],"stock_mutant":result["stock-mutant"],"stock_valid":result["stock-valid"]},indent=2))
if __name__=="__main__":main()
