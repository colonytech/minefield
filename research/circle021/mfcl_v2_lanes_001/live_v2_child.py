#!/usr/bin/env python3
"""MFCL v2 child payout/carry regtest live gate on same-nonce lane shares."""
from pathlib import Path
from copy import deepcopy
from io import BytesIO
from hashlib import sha256
import json,struct
from test_framework.messages import CBlock,CBlockHeader,CTransaction
from live_v2 import Node,submit,FIX,PROOF,STOCK,BINARY
from build_v2_fixture import target,dh

Q=1<<64
R=5_000_000_000
def h80(b):return CBlockHeader.serialize(b)
def solve(b):
    threshold=target(b.nBits)
    for n in range(10000):
        b.nNonce=n
        if int.from_bytes(dh(h80(b)),"little")<=threshold:
            b.rehash();return b
    raise RuntimeError("regtest PoW")
def get_parent(node,proof):
    for i in range(1,5):
        r=submit(node,(FIX/f"block{i}.hex").read_text().strip())
        assert r["submitblock"] is None and r["height"]==i,(i,r)
    r=submit(node,proof["block_hex"])
    assert r["submitblock"] is None and r["height"]==5 and r["active_tip"]==proof["block_hash"],r
def make_child(node,proof):
    template=node.call("getblocktemplate",{"rules":["segwit","minefield"]})
    cb_hex=template["minefield"]["coinbase"]
    cb=CTransaction();cb.deserialize(BytesIO(bytes.fromhex(cb_hex)))
    b=CBlock()
    b.nVersion=template["version"]
    b.hashPrevBlock=int(proof["block_hash"],16)
    b.nTime=template["curtime"]
    b.nBits=int(template["bits"],16)
    b.nNonce=0
    b.vtx=[cb]
    b.hashMerkleRoot=b.calc_merkle_root()
    solve(b)
    return b,template
def weight(hash_display,bits):
    digest=bytes.fromhex(hash_display)[::-1]
    return (1<<256)//(max(int.from_bytes(digest,"little"),target(bits))+1)
def q64_model(proof,bits):
    a,b=proof["shares"]
    owners=proof["owner_scripts"]
    wa=weight(a["bitcoin_sha256d"],bits)
    wb=weight(b["bitcoin_sha256d"],bits)
    ww=weight(proof["block_hash"],bits)
    # The selected block is lane zero and belongs to owner A.
    weights=[wa+ww,wb]
    budget=R*Q; total=sum(weights)
    products=[budget*w for w in weights]
    amounts=[v//total for v in products]
    remainders=[v%total for v in products]
    for i in sorted(range(2),key=lambda j:(-remainders[j],j))[:budget-sum(amounts)]:
        amounts[i]+=1
    direct=[u//Q for u in amounts]
    carry=[u-(s*Q) for u,s in zip(amounts,direct)]
    return {"owner_scripts":owners,"share_weights":[wa,wb],"winner_weight":ww,"state_weights":weights,
            "direct_sats":direct,"carry_subunits":list(map(str,carry)),
            "carry_sum_subunits":str(sum(carry)),"vault_sats":R-sum(direct),
            "share_hashes":[a["bitcoin_sha256d"],b["bitcoin_sha256d"]],
            "winner_hash":proof["block_hash"]}
def main():
    proof=json.loads((PROOF/"build-result.json").read_text())
    node=Node("child-patched2")
    try:
        get_parent(node,proof)
        b,t=make_child(node,proof)
        model=q64_model(proof,b.nBits)
        positive=[(i,o.nValue,bytes(o.scriptPubKey).hex()) for i,o in enumerate(b.vtx[0].vout) if o.nValue]
        # Direct outputs follow MFCL at index0 in script order; one vault follows them.
        assert len(positive)==3,positive
        direct=positive[:2];vault=positive[2]
        observed_by_script={x[2]:x[1] for x in direct}
        expected_by_script=dict(zip(model["owner_scripts"],model["direct_sats"]))
        assert observed_by_script==expected_by_script and vault[1]==model["vault_sats"],(positive,model)
        assert sum(x[1] for x in positive)==R
        valid=b.serialize().hex()
        (PROOF/"valid-block6.hex").write_text(valid)
        mutated=deepcopy(b)
        mutated.vtx[0].vout[direct[0][0]].nValue-=1
        mutated.vtx[0].vout[direct[1][0]].nValue+=1
        mutated.vtx[0].rehash()
        mutated.hashMerkleRoot=mutated.calc_merkle_root()
        solve(mutated)
        bad=mutated.serialize().hex()
        (PROOF/"mutated-payout-block6.hex").write_text(bad)
        bad_result=submit(node,bad)
        assert bad_result["submitblock"]=="bad-mf-payout-amount" and bad_result["height"]==5 and bad_result["active_tip"]==proof["block_hash"],bad_result
        valid_result=submit(node,valid)
        assert valid_result["submitblock"] is None and valid_result["height"]==6 and valid_result["active_tip"]==valid_result["hash"] and valid_result["raw_readback"],valid_result
        result={"schema":"minefield.mfcl-v2-child-regtest.v1","parent_h5":proof["block_hash"],
                "template":{"height":t["height"],"version":t["version"],"bits":t["bits"],"coinbase_hex":t["minefield"]["coinbase"]},
                "model":model,"observed_positive_outputs":positive,
                "mutated_payout":{"delta_sats":[-1,+1],"result":bad_result},
                "valid_child":{"result":valid_result,"header_hex":h80(b).hex(),"coinbase_hex":b.vtx[0].serialize().hex()},
                "scope":"Regtest nBits equals powLimit; all three achieved SHA256d weights clip to 2. This live gate tests exact v2 header traversal, Q64 settlement, and stock/patched differential, not variable achieved-weight distribution."}
    finally:node.stop()
    for tag,blob in (("stock-mutated-child",bad),("stock-valid-child",valid)):
        stock=Node(tag+"2",STOCK)
        try:
            get_parent(stock,proof)
            r=submit(stock,blob)
            assert r["submitblock"] is None and r["height"]==6 and r["active_tip"]==r["hash"] and r["raw_readback"],(tag,r)
            result[tag]=r
        finally:stock.stop()
    (PROOF/"child-result.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({"parent_h5":result["parent_h5"],"model":model,
                      "observed_positive_outputs":positive,
                      "patched_mutant":bad_result,
                      "patched_valid":valid_result,
                      "stock_mutant":result["stock-mutated-child"],
                      "stock_valid":result["stock-valid-child"]},indent=2))
if __name__=="__main__":main()
