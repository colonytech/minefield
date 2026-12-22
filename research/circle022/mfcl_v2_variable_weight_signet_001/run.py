#!/usr/bin/env python3
"""Isolated MFCL v2 variable achieved-work signet fixture."""
from __future__ import annotations
import json, os, struct, sys, time
from pathlib import Path
from hashlib import sha256
from io import BytesIO

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
CORE_SOURCE=Path(os.environ["MFCL_CORE_SOURCE"])
sys.path[:0]=[
    str(CORE_SOURCE/"test/functional"),
    str(ROOT/"research/circle010/consensus/source"),
    str(ROOT/"research/circle014/mf01_vault_redemption_001"),
    str(ROOT/"research/circle021/mfcl_v2_lanes_001"),
]
import mf01_bridge_journey as legacy
import mixed_journey as mixed
import build_v2_fixture as v2
from field_codec import Member, Packet, Plan, frozen_weights, allocate, h, dh, target
from test_framework.messages import CBlock

OUT=Path(os.environ.get("MFCL_VARIABLE_OUT","/tmp/mfcl-variable-signet-replay"))
OUT.mkdir(parents=True,exist_ok=True)
BIN=Path(os.environ["MFCL_VARIABLE_PATCHED_BITCOIND"])
STOCK=Path(os.environ["MFCL_VARIABLE_STOCK_BITCOIND"])
FIX=ROOT/"research/circle013/mf01_mixed_q64_001/proof/signet/blocks"
Q=1<<64
MASK=0x0001e000

def packet_script(height, network, source, program, provider, members, keys):
    v2.NET=network
    return v2.script_push(v2.packet(height,source,program,provider,members,keys))

def leaf_data(network, base_prefix, key, script, net_target):
    v2.NET=network
    return v2.leaf_for(base_prefix,key,script,net_target)

def root_for(network, base_prefix, keys, members, records, net_target):
    leaves=[]
    entries=[]
    for key in keys:
        script=members[0 if key>>32==0 else 1][2]
        wid,leaf,detail=leaf_data(network,base_prefix,key,script,net_target)
        leaves.append((wid,leaf));entries.append(detail)
    level=[leaf for _,leaf in sorted(leaves)]
    node_leaves=[]
    for rec in records:
        leaf=b"\x02"+rec.id+bytes([len(rec.script)])+rec.script+struct.pack("<Q",rec.pj)+rec.transcript
        node_leaves.append((rec.id,dh(b"\x00"+leaf)))
    level.extend(leaf for _,leaf in sorted(node_leaves))
    while len(level)>1:
        if len(level)&1:level.append(level[-1])
        level=[dh(b"\x01"+a+b) for a,b in zip(level[::2],level[1::2])]
    return level[0] if level else bytes(32),entries

def choose_shares(base_prefix, net_target, powlimit):
    share_target=min(powlimit,net_target<<12)
    selected=[]
    for lane in (0,1):
        hits=[]
        for nonce in range(200_000):
            digest=dh(v2.versioned_header(base_prefix,lane,nonce))
            achieved=int.from_bytes(digest,"little")
            if net_target<achieved<=share_target:
                weight=(1<<256)//(achieved+1)
                hits.append((nonce,achieved,weight))
                if len(hits)>=20:break
        assert hits,(lane,share_target)
        selected.append(hits)
    best=max(((a,b) for a in selected[0] for b in selected[1]),
             key=lambda x:max(x[0][2],x[1][2])/min(x[0][2],x[1][2]))
    return [(0,best[0]),(1,best[1])],share_target

def block(raw):
    b=CBlock();b.deserialize(BytesIO(bytes.fromhex(raw)));return b

def settlement_v2(network, parent, base_prefix, keys, members, records, lock_hash, budget):
    net_target=target(parent.nBits)
    node_sub=(budget*Q)//20 if records else 0
    state_sub=budget*Q-node_sub
    node_weights={rec.script:rec.pj for rec in records}
    state_weights={}
    entries=[]
    for share_key in keys:
        lane,nonce=share_key>>32,share_key&0xffffffff
        script=members[0 if lane==0 else 1][2]
        achieved=int.from_bytes(dh(v2.versioned_header(base_prefix,lane,nonce)),"little")
        weight=(1<<256)//(max(achieved,net_target)+1)
        state_weights[script]=state_weights.get(script,0)+weight
        entries.append({"lane":lane,"nonce":nonce,"achieved":str(achieved),"weight":weight,"owner_script":script.hex()})
    winner_lane=(parent.nVersion&MASK)>>13
    winner_script=members[0 if winner_lane==0 else 1][2]
    winner_achieved=int.from_bytes(dh(legacy.block_header(parent)),"little")
    winner_weight=(1<<256)//(max(winner_achieved,net_target)+1)
    state_weights[winner_script]=state_weights.get(winner_script,0)+winner_weight
    totals={}
    mixed.allocate_pool(node_weights,node_sub,totals)
    mixed.allocate_pool(state_weights,state_sub,totals)
    eligible=sorted(((amount//Q,script) for script,amount in totals.items() if amount//Q>=2000),
                    key=lambda item:(-item[0],item[1]))[:2048]
    direct={script:whole for whole,script in eligible}
    carry={script:amount-direct.get(script,0)*Q for script,amount in totals.items()
           if amount-direct.get(script,0)*Q}
    vault=budget-sum(direct.values())
    root=mixed.carry_root(carry)
    leaf_script=b"\xa8\x20"+lock_hash+b"\x88\x20"+root+b"\x75\x51"
    vault_script=b"\x52\x20"+mixed.tapleaf(leaf_script) if vault else b""
    assert sum(totals.values())==budget*Q
    assert sum(carry.values())<=vault*Q
    return {"direct":sorted(direct.items()),"vault":vault,"vault_script":vault_script,
            "carry_root":root,"carry":carry,"state_weights":state_weights,
            "node_weights":node_weights,"share_entries":entries,
            "winner_weight":winner_weight,"winner_owner":winner_script.hex(),
            "totals":totals}

def main():
    key=legacy.ECKey();key.set(legacy.PRIVATE_KEY,True)
    challenge=bytes(legacy.CScript([key.get_pubkey().get_bytes(),legacy.OP_CHECKSIG]))
    nodes=[legacy.Node(0,OUT/"patched-h6",BIN,challenge),legacy.Node(1,OUT/"stock-h6",STOCK,challenge)]
    receipt={"schema":"minefield.mfcl-v2-variable-achieved-signet-lab.v1",
             "patched_binary":str(BIN),"stock_binary":str(STOCK),
             "lab_chainparam":"signet powLimit relaxed to 0x7fff... in patched node only; genesis/nBits unchanged",
             "challenge":challenge.hex(),"blocks":[]}
    try:
        for node in nodes:node.start()
        genesis=nodes[0].call("getblockhash",0)
        assert nodes[1].call("getblockhash",0)==genesis
        network=bytes.fromhex(genesis);v2.NET=network
        tip=genesis
        for height in range(1,5):
            raw=(FIX/f"block{height}.hex").read_text().strip()
            ans=[node.call("submitblock",raw) for node in nodes]
            assert ans==[None,None],(height,ans)
            tip=dh(bytes.fromhex(raw[:160]))[::-1].hex()
            assert all(node.call("getbestblockhash")==tip for node in nodes)
        template=nodes[0].call("getblocktemplate",{"rules":["signet","segwit","minefield"]})
        assert template["height"]==5 and template["previousblockhash"]==tip
        timestamp=max(int(time.time()),int(template["curtime"]),int(template["mintime"]))
        bits=int(template["bits"],16);net_target=target(bits)
        powlimit=(1<<255)-1
        plan_prev=Plan(h(b"CIRCLE011 signed signet program"),b"\x52",(Member(0,1<<32,b"\x51"),))
        p4=Packet(4,network,bytes(32),plan_prev)
        prior_header=bytes.fromhex((FIX/"block4.hex").read_text()[:160])
        payouts=allocate(plan_prev,frozen_weights(prior_header,p4),template["coinbasevalue"])
        owner_a=mixed.p2mr(b"variable-owner-A")
        owner_b=mixed.p2mr(b"variable-owner-B")
        provider=mixed.p2mr(b"variable-provider")
        program=h(b"MF01 v2 variable achieved work lab")
        members=[(0,1<<32,owner_a),(1<<32,15*(1<<32),owner_b)]
        node_script=mixed.p2mr(b"variable-node")
        transcript=h(b"MF01/VariableSignetTrace\0"+bytes.fromhex(tip)+node_script)
        records=(mixed.Receipt(bytes(32),node_script,1,transcript),)
        lock_hash=h(h(b"MF01/LabVaultSecret/variable-v2\0"))
        outputs=[(0,packet_script(5,network,bytes(32),program,provider,members,[]))]
        outputs.extend((amount,script) for script,amount in payouts)
        outputs += [(0,mixed.carrier_script(lock_hash,records,True)),
                    (0,legacy.mf01_script(bytes(32)))]
        base=legacy.make_unsigned(5,tip,timestamp,bits,outputs,b"MF01-V2-VAR-5",template["version"])
        base_prefix=legacy.block_header(base)[:76]
        normalized=bytearray(base_prefix)
        version=struct.unpack_from("<I",normalized,0)[0]
        struct.pack_into("<I",normalized,0,version&~MASK)
        source=h(b"MineField/Source/v3\0"+network+bytes(normalized))
        chosen,share_target=choose_shares(base_prefix,net_target,powlimit)
        keys=[(lane<<32)|hit[0] for lane,hit in chosen]
        assert keys[0]<keys[1]
        records=tuple(mixed.Receipt(mixed.node_id(network,source,r),r.script,r.pj,r.transcript) for r in records)
        root,share_entries=root_for(network,base_prefix,keys,members,records,net_target)
        outputs[0]=(0,packet_script(5,network,source,program,provider,members,keys))
        outputs[-2]=(0,mixed.carrier_script(lock_hash,records))
        outputs[-1]=(0,legacy.mf01_script(root))
        good=legacy.sign_and_solve(legacy.make_unsigned(5,tip,timestamp,bits,outputs,b"MF01-V2-VAR-5",template["version"]),challenge,key)
        ans=[node.call("submitblock",good["block"]) for node in nodes]
        receipt["blocks"].append({"height":5,"hash":good["hash"],"patched":ans[0],"stock":ans[1],
                                  "patched_height":nodes[0].call("getblockcount"),"stock_height":nodes[1].call("getblockcount")})
        receipt["job"]={"genesis":genesis,"bits":template["bits"],"powlimit_hex":hex(powlimit),
                        "network_target":str(net_target),"share_target":str(share_target),
                        "source":source.hex(),"root":root.hex(),"share_keys":keys,
                        "shares":share_entries,"selected_block_hash":good["hash"],
                        "stock_header_exact":nodes[1].call("getblock",good["hash"],0)==good["block"]}
        (OUT/"block5.hex").write_text(good["block"]+"\n")
        assert ans==[None,None],ans
        assert all(node.call("getbestblockhash")==good["hash"] for node in nodes)
        parent=block(good["block"])
        template6=nodes[0].call("getblocktemplate",{"rules":["signet","segwit","minefield"]})
        assert template6["height"]==6 and template6["previousblockhash"]==good["hash"]
        budget=template6["coinbasevalue"]
        q64=settlement_v2(network,parent,base_prefix,keys,members,records,lock_hash,budget)
        receipt["settlement"]={
            "budget":budget,"state_weights":{s.hex():w for s,w in q64["state_weights"].items()},
            "node_weights":{s.hex():w for s,w in q64["node_weights"].items()},
            "share_entries":q64["share_entries"],"winner_weight":q64["winner_weight"],
            "winner_owner":q64["winner_owner"],
            "direct":[{"script":s.hex(),"sats":amount} for s,amount in q64["direct"]],
            "vault_sats":q64["vault"],"vault_script":q64["vault_script"].hex(),
            "carry_root":q64["carry_root"].hex(),
            "carry":[{"script":s.hex(),"subunits":str(v)} for s,v in sorted(q64["carry"].items())],
            "subunit_conserved":sum(q64["carry"].values())+
                sum(amount*Q for _,amount in q64["direct"])==budget*Q,
            "satoshi_conserved":q64["vault"]+sum(amount for _,amount in q64["direct"])==budget
        }
        p6=packet_script(6,network,bytes(32),program,provider,members,[])
        outputs6=[(0,p6)]+[(amount,script) for script,amount in q64["direct"]]
        if q64["vault"]:outputs6.append((q64["vault"],q64["vault_script"]))
        outputs6 += [(0,mixed.carrier_script(bytes(32),())),(0,legacy.mf01_script(bytes(32)))]
        time6=max(timestamp+1,int(template6["curtime"]),int(template6["mintime"]))
        bits6=int(template6["bits"],16)
        mutant=list(outputs6)
        ix_a=next(i for i,(amount,script) in enumerate(mutant) if script==owner_a and amount>1)
        ix_b=next(i for i,(amount,script) in enumerate(mutant) if script==owner_b)
        mutant[ix_a]=(mutant[ix_a][0]-1,owner_a)
        mutant[ix_b]=(mutant[ix_b][0]+1,owner_b)
        altered=legacy.sign_and_solve(legacy.make_unsigned(6,good["hash"],time6,bits6,mutant,
                                    b"MF01-V2-VAR-6",template6["version"]),challenge,key)
        badans=[node.call("submitblock",altered["block"]) for node in nodes]
        receipt["blocks"].append({"height":6,"case":"one-satoshi-payout-mutation",
                                  "hash":altered["hash"],"patched":badans[0],"stock":badans[1],
                                  "patched_height":nodes[0].call("getblockcount"),
                                  "stock_height":nodes[1].call("getblockcount")})
        assert badans==["bad-mf-payout-amount",None],badans
        assert nodes[0].call("getbestblockhash")==good["hash"]
        assert nodes[1].call("getbestblockhash")==altered["hash"]
        nodes[1].call("invalidateblock",altered["hash"])
        good6=legacy.sign_and_solve(legacy.make_unsigned(6,good["hash"],time6,bits6,outputs6,
                                  b"MF01-V2-VAR-6",template6["version"]),challenge,key)
        ans6=[node.call("submitblock",good6["block"]) for node in nodes]
        receipt["blocks"].append({"height":6,"case":"variable-achieved-weight-payout",
                                  "hash":good6["hash"],"patched":ans6[0],"stock":ans6[1],
                                  "patched_height":nodes[0].call("getblockcount"),
                                  "stock_height":nodes[1].call("getblockcount"),
                                  "stock_exact":nodes[1].call("getblock",good6["hash"],0)==good6["block"]})
        assert ans6==[None,None],ans6
        assert nodes[0].call("getbestblockhash")==good6["hash"]
        (OUT/"block6.hex").write_text(good6["block"]+"\n")
        (OUT/"payout-mutation6.hex").write_text(altered["block"]+"\n")
        (OUT/"RESULT.json").write_text(json.dumps(receipt,indent=2)+"\n")
        print(json.dumps(receipt,indent=2))
    finally:
        for node in nodes:node.stop()
if __name__=="__main__":main()
