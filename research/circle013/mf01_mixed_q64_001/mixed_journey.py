#!/usr/bin/env python3
"""MF01 mixed-leaf and current-reward Q64 laboratory admission journey."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
import time
from dataclasses import dataclass, replace
from pathlib import Path

import mf01_bridge_journey as legacy
from field_codec import Member, Packet, Plan, dh, h, opreturn, push, source_id, target

HERE = Path(__file__).resolve().parent
Q = 1 << 64
REWARD = 5_000_000_000


@dataclass(frozen=True)
class Receipt:
    id: bytes
    script: bytes
    pj: int
    transcript: bytes


def tapleaf(script: bytes) -> bytes:
    tag = h(b"TapLeaf")
    assert len(script) < 253
    return h(tag + tag + b"\xc0" + bytes([len(script)]) + script)


def p2mr(label: bytes) -> bytes:
    lock = h(b"MF01/LabOwner/v1\0" + label)
    return b"\x52\x20" + tapleaf(b"\xa8\x20" + lock + b"\x87")


def carrier_script(lock_hash: bytes, receipts: tuple[Receipt, ...], clear_ids=False) -> bytes:
    payload = b"MFN1\x01" + lock_hash + struct.pack("<H", len(receipts))
    for record in receipts:
        payload += (bytes(32) if clear_ids else record.id)
        payload += bytes([len(record.script)]) + record.script
        payload += struct.pack("<Q", record.pj) + record.transcript
    return b"\x6a" + push(payload)


def node_id(network: bytes, source: bytes, record: Receipt) -> bytes:
    return h(b"MineField/Node/v1\0" + network + source +
             bytes([len(record.script)]) + record.script +
             struct.pack("<Q", record.pj) + record.transcript)


def mixed_root(network: bytes, base: legacy.CBlock, packet: Packet,
               records: tuple[Receipt, ...]) -> bytes:
    shares = [leaf_hash for _, leaf_hash in legacy.mf01_leaves(
        network, legacy.block_header(base), packet)]
    nodes = []
    for record in records:
        leaf = (b"\x02" + record.id + bytes([len(record.script)]) + record.script +
                struct.pack("<Q", record.pj) + record.transcript)
        nodes.append((record.id, dh(b"\x00" + leaf)))
    level = shares + [leaf for _, leaf in sorted(nodes)]
    if not level:
        return bytes(32)
    while len(level) > 1:
        if len(level) & 1:
            level.append(level[-1])
        level = [dh(b"\x01" + a + b) for a, b in zip(level[::2], level[1::2])]
    return level[0]


def allocate_pool(weights: dict[bytes, int], budget: int, totals: dict[bytes, int]):
    denom = sum(weights.values())
    if not denom or not budget:
        return
    remainders = []
    used = 0
    for script, weight in sorted(weights.items()):
        q, r = divmod(budget * weight, denom)
        totals[script] = totals.get(script, 0) + q
        used += q
        remainders.append((-r, script))
    for _, script in sorted(remainders)[:budget-used]:
        totals[script] += 1


def carry_root(carry: dict[bytes, int]) -> bytes:
    level = [dh(b"\x00\x03" + bytes([len(script)]) + script +
                amount.to_bytes(16, "little")) for script, amount in sorted(carry.items())]
    if not level:
        return bytes(32)
    while len(level) > 1:
        if len(level) & 1:
            level.append(level[-1])
        level = [dh(b"\x01" + a + b) for a, b in zip(level[::2], level[1::2])]
    return level[0]


def settlement(network: bytes, parent: legacy.CBlock, base: legacy.CBlock,
               packet: Packet, records: tuple[Receipt, ...], lock_hash: bytes,
               budget: int) -> dict:
    total_sub = budget * Q
    node_sub = total_sub // 20 if records else 0
    state_sub = total_sub - node_sub
    node_weights = {record.script: record.pj for record in records}
    state_weights: dict[bytes, int] = {}
    net_target = target(parent.nBits)
    for nonce in packet.nonces:
        script = packet.plan.members[0].script
        achieved = int.from_bytes(dh(legacy.block_header(base)[:76] + struct.pack("<I", nonce)), "little")
        state_weights[script] = state_weights.get(script, 0) + (1 << 256) // (max(achieved, net_target) + 1)
    winner_script = packet.plan.members[0].script
    achieved = int.from_bytes(dh(legacy.block_header(parent)), "little")
    state_weights[winner_script] = state_weights.get(winner_script, 0) + (1 << 256) // (max(achieved, net_target) + 1)
    totals: dict[bytes, int] = {}
    allocate_pool(node_weights, node_sub, totals)
    allocate_pool(state_weights, state_sub, totals)
    eligible = sorted(((v // Q, s) for s, v in totals.items() if v // Q >= 2000),
                      key=lambda item: (-item[0], item[1]))[:2048]
    direct = {s: whole for whole, s in eligible}
    carry = {s: amount-direct.get(s, 0)*Q for s, amount in totals.items()
             if amount-direct.get(s, 0)*Q}
    vault = budget-sum(direct.values())
    root = carry_root(carry)
    leaf_script = b"\xa8\x20" + lock_hash + b"\x88\x20" + root + b"\x75\x51"
    vault_script = b"\x52\x20" + tapleaf(leaf_script) if vault else b""
    assert sum(totals.values()) == total_sub
    assert sum(carry.values()) <= vault * Q
    return {"direct": sorted(direct.items()), "vault": vault,
            "vault_script": vault_script, "carry_root": root,
            "carry": carry, "node_pool_sub": node_sub, "state_pool_sub": state_sub,
            "leaf_script": leaf_script}


def submit_case(nodes: list[legacy.Node], block: legacy.CBlock, challenge: bytes,
                key: legacy.ECKey, expected: str, case: str, receipt: dict, output: Path):
    solved = legacy.sign_and_solve(block, challenge, key)
    patched = [node.call("submitblock", solved["block"]) for node in nodes[:3]]
    stock = nodes[3].call("submitblock", solved["block"])
    reasons = [legacy.node_reasons(node, solved["hash"]) for node in nodes[:3]]
    assert patched == [expected]*3 and stock is None, (case, patched, stock, reasons)
    assert all(expected in values for values in reasons), (case, reasons)
    readback = nodes[3].call("getblock", solved["hash"], 1)
    assert readback["hash"] == solved["hash"]
    nodes[3].call("invalidateblock", solved["hash"])
    receipt["cases"][case] = {"hash": solved["hash"], "patched": patched,
                              "stock": stock, "stock_readback_height": readback["height"],
                              "reasons": reasons}
    (output / (case + ".hex")).write_text(solved["block"] + "\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--patched", type=Path, default=legacy.RUNTIME / "bin/bitcoind-circle010")
    parser.add_argument("--stock", type=Path, default=legacy.RUNTIME / "bin/bitcoind-28.1-unmodified")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    key = legacy.ECKey()
    key.set(legacy.PRIVATE_KEY, True)
    challenge = bytes(legacy.CScript([key.get_pubkey().get_bytes(), legacy.OP_CHECKSIG]))
    nodes = [legacy.Node(i, output / ("patched"+str(i) if i<3 else "stock"),
                         args.patched if i<3 else args.stock, challenge) for i in range(4)]
    receipt = {"schema": "minefield.mf01-mixed-q64-lab.v1", "network": "isolated custom signet",
               "challenge": challenge.hex(), "patched_nodes": 3, "stock_nodes": 1,
               "source_sha256": h(Path(__file__).read_bytes()).hex(),
               "header_sha256": h((legacy.RUNTIME / "source/minefield_consensus.h").read_bytes()).hex(),
               "patched_binary_sha256": h(args.patched.read_bytes()).hex(),
               "stock_binary_sha256": h(args.stock.read_bytes()).hex(),
               "cases": {}}
    try:
        for node in nodes:
            node.start()
        genesis = nodes[0].call("getblockhash", 0)
        network = bytes.fromhex(genesis)
        assert all(node.call("getblockhash", 0) == genesis for node in nodes)
        tip = genesis
        for height in range(1, 5):
            raw = (HERE / "fixtures" / ("block"+str(height)+".hex")).read_text().strip()
            answers = [node.call("submitblock", raw) for node in nodes]
            assert answers == [None]*4, (height, answers)
            tip = dh(bytes.fromhex(raw[:160]))[::-1].hex()
            assert all(node.call("getbestblockhash") == tip for node in nodes)
        receipt["legacy_tip"] = tip
        timestamp = int(time.time())-20
        plan = Plan(h(b"MF01 mixed lab plan"), p2mr(b"provider"),
                    (Member(0, 1<<32, p2mr(b"state")),))
        node_scripts = (p2mr(b"node-small"), p2mr(b"node-large"))
        transcript = lambda script: h(b"MF01/NodeTrace/lab\0"+bytes.fromhex(tip)+script)
        records = tuple(Receipt(bytes(32), script, pj, transcript(script))
                        for script, pj in sorted(zip(node_scripts, (1, 1_000_000_000))))
        lock_hash = h(h(b"MF01/LabVaultSecret/v1\0"))
        template = nodes[0].call("getblocktemplate", {"rules":["signet","segwit","minefield"]})
        assert template["height"] == 5 and template["previousblockhash"] == tip
        timestamp = max(timestamp+1,int(template["mintime"]),int(template["curtime"]))
        bits = int(template["bits"],16)
        parent_packet = Packet(4,network,bytes(32),Plan(h(b"CIRCLE011 signed signet program"),
                              b"\x52",(Member(0,1<<32,b"\x51"),)))
        legacy_weights = legacy.frozen_weights(bytes.fromhex((HERE/"fixtures/block4.hex").read_text()[:160]),parent_packet)
        old_payouts = legacy.allocate(parent_packet.plan,legacy_weights,template["coinbasevalue"])
        p5 = Packet(5,network,bytes(32),plan)
        outputs = [(0,opreturn(p5))] + [(amount,script) for script,amount in old_payouts]
        outputs += [(0,carrier_script(lock_hash,records,True)),(0,legacy.mf01_script(bytes(32)))]
        base = legacy.make_unsigned(5,tip,timestamp,bits,outputs,b"MF01-MIXED-5",template["version"])
        share1 = legacy.find_share(base,bits)
        share2 = legacy.find_share_after(base,bits,share1+1)
        source = source_id(network,legacy.block_header(base))
        records = tuple(replace(record,id=node_id(network,source,record)) for record in records)
        p5 = replace(p5,source=source,nonces=(share1,share2))
        root = mixed_root(network,base,p5,records)
        outputs[0]=(0,opreturn(p5))
        outputs[-2]=(0,carrier_script(lock_hash,records))
        outputs[-1]=(0,legacy.mf01_script(root))
        receipt["mixed"]={"source":source.hex(),"root":root.hex(),
                          "share_nonces":[share1,share2],
                          "nodes":[{"id":r.id.hex(),"script":r.script.hex(),"pj":r.pj,
                                    "transcript":r.transcript.hex()} for r in records],
                          "vault_lock":lock_hash.hex()}
        tag=b"MF01-MIXED-5"
        bad_root=list(outputs);bad_root[-1]=(0,legacy.mf01_script(bytes([root[0]^1])+root[1:]))
        submit_case(nodes,legacy.make_unsigned(5,tip,timestamp,bits,bad_root,tag,template["version"]),
                    challenge,key,"bad-mf01-root","mixed_root_bitflip",receipt,output)
        bad_id=list(outputs); altered=list(records); altered[0]=replace(altered[0],id=bytes([altered[0].id[0]^1])+altered[0].id[1:])
        bad_id[-2]=(0,carrier_script(lock_hash,tuple(altered)))
        submit_case(nodes,legacy.make_unsigned(5,tip,timestamp,bits,bad_id,tag,template["version"]),
                    challenge,key,"bad-mf01-node-id","node_id_bitflip",receipt,output)
        zero_pj=list(outputs); zero_records=list(records)
        zero_records[0]=replace(zero_records[0],pj=0)
        zero_pj[-2]=(0,carrier_script(lock_hash,tuple(zero_records)))
        submit_case(nodes,legacy.make_unsigned(5,tip,timestamp,bits,zero_pj,tag,template["version"]),
                    challenge,key,"bad-mf01-node-format","zero_pj",receipt,output)
        dup_owner=list(outputs); dup_records=list(records)
        dup_records[1]=replace(dup_records[1],script=dup_records[0].script)
        dup_owner[-2]=(0,carrier_script(lock_hash,tuple(dup_records)))
        submit_case(nodes,legacy.make_unsigned(5,tip,timestamp,bits,dup_owner,tag,template["version"]),
                    challenge,key,"bad-mf01-node-duplicate","duplicate_node_owner",receipt,output)
        nonminimal=list(outputs); canonical=carrier_script(lock_hash,records)
        assert canonical[1]==0x4c
        nonminimal[-2]=(0,b"\x6a\x4d"+struct.pack("<H",len(canonical)-3)+canonical[3:])
        submit_case(nodes,legacy.make_unsigned(5,tip,timestamp,bits,nonminimal,tag,template["version"]),
                    challenge,key,"bad-mf01-node-format","nonminimal_node_push",receipt,output)
        good5=legacy.sign_and_solve(legacy.make_unsigned(5,tip,timestamp,bits,outputs,tag,template["version"]),challenge,key)
        answers=[n.call("submitblock",good5["block"]) for n in nodes]
        assert answers==[None]*4,("block5",answers)
        tip=good5["hash"]
        assert all(n.call("getbestblockhash")==tip for n in nodes)
        (output/"block5.hex").write_text(good5["block"]+"\n")
        receipt["cases"]["block5"]={"hash":tip,"answers":answers,"height":5,
                                       "outputs":len(outputs)+1,"reward":sum(a for a,_ in outputs)}
        parent=legacy.CBlock()
        from io import BytesIO
        parent.deserialize(BytesIO(bytes.fromhex(good5["block"])))
        template=nodes[0].call("getblocktemplate",{"rules":["signet","segwit","minefield"]})
        assert template["height"]==6 and template["previousblockhash"]==tip
        timestamp=max(timestamp+1,int(template["mintime"]),int(template["curtime"]))
        budget=template["coinbasevalue"]
        q64=settlement(network,parent,base,p5,records,lock_hash,budget)
        receipt["q64"]={"budget":budget,"node_pool_sub":str(q64["node_pool_sub"]),
                        "state_pool_sub":str(q64["state_pool_sub"]),
                        "direct":[{"script":s.hex(),"sats":v} for s,v in q64["direct"]],
                        "vault_sats":q64["vault"],"vault_script":q64["vault_script"].hex(),
                        "carry_root":q64["carry_root"].hex(),
                        "carry":[{"script":s.hex(),"subunits":str(v)} for s,v in sorted(q64["carry"].items())],
                        "subunit_conserved":sum(q64["carry"].values())+
                            sum(v*Q for _,v in q64["direct"])==budget*Q,
                        "l1_conserved":q64["vault"]+sum(v for _,v in q64["direct"])==budget}
        p6=Packet(6,network,bytes(32),plan)
        outputs6=[(0,opreturn(p6))]+[(v,s) for s,v in q64["direct"]]
        if q64["vault"]:outputs6.append((q64["vault"],q64["vault_script"]))
        outputs6 += [(0,carrier_script(bytes(32),())),(0,legacy.mf01_script(bytes(32)))]
        bad_carry=list(outputs6)
        index=1+len(q64["direct"])
        script=bytearray(q64["vault_script"]);script[-1]^=1
        bad_carry[index]=(q64["vault"],bytes(script))
        submit_case(nodes,legacy.make_unsigned(6,tip,timestamp,int(template["bits"],16),
                    bad_carry,b"MF01-MIXED-6",template["version"]),challenge,key,
                    "bad-mf01-carry","vault_root_bitflip",receipt,output)
        shifted_carry=dict(q64["carry"])
        k0,k1=sorted(shifted_carry)
        shifted_carry[k0]+=1;shifted_carry[k1]-=1
        assert shifted_carry[k1]>=0 and sum(shifted_carry.values())==sum(q64["carry"].values())
        shifted_root=carry_root(shifted_carry)
        shifted_leaf=b"\xa8\x20"+lock_hash+b"\x88\x20"+shifted_root+b"\x75\x51"
        shifted_output=list(outputs6)
        shifted_output[index]=(q64["vault"],b"\x52\x20"+tapleaf(shifted_leaf))
        submit_case(nodes,legacy.make_unsigned(6,tip,timestamp,int(template["bits"],16),
                    shifted_output,b"MF01-MIXED-6",template["version"]),challenge,key,
                    "bad-mf01-carry","one_q64_unit_transfer",receipt,output)
        bad_amount=list(outputs6)
        assert len(q64["direct"])>=2
        bad_amount[1]=(bad_amount[1][0]-1,bad_amount[1][1])
        bad_amount[2]=(bad_amount[2][0]+1,bad_amount[2][1])
        submit_case(nodes,legacy.make_unsigned(6,tip,timestamp,int(template["bits"],16),
                    bad_amount,b"MF01-MIXED-6",template["version"]),challenge,key,
                    "bad-mf-payout-amount","five_ninetyfive_shift",receipt,output)
        overpay=list(outputs6);overpay[index]=(q64["vault"]+1,q64["vault_script"])
        overpaid=legacy.sign_and_solve(legacy.make_unsigned(6,tip,timestamp,int(template["bits"],16),
                   overpay,b"MF01-MIXED-6",template["version"]),challenge,key)
        stock_answer=nodes[3].call("submitblock",overpaid["block"])
        assert stock_answer=="bad-cb-amount",stock_answer
        receipt["cases"]["subsidy_overpay"]={"hash":overpaid["hash"],"stock_reject":stock_answer,
                                               "total_sats":sum(a for a,_ in overpay),
                                               "allowed_sats":budget}
        (output/"subsidy_overpay.hex").write_text(overpaid["block"]+"\n")
        good6=legacy.sign_and_solve(legacy.make_unsigned(6,tip,timestamp,int(template["bits"],16),
                    outputs6,b"MF01-MIXED-6",template["version"]),challenge,key)
        answers=[n.call("submitblock",good6["block"]) for n in nodes]
        assert answers==[None]*4,("block6",answers)
        tip=good6["hash"]
        assert all(n.call("getbestblockhash")==tip for n in nodes)
        (output/"block6.hex").write_text(good6["block"]+"\n")
        receipt["cases"]["block6"]={"hash":tip,"answers":answers,"height":6,
                                      "outputs":len(outputs6)+1,"reward":sum(a for a,_ in outputs6)}
        receipt["final_heights"]=[n.call("getblockcount") for n in nodes]
        receipt["final_tips"]=[n.call("getbestblockhash") for n in nodes]
        assert receipt["final_heights"]==[6]*4 and receipt["final_tips"]==[tip]*4
        receipt["status"]="PASS_MF01_MIXED_Q64_LAB_SIGNET"
        print(json.dumps({"status":receipt["status"],"result":str(output/"RESULT.json")}))
    except Exception as exc:
        receipt["status"]="ERROR"
        receipt["error"]=repr(exc)
        raise
    finally:
        for node in nodes:node.stop()
        receipt["processes_stopped"]=all(n.process is None or n.process.poll() is not None for n in nodes)
        (output/"RESULT.json").write_text(json.dumps(receipt,indent=2)+"\n")


if __name__=="__main__":main()
