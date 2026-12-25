#!/usr/bin/env python3
"""Two matured MF01 lab vaults redeem into one exact output on Core regtest."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
import time
from dataclasses import replace
from io import BytesIO
from pathlib import Path
import os
import sys

PUBLIC=Path(__file__).resolve().parents[3]
LEGACY=PUBLIC/"research/circle014/mf01_vault_redemption_001"
CORE_SOURCE=Path(os.environ.get("MFCL_V3_CORE_SOURCE","/tmp/mfcl-v3-carry-core28"))
sys.path[:0]=[str(LEGACY),str(PUBLIC/"research/circle010/consensus/source"),
              str(CORE_SOURCE/"test/functional")]
import mf01_bridge_journey as legacy
legacy.RUNTIME=LEGACY
legacy.CORE_SOURCE=CORE_SOURCE
import mixed_journey as mixed
from field_codec import Member, Packet, Plan, dh, h, opreturn, push, source_id, target
from regtest_maturity import RegNode
from test_framework.address import ADDRESS_BCRT1_P2WSH_OP_TRUE
from test_framework.blocktools import add_witness_commitment
from test_framework.messages import CBlock, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut

HERE=Path(__file__).resolve().parent
REWARD=5_000_000_000
NODE_SMALL=1999
NODE_LARGE=250_000_001-NODE_SMALL


def carrier_v2(lock:bytes,records:tuple[mixed.Receipt,...]) -> bytes:
    payload=b"MFN1\x02"+lock+struct.pack("<H",len(records))
    for r in records:
        payload+=r.id+bytes([len(r.script)])+r.script+struct.pack("<Q",r.pj)+r.transcript
    return b"\x6a"+push(payload)


def make_block(height:int,tip:str,template:dict,outputs:list[tuple[int,bytes]],tag:bytes,
               timestamp:int,transactions:list[CTransaction]|None=None) -> CBlock:
    block=legacy.make_unsigned(height,tip,timestamp,int(template["bits"],16),
                               outputs,tag,template["version"])
    if transactions:
        block.vtx[0].vout.pop()
        block.vtx[0].rehash()
        block.vtx.extend(transactions)
        add_witness_commitment(block)
    block.vtx[0].rehash()
    block.hashMerkleRoot=block.calc_merkle_root()
    prefix=legacy.block_header(block)[:76]
    limit=target(block.nBits)
    for nonce in range(100000):
        if int.from_bytes(dh(prefix+struct.pack("<I",nonce)),"little")<=limit:
            block.nNonce=nonce;block.rehash();return block
    raise RuntimeError("regtest nonce search limit")


def block_hash(block:CBlock)->str:
    return dh(legacy.block_header(block))[::-1].hex()


def good_block(nodes:list[RegNode],block:CBlock,height:int,receipt:dict,output:Path):
    raw=block.serialize().hex()
    answers=[node.call("submitblock",raw) for node in nodes]
    assert answers==[None]*len(nodes),(height,answers)
    blockhash=block_hash(block)
    assert all(node.call("getbestblockhash")==blockhash for node in nodes)
    assert all(node.call("getblock",blockhash,1)["height"]==height for node in nodes)
    (output/("block"+str(height)+".hex")).write_text(raw+"\n")
    receipt["blocks"][str(height)]={"hash":blockhash,"answers":answers,
                                      "coinbase_txid":block.vtx[0].hash,
                                      "coinbase_outputs":len(block.vtx[0].vout)}
    return blockhash


def ledger_payload(claims:dict[bytes,int])->bytes:
    out=b"MFVC\x01"+struct.pack("<H",len(claims))
    for script,amount in sorted(claims.items()):
        out+=bytes([len(script)])+script+amount.to_bytes(16,"little")
    return out


def vault_witness_script(root:bytes,lock:bytes)->bytes:
    return b"\xa8\x20"+lock+b"\x88\x75\x75\x75\x20"+root+b"\x75\x51"


def vault_spk(root:bytes,lock:bytes)->bytes:
    return b"\x00\x20"+h(vault_witness_script(root,lock))


def opening(origin:CBlock,claims:dict[bytes,int],lock:bytes,preimage:bytes)->list[bytes]:
    raw=origin.vtx[0].serialize_without_witness()
    assert 2<=len(raw)<=1040
    cut=min(520,len(raw)//2)
    root=mixed.carry_root(claims)
    return [raw[:cut],raw[cut:],ledger_payload(claims),preimage,
            vault_witness_script(root,lock)]


def spend_tx(origins:list[tuple[CBlock,int,dict[bytes,int]]],outputs:list[tuple[int,bytes]],
             lock:bytes,preimage:bytes)->CTransaction:
    tx=CTransaction();tx.version=2
    tx.vin=[CTxIn(COutPoint(origin.vtx[0].sha256,index),b"",0xffffffff)
            for origin,index,_ in origins]
    tx.vout=[CTxOut(amount,script) for amount,script in outputs]
    tx.wit.vtxinwit=[CTxInWitness() for _ in origins]
    for i,(origin,_,claims) in enumerate(origins):
        tx.wit.vtxinwit[i].scriptWitness.stack=opening(origin,claims,lock,preimage)
    tx.rehash();return tx


def candidate_from_template(node:RegNode,tx:CTransaction,height:int,timestamp:int)->CBlock:
    template=node.call("getblocktemplate",{"rules":["segwit","minefield"]})
    assert template["height"]==height
    coinbase=CTransaction()
    coinbase.deserialize(BytesIO(bytes.fromhex(template["minefield"]["coinbase"])))
    coinbase.vout.pop()
    coinbase.rehash()
    block=CBlock();block.nVersion=template["version"]
    block.hashPrevBlock=int(template["previousblockhash"],16)
    block.nTime=max(timestamp+1,int(template["mintime"]),int(template["curtime"]))
    block.nBits=int(template["bits"],16);block.nNonce=0
    block.vtx=[coinbase,tx]
    add_witness_commitment(block)
    block.vtx[0].rehash();block.hashMerkleRoot=block.calc_merkle_root()
    prefix=legacy.block_header(block)[:76]
    for nonce in range(100000):
        if int.from_bytes(dh(prefix+struct.pack("<I",nonce)),"little")<=target(block.nBits):
            block.nNonce=nonce;block.rehash();return block
    raise RuntimeError("candidate solve limit")


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--patched",type=Path,required=True)
    parser.add_argument("--stock",type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    nodes=[RegNode(output/"patched",args.patched),RegNode(output/"stock",args.stock)]
    receipt={"schema":"minefield.mf01-three-origin-fractional-residual-regtest.v1","network":"regtest",
             "source_sha256":h(Path(__file__).read_bytes()).hex(),
             "header_sha256":h((legacy.RUNTIME/"source/minefield_consensus.h").read_bytes()).hex(),
             "core_patch_sha256":h((legacy.RUNTIME/"source/apply_core_patch.py").read_bytes()).hex(),
             "patched_binary_sha256":h(args.patched.read_bytes()).hex(),
             "stock_binary_sha256":h(args.stock.read_bytes()).hex(),
             "blocks":{},"cases":{}}
    try:
        for node in nodes:node.start()
        genesis=nodes[0].call("getblockhash",0)
        assert nodes[1].call("getblockhash",0)==genesis
        network=bytes.fromhex(genesis)
        fixed_time=1_790_000_000
        for node in nodes: node.call("setmocktime",fixed_time)
        tip=genesis;timestamp=fixed_time-30
        old_plan=Plan(h(b"MF01 vault regtest old plan"),b"\x51",(Member(0,1<<32,b"\x51"),))
        plan=Plan(h(b"MF01 vault regtest plan"),mixed.p2mr(b"vault-provider"),
                  (Member(0,1<<32,mixed.p2mr(b"vault-state")),))
        small=mixed.p2mr(b"vault-node-small")
        large=mixed.p2mr(b"vault-node-large")
        node_specs=tuple(sorted(((small,NODE_SMALL),(large,NODE_LARGE))))
        preimage=h(b"MF01/VaultRedemptionSecret/v1\0")
        lock=h(preimage)
        parent=None;parent_base=None;parent_packet=None;parent_records=None
        origins=[]
        for height in range(1,10):
            template=nodes[0].call("getblocktemplate",{"rules":["segwit","minefield"]})
            assert template["height"]==height and template["previousblockhash"]==tip
            timestamp=max(timestamp+1,int(template["mintime"]),int(template["curtime"]))
            budget=template["coinbasevalue"]
            tag=b"MF01-VAULT-"+bytes([height])
            if height==1:
                packet=None;outputs=[(budget,b"\x51")]
            elif height<=4:
                packet=Packet(height,network,bytes(32),old_plan)
                outputs=[(0,opreturn(packet)),(budget,b"\x51"),
                         (0,legacy.mf01_script(bytes(32)))]
            elif height==5:
                packet=Packet(height,network,bytes(32),plan)
                records=tuple(mixed.Receipt(bytes(32),s,pj,
                        h(b"MF01/VaultNodeTrace/v1\0"+bytes.fromhex(tip)+s))
                        for s,pj in node_specs)
                outputs=[(0,opreturn(packet)),(budget,b"\x51"),
                         (0,carrier_v2(lock,records)),(0,legacy.mf01_script(bytes(32)))]
                base=make_block(height,tip,template,outputs,tag,timestamp)
                source=source_id(network,legacy.block_header(base))
                records=tuple(replace(r,id=mixed.node_id(network,source,r)) for r in records)
                outputs[-2]=(0,carrier_v2(lock,records))
                outputs[-1]=(0,legacy.mf01_script(mixed.mixed_root(network,base,packet,records)))
                parent_base=base
            else:
                q64=mixed.settlement(network,parent,parent_base,parent_packet,
                                     parent_records,lock,budget)
                assert q64["vault"]>0 and len(q64["carry"])>=2,q64
                assert sum(value for _,value in q64["direct"]) + q64["vault"]==budget
                assert sum(q64["carry"].values())==q64["vault"]*(1<<64)
                spk=vault_spk(q64["carry_root"],lock)
                packet=Packet(height,network,bytes(32),plan)
                outputs=[(0,opreturn(packet))]+[(amount,script) for script,amount in q64["direct"]]
                vault_index=len(outputs)
                outputs.append((q64["vault"],spk))
                if height in (6,7,8):
                    epoch_specs=node_specs if height!=8 else tuple(sorted(
                        ((small,2000),(large,250_000_001-2000))))
                    records=tuple(mixed.Receipt(bytes(32),s,pj,
                            h(b"MF01/VaultNodeTrace/v1\0"+bytes.fromhex(tip)+s))
                            for s,pj in epoch_specs)
                    outputs += [(0,carrier_v2(lock,records)),(0,legacy.mf01_script(bytes(32)))]
                    base=make_block(height,tip,template,outputs,tag,timestamp)
                    source=source_id(network,legacy.block_header(base))
                    records=tuple(replace(r,id=mixed.node_id(network,source,r)) for r in records)
                    outputs[-2]=(0,carrier_v2(lock,records))
                    outputs[-1]=(0,legacy.mf01_script(mixed.mixed_root(network,base,packet,records)))
                    parent_base=base
                else:
                    records=()
                    outputs += [(0,mixed.carrier_script(bytes(32),())),
                                (0,legacy.mf01_script(bytes(32)))]
                receipt["cases"]["epoch"+str(height)]={"node_pool_sub":str(q64["node_pool_sub"]),
                      "state_pool_sub":str(q64["state_pool_sub"]),"direct":
                      [{"script":s.hex(),"sats":v} for s,v in q64["direct"]],
                      "carry_root":q64["carry_root"].hex(),
                      "carry":[{"script":s.hex(),"subunits":str(v)} for s,v in q64["carry"].items()],
                      "vault_sats":q64["vault"],"vault_spk":spk.hex(),"vault_index":vault_index,
                      "coinbase_budget_sats":budget,
                      "direct_plus_vault_sats":sum(value for _,value in q64["direct"])+q64["vault"]}
            block=make_block(height,tip,template,outputs,tag,timestamp)
            tip=good_block(nodes,block,height,receipt,output)
            if height in (6,7,8,9):origins.append((block,vault_index,q64["carry"]))
            parent=block;parent_packet=packet
            if height in (5,6,7,8):parent_records=records
        assert len(origins)==4
        spent_origins=origins[:3]
        assert spent_origins[0][2]==spent_origins[1][2]==spent_origins[2][2]
        q=1<<64
        combined={}
        for _,_,claims in spent_origins:
            for script,amount in claims.items(): combined[script]=combined.get(script,0)+amount
        direct={script:amount//q for script,amount in combined.items() if amount//q>=2000}
        residual={script:amount-direct.get(script,0)*q for script,amount in combined.items()}
        residual={script:amount for script,amount in residual.items() if amount}
        residual_subunits=sum(residual.values())
        assert residual_subunits>0 and residual_subunits%q==0
        residual_sats=residual_subunits//q
        input_sats=sum(sum(claims.values())//q for _,_,claims in spent_origins)
        assert sum(direct.values())+residual_sats==input_sats
        assert small in direct and len(residual)>=2
        outputs=[(amount,script) for script,amount in sorted(direct.items())]
        outputs.append((residual_sats,vault_spk(mixed.carry_root(residual),lock)))
        receipt["claim_script"]=small.hex()
        receipt["three_epoch_carry_subunits"]=str(sum(combined.values()))
        receipt["aggregate"]={"direct":[{"script":script.hex(),"sats":amount}
                        for script,amount in sorted(direct.items())],
                       "residual":[{"script":script.hex(),"subunits":str(amount)}
                        for script,amount in sorted(residual.items())],
                       "residual_sats":residual_sats,
                       "residual_root":mixed.carry_root(residual).hex(),
                       "input_sats":input_sats,
                       "direct_plus_residual_sats":sum(direct.values())+residual_sats}
        immature=spend_tx(spent_origins,outputs,lock,preimage)
        early=[]
        for node in nodes:
            try:node.call("generateblock",ADDRESS_BCRT1_P2WSH_OP_TRUE,[immature.serialize().hex()])
            except RuntimeError as error:early.append(str(error))
        assert len(early)==2 and all("premature-spend-of-coinbase" in s for s in early),early
        assert [node.call("getblockcount") for node in nodes]==[9,9]
        receipt["cases"]["immature"]={"rejections":early,"height":9}
        mined=nodes[0].call("generatetoaddress",98,ADDRESS_BCRT1_P2WSH_OP_TRUE)
        for blockhash in mined:
            raw=nodes[0].call("getblock",blockhash,0)
            answer=nodes[1].call("submitblock",raw)
            assert answer is None,(blockhash,answer)
        assert [n.call("getblockcount") for n in nodes]==[107,107]
        receipt["mature_tip"]={"height":107,"hash":nodes[0].call("getbestblockhash"),
                               "stock_hash":nodes[1].call("getbestblockhash")}
        assert receipt["mature_tip"]["hash"]==receipt["mature_tip"]["stock_hash"]
        spend=spend_tx(spent_origins,outputs,lock,preimage)
        variants={}
        destination=copy.deepcopy(spend)
        destination.vout[0].scriptPubKey=mixed.p2mr(b"substituted-destination")
        destination.rehash();variants["destination_substitution"]=(destination,"bad-mf01-vault-payout")
        wrong_ledger=copy.deepcopy(spend)
        payload=bytearray(wrong_ledger.wit.vtxinwit[0].scriptWitness.stack[2])
        payload[-1]^=1
        wrong_ledger.wit.vtxinwit[0].scriptWitness.stack[2]=bytes(payload)
        wrong_ledger.rehash();variants["ledger_bitflip"]=(wrong_ledger,"bad-mf01-vault-root")
        wrong_origin=copy.deepcopy(spend)
        origin_chunk=bytearray(wrong_origin.wit.vtxinwit[0].scriptWitness.stack[0])
        origin_chunk[0]^=1
        wrong_origin.wit.vtxinwit[0].scriptWitness.stack[0]=bytes(origin_chunk)
        wrong_origin.rehash();variants["origin_bitflip"]=(wrong_origin,"bad-mf01-vault-origin")
        wrong_residual=copy.deepcopy(spend)
        wrong_residual.vout[-1].scriptPubKey=vault_spk(h(b"altered residual root"),lock)
        wrong_residual.rehash();variants["residual_root_substitution"]=(wrong_residual,"bad-mf01-vault-residual")
        for name,(tx,expected) in variants.items():
            candidate=candidate_from_template(nodes[0],tx,108,timestamp)
            raw=candidate.serialize().hex();blockhash=block_hash(candidate)
            patched=nodes[0].call("submitblock",raw)
            stock=nodes[1].call("submitblock",raw)
            assert patched==expected and stock is None,(name,patched,stock)
            assert nodes[1].call("getblock",blockhash,1)["height"]==108
            nodes[1].call("invalidateblock",blockhash)
            assert nodes[1].call("getblockcount")==107
            receipt["cases"][name]={"hash":blockhash,"patched_reject":patched,
                                    "stock_accepted":True,"height":108}
            (output/(name+".hex")).write_text(raw+"\n")
        candidate=candidate_from_template(nodes[0],spend,108,timestamp)
        tip=good_block(nodes,candidate,108,receipt,output)
        receipt["redemption"]={"height":108,"txid":spend.hash,"inputs":
              [{"txid":origin.vtx[0].hash,"vout":index,"sats":sum(claims.values())//q,
                "origin_height":hgt,"maturity_depth_at_spend":108-hgt}
               for hgt,(origin,index,claims) in zip((6,7,8),spent_origins)],
              "payout_script":small.hex(),"payout_sats":direct[small],
              "residual_sats":residual_sats,"residual_root":mixed.carry_root(residual).hex(),
              "input_sats":input_sats,"fee_sats":0,"stock_and_patched_tip":tip,
              "witness_stack_sizes":[[len(x) for x in vin.scriptWitness.stack]
                                     for vin in spend.wit.vtxinwit]}
        residual_utxos=[node.call("gettxout",spend.hash,len(direct)) for node in nodes]
        assert all(u is not None and int(round(float(u["value"])*100_000_000))==residual_sats
                   and u["scriptPubKey"]["hex"]==outputs[-1][1].hex() for u in residual_utxos)
        receipt["redemption"]["residual_utxo"]={"vout":len(direct),"sats":residual_sats,
                                                  "script":outputs[-1][1].hex(),
                                                  "stock_and_patched_unspent":True}
        escape=CTransaction();escape.version=2
        escape.vin=[CTxIn(COutPoint(spend.sha256,len(direct)),b"",0xffffffff)]
        escape.vout=[CTxOut(residual_sats,mixed.p2mr(b"residual-diversion"))]
        escape.wit.vtxinwit=[CTxInWitness()]
        escape.wit.vtxinwit[0].scriptWitness.stack=[
            b"",b"",ledger_payload(residual),preimage,
            vault_witness_script(mixed.carry_root(residual),lock)]
        escape.rehash()
        candidate=candidate_from_template(nodes[0],escape,109,timestamp)
        escape_hash=block_hash(candidate)
        patched=nodes[0].call("submitblock",candidate.serialize().hex())
        stock=nodes[1].call("submitblock",candidate.serialize().hex())
        assert patched=="bad-mf01-vault-shape" and stock is None,(patched,stock)
        assert nodes[1].call("getblock",escape_hash,1)["height"]==109
        nodes[1].call("invalidateblock",escape_hash)
        assert [n.call("getblockcount") for n in nodes]==[108,108]
        receipt["cases"]["residual_diversion"]={"hash":escape_hash,
                       "patched_reject":patched,"stock_accepted":True,"height":109}
        origin9,index9,claims9=origins[3]
        combined2=dict(residual)
        for script,amount in claims9.items(): combined2[script]=combined2.get(script,0)+amount
        direct2={script:amount//q for script,amount in combined2.items()
                 if amount//q>=2000}
        residual2={script:amount-direct2.get(script,0)*q
                   for script,amount in combined2.items()}
        residual2={script:amount for script,amount in residual2.items() if amount}
        residual2_sats=sum(residual2.values())//q
        assert sum(residual2.values())%q==0
        assert direct2[small]==2000 and residual2_sats==1
        onward_outputs=[(amount,script) for script,amount in sorted(direct2.items())]
        onward_outputs.append((residual2_sats,vault_spk(mixed.carry_root(residual2),lock)))
        onward=CTransaction();onward.version=2
        onward.vin=[CTxIn(COutPoint(spend.sha256,len(direct)),b"",0xffffffff),
                    CTxIn(COutPoint(origin9.vtx[0].sha256,index9),b"",0xffffffff)]
        onward.vout=[CTxOut(amount,script) for amount,script in onward_outputs]
        onward.wit.vtxinwit=[CTxInWitness(),CTxInWitness()]
        onward.wit.vtxinwit[0].scriptWitness.stack=[
            b"",b"",ledger_payload(residual),preimage,
            vault_witness_script(mixed.carry_root(residual),lock)]
        onward.wit.vtxinwit[1].scriptWitness.stack=opening(origin9,claims9,lock,preimage)
        onward.rehash()
        candidate=candidate_from_template(nodes[0],onward,109,timestamp)
        tip2=good_block(nodes,candidate,109,receipt,output)
        assert all(n.call("gettxout",spend.hash,len(direct)) is None for n in nodes)
        assert all(n.call("gettxout",origin9.vtx[0].hash,index9) is None for n in nodes)
        onward_utxos=[n.call("gettxout",onward.hash,len(direct2)) for n in nodes]
        assert all(u is not None and int(round(float(u["value"])*100_000_000))==residual2_sats
                   and u["scriptPubKey"]["hex"]==onward_outputs[-1][1].hex() for u in onward_utxos)
        receipt["continuation"]={"height":109,"txid":onward.hash,
              "prior_residual_input_sats":residual_sats,
              "mature_origin9_input_sats":sum(claims9.values())//q,
              "origin9_depth":109-9,"direct_sats":direct2[small],
              "residual_sats":residual2_sats,
              "residual_root":mixed.carry_root(residual2).hex(),
              "input_subunits":str(sum(combined2.values())),
              "output_subunits":str((sum(direct2.values())+residual2_sats)*q),
              "residual_utxo":{"vout":len(direct2),"sats":residual2_sats,
                               "script":onward_outputs[-1][1].hex(),
                               "stock_and_patched_unspent":True},
              "stock_and_patched_tip":tip2}
        assert receipt["continuation"]["input_subunits"]==receipt["continuation"]["output_subunits"]
        assert all(n.call("gettxout",origin.vtx[0].hash,index) is None
                   for n in nodes for origin,index,_ in spent_origins)
        receipt["status"]="PASS_MF01_THREE_ORIGIN_FRACTIONAL_CONTINUATION"
        print(json.dumps({"status":receipt["status"],"result":str(output/"RESULT.json")}))
    except Exception as error:
        receipt["status"]="ERROR";receipt["error"]=repr(error)
        raise
    finally:
        for node in nodes:node.stop()
        receipt["processes_stopped"]=all(n.process is None or n.process.poll() is not None for n in nodes)
        (output/"RESULT.json").write_text(json.dumps(receipt,indent=2)+"\n")


if __name__=="__main__":main()
