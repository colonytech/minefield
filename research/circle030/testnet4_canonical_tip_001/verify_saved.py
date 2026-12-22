#!/usr/bin/env python3
"""Check saved canonical testnet4 parent, native signals, exact block, and network receipts."""
import hashlib, json
from pathlib import Path
P=Path(__file__).resolve().parent
read=lambda name:json.loads((P/name).read_text())
sha=lambda b:hashlib.sha256(hashlib.sha256(b).digest()).digest()
target=int("00000000ffff0000000000000000000000000000000000000000000000000000",16)
r=read("RESULT.json"); n=read("NATIVE-FULL.json"); e=read("EXACT-CANDIDATE.json"); parent=read("PARENT-P2P.json")
b=bytes.fromhex((P/"BLOCK.hex").read_text().strip()); h=b[:80]; cb=b[81:]; ph=bytes.fromhex(parent["header"]); pb=bytes.fromhex(parent["block"])
assert len(pb)==parent["block_bytes"]==267 and pb[:80]==ph
assert sha(ph)[::-1].hex()==parent["hash"]==r["parent"]
assert hashlib.sha256(pb).hexdigest()==parent["full_block_sha256"]
assert parent["attempts"][0]["full_block_exact"] and parent["core_readback"]["raw_exact"]
assert int.from_bytes(ph[68:72],"little")==parent["ntime"]==1797748534
assert len(b)==155 and b[80]==1 and len(cb)==74
assert b.hex()==e["block"] and h.hex()==e["header"] and cb.hex()==e["coinbase"]
assert sha(h)[::-1].hex()==e["hash"]==r["exact"]["hash"]
assert int(e["hash"],16)<=target and h[4:36]==bytes.fromhex(r["parent"])[::-1]
assert h[36:68]==sha(cb) and h[72:76]==bytes.fromhex("1d00ffff")[::-1]
assert int.from_bytes(h[68:72],"little")==e["ntime"]==1797749735==parent["ntime"]+1201
assert cb[41:43]==bytes.fromhex("0a03") and int.from_bytes(cb[43:46],"little")==167327
assert int.from_bytes(cb[48:52],"big")==e["selected_seq"]==r["exact"]["selected_seq"]
assert int.from_bytes(h[76:80],"little")==e["nonce"]
job,data=n["job"],n["native"]
assert job["parent"]==r["parent"] and job["height"]==167327 and job["earliest"]==e["ntime"]
assert data["unique_real_merkle_roots"]==r["native"]["roots"]==4194304
assert data["fused_onchip_pass_ms"]==r["native"]["fused_ms"]
assert data["pass_h_decode_errors"]==data["state_uncompute_errors"]==data["coord_ieee754_restore_errors"]==0
assert len(data["hits"])==r["native"]["emitted_sha_checks"]==1024
assert data["raw_hits_discovered"]==r["native"]["raw_selector_hits"]
checks=eligible=hits=0;selected=False
for hit in data["hits"]:
 x=bytearray.fromhex(hit["header_hex"]);c=bytearray.fromhex(job["coinbase"])
 c[48:52]=hit["merkle_seq"].to_bytes(4,"big")
 assert x[4:36]==h[4:36] and x[36:68]==sha(c) and x[72:76]==h[72:76]
 assert ((int.from_bytes(x[:4],"little")^0x20000000)&~0x1fffffe0)==0
 checks+=1;eligible+=int(int.from_bytes(x[68:72],"little")>=job["earliest"])
 hits+=int(int.from_bytes(sha(x),"little")<=target)
 if hit["merkle_seq"]==e["selected_seq"]:
  selected=True;assert bytes(c)==cb and x[:68]==h[:68] and x[72:76]==h[72:76]
assert selected and checks==1024 and hits==r["native"]["emitted_bitcoin_target_hits"]==0
assert eligible==r["native"]["valid_time_hits"]==239
assert r["exact"]["checks"]==e["exact_checks_total"]==1420741014
core=read("CORE-READBACK.json");peer=read("PEER-P2P.json")
assert core["status"]==r["core"]["status"]=="accepted_sidebranch_exact_readback"
assert core["submit_literal"]==r["core"]["submitblock_literal"]=="inconclusive"
assert core["submit_returncode"]==0 and core["candidate_hash"]==e["hash"]
assert core["readback"]["header"]["hash"]==e["hash"]
assert core["readback"]["header"]["confirmations"]==r["core"]["sidebranch_confirmations"]==-1
assert core["readback"]["exact_block"] and not core["readback"]["active"]
assert peer["status"]==r["public_network"]["status"]=="sent_without_exact_child_readback"
assert peer["candidate_hash"]==e["hash"] and len(peer["peers"])==r["public_network"]["matching_getdata_requests"]==8
for session in peer["peers"].values():
 assert session["status"]=="send_complete" and session["sent_hash"]==e["hash"]
 assert any(req["hash"]==e["hash"] and req["type"]==1073741826 for req in session["requests"])
assert len(peer["readback_attempts"])==r["public_network"]["readback_rounds"]==5
assert not r["public_network"]["external_exact_full_block_readback"]
assert all(not x.get("block",{}).get("exact_full_block") for cycle in peer["readback_attempts"] for x in cycle["peers"])
print(json.dumps({"parent":r["parent"],"height":167327,"hash":e["hash"],"native_roots":data["unique_real_merkle_roots"],"emitted_checks":checks,"exact_finishing_checks":e["exact_checks_total"],"network_status":r["public_network"]["status"]},indent=2))
