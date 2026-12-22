#!/usr/bin/env python3
"""Independently verify the saved v3 signal-to-header and MF01 commitments."""
from hashlib import sha256
from pathlib import Path
import json
import struct
HERE=Path(__file__).resolve().parent/"proof"
job=json.loads((HERE/"native-job.json").read_text())
proof=json.loads((HERE/"fixture-result.json").read_text())
live=json.loads((HERE/"live-result.json").read_text())
child=json.loads((HERE/"child-result.json").read_text())
def h(x):return sha256(x).digest()
def dh(x):return h(h(x))
base=bytes.fromhex(proof["base_header_hex"])
template=bytes.fromhex(proof["coinbase_template_hex"])
net=bytes.fromhex("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206")
assert len(base)==80 and len(template)==74 and template[42]==0x55 and template[48:52]==bytes(4)
assert b"MFCL" not in template and b"MF01" not in template
norm=bytearray(base[:76])
struct.pack_into("<I",norm,0,struct.unpack_from("<I",norm,0)[0]&~0x1fffffe0)
struct.pack_into("<I",norm,68,struct.unpack_from("<I",norm,68)[0]&~4095)
source=h(b"MineField/Source/v4\x00"+net+bytes(norm)+template)
assert source.hex()==proof["source"]
owner=bytes.fromhex("522066f75994af4ce28abcb91500f9343ba3d8bdaad0556c463d51801ecfb3a4cc4e")
records=[]
for signal in proof["signals"]:
    seq=signal["seq"]
    cb=bytearray(template);cb[48:52]=seq.to_bytes(4,"big")
    head=bytearray(base)
    struct.pack_into("<I",head,0,signal["version"])
    head[36:68]=dh(cb)
    struct.pack_into("<I",head,68,signal["ntime"])
    struct.pack_into("<I",head,76,signal["nonce"])
    assert head.hex()==signal["header"]
    assert cb.hex()==signal["coinbase"]
    assert (signal["version"]&~0x1fffffe0)==(struct.unpack_from("<I",base,0)[0]&~0x1fffffe0)
    assert (signal["ntime"]&~4095)==(struct.unpack_from("<I",base,68)[0]&~4095)
    digest=dh(head)
    assert digest[::-1].hex()==signal["sha256d"]
    target=0x7fffff<<(8*29)
    assert int.from_bytes(digest,"little")<=target
    wid=h(b"MineField/Work/v1\x00"+net+head)
    assert wid.hex()==signal["work_id"]
    key=(((signal["version"]&0x1e000)>>13)<<32)|signal["nonce"]
    assert key==signal["lease_key"]==proof["same_lease_key"]
    weight=((1<<256)//(max(int.from_bytes(digest,"little"),target)+1)).to_bytes(32,"little")
    leaf=dh(b"\x00\x01"+wid+bytes([len(owner)])+owner+digest+weight)
    records.append((wid,leaf))
assert len(records)==2 and records[0][0]!=records[1][0]
root=dh(b"\x01"+b"".join(leaf for _,leaf in sorted(records)))
assert root.hex()==proof["root"]
native=job["first_hits"][0]
assert all(proof["native_emitted_signal"][key]==native[key] for key in ("seq","version","ntime","nonce"))
assert proof["signals"][0]["seq"]!=proof["signals"][1]["seq"]
assert proof["signals"][0]["ntime"]!=proof["signals"][1]["ntime"]
assert proof["signals"][0]["lease_key"]==proof["signals"][1]["lease_key"]
assert job["native"]["exact_sha_checks"]==1024 and proof["exact_sha_checks"]["native_egress"]==1024
assert live["distinct_work_ids"] and len(live["signal_blocks"])==2
assert all(b["submitblock"] is None and b["exact_block_readback"] for b in live["signal_blocks"])
gates={b["gate"]:b for b in live["blocks"]}
assert gates["patched-mutated-full-signal"]["submitblock"]=="bad-mf01-root"
assert gates["patched-v3-two-signals-same-lease"]["submitblock"] is None
assert gates["stock-mutated-full-signal"]["submitblock"] is None
assert gates["stock-v3-two-signals-same-lease"]["submitblock"] is None
assert child["model"]["share_weights"]==[2,2] and child["model"]["state_weights"]==[2,4]
assert sum(child["model"]["direct_sats"])+child["model"]["vault_sats"]==5_000_000_000
assert sum(map(int,child["model"]["carry_subunits"]))==1<<64
assert child["patched_mutant"]["submitblock"]=="bad-mf-payout-amount"
assert child["patched_valid"]["submitblock"] is None
assert child["stock-mutant"]["submitblock"] is None
p2p=json.loads((HERE/"p2p-result.json").read_text())
assert p2p["success"] and p2p["networkactive"]=={"a":True,"b":True}
assert p2p["source_ibd_after_h5"] is False
assert p2p["receiver_h5"]["height"]==5 and p2p["receiver_h5"]["tip"]==proof["block_hash"] and p2p["receiver_h5"]["exact_block_readback"]
assert p2p["receiver_h6"]["height"]==6 and p2p["receiver_h6"]["tip"]==child["patched_valid"]["hash"] and p2p["receiver_h6"]["exact_block_readback"]
print(json.dumps({"source":source.hex(),"root":root.hex(),"same_lease_key":proof["same_lease_key"],"distinct_work_ids":True,"native_egress_exact_sha_checks":1024,"stock_signal_blocks":2,"patched_h5":gates["patched-v3-two-signals-same-lease"]["hash"],"patched_h6":child["patched_valid"]["hash"],"q64_conserved":True},indent=2))
