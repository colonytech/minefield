#!/usr/bin/env python3
"""Create a height-five coinbase-bound Vessel80 job and record native signals."""
import hashlib
import json
import os
from io import BytesIO
from pathlib import Path
import struct
import subprocess
from test_framework.messages import CBlock, CBlockHeader

HERE = Path(os.environ.get("MFCL_V3_OUT", str(Path(__file__).resolve().parent / "proof")))
HERE.mkdir(parents=True, exist_ok=True)
FIX = Path(__file__).resolve().parents[2] / "circle014/mf01_vault_redemption_001/fixtures"
BIN = Path(os.environ["PA_VESSEL80_BINARY"])
def dh(data): return hashlib.sha256(hashlib.sha256(data).digest()).digest()
def block(n):
    b=CBlock()
    b.deserialize(BytesIO(bytes.fromhex((FIX / f"block{n}.hex").read_text())))
    return b
parent=block(4)
b=block(5)
previous=b.hashPrevBlock
assert previous == parent.sha256 or b.hashPrevBlock == parent.rehash()
original_time=b.nTime
base_time=((original_time >> 12)+1)<<12
assert base_time > original_time and base_time < original_time+4096
template=bytearray.fromhex("02000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0a510845b4193a00000000ffffffff010000000000000000046a024d4600000000")
assert len(template)==74 and template[42]==0x51 and template[48:52]==bytes(4)
template[42]=0x55
template[44:48]=b"MFV3"
assert template[41]==0x0a and template[43]==0x08
header=bytearray(CBlockHeader.serialize(b))
struct.pack_into("<I",header,0,0x20000000)
header[36:68]=bytes(32)
struct.pack_into("<I",header,68,base_time)
struct.pack_into("<I",header,76,0)
assert len(header)==80
cmd=[str(BIN),"--simd16","--header-hex",header.hex(),"--regtest-coinbase-hex",template.hex(),"--cavities","65536","--tensor-reps","64","--target-zeros","64"]
raw=json.loads(subprocess.check_output(cmd,text=True,timeout=90))
assert raw["unique_real_merkle_roots"]==4194304 and raw["headers_per_merkle_root_pow2"]==68
assert raw["state_uncompute_errors"]==0 and raw["pass_h_decode_errors"]==0
target=0x7fffff<<(8*29)
hits=[]
for item in raw["hits"]:
    h=bytes.fromhex(item["header_hex"])
    seq=item["merkle_seq"]
    cb=bytearray(template);cb[48:52]=seq.to_bytes(4,"big")
    assert h[36:68]==dh(cb)
    assert h[4:36]==header[4:36] and h[72:76]==header[72:76]
    tm=int.from_bytes(h[68:72],"little")
    assert base_time<=tm<base_time+4096
    digest=dh(h)[::-1].hex()
    if int(digest,16)<=target:
        hits.append({"seq":seq,"version":int.from_bytes(h[0:4],"little"),"ntime":tm,"nonce":int.from_bytes(h[76:80],"little"),"header":h.hex(),"coinbase":cb.hex(),"sha256d":digest,"native_digest":item["hash_be_hex"]})
assert len(hits)>=2
result={"schema":"minefield.vessel80-mfcl-v3-native-job.v1","base_time":base_time,"header_base_hex":header.hex(),"coinbase_template_hex":template.hex(),"native":{"engine":raw["engine"],"roots":raw["unique_real_merkle_roots"],"fused_ms":raw["fused_onchip_pass_ms"],"admissible_bits_per_root":68,"native_domain_yh_per_s":raw["factored_256b_softspace_yh_per_s"],"raw_hits":raw["raw_hits_discovered"],"emitted_hits":len(raw["hits"]),"exact_sha_checks":len(raw["hits"]),"bitcoin_target_hits":len(hits)},"first_hits":hits[:8]}
(HERE/"native-job.json").write_text(json.dumps(result,indent=2)+"\n")
(HERE/"native-raw.json").write_text(json.dumps(raw,indent=2)+"\n")
print(json.dumps({"roots":4194304,"native_yh_s":result["native"]["native_domain_yh_per_s"],"bitcoin_hits":len(hits),"first_two":[{"seq":h["seq"],"version":h["version"],"ntime":h["ntime"],"nonce":h["nonce"],"sha256d":h["sha256d"]} for h in hits[:2]]},indent=2))
