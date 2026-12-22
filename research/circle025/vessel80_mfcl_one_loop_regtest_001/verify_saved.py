#!/usr/bin/env python3
"""Verify saved Metal egress, MFCL commitments, block bytes and live receipt."""
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
PROOF = HERE / "proof"
CORE_FUNCTIONAL = os.environ.get("MFCL_V3_CORE_FUNCTIONAL", "/tmp/mfcl-v3-core28/test/functional")
sys.path[:0] = [str(HERE.parents[2] / "research/circle023/mfcl_v3_vessel80_admission_001"), CORE_FUNCTIONAL]
os.environ["MFCL_V3_OUT"] = str(PROOF)
os.environ.setdefault("MFCL_V3_STOCK_BITCOIND", "/tmp/mfcl-v2-exp-20261219/bitcoin-28.1/bin/bitcoind")
os.environ.setdefault("MFCL_V3_PATCHED_BITCOIND", "/tmp/mfcl-v3-core28/src/bitcoind")
import fixture_v3 as fx
import v3_child as child
from test_framework.messages import CBlock, CBlockHeader


def dh(raw):
    return sha256(sha256(raw).digest()).digest()


def read_json(name):
    return json.loads((PROOF / name).read_text())


def read_block(name):
    blob = (PROOF / name).read_text().strip()
    block = CBlock()
    block.deserialize(BytesIO(bytes.fromhex(blob)))
    assert block.serialize().hex() == blob
    return block, blob


def main():
    receipt = read_json("one-loop-receipt.json")
    result = json.loads((HERE / "RESULT.json").read_text())
    raw = read_json("native-raw.json")
    job = read_json("native-job.json")
    proof = read_json("fixture-result.json")
    template = bytes.fromhex(job["coinbase_template_hex"])
    base = bytes.fromhex(job["header_base_hex"])
    assert len(template) == 74 and len(base) == 80
    assert template[42] == 0x55 and template[48:52] == bytes(4)
    assert b"MFCL" not in template and b"MF01" not in template
    assert base[4:36][::-1].hex() == receipt["fresh_template"]["prevhash"]
    bits = int(receipt["fresh_template"]["bits"], 16)
    assert struct.unpack_from("<I", base, 72)[0] == bits
    assert struct.unpack_from("<I", base, 68)[0] == receipt["fresh_template"]["base_time"]
    target = fx.target(bits)
    assert raw["unique_real_merkle_roots"] == receipt["native"]["roots"] == 4194304
    assert raw["headers_per_merkle_root_pow2"] == receipt["native"]["admissible_bits_per_root"] == 68
    assert raw["raw_hits_discovered"] == receipt["native"]["raw_hits"]
    assert len(raw["hits"]) == receipt["native"]["emitted_hits"] == receipt["native"]["exact_sha_checks"]
    assert raw["raw_hits_discovered"] - len(raw["hits"]) == receipt["native"]["ring_discarded"]
    assert raw["pass_h_decode_errors"] == raw["state_uncompute_errors"] == raw["coord_ieee754_restore_errors"] == 0
    exact = []
    for item in raw["hits"]:
        head = bytes.fromhex(item["header_hex"])
        cb = bytearray(template)
        cb[48:52] = item["merkle_seq"].to_bytes(4, "big")
        assert head[36:68] == dh(cb)
        assert head[4:36] == base[4:36] and head[72:76] == base[72:76]
        tm = struct.unpack_from("<I", head, 68)[0]
        assert job["base_time"] <= tm < job["base_time"] + 4096
        digest = dh(head)[::-1].hex()
        if int(digest, 16) <= target:
            exact.append({
                "seq": item["merkle_seq"], "version": struct.unpack_from("<I", head, 0)[0],
                "ntime": tm, "nonce": struct.unpack_from("<I", head, 76)[0],
                "header": head.hex(), "coinbase": cb.hex(),
                "sha256d": digest, "native_digest": item["hash_be_hex"],
            })
    assert len(exact) == job["native"]["bitcoin_target_hits"] == receipt["native"]["bitcoin_target_hits"]
    assert exact[:8] == job["first_hits"]

    source = fx.source_for(bytes.fromhex(proof["base_header_hex"]), template)
    assert source.hex() == proof["source"]
    owner_b = bytes(fx.block(6).vtx[0].vout[1].scriptPubKey)
    records = [fx.leaf(bytes.fromhex(proof["base_header_hex"]), s, template, owner_b, target)
               for s in proof["signals"]]
    assert all(s["work_id"] == rec[0].hex() and s["sha256d"] == rec[2]["sha256d"]
               for s, rec in zip(proof["signals"], records))
    root = dh(bytes([1]) + b"".join(rec[1] for rec in sorted(records, key=lambda x: x[0])))
    assert root.hex() == proof["root"]
    assert fx.lease(proof["signals"][0]) == fx.lease(proof["signals"][1]) == proof["same_lease_key"]
    assert records[0][0] != records[1][0]
    assert proof["native_emitted_signal"] == {
        k: exact[0][k] for k in ("seq", "version", "ntime", "nonce")
    }

    b5, blob5 = read_block("valid-block5.hex")
    h5 = dh(CBlockHeader.serialize(b5))[::-1].hex()
    assert blob5 == proof["block_hex"]
    assert h5 == proof["block_hash"] == receipt["stock_h5"]["hash"]
    assert b5.hashPrevBlock == int(receipt["fresh_template"]["prevhash"], 16)
    assert int(h5, 16) <= target
    assert bytes(b5.vtx[0].vout[3].scriptPubKey) == bytes([0x6a, 0x24]) + b"MF01" + root

    b6, blob6 = read_block("valid-block6.hex")
    h6 = dh(CBlockHeader.serialize(b6))[::-1].hex()
    assert b6.hashPrevBlock == int(h5, 16)
    assert h6 == receipt["stock_h6"]["hash"] and int(h6, 16) <= fx.target(b6.nBits)
    model = child.model(proof, b6.nBits)
    owner_a = bytes(fx.block(6).vtx[0].vout[2].scriptPubKey).hex()
    observed = {bytes(o.scriptPubKey).hex(): o.nValue for o in b6.vtx[0].vout if o.nValue}
    assert observed[owner_a] == model["direct_sats"][0]
    assert observed[owner_b.hex()] == model["direct_sats"][1]
    assert sum(observed.values()) == 5000000000
    assert model["vault_sats"] in observed.values()
    assert receipt["stock_h5"]["submitblock"] is None and receipt["stock_h6"]["submitblock"] is None
    assert receipt["patched_h5"]["tip"] == h5 and receipt["patched_h6"]["tip"] == h6
    assert receipt["patched_h5"]["exact_block_readback"] and receipt["patched_h6"]["exact_block_readback"]
    assert receipt["stock_h5"]["exact_block_readback"] and receipt["stock_h6"]["exact_block_readback"]
    assert receipt["patched_h5"]["height"] == 5 and receipt["patched_h6"]["height"] == 6
    assert receipt["networkactive"] == [True, True] and receipt["stock_ibd"] is False
    assert all(v >= 70016 for group in receipt["peer_protocols"] for v in group)
    assert receipt["success"] and receipt["total_wall_job_to_peer_tip_s"] == result["total_wall_job_to_peer_tip_s"]
    assert result["parent"]["stock"]["hash"] == h5 and result["settlement"]["stock"]["hash"] == h6
    print(json.dumps({
        "saved_verification": True,
        "real_coinbase_roots": raw["unique_real_merkle_roots"],
        "native_emitted_exact_sha256d_checks": len(raw["hits"]),
        "exact_target_hits": len(exact),
        "mfcl_source": source.hex(), "mf01_root": root.hex(),
        "h5": h5, "h6": h6,
        "recorded_peer_exact_readback_h5_h6": True,
        "recorded_job_to_peer_tip_s": receipt["total_wall_job_to_peer_tip_s"],
    }, indent=2))


if __name__ == "__main__":
    main()
