#!/usr/bin/env python3
"""One live regtest path: Core template, Vessel80, exact target, submitblock, P2P tip."""
import contextlib
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
OUT = Path(os.environ.get("MFCL_V3_OUT", str(HERE / "run")))
OUT.mkdir(parents=True, exist_ok=True)
PUBLIC = HERE.parents[2]
C23 = PUBLIC / "research/circle023/mfcl_v3_vessel80_admission_001"
C24 = PUBLIC / "research/circle024/mfcl_v3_fullsize_signal_001"
CORE = Path(os.environ.get("MFCL_V3_STOCK_CORE", "/tmp/mfcl-v2-exp-20261219/bitcoin-28.1"))
os.environ["MFCL_V3_OUT"] = str(OUT)
os.environ.setdefault("MFCL_V3_STOCK_BITCOIND", str(CORE / "bin/bitcoind"))
os.environ.setdefault("MFCL_V3_PATCHED_BITCOIND", "/tmp/mfcl-v3-core28/src/bitcoind")
sys.path[:0] = [str(C24), str(C23), os.environ.get("MFCL_V3_CORE_FUNCTIONAL", "/tmp/mfcl-v3-core28/test/functional")]
import fixture_v3 as fx
import p2p_v3 as p2p
import v3_child as child
from test_framework.messages import CBlockHeader

NATIVE = Path(os.environ.get("PA_VESSEL80_BINARY", "/tmp/pa_vessel80_circle024"))
TEMPLATE74 = bytearray.fromhex(
    "02000000010000000000000000000000000000000000000000000000000000000000000000"
    "ffffffff0a510845b4193a00000000ffffffff010000000000000000046a024d4600000000"
)
assert len(TEMPLATE74) == 74 and TEMPLATE74[42] == 0x51 and TEMPLATE74[48:52] == bytes(4)
TEMPLATE74[42] = 0x55
TEMPLATE74[44:48] = b"MFV3"


def dh(raw):
    return sha256(sha256(raw).digest()).digest()


def compact_target(bits):
    return (bits & 0x007fffff) << (8 * ((bits >> 24) - 3))


def checkpoint(receipt, name, start):
    receipt["phases_s"][name] = round(time.monotonic() - start, 6)


def main():
    a = b = None
    receipt = {
        "schema": "minefield.vessel80-mfcl-v3-one-live-loop.v1",
        "source_binary": os.environ["MFCL_V3_STOCK_BITCOIND"],
        "receiver_binary": os.environ["MFCL_V3_PATCHED_BITCOIND"],
        "native_binary": str(NATIVE),
        "proof_dir": str(OUT),
        "run_script": str(Path(__file__).resolve()),
        "phases_s": {},
        "success": False,
    }
    try:
        a = p2p.Node("one-loop-stock-" + str(time.time_ns()), p2p.STOCK)
        b = p2p.Node("one-loop-patched-" + str(time.time_ns()), p2p.PATCHED)
        receipt["node_logs"] = [str(a.path / "regtest/debug.log"), str(b.path / "regtest/debug.log")]
        for i in range(1, 5):
            hexblock = (p2p.FIX / f"block{i}.hex").read_text().strip()
            for node in (a, b):
                r = p2p.submit(node, hexblock)
                assert r["submitblock"] is None and r["height"] == i and r["exact_block_readback"], (i, r)
        b.call("addnode", "127.0.0.1:" + str(a.p2p), "onetry")
        for _ in range(100):
            if a.call("getconnectioncount") and b.call("getconnectioncount"):
                break
            time.sleep(.05)
        receipt["peer_count_before_job"] = [a.call("getconnectioncount"), b.call("getconnectioncount")]
        assert all(receipt["peer_count_before_job"])
        receipt["parent_hash"] = a.call("getbestblockhash")
        assert a.call("getblockcount") == b.call("getblockcount") == 4

        t0 = time.monotonic()
        t = time.monotonic()
        tmpl = a.call("getblocktemplate", {"rules": ["segwit"]})
        assert tmpl["height"] == 5 and tmpl["previousblockhash"] == receipt["parent_hash"]
        bits = int(tmpl["bits"], 16)
        base_time = (tmpl["curtime"] >> 12) << 12
        assert base_time > a.call("getblockheader", receipt["parent_hash"])["mediantime"]
        hd = CBlockHeader()
        hd.nVersion = tmpl["version"]
        hd.hashPrevBlock = int(tmpl["previousblockhash"], 16)
        hd.hashMerkleRoot = 0
        hd.nTime = base_time
        hd.nBits = bits
        hd.nNonce = 0
        header = CBlockHeader.serialize(hd)
        fixture_header = CBlockHeader.serialize(fx.block(5))
        assert header[4:36] == fixture_header[4:36]
        assert header[72:76] == fixture_header[72:76]
        receipt["fresh_template"] = {
            "height": tmpl["height"], "prevhash": tmpl["previousblockhash"],
            "version": tmpl["version"], "bits": tmpl["bits"],
            "curtime": tmpl["curtime"], "base_time": base_time,
            "transaction_count": len(tmpl["transactions"]),
        }
        checkpoint(receipt, "fresh_stock_getblocktemplate", t)

        t = time.monotonic()
        cmd = [str(NATIVE), "--simd16", "--header-hex", header.hex(),
               "--regtest-coinbase-hex", TEMPLATE74.hex(),
               "--cavities", "65536", "--tensor-reps", "64", "--target-zeros", "64"]
        raw = json.loads(subprocess.check_output(cmd, text=True, timeout=90))
        assert raw["unique_real_merkle_roots"] == 4194304
        assert raw["headers_per_merkle_root_pow2"] == 68
        assert raw["state_uncompute_errors"] == 0
        assert raw["pass_h_decode_errors"] == 0
        assert raw["coord_ieee754_restore_errors"] == 0
        (OUT / "native-raw.json").write_text(json.dumps(raw, indent=2) + "\n")
        checkpoint(receipt, "private_native_vessel80", t)

        t = time.monotonic()
        hits = []
        for item in raw["hits"]:
            h = bytes.fromhex(item["header_hex"])
            seq = item["merkle_seq"]
            cb = bytearray(TEMPLATE74)
            cb[48:52] = seq.to_bytes(4, "big")
            assert h[36:68] == dh(cb)
            assert h[4:36] == header[4:36] and h[72:76] == header[72:76]
            tm = int.from_bytes(h[68:72], "little")
            assert base_time <= tm < base_time + 4096
            digest = dh(h)[::-1].hex()
            if int(digest, 16) <= compact_target(bits):
                hits.append({
                    "seq": seq, "version": int.from_bytes(h[0:4], "little"),
                    "ntime": tm, "nonce": int.from_bytes(h[76:80], "little"),
                    "header": h.hex(), "coinbase": cb.hex(),
                    "sha256d": digest, "native_digest": item["hash_be_hex"],
                })
        assert len(hits) >= 2
        job = {
            "schema": "minefield.vessel80-mfcl-v3-native-job.v1",
            "base_time": base_time,
            "header_base_hex": header.hex(),
            "coinbase_template_hex": TEMPLATE74.hex(),
            "native": {
                "engine": raw["engine"],
                "roots": raw["unique_real_merkle_roots"],
                "fused_ms": raw["fused_onchip_pass_ms"],
                "admissible_bits_per_root": 68,
                "native_domain_yh_per_s": raw["factored_256b_softspace_yh_per_s"],
                "raw_hits": raw["raw_hits_discovered"],
                "emitted_hits": len(raw["hits"]),
                "exact_sha_checks": len(raw["hits"]),
                "bitcoin_target_hits": len(hits),
            },
            "first_hits": hits[:8],
        }
        (OUT / "native-job.json").write_text(json.dumps(job, indent=2) + "\n")
        receipt["native"] = {
            **job["native"],
            "wall_ms": raw["wall_ms"],
            "ring_discarded": raw["raw_hits_discovered"] - len(raw["hits"]),
            "coordinate_restore_errors": raw["coord_ieee754_restore_errors"],
        }
        checkpoint(receipt, "exact_sha256d_all_emitted", t)

        t = time.monotonic()
        with contextlib.redirect_stdout(open(os.devnull, "w")):
            fx.main()
        proof = json.loads((OUT / "fixture-result.json").read_text())
        assert proof["native_emitted_signal"]["seq"] == hits[0]["seq"]
        assert proof["signals"][0]["sha256d"] == hits[0]["sha256d"]
        checkpoint(receipt, "construct_mfcl_h5", t)
        t = time.monotonic()
        raw5 = (OUT / "valid-block5.hex").read_text().strip()
        sent5 = p2p.submit(a, raw5)
        assert sent5["submitblock"] is None and sent5["height"] == 5 and sent5["exact_block_readback"], sent5
        receipt["stock_h5"] = sent5
        checkpoint(receipt, "stock_submitblock_h5", t)
        t = time.monotonic()
        elapsed5 = p2p.await_tip(b, sent5["hash"], 20)
        assert elapsed5 is not None and b.call("getblock", sent5["hash"], 0) == raw5
        receipt["patched_h5"] = {"tip": b.call("getbestblockhash"), "height": b.call("getblockcount"),
                                 "exact_block_readback": True, "relay_wait_s": elapsed5}
        checkpoint(receipt, "connected_p2p_h5", t)

        t = time.monotonic()
        child_block, child_template, nonce_checks = child.make_child(b, proof)
        model = child.model(proof, child_block.nBits)
        positive = [(o.nValue, bytes(o.scriptPubKey).hex()) for o in child_block.vtx[0].vout if o.nValue]
        owner_a = bytes(fx.block(6).vtx[0].vout[2].scriptPubKey).hex()
        owner_b = bytes(fx.block(6).vtx[0].vout[1].scriptPubKey).hex()
        assert {script: value for value, script in positive[:2]} == {owner_a: model["direct_sats"][0], owner_b: model["direct_sats"][1]}, (positive, model)
        assert positive[2][0] == model["vault_sats"]
        assert sum(x[0] for x in positive) == 5000000000
        raw6 = child_block.serialize().hex()
        (OUT / "valid-block6.hex").write_text(raw6 + "\n")
        receipt["child"] = {"template_height": child_template["height"],
                            "template_prevhash": child_template["previousblockhash"],
                            "nonce_checks": nonce_checks, "positive_outputs": positive,
                            "expected_direct_sats": model["direct_sats"],
                            "expected_vault_sats": model["vault_sats"]}
        checkpoint(receipt, "patched_getblocktemplate_h6_and_construct", t)
        t = time.monotonic()
        sent6 = p2p.submit(a, raw6)
        assert sent6["submitblock"] is None and sent6["height"] == 6 and sent6["exact_block_readback"], sent6
        receipt["stock_h6"] = sent6
        checkpoint(receipt, "stock_submitblock_h6", t)
        t = time.monotonic()
        elapsed6 = p2p.await_tip(b, sent6["hash"], 20)
        assert elapsed6 is not None and b.call("getblock", sent6["hash"], 0) == raw6
        receipt["patched_h6"] = {"tip": b.call("getbestblockhash"), "height": b.call("getblockcount"),
                                 "exact_block_readback": True, "relay_wait_s": elapsed6}
        receipt["stock_ibd"] = a.call("getblockchaininfo")["initialblockdownload"]
        receipt["networkactive"] = [a.call("getnetworkinfo")["networkactive"],
                                    b.call("getnetworkinfo")["networkactive"]]
        receipt["peer_protocols"] = [[p["version"] for p in a.call("getpeerinfo")],
                                     [p["version"] for p in b.call("getpeerinfo")]]
        checkpoint(receipt, "connected_p2p_h6_and_exact_readback", t)
        receipt["total_wall_job_to_peer_tip_s"] = round(time.monotonic() - t0, 6)
        receipt["success"] = True
    except Exception as e:
        receipt["error"] = repr(e)
        raise
    finally:
        if b:
            b.stop()
        if a:
            a.stop()
        (OUT / "one-loop-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
