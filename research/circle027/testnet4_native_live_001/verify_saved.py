#!/usr/bin/env python3
"""Replay saved public testnet4 block and exact Bitcoin target checks."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
read = lambda name: json.loads((ROOT / name).read_text())
sha = lambda b: hashlib.sha256(hashlib.sha256(b).digest()).digest()
result = read("RESULT.json")
signal = read("NATIVE-SIGNAL.json")
full = read("NATIVE-FULL.json")
core = read("CORE-READBACK.json")
quorum = read("PARENT-QUORUM.json")
block = bytes.fromhex((ROOT / "BLOCK.hex").read_text().strip())
header, coinbase = block[:80], block[81:]
target = int(result["target"], 16)
block_hash = sha(header)[::-1].hex()
assert len(block) == result["block"]["bytes"] == 155
assert block[80] == 1 and len(coinbase) == 74
assert block_hash == result["block"]["hash"]
assert int(block_hash, 16) <= target
assert header[4:36][::-1].hex() == result["parent"]
assert header[36:68] == sha(coinbase)
assert header[72:76][::-1].hex() == result["bits"] == "1d00ffff"
assert int.from_bytes(header[68:72], "little") == result["block"]["ntime"]
assert int.from_bytes(header[76:80], "little") == result["block"]["nonce"]
assert coinbase[41:43] == bytes.fromhex("0a03")
assert int.from_bytes(coinbase[43:46], "little") == result["height"]
assert int.from_bytes(coinbase[48:52], "big") == result["block"]["coinbase_seq"]
assert int.from_bytes(header[68:72], "little") > result["parent_time"] + 1200
assert int.from_bytes(header[68:72], "little") > result["parent_mtp"]
assert result["height"] % 2016 != 0

job, native = full["job"], full["native"]
assert job["parent"] == result["parent"] and job["height"] == result["height"]
assert job["earliest"] == result["min_difficulty_earliest_time"]
assert job["coinbase"] == signal["job"]["coinbase"]
assert native["unique_real_merkle_roots"] == 4_194_304
assert native["headers_per_merkle_root_pow2"] == 68
assert len(native["hits"]) == result["native"]["emitted_exact_sha_checks"] == 1024
assert native["raw_hits_discovered"] == result["native"]["raw_selector_hits"]
assert native["pass_h_decode_errors"] == native["state_uncompute_errors"] == native["coord_ieee754_restore_errors"] == 0
assert result["native"]["scope"].startswith("Native Hamming-admissible")
eligible, emitted_targets = 0, 0
selected = {}
for hit in native["hits"]:
    h = bytes.fromhex(hit["header_hex"])
    cb = bytearray.fromhex(job["coinbase"])
    cb[48:52] = hit["merkle_seq"].to_bytes(4, "big")
    assert h[4:36] == header[4:36]
    assert h[36:68] == sha(cb)
    assert h[72:76] == header[72:76]
    assert ((int.from_bytes(h[:4], "little") ^ 0x20000000) & ~0x1fffffe0) == 0
    ht = int.from_bytes(h[68:72], "little")
    exact = sha(h)[::-1].hex()
    if ht >= job["earliest"]:
        eligible += 1
        emitted_targets += int(int(exact, 16) <= target)
    if hit["merkle_seq"] in (3_485_627, 630_249):
        selected[hit["merkle_seq"]] = (h, bytes(cb), exact)
assert eligible == result["native"]["eligible_time_hits"] == 856
assert emitted_targets == result["native"]["emitted_bitcoin_target_hits"] == 0
assert len(selected) == 2
winner_seed, winner_coinbase, _ = selected[630_249]
assert winner_coinbase == coinbase
assert winner_seed[:76] == header[:76]
assert [stage["coinbase_seq"] for stage in result["exact"]["stages"]] == [3_485_627, 630_249]
assert result["exact"]["stages"][0]["checks"] == 2**32
assert result["exact"]["stages"][0]["found"] is False
assert result["exact"]["stages"][1]["checks"] == 3_777_011_322
assert result["exact"]["stages"][1]["found"] is True
assert result["exact"]["stages"][1]["hash"] == block_hash
assert sum(stage["checks"] for stage in result["exact"]["stages"]) == result["exact"]["total_checks"]

calls = core["calls"]
assert [x["method"] for x in calls] == [
    "getbestblockhash", "submitblock", "getbestblockhash", "getblockheader", "getblock"
]
assert all(x["returncode"] == 0 for x in calls)
assert calls[0]["stdout"] == result["parent"]
assert calls[1]["stdout"] == ""
assert calls[2]["stdout"] == block_hash
assert json.loads(calls[3]["stdout"])["hash"] == block_hash
assert json.loads(calls[3]["stdout"])["height"] == result["height"]
assert calls[4]["stdout"] == block.hex()
assert int.from_bytes(header[68:72], "little") <= int(calls[1]["start_epoch"]) + 7200
assert quorum["parent"] == result["parent"]
assert quorum["matching_peers"] == result["public_network"]["pre_submit_matching_peer_count"] == 7
assert all(p["matches_parent"] for p in quorum["peers"])

peer_file = ROOT / "PEER-READBACK.json"
peer_status = "pending"
if peer_file.exists():
    peer = read("PEER-READBACK.json")
    assert peer["block_hash"] == block_hash
    peer_status = peer["status"]
    assert result["public_network"]["post_submit_external_peer_status"] == peer_status
    if peer_status == "external_peer_exact_block":
        assert any(p.get("exact_full_block") for cycle in peer["probes"] for p in cycle["results"])
    elif peer_status == "sent_without_external_readback":
        direct = peer["direct"]
        independent = peer["independent_getheaders"]
        assert len(direct["sent_peers"]) == 2
        assert all("block_sent_direct" in p["send_events"] for p in direct["sent_peers"])
        assert direct["matching_getdata"] == direct["exact_full_block_readbacks"] == 0
        assert direct["readback_timeouts"] == 6
        assert len(independent["queried_peers"]) == 7
        assert independent["exact_header_readbacks"] == 0
        assert all(p["first_header_hash"] == result["public_network"]["competing_height_167325_hash"]
                   and not p["exact_header"] and not p["exact_full_block"]
                   for p in independent["queried_peers"])
print(json.dumps({"height": result["height"], "block_hash": block_hash,
                  "native_roots": native["unique_real_merkle_roots"],
                  "emitted_sha_checks": len(native["hits"]),
                  "exact_finishing_checks": result["exact"]["total_checks"],
                  "stock_core_exact_readback": True,
                  "external_peer_status": peer_status}, indent=2))
