#!/usr/bin/env python3
"""Replay the saved testnet4 child, parent link, Bitcoin target, and readbacks."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PARENT = (ROOT / "../../circle027/testnet4_native_live_001").resolve()
read = lambda name: json.loads((ROOT / name).read_text())
sha = lambda b: hashlib.sha256(hashlib.sha256(b).digest()).digest()
block_hash = lambda b: sha(b[:80])[::-1].hex()
result, native, signal = read("RESULT.json"), read("NATIVE-FULL.json"), read("NATIVE-SIGNAL.json")
candidate, proposal = read("EXACT-CANDIDATE.json"), read("PROPOSAL.json")
core, peer, prewindow = read("CORE-READBACK.json"), read("PEER-READBACK.json"), read("PREWINDOW-PEERS.json")
block = bytes.fromhex((ROOT / "BLOCK.hex").read_text().strip())
parent_block = bytes.fromhex((PARENT / "BLOCK.hex").read_text().strip())
parent_result = json.loads((PARENT / "RESULT.json").read_text())
header, coinbase = block[:80], block[81:]
parent_hash = block_hash(parent_block)
actual_hash = block_hash(block)
bits = int.from_bytes(header[72:76], "little")
mantissa, exponent = bits & 0x7fffff, bits >> 24
assert not bits & 0x00800000
target = mantissa << (8 * (exponent - 3)) if exponent >= 3 else mantissa >> (8 * (3 - exponent))
work = (1 << 256) // (target + 1)

assert len(block) == 155 == result["block"]["bytes"]
assert block[80] == 1 and len(coinbase) == 74
assert parent_hash == result["parent"]["hash"] == parent_result["block"]["hash"]
assert result["parent"]["height"] + 1 == result["height"] == 167326
assert header[4:36][::-1].hex() == parent_hash
assert header[36:68] == sha(coinbase)
assert actual_hash == result["block"]["hash"] == candidate["block_hash"]
assert int(actual_hash, 16) <= target == int(result["target"], 16)
assert header[72:76][::-1].hex() == result["bits"] == "1d00ffff"
assert int.from_bytes(header[:4], "little") == result["block"]["version"]
assert int.from_bytes(header[68:72], "little") == result["block"]["ntime"]
assert int.from_bytes(header[76:80], "little") == result["block"]["nonce"]
assert coinbase[41:43] == bytes.fromhex("0a03")
assert int.from_bytes(coinbase[43:46], "little") == result["height"]
assert int.from_bytes(coinbase[48:52], "big") == result["block"]["coinbase_seq"]
assert int.from_bytes(header[68:72], "little") >= result["min_difficulty_earliest_time"]
assert int.from_bytes(header[68:72], "little") > result["parent"]["mtp"]
assert int.from_bytes(header[68:72], "little") > result["parent"]["time"] + 1200
assert result["height"] % 2016 != 0
assert candidate["header"] == header.hex() and candidate["coinbase"] == coinbase.hex()
assert result["exact"]["checks"] == candidate["exact_checks"] == 3_962_393_729
assert result["exact"]["hash"] == actual_hash
assert result["exact"]["nonce"] == int.from_bytes(header[76:80], "little")

job, emitted = native["job"], native["native"]
assert job["height"] == result["height"] and job["parent"] == parent_hash
assert job["earliest"] == result["min_difficulty_earliest_time"]
assert emitted["unique_real_merkle_roots"] == result["native"]["represented_roots"] == 4_194_304
assert emitted["headers_per_merkle_root_pow2"] == 68
assert len(emitted["hits"]) == result["native"]["emitted_exact_sha_checks"] == 1024
assert emitted["pass_h_decode_errors"] == emitted["state_uncompute_errors"] == emitted["coord_ieee754_restore_errors"] == 0
assert signal["source_commit"] == result["source_commit"]
assert signal["selected_native_score"] != signal["selected_exact_hash"]
selected = []
eligible, target_hits = 0, 0
for hit in emitted["hits"]:
    seed = bytes.fromhex(hit["header_hex"])
    cb = bytearray.fromhex(job["coinbase"])
    cb[48:52] = hit["merkle_seq"].to_bytes(4, "big")
    assert seed[4:36] == header[4:36]
    assert seed[36:68] == sha(cb)
    assert seed[72:76] == header[72:76]
    assert ((int.from_bytes(seed[:4], "little") ^ 0x20000000) & ~0x1fffffe0) == 0
    if int.from_bytes(seed[68:72], "little") >= job["earliest"]:
        eligible += 1
        target_hits += int(int(block_hash(seed), 16) <= target)
    if hit["merkle_seq"] == result["block"]["coinbase_seq"]:
        selected.append((seed, bytes(cb), hit))
assert eligible == result["native"]["valid_time_hits"] == 539
assert target_hits == result["native"]["emitted_target_hits"] == 0
assert len(selected) == 1
seed, selected_coinbase, selected_hit = selected[0]
assert seed[:76] == header[:76] and selected_coinbase == coinbase
assert block_hash(seed) == signal["selected_exact_hash"]
assert selected_hit["hash_be_hex"] == signal["selected_native_score"]

assert proposal["candidate_hash"] == actual_hash
assert proposal["candidate_parent"] == parent_hash
assert proposal["stdout"] == result["proposal"]["status"] == "time-too-new"
assert proposal["returncode"] == 0
assert prewindow["anchor"] == parent_result["parent"]
assert len(prewindow["peers"]) == 3
assert all(p["height"] == 167325 and p["delta"] == 1 and int(p["work_since_anchor"]) == work
           for p in prewindow["peers"])
assert work == 4_295_032_833
expected_chainwork = int(result["parent"]["chainwork"], 16) + work
assert core["candidate_hash"] == actual_hash and core["parent"] == parent_hash
assert core["height"] == result["height"] and core["block_bytes"] == len(block)
assert core["exact_checks"] == result["exact"]["checks"]
assert core["preflight_tip"] == parent_hash
assert core["preflight_parent_header"]["chainwork"] == result["parent"]["chainwork"]
assert core["preflight_parent_header"]["hash"] == parent_hash
calls = core["calls"]
assert calls[0]["method"] == "getbestblockhash" and calls[0]["stdout"] == parent_hash
core_status = result["stock_core"]["status"]
if core_status == "pending":
    assert core["status"] in ("scheduled", "preflight", "candidate_ready")
    assert all(c["method"] != "submitblock" for c in calls)
else:
    assert core["status"] == core_status == "accepted_exact_readback"
    assert core["submit_literal"] == "" and core["submit_returncode"] == 0
    assert core["readback"]["bestblockhash"] == actual_hash
    assert core["readback"]["exact_block"] is True
    assert core["readback"]["header"]["chainwork"] == f"{expected_chainwork:064x}"
    assert result["stock_core"]["submitblock_literal"] == ""
    assert any(c["method"] == "submitblock" and c["returncode"] == 0 and c["stdout"] == "" for c in calls)
    assert any(c["method"] == "getblock" and c["returncode"] == 0 and c["stdout"] == block.hex() for c in calls)
    headers = [json.loads(c["stdout"]) for c in calls if c["method"] == "getblockheader" and c["returncode"] == 0]
    assert any(h["hash"] == actual_hash and h["height"] == 167326 and
               int(h["chainwork"], 16) == expected_chainwork for h in headers)
    assert result["stock_core"]["chainwork"] == f"{expected_chainwork:064x}"
    assert result["stock_core"]["active_tip_readback"] == actual_hash
    assert result["stock_core"]["exact_block_readback"] is True

network = result["public_network"]
peer_status = network["status"]
gate_status = network["pre_gate_status"]
assert peer["child_hash"] == actual_hash and peer["parent_hash"] == parent_hash
assert peer["status"] == gate_status == "public_work_not_below_child"
fallback = read("PEER-FALLBACK.json")
assert fallback["status"] == gate_status
assert peer["our_work_since_ancestor"] == fallback["our_work_since_ancestor"] == 2 * work
assert len(peer["pre_send_peer_gate"]) == len(fallback["pre_send_peer_gate"]) == 3
assert peer["peer_attempts"] == fallback["peer_attempts"] == []
assert all(p["height_delta"] == 2 and p["reported_height"] == 167326 and
           p["work_since_anchor"] == 2 * work and
           p["first_hash"] == network["competing_height_167325_hash"] and
           p["tip"] == network["competing_height_167326_tip"]
           for p in peer["pre_send_peer_gate"])
assert network["send_attempts"] == 0 and network["peer_count"] == 3

side = read("PEER-EQUAL-SIDEBRANCH.json")
assert side["status"] == peer_status == "sent_without_exact_readback"
assert side["relay_mode"] == network["relay_mode"] == "equal_work_sidebranch"
assert side["ancestor"] == prewindow["anchor"]
assert side["parent_hash"] == parent_hash and side["child_hash"] == actual_hash
assert side["our_work_since_ancestor"] == 2 * work
assert side["core_tip_at_send"] == actual_hash
assert len(side["pre_send_peer_gate"]) == len(side["peer_attempts"]) == network["sidebranch_peer_count"] == 3
assert {p["ip"] for p in side["pre_send_peer_gate"]} == {p["ip"] for p in peer["pre_send_peer_gate"]}
assert len(side["readback_attempts"]) == network["full_block_readback_rounds"] == 5
assert network["headers_sent_per_peer"] == network["blocks_sent_per_peer"] == 2
assert network["matching_getdata_requests"] == network["exact_full_block_readbacks"] == 0
assert network["independent_peer_exact_readback"] is False
for p in side["peer_attempts"]:
    assert p["before_tip"] == network["competing_height_167326_tip"]
    assert p["before_height_delta"] == 2 and p["two_headers_epoch"] > p["start_epoch"]
    assert p["direct_blocks_sent"] == [parent_hash, actual_hash]
    assert p["requests"] == p["requested_blocks_sent"] == []
for round_ in side["readback_attempts"]:
    assert len(round_["peers"]) == 3
    assert {p["ip"] for p in round_["peers"]} == {p["ip"] for p in side["peer_attempts"]}
    for p in round_["peers"]:
        assert set(p["blocks"]) == {parent_hash, actual_hash}
        assert all(response == {"timeout": True} for response in p["blocks"].values())
print(json.dumps({"height": 167326, "parent": parent_hash, "child": actual_hash,
                  "block_bytes": len(block), "bitcoin_target": f"{target:064x}",
                  "work_per_block": work, "two_block_work_since_anchor": 2 * work,
                  "expected_child_chainwork": f"{expected_chainwork:064x}",
                  "native_roots": emitted["unique_real_merkle_roots"],
                  "emitted_sha_checks": len(emitted["hits"]),
                  "exact_finishing_checks": result["exact"]["checks"],
                  "stock_core_status": core_status, "external_peer_status": peer_status}, indent=2))
