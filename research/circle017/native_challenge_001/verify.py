#!/usr/bin/env python3
"""Independent share and stock-Core readback audit for circle017."""
import hashlib
import json
import math
import pathlib
import struct

HERE = pathlib.Path(__file__).parent


def sha2(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def coinbase(c, extra):
    h = c["height"]
    if not 1 <= h <= 16:
        raise ValueError("circle017 BIP34 height outside tested range")
    script = bytes([0x50 + h, 0x20]) + bytes.fromhex(c["salt_hex"]) + b"\x0c" + extra
    payout = bytes.fromhex(c["payout_script_hex"])
    return (struct.pack("<I", 1) + b"\x01" + b"\x00" * 32 + b"\xff" * 4
            + bytes([len(script)]) + script + b"\xff" * 4 + b"\x01"
            + struct.pack("<Q", c["coinbase_value"]) + bytes([len(payout)])
            + payout + b"\x00" * 4)


def target(bits):
    exp, mant = bits >> 24, bits & 0x7fffff
    assert not bits & 0x800000 and mant
    return mant << (8 * (exp - 3))


def lower95(k):
    def tail(lam):
        if lam <= 0:
            return 0.0
        p = math.exp(-lam + k * math.log(lam) - math.lgamma(k + 1))
        total = p
        for i in range(k + 1, k + 100000):
            p *= lam / i
            total += p
            if p < 1e-17:
                break
        return min(1.0, total)
    lo, hi = 0.0, float(max(2 * k, 10))
    for _ in range(72):
        mid = (lo + hi) / 2
        if tail(mid) < 0.05:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def audit(name, core_name):
    r = json.loads((HERE / name).read_text())
    c = r["challenge"]
    seen = set()
    for s in r["shares"]:
        extra = bytes.fromhex(s["extranonce_hex"])
        nonce, version, ntime = s["nonce"], s["version"], s["ntime"]
        assert len(extra) == 12 and 0 <= nonce < 2**32
        assert version & ~c["version_mask"] == c["version"]
        assert c["ntime"] <= ntime < c["ntime"] + c["time_span"]
        coord = (extra, nonce, version, ntime)
        assert coord not in seen
        seen.add(coord)
        cb = coinbase(c, extra)
        header = (struct.pack("<I", version) + bytes.fromhex(c["parent_hash"])[::-1]
                  + sha2(cb) + struct.pack("<III", ntime, c["bits"], nonce))
        digest = sha2(header)
        val = int.from_bytes(digest, "little")
        assert len(header) == 80 and val < 1 << (256 - c["share_zero_bits"])
        assert s["header_hex"] == header.hex()
        assert s["hash"] == digest[::-1].hex()
        assert s["block_hex"] == (header + b"\x01" + cb).hex()
        assert s["network_target_met"] == (val <= target(c["bits"]))
    k, elapsed = len(seen), r["observer_elapsed_s"]
    assert k == r["verified_unique_shares"] and r["rejected_share_count"] == 0
    assert math.isclose(k * 2**c["share_zero_bits"] / elapsed,
                        r["effective_target_search_h_per_s_point"], rel_tol=1e-12)
    assert math.isclose(lower95(k) * 2**c["share_zero_bits"] / elapsed,
                        r["effective_target_search_h_per_s_lower_95"], rel_tol=1e-12)
    core = json.loads((HERE / core_name).read_text())
    block = bytes.fromhex(core["block_hex"])
    assert len(block) == 189 and core["challenge_receipt"] == name
    assert block.hex() in [s["block_hex"] for s in r["shares"]]
    block_hash = sha2(block[:80])[::-1].hex()
    if "receiver" in core:
        assert core["sender"]["height"] == core["receiver"]["height"] == 1
        assert core["sender"]["bestblockhash"] == core["receiver"]["bestblockhash"] == block_hash
        assert core["receiver"]["exact_block_readback"] is True
        assert core["receiver"]["peer_synced_blocks"] >= 1
    else:
        assert core["height"] == 1 and core["tip"] == block_hash
        assert core["exact_readback"] is True
    print(name, "PASS", k, "shares", "block", block_hash)


audit("NATIVE-Z24-CORE-20S.json", "CORE-ACCEPTED.json")
audit("NATIVE-CURRENT-CONNECTED.json", "CONNECTED-CORE.json")
