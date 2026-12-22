#!/usr/bin/env python3
"""Check the public block bytes and exact SHA256d search vectors."""
from __future__ import annotations
import hashlib
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIX = HERE / "fixtures"
R = json.loads((HERE / "RESULT.json").read_text())
BASE = bytes.fromhex((FIX / "base-header.hex").read_text().strip())
HITS = json.loads((FIX / "hits-65536.json").read_text())


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def compact_target(bits: int) -> int:
    exponent, mantissa = bits >> 24, bits & 0x007fffff
    assert not (bits & 0x00800000) and 3 <= exponent <= 32
    return mantissa << (8 * (exponent - 3))


def vi(data: bytes, pos: int) -> tuple[int, int]:
    n = data[pos]
    if n < 253:
        return n, pos + 1
    if n == 253:
        return int.from_bytes(data[pos + 1:pos + 3], "little"), pos + 3
    if n == 254:
        return int.from_bytes(data[pos + 1:pos + 5], "little"), pos + 5
    return int.from_bytes(data[pos + 1:pos + 9], "little"), pos + 9


def coinbase_txid(tx: bytes) -> str:
    pos = 4
    has_witness = tx[pos:pos + 2] == b"\x00\x01"
    if has_witness:
        pos += 2
    count, pos = vi(tx, pos)
    assert count == 1
    vin_start = pos
    for _ in range(count):
        pos += 36
        n, pos = vi(tx, pos)
        pos += n + 4
    vins = tx[vin_start:pos]
    output_count, pos = vi(tx, pos)
    output_start = pos
    for _ in range(output_count):
        pos += 8
        n, pos = vi(tx, pos)
        pos += n
    outputs = tx[output_start:pos]
    if has_witness:
        for _ in range(count):
            items, pos = vi(tx, pos)
            for _ in range(items):
                n, pos = vi(tx, pos)
                pos += n
    assert pos + 4 == len(tx)
    base = (tx[:4] + bytes([count]) + vins +
            bytes([output_count]) + outputs + tx[pos:pos + 4])
    return sha256d(base)[::-1].hex()


def check_block(record: dict) -> None:
    raw = bytes.fromhex((HERE / record["path"]).read_text().strip())
    assert len(raw) == record["bytes"] == 240
    assert hashlib.sha256(raw).hexdigest() == record["sha256"]
    header = raw[:80]
    assert header.hex() == record["header_hex"]
    block_hash = sha256d(header)[::-1].hex()
    assert block_hash == record["block_hash"] == record["stock_core_tip"]
    assert header[4:36][::-1].hex() == record["previous_hash"]
    assert header[36:68][::-1].hex() == record["merkle_root"]
    bits = struct.unpack("<I", header[72:76])[0]
    assert f"{bits:08x}" == record["bits"]
    assert int.from_bytes(sha256d(header), "little") <= compact_target(bits)
    assert struct.unpack("<I", header[76:80])[0] == record["nonce"]
    assert raw[80] == 1
    assert coinbase_txid(raw[81:]) == record["merkle_root"]
    assert record["submitblock_result"] is None and record["stock_core_height"] == 1


def header_for(nonce: int) -> bytes:
    return BASE[:76] + struct.pack("<I", nonce)


def main() -> None:
    assert len(BASE) == 80
    for block in R["blocks"]:
        check_block(block)
    assert hashlib.sha256((FIX / "hits-65536.json").read_bytes()).hexdigest() == R["exact_65536"]["recorded_hits_sha256"]
    observed = []
    for group in range(4096):
        variants = [(sha256d(header_for(2 + 16 * group + i))[::-1].hex(),
                     2 + 16 * group + i) for i in range(16)]
        digest, nonce = min(variants)
        if digest.startswith("00"):
            observed.append({"group": group, "nonce": nonce, "hash": digest})
    assert observed == HITS
    assert len(observed) == R["exact_65536"]["recorded_group_minima_matching_prefix_target"] == 270
    assert HITS[0]["nonce"] == R["blocks"][0]["nonce"]
    for probe in R["nested_no_tape"]["probes"]:
        count = 16 ** probe["depth"]
        hits = []
        for nonce in range(16, 16 + count):
            digest = sha256d(header_for(nonce))
            if int.from_bytes(digest, "little") <= compact_target(0x207fffff):
                hits.append((nonce, digest[::-1].hex()))
        assert count == probe["exact_distinct_80b_headers"]
        assert len(hits) == probe["target_hits"]
        assert hits[0] == (probe["winner_nonce"], probe["winner_hash"])
        assert probe["round_restore_errors"] == probe["scratch_restore_errors"] == 0
    assert R["blocks"][1]["nonce"] == R["nested_no_tape"]["probes"][2]["winner_nonce"]
    print("PASS: two complete blocks, coinbase/Merkle/PoW, 65,536 exact headers and D1–D3 all-leaf parity")


if __name__ == "__main__":
    main()
