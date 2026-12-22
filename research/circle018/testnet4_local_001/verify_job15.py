#!/usr/bin/env python3
"""Offline checks for the exact testnet4 JOB-15 block and the share receipt."""
import hashlib
import json
from pathlib import Path

here = Path(__file__).resolve().parent
receipt = json.loads((here / "JOB-15.receipt.json").read_text())
file_bytes = (here / receipt["block_hex_file"]).read_bytes()
assert hashlib.sha256(file_bytes).hexdigest() == receipt["block_hex_file_sha256"]
block = bytes.fromhex(file_bytes.decode("ascii").strip())
assert len(block) == receipt["block_bytes"] == 179
header = block[:80]
sha256d = lambda b: hashlib.sha256(hashlib.sha256(b).digest()).digest()
hash_hex = sha256d(header)[::-1].hex()
parent_hex = header[4:36][::-1].hex()
merkle_hex = header[36:68][::-1].hex()
assert hash_hex == receipt["candidate_hash"]
assert parent_hex == receipt["parent_hash"]
bits = int.from_bytes(header[72:76], "little")
exponent, mantissa = bits >> 24, bits & 0x007fffff
assert mantissa > 0 and bits & 0x00800000 == 0
target = mantissa << (8 * (exponent - 3)) if exponent > 3 else mantissa >> (8 * (3 - exponent))
pow_limit = int("00000000" + "ff" * 28, 16)
assert 0 < target <= pow_limit
assert int(hash_hex, 16) <= target

def read_varint(data, at):
    prefix = data[at]
    if prefix < 0xfd:
        return prefix, at + 1
    sizes = {0xfd: 2, 0xfe: 4, 0xff: 8}
    size = sizes[prefix]
    return int.from_bytes(data[at + 1:at + 1 + size], "little"), at + 1 + size

count, at = read_varint(block, 80)
assert count == 1
tx_start = at
assert int.from_bytes(block[at:at + 4], "little") == 2
at += 4
vin_count, at = read_varint(block, at)
assert vin_count == 1
prev_txid = block[at:at + 32]
at += 32
prev_vout = int.from_bytes(block[at:at + 4], "little")
at += 4
script_size, at = read_varint(block, at)
script_sig = block[at:at + script_size]
at += script_size
at += 4  # sequence
assert prev_txid == bytes(32) and prev_vout == 0xffffffff
height_size = script_sig[0]
assert int.from_bytes(script_sig[1:1 + height_size], "little") == receipt["height"]
vout_count, at = read_varint(block, at)
assert vout_count == 1
output_sat = int.from_bytes(block[at:at + 8], "little")
at += 8
output_script_size, at = read_varint(block, at)
at += output_script_size
assert output_sat == 5_000_000_000
assert block[at:at + 4] == bytes(4)
at += 4
assert at == len(block)
txid_hex = sha256d(block[tx_start:at])[::-1].hex()
assert merkle_hex == txid_hex

core = receipt["stock_core"]
assert core["direct_worker"]["status"] == "active_parent_mismatch_skip_submit"
assert core["direct_worker"]["submitblock_called"] is False
assert core["side_branch_submitblock"]["returncode"] == 0
assert core["side_branch_submitblock"]["stdout_literal"] == "inconclusive\n"
assert core["local_branch_selection"]["returncode"] == 0
assert core["local_branch_selection"]["stdout_literal"] == ""
assert core["local_branch_selection"]["active_hash_after"] == hash_hex
assert core["local_branch_selection"]["block_nTx_after"] == count
assert core["active_snapshot_validated_at_side_submit"] is False
assert core["historical_validated_height_at_side_submit"] < core["assumeutxo_base_height"]
print("PASS: 179-byte block, header hash, parent, PoW, coinbase height, transaction, merkle root, and receipt consistency")
print("hash:", hash_hex)
print("txid:", txid_hex)
print("scope: offline checks do not authenticate RPC observations or establish public propagation")
