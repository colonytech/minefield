#!/usr/bin/env python3
"""Recompute the public testnet4 candidate, parent, coinbase and target."""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
R = json.loads((HERE / "RESULT.json").read_text())


def double_sha(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def read_hex(path: str) -> bytes:
    return bytes.fromhex((HERE / path).read_text().strip())


def varint(data: bytes, offset: int) -> tuple[int, int]:
    prefix = data[offset]
    if prefix < 0xFD:
        return prefix, offset + 1
    width = {0xFD: 2, 0xFE: 4, 0xFF: 8}[prefix]
    end = offset + 1 + width
    assert end <= len(data)
    return int.from_bytes(data[offset + 1:end], "little"), end


def target_from_bits(bits: int) -> int:
    size = bits >> 24
    coefficient = bits & 0x007FFFFF
    assert not (bits & 0x00800000) and coefficient and 3 <= size <= 32
    return coefficient << (8 * (size - 3))


def check_coinbase(tx: bytes, height: int) -> tuple[str, int, str]:
    offset = 0
    assert struct.unpack_from("<I", tx, offset)[0] == 2
    offset += 4
    count, offset = varint(tx, offset)
    assert count == 1
    assert tx[offset:offset + 32] == bytes(32)
    offset += 32
    assert struct.unpack_from("<I", tx, offset)[0] == 0xFFFFFFFF
    offset += 4
    script_size, offset = varint(tx, offset)
    script = tx[offset:offset + script_size]
    assert 2 <= script_size <= 100 and len(script) == script_size
    assert script[0] == 3 and int.from_bytes(script[1:4], "little") == height
    offset += script_size
    assert struct.unpack_from("<I", tx, offset)[0] == 0xFFFFFFFF
    offset += 4
    count, offset = varint(tx, offset)
    assert count == 1
    value = struct.unpack_from("<Q", tx, offset)[0]
    offset += 8
    pubkey_size, offset = varint(tx, offset)
    pubkey = tx[offset:offset + pubkey_size]
    assert len(pubkey) == pubkey_size
    offset += pubkey_size
    assert struct.unpack_from("<I", tx, offset)[0] == 0
    offset += 4
    assert offset == len(tx)
    return double_sha(tx)[::-1].hex(), value, pubkey.hex()


def main() -> None:
    parent_record, candidate = R["parent"], R["candidate"]
    parent = read_hex(parent_record["path"])
    assert len(parent) == parent_record["bytes"] == 80
    parent_hash = double_sha(parent)[::-1].hex()
    assert parent_hash == parent_record["hash"] == candidate["previous_hash"]
    raw = read_hex(candidate["path"])
    assert len(raw) == candidate["bytes"] == 179
    assert hashlib.sha256((HERE / candidate["path"]).read_bytes()).hexdigest() == (
        R["source_provenance"]["private_receipts_sha256"]["RELAY-10.block.hex"]
    )
    header = raw[:80]
    digest = double_sha(header)
    block_hash = digest[::-1].hex()
    assert block_hash == candidate["block_hash"]
    assert header[4:36][::-1].hex() == parent_hash
    assert header[36:68][::-1].hex() == candidate["merkle_root"]
    assert struct.unpack_from("<I", header, 68)[0] == candidate["time"]
    bits = struct.unpack_from("<I", header, 72)[0]
    assert f"{bits:08x}" == candidate["bits"] == "1d00ffff"
    target = target_from_bits(bits)
    assert f"{target:064x}" == candidate["target"]
    assert int.from_bytes(digest, "little") <= target
    count, offset = varint(raw, 80)
    assert count == candidate["transaction_count"] == 1 and offset == 81
    txid, value, script = check_coinbase(raw[offset:], candidate["bip34_height"])
    assert txid == candidate["coinbase_txid"] == candidate["merkle_root"]
    assert value == candidate["payout_sats"] == 5_000_000_000
    assert script == candidate["payout_script_pubkey"]
    core = R["stock_core"]
    receipt_bytes = (HERE / core["receipt_path"]).read_bytes()
    assert hashlib.sha256(receipt_bytes).hexdigest() == (
        R["source_provenance"]["private_receipts_sha256"]["STOCK-HEADER-10.json"]
    )
    stock_receipt = json.loads(receipt_bytes)
    assert stock_receipt["stock_core"]["version"] == core["version"]
    assert stock_receipt["stock_core"]["binary_sha256"] == core["binary_sha256"]
    assert stock_receipt["stock_core"]["official_archive_sha256"] == core["official_archive_sha256"]
    assert stock_receipt["stock_core"]["network"] == R["network"]
    assert stock_receipt["submitheader"]["header_hex"] == header.hex()
    assert stock_receipt["submitheader"]["rpc_exit"] == core["submitheader_rpc_exit"]
    assert stock_receipt["submitheader"]["rpc_result"] == core["submitheader_rpc_result"]
    assert stock_receipt["readback"]["hash"] == core["getblockheader_hash"]
    assert stock_receipt["readback"]["height"] == core["getblockheader_height"]
    assert stock_receipt["readback"]["confirmations"] == core["getblockheader_confirmations"]
    assert stock_receipt["readback"]["previousblockhash"] == core["getblockheader_previous_hash"]
    assert stock_receipt["readback"]["bits"] == core["getblockheader_bits"]
    assert stock_receipt["readback"]["time"] == core["getblockheader_time"]
    assert stock_receipt["chainstate_at_readback"]["blocks"] == core["chainstate_blocks"]
    assert stock_receipt["chainstate_at_readback"]["headers"] == core["chainstate_headers"]
    assert stock_receipt["chainstate_at_readback"]["initialblockdownload"] == core["initialblockdownload"]
    assert stock_receipt["full_submitblock_attempted"] == core["full_submitblock_attempted"]
    assert core["submitheader_rpc_exit"] == 0 and core["submitheader_rpc_result"] is None
    assert core["getblockheader_hash"] == block_hash
    assert core["getblockheader_height"] == candidate["height"]
    assert core["getblockheader_previous_hash"] == parent_hash
    assert core["getblockheader_bits"] == candidate["bits"]
    assert core["getblockheader_time"] == candidate["time"]
    assert core["initialblockdownload"] is True
    assert core["full_submitblock_attempted"] is False
    assert core["getblockheader_confirmations"] == -1
    print("PASS: 179-byte block, parent, SHA256d target, BIP34 coinbase, payout and Merkle root")
    print("RECEIPT: stock Core header indexed in IBD; full-block acceptance unconfirmed")


if __name__ == "__main__":
    main()
