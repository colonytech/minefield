#!/usr/bin/env python3
"""Check saved circle029 blocks, carry roots, Q64 conservation, and replay equality."""
from __future__ import annotations

from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
CORE = Path(os.environ.get("MFCL_V3_CORE_SOURCE", "/tmp/mfcl-v3-carry-core28"))
sys.path.insert(0, str(CORE / "test/functional"))
from test_framework.messages import CBlock

Q = 1 << 64


def h(data: bytes) -> bytes:
    return sha256(data).digest()


def dh(data: bytes) -> bytes:
    return h(h(data))


def root(claims: dict[bytes, int]) -> bytes:
    level = [dh(b"\x00\x03" + bytes([len(script)]) + script
                + amount.to_bytes(16, "little"))
             for script, amount in sorted(claims.items())]
    if not level:
        return bytes(32)
    while len(level) > 1:
        if len(level) & 1:
            level.append(level[-1])
        level = [dh(b"\x01" + a + b) for a, b in zip(level[::2], level[1::2])]
    return level[0]


def claims_from_rows(rows: list[dict]) -> dict[bytes, int]:
    return {bytes.fromhex(row["script"]): int(row["subunits"]) for row in rows}


def ledger(raw: bytes) -> dict[bytes, int]:
    assert raw[:5] == b"MFVC\x01"
    count = int.from_bytes(raw[5:7], "little")
    offset = 7
    result = {}
    previous = b""
    for index in range(count):
        size = raw[offset]
        offset += 1
        script = raw[offset:offset + size]
        offset += size
        amount = int.from_bytes(raw[offset:offset + 16], "little")
        offset += 16
        assert amount > 0 and (index == 0 or previous < script)
        result[script] = amount
        previous = script
    assert offset == len(raw)
    return result


def block(height: int, receipt: dict) -> CBlock:
    raw = bytes.fromhex((HERE / "proof" / f"block{height}.hex").read_text().strip())
    digest = dh(raw[:80])[::-1].hex()
    assert digest == receipt["blocks"][str(height)]["hash"]
    value = CBlock()
    value.deserialize(BytesIO(raw))
    value.rehash()
    for tx in value.vtx: tx.rehash()
    assert value.hash == digest and value.serialize() == raw
    return value


def vault_script(root_hash: bytes, lock: bytes) -> bytes:
    witness = b"\xa8\x20" + lock + b"\x88\x75\x75\x75\x20" + root_hash + b"\x75\x51"
    assert len(witness) == 73
    return b"\x00\x20" + h(witness)


def main() -> None:
    a = json.loads((HERE / "proof/run-a.json").read_text())
    b = json.loads((HERE / "proof/run-b.json").read_text())
    old = json.loads((HERE / "proof/two-origin-control.json").read_text())
    assert a == b and a["status"] == "PASS_MF01_THREE_ORIGIN_FRACTIONAL_CONTINUATION"
    assert a["processes_stopped"] and a["source_sha256"] == h((HERE / "run.py").read_bytes()).hex()
    assert old["status"] == "PASS_MF01_MATURED_CROSS_EPOCH_REDEMPTION"
    assert old["redemption"]["txid"] == "78251e4e280b4ba289a432276e95dfab357f99a43ac3fcc140bcfba5b9b70d6c"

    blocks = {height: block(height, a) for height in (6, 7, 8, 9, 108, 109)}
    preimage = h(b"MF01/VaultRedemptionSecret/v1\x00")
    lock = h(preimage)
    for height in (6, 7, 8, 9):
        claims = claims_from_rows(a["cases"][f"epoch{height}"]["carry"])
        sats = a["cases"][f"epoch{height}"]["vault_sats"]
        index = a["cases"][f"epoch{height}"]["vault_index"]
        assert sum(claims.values()) == sats * Q
        assert root(claims).hex() == a["cases"][f"epoch{height}"]["carry_root"]
        assert blocks[height].vtx[0].vout[index].nValue == sats
        assert bytes(blocks[height].vtx[0].vout[index].scriptPubKey) == vault_script(root(claims), lock)

    first = blocks[108].vtx[1]
    first.rehash()
    assert first.hash == a["redemption"]["txid"]
    for input_index, height in enumerate((6, 7, 8)):
        row = a["redemption"]["inputs"][input_index]
        assert row["origin_height"] == height and row["maturity_depth_at_spend"] == 108 - height
        assert f"{first.vin[input_index].prevout.hash:064x}" == blocks[height].vtx[0].hash
        assert first.vin[input_index].prevout.n == row["vout"]
        stack = first.wit.vtxinwit[input_index].scriptWitness.stack
        assert stack[0] + stack[1] == blocks[height].vtx[0].serialize_without_witness()
        assert ledger(stack[2]) == claims_from_rows(a["cases"][f"epoch{height}"]["carry"])
    first_residual = claims_from_rows(a["aggregate"]["residual"])
    first_root = root(first_residual)
    assert sum(first_residual.values()) == Q
    assert first_root.hex() == a["redemption"]["residual_root"]
    assert first.vout[0].nValue == 5996 and first.vout[1].nValue == 1
    assert bytes(first.vout[1].scriptPubKey) == vault_script(first_root, lock)
    assert 1999 * 3 * Q == (5996 + 1) * Q

    second = blocks[109].vtx[1]
    second.rehash()
    assert second.hash == a["continuation"]["txid"]
    assert f"{second.vin[0].prevout.hash:064x}" == first.hash
    assert second.vin[0].prevout.n == 1
    assert f"{second.vin[1].prevout.hash:064x}" == blocks[9].vtx[0].hash
    assert second.vin[1].prevout.n == a["cases"]["epoch9"]["vault_index"]
    first_stack = second.wit.vtxinwit[0].scriptWitness.stack
    assert first_stack[0] == first_stack[1] == b""
    assert ledger(first_stack[2]) == first_residual
    assert ledger(second.wit.vtxinwit[1].scriptWitness.stack[2]) == claims_from_rows(
        a["cases"]["epoch9"]["carry"])
    total = dict(first_residual)
    for script, amount in claims_from_rows(a["cases"]["epoch9"]["carry"]).items():
        total[script] = total.get(script, 0) + amount
    pay_script = bytes.fromhex(a["claim_script"])
    assert total[pay_script] // Q == 2000
    total[pay_script] -= 2000 * Q
    total = {script: amount for script, amount in total.items() if amount}
    assert sum(total.values()) == Q
    assert root(total).hex() == a["continuation"]["residual_root"]
    assert second.vout[0].nValue == 2000 and second.vout[1].nValue == 1
    assert bytes(second.vout[1].scriptPubKey) == vault_script(root(total), lock)
    assert int(a["continuation"]["input_subunits"]) == int(a["continuation"]["output_subunits"]) == 2001 * Q

    cases = {"destination_substitution": "bad-mf01-vault-payout",
             "ledger_bitflip": "bad-mf01-vault-root",
             "origin_bitflip": "bad-mf01-vault-origin",
             "residual_root_substitution": "bad-mf01-vault-residual",
             "residual_diversion": "bad-mf01-vault-shape"}
    for name, reason in cases.items():
        row = a["cases"][name]
        assert row["patched_reject"] == reason and row["stock_accepted"]
        if (HERE / "proof" / f"{name}.hex").exists():
            raw = bytes.fromhex((HERE / "proof" / f"{name}.hex").read_text().strip())
            assert dh(raw[:80])[::-1].hex() == row["hash"]
    print(json.dumps({"status": "PASS_SAVED_CIRCLE029", "first_txid": first.hash,
                      "continuation_txid": second.hash, "complete_replay_equal": True}))


if __name__ == "__main__":
    main()
