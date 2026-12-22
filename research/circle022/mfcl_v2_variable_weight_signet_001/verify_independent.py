#!/usr/bin/env python3
"""Independent SHA, achieved-weight, and payout readback for the MFCL v2 signet lab."""
import hashlib
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
Q = 1 << 64


def dsha(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def compact_target(bits):
    exponent = bits >> 24
    mantissa = bits & 0x007fffff
    assert 3 <= exponent <= 32 and not (bits & 0x00800000)
    return mantissa << (8 * (exponent - 3))


def read_compact(raw, pos):
    first = raw[pos]
    pos += 1
    if first < 253:
        return first, pos
    width = {253: 2, 254: 4, 255: 8}[first]
    value = int.from_bytes(raw[pos:pos + width], "little")
    return value, pos + width


def coinbase_outputs(block_hex):
    raw = bytes.fromhex(block_hex)
    assert len(raw) >= 81
    tx_count, pos = read_compact(raw, 80)
    assert tx_count == 1, tx_count
    pos += 4  # transaction version
    witness = raw[pos:pos + 2] == b"\x00\x01"
    if witness:
        pos += 2
    vin_count, pos = read_compact(raw, pos)
    assert vin_count == 1
    for _ in range(vin_count):
        pos += 36  # outpoint
        length, pos = read_compact(raw, pos)
        pos += length + 4  # scriptSig and sequence
    vout_count, pos = read_compact(raw, pos)
    outputs = []
    for _ in range(vout_count):
        amount = int.from_bytes(raw[pos:pos + 8], "little")
        pos += 8
        length, pos = read_compact(raw, pos)
        outputs.append((amount, raw[pos:pos + length].hex()))
        pos += length
    if witness:
        for _ in range(vin_count):
            count, pos = read_compact(raw, pos)
            for _ in range(count):
                length, pos = read_compact(raw, pos)
                pos += length
    pos += 4  # locktime
    assert pos == len(raw), (pos, len(raw))
    return raw[:80], outputs


def block_hash(block_hex):
    header = bytes.fromhex(block_hex)[:80]
    return dsha(header)[::-1].hex()


def main():
    receipt = json.loads((HERE / "RESULT.json").read_text())
    job = receipt["job"]
    settlement = receipt["settlement"]
    assert receipt["schema"] == "minefield.mfcl-v2-variable-achieved-signet-lab.v1"
    assert receipt["lab_chainparam"] == (
        "signet powLimit relaxed to 0x7fff... in patched node only; genesis/nBits unchanged"
    )
    bits = int(job["bits"], 16)
    net_target = compact_target(bits)
    powlimit = int(job["powlimit_hex"], 16)
    share_target = min(net_target << 12, powlimit)
    assert net_target == int(job["network_target"])
    assert share_target == int(job["share_target"])
    assert net_target < share_target < powlimit

    verified_shares = []
    by_owner = {}
    lane_mask = 0x0001e000
    source_prefix = None
    for item, share_key in zip(job["shares"], job["share_keys"]):
        header = bytes.fromhex(item["header"])
        assert len(header) == 80
        lane = (int.from_bytes(header[:4], "little") & lane_mask) >> 13
        nonce = int.from_bytes(header[76:80], "little")
        assert lane == item["lane"] and nonce == item["nonce"]
        assert share_key == (lane << 32) | nonce
        assert int.from_bytes(header[72:76], "little") == bits
        digest = dsha(header)
        achieved = int.from_bytes(digest, "little")
        assert digest[::-1].hex() == item["bitcoin_sha256d"]
        assert achieved <= share_target
        weight = (1 << 256) // (max(achieved, net_target) + 1)
        assert weight == item["weight"]
        prefix = bytearray(header[:76])
        version = int.from_bytes(prefix[:4], "little") & ~lane_mask
        prefix[:4] = version.to_bytes(4, "little")
        if source_prefix is None:
            source_prefix = bytes(prefix)
        assert bytes(prefix) == source_prefix
        verified_shares.append({"lane": lane, "nonce": nonce, "weight": weight})
    source = hashlib.sha256(
        b"MineField/Source/v3\x00" + bytes.fromhex(job["genesis"]) + source_prefix
    ).digest().hex()
    assert source == job["source"]

    h5 = (HERE / "block5.hex").read_text().strip()
    h6 = (HERE / "block6.hex").read_text().strip()
    mutation = (HERE / "payout-mutation6.hex").read_text().strip()
    cases = {(case["height"], case.get("case", "parent")): case for case in receipt["blocks"]}
    for key, raw in [
        ((5, "parent"), h5),
        ((6, "variable-achieved-weight-payout"), h6),
        ((6, "one-satoshi-payout-mutation"), mutation),
    ]:
        case = cases[key]
        assert block_hash(raw) == case["hash"]
        header, outputs = coinbase_outputs(raw)
        assert int.from_bytes(dsha(header), "little") <= compact_target(
            int.from_bytes(header[72:76], "little")
        )
        assert sum(amount for amount, _ in outputs) == settlement["budget"] if key[0] == 6 else True
    assert block_hash(h5) == job["selected_block_hash"]
    h5_header = bytes.fromhex(h5)[:80]
    for raw in (h6, mutation):
        header = bytes.fromhex(raw)[:80]
        assert header[4:36][::-1].hex() == block_hash(h5)
    winner_work = (1 << 256) // (net_target + 1)
    assert winner_work == settlement["winner_weight"]
    assert sum(item["weight"] for item in job["shares"]) == sum(
        entry["weight"] for entry in settlement["share_entries"]
    )
    by_lane = {entry["lane"]: entry for entry in settlement["share_entries"]}
    assert set(by_lane) == {0, 1} and by_lane[0]["weight"] != by_lane[1]["weight"]
    winner_lane = (int.from_bytes(h5_header[:4], "little") & lane_mask) >> 13
    assert settlement["winner_owner"] == by_lane[winner_lane]["owner_script"]
    expected_state = {entry["owner_script"]: entry["weight"] for entry in by_lane.values()}
    expected_state[settlement["winner_owner"]] += winner_work
    assert expected_state == settlement["state_weights"]

    h6_outputs = {script: amount for amount, script in coinbase_outputs(h6)[1] if amount}
    mutated_outputs = {script: amount for amount, script in coinbase_outputs(mutation)[1] if amount}
    for entry in settlement["direct"]:
        assert h6_outputs[entry["script"]] == entry["sats"]
    assert h6_outputs[settlement["vault_script"]] == settlement["vault_sats"] == 1
    assert sum(h6_outputs.values()) == settlement["budget"] == 5000000000
    assert sum(mutated_outputs.values()) == settlement["budget"]
    changed = {script: mutated_outputs[script] - h6_outputs[script] for script in h6_outputs}
    assert sorted(x for x in changed.values() if x) == [-1, 1]
    assert settlement["subunit_conserved"] and settlement["satoshi_conserved"]
    carry = sum(int(item["subunits"]) for item in settlement["carry"])
    direct = sum(item["sats"] for item in settlement["direct"])
    assert carry + direct * Q == settlement["budget"] * Q
    assert settlement["vault_sats"] + direct == settlement["budget"]
    assert cases[(6, "one-satoshi-payout-mutation")]["patched"] == "bad-mf-payout-amount"
    assert cases[(6, "one-satoshi-payout-mutation")]["stock"] is None
    assert cases[(6, "variable-achieved-weight-payout")]["patched"] is None
    assert cases[(6, "variable-achieved-weight-payout")]["stock"] is None
    print(json.dumps({
        "shares": verified_shares,
        "owner_weights": sorted(int(v) for v in settlement["state_weights"].values()),
        "winner_weight": winner_work,
        "h5": block_hash(h5), "h6": block_hash(h6),
        "mutant": block_hash(mutation),
        "payout_sats": h6_outputs,
        "carry_subunits": carry,
        "sha_weight_payout_exact": True,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
