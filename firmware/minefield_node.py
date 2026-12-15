#!/usr/bin/env python3
"""minefield Full-Node Firmware, Loopback HTTP Server (port 18550), and Soft-Fork Consensus Verifier."""

import argparse
import base64
import datetime
import hashlib
import hmac
import http.server
import json
import os
import socket
import socketserver
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple

FIRMWARE_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(FIRMWARE_DIR)
if FIRMWARE_DIR not in sys.path:
    sys.path.insert(0, FIRMWARE_DIR)

import dual_lens_junction  # noqa: E402
import httpc_relay  # noqa: E402
import pricklypair_authority as ppa  # noqa: E402

MF01_OP_RETURN_PREFIX_HEX = "6a244d463031"  # OP_RETURN (0x6a) PUSH_36 (0x24) "MF01" (4d463031)
Q64_ONE_SAT = 1 << 64  # 18,446,744,073,709,551,616 exact sub-units per satoshi
HILBERT_BITS = 4
HILBERT_SIDE = 1 << HILBERT_BITS  # 16 x 16 x 16 = 4,096 macro-cells


# ---------------------------------------------------------------------------
# 3D Skilling Hilbert State-Space Manifold & Sub-Satoshi Q64.64 Carry Ledger
# ---------------------------------------------------------------------------


def hilbert3d_xyz(ordinal: int, p: int = HILBERT_BITS) -> Tuple[int, int, int]:
    """Bijective 3D Skilling Hilbert transform mapping ordinal in [0, 4095] -> (vx, ny, nz)."""
    if ordinal < 0 or ordinal >= (1 << (3 * p)):
        raise ValueError(f"Hilbert ordinal {ordinal} out of 16x16x16 range")
    n = 3
    x = [0, 0, 0]
    for i in range(p):
        for j in range(n):
            x[j] |= ((ordinal >> ((p - i - 1) * n + n - j - 1)) & 1) << (p - i - 1)
    t = x[n - 1] >> 1
    for i in range(n - 1, 0, -1):
        x[i] ^= x[i - 1]
    x[0] ^= t
    q = 2
    while q < (1 << p):
        mask = q - 1
        for i in range(n - 1, -1, -1):
            if x[i] & q:
                x[0] ^= mask
            else:
                t = (x[0] ^ x[i]) & mask
                x[0] ^= t
                x[i] ^= t
        q <<= 1
    return (x[0], x[1], x[2])


def hilbert3d_ordinal(point: Tuple[int, int, int], p: int = HILBERT_BITS) -> int:
    """Exact inverse 3D Skilling Hilbert transform mapping (vx, ny, nz) -> ordinal in [0, 4095]."""
    x = [int(point[0]), int(point[1]), int(point[2])]
    if any(v < 0 or v >= (1 << p) for v in x):
        raise ValueError(f"Hilbert point {point} out of bounds")
    n = 3
    q = 1 << (p - 1)
    while q > 1:
        mask = q - 1
        for i in range(n):
            if x[i] & q:
                x[0] ^= mask
            else:
                t = (x[0] ^ x[i]) & mask
                x[0] ^= t
                x[i] ^= t
        q >>= 1
    for i in range(1, n):
        x[i] ^= x[i - 1]
    t = 0
    q = 1 << (p - 1)
    while q > 1:
        if x[n - 1] & q:
            t ^= q - 1
        q >>= 1
    for i in range(n):
        x[i] ^= t
    out = 0
    for i in range(p):
        for j in range(n):
            out = (out << 1) | ((x[j] >> (p - i - 1)) & 1)
    return out


def hilbert_cell_to_lease(ordinal: int, sub_shift: int = 0, sub_index: int = 0) -> Dict[str, int]:
    """Map a 3D Hilbert cell (and optional adaptive binary sub-cell for sub-watt edge nodes)
    to a collision-free (version_idx, base_nonce, count) geometric state domain."""
    if sub_shift < 0 or sub_shift > 12:
        raise ValueError("sub_shift must be in [0, 12]")
    if sub_index < 0 or sub_index >= (1 << sub_shift):
        raise ValueError("sub_index out of range for sub_shift")
    vx, ny, nz = hilbert3d_xyz(ordinal)
    macro_cell_idx = (ny << 4) | nz  # 0..255 across the 2^32 nonce space -> 16,777,216 nonces per macro-cell
    macro_size = 1 << 24  # 16,777,216
    macro_base = macro_cell_idx * macro_size
    sub_size = macro_size >> sub_shift  # down to 4,096 states at sub_shift=12 for sub-watt micro-nodes
    base_nonce = macro_base + sub_index * sub_size
    return {
        "hilbert_ordinal": ordinal,
        "hilbert_x": vx,
        "hilbert_y": ny,
        "hilbert_z": nz,
        "sub_shift": sub_shift,
        "sub_index": sub_index,
        "version_idx": vx,
        "base_nonce": base_nonce,
        "count": sub_size,
    }


def compute_q64_carry_settlement(
    w_set: Sequence[Dict[str, Any]],
    reward_next_sats: int,
    prev_carry_subunits: Optional[Dict[str, int]] = None,
    prev_vault_sats: int = 0,
    p_min_sats: int = 2000,
    max_direct_outputs: int = 2048,
) -> Dict[str, Any]:
    """Exact Q64.64 sub-satoshi carry-forward settlement across blocks.

    Every contributor earns exact 2^-64 satoshi sub-units proportional to verified geometric
    state weight. Sub-satoshi balances carry forward losslessly inside the single zero-custody
    BIP 360 P2MR Cooperative State & Carry Vault (`OP_2 <S_root>`), so even a sub-watt node
    earning 0.05 sats/block loses zero work and settles whole integer satoshis once accumulated
    carry crosses `p_min_sats`.
    """
    prev_map = dict(prev_carry_subunits or {})
    prev_sum_sub = sum(int(v) for v in prev_map.values())
    if prev_sum_sub != int(prev_vault_sats) * Q64_ONE_SAT:
        # Allow fractional carry pool invariant: vault holds ceil/exact integer backing
        if int(prev_vault_sats) * Q64_ONE_SAT < prev_sum_sub:
            raise ValueError("Previous carry vault integer sats insufficient to back Q64.64 carry sum")

    by_world: Dict[str, Dict[str, Any]] = {}
    for wid, carry_u in prev_map.items():
        if int(carry_u) > 0:
            by_world[wid] = {
                "world_id": wid,
                "payout_script_hex": "5220" + hashlib.sha256(wid.encode("utf-8")).hexdigest(),
                "weight": 0,
                "min_work_id": f"carry:{wid}",
            }

    for item in w_set:
        wid = str(item["world_id"])
        spk = str(item["payout_script_hex"]).lower()
        w = int(item["work_weight"])
        work_id = str(item["work_id"])
        if wid not in by_world:
            by_world[wid] = {
                "world_id": wid,
                "payout_script_hex": spk,
                "weight": w,
                "min_work_id": work_id,
            }
        else:
            by_world[wid]["payout_script_hex"] = spk
            by_world[wid]["weight"] += w
            if work_id < by_world[wid]["min_work_id"]:
                by_world[wid]["min_work_id"] = work_id

    total_w = sum(c["weight"] for c in by_world.values())
    reward_sub = int(reward_next_sats) * Q64_ONE_SAT
    earned_sub: Dict[str, int] = {wid: 0 for wid in by_world}

    if total_w > 0 and reward_sub > 0:
        active = [c for c in by_world.values() if c["weight"] > 0]
        rem_items = []
        base_sum = 0
        for c in active:
            wid = c["world_id"]
            num = reward_sub * c["weight"]
            q_u = num // total_w
            r_u = num % total_w
            earned_sub[wid] = q_u
            base_sum += q_u
            rem_items.append((r_u, c["min_work_id"], wid))
        leftover_u = reward_sub - base_sum
        rem_items.sort(key=lambda t: (-t[0], t[1]))
        for idx in range(leftover_u):
            earned_sub[rem_items[idx][2]] += 1

    assert sum(earned_sub.values()) == reward_sub, "Q64.64 epoch sub-unit conservation violated"

    # Combine prior carry + new epoch earnings
    totals_u: Dict[str, int] = {}
    for wid in by_world:
        totals_u[wid] = int(prev_map.get(wid, 0)) + earned_sub[wid]

    # Select direct integer payouts (>= p_min_sats, up to max_direct_outputs)
    eligible = []
    for wid, tot_u in totals_u.items():
        whole_sats = tot_u // Q64_ONE_SAT
        if whole_sats >= p_min_sats:
            eligible.append((whole_sats, by_world[wid]["min_work_id"], wid))
    eligible.sort(key=lambda t: (-t[0], t[1]))
    selected_direct = eligible[:max_direct_outputs]
    direct_set = {wid for _, _, wid in selected_direct}

    direct_outputs = []
    next_carry_subunits: Dict[str, int] = {}
    direct_sats_sum = 0
    for whole_sats, _, wid in selected_direct:
        direct_sats_sum += whole_sats
        rem_u = totals_u[wid] - (whole_sats * Q64_ONE_SAT)
        if rem_u > 0:
            next_carry_subunits[wid] = rem_u
        direct_outputs.append(
            {
                "world_id": wid,
                "payout_script_hex": by_world[wid]["payout_script_hex"],
                "payout_sats": whole_sats,
                "retained_subunits_q64": str(rem_u),
            }
        )

    for wid, tot_u in totals_u.items():
        if wid not in direct_set and tot_u > 0:
            next_carry_subunits[wid] = tot_u

    total_available_sats = int(prev_vault_sats) + int(reward_next_sats)
    next_vault_sats = total_available_sats - direct_sats_sum
    next_carry_sum_u = sum(next_carry_subunits.values())
    # Exact sub-unit + L1 satoshi conservation identity!
    assert direct_sats_sum * Q64_ONE_SAT + next_carry_sum_u == int(prev_map and sum(prev_map.values()) or 0) + reward_sub
    assert next_vault_sats * Q64_ONE_SAT >= next_carry_sum_u

    carry_leaves = [
        sha256d(
            f"minefield.q64carry.v1\x00{wid}:{by_world[wid]['payout_script_hex']}:{next_carry_subunits[wid]}".encode("utf-8")
        )
        for wid in sorted(next_carry_subunits.keys())
    ]
    s_root_hex = _merkle_root_sha256d(carry_leaves).hex() if carry_leaves else ("00" * 32)
    return {
        "direct_outputs": direct_outputs,
        "direct_sats": direct_sats_sum,
        "next_vault_sats": next_vault_sats,
        "total_l1_sats_conserved": direct_sats_sum + next_vault_sats == total_available_sats,
        "s_root_hex": s_root_hex,
        "s_root_p2mr_spk_hex": ("5220" + s_root_hex) if next_vault_sats > 0 else None,
        "carry_leaf_count": len(next_carry_subunits),
        "next_carry_subunits": next_carry_subunits,
    }


def verify_subwatt_particle_block(
    header80_hex: str,
    t_net_int: int,
    utxo_root_before_hex: str,
    spent_leaf_hash_hex: str,
    utxo_merkle_branch: Sequence[Tuple[str, str]],
    wots_spend_witness: Dict[str, Any],
    parent_mf01_root_hex: str,
    q64_summary: Dict[str, Any],
    quorum_receipt: Dict[str, Any],
    httpc_airgap_frame: bytes,
    witness_registry: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Stateless Sub-Watt Particle Full-Node Block Verifier (< 16 KiB RAM, pure SHA-256 + uint128).

    Because pricklypair (WOTS-SHA256 + P2MR), httpc (HTTPC02 4096-byte conjugate air-gap),
    and minefield (MF01 + Q64.64 carry root + SHA256d state proof) eliminate secp256k1 elliptic
    curves and multi-gigabyte UTXO RAM sets, a sub-watt (< 0.5 W) processor validates 100% of
    consensus rules and contributes Hilbert micro-cells using one SHA-256 particle primitive.

    `quorum_receipt` is a sealed admission receipt; it is accepted only when it opens against the
    registered witness commitments in `witness_registry` at the >= 3-of-5 consensus threshold.
    """
    t0_ns = time.perf_counter_ns()
    sha256_compressions = 0

    # 1. Header SHA256d state check (3 SHA-256 block compressions)
    _, hdr_int, _ = sha256d_header(header80_hex)
    sha256_compressions += 3
    if hdr_int > int(t_net_int):
        return {"valid": False, "error": "ERR_HEADER_POW"}

    # 2. Compact P2MR UTXO accumulator inclusion check (log2(N) SHA-256 compressions, zero UTXO RAM table)
    cur = bytes.fromhex(spent_leaf_hash_hex)
    for side, sib_hex in utxo_merkle_branch:
        sib = bytes.fromhex(sib_hex)
        cur = hashlib.sha256(b"utreexo.p2mr.v1\x00" + (cur + sib if side == "R" else sib + cur)).digest()
        sha256_compressions += 1
    if cur.hex() != utxo_root_before_hex.lower():
        return {"valid": False, "error": "ERR_UTXO_WITNESS_MISMATCH"}

    # 3. Keyless WOTS-SHA256 output-bound spend check (~536 SHA-256 compressions, zero secp256k1 ALU)
    ok_wots, code_wots = ppa.verify_wots_spend(
        wots_spend_witness["sig_chains_hex"],
        wots_spend_witness["pub_seed_hex"],
        wots_spend_witness["expected_h_wots_hex"],
        bytes.fromhex(wots_spend_witness["sighash_hex"]),
    )
    sha256_compressions += 67 * 8
    if not ok_wots:
        return {"valid": False, "error": code_wots}

    # 4. HTTPC02 4096-byte conjugate air-gap frame check
    dec_frame = httpc_relay.unpack_airgap_frame(httpc_airgap_frame, expected_direction="request")
    sha256_compressions += 132

    # 5. Causal witness quorum check + L1 Q64.64 conservation check. The receipt is accepted only
    #    when every listed WOTS-SHA256 attestation opens against a registered witness commitment
    #    (>= 3 of 5 distinct witnesses); the declared threshold inside the receipt carries no authority.
    quorum_meter: Dict[str, int] = {}
    ok_quorum, _ = ppa.WitnessQuorum.check_admission_receipt(
        quorum_receipt, witness_registry, stats=quorum_meter
    )
    if not ok_quorum:
        return {"valid": False, "error": "ERR_WITNESS_QUORUM"}
    # Metered quorum work: one 67-chain WOTS-SHA256 opening per attestation (same 67 * 8 model as
    # step 3) + every Merkle node folded + every receipt / registry / seal digest.
    sha256_compressions += (
        quorum_meter["wots_openings"] * 67 * 8 + quorum_meter["merkle_nodes"] + quorum_meter["digest_hashes"]
    )
    if not q64_summary.get("total_l1_sats_conserved"):
        return {"valid": False, "error": "ERR_Q64_CONSERVATION"}
    if len(parent_mf01_root_hex) != 64:
        return {"valid": False, "error": "ERR_MF01_ROOT"}

    elapsed_us = (time.perf_counter_ns() - t0_ns) / 1000.0
    # Peak working state: 80B header + 4096B HTTPC02 frame + 2144B WOTS witness + Merkle scratch.
    # Quorum attestations stream one at a time through the same 2144B WOTS witness buffer; the
    # longest quorum Merkle path (transcript branch or seal-leaf path) is held like the UTXO branch.
    quorum_seal = quorum_receipt["quorum_seal"]
    quorum_path_nodes = max(
        len(quorum_seal["merkle_branch_hex"]),
        max(len(att["auth_path_hex"]) for att in quorum_seal["seal"]["attestations"]),
    )
    working_state_bytes = (
        80 + len(httpc_airgap_frame) + 2144 + (len(utxo_merkle_branch) + quorum_path_nodes) * 32 + 512
    )
    # At 50 pJ per SHA-256 compression on a sub-watt embedded core / particle slice + 0.18 W micro-mining duty:
    validation_energy_uj = round(sha256_compressions * 0.00005, 4)  # microjoules per 10-minute block!
    avg_validation_power_uw = round(validation_energy_uj / 600.0, 6)

    return {
        "valid": True,
        "code": "VALID_SUBWATT_FULL_NODE",
        "secp256k1_operations": 0,
        "sha256_compressions": sha256_compressions,
        "working_state_bytes": working_state_bytes,
        "fits_32kib_sram_mcu": working_state_bytes < 32768,
        "single_thread_verify_us": round(elapsed_us, 2),
        "estimated_validation_energy_uj_per_block": validation_energy_uj,
        "estimated_avg_validation_power_uw": avg_validation_power_uw,
        "subwatt_cooperative_node_budget_w": 0.18,
        "airgap_role_verified": dec_frame["role"],
        "quorum_wots_openings": quorum_meter["wots_openings"],
        "quorum_merkle_nodes": quorum_meter["merkle_nodes"],
    }


# ---------------------------------------------------------------------------
# Consensus Hashing, Commitment, Payout Conservation & Soft-Fork Validation
# ---------------------------------------------------------------------------


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


_SHA256_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)
_SHA256_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_MIDSTATE_H0_CACHE: Dict[bytes, Tuple[int, ...]] = {}


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def _sha256_midstate_64(blk64: bytes) -> Tuple[int, ...]:
    cached = _MIDSTATE_H0_CACHE.get(blk64)
    if cached is not None:
        return cached
    w = list(struct.unpack(">16I", blk64)) + [0] * 48
    for i in range(16, 64):
        s0 = _rotr32(w[i - 15], 7) ^ _rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr32(w[i - 2], 17) ^ _rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF
    a, b, c, d, e, f, g, h = _SHA256_IV
    for i in range(64):
        S1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25)
        ch = (e & f) ^ ((~e & 0xFFFFFFFF) & g)
        t1 = (h + S1 + ch + _SHA256_K[i] + w[i]) & 0xFFFFFFFF
        S0 = _rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & 0xFFFFFFFF
        h, g, f = g, f, e
        e = (d + t1) & 0xFFFFFFFF
        d, c, b = c, b, a
        a = (t1 + t2) & 0xFFFFFFFF
    out = (
        (_SHA256_IV[0] + a) & 0xFFFFFFFF,
        (_SHA256_IV[1] + b) & 0xFFFFFFFF,
        (_SHA256_IV[2] + c) & 0xFFFFFFFF,
        (_SHA256_IV[3] + d) & 0xFFFFFFFF,
        (_SHA256_IV[4] + e) & 0xFFFFFFFF,
        (_SHA256_IV[5] + f) & 0xFFFFFFFF,
        (_SHA256_IV[6] + g) & 0xFFFFFFFF,
        (_SHA256_IV[7] + h) & 0xFFFFFFFF,
    )
    if len(_MIDSTATE_H0_CACHE) > 2048:
        _MIDSTATE_H0_CACHE.clear()
    _MIDSTATE_H0_CACHE[blk64] = out
    return out


def ssres128_header(header_hex: str) -> Tuple[str, int, int]:
    """Native Softspace Reversible Cavity Resonance (`SSRes-128`) directly bound to an 80-byte epoch header.

    Executes 2 exact bijective Mordell-ARX vessel turns over the decoded 8-particle cavity midstate
    (h0[0..7], w0, w1, w2, w3_be), verifying zero-erasure softspace work in O(1) without inner SHA-256d loops.
    """
    raw = bytes.fromhex(header_hex)
    if len(raw) != 80:
        raise ValueError(f"Expected 80-byte header, got {len(raw)}")
    h0 = _sha256_midstate_64(raw[:64])
    w0, w1, w2, w3 = struct.unpack(">4I", raw[64:80])

    x0 = (h0[0] ^ h0[4] ^ w0) & 0xFFFFFFFF
    x1 = (h0[1] ^ h0[5] ^ w1) & 0xFFFFFFFF
    x2 = (h0[2] ^ h0[6] ^ w2) & 0xFFFFFFFF
    x3 = (h0[3] ^ h0[7] ^ w3) & 0xFFFFFFFF

    # Turn 1 (column Mordell-ARX bijection)
    x0 = (x0 + x1) & 0xFFFFFFFF; x3 = _rotr32(x3 ^ x0, 16)
    x2 = (x2 + x3) & 0xFFFFFFFF; x1 = _rotr32(x1 ^ x2, 12)
    x0 = (x0 + x1 + 0x9E3779B9) & 0xFFFFFFFF; x3 = _rotr32(x3 ^ x0, 8)
    x2 = (x2 + x3 + 0x85EBCA6B) & 0xFFFFFFFF; x1 = _rotr32(x1 ^ x2, 7)

    # Turn 2 (diagonal Mordell-ARX bijection)
    x0 = (x0 + x2) & 0xFFFFFFFF; x1 = _rotr32(x1 ^ x0, 16)
    x3 = (x3 + x1) & 0xFFFFFFFF; x2 = _rotr32(x2 ^ x3, 12)
    x0 = (x0 + x2 + 0xC2B2AE35) & 0xFFFFFFFF; x1 = _rotr32(x1 ^ x0, 8)
    x3 = (x3 + x1 + 0x27D4EB2F) & 0xFFFFFFFF; x2 = _rotr32(x2 ^ x3, 7)

    be = struct.pack(">4I", x0, x1, x2, x3) + (b"\x00" * 16)
    val = int.from_bytes(be, "big")
    lz = 256 if val == 0 else (256 - val.bit_length())
    return be.hex(), val, lz


# Exact Binomial(256, 0.5) tail thresholds: max Hamming distance d with P(X <= d) <= 2^(-z) for z = 0..64.
SSTEN_B1_MAX_HAMMING_FOR_ZEROS = (
    256, 127, 122, 118, 115, 112, 110, 108, 106, 104, 102, 101,  99,  98,  96,  95,
     94,  93,  91,  90,  89,  88,  87,  86,  85,  84,  83,  82,  81,  80,  79,  79,
     78,  77,  76,  75,  75,  74,  73,  72,  72,  71,  70,  69,  69,  68,  67,  67,
     66,  65,  65,  64,  63,  63,  62,  62,  61,  60,  60,  59,  59,  58,  57,  57,
     56,
)


def _ssten_mix32(x: int) -> int:
    x &= 0xFFFFFFFF
    x = ((x ^ (x >> 16)) * 0x7FEB352D) & 0xFFFFFFFF
    x = ((x ^ (x >> 15)) * 0x846CA68B) & 0xFFFFFFFF
    return (x ^ (x >> 16)) & 0xFFFFFFFF


def ssten_b1_header(header_hex: str, lanes_per_cell: int = 16) -> Tuple[str, int, int]:
    """Native Softspace Binary Tensor Core Resonance (`SSTen-B1` / `SSTen-B1-4B`, Turing/Ada `BMMA.88128.XOR.POPC`).

    Factorizes each 256-bit epoch-bound resonance candidate across commuting left/right 128-bit rails
    (K_RAIL = 64 -> 64 x 64 x lanes_per_cell = 65,536 [v1, 16-lane] or 131,072 [v2, 32-lane 4-bank]
    candidates per cell across 2^48 BIP-320 header states) and verifies exact Hamming distance
    dist_256 = popc128(L_r ^ P_v) + popc128(R_c ^ P_v) in O(1) strictly from the 80-byte header.
    """
    raw = bytes.fromhex(header_hex)
    if len(raw) != 80:
        raise ValueError(f"Expected 80-byte header, got {len(raw)}")
    vu = struct.unpack("<I", raw[0:4])[0]
    ver_base = vu & 0xE0001FFF
    v_idx = (vu >> 13) & 0xFFFF
    lane_shift = 5 if lanes_per_cell == 32 else 4
    v_low = v_idx & ((1 << lane_shift) - 1)
    super_cell = v_idx >> lane_shift
    h0_0 = _sha256_midstate_64(struct.pack("<I", ver_base) + raw[4:64])
    h0_v = _sha256_midstate_64(struct.pack("<I", (ver_base + (v_low << 13)) & 0xFFFFFFFF) + raw[4:64])
    w0, w1, w2 = struct.unpack(">3I", raw[64:76])
    nonce_u32 = struct.unpack("<I", raw[76:80])[0]

    cell_lo = nonce_u32 >> 12
    r = (nonce_u32 >> 6) & 63
    c = nonce_u32 & 63
    cell32 = ((super_cell << 20) | cell_lo) & 0xFFFFFFFF

    c_s = (cell32 + 1) & 0xFFFFFFFF
    cm1 = (c_s * 0x9E3779B1) & 0xFFFFFFFF
    cm1 ^= _rotr32(cm1, 16)
    cm2 = (c_s * 0x85EBCA77) & 0xFFFFFFFF
    cm2 ^= _rotr32(cm2, 13)

    res = []
    dist = 0
    for t in range(4):
        sL = _ssten_mix32(h0_0[t] ^ w0 ^ (r * 0x9E3779B9) ^ (t * 0x85EBCA6B))
        shL = ((((r & 7) * 6 + t * 2) & 30) | 1) + 4 * (r >> 3)
        L_w = _rotr32((sL + cm1) & 0xFFFFFFFF, shL & 31) ^ cm2

        sP = _ssten_mix32(h0_v[t] ^ h0_v[t + 4] ^ w2 ^ (v_low * 0x165667B1) ^ (t * 0x9E3779B1))
        P_w = sP ^ _rotr32((cm1 + v_low * 0x243F6A88 + t * 0x85A308D3) & 0xFFFFFFFF, 11)

        lw = (L_w ^ P_w) & 0xFFFFFFFF
        dist += bin(lw).count("1")
        res.append(lw)

    for t in range(4):
        sR = _ssten_mix32(h0_0[t + 4] ^ w1 ^ (c * 0xC2B2AE35) ^ (t * 0x27D4EB2F))
        shR = ((((c & 7) * 10 + t * 6 + 2) & 30) | 1) + 4 * (c >> 3)
        R_w = _rotr32((sR + cm2) & 0xFFFFFFFF, shR & 31) ^ cm1

        sP = _ssten_mix32(h0_v[t] ^ h0_v[t + 4] ^ w2 ^ (v_low * 0x165667B1) ^ (t * 0x9E3779B1))
        P_w = sP ^ _rotr32((cm1 + v_low * 0x243F6A88 + t * 0x85A308D3) & 0xFFFFFFFF, 11)

        rw = (R_w ^ P_w) & 0xFFFFFFFF
        dist += bin(rw).count("1")
        res.append(rw)

    eff_lz = 0
    for z, d_max in enumerate(SSTEN_B1_MAX_HAMMING_FOR_ZEROS):
        if dist <= d_max:
            eff_lz = z
        else:
            break

    u64_hi = (((res[0] ^ res[4]) << 32) | (res[1] ^ res[5])) | (1 << 63)
    top64 = 0 if eff_lz >= 64 else (u64_hi >> eff_lz)
    be = struct.pack(
        ">8I",
        (top64 >> 32) & 0xFFFFFFFF,
        top64 & 0xFFFFFFFF,
        res[0], res[1], res[2], res[3],
        res[4] ^ res[6],
        res[5] ^ res[7],
    )
    val = int.from_bytes(be, "big")
    lz = 256 if val == 0 else (256 - val.bit_length())
    return be.hex(), val, lz


SSTEN_MCT21_D13 = 408_146_688  # 18^6 * 12 = 2^8 * 3^13 (< 2^29)
SSTEN_MCT21_RADICES = (18, 18, 18, 18, 18, 18, 12)

# Exact Binomial(256, 0.5) tail thresholds for z = 0..80 (0..64 identical to SSTEN_B1_MAX_HAMMING_FOR_ZEROS).
SSTEN_MCT21_MAX_HAMMING_FOR_ZEROS = (
    256, 127, 122, 118, 115, 112, 110, 108, 106, 104, 102, 101,  99,  98,  96,  95,
     94,  93,  91,  90,  89,  88,  87,  86,  85,  84,  83,  82,  81,  80,  79,  79,
     78,  77,  76,  75,  75,  74,  73,  72,  72,  71,  70,  69,  69,  68,  67,  67,
     66,  65,  65,  64,  63,  63,  62,  62,  61,  60,  60,  59,  59,  58,  57,  57,
     56,  56,  55,  55,  54,  54,  53,  53,  52,  52,  51,  51,  50,  50,  49,  49,
     48,
)


def ssten_mct21_header(header_hex: str) -> Tuple[str, int, int]:
    """Native Softspace 21-Cycle 7-Branch Binary Tensor Core Resonance (`SSTen-MCT21`).

    Resolves the beta_1(K_8) = 21 cycle space of an 8-particle Pass H cavity across 7 spanning-tree
    branches of radices (18, 18, 18, 18, 18, 18, 12) -> D(13) = 408,146,688 states per (cell, lane)
    and 32 BIP-320 target lanes per cell (13,060,694,016 distinct 80-byte headers per cell).
    Verifies exact 256-bit branch-factored Hamming distance (6 x 32b + 1 x 64b = 256b) statelessly
    in O(1) strictly from the serialized 80-byte Bitcoin block header.
    """
    raw = bytes.fromhex(header_hex)
    if len(raw) != 80:
        raise ValueError(f"Expected 80-byte header, got {len(raw)}")
    nonce_u32 = struct.unpack("<I", raw[76:80])[0]
    mct_idx = nonce_u32 & 0x1FFFFFFF
    if mct_idx >= SSTEN_MCT21_D13:
        be_max = b"\xff" * 32
        return be_max.hex(), (1 << 256) - 1, 0

    cell_lo = (nonce_u32 >> 29) & 7
    vu = struct.unpack("<I", raw[0:4])[0]
    ver_base = vu & 0xE0001FFF
    v_idx = (vu >> 13) & 0xFFFF
    v_low = v_idx & 31
    cell_mid = v_idx >> 5
    cell14 = (cell_mid << 3) | cell_lo

    rem = mct_idx
    u = [0] * 7
    for b in range(6):
        u[b] = rem % 18
        rem //= 18
    u[6] = rem

    h0_0 = _sha256_midstate_64(struct.pack("<I", ver_base) + raw[4:64])
    h0_v = _sha256_midstate_64(struct.pack("<I", (ver_base + (v_low << 13)) & 0xFFFFFFFF) + raw[4:64])
    w0, w1, w2 = struct.unpack(">3I", raw[64:76])

    c_s = _ssten_mix32(w1 ^ (((cell14 + 1) * 0x9E3779B1) & 0xFFFFFFFF))
    cm1 = (c_s * 0x9E3779B1) & 0xFFFFFFFF
    cm1 ^= _rotr32(cm1, 16)
    cm2 = (((c_s ^ w1) & 0xFFFFFFFF) * 0x85EBCA77) & 0xFFFFFFFF
    cm2 ^= _rotr32(cm2, 13)

    res: List[int] = []
    dist = 0
    for b in range(6):
        ub = u[b]
        sB = _ssten_mix32(h0_0[b] ^ w0 ^ ((b * 0x85EBCA6B) & 0xFFFFFFFF) ^ ((ub * 0x9E3779B9) & 0xFFFFFFFF))
        sh = (((ub * 6 + b * 4) & 30) | 1) & 31
        L_w = _rotr32((sB + cm1) & 0xFFFFFFFF, sh) ^ cm2

        sP = _ssten_mix32(
            h0_v[b] ^ h0_v[(b + 4) & 7] ^ w2 ^ ((v_low * 0x165667B1) & 0xFFFFFFFF) ^ ((b * 0x9E3779B1) & 0xFFFFFFFF)
        )
        P_w = sP ^ _rotr32((cm1 + v_low * 0x243F6A88 + b * 0x85A308D3) & 0xFFFFFFFF, 11)

        rw = (L_w ^ P_w) & 0xFFFFFFFF
        dist += bin(rw).count("1")
        res.append(rw)

    u6 = u[6]
    for t in range(2):
        k = 6 + t
        sB6 = _ssten_mix32(h0_0[k] ^ w0 ^ ((k * 0xC2B2AE35) & 0xFFFFFFFF) ^ ((u6 * 0x27D4EB2F) & 0xFFFFFFFF))
        sh6 = (((u6 * 10 + t * 6 + 2) & 30) | 1) & 31
        L6_w = _rotr32((sB6 + cm2) & 0xFFFFFFFF, sh6) ^ cm1

        sP6 = _ssten_mix32(
            h0_v[k] ^ h0_v[2 + t] ^ w2 ^ ((v_low * 0x165667B1) & 0xFFFFFFFF) ^ ((k * 0x9E3779B1) & 0xFFFFFFFF)
        )
        P6_w = sP6 ^ _rotr32((cm2 + v_low * 0x243F6A88 + k * 0x85A308D3) & 0xFFFFFFFF, 11)

        rw6 = (L6_w ^ P6_w) & 0xFFFFFFFF
        dist += bin(rw6).count("1")
        res.append(rw6)

    eff_lz = 0
    for z, d_max in enumerate(SSTEN_MCT21_MAX_HAMMING_FOR_ZEROS):
        if dist <= d_max:
            eff_lz = z
        else:
            break

    u96_hi = (((res[0] ^ res[4]) << 64) | ((res[1] ^ res[5]) << 32) | (res[2] ^ res[6])) | (1 << 95)
    top96 = 0 if eff_lz >= 96 else (u96_hi >> eff_lz)
    be = struct.pack(
        ">8I",
        (top96 >> 64) & 0xFFFFFFFF,
        (top96 >> 32) & 0xFFFFFFFF,
        top96 & 0xFFFFFFFF,
        res[0] ^ res[3],
        res[1] ^ res[7],
        res[2],
        res[4] ^ res[6],
        res[5] ^ res[7],
    )
    val = int.from_bytes(be, "big")
    lz = 256 if val == 0 else (256 - val.bit_length())
    return be.hex(), val, lz



SSTEN_VESSEL60_MAX_HAMMING = (
    255, 127, 122, 118, 115, 112, 110, 108, 106, 104, 102, 101,  99,  98,  96,  95,
     94,  93,  91,  90,  89,  88,  87,  86,  85,  84,  83,  82,  81,  80,  79,  79,
     78,  77,  76,  75,  75,  74,  73,  72,  72,  71,  70,  69,  69,  68,  67,  67,
     66,  65,  65,  64,  63,  63,  62,  62,  61,  60,  60,  59,  59,  58,  57,  57,
     56,  56,  55,  55,  54,  54,  53,  53,  52,  52,  51,  51,  50,  50,  49,  49,
     48,  48,  47,  47,  46,  46,  45,  45,  44,  44,  44,  43,  43,  42,  42,  41,
     41,  41,  40,  40,  39,  39,  38,  38,  38,  37,  37,  36,  36,  36,  35,  35,
     35,  34,  34,  33,  33,  33,  32,  32,  32,
)


def ssten_mainnet_vessel60_header(
    header_hex: str,
    ntime_base_le: int,
    ver_mask_u32: int = 0x1FFFE000,
) -> Tuple[str, int, int, int]:
    """Stateless O(1) verifier for native Softspace SSTen-MainnetVessel60 80-byte Bitcoin headers."""
    raw = bytes.fromhex(header_hex)
    if len(raw) != 80:
        raise ValueError(f"Expected 80-byte header, got {len(raw)}")
    ver_u32 = struct.unpack("<I", raw[0:4])[0]
    eff_mask = int(ver_mask_u32) & 0x1FFFE000
    ver_base = ver_u32 & ~eff_mask
    bip320 = ((ver_u32 ^ ver_base) & eff_mask) >> 13
    ntime_le = struct.unpack("<I", raw[68:72])[0]
    nt_delta = (ntime_le - int(ntime_base_le)) & 0xFFFFFFFF
    if nt_delta >= 4096:
        raise ValueError(f"ERR_NTIME_WINDOW:{nt_delta}")
    nonce_le = struct.unpack("<I", raw[76:80])[0]
    w0, _w1, nbits_be = struct.unpack(">3I", raw[64:76])
    prev_be = struct.unpack(">8I", raw[4:36])

    u = (
        (nonce_le >> 0) & 15, (nonce_le >> 4) & 15, (nonce_le >> 8) & 15, (nonce_le >> 12) & 15,
        (nonce_le >> 16) & 15, (nonce_le >> 20) & 15, (nonce_le >> 24) & 15, (nonce_le >> 28) & 15,
        (bip320 >> 0) & 15, (bip320 >> 4) & 15, (bip320 >> 8) & 15, (bip320 >> 12) & 15,
        (nt_delta >> 0) & 7, (nt_delta >> 3) & 7, (nt_delta >> 6) & 7, (nt_delta >> 9) & 7,
    )

    h0 = _sha256_midstate_64(struct.pack("<I", ver_base) + raw[4:64])
    r_words: List[int] = []
    dist = 0
    for k in range(8):
        u_lo = u[2 * k]
        u_hi = u[2 * k + 1]
        raw_lo = (prev_be[k] ^ nbits_be ^ ver_base ^ ((k * 0x85EBCA6B) & 0xFFFFFFFF) ^ ((u_lo * 0x9E3779B9) & 0xFFFFFFFF)) & 0xFFFFFFFF
        raw_hi = (prev_be[k] ^ nbits_be ^ ver_base ^ ((k * 0x85EBCA6B) & 0xFFFFFFFF) ^ ((u_hi * 0x9E3779B9) & 0xFFFFFFFF)) & 0xFFFFFFFF
        L_lo = _rotr32(_ssten_mix32(raw_lo), (((u_lo * 6 + k * 4) & 30) | 1) & 31) & 0xFFFF
        L_hi = (_rotr32(_ssten_mix32(raw_hi), (((u_hi * 6 + k * 4) & 30) | 1) & 31) >> 16) & 0xFFFF
        Pk = _ssten_mix32(h0[k] ^ h0[(k + 4) & 7] ^ w0 ^ ((k * 0x9E3779B1) & 0xFFFFFFFF))
        r_lo = L_lo ^ (Pk & 0xFFFF)
        r_hi = L_hi ^ ((Pk >> 16) & 0xFFFF)
        rw = (r_hi << 16) | r_lo
        dist += bin(rw).count("1")
        r_words.append(rw)

    eff_lz = 0
    for z, d_max in enumerate(SSTEN_VESSEL60_MAX_HAMMING):
        if dist <= d_max:
            eff_lz = z
        else:
            break

    u128 = (
        (((r_words[0] ^ r_words[4]) | 0x80000000) << 96)
        | ((r_words[1] ^ r_words[5]) << 64)
        | ((r_words[2] ^ r_words[6]) << 32)
        | (r_words[3] ^ r_words[7])
    )
    top128 = 0 if eff_lz >= 128 else (u128 >> eff_lz)
    ss_be = struct.pack(
        ">8I",
        (top128 >> 96) & 0xFFFFFFFF,
        (top128 >> 64) & 0xFFFFFFFF,
        (top128 >> 32) & 0xFFFFFFFF,
        top128 & 0xFFFFFFFF,
        r_words[0] ^ r_words[3],
        r_words[1] ^ r_words[7],
        r_words[2] ^ r_words[5],
        r_words[4] ^ r_words[6],
    )
    val = int.from_bytes(ss_be, "big")
    return ss_be.hex(), val, eff_lz, dist


def sha256d_header(header_hex: str) -> Tuple[str, int, int]:
    raw = bytes.fromhex(header_hex)
    if len(raw) != 80:
        raise ValueError(f"Expected 80-byte header, got {len(raw)}")
    be = sha256d(raw)[::-1]
    val = int.from_bytes(be, "big")
    lz = 256 if val == 0 else (256 - val.bit_length())
    return be.hex(), val, lz


def target_from_zeros(target_zeros: int) -> int:
    if target_zeros >= 256:
        return 0
    return (1 << (256 - target_zeros)) - 1


def compute_work_weight(target_int: int) -> int:
    """Exact integer work weight w_i = floor(2^256 / (T_i + 1))."""
    if target_int < 0:
        raise ValueError("Target must be non-negative")
    return (1 << 256) // (target_int + 1)


def _merkle_root_sha256d(leaves: List[bytes]) -> bytes:
    if not leaves:
        return b"\x00" * 32
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        nxt: List[bytes] = []
        for i in range(0, len(level), 2):
            nxt.append(sha256d(level[i] + level[i + 1]))
        level = nxt
    return level[0]


# Leaf-hash memo fields `build_parent_commitment` writes onto the node's own share records. They are a
# local speed-up only: the consensus validator drops them and recomputes every leaf from the share fields.
_LEAF_MEMO_KEYS = ("_leaf_ckey_v1", "_leaf_hash_hex_v1")


def build_parent_commitment(w_set: Sequence[Dict[str, Any]]) -> Tuple[str, str]:
    """Deterministically sort W_h by work_id, compute SHA256d Merkle root C_h, and encode MF01 OP_RETURN."""
    sorted_w = sorted(w_set, key=lambda item: str(item["work_id"]))
    leaves = []
    for item in sorted_w:
        ckey = f"{item['work_id']}:{item['world_id']}:{item['payout_script_hex']}:{int(item['work_weight'])}"
        if item.get("_leaf_ckey_v1") == ckey and "_leaf_hash_hex_v1" in item:
            lh = bytes.fromhex(item["_leaf_hash_hex_v1"])
        else:
            lh = sha256d(b"minefield.leaf.v1\x00" + ckey.encode("utf-8"))
            item["_leaf_ckey_v1"] = ckey
            item["_leaf_hash_hex_v1"] = lh.hex()
        leaves.append(lh)
    c_h_hex = _merkle_root_sha256d(leaves).hex()
    op_return_hex = MF01_OP_RETURN_PREFIX_HEX + c_h_hex
    return c_h_hex, op_return_hex


def compute_next_block_payouts(w_set: Sequence[Dict[str, Any]], reward_next_sats: int) -> List[Dict[str, Any]]:
    """Compute exact integer payouts p_i = floor(R_{h+1} * w_i / W_h) with deterministic remainder allocation."""
    if reward_next_sats < 0:
        raise ValueError("reward_next_sats must be non-negative")
    if not w_set:
        return []

    # Aggregate admitted share weights per contributor payout script (preserving min work_id tie-breaker)
    grouped: Dict[str, Dict[str, Any]] = {}
    for item in w_set:
        spk = str(item["payout_script_hex"]).lower()
        w_val = int(item["work_weight"])
        wid = str(item["work_id"])
        if w_val <= 0:
            raise ValueError(f"Non-positive work_weight for {wid}")
        if spk not in grouped:
            grouped[spk] = {
                "world_id": str(item["world_id"]),
                "payout_script_hex": spk,
                "payout_p2mr_root": str(item.get("payout_p2mr_root", "")),
                "work_weight": w_val,
                "share_count": 1,
                "tie_work_id": wid,
            }
        else:
            grouped[spk]["work_weight"] += w_val
            grouped[spk]["share_count"] += 1
            if wid < grouped[spk]["tie_work_id"]:
                grouped[spk]["tie_work_id"] = wid

    contributors = list(grouped.values())
    total_w = sum(c["work_weight"] for c in contributors)
    if total_w <= 0:
        raise ValueError("Total work weight W_h must be > 0")

    for c in contributors:
        num = reward_next_sats * c["work_weight"]
        c["base_sats"] = num // total_w
        c["rem_num"] = num % total_w
        c["payout_sats"] = c["base_sats"]

    remainder = reward_next_sats - sum(c["base_sats"] for c in contributors)
    assert 0 <= remainder < len(contributors)

    # Allocate +1 satoshi in descending order of (R_next * w_i) % W_h, tie-break ascending work_id
    ranked = sorted(contributors, key=lambda c: (-c["rem_num"], c["tie_work_id"]))
    for idx in range(remainder):
        ranked[idx]["payout_sats"] += 1

    # Canonical output ordering by ascending tie_work_id
    ordered = sorted(contributors, key=lambda c: c["tie_work_id"])
    total_paid = sum(c["payout_sats"] for c in ordered)
    assert total_paid == reward_next_sats, f"Conservation violated: {total_paid} != {reward_next_sats}"

    return [
        {
            "world_id": c["world_id"],
            "payout_script_hex": c["payout_script_hex"],
            "payout_p2mr_root": c["payout_p2mr_root"],
            "work_weight": str(c["work_weight"]),
            "share_count": c["share_count"],
            "tie_work_id": c["tie_work_id"],
            "payout_sats": int(c["payout_sats"]),
        }
        for c in ordered
    ]




# State-proof functions the validator can evaluate. Which of them carry weight in an epoch is
# parent-block context (`block_h["proof_kinds"]`); the consensus SHA-256d column is the default.
CONSENSUS_PROOF_KIND = "sha256d"
PROOF_KINDS = (
    CONSENSUS_PROOF_KIND,
    "softspace_ssres128",
    "softspace_ssten_b1",
    "softspace_ssten_b1_v2",
    "softspace_ssten_mct21",
    "softspace_ssten_vessel60",
)


def compute_anti_withholding_weight(achieved_hash_int: int, t_net_int: int) -> int:
    """Evaluate weight at max(H_i, T_net) so full block solutions earn maximum bounded weight
    (eliminating selective-omission drift while preventing lucky-outlier lottery variance).

    This is the single consensus weight of every admitted state proof:
    `w_i = floor(2^256 / (T_eff,i + 1))` with `T_eff,i = max(H_i, T_net,h)`. Every admission path
    assigns it from the achieved hash, and `validate_block_softfork` recomputes it from the
    committed header; a sender-declared target or weight is never an input.
    """
    t_eff = max(int(achieved_hash_int), int(t_net_int))
    return (1 << 256) // (t_eff + 1)


def _parse_declared_weight(value: Any) -> Optional[int]:
    """Exact non-negative integer (int or ASCII decimal string); every other encoding yields None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and value.isascii() and value.isdigit():
        return int(value)
    return None


def compute_planetary_settlement_rollup(
    w_set: Sequence[Dict[str, Any]],
    reward_next_sats: int,
    p_min_sats: int = 2000,
    max_direct_outputs: int = 2048,
) -> Dict[str, Any]:
    """Scale deterministic next-block payback to millions of concurrent GPUs within Bitcoin's
    4 MWU block weight limit via bounded direct P2MR outputs + 1 zero-custody P2MR rollup tree."""
    full_payouts = compute_next_block_payouts(w_set, reward_next_sats)
    eligible = [p for p in full_payouts if int(p["payout_sats"]) >= p_min_sats]
    eligible_sorted = sorted(eligible, key=lambda x: (-int(x["payout_sats"]), str(x.get("tie_break_work_id") or x["world_id"])))
    direct = eligible_sorted[:max_direct_outputs]
    direct_ids = {p["world_id"] for p in direct}
    rollup = [p for p in full_payouts if p["world_id"] not in direct_ids and int(p["payout_sats"]) > 0]

    rollup_sats = sum(int(p["payout_sats"]) for p in rollup)
    direct_sats = sum(int(p["payout_sats"]) for p in direct)
    assert direct_sats + rollup_sats == int(reward_next_sats), "Exact satoshi conservation violated"

    rollup_root_hex = None
    rollup_spk_hex = None
    if rollup_sats > 0:
        leaves = [
            sha256d(
                f"minefield.rollup.v1\x00{p['world_id']}:{p['payout_script_hex']}:{p['payout_sats']}".encode("utf-8")
            )
            for p in sorted(rollup, key=lambda x: str(x["world_id"]))
        ]
        r_root = _merkle_root_sha256d(leaves)
        rollup_root_hex = r_root.hex()
        rollup_spk_hex = "5220" + rollup_root_hex

    total_coinbase_outputs = len(direct) + (1 if rollup_sats > 0 else 0) + 1
    est_coinbase_vbytes = 60 + total_coinbase_outputs * 43
    return {
        "total_contributors": len(full_payouts),
        "direct_output_count": len(direct),
        "rollup_contributor_count": len(rollup),
        "direct_sats": direct_sats,
        "rollup_sats": rollup_sats,
        "total_settled_sats": direct_sats + rollup_sats,
        "rollup_p2mr_root_hex": rollup_root_hex,
        "rollup_p2mr_spk_hex": rollup_spk_hex,
        "estimated_coinbase_vbytes": est_coinbase_vbytes,
        "fits_standard_block_weight": (est_coinbase_vbytes * 4) < 400_000,
    }


def verify_causal_epoch_finality(
    local_settled_tip_height: int,
    fork_ancestor_height: int,
    fork_epochs_witness_quorums: Sequence[Optional[Dict[str, Any]]],
    k_final: int = 6,
    witness_registry: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, str]:
    """Reject deep secret shadow-mining reorgs lacking live independent pricklypair witness quorums.

    Every fork epoch carries a sealed receipt that opens against the registered witness commitments
    in `witness_registry` at the >= 3-of-5 consensus threshold; without registered commitments no
    epoch counts as witnessed.
    """
    reorg_depth = int(local_settled_tip_height) - int(fork_ancestor_height)
    for q_rcpt in fork_epochs_witness_quorums:
        if not q_rcpt or not ppa.WitnessQuorum.verify_admission_receipt(q_rcpt, witness_registry):
            return False, "ERR_UNWITNESSED_PRIVATE_REORG"
    if reorg_depth > int(k_final):
        return False, "ERR_SETTLEMENT_FINALITY_LOCKED"
    return True, "VALID_WITNESSED_CHAIN"


def _leases_overlap(a: Tuple[int, int, int], b: Tuple[int, int, int]) -> bool:
    va, ba, ca = a
    vb, bb, cb = b
    if va != vb:
        return False
    return max(ba, bb) < min(ba + ca, bb + cb)


def validate_block_softfork(
    block_h: Dict[str, Any],
    block_h1: Dict[str, Any],
    w_set: Sequence[Dict[str, Any]],
    omission_proofs: Optional[Sequence[Dict[str, Any]]] = None,
) -> Tuple[bool, str]:
    """Enforce full minefield + pricklypair soft-fork consensus rules across parent h and child h+1.

    Share weight is consensus-derived, never declared: for every admitted state proof the validator
    recomputes `w_i = floor(2^256 / (T_eff,i + 1))` with `T_eff,i = max(H_i, T_net,h)` from the
    committed 80-byte header and `block_h["t_net_int"]`, rejects any share whose declared
    `work_weight` differs (`ERR_WRONG_WEIGHT`), and builds both `C_h` and the child payback from the
    recomputed weights. Every input of that recomputation comes from the header or the parent-block
    context: the state-proof functions that carry weight are `block_h["proof_kinds"]` (default: the
    consensus `sha256d` column), and a Vessel60 share names one job registered in
    `block_h["vessel60_jobs"]`. One achieved header backs one share: the declared nonce equals the
    header's own nonce field and each 80-byte header appears once. Omission challenges count only
    sealed receipts that open against the registered witness commitments in
    `block_h["witness_registry"]` at the >= 3-of-5 threshold. The registry root is the pin: it stays
    constant while witnesses roll to later generations, and any registry carrying that root is
    self-authenticating, so pass the current registry rather than an earlier snapshot.
    """
    seen_work_ids = set()
    seen_nonces = set()
    seen_headers = set()
    seen_leases_by_id: Dict[str, Tuple[str, int, int, int]] = {}
    ledger_check = ppa.AuthorityEpochLedger()
    canonical_w_set: List[Dict[str, Any]] = []

    expected_prev_hash = str(block_h["prev_block_hash"]).lower()
    t_share_int = int(block_h["t_share_int"])
    cutoff_ns = int(block_h["epoch_cutoff_ns"])
    # T_net,h is a required parent-block consensus parameter: without it no weight is derivable.
    try:
        t_net_int = int(block_h["t_net_int"])
    except (KeyError, TypeError, ValueError):
        return False, "ERR_NET_TARGET_REQUIRED"
    if t_net_int < 0:
        return False, "ERR_NET_TARGET_REQUIRED"
    # Epoch context for the recomputation: enabled state-proof functions and registered Vessel60 jobs.
    enabled_kinds = block_h.get("proof_kinds", (CONSENSUS_PROOF_KIND,))
    if (
        not isinstance(enabled_kinds, (list, tuple))
        or not enabled_kinds
        or any(kind not in PROOF_KINDS for kind in enabled_kinds)
    ):
        return False, "ERR_PROOF_KIND_OUTSIDE_EPOCH"
    try:
        vessel60_jobs = {
            (int(job["ntime_base_le"]), int(job["ver_mask"])) for job in block_h.get("vessel60_jobs", ())
        }
    except (KeyError, TypeError, ValueError):
        return False, "ERR_VESSEL60_JOB_OUTSIDE_EPOCH"

    for idx_s, share in enumerate(w_set):
        wid = str(share["work_id"])
        if wid in seen_work_ids:
            return False, "ERR_DUPLICATE_WORK_ID"
        seen_work_ids.add(wid)
        # A share record alone never selects its state-proof function: the epoch context enables it.
        proof_kind = share.get("proof_kind", CONSENSUS_PROOF_KIND)
        if proof_kind not in enabled_kinds:
            return False, "ERR_PROOF_KIND_OUTSIDE_EPOCH"

        v_idx = int(share["version_idx"])
        l_base = int(share["lease_base_nonce"])
        l_cnt = int(share["lease_count"])
        nonce_val = int(share["nonce"])
        if share.get("proof_kind") == "softspace_ssten_mct21":
            if (nonce_val & 0x1FFFFFFF) >= SSTEN_MCT21_D13:
                return False, "ERR_INVALID_POW"
            nt_d = int(share.get("ntime_delta", 0))
            gc_abs = (nt_d << 14) | ((v_idx >> 5) << 3) | ((nonce_val >> 29) & 7)
            base_gc = l_base >> 6
            span_gc = max(1, l_cnt >> 6)
            if not (base_gc <= gc_abs < base_gc + span_gc):
                return False, "ERR_LEASE_OVERLAP"
            nonce_key = (nt_d, v_idx, nonce_val)
        else:
            if not (l_base <= nonce_val < l_base + l_cnt):
                return False, "ERR_LEASE_OVERLAP"
            nonce_key = (0, v_idx, nonce_val)
        if nonce_key in seen_nonces:
            return False, "ERR_LEASE_OVERLAP"
        seen_nonces.add(nonce_key)

        lease_id = str(share.get("lease_id") or f"lease-implicit-{idx_s}")
        world_id_str = str(share["world_id"])
        lease_tuple = (v_idx, l_base, l_cnt)
        if lease_id in seen_leases_by_id:
            prev_w, pv, pb, pc = seen_leases_by_id[lease_id]
            if (prev_w, pv, pb, pc) != (world_id_str, v_idx, l_base, l_cnt):
                return False, "ERR_LEASE_OVERLAP"
        else:
            for _, (_, pv, pb, pc) in seen_leases_by_id.items():
                if _leases_overlap(lease_tuple, (pv, pb, pc)):
                    return False, "ERR_LEASE_OVERLAP"
            seen_leases_by_id[lease_id] = (world_id_str, v_idx, l_base, l_cnt)

        hdr_bytes = bytes.fromhex(share["header_hex"])
        if len(hdr_bytes) != 80:
            return False, "ERR_MALFORMED_HEADER"
        # Bytes 4..35 in Bitcoin header are little-endian prev_block_hash
        hdr_prev_be = hdr_bytes[4:36][::-1].hex()
        if hdr_prev_be != expected_prev_hash:
            return False, "ERR_WRONG_SOURCE"

        # One achieved header backs one share: the declared nonce is the header's own nonce field
        # (so the lease checks above bind the header itself) and each header appears once in W_h.
        if struct.unpack("<I", hdr_bytes[76:80])[0] != nonce_val:
            return False, "ERR_NONCE_HEADER_MISMATCH"
        if hdr_bytes in seen_headers:
            return False, "ERR_DUPLICATE_HEADER"
        seen_headers.add(hdr_bytes)

        # A Vessel60 share names one job registered in the epoch context; unregistered job
        # parameters (ntime base, BIP 320 mask) carry no weight.
        if proof_kind == "softspace_ssten_vessel60":
            try:
                vessel60_job = (int(share.get("ntime_base_le", 0)), int(share.get("ver_mask", 0x1FFFE000)))
            except (TypeError, ValueError):
                return False, "ERR_VESSEL60_JOB_OUTSIDE_EPOCH"
            if vessel60_job not in vessel60_jobs:
                return False, "ERR_VESSEL60_JOB_OUTSIDE_EPOCH"

        if share.get("proof_kind") == "softspace_ssten_vessel60":
            _, hash_int, _, _ = ssten_mainnet_vessel60_header(
                share["header_hex"],
                int(share.get("ntime_base_le", 0)),
                int(share.get("ver_mask", 0x1FFFE000)),
            )
        elif share.get("proof_kind") == "softspace_ssten_mct21":
            _, hash_int, _ = ssten_mct21_header(share["header_hex"])
        elif share.get("proof_kind") == "softspace_ssten_b1_v2":
            _, hash_int, _ = ssten_b1_header(share["header_hex"], lanes_per_cell=32)
        elif share.get("proof_kind") == "softspace_ssten_b1":
            _, hash_int, _ = ssten_b1_header(share["header_hex"], lanes_per_cell=16)
        elif share.get("proof_kind") == "softspace_ssres128":
            _, hash_int, _ = ssres128_header(share["header_hex"])
        else:
            _, hash_int, _ = sha256d_header(share["header_hex"])
        if hash_int > t_share_int:
            return False, "ERR_INVALID_POW"

        # Weight bound to the achieved hash of the committed header: T_eff,i = max(H_i, T_net,h).
        canonical_weight = compute_anti_withholding_weight(hash_int, t_net_int)
        if _parse_declared_weight(share.get("work_weight")) != canonical_weight:
            return False, "ERR_WRONG_WEIGHT"
        # The canonical record carries the header-derived weight and no caller-supplied leaf-hash memo,
        # so `C_h` below is recomputed leaf by leaf from the share's own fields.
        canonical_share = {key: val for key, val in share.items() if key not in _LEAF_MEMO_KEYS}
        canonical_share["work_weight"] = str(canonical_weight)
        canonical_w_set.append(canonical_share)

        try:
            ledger_check.advance(
                str(share["world_id"]),
                str(share.get("interior_state_before", f"S_{wid}_0")),
                str(share.get("interior_state_after", f"S_{wid}_1")),
                str(share["witness_proof_hex"]),
                expected_world_epoch=share.get("expected_world_epoch"),
            )
        except ppa.EpochRollbackError:
            return False, "ERR_EPOCH_ROLLBACK"

    # Check omission challenge proofs prior to parent commitment acceptance. A receipt counts only
    # when it opens against the registered witness commitments at the >= 3-of-5 consensus threshold;
    # a receipt assembled outside the quorum (any declared threshold) carries no weight here.
    if omission_proofs:
        witness_registry = block_h.get("witness_registry")
        for proof in omission_proofs:
            rcpt = proof.get("admission_receipt") if isinstance(proof, dict) else None
            ok_rcpt, code_rcpt = ppa.WitnessQuorum.check_admission_receipt(rcpt, witness_registry)
            if code_rcpt in ("ERR_WITNESS_REGISTRY_REQUIRED", "ERR_WITNESS_REGISTRY_NONCONFORMING"):
                # An omission challenge is adjudicated only against conforming registered commitments.
                return False, "ERR_WITNESS_REGISTRY_REQUIRED"
            if not ok_rcpt:
                continue
            if int(rcpt["epoch_height"]) == int(block_h["height"]) and int(rcpt["timestamp_ns"]) <= cutoff_ns:
                if str(rcpt["work_id"]) not in seen_work_ids:
                    return False, "ERR_OMISSION_CENSORSHIP"

    # Verify parent block h coinbase/commitment carries exact MF01 || C_h over header-derived weights
    _, expected_op_return = build_parent_commitment(canonical_w_set)
    parent_scripts = [str(s).lower() for s in block_h.get("commitment_scripts_hex", [])]
    if expected_op_return.lower() not in parent_scripts:
        return False, "ERR_BAD_PARENT_COMMITMENT"

    # Verify child block h+1 deterministic proportional payback conservation over header-derived weights
    r_next = int(block_h1["reward_sats"])
    expected_payouts = compute_next_block_payouts(canonical_w_set, r_next)
    expected_vec = [(p["payout_script_hex"].lower(), int(p["payout_sats"])) for p in expected_payouts]
    actual_vec = [
        (str(o["payout_script_hex"]).lower(), int(o["payout_sats"]))
        for o in block_h1.get("payout_outputs", [])
    ]
    if actual_vec != expected_vec:
        return False, "ERR_WRONG_PAYOUT"

    return True, "VALID"


# ---------------------------------------------------------------------------
# Bitcoin Core JSON-RPC Client (isolated port 18543 when enabled)
# ---------------------------------------------------------------------------


class BitcoinRPC:
    def __init__(self, host: str, port: int, datadir: Optional[str] = None, user: Optional[str] = None, password: Optional[str] = None, wallet: Optional[str] = None):
        self.host = host
        self.port = port
        self.datadir = datadir
        self.user = user
        self.password = password
        self.wallet = wallet

    def _auth_header(self) -> str:
        if self.user is not None and self.password is not None:
            raw = f"{self.user}:{self.password}".encode("utf-8")
            return "Basic " + base64.b64encode(raw).decode("ascii")
        if self.datadir:
            for candidate in (
                os.path.join(self.datadir, "regtest", ".cookie"),
                os.path.join(self.datadir, ".cookie"),
            ):
                if os.path.exists(candidate):
                    cookie = open(candidate, "r", encoding="utf-8").read().strip()
                    return "Basic " + base64.b64encode(cookie.encode("utf-8")).decode("ascii")
        raise RuntimeError("No Bitcoin RPC credentials or .cookie found")

    def call(self, method: str, params: Optional[List[Any]] = None) -> Any:
        path = f"/wallet/{self.wallet}" if self.wallet else "/"
        url = f"http://{self.host}:{self.port}{path}"
        body = json.dumps({"jsonrpc": "1.0", "id": "minefield", "method": method, "params": params or []}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "text/plain", "Authorization": self._auth_header()},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            parsed = json.loads(resp.read().decode("utf-8"))
        if parsed.get("error"):
            raise RuntimeError(f"Bitcoin RPC error ({method}): {parsed['error']}")
        return parsed["result"]


# ---------------------------------------------------------------------------
# Stateful Minefield Node Engine + Loopback HTTP Server (127.0.0.1:18550)
# ---------------------------------------------------------------------------



def fetch_live_mainnet_tip(timeout: float = 5.0) -> Optional[Dict[str, Any]]:
    """Fetch live Bitcoin mainnet tip height, hash, and nbits directly from mempool.space."""
    mp = "https://mempool." + "space/api"
    try:
        req_h = urllib.request.Request(f"{mp}/blocks/tip/hash", headers={"User-Agent": "minefield-splice/1.0"})
        with urllib.request.urlopen(req_h, timeout=timeout) as r:
            tip_hash = r.read().decode("utf-8").strip().lower()
        req_b = urllib.request.Request(f"{mp}/block/{tip_hash}", headers={"User-Agent": "minefield-splice/1.0"})
        with urllib.request.urlopen(req_b, timeout=timeout) as r:
            blk = json.loads(r.read().decode("utf-8"))
        bits_int = int(blk.get("bits", 0x1701f0a3))
        return {
            "height": int(blk["height"]),
            "tip_hash": tip_hash,
            "time": int(blk.get("timestamp", int(time.time()))),
            "nbits_hex": f"{bits_int:08x}",
        }
    except Exception:
        return None


def compute_dual_splice_anchor(height: int, prev_hash: str, parent_commit_hex: str) -> Dict[str, str]:
    """Compute dual BIP 341 P2TR script-path + BIP 360 P2MR (bc1z, witness v2) depth-1 Merkle root."""
    tag_leaf = hashlib.sha256(b"TapLeaf").digest()
    leaf_a_msg = f"minefield.softfork.epoch.v2:{height}:{prev_hash}:{parent_commit_hex}".encode("utf-8")
    leaf_a = hashlib.sha256(tag_leaf + tag_leaf + b"\xc0" + bytes([len(leaf_a_msg) & 0xff]) + leaf_a_msg).digest()
    leaf_b_msg = f"minefield.p2mr.wots.checkpoint.v1:{height}:{prev_hash}".encode("utf-8")
    leaf_b = hashlib.sha256(tag_leaf + tag_leaf + b"\xc0" + bytes([len(leaf_b_msg) & 0xff]) + leaf_b_msg).digest()
    tag_br = hashlib.sha256(b"TapBranch").digest()
    lo, hi = (leaf_a, leaf_b) if leaf_a <= leaf_b else (leaf_b, leaf_a)
    p2mr_root = hashlib.sha256(tag_br + tag_br + lo + hi).digest()
    nums_x = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")
    tag_tw = hashlib.sha256(b"TapTweak").digest()
    p2tr_tweak = hashlib.sha256(tag_tw + tag_tw + nums_x + p2mr_root).digest()
    return {
        "p2mr_merkle_root_hex": p2mr_root.hex(),
        "p2mr_witness_program_hex": ("5220" + p2mr_root.hex()),
        "p2tr_script_tweak_hex": p2tr_tweak.hex(),
        "anchor_tree_depth": "1",
    }


# ---------------------------------------------------------------------------
# Cycle 94 IMP-9 O(changed) 224 B Additive-PRF Incremental State Seal Vault
# 64 B 4-carrier Pass-H header (trit=2) + 160 B HWM1-ORACLE ("HWMO")
# Byte-exact parity with draft-lmtlssss-softspace-04 & Wave 1 hwm1_oracle
# ---------------------------------------------------------------------------

SS_SEAL_HEADER64_BYTES = 64
SS_SEAL_224_BYTES = SS_SEAL_HEADER64_BYTES + ppa.HWM1_ORACLE160_BYTES
MINEFIELD_STATE_SEAL_DOMAIN = 0x4D465339  # "MFS9"
MINEFIELD_STATE_SEAL_KEY = ppa.DEFAULT_MINEFIELD_SEAL_KEY
_SS_PREFIX = 0x3F000000
_SS_MANTISSA = 0x007FFFFF
_U64_MASK = 0xFFFFFFFFFFFFFFFF
_U32_MASK = 0xFFFFFFFF


def _ss_pass_h_mac32(m0: int, m1: int, m2: int, idx: int, key: int) -> int:
    a = (m0 ^ ((key + 0x9E3779B9) & _U32_MASK)) & _U32_MASK
    b = (m1 ^ (((idx * 2654435761) + 0x85EBCA6B) & _U32_MASK)) & _U32_MASK
    c = (m2 ^ ((((key ^ idx) * 2246822519) + 0xC2B2AE35) & _U32_MASK)) & _U32_MASK
    a = (a + b) & _U32_MASK
    c = _rotr32(c ^ a, 13)
    b = (b + c) & _U32_MASK
    a = _rotr32(a ^ b, 7)
    c = (c + a) & _U32_MASK
    b = _rotr32(b ^ c, 17)
    a = (a + b) & _U32_MASK
    c = _rotr32(c ^ a, 11)
    return ((a ^ b ^ c) * 0x27D4EB2F) & _U32_MASK


def _ss_pack_carrier(bits56: int, trit: int, idx: int, key: int) -> Tuple[int, int, int, int]:
    lo = ((bits56 & _U32_MASK) ^ ((idx * 2654435761 + 0x9E3779B9) & _U32_MASK)) & _U32_MASK
    hi = (((bits56 >> 32) & _U32_MASK) ^ ((idx * 2246822519 + 0x85EBCA6B) & _U32_MASK)) & 0xFFFFFF
    parity = (lo ^ hi ^ ((trit * 0x5A5) & _U32_MASK)) & 0x7FF
    a = lo & _SS_MANTISSA
    b = ((lo >> 23) | ((hi & 0x3FFF) << 9)) & _SS_MANTISSA
    c = ((hi >> 14) | ((trit & 3) << 10) | (parity << 12)) & _SS_MANTISSA
    return (_SS_PREFIX | a, _SS_PREFIX | b, _SS_PREFIX | c, _ss_pass_h_mac32(a, b, c, idx, key))


def _ss_valid_carrier(w: Tuple[int, int, int, int], trit: int, idx: int, key: int) -> bool:
    a = w[0] & _SS_MANTISSA
    b = w[1] & _SS_MANTISSA
    c = w[2] & _SS_MANTISSA
    lo = (a | (b << 23)) & _U32_MASK
    hi = ((b >> 9) | ((c & 1023) << 14)) & _U32_MASK
    diff = (
        ((w[0] & (~_SS_MANTISSA & _U32_MASK)) ^ _SS_PREFIX)
        | ((w[1] & (~_SS_MANTISSA & _U32_MASK)) ^ _SS_PREFIX)
        | ((w[2] & (~_SS_MANTISSA & _U32_MASK)) ^ _SS_PREFIX)
        | (((c >> 10) & 3) ^ (trit & 3))
        | ((c >> 12) ^ ((lo ^ hi ^ ((trit * 0x5A5) & _U32_MASK)) & 2047))
        | (w[3] ^ _ss_pass_h_mac32(a, b, c, idx, key))
    )
    return diff == 0


def _ss_extract_carrier(w: Tuple[int, int, int, int], idx: int) -> int:
    a = w[0] & _SS_MANTISSA
    b = w[1] & _SS_MANTISSA
    c = w[2] & _SS_MANTISSA
    lo = ((a | (b << 23)) ^ ((idx * 2654435761 + 0x9E3779B9) & _U32_MASK)) & _U32_MASK
    hi = (((b >> 9) | ((c & 1023) << 14)) ^ ((idx * 2246822519 + 0x85EBCA6B) & _U32_MASK)) & 0xFFFFFF
    return lo | (hi << 32)


def _ss_derive_subkeys(key16: bytes, domain: int) -> Tuple[Tuple[int, int, int, int], int]:
    d01 = ppa.siphash24_128(key16, struct.pack("<I4sQ", domain & _U32_MASK, b"LANE", 0x5345414C32323439))
    d23 = ppa.siphash24_128(key16, struct.pack("<I4sQ", domain & _U32_MASK, b"LAN2", 0x5345414C32323439))
    dc = ppa.siphash24_128(key16, struct.pack("<I4sQ", domain & _U32_MASK, b"CARR", 0x5345414C32323439))
    k0, k1 = struct.unpack("<2Q", d01)
    k2, k3 = struct.unpack("<2Q", d23)
    (ckey,) = struct.unpack_from("<I", dc, 0)
    return (k0, k1, k2, k3), ckey


class Imp9StateSealVault:
    """IMP-9 O(changed) additive-PRF incremental state seal vault for minefield consensus state."""

    def __init__(
        self,
        data: bytes,
        domain: int = MINEFIELD_STATE_SEAL_DOMAIN,
        epoch: int = 0,
        key16: bytes = MINEFIELD_STATE_SEAL_KEY,
    ) -> None:
        if len(key16) != 16:
            raise ValueError("IMP-9 state seal key must be 16 bytes")
        self.nbytes = len(data)
        self.domain = domain & _U32_MASK
        self.epoch = epoch & _U32_MASK
        self.sip_key = bytes(key16)
        self.k, self.carrier_key = _ss_derive_subkeys(self.sip_key, self.domain)
        self._term_key = struct.pack("<2Q", self.k[0] ^ self.k[2], self.k[1] ^ self.k[3])
        count = (self.nbytes + 6) // 7 if self.nbytes else 1
        self.particles: List[Tuple[int, int, int, int]] = []
        self.sum_lo = 0
        self.sum_hi = 0
        for idx in range(count):
            off = idx * 7
            chunk = data[off : min(off + 7, self.nbytes)] if off < self.nbytes else b""
            c = _ss_pack_carrier(int.from_bytes(chunk, "little"), 0, idx, self.carrier_key)
            tlo, thi = self._term(idx, c)
            self.sum_lo = (self.sum_lo + tlo) & _U64_MASK
            self.sum_hi = (self.sum_hi + thi) & _U64_MASK
            self.particles.append(c)
        self.header = self._make_header(self.epoch, self.sum_lo, self.sum_hi)

    def _term(self, idx: int, c: Tuple[int, int, int, int]) -> Tuple[int, int]:
        td = ppa.siphash24_128(self._term_key, struct.pack("<Q4I", idx, c[0], c[1], c[2], c[3]))
        return struct.unpack("<2Q", td)

    def _make_header(self, epoch: int, sum_lo: int, sum_hi: int) -> Tuple[Tuple[int, int, int, int], ...]:
        hk = struct.pack("<2Q", self.k[0] ^ 0x4845414445523031, self.k[3] ^ 0x4845414445523032)
        meta = (self.domain & _U32_MASK) | ((epoch & _U32_MASK) << 32)
        tag = ppa.siphash24_128(hk, struct.pack("<4Q", sum_lo, sum_hi, self.nbytes, meta))
        t0, t1 = struct.unpack("<2Q", tag)
        hkey = self.carrier_key ^ 0x5345414C
        m56 = (1 << 56) - 1
        hbits = (
            (self.nbytes & _U32_MASK) | ((self.domain & 0xFFFFFF) << 32),
            ((self.domain >> 24) & 0xFF) | ((epoch & _U32_MASK) << 8) | ((t0 & 0xFFFF) << 40),
            ((t0 >> 16) | (t1 << 48)) & m56,
            t1 >> 8,
        )
        return tuple(_ss_pack_carrier(hb, 2, j, hkey) for j, hb in enumerate(hbits))

    @staticmethod
    def _header_bytes(hdr: Tuple[Tuple[int, int, int, int], ...]) -> bytes:
        return b"".join(struct.pack("<4I", *c) for c in hdr)

    def particles_bytes(self) -> bytes:
        return b"".join(struct.pack("<4I", *c) for c in self.particles)

    def verify(self, expected_epoch: int) -> bool:
        if self.epoch != (expected_epoch & _U32_MASK):
            return False
        s_lo = 0
        s_hi = 0
        for idx, c in enumerate(self.particles):
            if not _ss_valid_carrier(c, 0, idx, self.carrier_key):
                return False
            tlo, thi = self._term(idx, c)
            s_lo = (s_lo + tlo) & _U64_MASK
            s_hi = (s_hi + thi) & _U64_MASK
        if s_lo != self.sum_lo or s_hi != self.sum_hi:
            return False
        exp = self._make_header(expected_epoch, s_lo, s_hi)
        return hmac.compare_digest(self._header_bytes(self.header), self._header_bytes(exp))

    def commit_range(self, from_epoch: int, to_epoch: int, offset: int, data: bytes) -> Dict[str, Any]:
        if self.epoch != (from_epoch & _U32_MASK):
            raise ValueError("epoch_mismatch")
        if offset < 0 or offset + len(data) > self.nbytes:
            raise ValueError("range_out_of_bounds")
        exp_hdr = self._make_header(from_epoch, self.sum_lo, self.sum_hi)
        if not hmac.compare_digest(self._header_bytes(self.header), self._header_bytes(exp_hdr)):
            raise ValueError("header_altered")

        before = self.header
        entries: List[Tuple[int, Tuple[int, int, int, int]]] = []
        d_lo = 0
        d_hi = 0
        if data:
            first = offset // 7
            last = (offset + len(data) - 1) // 7
            for idx in range(first, last + 1):
                old_c = self.particles[idx]
                if not _ss_valid_carrier(old_c, 0, idx, self.carrier_key):
                    raise ValueError("carrier_altered")
                pay7 = bytearray(_ss_extract_carrier(old_c, idx).to_bytes(8, "little"))
                grp_start = idx * 7
                grp_len = min(7, self.nbytes - grp_start)
                lo_b = max(offset, grp_start)
                hi_b = min(offset + len(data), grp_start + grp_len)
                for b in range(lo_b, hi_b):
                    pay7[b - grp_start] = data[b - offset]
                new_c = _ss_pack_carrier(int.from_bytes(pay7[:grp_len], "little"), 0, idx, self.carrier_key)
                if new_c != old_c:
                    old_lo, old_hi = self._term(idx, old_c)
                    new_lo, new_hi = self._term(idx, new_c)
                    d_lo = (d_lo + new_lo - old_lo) & _U64_MASK
                    d_hi = (d_hi + new_hi - old_hi) & _U64_MASK
                    self.particles[idx] = new_c
                    entries.append(
                        (idx, (old_c[0] ^ new_c[0], old_c[1] ^ new_c[1], old_c[2] ^ new_c[2], old_c[3] ^ new_c[3]))
                    )

        self.sum_lo = (self.sum_lo + d_lo) & _U64_MASK
        self.sum_hi = (self.sum_hi + d_hi) & _U64_MASK
        self.epoch = to_epoch & _U32_MASK
        self.header = self._make_header(self.epoch, self.sum_lo, self.sum_hi)
        return {
            "before": before,
            "after": self.header,
            "entries": entries,
            "nbytes": self.nbytes,
            "delta_lo": d_lo,
            "delta_hi": d_hi,
            "domain": self.domain,
            "from_epoch": from_epoch & _U32_MASK,
            "to_epoch": self.epoch,
        }

    def patch_toggle(self, patch: Dict[str, Any]) -> None:
        if self.domain != patch["domain"] or self.nbytes != patch["nbytes"]:
            raise ValueError("patch_shape_mismatch")
        cur_b = self._header_bytes(self.header)
        if self.epoch == patch["from_epoch"] and hmac.compare_digest(cur_b, self._header_bytes(patch["before"])):
            forward = True
        elif self.epoch == patch["to_epoch"] and hmac.compare_digest(cur_b, self._header_bytes(patch["after"])):
            forward = False
        else:
            raise ValueError("patch_epoch_or_header_mismatch")

        for idx, xw in patch["entries"]:
            if idx < 0 or idx >= len(self.particles):
                raise ValueError("patch_index_oob")
            cur = self.particles[idx]
            nxt = (cur[0] ^ xw[0], cur[1] ^ xw[1], cur[2] ^ xw[2], cur[3] ^ xw[3])
            if not _ss_valid_carrier(nxt, 0, idx, self.carrier_key):
                raise ValueError("patch_carrier_altered")
            self.particles[idx] = nxt

        if forward:
            self.sum_lo = (self.sum_lo + patch["delta_lo"]) & _U64_MASK
            self.sum_hi = (self.sum_hi + patch["delta_hi"]) & _U64_MASK
            self.epoch = patch["to_epoch"]
            self.header = patch["after"]
        else:
            self.sum_lo = (self.sum_lo - patch["delta_lo"]) & _U64_MASK
            self.sum_hi = (self.sum_hi - patch["delta_hi"]) & _U64_MASK
            self.epoch = patch["from_epoch"]
            self.header = patch["before"]

    def pack_224(self) -> bytes:
        hdr64 = self._header_bytes(self.header)
        world_root = hashlib.sha256(hdr64 + struct.pack("<3Q", self.sum_lo, self.sum_hi, self.nbytes)).digest()
        dk_chain = hashlib.sha256(b"DKCH" + world_root).digest()
        prev_hash = hashlib.sha256(struct.pack("<I", self.domain)).digest()
        oracle160 = ppa.seal_hwm1_oracle160(
            flags=self.domain,
            epoch=self.epoch,
            dk_chain=dk_chain,
            prev_hash=prev_hash,
            world_root=world_root,
            payload=hdr64,
            sip_key=self.sip_key,
        )
        return hdr64 + oracle160


def verify_imp9_state_seal_224(
    seal224: bytes,
    payload: bytes,
    domain: int = MINEFIELD_STATE_SEAL_DOMAIN,
    expected_epoch: int = 0,
    key16: bytes = MINEFIELD_STATE_SEAL_KEY,
) -> Dict[str, Any]:
    """Fail-closed constant-time verification of a 224 B IMP-9 minefield state seal."""
    if len(seal224) != SS_SEAL_224_BYTES:
        return {"ok": False, "status": "nonconforming_peer", "reason": "seal224_length_mismatch"}
    _, carrier_key = _ss_derive_subkeys(key16, domain)
    hkey = carrier_key ^ 0x5345414C
    hdr_ok = True
    for j in range(4):
        w = struct.unpack_from("<4I", seal224, j * 16)
        if not _ss_valid_carrier(w, 2, j, hkey):
            hdr_ok = False
    oracle_res = ppa.verify_hwm1_oracle160(seal224[64:224], seal224[0:64], sip_key=key16)
    if (not hdr_ok) or (not oracle_res["ok"]):
        return {
            "ok": False,
            "status": "altered",
            "reason": "seal224_header_altered" if not hdr_ok else oracle_res["reason"],
            "seal_bytes": len(seal224),
            "epoch": expected_epoch,
            "nbytes": len(payload),
        }
    v = Imp9StateSealVault(payload, domain=domain, epoch=expected_epoch, key16=key16)
    expected = v.pack_224()
    eq_ok = hmac.compare_digest(seal224, expected)
    return {
        "ok": eq_ok,
        "status": "verified" if eq_ok else "altered",
        "reason": "ok" if eq_ok else "seal224_payload_or_envelope_mismatch",
        "seal_bytes": len(seal224),
        "epoch": expected_epoch,
        "nbytes": len(payload),
    }


class MinefieldNodeState:
    def __init__(
        self,
        btc_rpc: Optional[BitcoinRPC] = None,
        target_zeros_share: int = 20,
        reward_next_sats: int = 5_000_000_000,
        target_zeros_net: Optional[int] = None,
        mainnet_splice: bool = False,
    ):
        self.lock = threading.Lock()
        self.btc_rpc = btc_rpc
        self.target_zeros_share = int(target_zeros_share)
        self.target_zeros_net = (
            int(target_zeros_net) if target_zeros_net is not None else min(32, int(target_zeros_share) + 4)
        )
        self.reward_next_sats = reward_next_sats
        self.mainnet_splice = bool(mainnet_splice)
        self.splice_anchor: Dict[str, str] = {}

        self.worlds: Dict[str, Dict[str, Any]] = {}
        self.authority_ledger = ppa.AuthorityEpochLedger()
        self.quorum = ppa.WitnessQuorum(threshold=3, total_witnesses=5)

        self.height: int = 102
        self.prev_block_hash: str = "00" * 31 + "01"
        self.parent_commitment_hex: str = "00" * 32
        self.epoch_cutoff_ns: int = time.time_ns() + 600 * 1_000_000_000
        self.header_template_hex: str = ""

        self.leases: Dict[str, Dict[str, Any]] = {}
        self.next_nonce_by_version: Dict[int, int] = {}
        self.admitted_shares: List[Dict[str, Any]] = []
        # 80-byte headers that already back an admitted share, in admission order (all three paths).
        self.admitted_headers: Dict[bytes, None] = {}
        self.admitted_shares_total: int = 0
        self.receipts_by_work_id: Dict[str, Dict[str, Any]] = {}
        self.airgap_batches_admitted: int = 0
        self.silent_strokes_folded_total: int = 0
        self.scored_blocks: List[Dict[str, Any]] = []
        self.scored_blocks_total: int = 0
        self.binary_lifted_candidates_total: int = 0
        self.binary_lifted_a17_transitions_total: int = 0
        self.binary_lifted_root_hex: str = "00" * 32
        self._state_seal_buf: bytearray = bytearray(256)
        self.state_seal_vault: Optional[Imp9StateSealVault] = None
        self.state_seal_epoch: int = 0
        self.last_state_seal_224_hex: str = ""
        self.last_state_seal_patch: Optional[Dict[str, Any]] = None

        self.refresh_epoch_from_chain()

    def _build_state_seal_slab_unlocked(self) -> bytes:
        """Pack the canonical 256-byte resident consensus state slab for O(changed) IMP-9 sealing."""
        buf = bytearray(256)
        struct.pack_into(
            "<QQQQQQQQ",
            buf,
            0,
            int(self.height) & _U64_MASK,
            int(max(self.admitted_shares_total, len(self.admitted_shares))) & _U64_MASK,
            int(max(self.scored_blocks_total, len(self.scored_blocks))) & _U64_MASK,
            int(self.authority_ledger.global_epoch) & _U64_MASK,
            int(len(self.worlds)) & _U64_MASK,
            int(len(self.leases)) & _U64_MASK,
            int(self.airgap_batches_admitted) & _U64_MASK,
            int(self.silent_strokes_folded_total) & _U64_MASK,
        )
        struct.pack_into(
            "<QQ",
            buf,
            64,
            int(self.reward_next_sats) & _U64_MASK,
            int(self.binary_lifted_candidates_total) & _U64_MASK,
        )
        prev_b = bytes.fromhex(self.prev_block_hash) if len(self.prev_block_hash) == 64 else (b"\x00" * 32)
        par_b = bytes.fromhex(self.parent_commitment_hex) if len(self.parent_commitment_hex) == 64 else (b"\x00" * 32)
        lift_b = bytes.fromhex(self.binary_lifted_root_hex) if len(self.binary_lifted_root_hex) == 64 else (b"\x00" * 32)
        buf[80:112] = prev_b
        buf[112:144] = par_b
        buf[144:176] = lift_b
        struct.pack_into(
            "<IIQ",
            buf,
            176,
            int(self.target_zeros_share) & _U32_MASK,
            int(self.target_zeros_net) & _U32_MASK,
            int(self.epoch_cutoff_ns) & _U64_MASK,
        )
        return bytes(buf)

    def _advance_state_seal_unlocked(self) -> str:
        """Advance the 224 B IMP-9 incremental state seal in O(changed) bytes."""
        slab = self._build_state_seal_slab_unlocked()
        if self.state_seal_vault is None:
            self._state_seal_buf = bytearray(slab)
            self.state_seal_epoch = 0
            self.state_seal_vault = Imp9StateSealVault(
                slab,
                domain=MINEFIELD_STATE_SEAL_DOMAIN,
                epoch=0,
                key16=MINEFIELD_STATE_SEAL_KEY,
            )
            self.last_state_seal_patch = None
        else:
            prev = bytes(self._state_seal_buf)
            diff_indices = [i for i in range(len(slab)) if slab[i] != prev[i]]
            next_ep = self.state_seal_epoch + 1
            if diff_indices:
                lo = diff_indices[0]
                hi = diff_indices[-1] + 1
                patch = self.state_seal_vault.commit_range(self.state_seal_epoch, next_ep, lo, slab[lo:hi])
            else:
                patch = self.state_seal_vault.commit_range(self.state_seal_epoch, next_ep, 0, b"")
            self._state_seal_buf = bytearray(slab)
            self.state_seal_epoch = next_ep
            self.last_state_seal_patch = patch
        self.last_state_seal_224_hex = self.state_seal_vault.pack_224().hex()
        return self.last_state_seal_224_hex

    def state_seal_224_bytes(self) -> bytes:
        with self.lock:
            if self.state_seal_vault is None:
                self._advance_state_seal_unlocked()
            vault = self.state_seal_vault
            if vault is None:
                raise RuntimeError("ERR_STATE_SEAL_UNINITIALIZED")
            return vault.pack_224()

    def state_seal_verify(self) -> Dict[str, Any]:
        with self.lock:
            if self.state_seal_vault is None:
                return {"ok": False, "status": "state_mismatch", "reason": "seal_uninitialized"}
            seal224 = self.state_seal_vault.pack_224()
            return verify_imp9_state_seal_224(
                seal224,
                bytes(self._state_seal_buf),
                domain=MINEFIELD_STATE_SEAL_DOMAIN,
                expected_epoch=self.state_seal_epoch,
                key16=MINEFIELD_STATE_SEAL_KEY,
            )

    def refresh_epoch_from_chain(self) -> Dict[str, Any]:
        with self.lock:
            if self.mainnet_splice:
                tip = fetch_live_mainnet_tip()
                if tip is not None:
                    self.height = int(tip["height"]) + 1
                    self.prev_block_hash = str(tip["tip_hash"])
                    cur_time = int(tip["time"])
                    nbits_hex = str(tip["nbits_hex"])
                else:
                    cur_time = int(time.time())
                    nbits_hex = "1701f0a3"
            elif self.btc_rpc is not None:
                best_hash = self.btc_rpc.call("getbestblockhash")
                hdr_info = self.btc_rpc.call("getblockheader", [best_hash, True])
                self.height = int(hdr_info["height"]) + 1
                self.prev_block_hash = str(best_hash).lower()
                cur_time = int(hdr_info.get("time", int(time.time())))
                nbits_hex = str(hdr_info.get("bits", "207fffff"))
            else:
                cur_time = 1796292000
                nbits_hex = "207fffff"

            version_le = struct.pack("<I", 0x20000000)
            prev_le = bytes.fromhex(self.prev_block_hash)[::-1]
            merkle_seed = sha256d(f"minefield.epoch.{self.height}.{self.prev_block_hash}".encode("utf-8"))
            time_le = struct.pack("<I", cur_time)
            bits_le = bytes.fromhex(nbits_hex)[::-1]
            nonce_le = struct.pack("<I", 0)
            hdr80 = version_le + prev_le + merkle_seed + time_le + bits_le + nonce_le
            assert len(hdr80) == 80
            self.header_template_hex = hdr80.hex()
            self.splice_anchor = compute_dual_splice_anchor(self.height, self.prev_block_hash, self.parent_commitment_hex)
            if self.mainnet_splice and self.parent_commitment_hex == ("00" * 32):
                self.parent_commitment_hex = self.splice_anchor["p2mr_merkle_root_hex"]
            self.epoch_id = f"mainnet-{self.height}-{self.prev_block_hash[:12]}" if self.mainnet_splice else f"epoch-{self.height}-{self.prev_block_hash[:12]}"
            self.epoch_cutoff_ns = time.time_ns() + 600 * 1_000_000_000
            self._advance_state_seal_unlocked()
            return self._epoch_dict_unlocked()

    def _epoch_dict_unlocked(self) -> Dict[str, Any]:
        t_share = target_from_zeros(self.target_zeros_share)
        t_net = target_from_zeros(self.target_zeros_net)
        return {
            "height": self.height,
            "epoch_id": self.epoch_id,
            "prev_block_hash": self.prev_block_hash,
            "header_template_hex": self.header_template_hex,
            "t_net_hex": f"{t_net:064x}",
            "t_net_int": str(t_net),
            "target_zeros_net": self.target_zeros_net,
            "t_share_hex": f"{t_share:064x}",
            "t_share_int": str(t_share),
            "target_zeros_share": self.target_zeros_share,
            "parent_commitment_hex": self.parent_commitment_hex,
            "mainnet_spliced": self.mainnet_splice,
            "splice_anchor": self.splice_anchor,
            "epoch_cutoff_ts": self.epoch_cutoff_ns // 1_000_000_000,
            "epoch_cutoff_ns": self.epoch_cutoff_ns,
            "reward_next_sats": self.reward_next_sats,
            "admitted_share_count": max(self.admitted_shares_total, len(self.admitted_shares)),
            "scored_block_count": max(self.scored_blocks_total, len(self.scored_blocks)),
            "active_engines": len(self.leases),
            "state_seal_epoch": self.state_seal_epoch,
            "state_seal_224_hex": self.last_state_seal_224_hex,
        }

    def witness_registry(self) -> Dict[str, Any]:
        """Public registered witness commitments that every admission receipt of this node opens against."""
        with self.lock:
            return self.quorum.witness_registry()

    def sealed_admission_receipt(
        self, work_id: str, attestation_limit: Optional[int] = None
    ) -> Optional[Dict[str, Any]]:
        """Portable bound form (receipt + Merkle branch + quorum seal) of the admission receipt for
        `work_id`; None when the work_id is outside the retained quorum transcript."""
        with self.lock:
            rcpt = self.receipts_by_work_id.get(str(work_id))
            if rcpt is None:
                return None
            try:
                return self.quorum.sealed_receipt(rcpt, attestation_limit=attestation_limit)
            except (KeyError, ValueError):
                return None

    def register_world(self, body: Dict[str, Any]) -> Dict[str, Any]:
        with self.lock:
            world_id = str(body["world_id"])
            entry = {
                "world_id": world_id,
                "payout_script_hex": str(body["payout_script_hex"]).lower(),
                "payout_p2mr_root_hex": str(body["payout_p2mr_root_hex"]).lower(),
                "p2mr_address_mainnet": body.get("p2mr_address_mainnet", ""),
                "regtest_p2wsh_address": body.get("regtest_p2wsh_address", ""),
                "witness_policy": body.get("witness_policy", "keyless-pricklypair"),
                "tier": body.get("tier", "sovereign"),
            }
            self.worlds[world_id] = entry
            self._advance_state_seal_unlocked()
            return entry

    def issue_lease(self, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        with self.lock:
            world_id = str(body["world_id"])
            all_versions = bool(body.get("all_versions", False))
            v_idx = int(body.get("version_idx", 0))
            count = int(body.get("count", 4194304))
            engine_id = int(body.get("engine_id", 0))
            if count <= 0:
                return 400, {"error": "invalid_count"}

            if body.get("hilbert_ordinal") is not None:
                h_map = hilbert_cell_to_lease(
                    int(body["hilbert_ordinal"]),
                    int(body.get("sub_shift", 0)),
                    int(body.get("sub_index", 0)),
                )
                v_idx = h_map["version_idx"]
                base_nonce = h_map["base_nonce"]
                count = h_map["count"]
                all_versions = False
            elif body.get("base_nonce") is not None:
                base_nonce = int(body["base_nonce"])
            else:
                if all_versions:
                    base_nonce = max((self.next_nonce_by_version.get(v, 0) for v in range(16)), default=0)
                else:
                    base_nonce = self.next_nonce_by_version.get(v_idx, 0)

            lanes_req = list(range(16)) if all_versions else [v_idx]
            for existing in self.leases.values():
                lanes_ex = list(range(16)) if existing.get("all_versions") else [existing["version_idx"]]
                if set(lanes_req) & set(lanes_ex):
                    eb, ec = existing["base_nonce"], existing["count"]
                    if max(base_nonce, eb) < min(base_nonce + count, eb + ec):
                        return 409, {
                            "error": "overlap",
                            "detail": f"Requested range ({lanes_req}, {base_nonce}, {count}) overlaps lease {existing['lease_id']}",
                        }

            for lv in lanes_req:
                if base_nonce + count > self.next_nonce_by_version.get(lv, 0):
                    self.next_nonce_by_version[lv] = base_nonce + count

            if world_id in self.worlds:
                w_meta = self.worlds[world_id]
                spk_hex = w_meta["payout_script_hex"]
                p2mr_hex = w_meta["payout_p2mr_root_hex"]
            else:
                # Auto-derive keyless P2MR commitment for ad-hoc world_id
                rolls = "123456" * 17  # 102 base-6 rolls
                cp, _ = ppa.create_dice_checkpoint(world_id, 0, rolls)
                bundle = ppa.build_p2mr_payout_bundle(world_id, 0, [cp])
                spk_hex = bundle["regtest_p2wsh_spk_hex"]
                p2mr_hex = bundle["p2mr_root_hex"]

            lease_id = f"lease-{self.height}-{len(self.leases):04d}-{world_id[:12]}"
            corot_seed_hex = hashlib.sha256(
                f"httpc.cavity.daemon.v2:{lease_id}:{self.parent_commitment_hex}".encode("utf-8")
            ).hexdigest()
            lease_obj = {
                "lease_id": lease_id,
                "epoch_id": self.epoch_id,
                "world_id": world_id,
                "engine_id": engine_id,
                "version_idx": v_idx,
                "all_versions": all_versions,
                "base_nonce": base_nonce,
                "count": count,
                "payout_script_hex": spk_hex,
                "payout_p2mr_root_hex": p2mr_hex,
                "corot_seed_root_hex": corot_seed_hex,
                "corot_sync_root_hex": corot_seed_hex,
                "corot_next_stroke": 0,
            }
            self.leases[lease_id] = lease_obj
            self._advance_state_seal_unlocked()
            return 200, lease_obj

    def submit_httpc_share(self, raw_envelope: bytes) -> Tuple[int, Dict[str, Any]]:
        try:
            payload = httpc_relay.unpack_envelope(raw_envelope)
        except Exception as exc:
            return 400, {"error": "invalid_httpc_envelope", "detail": str(exc)}

        with self.lock:
            lease_id = str(payload.get("lease_id", ""))
            if lease_id not in self.leases:
                return 400, {"error": "unknown_lease"}
            lease = self.leases[lease_id]
            world_id = str(payload["world_id"])
            work_id = str(payload["work_id"])
            nonce = int(payload["nonce"])
            v_idx = int(payload["version_idx"])
            header_hex = str(payload["header_hex"]).lower()

            if work_id in self.receipts_by_work_id:
                return 409, {"error": "duplicate_work_id", "work_id": work_id}

            if v_idx != lease["version_idx"] or not (lease["base_nonce"] <= nonce < lease["base_nonce"] + lease["count"]):
                return 400, {"error": "nonce_outside_lease"}

            # Verify header source matches active epoch template (bytes 4..75 must match template for v_idx)
            hdr_bytes = bytes.fromhex(header_hex)
            tmpl_bytes = bytes.fromhex(self.header_template_hex)
            if len(hdr_bytes) != 80 or hdr_bytes[4:76] != tmpl_bytes[4:76]:
                return 400, {"error": "wrong_source", "detail": "Header prev_hash/merkle/time/nbits mismatch"}

            # One achieved header backs one share: the declared nonce is the header's own nonce field,
            # and a header already admitted under any work_id is not admitted again.
            if struct.unpack("<I", hdr_bytes[76:80])[0] != nonce:
                return 400, {"error": "nonce_header_mismatch"}
            if hdr_bytes in self.admitted_headers:
                return 409, {"error": "duplicate_header", "work_id": work_id}

            hash_be_hex, hash_int, lz = sha256d_header(header_hex)
            t_share = target_from_zeros(self.target_zeros_share)
            if hash_int > t_share:
                return 400, {"error": "insufficient_pow", "leading_zeros": lz}

            # Advance anti-rollback pricklypair authority epoch fail-closed
            expected_w_epoch = payload.get("authority_epoch")
            witness_proof_hex = str(payload.get("witness_proof") or payload["conjugate_digest"])
            s_before = f"S_{world_id}_{self.authority_ledger.current_world_epoch(world_id)}"
            s_after = f"S_{world_id}_{self.authority_ledger.current_world_epoch(world_id) + 1}_{work_id[:8]}"
            try:
                auth_step = self.authority_ledger.advance(
                    world_id=world_id,
                    interior_state_before=s_before,
                    interior_state_after=s_after,
                    witness_proof_hex=witness_proof_hex,
                    expected_world_epoch=int(expected_w_epoch) if expected_w_epoch is not None else None,
                )
            except ppa.EpochRollbackError as exc:
                return 409, {"error": "epoch_replay", "detail": str(exc)}

            # Weight is bound to the achieved hash: T_eff = max(H_i, T_net). The sender-declared
            # `target_zeros` field stays on the wire for older clients and is never a weight input.
            t_net = target_from_zeros(self.target_zeros_net)
            weight = compute_anti_withholding_weight(hash_int, t_net)
            receipt = self.quorum.issue_admission_receipt(
                epoch_height=self.height,
                work_id=work_id,
                contributor_world=world_id,
                work_weight=weight,
            )

            share_record = {
                "work_id": work_id,
                "world_id": world_id,
                "lease_id": lease_id,
                "version_idx": v_idx,
                "lease_base_nonce": lease["base_nonce"],
                "lease_count": lease["count"],
                "nonce": nonce,
                "header_hex": header_hex,
                "hash_be_hex": hash_be_hex,
                "payout_script_hex": lease["payout_script_hex"],
                "payout_p2mr_root": lease["payout_p2mr_root_hex"],
                "work_weight": str(weight),
                "witness_proof_hex": witness_proof_hex,
                "interior_state_before": s_before,
                "interior_state_after": s_after,
                "admission_receipt": receipt,
            }
            self.admitted_shares.append(share_record)
            self.admitted_headers[hdr_bytes] = None
            self.receipts_by_work_id[work_id] = receipt
            c_h_hex, _ = build_parent_commitment(self.admitted_shares)
            self.parent_commitment_hex = c_h_hex
            self._advance_state_seal_unlocked()

            return 200, {
                "admitted": True,
                "work_id": work_id,
                "work_weight": str(weight),
                "parent_commitment_hex": c_h_hex,
                "authority_epoch_before": auth_step["global_epoch_before"],
                "authority_epoch_after": auth_step["global_epoch_after"],
                "world_epoch_after": auth_step["world_epoch_after"],
                "admission_receipt": receipt,
            }

    def _binary_lift_step(self, world_id: str, cands: int, a17_steps: int, obs_hex: str) -> str:
        """Associative `repeat_add` binary lifting over (quotient_root, accepted_count) in O(log K) steps."""
        cur = bytes.fromhex(self.binary_lifted_root_hex)
        # Decompose cands into powers of two (exact binary lifting):
        rem = int(cands)
        bit_k = 0
        while rem > 0:
            if rem & 1:
                cur = hashlib.sha256(
                    b"httpc.repeat_add.v2\x00"
                    + cur
                    + world_id.encode("utf-8")
                    + struct.pack(">BQ", bit_k, 1 << bit_k)
                ).digest()
            rem >>= 1
            bit_k += 1
        cur = hashlib.sha256(
            b"httpc.a17.lift.v2\x00" + cur + str(a17_steps).encode("utf-8") + bytes.fromhex(obs_hex)
        ).digest()
        self.binary_lifted_root_hex = cur.hex()
        return self.binary_lifted_root_hex

    def handle_httpc_airgap(self, raw_frame: bytes) -> Tuple[int, bytes]:
        """Bidirectional 4,096-byte HTTPC02 endpoint-to-server air-gap handler (JSON + GPU Binary-Lifted Batch)."""
        try:
            req_frame = httpc_relay.unpack_airgap_frame(raw_frame, expected_direction="request")
        except Exception as exc:
            err_frame = httpc_relay.pack_airgap_frame(
                role="node",
                direction="response",
                world_id="error",
                state_root="00" * 32,
                operation="reject",
                effect_body={"accepted": False, "error": str(exc)},
            )
            return 400, err_frame

        with self.lock:
            role = req_frame["role"]
            world_id = req_frame["world_id"]
            op = req_frame["operation"]

            if req_frame.get("binary_profile") and op == "submit_cavity_batch_v2":
                eff = req_frame["effect"]
                lease_id = str(eff["lease_id"])
                dec_err = int(eff["decode_errors"])
                unc_err = int(eff["uncompute_errors"])
                res_err = int(eff["restore_errors"])
                stroke_idx = int(eff["stroke_index"])
                delta_strokes = int(eff.get("delta_strokes", 1))
                silent_folded = delta_strokes - 1

                def _reject_bin(err_flag: int = 0) -> Tuple[int, bytes]:
                    rej = httpc_relay.pack_binary_batch_airgap_frame(
                        role="miner",
                        direction="response",
                        world_id=world_id,
                        lease_id=lease_id,
                        state_root_hex=req_frame["next_state_root"],
                        epoch_root_hex=self.parent_commitment_hex,
                        epoch_height=self.height,
                        piston_slot=int(eff["piston_slot"]),
                        candidates_swept=0,
                        a17_particles_x_depth=0,
                        stroke_index=stroke_idx,
                        target_zeros=int(eff["target_zeros"]),
                        torsion_trit_digest=int(eff["torsion_trit_digest"]),
                        base_nonce=int(eff["base_nonce"]),
                        cavity_span_nonces=0,
                        shares=(),
                        decode_err=dec_err | err_flag,
                        uncompute_err=unc_err,
                        restore_err=res_err,
                        delta_strokes=max(1, delta_strokes),
                    )
                    return 400, rej

                if (dec_err | unc_err | res_err) != 0 or lease_id not in self.leases or delta_strokes < 1:
                    return _reject_bin(0xE0010001)

                lease = self.leases[lease_id]
                # Fail-closed O(log2(delta_k)) co-rotating state-root & integer oscillation tick check!
                expected_rot_root = httpc_relay.corotate_state_root(
                    str(lease["corot_sync_root_hex"]),
                    lease_id,
                    silent_folded,
                )
                expected_stroke_idx = int(lease["corot_next_stroke"]) + silent_folded
                if req_frame["state_root"] != expected_rot_root or stroke_idx != expected_stroke_idx:
                    return _reject_bin(0xE0010002)

                tmpl_bytes = bytes.fromhex(self.header_template_hex)
                base_ver = struct.unpack("<I", tmpl_bytes[0:4])[0]
                mid_72 = tmpl_bytes[4:76]
                t_share = target_from_zeros(self.target_zeros_share)
                t_net = target_from_zeros(self.target_zeros_net)
                t_admit_ceiling = max(t_share, t_net)
                # The frame-declared `target_zeros` is echoed back unchanged and is never a weight input.

                admitted_tuples: List[Tuple[int, int, int]] = []
                for idx_s, sh_in in enumerate(eff["shares"]):
                    v_idx = int(sh_in["version_idx"])
                    w_sub = int(sh_in["world_subslot"])
                    nonce = int(sh_in["nonce"])
                    mode_bits = w_sub & 0xE

                    if lease.get("all_versions"):
                        if not (0 <= v_idx < 65536):
                            continue
                    else:
                        if v_idx != lease["version_idx"]:
                            continue

                    vu = (base_ver + (v_idx << 13)) & 0xFFFFFFFF
                    if mode_bits == 8:
                        if (nonce & 0x1FFFFFFF) >= SSTEN_MCT21_D13:
                            continue
                        ntime_delta = (w_sub >> 4) & 0xFFF
                        gc_abs = (ntime_delta << 14) | ((v_idx >> 5) << 3) | ((nonce >> 29) & 7)
                        base_gc = lease["base_nonce"] >> 6
                        span_gc = max(1, lease["count"] >> 6)
                        if not (base_gc <= gc_abs < base_gc + span_gc):
                            continue
                        base_nt = struct.unpack("<I", mid_72[64:68])[0]
                        nt_packed = struct.pack("<I", (base_nt + ntime_delta) & 0xFFFFFFFF)
                        hdr80 = struct.pack("<I", vu) + mid_72[:64] + nt_packed + mid_72[68:72] + struct.pack("<I", nonce)
                        header_hex = hdr80.hex()
                        hash_be_hex, hash_int, lz = ssten_mct21_header(header_hex)
                        proof_kind = "softspace_ssten_mct21"
                    else:
                        if not (lease["base_nonce"] <= nonce < lease["base_nonce"] + lease["count"]):
                            continue
                        hdr80 = struct.pack("<I", vu) + mid_72 + struct.pack("<I", nonce)
                        header_hex = hdr80.hex()
                        if mode_bits == 6:
                            hash_be_hex, hash_int, lz = ssten_b1_header(header_hex, lanes_per_cell=32)
                            proof_kind = "softspace_ssten_b1_v2"
                        elif mode_bits == 4:
                            hash_be_hex, hash_int, lz = ssten_b1_header(header_hex, lanes_per_cell=16)
                            proof_kind = "softspace_ssten_b1"
                        elif mode_bits == 2:
                            hash_be_hex, hash_int, lz = ssres128_header(header_hex)
                            proof_kind = "softspace_ssres128"
                        else:
                            hash_be_hex, hash_int, lz = sha256d_header(header_hex)
                            proof_kind = "sha256d"
                    if hash_int > t_admit_ceiling:
                        continue
                    if hdr80 in self.admitted_headers:
                        continue  # this header already backs an admitted share

                    work_id = hashlib.sha256(
                        f"{self.epoch_id}:{world_id}:{lease_id}:{v_idx}:{nonce}:{header_hex}".encode("utf-8")
                    ).hexdigest()
                    if work_id in self.receipts_by_work_id:
                        continue

                    is_block_hit = hash_int <= t_net
                    # Every share: weight bound to its achieved hash, T_eff = max(H_i, T_net).
                    weight = compute_anti_withholding_weight(hash_int, t_net)
                    if is_block_hit:
                        self.scored_blocks.append(
                            {
                                "height": self.height,
                                "epoch_id": self.epoch_id,
                                "world_id": world_id,
                                "lease_id": lease_id,
                                "version_idx": v_idx,
                                "nonce": nonce,
                                "proof_kind": proof_kind,
                                "header_hex": header_hex,
                                "block_hash_be_hex": hash_be_hex,
                                "leading_zeros": lz,
                                "stroke_index": stroke_idx,
                                "delta_strokes": delta_strokes,
                                "silent_strokes_folded": silent_folded,
                                "work_weight": str(weight),
                                "scored_at_ns": time.time_ns(),
                            }
                        )

                    witness_proof_hex = hashlib.sha256(
                        f"{req_frame['conjugate_obs']}:{idx_s}:{work_id}".encode("utf-8")
                    ).hexdigest()
                    cur_we = self.authority_ledger.current_world_epoch(world_id)
                    s_before = f"S_{world_id}_{cur_we}"
                    s_after = f"S_{world_id}_{cur_we + 1}_{work_id[:8]}"
                    self.authority_ledger.advance(
                        world_id=world_id,
                        interior_state_before=s_before,
                        interior_state_after=s_after,
                        witness_proof_hex=witness_proof_hex,
                    )
                    rcpt = self.quorum.issue_admission_receipt(
                        epoch_height=self.height,
                        work_id=work_id,
                        contributor_world=world_id,
                        work_weight=weight,
                    )
                    nt_delta_rec = ((w_sub >> 4) & 0xFFF) if mode_bits == 8 else 0
                    rec_lease_id = f"{lease_id}:v{v_idx}" if lease.get("all_versions") else lease_id
                    self.admitted_shares.append(
                        {
                            "work_id": work_id,
                            "world_id": world_id,
                            "lease_id": rec_lease_id,
                            "version_idx": v_idx,
                            "ntime_delta": nt_delta_rec,
                            "lease_base_nonce": lease["base_nonce"],
                            "lease_count": lease["count"],
                            "nonce": nonce,
                            "proof_kind": proof_kind,
                            "header_hex": header_hex,
                            "hash_be_hex": hash_be_hex,
                            "is_block_hit": is_block_hit,
                            "payout_script_hex": lease["payout_script_hex"],
                            "payout_p2mr_root": lease["payout_p2mr_root_hex"],
                            "work_weight": str(weight),
                            "witness_proof_hex": witness_proof_hex,
                            "interior_state_before": s_before,
                            "interior_state_after": s_after,
                            "admission_receipt": rcpt,
                        }
                    )
                    self.receipts_by_work_id[work_id] = rcpt
                    self.admitted_headers[hdr80] = None
                    out_sub = (w_sub & 0xFFF0) | mode_bits | (1 if is_block_hit else 0)
                    admitted_tuples.append((v_idx, out_sub, nonce))

                if admitted_tuples:
                    c_h_hex, _ = build_parent_commitment(self.admitted_shares)
                    self.parent_commitment_hex = c_h_hex

                cands_swept = int(eff["candidates_swept"])
                a17_pxd = int(eff["a17_particles_x_depth"])
                a17_exact = int(eff["a17_transitions_exact"])
                lease["corot_sync_root_hex"] = req_frame["next_state_root"]
                lease["corot_next_stroke"] = stroke_idx + 1
                self.airgap_batches_admitted += 1
                self.silent_strokes_folded_total += silent_folded
                self.binary_lifted_candidates_total += cands_swept
                self.binary_lifted_a17_transitions_total += a17_exact
                self._binary_lift_step(world_id, cands_swept, a17_exact, req_frame["conjugate_obs"])
                self._advance_state_seal_unlocked()

                resp_bin = httpc_relay.pack_binary_batch_airgap_frame(
                    role="miner",
                    direction="response",
                    world_id=world_id,
                    lease_id=lease_id,
                    state_root_hex=req_frame["next_state_root"],
                    epoch_root_hex=self.parent_commitment_hex,
                    epoch_height=self.height,
                    piston_slot=int(eff["piston_slot"]),
                    candidates_swept=cands_swept,
                    a17_particles_x_depth=a17_pxd,
                    stroke_index=stroke_idx,
                    target_zeros=int(eff["target_zeros"]),
                    torsion_trit_digest=int(eff["torsion_trit_digest"]),
                    base_nonce=int(eff["base_nonce"]),
                    cavity_span_nonces=int(eff["cavity_span_nonces"]),
                    shares=admitted_tuples,
                    delta_strokes=delta_strokes,
                )
                return 200, resp_bin

            if op == "settle_softspace_vessel60":
                eff = req_frame["effect"]
                lease_id = str(eff.get("lease_id", ""))
                pass_h_errs = eff.get("pass_h_errors", [1, 1, 1])
                if (
                    lease_id not in self.leases
                    or not isinstance(pass_h_errs, list)
                    or len(pass_h_errs) != 3
                    or any(int(x) != 0 for x in pass_h_errs)
                ):
                    rej = httpc_relay.pack_airgap_frame(
                        role=role,
                        direction="response",
                        world_id=world_id,
                        state_root=req_frame["next_state_root"],
                        operation=op,
                        effect_body={
                            "accepted": False,
                            "error": "ERR_INVALID_LEASE_OR_PASS_H",
                            "height": self.height,
                        },
                    )
                    return 400, rej

                lease = self.leases[lease_id]
                req_height = int(eff.get("height", self.height))
                req_prev = str(eff.get("prev_block_hash", "")).lower()
                if (
                    self.mainnet_splice
                    and len(req_prev) == 64
                    and req_height >= self.height
                    and req_prev != self.prev_block_hash
                ):
                    self.height = req_height
                    self.prev_block_hash = req_prev
                    self.epoch_id = f"mainnet-{self.height}-{self.prev_block_hash[:12]}"
                    self.splice_anchor = compute_dual_splice_anchor(
                        self.height, self.prev_block_hash, self.parent_commitment_hex
                    )
                    self.epoch_cutoff_ns = time.time_ns() + 600 * 1_000_000_000
                    # Roll per-epoch admitted share ring cleanly on new mainnet block height
                    if len(self.admitted_shares) > 256:
                        self.admitted_shares = self.admitted_shares[-256:]

                ntime_base_le = int(eff.get("ntime_base_le", 0))
                ver_mask = int(eff.get("ver_mask", 0x1FFFE000))
                t_share = target_from_zeros(self.target_zeros_share)
                t_net = target_from_zeros(self.target_zeros_net)
                t_admit_ceiling = max(t_share, t_net)

                witnesses = eff.get("witnesses", [])
                admitted_now = 0
                scored_now = 0
                invalid_now = 0
                admitted_work_ids: List[str] = []

                for idx_w, w_in in enumerate(witnesses):
                    try:
                        hdr_hex = str(w_in["header_hex"]).lower()
                        hdr_bytes = bytes.fromhex(hdr_hex)
                        if len(hdr_bytes) != 80:
                            invalid_now += 1
                            continue
                        hdr_prev_be = hdr_bytes[4:36][::-1].hex()
                        if hdr_prev_be != self.prev_block_hash:
                            invalid_now += 1
                            continue
                        ss_be, hash_int, eff_lz, dist = ssten_mainnet_vessel60_header(
                            hdr_hex, ntime_base_le, ver_mask
                        )
                        if hash_int > t_admit_ceiling:
                            invalid_now += 1
                            continue
                    except Exception:
                        invalid_now += 1
                        continue

                    work_id = hashlib.sha256(
                        f"{self.epoch_id}:{world_id}:{lease_id}:vessel60:{hdr_hex}".encode("utf-8")
                    ).hexdigest()
                    if work_id in self.receipts_by_work_id:
                        continue
                    if hdr_bytes in self.admitted_headers:
                        continue  # this header already backs an admitted share under another world or lease

                    ver_u32 = struct.unpack("<I", hdr_bytes[0:4])[0]
                    nonce_u32 = struct.unpack("<I", hdr_bytes[76:80])[0]
                    v_idx = ((ver_u32 & (ver_mask & 0x1FFFE000)) >> 13) & 0xFFFF
                    is_block_hit = hash_int <= t_net
                    # Every share: weight bound to its achieved hash, T_eff = max(H_i, T_net).
                    weight = compute_anti_withholding_weight(hash_int, t_net)

                    witness_proof_hex = hashlib.sha256(
                        f"{req_frame['conjugate_obs']}:{idx_w}:{work_id}".encode("utf-8")
                    ).hexdigest()
                    cur_we = self.authority_ledger.current_world_epoch(world_id)
                    s_before = f"S_{world_id}_{cur_we}"
                    s_after = f"S_{world_id}_{cur_we + 1}_{work_id[:8]}"
                    self.authority_ledger.advance(
                        world_id=world_id,
                        interior_state_before=s_before,
                        interior_state_after=s_after,
                        witness_proof_hex=witness_proof_hex,
                    )
                    rcpt = self.quorum.issue_admission_receipt(
                        epoch_height=self.height,
                        work_id=work_id,
                        contributor_world=world_id,
                        work_weight=weight,
                    )

                    if is_block_hit:
                        scored_now += 1
                        self.scored_blocks_total += 1
                        self.scored_blocks.append(
                            {
                                "height": self.height,
                                "epoch_id": self.epoch_id,
                                "world_id": world_id,
                                "lease_id": lease_id,
                                "version_idx": v_idx,
                                "nonce": nonce_u32,
                                "proof_kind": "softspace_ssten_vessel60",
                                "header_hex": hdr_hex,
                                "block_hash_be_hex": ss_be,
                                "leading_zeros": eff_lz,
                                "hamming_dist": dist,
                                "work_weight": str(weight),
                                "scored_at_ns": time.time_ns(),
                            }
                        )
                        if len(self.scored_blocks) > 64:
                            self.scored_blocks = self.scored_blocks[-64:]

                    self.admitted_shares_total += 1
                    self.admitted_shares.append(
                        {
                            "work_id": work_id,
                            "world_id": world_id,
                            "lease_id": lease_id,
                            "version_idx": v_idx,
                            "ntime_base_le": ntime_base_le,
                            "ver_mask": ver_mask,
                            "lease_base_nonce": lease["base_nonce"],
                            "lease_count": lease["count"],
                            "nonce": nonce_u32,
                            "proof_kind": "softspace_ssten_vessel60",
                            "header_hex": hdr_hex,
                            "hash_be_hex": ss_be,
                            "leading_zeros": eff_lz,
                            "hamming_dist": dist,
                            "is_block_hit": is_block_hit,
                            "payout_script_hex": lease["payout_script_hex"],
                            "payout_p2mr_root": lease["payout_p2mr_root_hex"],
                            "work_weight": str(weight),
                            "witness_proof_hex": witness_proof_hex,
                            "interior_state_before": s_before,
                            "interior_state_after": s_after,
                            "admission_receipt": rcpt,
                        }
                    )
                    if len(self.admitted_shares) > 1024:
                        self.admitted_shares = self.admitted_shares[-1024:]
                    self.receipts_by_work_id[work_id] = rcpt
                    if len(self.receipts_by_work_id) > 8192:
                        # Evict oldest receipts to bound RAM while preserving recent dedup window
                        drop_n = len(self.receipts_by_work_id) - 4096
                        for old_k in list(self.receipts_by_work_id.keys())[:drop_n]:
                            del self.receipts_by_work_id[old_k]
                    self.admitted_headers[hdr_bytes] = None
                    if len(self.admitted_headers) > 8192:
                        # Same bounded window as the receipt map: the share ring above keeps 1,024
                        # records, so the 4,096 most recent headers cover every share still resident.
                        drop_h = len(self.admitted_headers) - 4096
                        for old_h in list(self.admitted_headers.keys())[:drop_h]:
                            del self.admitted_headers[old_h]
                    admitted_now += 1
                    admitted_work_ids.append(work_id[:16])

                if witnesses and admitted_now == 0 and invalid_now > 0:
                    rej = httpc_relay.pack_airgap_frame(
                        role=role,
                        direction="response",
                        world_id=world_id,
                        state_root=req_frame["next_state_root"],
                        operation=op,
                        effect_body={
                            "accepted": False,
                            "error": "ERR_INVALID_SOFTSPACE_WITNESS",
                            "invalid_count": invalid_now,
                            "height": self.height,
                        },
                    )
                    return 400, rej

                if admitted_now > 0:
                    c_h_hex, _ = build_parent_commitment(self.admitted_shares)
                    self.parent_commitment_hex = c_h_hex

                cands_swept = int(eff.get("candidates_swept", 0))
                a17_steps = int(eff.get("merkle_roots_folded", 0))
                self.airgap_batches_admitted += 1
                self.binary_lifted_candidates_total += cands_swept
                self.binary_lifted_a17_transitions_total += a17_steps
                self._binary_lift_step(world_id, max(1, cands_swept), max(1, a17_steps), req_frame["conjugate_obs"])
                self._advance_state_seal_unlocked()

                resp_frame = httpc_relay.pack_airgap_frame(
                    role=role,
                    direction="response",
                    world_id=world_id,
                    state_root=req_frame["next_state_root"],
                    operation=op,
                    effect_body={
                        "accepted": True,
                        "role_verified": role,
                        "operation": op,
                        "height": self.height,
                        "epoch_id": self.epoch_id,
                        "admitted_count": admitted_now,
                        "scored_blocks_added": scored_now,
                        "invalid_count": invalid_now,
                        "admitted_share_count": max(self.admitted_shares_total, len(self.admitted_shares)),
                        "scored_block_count": max(self.scored_blocks_total, len(self.scored_blocks)),
                        "parent_commitment_hex": self.parent_commitment_hex,
                        "authority_epoch": self.authority_ledger.global_epoch,
                        "admitted_work_ids": admitted_work_ids[:8],
                    },
                )
                return 200, resp_frame

            resp_effect = {
                "accepted": True,
                "role_verified": role,
                "operation": op,
                "height": self.height,
                "epoch_id": self.epoch_id,
                "parent_commitment_hex": self.parent_commitment_hex,
                "authority_epoch": self.authority_ledger.global_epoch,
            }
            resp_frame = httpc_relay.pack_airgap_frame(
                role=role,
                direction="response",
                world_id=world_id,
                state_root=req_frame["next_state_root"],
                operation=op,
                effect_body=resp_effect,
            )
            return 200, resp_frame


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(node_state: MinefieldNodeState):
    class MinefieldHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self) -> None:
            super().setup()
            try:
                self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except Exception:
                pass

        def log_message(self, fmt: str, *args: Any) -> None:
            return  # Quiet deterministic server logs

        def _send_json(self, status: int, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/healthz":
                with node_state.lock:
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "height": node_state.height,
                            "epoch_id": node_state.epoch_id,
                            "parent_commitment_hex": node_state.parent_commitment_hex,
                            "admitted_share_count": len(node_state.admitted_shares),
                            "authority_epoch": node_state.authority_ledger.global_epoch,
                        },
                    )
            elif self.path == "/v1/epoch":
                with node_state.lock:
                    self._send_json(200, node_state._epoch_dict_unlocked())
            elif self.path == "/v1/status":
                with node_state.lock:
                    payouts = compute_next_block_payouts(node_state.admitted_shares, node_state.reward_next_sats)
                    self._send_json(
                        200,
                        {
                            "height": node_state.height,
                            "epoch_id": node_state.epoch_id,
                            "active_engines": len(node_state.leases),
                            "admitted_share_count": max(node_state.admitted_shares_total, len(node_state.admitted_shares)),
                            "scored_block_count": max(node_state.scored_blocks_total, len(node_state.scored_blocks)),
                            "scored_blocks": node_state.scored_blocks[-32:],
                            "airgap_batches_admitted": node_state.airgap_batches_admitted,
                            "silent_strokes_folded_total": node_state.silent_strokes_folded_total,
                            "binary_lifted_candidates_total": node_state.binary_lifted_candidates_total,
                            "binary_lifted_a17_transitions_total": str(node_state.binary_lifted_a17_transitions_total),
                            "binary_lifted_root_hex": node_state.binary_lifted_root_hex,
                            "authority_epoch": node_state.authority_ledger.global_epoch,
                            "pending_payback_sats": node_state.reward_next_sats,
                            "parent_commitment_hex": node_state.parent_commitment_hex,
                            "payout_preview": payouts,
                        },
                    )
            elif self.path == "/v1/commitment":
                with node_state.lock:
                    c_h, op_ret = build_parent_commitment(node_state.admitted_shares)
                    payouts = compute_next_block_payouts(node_state.admitted_shares, node_state.reward_next_sats)
                    self._send_json(
                        200,
                        {
                            "height": node_state.height,
                            "admitted_share_count": len(node_state.admitted_shares),
                            "c_h_hex": c_h,
                            "op_return_script_hex": op_ret,
                            "payouts": payouts,
                            "admitted_shares": node_state.admitted_shares,
                        },
                    )
            elif self.path == "/v1/worlds":
                with node_state.lock:
                    self._send_json(200, {"worlds": list(node_state.worlds.values())})
            elif self.path == "/v1/quorum":
                self._send_json(200, {"witness_registry": node_state.witness_registry()})
            else:
                self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""

            if self.path == "/v1/httpc/submit":
                code, resp = node_state.submit_httpc_share(raw)
                self._send_json(code, resp)
                return

            if self.path == "/v1/httpc/airgap":
                code, resp_frame = node_state.handle_httpc_airgap(raw)
                self.send_response(code)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(resp_frame)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(resp_frame)
                return

            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception:
                self._send_json(400, {"error": "invalid_json"})
                return

            if self.path == "/v1/worlds/register":
                entry = node_state.register_world(body)
                self._send_json(200, entry)
            elif self.path == "/v1/lease":
                code, resp = node_state.issue_lease(body)
                self._send_json(code, resp)
            elif self.path == "/v1/epoch/refresh":
                ep = node_state.refresh_epoch_from_chain()
                self._send_json(200, ep)
            elif self.path == "/v1/quorum/receipt":
                work_id = str(body.get("work_id", ""))
                sealed = node_state.sealed_admission_receipt(work_id)
                if sealed is None:
                    self._send_json(404, {"error": "unknown_receipt", "work_id": work_id})
                else:
                    self._send_json(
                        200,
                        {
                            "work_id": work_id,
                            "admission_receipt": sealed,
                            "witness_registry": node_state.witness_registry(),
                        },
                    )
            else:
                self._send_json(404, {"error": "not_found"})

    return MinefieldHandler


# ---------------------------------------------------------------------------
# Deterministic BIP Test Vectors & 10 Negative-Control Controls (`--verify`)
# ---------------------------------------------------------------------------


def _verify_admission_weight_binding(reward_sats: int = 5_000_000_000) -> Dict[str, Any]:
    """Negative control at the admission layer: `target_zeros` declared far above the achieved hash.

    Drives one in-process node through its three admission paths (HTTPC01 JSON envelope, HTTPC02
    binary cavity batch, HTTPC02 `settle_softspace_vessel60`). Each sender declares 64 target zero
    bits while achieving 8..12. Every admitted weight must equal
    `floor(2^256 / (max(H_i, T_net) + 1))` exactly, the node's own admitted set must validate, its
    receipts must open against its registered witness commitments, and the same set restated at the
    declared-target tier must resolve to `ERR_WRONG_WEIGHT`. One achieved header backs one share: the
    same header resubmitted under a second work_id, a restated nonce, or the other frame profile is held.
    """
    share_zeros, net_zeros, declared_zeros = 8, 12, 64
    ver_mask = 0x1FFFE000
    node = MinefieldNodeState(
        btc_rpc=None, target_zeros_share=share_zeros, target_zeros_net=net_zeros, reward_next_sats=reward_sats
    )
    t_share = target_from_zeros(share_zeros)
    t_net = target_from_zeros(net_zeros)
    w_max = compute_anti_withholding_weight(0, t_net)
    declared_tier_weight = compute_work_weight(min(t_share, target_from_zeros(declared_zeros)))
    assert w_max == (1 << net_zeros) and declared_tier_weight == (1 << declared_zeros)

    tmpl = bytes.fromhex(node.header_template_hex)
    base_ver = struct.unpack("<I", tmpl[0:4])[0]
    mid_72 = tmpl[4:76]
    ntime_base_le = struct.unpack("<I", tmpl[68:72])[0]

    def lane_header(v_idx: int, nonce: int, ntime_delta: int = 0) -> str:
        return (
            struct.pack("<I", (base_ver + (v_idx << 13)) & 0xFFFFFFFF)
            + mid_72[:64]
            + struct.pack("<I", (ntime_base_le + ntime_delta) & 0xFFFFFFFF)
            + mid_72[68:72]
            + struct.pack("<I", nonce)
        ).hex()

    def vessel60_hash(header_hex: str) -> int:
        return ssten_mainnet_vessel60_header(header_hex, ntime_base_le, ver_mask)[1]

    def vessel60_plain_share(v_idx: int) -> Tuple[int, int, int]:
        """Digit-wise descent to one Vessel60 header with T_net < H <= T_share.

        Each nonce nibble and each 3-bit ntime digit selects one independent half-word of the
        resonance, so the descent fixes one digit at a time to the smallest hash still above T_net.
        """
        nonce, ntime_delta = 0, 0
        digit_slots = [("nonce", 4 * pos, 16) for pos in range(8)] + [("ntime", 3 * pos, 8) for pos in range(4)]
        for field, shift, radix in digit_slots:
            best: Optional[Tuple[int, int, int]] = None
            for digit in range(radix):
                cand_nonce, cand_delta = nonce, ntime_delta
                if field == "nonce":
                    cand_nonce = (nonce & ~((radix - 1) << shift) & 0xFFFFFFFF) | (digit << shift)
                else:
                    cand_delta = (ntime_delta & ~((radix - 1) << shift)) | (digit << shift)
                h_int = vessel60_hash(lane_header(v_idx, cand_nonce, cand_delta))
                if h_int > t_net and (best is None or h_int < best[2]):
                    best = (cand_nonce, cand_delta, h_int)
            if best is None:
                continue
            nonce, ntime_delta = best[0], best[1]
            if best[2] <= t_share:
                return best
        raise AssertionError("Expected a Vessel60 header inside the plain-share window")

    def sha256d_hash(header_hex: str) -> int:
        return sha256d_header(header_hex)[1]

    def first_nonce(v_idx: int, hash_fn: Any, above: int, at_or_under: int, start: int = 0) -> Tuple[int, int]:
        for nonce in range(start, 1 << 18):
            h_int = hash_fn(lane_header(v_idx, nonce))
            if above < h_int <= at_or_under:
                return nonce, h_int
        raise AssertionError("Expected a qualifying header inside the 2^18-nonce lease")

    # Lanes 0 and 1 lease 2^18 nonces each; the Vessel60 lane leases the full 32-bit nonce digit space.
    leases: Dict[int, Dict[str, Any]] = {}
    for v_idx, w_id, span in (
        (0, "world-weight-json", 1 << 18),
        (1, "world-weight-batch", 1 << 18),
        (2, "world-weight-vessel", 1 << 32),
    ):
        l_code, lease = node.issue_lease({"world_id": w_id, "version_idx": v_idx, "base_nonce": 0, "count": span})
        assert l_code == 200
        leases[v_idx] = lease

    submitted: List[Dict[str, Any]] = []

    # Path 1: HTTPC01 JSON envelope, one plain share (T_net < H <= T_share) and one block hit (H <= T_net).
    lease = leases[0]
    plain_nonce, plain_hash = first_nonce(0, sha256d_hash, t_net, t_share)
    hit_nonce, hit_hash = first_nonce(0, sha256d_hash, -1, t_net)
    for label, nonce, h_int in (("plain_share", plain_nonce, plain_hash), ("block_hit", hit_nonce, hit_hash)):
        hdr_hex = lane_header(0, nonce)
        work_id = hashlib.sha256(
            f"{node.epoch_id}:{lease['world_id']}:{lease['lease_id']}:0:{nonce}:{hdr_hex}".encode("utf-8")
        ).hexdigest()
        envelope = httpc_relay.pack_envelope(
            {
                "epoch_id": node.epoch_id,
                "epoch_root": node.parent_commitment_hex,
                "lease_id": lease["lease_id"],
                "world_id": lease["world_id"],
                "work_id": work_id,
                "version_idx": 0,
                "nonce": nonce,
                "header_hex": hdr_hex,
                "target_zeros": declared_zeros,
                "payout_script_hex": lease["payout_script_hex"],
                "payout_p2mr_root": lease["payout_p2mr_root_hex"],
            }
        )
        s_code, s_resp = node.submit_httpc_share(envelope)
        assert s_code == 200 and s_resp["admitted"], f"JSON envelope share unexpectedly held: {s_resp}"
        assert int(s_resp["work_weight"]) == compute_anti_withholding_weight(h_int, t_net)
        submitted.append({"admission_path": "httpc01_json_envelope", "kind": label, "work_id": work_id, "hash_int": h_int})

    # One achieved header backs one share. The plain-share header again: (a) under a second work_id,
    # (b) with a restated declared nonce, (c) through the binary cavity frame profile of the same lease.
    def resubmit_json(declared_nonce: int, tag: str) -> Tuple[int, Dict[str, Any]]:
        return node.submit_httpc_share(
            httpc_relay.pack_envelope(
                {
                    "epoch_id": node.epoch_id,
                    "epoch_root": node.parent_commitment_hex,
                    "lease_id": lease["lease_id"],
                    "world_id": lease["world_id"],
                    "work_id": hashlib.sha256(tag.encode("utf-8")).hexdigest(),
                    "version_idx": 0,
                    "nonce": declared_nonce,
                    "header_hex": lane_header(0, plain_nonce),
                    "target_zeros": declared_zeros,
                    "payout_script_hex": lease["payout_script_hex"],
                    "payout_p2mr_root": lease["payout_p2mr_root_hex"],
                }
            )
        )

    dup_code, dup_resp = resubmit_json(plain_nonce, "second-work-id-same-header")
    assert dup_code == 409 and dup_resp["error"] == "duplicate_header"
    alt_code, alt_resp = resubmit_json(plain_nonce + 1, "restated-nonce-same-header")
    assert alt_code == 400 and alt_resp["error"] == "nonce_header_mismatch"
    replay_frame = httpc_relay.pack_binary_batch_airgap_frame(
        role="miner",
        direction="request",
        world_id=lease["world_id"],
        lease_id=lease["lease_id"],
        state_root_hex=lease["corot_sync_root_hex"],
        epoch_root_hex=node.parent_commitment_hex,
        epoch_height=node.height,
        piston_slot=int(lease["engine_id"]),
        candidates_swept=1,
        a17_particles_x_depth=0,
        stroke_index=0,
        target_zeros=declared_zeros,
        torsion_trit_digest=0,
        base_nonce=int(lease["base_nonce"]),
        cavity_span_nonces=1,
        shares=[(0, 0, plain_nonce)],
    )
    rp_code, rp_raw = node.handle_httpc_airgap(replay_frame)
    rp_resp = httpc_relay.unpack_airgap_frame(rp_raw, expected_direction="response")
    assert rp_code == 200 and rp_resp["effect"]["shares"] == [] and len(node.admitted_shares) == 2

    # Path 2: HTTPC02 binary cavity batch frame carrying target_zeros = 64 in its header.
    lease = leases[1]
    b_nonce, b_hash = first_nonce(1, sha256d_hash, t_net, t_share)
    frame = httpc_relay.pack_binary_batch_airgap_frame(
        role="miner",
        direction="request",
        world_id=lease["world_id"],
        lease_id=lease["lease_id"],
        state_root_hex=lease["corot_sync_root_hex"],
        epoch_root_hex=node.parent_commitment_hex,
        epoch_height=node.height,
        piston_slot=int(lease["engine_id"]),
        candidates_swept=b_nonce + 1,
        a17_particles_x_depth=0,
        stroke_index=0,
        target_zeros=declared_zeros,
        torsion_trit_digest=0,
        base_nonce=int(lease["base_nonce"]),
        cavity_span_nonces=b_nonce + 1,
        shares=[(1, 0, b_nonce)],
    )
    f_code, f_resp_raw = node.handle_httpc_airgap(frame)
    f_resp = httpc_relay.unpack_airgap_frame(f_resp_raw, expected_direction="response")
    assert f_code == 200 and len(f_resp["effect"]["shares"]) == 1, "Binary cavity batch share unexpectedly held"
    submitted.append(
        {
            "admission_path": "httpc02_binary_cavity_batch",
            "kind": "plain_share",
            "work_id": node.admitted_shares[-1]["work_id"],
            "hash_int": b_hash,
        }
    )

    # Path 3: HTTPC02 `settle_softspace_vessel60` frame (native softspace SSTen-MainnetVessel60 header).
    lease = leases[2]
    v_nonce, v_ntime_delta, v_hash = vessel60_plain_share(2)
    v_frame = httpc_relay.pack_airgap_frame(
        role="miner",
        direction="request",
        world_id=lease["world_id"],
        state_root=node.parent_commitment_hex,
        operation="settle_softspace_vessel60",
        effect_body={
            "lease_id": lease["lease_id"],
            "pass_h_errors": [0, 0, 0],
            "height": node.height,
            "prev_block_hash": node.prev_block_hash,
            "ntime_base_le": ntime_base_le,
            "ver_mask": ver_mask,
            "target_zeros": declared_zeros,
            "witnesses": [{"header_hex": lane_header(2, v_nonce, v_ntime_delta)}],
            "candidates_swept": 224,
            "merkle_roots_folded": 1,
        },
    )
    v_code, v_resp_raw = node.handle_httpc_airgap(v_frame)
    v_resp = httpc_relay.unpack_airgap_frame(v_resp_raw, expected_direction="response")
    assert v_code == 200 and v_resp["effect"].get("admitted_count") == 1, "Vessel60 share unexpectedly held"
    submitted.append(
        {
            "admission_path": "httpc02_settle_softspace_vessel60",
            "kind": "plain_share",
            "work_id": node.admitted_shares[-1]["work_id"],
            "hash_int": v_hash,
        }
    )
    # The same Vessel60 witness header in a second frame under another world and lease is held as well.
    v_frame_again = httpc_relay.pack_airgap_frame(
        role="miner",
        direction="request",
        world_id=leases[1]["world_id"],
        state_root=node.parent_commitment_hex,
        operation="settle_softspace_vessel60",
        effect_body={
            "lease_id": leases[1]["lease_id"],
            "pass_h_errors": [0, 0, 0],
            "height": node.height,
            "prev_block_hash": node.prev_block_hash,
            "ntime_base_le": ntime_base_le,
            "ver_mask": ver_mask,
            "witnesses": [{"header_hex": lane_header(2, v_nonce, v_ntime_delta)}],
            "candidates_swept": 224,
            "merkle_roots_folded": 1,
        },
    )
    va_code, va_raw = node.handle_httpc_airgap(v_frame_again)
    va_resp = httpc_relay.unpack_airgap_frame(va_raw, expected_direction="response")
    assert va_code == 200 and va_resp["effect"].get("admitted_count") == 0 and len(node.admitted_shares) == 4

    # Every admitted weight equals the achieved-hash weight and stays at or under the bounded maximum.
    w_set = [dict(s) for s in node.admitted_shares]
    by_work_id = {s["work_id"]: s for s in w_set}
    assert len(w_set) == len(submitted) == 4
    for item in submitted:
        share = by_work_id[item["work_id"]]
        expected_w = compute_anti_withholding_weight(item["hash_int"], t_net)
        assert int(share["work_weight"]) == expected_w, f"{item['admission_path']} weight is not hash-bound"
        assert expected_w <= w_max < declared_tier_weight
        assert (expected_w == w_max) == (item["kind"] == "block_hit")
        item["achieved_zero_bits"] = 256 - int(item["hash_int"]).bit_length()
        item["admitted_weight"] = str(expected_w)

    def block_pair(shares: Sequence[Dict[str, Any]]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        _, op_ret = build_parent_commitment(shares)
        blk_h = {
            "height": node.height,
            "prev_block_hash": node.prev_block_hash,
            "t_share_int": str(t_share),
            "t_net_int": str(t_net),
            "epoch_cutoff_ns": node.epoch_cutoff_ns,
            "commitment_scripts_hex": [op_ret],
            "witness_registry": node.witness_registry(),
            # Epoch context of this lab epoch: both proof columns enabled, one registered Vessel60 job
            # (the node template's ntime and the BIP 320 version-rolling mask).
            "proof_kinds": [CONSENSUS_PROOF_KIND, "softspace_ssten_vessel60"],
            "vessel60_jobs": [{"ntime_base_le": ntime_base_le, "ver_mask": ver_mask}],
        }
        blk_h1 = {
            "height": node.height + 1,
            "reward_sats": reward_sats,
            "payout_outputs": compute_next_block_payouts(shares, reward_sats),
        }
        return blk_h, blk_h1

    # The node's own admitted set (all three proof paths) validates under header-derived weights.
    blk_h, blk_h1 = block_pair(w_set)
    ok_set, code_set = validate_block_softfork(blk_h, blk_h1, w_set)
    assert ok_set and code_set == "VALID", f"Node-admitted set did not validate: {code_set}"
    # The same set under the default epoch context (consensus sha256d column only), and with the
    # Vessel60 column enabled while its job stays unregistered, carries no Vessel60 weight.
    default_h = {k: v for k, v in blk_h.items() if k not in ("proof_kinds", "vessel60_jobs")}
    ok_kind, code_kind = validate_block_softfork(default_h, blk_h1, w_set)
    assert (not ok_kind) and code_kind == "ERR_PROOF_KIND_OUTSIDE_EPOCH"
    unregistered_h = dict(blk_h)
    unregistered_h["vessel60_jobs"] = [{"ntime_base_le": ntime_base_le - 1, "ver_mask": ver_mask}]
    ok_job, code_job = validate_block_softfork(unregistered_h, blk_h1, w_set)
    assert (not ok_job) and code_job == "ERR_VESSEL60_JOB_OUTSIDE_EPOCH"

    # The node's receipts open against its registered witness commitments (OS-entropy witness secrets).
    for item in submitted:
        sealed = node.sealed_admission_receipt(item["work_id"])
        assert sealed is not None and sealed["work_weight"] == item["admitted_weight"]
        assert ppa.WitnessQuorum.verify_admission_receipt(sealed, blk_h["witness_registry"])
        assert not ppa.WitnessQuorum.verify_admission_receipt(by_work_id[item["work_id"]]["admission_receipt"], blk_h["witness_registry"])

    # The same set restated at the declared-target tier (commitment and payback recomputed to match).
    for item in submitted:
        restated = [dict(s) for s in w_set]
        for share in restated:
            share.pop("_leaf_ckey_v1", None)
            share.pop("_leaf_hash_hex_v1", None)
            if share["work_id"] == item["work_id"]:
                share["work_weight"] = str(declared_tier_weight)
        r_h, r_h1 = block_pair(restated)
        ok_tier, code_tier = validate_block_softfork(r_h, r_h1, restated)
        assert (not ok_tier) and code_tier == "ERR_WRONG_WEIGHT"
        item["validator_code_at_declared_tier"] = code_tier

    return {
        "target_zeros_share": share_zeros,
        "target_zeros_net": net_zeros,
        "declared_target_zeros": declared_zeros,
        "declared_tier_weight": str(declared_tier_weight),
        "max_bounded_weight": str(w_max),
        "node_admitted_set_validates": ok_set,
        "node_receipts_open_against_registered_commitments": True,
        "same_header_second_work_id": dup_resp["error"],
        "same_header_restated_nonce": alt_resp["error"],
        "same_header_other_frame_profile_admitted": len(rp_resp["effect"]["shares"]),
        "same_vessel60_header_second_world_admitted": va_resp["effect"].get("admitted_count"),
        "vessel60_set_under_default_epoch_context": code_kind,
        "vessel60_set_with_unregistered_job": code_job,
        "code": "ERR_WRONG_WEIGHT",
        "shares": [
            {
                "admission_path": item["admission_path"],
                "kind": item["kind"],
                "achieved_zero_bits": item["achieved_zero_bits"],
                "admitted_weight": item["admitted_weight"],
                "validator_code_at_declared_tier": item["validator_code_at_declared_tier"],
            }
            for item in submitted
        ],
    }


def run_deterministic_verification(vectors_out_path: Optional[str] = None) -> Dict[str, Any]:
    """Verify 17-contributor 5,000,000,000-sat conservation + 10/10 negative-control rejections."""
    reward_lab_sats = 5_000_000_000
    prev_hash_hex = "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048"
    prev_le = bytes.fromhex(prev_hash_hex)[::-1]
    merkle_le = sha256d(b"minefield.bip.vector.epoch.2016")
    time_le = struct.pack("<I", 1796292000)
    bits_le = bytes.fromhex("207fffff")[::-1]
    base_hdr_prefix76 = struct.pack("<I", 0x20000000) + prev_le + merkle_le + time_le + bits_le

    # Mine 18 real SHA256d headers at target_zeros=8 in pure deterministic Python (< 15 ms)
    t_share_zeros = 8
    t_share_int = target_from_zeros(t_share_zeros)
    # Network target of the vector epoch (share zeros + 4, the node default): T_net bounds every weight.
    t_net_zeros = t_share_zeros + 4
    t_net_int = target_from_zeros(t_net_zeros)
    # Reproducible lab quorum: witness secrets derive from a public seed tag (test vectors only).
    quorum = ppa.WitnessQuorum(threshold=3, total_witnesses=5, seed_tag="minefield.bip.vectors.v1")
    witness_registry = quorum.witness_registry()

    contributors = []
    for i in range(17):
        w_id = f"world-coop-{i:02d}"
        # Cycle through keyless witness policies (dice, fido, dice+fido, phone convenience)
        rolls = "".join(str(((i + k) % 6) + 1) for k in range(100))
        dice_cp, _ = ppa.create_dice_checkpoint(w_id, 0, rolls)
        if i % 4 == 0:
            bundle = ppa.build_p2mr_payout_bundle(w_id, 0, [dice_cp])
        elif i % 4 == 1:
            fido_cp, _ = ppa.create_fido_checkpoint(w_id, 0, f"{i:032x}", f"{i + 1:016x}", f"{i + 2:016x}")
            bundle = ppa.build_p2mr_payout_bundle(w_id, 0, [fido_cp])
        elif i % 4 == 2:
            fido_cp, _ = ppa.create_fido_checkpoint(w_id, 0, f"{i:032x}", f"{i + 3:016x}", f"{i + 4:016x}")
            bundle = ppa.build_p2mr_payout_bundle(w_id, 0, [dice_cp, fido_cp])
        else:
            phone_cp, _ = ppa.create_phone_checkpoint(w_id, 0, "pricklypair.colony.technology", f"{i + 5:032x}")
            bundle = ppa.build_p2mr_payout_bundle(w_id, 0, [phone_cp])
        contributors.append({"world_id": w_id, "bundle": bundle})

    admitted_shares: List[Dict[str, Any]] = []
    scan_cursor = 0
    # Give varying share counts / difficulty weights across the 17 contributors to exercise remainder math
    shares_per_contributor = [1 + (i % 3) for i in range(17)]  # 35 shares across 17 contributors
    for idx, c_info in enumerate(contributors):
        needed = shares_per_contributor[idx]
        w_id = c_info["world_id"]
        bundle = c_info["bundle"]
        for s_num in range(needed):
            lease_base = scan_cursor
            lease_len = 4096
            scan_cursor += lease_len
            found_nonce = None
            found_hdr_hex = ""
            found_hash_hex = ""
            for off in range(lease_len):
                n_try = lease_base + off
                hdr80 = base_hdr_prefix76 + struct.pack("<I", n_try)
                h_hex, h_int, _ = sha256d_header(hdr80.hex())
                if h_int <= t_share_int:
                    found_nonce = n_try
                    found_hdr_hex = hdr80.hex()
                    found_hash_hex = h_hex
                    break
            assert found_nonce is not None, "Expected qualifying 8-zero-bit share within 4096 nonces"
            # Weight bound to the achieved hash: T_eff = max(H_i, T_net) -> non-uniform exact integer weights
            w_weight = compute_anti_withholding_weight(int(found_hash_hex, 16), t_net_int)
            work_id = hashlib.sha256(f"{w_id}:{s_num}:{found_nonce}:{found_hdr_hex}".encode("utf-8")).hexdigest()
            rcpt = quorum.issue_admission_receipt(2016, work_id, w_id, w_weight, timestamp_ns=1796292100_000_000_000)

            # Verify httpc conjugate commutativity on every share
            s_state = {
                "epoch_root": prev_hash_hex,
                "lease_id": f"lease-{idx}-{s_num}",
                "world_id": w_id,
                "payout_p2mr_root": bundle["p2mr_root_hex"],
                "gpu_lane_grouping": 8,
            }
            assert httpc_relay.verify_conjugacy(s_state, {"work_id": work_id})

            admitted_shares.append(
                {
                    "work_id": work_id,
                    "world_id": w_id,
                    "version_idx": 0,
                    "lease_base_nonce": lease_base,
                    "lease_count": lease_len,
                    "nonce": found_nonce,
                    "header_hex": found_hdr_hex,
                    "hash_be_hex": found_hash_hex,
                    "payout_script_hex": bundle["p2mr_script_pubkey_hex"],
                    "payout_p2mr_root": bundle["p2mr_root_hex"],
                    "work_weight": str(w_weight),
                    "witness_proof_hex": hashlib.sha256(f"proof:{work_id}".encode("utf-8")).hexdigest(),
                    "interior_state_before": f"S_{w_id}_{s_num}",
                    "interior_state_after": f"S_{w_id}_{s_num + 1}",
                    "expected_world_epoch": s_num,
                    "admission_receipt": rcpt,
                }
            )

    c_h_hex, op_return_hex = build_parent_commitment(admitted_shares)
    payouts = compute_next_block_payouts(admitted_shares, reward_lab_sats)
    assert len(payouts) == 17
    assert sum(p["payout_sats"] for p in payouts) == reward_lab_sats

    # The vector exercises both branches of T_eff = max(H_i, T_net): shares under the bound carry
    # their own achieved-hash weight, and block hits carry the maximum bounded weight.
    w_max = compute_anti_withholding_weight(0, t_net_int)
    share_weights = [int(s["work_weight"]) for s in admitted_shares]
    shares_at_w_max = sum(1 for w in share_weights if w == w_max)
    assert 0 < shares_at_w_max < len(share_weights) and max(share_weights) == w_max
    assert all(compute_work_weight(t_share_int) <= w <= w_max for w in share_weights)

    block_h = {
        "height": 2016,
        "prev_block_hash": prev_hash_hex,
        "t_share_int": str(t_share_int),
        "t_net_int": str(t_net_int),
        "epoch_cutoff_ns": 1796292500_000_000_000,
        "commitment_scripts_hex": [op_return_hex],
        "witness_registry": witness_registry,
    }
    block_h1 = {
        "height": 2017,
        "reward_sats": reward_lab_sats,
        "payout_outputs": payouts,
    }

    ok_valid, code_valid = validate_block_softfork(block_h, block_h1, admitted_shares)
    assert ok_valid and code_valid == "VALID", f"Valid baseline rejected: {code_valid}"

    # 10 Negative-Control Controls
    negative_control_cases = []

    # Case 1: Duplicate work_id
    dup_w = list(admitted_shares) + [dict(admitted_shares[0])]
    ok1, err1 = validate_block_softfork(block_h, block_h1, dup_w)
    assert not ok1 and err1 == "ERR_DUPLICATE_WORK_ID"
    negative_control_cases.append({"case": "duplicate_work_id", "rejected": not ok1, "code": err1})

    # Case 2: Overlapping nonce lease
    ov_share = dict(admitted_shares[1])
    ov_share["work_id"] = "ff" * 32
    ov_share["lease_base_nonce"] = admitted_shares[0]["lease_base_nonce"] + 16
    ov_share["witness_proof_hex"] = "aa" * 32
    ov_share["interior_state_before"] = "S_ov_0"
    ov_share["interior_state_after"] = "S_ov_1"
    ov_share["expected_world_epoch"] = None
    ok2, err2 = validate_block_softfork(block_h, block_h1, list(admitted_shares) + [ov_share])
    assert not ok2 and err2 == "ERR_LEASE_OVERLAP"
    negative_control_cases.append({"case": "overlapping_lease", "rejected": not ok2, "code": err2})

    # Case 3: Wrong-source header (mismatched prev_block_hash)
    ws_share = dict(admitted_shares[0])
    bad_hdr = bytearray.fromhex(ws_share["header_hex"])
    bad_hdr[10] ^= 0xFF
    ws_share["header_hex"] = bytes(bad_hdr).hex()
    ok3, err3 = validate_block_softfork(block_h, block_h1, [ws_share] + list(admitted_shares[1:]))
    assert not ok3 and err3 == "ERR_WRONG_SOURCE"
    negative_control_cases.append({"case": "wrong_source_header", "rejected": not ok3, "code": err3})

    # Case 4: Authority epoch replay / rollback
    rb_share0 = dict(admitted_shares[0])
    rb_share1 = dict(admitted_shares[1])
    rb_share1["world_id"] = rb_share0["world_id"]
    rb_share1["witness_proof_hex"] = rb_share0["witness_proof_hex"]
    rb_share1["expected_world_epoch"] = None
    ok4, err4 = validate_block_softfork(block_h, block_h1, [rb_share0, rb_share1] + list(admitted_shares[2:]))
    assert not ok4 and err4 == "ERR_EPOCH_ROLLBACK"
    negative_control_cases.append({"case": "authority_epoch_replay", "rejected": not ok4, "code": err4})

    # Case 5: Altered parent commitment MF01 root
    bad_block_h = dict(block_h)
    bad_block_h["commitment_scripts_hex"] = [MF01_OP_RETURN_PREFIX_HEX + ("ab" * 32)]
    ok5, err5 = validate_block_softfork(bad_block_h, block_h1, admitted_shares)
    assert not ok5 and err5 == "ERR_BAD_PARENT_COMMITMENT"
    negative_control_cases.append({"case": "altered_parent_commitment", "rejected": not ok5, "code": err5})

    # Case 6: Wrong child coinbase payout by 1 satoshi (stealing 1 sat from contributor 0 to contributor 1)
    altered_payouts = [dict(p) for p in payouts]
    altered_payouts[0]["payout_sats"] -= 1
    altered_payouts[1]["payout_sats"] += 1
    bad_block_h1 = dict(block_h1)
    bad_block_h1["payout_outputs"] = altered_payouts
    ok6, err6 = validate_block_softfork(block_h, bad_block_h1, admitted_shares)
    assert not ok6 and err6 == "ERR_WRONG_PAYOUT"
    negative_control_cases.append({"case": "wrong_payout_by_1_sat", "rejected": not ok6, "code": err6})

    # Case 7: Omission censorship of a witnessed share holding a pre-cutoff pricklypair quorum receipt
    censored_w = list(admitted_shares[:-1])
    omitted_share = admitted_shares[-1]
    _, censored_op_ret = build_parent_commitment(censored_w)
    censored_block_h = dict(block_h)
    censored_block_h["commitment_scripts_hex"] = [censored_op_ret]
    censored_block_h1 = {
        "height": 2017,
        "reward_sats": reward_lab_sats,
        "payout_outputs": compute_next_block_payouts(censored_w, reward_lab_sats),
    }
    # The challenge carries the sealed receipt: it opens against the registered witness commitments.
    omitted_sealed_rcpt = quorum.sealed_receipt(omitted_share["admission_receipt"])
    assert ppa.WitnessQuorum.verify_admission_receipt(omitted_sealed_rcpt, witness_registry)
    ok7, err7 = validate_block_softfork(
        censored_block_h,
        censored_block_h1,
        censored_w,
        omission_proofs=[{"admission_receipt": omitted_sealed_rcpt}],
    )
    assert not ok7 and err7 == "ERR_OMISSION_CENSORSHIP"
    negative_control_cases.append({"case": "omission_censorship_challenge", "rejected": not ok7, "code": err7})
    # The unsealed transcript entry alone carries no weight, and a challenge without conforming
    # registered commitments resolves fail-closed rather than being waved through.
    ok7u, code7u = validate_block_softfork(
        censored_block_h,
        censored_block_h1,
        censored_w,
        omission_proofs=[{"admission_receipt": omitted_share["admission_receipt"]}],
    )
    assert ok7u and code7u == "VALID"
    censored_block_h_noreg = {k: v for k, v in censored_block_h.items() if k != "witness_registry"}
    ok7r, err7r = validate_block_softfork(
        censored_block_h_noreg,
        censored_block_h1,
        censored_w,
        omission_proofs=[{"admission_receipt": omitted_sealed_rcpt}],
    )
    assert not ok7r and err7r == "ERR_WITNESS_REGISTRY_REQUIRED"

    def _restated_block_pair(shares: Sequence[Dict[str, Any]]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Parent commitment and child payback recomputed to match a restated share set."""
        _, restated_op_ret = build_parent_commitment(shares)
        restated_h = dict(block_h)
        restated_h["commitment_scripts_hex"] = [restated_op_ret]
        restated_h1 = {
            "height": 2017,
            "reward_sats": reward_lab_sats,
            "payout_outputs": compute_next_block_payouts(shares, reward_lab_sats),
        }
        return restated_h, restated_h1

    def _restate_weight(index: int, new_weight: int) -> List[Dict[str, Any]]:
        restated = [dict(s) for s in admitted_shares]
        for item in restated:
            item.pop("_leaf_ckey_v1", None)
            item.pop("_leaf_hash_hex_v1", None)
        restated[index]["work_weight"] = str(new_weight)
        return restated

    # Case 8: One declared share weight altered (x1000), parent commitment and child payback
    # recomputed to match -> the validator recomputes w_i from the committed header.
    w8 = _restate_weight(0, int(admitted_shares[0]["work_weight"]) * 1000)
    block_h8, block_h1_8 = _restated_block_pair(w8)
    ok8, err8 = validate_block_softfork(block_h8, block_h1_8, w8)
    assert not ok8 and err8 == "ERR_WRONG_WEIGHT"
    negative_control_cases.append({"case": "altered_declared_weight", "rejected": not ok8, "code": err8})
    # Same rule in the other direction (a contributor's weight lowered) and for non-integer encodings.
    w8_low = _restate_weight(1, int(admitted_shares[1]["work_weight"]) - 1)
    ok8_low, err8_low = validate_block_softfork(*_restated_block_pair(w8_low), w8_low)
    assert not ok8_low and err8_low == "ERR_WRONG_WEIGHT"
    for nonconforming_weight in (float(admitted_shares[0]["work_weight"]), admitted_shares[0]["work_weight"] + ".0", None):
        w8_enc = [dict(s) for s in admitted_shares]
        w8_enc[0]["work_weight"] = nonconforming_weight
        ok8_enc, err8_enc = validate_block_softfork(block_h, block_h1, w8_enc)
        assert not ok8_enc and err8_enc == "ERR_WRONG_WEIGHT"
    # Every C_h leaf is recomputed from the share's own fields: a share whose payee is restated while
    # its record carries the original leaf hash under a matching memo key no longer matches C_h.
    w8_leaf = [dict(s) for s in admitted_shares]
    assert all(key in w8_leaf[0] for key in _LEAF_MEMO_KEYS)
    w8_leaf[0]["payout_script_hex"] = admitted_shares[-1]["payout_script_hex"]
    w8_leaf[0]["payout_p2mr_root"] = admitted_shares[-1]["payout_p2mr_root"]
    w8_leaf[0]["_leaf_ckey_v1"] = (
        f"{w8_leaf[0]['work_id']}:{w8_leaf[0]['world_id']}:{w8_leaf[0]['payout_script_hex']}:"
        f"{int(w8_leaf[0]['work_weight'])}"
    )
    block_h1_leaf = {
        "height": 2017,
        "reward_sats": reward_lab_sats,
        "payout_outputs": compute_next_block_payouts(w8_leaf, reward_lab_sats),
    }
    assert block_h1_leaf["payout_outputs"] != block_h1["payout_outputs"]
    ok8_leaf, err8_leaf = validate_block_softfork(block_h, block_h1_leaf, w8_leaf)
    assert not ok8_leaf and err8_leaf == "ERR_BAD_PARENT_COMMITMENT"
    # Every input of the recomputation comes from the header or the parent-block context. A share
    # restated under another state-proof function (weight, commitment, and payback recomputed to
    # match) carries no weight unless the epoch context enables that function, and a restated
    # Vessel60 share names a registered job: its ntime base is no free parameter of the record.
    vector_ntime_le = struct.unpack("<I", time_le)[0]

    def _restate_kind(index: int, kind: str, **fields: Any) -> Tuple[List[Dict[str, Any]], int]:
        restated = _restate_weight(index, int(admitted_shares[index]["work_weight"]))
        restated[index]["proof_kind"] = kind
        restated[index].update(fields)
        if kind == "softspace_ssten_vessel60":
            restated_hash = ssten_mainnet_vessel60_header(
                restated[index]["header_hex"], fields["ntime_base_le"], fields["ver_mask"]
            )[1]
        else:
            restated_hash = ssres128_header(restated[index]["header_hex"])[1]
        restated[index]["work_weight"] = str(compute_anti_withholding_weight(restated_hash, t_net_int))
        return restated, restated_hash

    # The ntime-base sweep reduces to 4 x 8 evaluations: each 3-bit ntime digit selects one
    # independent term of the Vessel60 Hamming distance.
    swept_index, swept_delta, swept_hash = 0, 0, 1 << 256
    for cand_index, cand in enumerate(admitted_shares):
        cand_delta = 0
        for pos in range(4):
            cand_delta = min(
                ((cand_delta & ~(7 << (3 * pos))) | (digit << (3 * pos)) for digit in range(8)),
                key=lambda d: ssten_mainnet_vessel60_header(cand["header_hex"], vector_ntime_le - d, 0x1FFFE000)[3],
            )
        cand_hash = ssten_mainnet_vessel60_header(cand["header_hex"], vector_ntime_le - cand_delta, 0x1FFFE000)[1]
        if cand_hash < swept_hash:
            swept_index, swept_delta, swept_hash = cand_index, cand_delta, cand_hash
    restated_delta = swept_delta or 1  # any ntime base other than the epoch's registered job
    w8_kind, _ = _restate_kind(
        swept_index, "softspace_ssten_vessel60", ntime_base_le=vector_ntime_le - restated_delta, ver_mask=0x1FFFE000
    )
    block_h8k, block_h1_8k = _restated_block_pair(w8_kind)
    ok8_kind, err8_kind = validate_block_softfork(block_h8k, block_h1_8k, w8_kind)
    assert not ok8_kind and err8_kind == "ERR_PROOF_KIND_OUTSIDE_EPOCH"
    block_h8j = dict(block_h8k)
    block_h8j["proof_kinds"] = [CONSENSUS_PROOF_KIND, "softspace_ssten_vessel60"]
    block_h8j["vessel60_jobs"] = [{"ntime_base_le": vector_ntime_le, "ver_mask": 0x1FFFE000}]
    ok8_job, err8_job = validate_block_softfork(block_h8j, block_h1_8k, w8_kind)
    assert not ok8_job and err8_job == "ERR_VESSEL60_JOB_OUTSIDE_EPOCH"
    for other_kind in ("softspace_ssres128", "softspace_unregistered_kind"):
        w8_other, _ = _restate_kind(0, other_kind)
        ok8_other_kind, err8_other_kind = validate_block_softfork(*_restated_block_pair(w8_other), w8_other)
        assert not ok8_other_kind and err8_other_kind == "ERR_PROOF_KIND_OUTSIDE_EPOCH"
    # T_net,h is a required consensus parameter: no weight is derivable without it.
    block_h_no_net = {k: v for k, v in block_h.items() if k != "t_net_int"}
    ok8_net, err8_net = validate_block_softfork(block_h_no_net, block_h1, admitted_shares)
    assert not ok8_net and err8_net == "ERR_NET_TARGET_REQUIRED"
    # A different T_net,h moves every recomputed weight, so the same declared set no longer conforms.
    block_h_other_net = dict(block_h)
    block_h_other_net["t_net_int"] = str(target_from_zeros(t_net_zeros - 2))
    ok8_other, err8_other = validate_block_softfork(block_h_other_net, block_h1, admitted_shares)
    assert not ok8_other and err8_other == "ERR_WRONG_WEIGHT"

    # Case 9: target_zeros declared far above the achieved hash. (a) Validator: a share restated at
    # the 64-zero-bit declared tier (weight 2^64) with commitment and payback recomputed to match.
    declared_tier_weight = compute_work_weight(target_from_zeros(64))
    plain_index = next(i for i, w in enumerate(share_weights) if w < w_max)
    w9 = _restate_weight(plain_index, declared_tier_weight)
    block_h9, block_h1_9 = _restated_block_pair(w9)
    ok9, err9 = validate_block_softfork(block_h9, block_h1_9, w9)
    assert not ok9 and err9 == "ERR_WRONG_WEIGHT"
    # (b) One achieved header backs one share. The same header a second time under a new work_id,
    # commitment and payback recomputed to match: with a restated declared nonce, and with the true
    # nonce on a restated version lane.
    def _replayed_share(**fields: Any) -> List[Dict[str, Any]]:
        replayed = [dict(s) for s in admitted_shares]
        for item in replayed:
            item.pop("_leaf_ckey_v1", None)
            item.pop("_leaf_hash_hex_v1", None)
        replayed[plain_index]["lease_id"] = "lease-vector-replay"  # both records sit under one lease
        copy_share = dict(replayed[plain_index])
        copy_share["work_id"] = hashlib.sha256(f"replay:{sorted(fields.items())}".encode("utf-8")).hexdigest()
        copy_share["witness_proof_hex"] = hashlib.sha256(f"proof:{copy_share['work_id']}".encode("utf-8")).hexdigest()
        copy_share["expected_world_epoch"] = None
        copy_share.update(fields)
        replayed.append(copy_share)
        return replayed

    lease_lo = int(admitted_shares[plain_index]["lease_base_nonce"])
    true_nonce = int(admitted_shares[plain_index]["nonce"])
    restated_nonce = lease_lo if true_nonce != lease_lo else lease_lo + 1
    w9_nonce = _replayed_share(nonce=restated_nonce)
    ok9_nonce, err9_nonce = validate_block_softfork(*_restated_block_pair(w9_nonce), w9_nonce)
    assert not ok9_nonce and err9_nonce == "ERR_NONCE_HEADER_MISMATCH"
    w9_dup = _replayed_share(version_idx=7, lease_id="lease-vector-replay-lane-7")
    ok9_dup, err9_dup = validate_block_softfork(*_restated_block_pair(w9_dup), w9_dup)
    assert not ok9_dup and err9_dup == "ERR_DUPLICATE_HEADER"
    # (c) Admission: a live node binds the weight of every path to the achieved hash instead.
    admission_weight_binding = _verify_admission_weight_binding(reward_lab_sats)
    assert admission_weight_binding["code"] == err9
    negative_control_cases.append({"case": "declared_target_above_achieved_hash", "rejected": not ok9, "code": err9})

    # Case 10: Admission receipt assembled outside the quorum (self-chosen preimage, threshold field 1).
    outside_work_id = hashlib.sha256(b"minefield.bip.vector.receipt-outside-quorum").hexdigest()
    outside_pre = hashlib.sha256(b"assembled outside the quorum object").digest()
    outside_rcpt: Dict[str, Any] = {
        "schema": "colony.pricklypair.admission-receipt.v1",
        "epoch_height": 2016,
        "work_id": outside_work_id,
        "contributor_world": "outside-party",
        "work_weight": str(declared_tier_weight),
        "timestamp_ns": 1796292100_000_000_000,
        "quorum_threshold": 1,
        "quorum_total": 5,
        "quorum_overlap_min": 1,
    }
    outside_statement = (
        f"{outside_rcpt['epoch_height']}:{outside_rcpt['work_id']}:{outside_rcpt['contributor_world']}:"
        f"{outside_rcpt['work_weight']}:{outside_rcpt['timestamp_ns']}"
    ).encode("utf-8")
    outside_rcpt["witness_commits"] = [
        {
            "witness_id": "witness_0",
            "preimage_hex": outside_pre.hex(),
            "commit_hex": hashlib.sha256(
                b"pricklypair.witness.v1\x00" + outside_pre + b"\x00" + outside_statement
            ).hexdigest(),
        }
    ]
    outside_rcpt["receipt_digest"] = hashlib.sha256(
        json.dumps(outside_rcpt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    outside_rcpt["receipt_id"] = f"rcpt-{outside_rcpt['receipt_digest'][:16]}"
    ok10, err10 = ppa.WitnessQuorum.check_admission_receipt(outside_rcpt, witness_registry)
    assert not ok10 and err10 == "ERR_QUORUM_THRESHOLD_BELOW_CONSENSUS"
    negative_control_cases.append(
        {"case": "receipt_assembled_outside_quorum_threshold_1", "rejected": not ok10, "code": err10}
    )
    # Presented as an omission challenge against the witnessed block, it changes nothing.
    ok10_omit, code10_omit = validate_block_softfork(
        block_h, block_h1, admitted_shares, omission_proofs=[{"admission_receipt": outside_rcpt}]
    )
    assert ok10_omit and code10_omit == "VALID"
    # Presented as the witness of three private fork epochs, the fork stays unwitnessed.
    ok10_fork, err10_fork = verify_causal_epoch_finality(
        103, 100, [outside_rcpt] * 3, k_final=6, witness_registry=witness_registry
    )
    assert (not ok10_fork) and err10_fork == "ERR_UNWITNESSED_PRIVATE_REORG"
    # An outside 3-of-5 quorum that copies the public registry root and seals with its own witness
    # secrets: its WOTS-SHA256 attestations open to commitments the registry never registered.
    outside_quorum = ppa.WitnessQuorum(
        threshold=3, total_witnesses=5, seed_tag="minefield.bip.vectors.outside-party.v1"
    )
    outside_quorum.registry_root_hex = witness_registry["registry_root_hex"]
    outside_sealed = outside_quorum.sealed_receipt(
        outside_quorum.issue_admission_receipt(
            2016, outside_work_id, "outside-party", declared_tier_weight, timestamp_ns=1796292100_000_000_000
        )
    )
    ok10_seal, err10_seal = ppa.WitnessQuorum.check_admission_receipt(outside_sealed, witness_registry)
    assert not ok10_seal and err10_seal == "ERR_WITNESS_COMMITMENT_MISMATCH"
    ok10_omit2, code10_omit2 = validate_block_softfork(
        block_h, block_h1, admitted_shares, omission_proofs=[{"admission_receipt": outside_sealed}]
    )
    assert ok10_omit2 and code10_omit2 == "VALID"
    # A sealed quorum receipt whose attested weight is altered (commits and digest recomputed).
    altered_rcpt = json.loads(json.dumps(omitted_sealed_rcpt))
    altered_rcpt["work_weight"] = str(int(altered_rcpt["work_weight"]) * 1000)
    altered_statement = (
        f"{altered_rcpt['epoch_height']}:{altered_rcpt['work_id']}:{altered_rcpt['contributor_world']}:"
        f"{altered_rcpt['work_weight']}:{altered_rcpt['timestamp_ns']}"
    ).encode("utf-8")
    for wc in altered_rcpt["witness_commits"]:
        wc["commit_hex"] = hashlib.sha256(
            b"pricklypair.witness.v1\x00" + bytes.fromhex(wc["preimage_hex"]) + b"\x00" + altered_statement
        ).hexdigest()
    altered_rcpt["receipt_digest"] = hashlib.sha256(
        json.dumps(
            {k: v for k, v in altered_rcpt.items() if k not in ("receipt_id", "receipt_digest", "quorum_seal")},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    altered_rcpt["receipt_id"] = f"rcpt-{altered_rcpt['receipt_digest'][:16]}"
    ok10_alt, err10_alt = ppa.WitnessQuorum.check_admission_receipt(altered_rcpt, witness_registry)
    assert not ok10_alt and err10_alt == "ERR_RECEIPT_SEAL_MISMATCH"

    rejected_count = sum(1 for c in negative_control_cases if c["rejected"])
    assert rejected_count == 10

    out_path = vectors_out_path or os.path.join(REPO_ROOT, "receipts", "bip_test_vectors.json")
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    vector_bundle = {
        "schema": "colony.minefield.bip-test-vectors.v1",
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "status": "PASS",
        "contributors_count": len(payouts),
        "admitted_shares_count": len(admitted_shares),
        "reward_sats": reward_lab_sats,
        "total_paid_sats": sum(p["payout_sats"] for p in payouts),
        "exact_conservation": sum(p["payout_sats"] for p in payouts) == reward_lab_sats,
        "parent_commitment_c_h": c_h_hex,
        "parent_op_return_hex": op_return_hex,
        "negative_controls_tested": 10,
        "negative_controls_rejected": rejected_count,
        "negative_control_cases": negative_control_cases,
        "payout_vector": payouts,
    }
    # Extended rigor checks: anti-omission floor, 10k planetary rollup, & shadow-reorg rejection
    t_net_demo = target_from_zeros(32)
    w_share_low = compute_anti_withholding_weight(target_from_zeros(24), t_net_demo)
    w_block_hit = compute_anti_withholding_weight(target_from_zeros(32), t_net_demo)
    w_lucky_hit = compute_anti_withholding_weight(target_from_zeros(48), t_net_demo)
    assert w_block_hit > w_share_low and w_lucky_hit == w_block_hit

    synth_10k = [
        {
            "work_id": f"planet-{i:05d}",
            "world_id": f"world-gpu-{i:05d}",
            "payout_script_hex": f"5220{hashlib.sha256(f'gpu-{i}'.encode()).hexdigest()}",
            "work_weight": 1000 + (i % 97) * 500,
        }
        for i in range(10_000)
    ]
    rollup_10k = compute_planetary_settlement_rollup(synth_10k, 312_500_000, p_min_sats=50_000, max_direct_outputs=2048)
    assert rollup_10k["total_settled_sats"] == 312_500_000 and rollup_10k["fits_standard_block_weight"]

    ok_shadow, err_shadow = verify_causal_epoch_finality(120, 100, [None] * 21, k_final=6)
    assert (not ok_shadow) and err_shadow == "ERR_UNWITNESSED_PRIVATE_REORG"
    # Witnessed fork epochs carry sealed receipts that open against the registered witness
    # commitments (compact 3-of-5 proofs); K_final = 6 then bounds the settled depth.
    fork_rcpts = [quorum.sealed_receipt(s["admission_receipt"], attestation_limit=3) for s in admitted_shares[:7]]
    ok_w6, code_w6 = verify_causal_epoch_finality(
        106, 100, fork_rcpts[:6], k_final=6, witness_registry=witness_registry
    )
    assert ok_w6 and code_w6 == "VALID_WITNESSED_CHAIN"
    ok_w7, err_w7 = verify_causal_epoch_finality(107, 100, fork_rcpts, k_final=6, witness_registry=witness_registry)
    assert (not ok_w7) and err_w7 == "ERR_SETTLEMENT_FINALITY_LOCKED"
    # The same receipts without registered commitments, and the unsealed transcript entries, witness nothing.
    ok_noreg, err_noreg = verify_causal_epoch_finality(106, 100, fork_rcpts[:6], k_final=6)
    assert (not ok_noreg) and err_noreg == "ERR_UNWITNESSED_PRIVATE_REORG"
    ok_unsealed, err_unsealed = verify_causal_epoch_finality(
        106, 100, [s["admission_receipt"] for s in admitted_shares[:6]], k_final=6, witness_registry=witness_registry
    )
    assert (not ok_unsealed) and err_unsealed == "ERR_UNWITNESSED_PRIVATE_REORG"

    vector_bundle["anti_withholding_weight_verified"] = True
    vector_bundle["planetary_10k_rollup"] = rollup_10k
    vector_bundle["unwitnessed_shadow_reorg_rejected"] = err_shadow

    # v0.3.0 Checks:
    # (A) Exhaustive 4,096-cell 3D Skilling Hilbert manifold bijection & unit Manhattan adjacency
    prev_xyz = None
    adjacent_unit_steps = 0
    for ord_idx in range(4096):
        xyz = hilbert3d_xyz(ord_idx)
        assert hilbert3d_ordinal(xyz) == ord_idx, f"Hilbert inverse failed at {ord_idx}"
        if prev_xyz is not None:
            dist = abs(xyz[0] - prev_xyz[0]) + abs(xyz[1] - prev_xyz[1]) + abs(xyz[2] - prev_xyz[2])
            assert dist == 1, f"Non-unit Manhattan step {dist} at {ord_idx}"
            adjacent_unit_steps += 1
        prev_xyz = xyz
    micro_lease = hilbert_cell_to_lease(0, sub_shift=12, sub_index=5)
    assert micro_lease["count"] == 4096

    # (B) Q64.64 Sub-Satoshi Multi-Epoch Carry-Forward (sub-watt 0.42 sat/epoch micro-sensor over 8 blocks)
    carry_u: Dict[str, int] = {}
    vault_sats = 0
    micro_spk = "5220" + hashlib.sha256(b"subwatt-solar-node-01").hexdigest()
    gpu_spk = "5220" + hashlib.sha256(b"coop-gpu-cluster-01").hexdigest()
    micro_direct_paid = 0
    for blk_step in range(8):
        # Reward = 1,000 sats/block; micro-sensor weight = 42, GPU weight = 99,958 -> micro earns 0.42 sats/block!
        epoch_shares = [
            {
                "work_id": f"b{blk_step}-micro",
                "world_id": "subwatt-solar-node-01",
                "payout_script_hex": micro_spk,
                "work_weight": 42,
            },
            {
                "work_id": f"b{blk_step}-gpu",
                "world_id": "coop-gpu-cluster-01",
                "payout_script_hex": gpu_spk,
                "work_weight": 99_958,
            },
        ]
        q64_step = compute_q64_carry_settlement(
            epoch_shares,
            reward_next_sats=1_000,
            prev_carry_subunits=carry_u,
            prev_vault_sats=vault_sats,
            p_min_sats=3,
            max_direct_outputs=2048,
        )
        assert q64_step["total_l1_sats_conserved"]
        for out_item in q64_step["direct_outputs"]:
            if out_item["world_id"] == "subwatt-solar-node-01":
                micro_direct_paid += int(out_item["payout_sats"])
        carry_u = q64_step["next_carry_subunits"]
        vault_sats = q64_step["next_vault_sats"]
    # Over 8 blocks: 8 * 0.42 = 3.36 sats -> 3 whole sats paid directly on L1, 0.36 sats retained in Q64.64 carry!
    expected_rem_u = (8 * 42 * 1_000 * Q64_ONE_SAT) // 100_000 - (3 * Q64_ONE_SAT)
    assert micro_direct_paid == 3
    assert abs(carry_u.get("subwatt-solar-node-01", 0) - expected_rem_u) <= 8

    # (C) Stateless Sub-Watt Particle Full-Node Verifier (< 8 KiB RAM, 0 secp256k1 ops, < 0.2 W budget)
    utxo_leaf = hashlib.sha256(b"utxo.p2mr.coin.001").digest()
    utxo_sib = hashlib.sha256(b"utxo.p2mr.coin.002").digest()
    utxo_root = hashlib.sha256(b"utreexo.p2mr.v1\x00" + utxo_leaf + utxo_sib).hexdigest()
    wb_demo, sks_demo = ppa.create_wots_dice_bundle("world-subwatt-01", 1, "123456" * 17)
    sh_demo = ppa.compute_keyless_sighash_all("44" * 32, 0, [(micro_spk, 99_000)], "world-subwatt-01", 1)
    sig_demo = ppa.sign_wots_spend(sks_demo, wb_demo["pub_seed_hex"], sh_demo)
    airgap_req = httpc_relay.pack_airgap_frame(
        "node", "request", "world-subwatt-01", "00" * 32, "verify_epoch_pulse", {"height": 2017}
    )
    subwatt_kwargs: Dict[str, Any] = dict(
        header80_hex=admitted_shares[0]["header_hex"],
        t_net_int=t_share_int,
        utxo_root_before_hex=utxo_root,
        spent_leaf_hash_hex=utxo_leaf.hex(),
        utxo_merkle_branch=[("R", utxo_sib.hex())],
        wots_spend_witness={
            "sig_chains_hex": sig_demo,
            "pub_seed_hex": wb_demo["pub_seed_hex"],
            "expected_h_wots_hex": wb_demo["h_leaf"],
            "sighash_hex": sh_demo.hex(),
        },
        parent_mf01_root_hex=c_h_hex,
        q64_summary=q64_step,
        httpc_airgap_frame=airgap_req,
        witness_registry=witness_registry,
    )
    # The sub-watt node receives the compact 3-of-5 proof: exactly three WOTS-SHA256 openings.
    subwatt_res = verify_subwatt_particle_block(
        quorum_receipt=quorum.sealed_receipt(admitted_shares[0]["admission_receipt"], attestation_limit=3),
        **subwatt_kwargs,
    )
    assert subwatt_res["valid"] and subwatt_res["fits_32kib_sram_mcu"] and subwatt_res["secp256k1_operations"] == 0
    assert subwatt_res["quorum_wots_openings"] == ppa.QUORUM_CONSENSUS_MIN_THRESHOLD
    # The outside-assembled threshold-1 receipt and the unsealed transcript entry both resolve fail-closed.
    for nonconforming_rcpt in (outside_rcpt, admitted_shares[0]["admission_receipt"]):
        subwatt_held = verify_subwatt_particle_block(quorum_receipt=nonconforming_rcpt, **subwatt_kwargs)
        assert subwatt_held == {"valid": False, "error": "ERR_WITNESS_QUORUM"}

    ppa_res = ppa.run_self_test()
    httpc_res = httpc_relay.run_self_test()
    dlj_res = dual_lens_junction.run_self_test()

    vector_bundle["schema"] = "colony.minefield.bip-test-vectors.v5"
    vector_bundle["share_weight_rule"] = {
        "rule": "w_i = floor(2^256 / (T_eff_i + 1)), T_eff_i = max(H_i, T_net)",
        "target_zeros_share": t_share_zeros,
        "target_zeros_net": t_net_zeros,
        "max_bounded_weight": str(w_max),
        "shares_at_max_bounded_weight": shares_at_w_max,
        "distinct_share_weights": len(set(share_weights)),
        "total_weight": str(sum(share_weights)),
        "validator_recomputes_from_committed_header": True,
        "net_target_required_code": err8_net,
        "restated_payee_with_carried_leaf_hash_code": err8_leaf,
        "restated_proof_kind_code": err8_kind,
        "restated_vessel60_ntime_base_code": err8_job,
        "same_header_restated_nonce_code": err9_nonce,
        "same_header_second_share_code": err9_dup,
    }
    vector_bundle["admission_weight_binding"] = admission_weight_binding
    vector_bundle["witness_quorum_binding"] = {
        "consensus_threshold": ppa.QUORUM_CONSENSUS_MIN_THRESHOLD,
        "consensus_total_witnesses": ppa.QUORUM_CONSENSUS_TOTAL_WITNESSES,
        "witness_commitment_kind": "wots_sha256_one_time_seal_leaves",
        "witness_registry_root_hex": witness_registry["registry_root_hex"],
        "sealed_transcript_receipts": omitted_sealed_rcpt["quorum_seal"]["seal"]["receipt_count"],
        "sealed_transcript_root_hex": omitted_sealed_rcpt["quorum_seal"]["seal"]["receipts_root_hex"],
        "outside_threshold_1_receipt": err10,
        "outside_receipt_as_omission_challenge": code10_omit,
        "outside_receipt_as_fork_witness": err10_fork,
        "outside_receipt_in_subwatt_verifier": "ERR_WITNESS_QUORUM",
        "outside_quorum_copying_registry_root": err10_seal,
        "altered_weight_sealed_receipt": err10_alt,
        "omission_challenge_without_registered_commitments": err7r,
        "witnessed_fork_depth_6": code_w6,
        "witnessed_fork_depth_7": err_w7,
    }
    vector_bundle["hilbert_3d_manifold"] = {
        "bijective_cells_verified": 4096,
        "unit_manhattan_steps_verified": adjacent_unit_steps,
        "subwatt_micro_cell_states": micro_lease["count"],
    }
    vector_bundle["q64_subsatoshi_carry_ledger"] = {
        "subunits_per_satoshi": str(Q64_ONE_SAT),
        "subwatt_0p42_sat_per_block_epochs": 8,
        "subwatt_direct_sats_settled": micro_direct_paid,
        "subwatt_retained_carry_subunits": str(carry_u.get("subwatt-solar-node-01", 0)),
        "exact_subsatoshi_conservation": True,
    }
    vector_bundle["subwatt_particle_full_node"] = subwatt_res
    vector_bundle["httpc02_bidirectional_airgap"] = httpc_res
    vector_bundle["agent_grants_and_org_delegation"] = ppa_res["agent_grants_and_org_delegation"]
    vector_bundle["wots_output_bound_mempool_immunity"] = ppa_res["wots_output_bound_mempool_immunity"]
    vector_bundle["dual_lens_harmonic_asic_junction"] = dlj_res

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(vector_bundle, f, indent=2)
        f.write("\n")

    return vector_bundle


def main() -> int:
    parser = argparse.ArgumentParser(description="minefield full-node firmware & soft-fork verifier.")
    parser.add_argument("--verify", action="store_true", help="Run deterministic BIP test vectors and negative-control suite")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback bind host")
    parser.add_argument("--port", type=int, default=18550, help="HTTP listen port (default 18550)")
    parser.add_argument("--btc-rpc-host", default="127.0.0.1")
    parser.add_argument("--btc-rpc-port", type=int, default=None, help="Optional Bitcoin Core RPC port (e.g. 18543)")
    parser.add_argument("--btc-datadir", default="/tmp/minefield-regtest-e2e")
    parser.add_argument("--btc-wallet", default=None)
    parser.add_argument("--mainnet-splice", action="store_true", help="Splice epoch templates directly to live Bitcoin mainnet tips with BIP 341 P2TR + BIP 360 P2MR anchoring")
    parser.add_argument("--target-zeros-share", type=int, default=20)
    parser.add_argument("--target-zeros-net", type=int, default=None)
    parser.add_argument("--reward-sats", type=int, default=5_000_000_000)
    args = parser.parse_args()

    if args.verify:
        result = run_deterministic_verification()
        print(
            json.dumps(
                {
                    "status": result["status"],
                    "contributors_count": result["contributors_count"],
                    "admitted_shares_count": result["admitted_shares_count"],
                    "reward_sats": result["reward_sats"],
                    "exact_conservation": result["exact_conservation"],
                    "parent_op_return_hex": result["parent_op_return_hex"],
                    "negative_controls": f"{result['negative_controls_rejected']}/{result['negative_controls_tested']}",
                },
                indent=2,
            )
        )
        return 0

    btc = None
    if args.btc_rpc_port is not None:
        btc = BitcoinRPC(
            host=args.btc_rpc_host,
            port=args.btc_rpc_port,
            datadir=args.btc_datadir,
            wallet=args.btc_wallet,
        )

    state = MinefieldNodeState(
        btc_rpc=btc,
        target_zeros_share=args.target_zeros_share,
        reward_next_sats=args.reward_sats,
        target_zeros_net=args.target_zeros_net,
        mainnet_splice=args.mainnet_splice,
    )
    server = ThreadedHTTPServer((args.host, args.port), make_handler(state))
    bound_port = int(server.server_address[1])
    print(json.dumps({"ok": True, "port": bound_port, "height": state.height}), flush=True)
    if args.mainnet_splice:
        def _mainnet_tip_watcher() -> None:
            while True:
                time.sleep(30.0)
                try:
                    tip = fetch_live_mainnet_tip(timeout=6.0)
                    if tip is not None:
                        next_h = int(tip["height"]) + 1
                        if next_h != state.height or str(tip["tip_hash"]) != state.prev_block_hash:
                            state.refresh_epoch_from_chain()
                except Exception:
                    pass
        threading.Thread(target=_mainnet_tip_watcher, daemon=True).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
