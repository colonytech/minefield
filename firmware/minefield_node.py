#!/usr/bin/env python3
"""minefield Full-Node Firmware, Loopback HTTP Server (port 18550), and Soft-Fork Consensus Verifier."""

import argparse
import base64
import datetime
import hashlib
import http.server
import json
import os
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

import httpc_relay  # noqa: E402
import pricklypair_authority as ppa  # noqa: E402

MF01_OP_RETURN_PREFIX_HEX = "6a244d463031"  # OP_RETURN (0x6a) PUSH_36 (0x24) "MF01" (4d463031)


# ---------------------------------------------------------------------------
# Consensus Hashing, Commitment, Payout Conservation & Soft-Fork Validation
# ---------------------------------------------------------------------------


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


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


def build_parent_commitment(w_set: Sequence[Dict[str, Any]]) -> Tuple[str, str]:
    """Deterministically sort W_h by work_id, compute SHA256d Merkle root C_h, and encode MF01 OP_RETURN."""
    sorted_w = sorted(w_set, key=lambda item: str(item["work_id"]))
    leaves = []
    for item in sorted_w:
        canonical = (
            f"{item['work_id']}:{item['world_id']}:{item['payout_script_hex']}:{int(item['work_weight'])}"
        ).encode("utf-8")
        leaves.append(sha256d(b"minefield.leaf.v1\x00" + canonical))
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




def compute_anti_withholding_weight(achieved_hash_int: int, t_net_int: int) -> int:
    """Evaluate weight at max(H_i, T_net) so full block solutions earn maximum bounded weight
    (eliminating block-withholding sabotage while preventing lucky-outlier lottery variance)."""
    t_eff = max(int(achieved_hash_int), int(t_net_int))
    return (1 << 256) // (t_eff + 1)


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
) -> Tuple[bool, str]:
    """Reject deep secret shadow-mining reorgs lacking live independent pricklypair witness quorums."""
    reorg_depth = int(local_settled_tip_height) - int(fork_ancestor_height)
    for q_rcpt in fork_epochs_witness_quorums:
        if not q_rcpt or not ppa.WitnessQuorum.verify_admission_receipt(q_rcpt):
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
    """Enforce full minefield + pricklypair soft-fork consensus rules across parent h and child h+1."""
    seen_work_ids = set()
    seen_nonces = set()
    seen_leases_by_id: Dict[str, Tuple[str, int, int, int]] = {}
    ledger_check = ppa.AuthorityEpochLedger()

    expected_prev_hash = str(block_h["prev_block_hash"]).lower()
    t_share_int = int(block_h["t_share_int"])
    cutoff_ns = int(block_h["epoch_cutoff_ns"])

    for idx_s, share in enumerate(w_set):
        wid = str(share["work_id"])
        if wid in seen_work_ids:
            return False, "ERR_DUPLICATE_WORK_ID"
        seen_work_ids.add(wid)

        v_idx = int(share["version_idx"])
        l_base = int(share["lease_base_nonce"])
        l_cnt = int(share["lease_count"])
        nonce_val = int(share["nonce"])
        if not (l_base <= nonce_val < l_base + l_cnt):
            return False, "ERR_LEASE_OVERLAP"
        if (v_idx, nonce_val) in seen_nonces:
            return False, "ERR_LEASE_OVERLAP"
        seen_nonces.add((v_idx, nonce_val))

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

        _, hash_int, _ = sha256d_header(share["header_hex"])
        if hash_int > t_share_int:
            return False, "ERR_INVALID_POW"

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

    # Check omission challenge proofs prior to parent commitment acceptance
    if omission_proofs:
        for proof in omission_proofs:
            rcpt = proof.get("admission_receipt", {})
            if not ppa.WitnessQuorum.verify_admission_receipt(rcpt):
                continue
            if int(rcpt["epoch_height"]) == int(block_h["height"]) and int(rcpt["timestamp_ns"]) <= cutoff_ns:
                if str(rcpt["work_id"]) not in seen_work_ids:
                    return False, "ERR_OMISSION_CENSORSHIP"

    # Verify parent block h coinbase/commitment carries exact MF01 || C_h
    _, expected_op_return = build_parent_commitment(w_set)
    parent_scripts = [str(s).lower() for s in block_h.get("commitment_scripts_hex", [])]
    if expected_op_return.lower() not in parent_scripts:
        return False, "ERR_BAD_PARENT_COMMITMENT"

    # Verify child block h+1 deterministic proportional payback conservation
    r_next = int(block_h1["reward_sats"])
    expected_payouts = compute_next_block_payouts(w_set, r_next)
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


class MinefieldNodeState:
    def __init__(self, btc_rpc: Optional[BitcoinRPC] = None, target_zeros_share: int = 20, reward_next_sats: int = 5_000_000_000):
        self.lock = threading.Lock()
        self.btc_rpc = btc_rpc
        self.target_zeros_share = target_zeros_share
        self.reward_next_sats = reward_next_sats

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
        self.receipts_by_work_id: Dict[str, Dict[str, Any]] = {}

        self.refresh_epoch_from_chain()

    def refresh_epoch_from_chain(self) -> Dict[str, Any]:
        with self.lock:
            if self.btc_rpc is not None:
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
            self.epoch_id = f"epoch-{self.height}-{self.prev_block_hash[:12]}"
            self.epoch_cutoff_ns = time.time_ns() + 600 * 1_000_000_000
            return self._epoch_dict_unlocked()

    def _epoch_dict_unlocked(self) -> Dict[str, Any]:
        t_share = target_from_zeros(self.target_zeros_share)
        t_net = target_from_zeros(min(32, self.target_zeros_share + 4))
        return {
            "height": self.height,
            "epoch_id": self.epoch_id,
            "prev_block_hash": self.prev_block_hash,
            "header_template_hex": self.header_template_hex,
            "t_net_hex": f"{t_net:064x}",
            "t_share_hex": f"{t_share:064x}",
            "t_share_int": str(t_share),
            "target_zeros_share": self.target_zeros_share,
            "parent_commitment_hex": self.parent_commitment_hex,
            "epoch_cutoff_ts": self.epoch_cutoff_ns // 1_000_000_000,
            "epoch_cutoff_ns": self.epoch_cutoff_ns,
            "reward_next_sats": self.reward_next_sats,
            "admitted_share_count": len(self.admitted_shares),
            "active_engines": len(self.leases),
        }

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
            return entry

    def issue_lease(self, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        with self.lock:
            world_id = str(body["world_id"])
            v_idx = int(body.get("version_idx", 0))
            count = int(body.get("count", 4194304))
            engine_id = int(body.get("engine_id", 0))
            if count <= 0:
                return 400, {"error": "invalid_count"}

            if body.get("base_nonce") is not None:
                base_nonce = int(body["base_nonce"])
            else:
                base_nonce = self.next_nonce_by_version.get(v_idx, 0)

            candidate_range = (v_idx, base_nonce, count)
            for existing in self.leases.values():
                ex_range = (existing["version_idx"], existing["base_nonce"], existing["count"])
                if _leases_overlap(candidate_range, ex_range):
                    return 409, {
                        "error": "overlap",
                        "detail": f"Requested range {candidate_range} overlaps lease {existing['lease_id']}",
                    }

            if base_nonce + count > self.next_nonce_by_version.get(v_idx, 0):
                self.next_nonce_by_version[v_idx] = base_nonce + count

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
            lease_obj = {
                "lease_id": lease_id,
                "epoch_id": self.epoch_id,
                "world_id": world_id,
                "engine_id": engine_id,
                "version_idx": v_idx,
                "base_nonce": base_nonce,
                "count": count,
                "payout_script_hex": spk_hex,
                "payout_p2mr_root_hex": p2mr_hex,
            }
            self.leases[lease_id] = lease_obj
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

            share_target_int = target_from_zeros(int(payload.get("target_zeros", self.target_zeros_share)))
            weight = compute_work_weight(min(t_share, share_target_int))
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
            self.receipts_by_work_id[work_id] = receipt
            c_h_hex, _ = build_parent_commitment(self.admitted_shares)
            self.parent_commitment_hex = c_h_hex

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


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(node_state: MinefieldNodeState):
    class MinefieldHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return  # Quiet deterministic server logs

        def _send_json(self, status: int, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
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
                            "admitted_share_count": len(node_state.admitted_shares),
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
            else:
                self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""

            if self.path == "/v1/httpc/submit":
                code, resp = node_state.submit_httpc_share(raw)
                self._send_json(code, resp)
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
            else:
                self._send_json(404, {"error": "not_found"})

    return MinefieldHandler


# ---------------------------------------------------------------------------
# Deterministic BIP Test Vectors & 7 Adversarial Controls (`--verify`)
# ---------------------------------------------------------------------------


def run_deterministic_verification(vectors_out_path: Optional[str] = None) -> Dict[str, Any]:
    """Verify 17-contributor 5,000,000,000-sat conservation + 7/7 adversarial rejections."""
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
    quorum = ppa.WitnessQuorum(threshold=3, total_witnesses=5, seed_tag="minefield.bip.vectors.v1")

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
            # Vary share threshold (8, 9, or 10 zero bits if met, else 8) to exercise non-uniform weights
            eff_zeros = 8 + (s_num % 2) if int(found_hash_hex, 16) <= target_from_zeros(8 + (s_num % 2)) else 8
            w_weight = compute_work_weight(target_from_zeros(eff_zeros))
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

    block_h = {
        "height": 2016,
        "prev_block_hash": prev_hash_hex,
        "t_share_int": str(t_share_int),
        "epoch_cutoff_ns": 1796292500_000_000_000,
        "commitment_scripts_hex": [op_return_hex],
    }
    block_h1 = {
        "height": 2017,
        "reward_sats": reward_lab_sats,
        "payout_outputs": payouts,
    }

    ok_valid, code_valid = validate_block_softfork(block_h, block_h1, admitted_shares)
    assert ok_valid and code_valid == "VALID", f"Valid baseline rejected: {code_valid}"

    # 7 Adversarial Controls
    adversarial_cases = []

    # Case 1: Duplicate work_id
    dup_w = list(admitted_shares) + [dict(admitted_shares[0])]
    ok1, err1 = validate_block_softfork(block_h, block_h1, dup_w)
    assert not ok1 and err1 == "ERR_DUPLICATE_WORK_ID"
    adversarial_cases.append({"case": "duplicate_work_id", "rejected": not ok1, "code": err1})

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
    adversarial_cases.append({"case": "overlapping_lease", "rejected": not ok2, "code": err2})

    # Case 3: Wrong-source header (mismatched prev_block_hash)
    ws_share = dict(admitted_shares[0])
    bad_hdr = bytearray.fromhex(ws_share["header_hex"])
    bad_hdr[10] ^= 0xFF
    ws_share["header_hex"] = bytes(bad_hdr).hex()
    ok3, err3 = validate_block_softfork(block_h, block_h1, [ws_share] + list(admitted_shares[1:]))
    assert not ok3 and err3 == "ERR_WRONG_SOURCE"
    adversarial_cases.append({"case": "wrong_source_header", "rejected": not ok3, "code": err3})

    # Case 4: Authority epoch replay / rollback
    rb_share0 = dict(admitted_shares[0])
    rb_share1 = dict(admitted_shares[1])
    rb_share1["world_id"] = rb_share0["world_id"]
    rb_share1["witness_proof_hex"] = rb_share0["witness_proof_hex"]
    rb_share1["expected_world_epoch"] = None
    ok4, err4 = validate_block_softfork(block_h, block_h1, [rb_share0, rb_share1] + list(admitted_shares[2:]))
    assert not ok4 and err4 == "ERR_EPOCH_ROLLBACK"
    adversarial_cases.append({"case": "authority_epoch_replay", "rejected": not ok4, "code": err4})

    # Case 5: Tampered parent commitment MF01 root
    bad_block_h = dict(block_h)
    bad_block_h["commitment_scripts_hex"] = [MF01_OP_RETURN_PREFIX_HEX + ("ab" * 32)]
    ok5, err5 = validate_block_softfork(bad_block_h, block_h1, admitted_shares)
    assert not ok5 and err5 == "ERR_BAD_PARENT_COMMITMENT"
    adversarial_cases.append({"case": "tampered_parent_commitment", "rejected": not ok5, "code": err5})

    # Case 6: Wrong child coinbase payout by 1 satoshi (stealing 1 sat from contributor 0 to contributor 1)
    tampered_payouts = [dict(p) for p in payouts]
    tampered_payouts[0]["payout_sats"] -= 1
    tampered_payouts[1]["payout_sats"] += 1
    bad_block_h1 = dict(block_h1)
    bad_block_h1["payout_outputs"] = tampered_payouts
    ok6, err6 = validate_block_softfork(block_h, bad_block_h1, admitted_shares)
    assert not ok6 and err6 == "ERR_WRONG_PAYOUT"
    adversarial_cases.append({"case": "wrong_payout_by_1_sat", "rejected": not ok6, "code": err6})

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
    ok7, err7 = validate_block_softfork(
        censored_block_h,
        censored_block_h1,
        censored_w,
        omission_proofs=[{"admission_receipt": omitted_share["admission_receipt"]}],
    )
    assert not ok7 and err7 == "ERR_OMISSION_CENSORSHIP"
    adversarial_cases.append({"case": "omission_censorship_challenge", "rejected": not ok7, "code": err7})

    rejected_count = sum(1 for c in adversarial_cases if c["rejected"])
    assert rejected_count == 7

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
        "adversarial_controls_tested": 7,
        "adversarial_controls_rejected": rejected_count,
        "adversarial_cases": adversarial_cases,
        "payout_vector": payouts,
    }
    # Extended rigor checks: anti-withholding floor, 10k planetary rollup, & shadow-reorg rejection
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

    vector_bundle["anti_withholding_weight_verified"] = True
    vector_bundle["planetary_10k_rollup"] = rollup_10k
    vector_bundle["unwitnessed_shadow_reorg_rejected"] = err_shadow

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(vector_bundle, f, indent=2)
        f.write("\n")

    return vector_bundle


def main() -> int:
    parser = argparse.ArgumentParser(description="minefield full-node firmware & soft-fork verifier.")
    parser.add_argument("--verify", action="store_true", help="Run deterministic BIP test vectors and adversarial suite")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback bind host")
    parser.add_argument("--port", type=int, default=18550, help="HTTP listen port (default 18550)")
    parser.add_argument("--btc-rpc-host", default="127.0.0.1")
    parser.add_argument("--btc-rpc-port", type=int, default=None, help="Optional Bitcoin Core RPC port (e.g. 18543)")
    parser.add_argument("--btc-datadir", default="/tmp/minefield-regtest-e2e")
    parser.add_argument("--btc-wallet", default=None)
    parser.add_argument("--target-zeros-share", type=int, default=20)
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
                    "adversarial_controls": f"{result['adversarial_controls_rejected']}/{result['adversarial_controls_tested']}",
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
    )
    server = ThreadedHTTPServer((args.host, args.port), make_handler(state))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
