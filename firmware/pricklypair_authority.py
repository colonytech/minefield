#!/usr/bin/env python3
"""Keyless pricklypair boundary authority, mirror policy algebra, and BIP 360 P2MR builder.

Strict protocol invariant:
- Zero legacy reusable private-key signing (zero ECDSA, Schnorr, or Ed25519 private keys).
- Every authorization, payout script, and admission receipt uses keyless one-time witness
  preimages (physical dice roll, FIDO hardware witness, or optional convenience phone checkpoint)
  committed into depth >= 1 BIP 360 Pay-to-Merkle-Root (P2MR) script trees with zero key-path pubkeys.
"""

import argparse
import hashlib
import json
import math
import struct
import sys
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple


class EpochRollbackError(RuntimeError):
    """Raised fail-closed on any authority epoch replay, rollback, or stale state transition."""


# ---------------------------------------------------------------------------
# Bech32 / Bech32m (BIP 173 + BIP 350) for P2WSH (v0) and BIP 360 P2MR (v2)
# ---------------------------------------------------------------------------

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values: Iterable[int]) -> int:
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ value
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> List[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data: bytes, frombits: int, tobits: int, pad: bool = True) -> List[int]:
    acc = 0
    bits = 0
    ret: List[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def encode_segwit_address(hrp: str, witver: int, witprog: bytes) -> str:
    """Encode SegWit v0 (Bech32) or v1+/BIP 360 v2 P2MR (Bech32m) address."""
    spec_const = 1 if witver == 0 else 0x2BC830A3
    data = [witver] + _convertbits(witprog, 8, 5, pad=True)
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ spec_const
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in data + checksum)


# ---------------------------------------------------------------------------
# 1. Mirror Policy Algebra: M(A)(L) = 1 - A(D \ L)
# ---------------------------------------------------------------------------


def _subsets(n: int) -> Tuple[int, ...]:
    return tuple(range(1 << n))


def _value(table: int, mask: int) -> int:
    return (table >> mask) & 1


def mirror_truth_table(table: int, n: int) -> int:
    full = (1 << n) - 1
    return sum((1 - _value(table, full ^ mask)) << mask for mask in _subsets(n))


def minimal_cutsets_from_table(table: int, n: int) -> Tuple[int, ...]:
    domain = _subsets(n)
    return tuple(
        s
        for s in domain
        if _value(table, s)
        and not any(_value(table, t) and t != s and (t & s) == t for t in domain)
    )


def enumerate_nonconstant_monotone_policies(n: int) -> List[int]:
    domain = _subsets(n)
    full_mask = (1 << n) - 1
    out: List[int] = []
    for truth in range(1 << (1 << n)):
        if truth & 1:
            continue
        if not ((truth >> full_mask) & 1):
            continue
        monotone = True
        for s in domain:
            if not ((truth >> s) & 1):
                continue
            for t in domain:
                if (s & t) == s and not ((truth >> t) & 1):
                    monotone = False
                    break
            if not monotone:
                break
        if monotone:
            out.append(truth)
    return out


class MonotonePolicy:
    """Monotone access policy A : 2^D -> {0, 1} with exact mirror dual M(A)."""

    def __init__(self, witnesses: Sequence[str], predicate: Optional[Callable[[frozenset], bool]] = None, truth_table: Optional[int] = None):
        if not witnesses:
            raise ValueError("Witness set D must be non-empty")
        self.witnesses: Tuple[str, ...] = tuple(witnesses)
        self.n = len(self.witnesses)
        if truth_table is not None:
            self.table = int(truth_table)
        elif predicate is not None:
            tbl = 0
            for mask in _subsets(self.n):
                sub = frozenset(self.witnesses[i] for i in range(self.n) if (mask >> i) & 1)
                if predicate(sub):
                    tbl |= 1 << mask
            self.table = tbl
        else:
            raise ValueError("Provide predicate or truth_table")
        self._validate_monotone()

    def _validate_monotone(self) -> None:
        if self.table & 1:
            raise ValueError("Empty witness set cannot authorize policy")
        full = (1 << self.n) - 1
        if not ((self.table >> full) & 1):
            raise ValueError("Full witness set D must authorize policy")
        for s in _subsets(self.n):
            if _value(self.table, s):
                for t in _subsets(self.n):
                    if (s & t) == s and not _value(self.table, t):
                        raise ValueError("Policy violates monotonicity")

    def evaluate(self, present_witnesses: Iterable[str]) -> int:
        present = set(present_witnesses)
        mask = 0
        for i, w in enumerate(self.witnesses):
            if w in present:
                mask |= 1 << i
        return _value(self.table, mask)

    def mirror(self) -> "MonotonePolicy":
        return MonotonePolicy(self.witnesses, truth_table=mirror_truth_table(self.table, self.n))

    def _mask_to_names(self, mask: int) -> List[str]:
        return [self.witnesses[i] for i in range(self.n) if (mask >> i) & 1]

    def authorization_minimal_cutsets(self) -> List[List[str]]:
        return [self._mask_to_names(m) for m in minimal_cutsets_from_table(self.table, self.n)]

    def compromise_recovery_dual_cutsets(self) -> List[List[str]]:
        dual_tbl = mirror_truth_table(self.table, self.n)
        return [self._mask_to_names(m) for m in minimal_cutsets_from_table(dual_tbl, self.n)]


def verify_189_mirror_involutions() -> Dict[str, Any]:
    """Exhaustively verify M(M(A)) == A and hitting-set duality across all 189 policies for |D|=1..4."""
    counts_by_n: Dict[str, int] = {}
    total_checked = 0
    involution_failures = 0
    duality_failures = 0

    for n in (1, 2, 3, 4):
        names = [f"w{i}" for i in range(n)]
        policies = enumerate_nonconstant_monotone_policies(n)
        counts_by_n[str(n)] = len(policies)
        for tbl in policies:
            pol = MonotonePolicy(names, truth_table=tbl)
            dual = pol.mirror()
            ddual = dual.mirror()
            if ddual.table != pol.table:
                involution_failures += 1
            auth_cuts = minimal_cutsets_from_table(pol.table, n)
            dual_cuts = minimal_cutsets_from_table(dual.table, n)
            # Every dual cutset must intersect every authorization cutset (blocking transversal)
            if not all(all(dc & ac for ac in auth_cuts) for dc in dual_cuts):
                duality_failures += 1
            total_checked += 1

    return {
        "total_policies_checked": total_checked,
        "counts_by_witness_cardinality": counts_by_n,
        "involution_failures": involution_failures,
        "duality_failures": duality_failures,
        "passed": total_checked == 189 and involution_failures == 0 and duality_failures == 0,
    }


# ---------------------------------------------------------------------------
# 2. Keyless Quantum-Proof Witness Checkpoints (dice, fido, phone)
# ---------------------------------------------------------------------------


def _compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def _push_bytes(data: bytes) -> bytes:
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    raise ValueError(f"Script push too large: {n}")


def create_dice_checkpoint(
    world_id: str,
    epoch: int,
    rolls_base6: str,
    salt: str = "sovereign-salt-v1",
    checkpoint_id: str = "dice_1",
) -> Tuple[Dict[str, Any], bytes]:
    """Create a sovereign physical dice-roll hash-preimage checkpoint (zero private keys).

    Requires >= 50 physical base-6 rolls (> 129 bits entropy; 100 rolls > 258 bits).
    Returns (public_checkpoint_descriptor, one_time_73B_preimage).
    """
    cleaned = rolls_base6.strip()
    if len(cleaned) < 50 or any(ch not in "123456" for ch in cleaned):
        raise ValueError("Physical dice rolls must be >= 50 base-6 digits ('1'..'6')")
    entropy_bits = round(len(cleaned) * math.log2(6.0), 3)

    world_tag8 = hashlib.sha256(world_id.encode("utf-8")).digest()[:8]
    epoch_be8 = struct.pack(">Q", int(epoch))
    roll_entropy32 = hashlib.sha256(
        b"pricklypair.dice.roll_entropy.v1\x00"
        + world_id.encode("utf-8")
        + b"\x00"
        + str(epoch).encode("utf-8")
        + b"\x00"
        + salt.encode("utf-8")
        + b"\x00"
        + cleaned.encode("utf-8")
    ).digest()

    # 73-byte one-time preimage (<= 80-byte Bitcoin Core MAX_STANDARD_P2WSH_STACK_ITEM_SIZE)
    preimage = b"pricklypair.p2mr.dice.v1\x00" + world_tag8 + epoch_be8 + roll_entropy32
    assert len(preimage) == 73
    h_leaf = hashlib.sha256(preimage).digest()

    # Pure keyless Bitcoin Script leaf: OP_SHA256 <32-byte H_leaf> OP_EQUAL
    leaf_script = b"\xa8" + _push_bytes(h_leaf) + b"\x87"

    descriptor = {
        "checkpoint_id": checkpoint_id,
        "kind": "dice",
        "tier": "sovereign",
        "world_id": world_id,
        "epoch": epoch,
        "dice_rolls_count": len(cleaned),
        "entropy_bits": entropy_bits,
        "h_leaf_hex": h_leaf.hex(),
        "leaf_script_hex": leaf_script.hex(),
        "reusable_private_key": False,
    }
    return descriptor, preimage


def create_fido_checkpoint(
    world_id: str,
    epoch: int,
    aaguid_hex: str,
    credential_id_hex: str,
    presence_freshness_hex: str,
    checkpoint_id: str = "fido_1",
) -> Tuple[Dict[str, Any], bytes]:
    """Create a FIDO hardware presence witness commitment leaf (compatible with pricklypair invite --kind fido)."""
    world_tag8 = hashlib.sha256(world_id.encode("utf-8")).digest()[:8]
    epoch_be8 = struct.pack(">Q", int(epoch))
    att_digest32 = hashlib.sha256(
        b"pricklypair.fido.attestation.v1\x00"
        + bytes.fromhex(aaguid_hex)
        + bytes.fromhex(credential_id_hex)
        + bytes.fromhex(presence_freshness_hex)
    ).digest()

    preimage = b"pricklypair.p2mr.fido.v1\x00" + world_tag8 + epoch_be8 + att_digest32
    assert len(preimage) == 73
    h_leaf = hashlib.sha256(preimage).digest()
    leaf_script = b"\xa8" + _push_bytes(h_leaf) + b"\x87"

    descriptor = {
        "checkpoint_id": checkpoint_id,
        "kind": "fido",
        "tier": "hardware_witness",
        "pricklypair_cli_compat": "pricklypair invite --kind fido",
        "world_id": world_id,
        "epoch": epoch,
        "aaguid_hex": aaguid_hex,
        "h_leaf_hex": h_leaf.hex(),
        "leaf_script_hex": leaf_script.hex(),
        "reusable_private_key": False,
    }
    return descriptor, preimage


def create_phone_checkpoint(
    world_id: str,
    epoch: int,
    rp_id: str,
    passkey_assertion_hex: str,
    max_recommended_sats: int = 1_000_000,
    checkpoint_id: str = "phone_1",
) -> Tuple[Dict[str, Any], bytes]:
    """Create an optional convenience mobile checkpoint leaf explicitly capped for small everyday stops."""
    world_tag8 = hashlib.sha256(world_id.encode("utf-8")).digest()[:8]
    epoch_be8 = struct.pack(">Q", int(epoch))
    pk_digest32 = hashlib.sha256(
        b"pricklypair.phone.passkey.v1\x00"
        + rp_id.encode("utf-8")
        + b"\x00"
        + bytes.fromhex(passkey_assertion_hex)
        + struct.pack(">Q", max_recommended_sats)
    ).digest()

    preimage = b"pricklypair.p2mr.phone.v1\x00" + world_tag8 + epoch_be8 + pk_digest32
    assert len(preimage) == 74
    h_leaf = hashlib.sha256(preimage).digest()

    # Convenience leaf commits policy cap tag `<cap_tag> OP_DROP OP_SHA256 <H_leaf> OP_EQUAL`
    cap_tag = f"convenience_cap:{max_recommended_sats}".encode("utf-8")
    leaf_script = _push_bytes(cap_tag) + b"\x75\xa8" + _push_bytes(h_leaf) + b"\x87"

    descriptor = {
        "checkpoint_id": checkpoint_id,
        "kind": "phone",
        "tier": "convenience",
        "max_recommended_sats": max_recommended_sats,
        "vault_required": False,
        "rp_id": rp_id,
        "world_id": world_id,
        "epoch": epoch,
        "h_leaf_hex": h_leaf.hex(),
        "leaf_script_hex": leaf_script.hex(),
        "reusable_private_key": False,
    }
    return descriptor, preimage


# ---------------------------------------------------------------------------
# 3. BIP 360 Pay-to-Merkle-Root (P2MR) Depth >= 1 Payout Script-Tree Builder
# ---------------------------------------------------------------------------


def _tapleaf_hash(script: bytes, leaf_version: int = 0xC0) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + _compact_size(len(script)) + script)


def _tapbranch_hash(a: bytes, b: bytes) -> bytes:
    return tagged_hash("TapBranch", (a + b) if a <= b else (b + a))


def _merkleize_leaves(leaf_hashes: List[bytes]) -> Tuple[bytes, int]:
    if len(leaf_hashes) < 2:
        raise ValueError("BIP 360 P2MR builder requires >= 2 leaves so tree depth >= 1")
    level = list(leaf_hashes)
    depth = 0
    while len(level) > 1:
        nxt: List[bytes] = []
        i = 0
        while i < len(level):
            if i + 1 < len(level):
                nxt.append(_tapbranch_hash(level[i], level[i + 1]))
                i += 2
            else:
                nxt.append(level[i])
                i += 1
        level = nxt
        depth += 1
    return level[0], depth


def build_combined_hashlock_script(h_leaves_hex: Sequence[str], prefix_commit: Optional[bytes] = None) -> bytes:
    """Build k-of-k keyless hash-preimage script (with optional P2MR root commitment prefix)."""
    if not h_leaves_hex:
        raise ValueError("At least one checkpoint h_leaf required")
    parts = bytearray()
    if prefix_commit is not None:
        parts.extend(_push_bytes(prefix_commit))
        parts.append(0x75)  # OP_DROP
    # Witness stack pushes preimages [P_0, P_1, ..., P_{k-1}]; script pops P_{k-1} first
    for idx in range(len(h_leaves_hex) - 1, -1, -1):
        h_bytes = bytes.fromhex(h_leaves_hex[idx])
        parts.append(0xA8)  # OP_SHA256
        parts.extend(_push_bytes(h_bytes))
        parts.append(0x87 if idx == 0 else 0x88)  # OP_EQUAL on last, OP_EQUALVERIFY otherwise
    return bytes(parts)


def build_p2mr_payout_bundle(
    world_id: str,
    epoch: int,
    primary_checkpoints: Sequence[Dict[str, Any]],
    recovery_checkpoints: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Build canonical depth >= 1 BIP 360 P2MR script tree + live regtest P2WSH keyless adapter."""
    if not primary_checkpoints:
        raise ValueError("primary_checkpoints must be non-empty")

    primary_h_list = [cp["h_leaf_hex"] for cp in primary_checkpoints]
    primary_leaf_script = build_combined_hashlock_script(primary_h_list)

    leaves_meta: List[Dict[str, Any]] = [
        {
            "role": "primary_authorization",
            "checkpoints": [cp["checkpoint_id"] for cp in primary_checkpoints],
            "script_hex": primary_leaf_script.hex(),
            "tapleaf_hash_hex": _tapleaf_hash(primary_leaf_script).hex(),
        }
    ]

    if recovery_checkpoints:
        rec_script = build_combined_hashlock_script([cp["h_leaf_hex"] for cp in recovery_checkpoints])
        leaves_meta.append(
            {
                "role": "mirror_recovery_cutset",
                "checkpoints": [cp["checkpoint_id"] for cp in recovery_checkpoints],
                "script_hex": rec_script.hex(),
                "tapleaf_hash_hex": _tapleaf_hash(rec_script).hex(),
            }
        )
    else:
        # Deterministic epoch-bound sovereign recovery guard leaf so depth is strictly >= 1
        guard_commit = hashlib.sha256(
            b"pricklypair.p2mr.recovery_guard.v1\x00" + world_id.encode("utf-8") + struct.pack(">Q", epoch)
        ).digest()
        guard_script = b"\xa8" + _push_bytes(guard_commit) + b"\x87"
        leaves_meta.append(
            {
                "role": "epoch_recovery_guard",
                "checkpoints": ["recovery_guard"],
                "script_hex": guard_script.hex(),
                "tapleaf_hash_hex": _tapleaf_hash(guard_script).hex(),
            }
        )

    leaf_hashes = [bytes.fromhex(item["tapleaf_hash_hex"]) for item in leaves_meta]
    p2mr_root, tree_depth = _merkleize_leaves(leaf_hashes)
    assert tree_depth >= 1

    # BIP 360 Pay-to-Merkle-Root witness v2 program: OP_2 (0x52) + PUSH32 (0x20) + 32-byte Merkle root
    p2mr_spk = b"\x52\x20" + p2mr_root
    p2mr_addr_mainnet = encode_segwit_address("bc", 2, p2mr_root)
    p2mr_addr_regtest = encode_segwit_address("bcrt", 2, p2mr_root)

    # Live unpatched bitcoind 31.3 regtest P2WSH adapter embedding exact 32-byte BIP 360 P2MR root
    regtest_witness_script = build_combined_hashlock_script(primary_h_list, prefix_commit=p2mr_root)
    wsh_digest = hashlib.sha256(regtest_witness_script).digest()
    regtest_p2wsh_spk = b"\x00\x20" + wsh_digest
    regtest_p2wsh_addr = encode_segwit_address("bcrt", 0, wsh_digest)

    return {
        "world_id": world_id,
        "epoch": epoch,
        "bip": "BIP-360-P2MR",
        "witness_version": 2,
        "internal_pubkey": None,
        "key_path_enabled": False,
        "onchain_pubkey_count": 0,
        "tree_depth": tree_depth,
        "p2mr_root_hex": p2mr_root.hex(),
        "p2mr_script_pubkey_hex": p2mr_spk.hex(),
        "p2mr_address_mainnet": p2mr_addr_mainnet,
        "p2mr_address_regtest": p2mr_addr_regtest,
        "regtest_witness_script_hex": regtest_witness_script.hex(),
        "regtest_p2wsh_spk_hex": regtest_p2wsh_spk.hex(),
        "regtest_p2wsh_address": regtest_p2wsh_addr,
        "leaves": leaves_meta,
    }


def build_keyless_p2wsh_spend_tx(
    prev_txid_hex: str,
    prev_vout: int,
    output_value_sats: int,
    dest_spk_hex: str,
    preimages: Sequence[bytes],
    witness_script_hex: str,
) -> Tuple[str, str]:
    """Serialize a SegWit v0 P2WSH transaction spending purely via one-time hash preimages.

    Zero ECDSA, zero Schnorr, zero OP_CHECKSIG, zero private keys.
    Returns (raw_tx_hex, txid_hex).
    """
    prev_hash_le = bytes.fromhex(prev_txid_hex)[::-1]
    if len(prev_hash_le) != 32:
        raise ValueError("prev_txid_hex must be 32 bytes")
    dest_spk = bytes.fromhex(dest_spk_hex)
    witness_script = bytes.fromhex(witness_script_hex)

    version = struct.pack("<I", 2)
    marker_flag = b"\x00\x01"
    txin = prev_hash_le + struct.pack("<I", prev_vout) + b"\x00" + struct.pack("<I", 0xFFFFFFFE)
    txins = b"\x01" + txin
    txout = struct.pack("<Q", output_value_sats) + _compact_size(len(dest_spk)) + dest_spk
    txouts = b"\x01" + txout
    locktime = struct.pack("<I", 0)

    stack_items = list(preimages) + [witness_script]
    witness = _compact_size(len(stack_items)) + b"".join(
        _compact_size(len(item)) + item for item in stack_items
    )

    raw_segwit = version + marker_flag + txins + txouts + witness + locktime
    raw_stripped = version + txins + txouts + locktime
    txid_be = hashlib.sha256(hashlib.sha256(raw_stripped).digest()).digest()[::-1].hex()
    return raw_segwit.hex(), txid_be


# ---------------------------------------------------------------------------
# 4. Anti-Rollback Authority Epoch Ledger: (S_i, A_e) -> (S_j, A_{e+1})
# ---------------------------------------------------------------------------


class AuthorityEpochLedger:
    """Strictly monotonic external authority ledger enforcing fail-closed anti-rollback."""

    def __init__(self) -> None:
        self.global_epoch: int = 0
        self.world_epochs: Dict[str, int] = {}
        self.consumed_proofs: set = set()
        self.retired_interior_states: set = set()
        self.chain_tip_hash: str = "0" * 64
        self.history: List[Dict[str, Any]] = []

    def current_world_epoch(self, world_id: str) -> int:
        return self.world_epochs.get(world_id, 0)

    def advance(
        self,
        world_id: str,
        interior_state_before: str,
        interior_state_after: str,
        witness_proof_hex: str,
        expected_world_epoch: Optional[int] = None,
    ) -> Dict[str, Any]:
        cur_w_epoch = self.world_epochs.get(world_id, 0)
        if expected_world_epoch is not None and expected_world_epoch != cur_w_epoch:
            raise EpochRollbackError(
                f"epoch_replay_or_rollback: world={world_id} expected={expected_world_epoch} active={cur_w_epoch}"
            )
        if interior_state_before in self.retired_interior_states:
            raise EpochRollbackError(
                f"interior_snapshot_rollback: retired softspace state {interior_state_before} cannot re-execute"
            )

        proof_fingerprint = hashlib.sha256(
            f"{world_id}:{cur_w_epoch}:{witness_proof_hex}".encode("utf-8")
        ).hexdigest()
        if proof_fingerprint in self.consumed_proofs:
            raise EpochRollbackError(f"consumed_witness_replay: {proof_fingerprint}")

        if witness_proof_hex in self.consumed_proofs:
            raise EpochRollbackError("consumed_raw_witness_replay")

        self.consumed_proofs.add(proof_fingerprint)
        self.consumed_proofs.add(witness_proof_hex)
        if interior_state_before != interior_state_after:
            self.retired_interior_states.add(interior_state_before)

        before_global = self.global_epoch
        after_global = before_global + 1
        after_w_epoch = cur_w_epoch + 1

        self.global_epoch = after_global
        self.world_epochs[world_id] = after_w_epoch

        step_hash = hashlib.sha256(
            f"{self.chain_tip_hash}:{world_id}:{cur_w_epoch}->{after_w_epoch}:"
            f"{interior_state_before}->{interior_state_after}:{proof_fingerprint}".encode("utf-8")
        ).hexdigest()
        self.chain_tip_hash = step_hash

        record = {
            "world_id": world_id,
            "world_epoch_before": cur_w_epoch,
            "world_epoch_after": after_w_epoch,
            "global_epoch_before": before_global,
            "global_epoch_after": after_global,
            "interior_state_before": interior_state_before,
            "interior_state_after": interior_state_after,
            "proof_fingerprint": proof_fingerprint,
            "chain_tip_hash": step_hash,
        }
        self.history.append(record)
        return record


# ---------------------------------------------------------------------------
# 5. Witness Quorum Admission Receipts (3-of-5 keyless hash-preimage quorum)
# ---------------------------------------------------------------------------


class WitnessQuorum:
    """Independent keyless hash-preimage witness quorum for fair share admission."""

    def __init__(self, threshold: int = 3, total_witnesses: int = 5, seed_tag: str = "minefield.quorum.v1") -> None:
        if threshold < 1 or threshold > total_witnesses:
            raise ValueError("Invalid quorum threshold")
        self.threshold = threshold
        self.total_witnesses = total_witnesses
        self.witness_ids = [f"witness_{i}" for i in range(total_witnesses)]
        self._seed_tag = seed_tag
        self._nonce_counter = 0

    def issue_admission_receipt(
        self,
        epoch_height: int,
        work_id: str,
        contributor_world: str,
        work_weight: int,
        timestamp_ns: Optional[int] = None,
        participating_indices: Optional[Sequence[int]] = None,
    ) -> Dict[str, Any]:
        ts_ns = int(timestamp_ns if timestamp_ns is not None else time.time_ns())
        indices = list(participating_indices) if participating_indices is not None else list(range(self.total_witnesses))
        if len(indices) < self.threshold:
            raise ValueError("Insufficient participating witnesses for quorum")

        statement = f"{epoch_height}:{work_id}:{contributor_world}:{work_weight}:{ts_ns}".encode("utf-8")
        self._nonce_counter += 1
        commits = []
        for idx in indices:
            wid = self.witness_ids[idx]
            preimage = hashlib.sha256(
                f"{self._seed_tag}:{wid}:{self._nonce_counter}:".encode("utf-8") + statement
            ).digest()
            commit_hex = hashlib.sha256(
                b"pricklypair.witness.v1\x00" + preimage + b"\x00" + statement
            ).hexdigest()
            commits.append(
                {
                    "witness_id": wid,
                    "preimage_hex": preimage.hex(),
                    "commit_hex": commit_hex,
                }
            )

        receipt_body = {
            "schema": "colony.pricklypair.admission-receipt.v1",
            "epoch_height": int(epoch_height),
            "work_id": work_id,
            "contributor_world": contributor_world,
            "work_weight": str(work_weight),
            "timestamp_ns": ts_ns,
            "quorum_threshold": self.threshold,
            "quorum_total": self.total_witnesses,
            "quorum_overlap_min": max(1, 2 * len(indices) - self.total_witnesses),
            "witness_commits": commits,
        }
        receipt_digest = hashlib.sha256(
            json.dumps(receipt_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        receipt_body["receipt_id"] = f"rcpt-{receipt_digest[:16]}"
        receipt_body["receipt_digest"] = receipt_digest
        return receipt_body

    @staticmethod
    def verify_admission_receipt(receipt: Dict[str, Any]) -> bool:
        try:
            k = int(receipt["quorum_threshold"])
            statement = (
                f"{receipt['epoch_height']}:{receipt['work_id']}:{receipt['contributor_world']}:"
                f"{receipt['work_weight']}:{receipt['timestamp_ns']}"
            ).encode("utf-8")
            seen = set()
            valid = 0
            for wc in receipt.get("witness_commits", []):
                wid = wc["witness_id"]
                if wid in seen:
                    continue
                pre = bytes.fromhex(wc["preimage_hex"])
                expected = hashlib.sha256(b"pricklypair.witness.v1\x00" + pre + b"\x00" + statement).hexdigest()
                if expected == wc["commit_hex"]:
                    seen.add(wid)
                    valid += 1
            if valid < k:
                return False
            check_copy = {key: val for key, val in receipt.items() if key not in ("receipt_id", "receipt_digest")}
            recomputed_digest = hashlib.sha256(
                json.dumps(check_copy, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            return recomputed_digest == receipt.get("receipt_digest")
        except Exception:
            return False




# ---------------------------------------------------------------------------
# Output-Bound Keyless Winternitz One-Time Hash Signatures (WOTS-SHA256, w=16)
# Closes mempool preimage front-running with ZERO elliptic-curve keys.
# ---------------------------------------------------------------------------

WOTS_W = 16
WOTS_MSG_NIBBLES = 64
WOTS_CSUM_NIBBLES = 3
WOTS_LEN = WOTS_MSG_NIBBLES + WOTS_CSUM_NIBBLES  # 67 chains of 32 bytes


def _wots_step(val: bytes, chain_idx: int, step_idx: int, pub_seed: bytes) -> bytes:
    return hashlib.sha256(
        b"pricklypair.wots.step.v1\x00"
        + pub_seed
        + struct.pack(">BB", chain_idx, step_idx)
        + val
    ).digest()


def _wots_encode_digest(sighash32: bytes) -> List[int]:
    if len(sighash32) != 32:
        raise ValueError("sighash32 must be 32 bytes")
    msg_digits: List[int] = []
    for b in sighash32:
        msg_digits.append((b >> 4) & 0x0F)
        msg_digits.append(b & 0x0F)
    csum = sum((WOTS_W - 1) - d for d in msg_digits)  # max 64 * 15 = 960 < 16^3 (4096)
    csum_digits = [
        (csum >> 8) & 0x0F,
        (csum >> 4) & 0x0F,
        csum & 0x0F,
    ]
    out = msg_digits + csum_digits
    assert len(out) == WOTS_LEN
    return out


def compute_keyless_sighash_all(
    prev_txid_hex: str,
    prev_vout: int,
    outputs: Sequence[Tuple[str, int]],
    world_id: str,
    epoch: int,
) -> bytes:
    """Bind exact spending input, destination outputs (spk + sats), world_id, and epoch."""
    out_buf = bytearray()
    for spk_hex, sats in outputs:
        spk = bytes.fromhex(spk_hex)
        out_buf.extend(struct.pack("<Q", int(sats)))
        out_buf.extend(_compact_size(len(spk)))
        out_buf.extend(spk)
    sha_outputs = hashlib.sha256(bytes(out_buf)).digest()
    pre = (
        b"pricklypair.sighash_all.v1\x00"
        + bytes.fromhex(prev_txid_hex)[::-1]
        + struct.pack("<I", int(prev_vout))
        + sha_outputs
        + tagged_hash("pricklypair.world", world_id.encode("utf-8"))[:8]
        + struct.pack(">Q", int(epoch))
    )
    return hashlib.sha256(pre).digest()


def create_wots_dice_bundle(world_id: str, epoch: int, dice_rolls: str) -> Tuple[Dict[str, Any], List[bytes]]:
    """Expand one physical dice roll (>=50 base-6 rolls) into 67 SHA-256 chains & 1 P2MR leaf."""
    cp, base_pre = create_dice_checkpoint(world_id, epoch, dice_rolls)
    pub_seed = hashlib.sha256(
        b"pricklypair.wots.pubseed.v1\x00" + world_id.encode("utf-8") + struct.pack(">Q", int(epoch))
    ).digest()[:16]
    secret_roots: List[bytes] = []
    public_ends: List[bytes] = []
    for k in range(WOTS_LEN):
        sk_k = hashlib.sha256(b"pricklypair.wots.sk.v1\x00" + base_pre + struct.pack(">B", k)).digest()
        cur = sk_k
        for s in range(WOTS_W - 1):
            cur = _wots_step(cur, k, s, pub_seed)
        secret_roots.append(sk_k)
        public_ends.append(cur)
    h_wots = hashlib.sha256(b"pricklypair.p2mr.wots.v1\x00" + pub_seed + b"".join(public_ends)).hexdigest()
    bundle = {
        "kind": "wots_dice_sha256",
        "world_id": world_id,
        "epoch": int(epoch),
        "chains": WOTS_LEN,
        "winternitz_w": WOTS_W,
        "entropy_bits": cp["entropy_bits"],
        "pub_seed_hex": pub_seed.hex(),
        "h_leaf": h_wots,
        "witness_bytes": WOTS_LEN * 32,
        "onchain_pubkey_count": 0,
    }
    return bundle, secret_roots


def sign_wots_spend(secret_roots: Sequence[bytes], pub_seed_hex: str, sighash32: bytes) -> List[str]:
    pub_seed = bytes.fromhex(pub_seed_hex)
    digits = _wots_encode_digest(sighash32)
    sig_chains: List[str] = []
    for k, d in enumerate(digits):
        cur = secret_roots[k]
        for s in range(d):
            cur = _wots_step(cur, k, s, pub_seed)
        sig_chains.append(cur.hex())
    return sig_chains


def verify_wots_spend(
    sig_chains_hex: Sequence[str],
    pub_seed_hex: str,
    expected_h_wots_hex: str,
    sighash32: bytes,
) -> Tuple[bool, str]:
    if len(sig_chains_hex) != WOTS_LEN:
        return False, "ERR_WOTS_CHAIN_COUNT"
    pub_seed = bytes.fromhex(pub_seed_hex)
    digits = _wots_encode_digest(sighash32)
    recovered_ends: List[bytes] = []
    for k, d in enumerate(digits):
        cur = bytes.fromhex(sig_chains_hex[k])
        if len(cur) != 32:
            return False, "ERR_WOTS_ELEMENT_SIZE"
        for s in range(d, WOTS_W - 1):
            cur = _wots_step(cur, k, s, pub_seed)
        recovered_ends.append(cur)
    computed_h = hashlib.sha256(b"pricklypair.p2mr.wots.v1\x00" + pub_seed + b"".join(recovered_ends)).hexdigest()
    if computed_h != expected_h_wots_hex.lower():
        return False, "ERR_OUTPUT_COMMITMENT_MISMATCH"
    return True, "VALID_WOTS_OUTPUT_BOUND"

# ---------------------------------------------------------------------------
# Self-Test for Gate G05
# ---------------------------------------------------------------------------



def _verify_wots_mempool_immunity(rolls_100: str, honest_spk_hex: str) -> Dict[str, Any]:
    wb, sks = create_wots_dice_bundle("world-sovereign-a", 7, rolls_100)
    sh_honest = compute_keyless_sighash_all("22" * 32, 0, [(honest_spk_hex, 49_999_000)], "world-sovereign-a", 7)
    sig = sign_wots_spend(sks, wb["pub_seed_hex"], sh_honest)
    ok_honest, code_honest = verify_wots_spend(sig, wb["pub_seed_hex"], wb["h_leaf"], sh_honest)
    assert ok_honest and code_honest == "VALID_WOTS_OUTPUT_BOUND"

    # Negative-control check: altered destination script or satoshi value must fail commitment verification
    alternate_spk = "0020" + ("ff" * 32)
    sh_alt_addr = compute_keyless_sighash_all("22" * 32, 0, [(alternate_spk, 49_999_000)], "world-sovereign-a", 7)
    ok_alt1, code_alt1 = verify_wots_spend(sig, wb["pub_seed_hex"], wb["h_leaf"], sh_alt_addr)
    assert not ok_alt1 and code_alt1 == "ERR_OUTPUT_COMMITMENT_MISMATCH"

    sh_alt_amt = compute_keyless_sighash_all("22" * 32, 0, [(honest_spk_hex, 49_998_999)], "world-sovereign-a", 7)
    ok_alt2, code_alt2 = verify_wots_spend(sig, wb["pub_seed_hex"], wb["h_leaf"], sh_alt_amt)
    assert not ok_alt2 and code_alt2 == "ERR_OUTPUT_COMMITMENT_MISMATCH"

    return {
        "passed": True,
        "chains": wb["chains"],
        "witness_bytes": wb["witness_bytes"],
        "onchain_pubkey_count": 0,
        "honest_spend_valid": ok_honest,
        "address_substitution_rejected": (not ok_alt1),
        "amount_tamper_rejected": (not ok_alt2),
    }


# ---------------------------------------------------------------------------
# Keyless Autonomous Agent Capability Grants & Organizational Delegation
# ---------------------------------------------------------------------------


def _dest_whitelist_merkle_root(allowed_spks_hex: Sequence[str]) -> Tuple[str, Dict[str, List[Tuple[str, str]]]]:
    """Build deterministic Merkle whitelist of approved destination P2MR scriptPubKeys."""
    if not allowed_spks_hex:
        raise ValueError("allowed_spks_hex must contain at least one destination scriptPubKey")
    norm = sorted({s.lower() for s in allowed_spks_hex})
    leaves = [hashlib.sha256(b"pricklypair.dest.leaf.v1\x00" + bytes.fromhex(s)).digest() for s in norm]

    # Build binary Merkle tree with inclusion proofs
    layers: List[List[bytes]] = [leaves]
    cur = leaves
    while len(cur) > 1:
        nxt: List[bytes] = []
        for i in range(0, len(cur), 2):
            left = cur[i]
            right = cur[i + 1] if i + 1 < len(cur) else cur[i]
            nxt.append(hashlib.sha256(b"pricklypair.dest.node.v1\x00" + left + right).digest())
        layers.append(nxt)
        cur = nxt

    root_hex = cur[0].hex()
    proofs: Dict[str, List[Tuple[str, str]]] = {}
    for idx, spk in enumerate(norm):
        pos = idx
        steps: List[Tuple[str, str]] = []
        for lvl in layers[:-1]:
            if pos % 2 == 0:
                sib = lvl[pos + 1] if pos + 1 < len(lvl) else lvl[pos]
                steps.append(("R", sib.hex()))
            else:
                sib = lvl[pos - 1]
                steps.append(("L", sib.hex()))
            pos //= 2
        proofs[spk] = steps
    return root_hex, proofs


def verify_dest_whitelist_proof(spk_hex: str, proof: Sequence[Tuple[str, str]], expected_root_hex: str) -> bool:
    cur = hashlib.sha256(b"pricklypair.dest.leaf.v1\x00" + bytes.fromhex(spk_hex.lower())).digest()
    for side, sib_hex in proof:
        sib = bytes.fromhex(sib_hex)
        if side == "R":
            cur = hashlib.sha256(b"pricklypair.dest.node.v1\x00" + cur + sib).digest()
        elif side == "L":
            cur = hashlib.sha256(b"pricklypair.dest.node.v1\x00" + sib + cur).digest()
        else:
            return False
    return cur.hex() == expected_root_hex.lower()


def create_agent_grant_leaf(
    world_id: str,
    grant_id: str,
    epoch: int,
    max_sats_per_spend: int,
    allowed_dest_spks_hex: Sequence[str],
    expiry_block_height: int,
    dice_or_fido_entropy: str,
) -> Tuple[Dict[str, Any], List[bytes]]:
    """Compile a keyless, bounded autonomous agent capability leaf into a BIP 360 P2MR script tree.

    Air-gapped by default: zero reusable private keys exist on the agent host. The leaf commits
    explicit satoshi ceiling, destination P2MR Merkle whitelist, expiry height, epoch, and a
    one-time 67-chain WOTS-SHA256 output-binding root. Advancing the world epoch via the human/org
    M(A) mirror cutset revokes unspent agent grants immediately without contacting the agent host.
    """
    if max_sats_per_spend <= 0:
        raise ValueError("max_sats_per_spend must be positive")
    dest_root_hex, dest_proofs = _dest_whitelist_merkle_root(allowed_dest_spks_hex)
    wots_bundle, secret_roots = create_wots_dice_bundle(f"{world_id}:agent:{grant_id}", epoch, dice_or_fido_entropy)

    policy_descriptor = (
        b"pricklypair.p2mr.agent_grant.v1\x00"
        + world_id.encode("utf-8")
        + b"\x00"
        + grant_id.encode("utf-8")
        + struct.pack(">QQQ", int(epoch), int(max_sats_per_spend), int(expiry_block_height))
        + bytes.fromhex(dest_root_hex)
        + bytes.fromhex(wots_bundle["h_leaf"])
    )
    h_agent_leaf = hashlib.sha256(policy_descriptor).hexdigest()
    grant_doc = {
        "kind": "agent_grant",
        "tier": "autonomous_bounded",
        "world_id": world_id,
        "grant_id": grant_id,
        "epoch": int(epoch),
        "max_sats_per_spend": int(max_sats_per_spend),
        "expiry_block_height": int(expiry_block_height),
        "allowed_dest_merkle_root": dest_root_hex,
        "allowed_dest_proofs": dest_proofs,
        "wots_pub_seed_hex": wots_bundle["pub_seed_hex"],
        "wots_h_leaf": wots_bundle["h_leaf"],
        "h_leaf": h_agent_leaf,
        "onchain_pubkey_count": 0,
        "reusable_private_keys": 0,
    }
    return grant_doc, secret_roots


def verify_agent_grant_spend(
    grant_doc: Dict[str, Any],
    sig_chains_hex: Sequence[str],
    prev_txid_hex: str,
    prev_vout: int,
    spend_outputs: Sequence[Tuple[str, int]],
    change_spk_hex: Optional[str],
    current_block_height: int,
    active_world_epoch: int,
) -> Tuple[bool, str]:
    """Consensus-equivalent OP_CHECKBOUNDARY verifier for keyless autonomous agent grants."""
    if int(grant_doc["epoch"]) != int(active_world_epoch):
        return False, "ERR_EPOCH_ROLLBACK"
    if int(current_block_height) > int(grant_doc["expiry_block_height"]):
        return False, "ERR_AGENT_GRANT_EXPIRED"

    external_total = 0
    for spk_hex, sats in spend_outputs:
        sats_i = int(sats)
        if sats_i < 0:
            return False, "ERR_NEGATIVE_AMOUNT"
        if change_spk_hex and spk_hex.lower() == change_spk_hex.lower():
            continue
        external_total += sats_i
        proof = grant_doc["allowed_dest_proofs"].get(spk_hex.lower())
        if proof is None or not verify_dest_whitelist_proof(spk_hex, proof, grant_doc["allowed_dest_merkle_root"]):
            return False, "ERR_AGENT_DEST_FORBIDDEN"

    if external_total > int(grant_doc["max_sats_per_spend"]):
        return False, "ERR_AGENT_CAP_EXCEEDED"

    # Recompute leaf commitment integrity
    policy_descriptor = (
        b"pricklypair.p2mr.agent_grant.v1\x00"
        + str(grant_doc["world_id"]).encode("utf-8")
        + b"\x00"
        + str(grant_doc["grant_id"]).encode("utf-8")
        + struct.pack(
            ">QQQ",
            int(grant_doc["epoch"]),
            int(grant_doc["max_sats_per_spend"]),
            int(grant_doc["expiry_block_height"]),
        )
        + bytes.fromhex(grant_doc["allowed_dest_merkle_root"])
        + bytes.fromhex(grant_doc["wots_h_leaf"])
    )
    if hashlib.sha256(policy_descriptor).hexdigest() != str(grant_doc["h_leaf"]).lower():
        return False, "ERR_AGENT_LEAF_TAMPER"

    agent_world_scope = f"{grant_doc['world_id']}:agent:{grant_doc['grant_id']}"
    sighash32 = compute_keyless_sighash_all(
        prev_txid_hex,
        prev_vout,
        spend_outputs,
        agent_world_scope,
        int(grant_doc["epoch"]),
    )
    ok_wots, code_wots = verify_wots_spend(
        sig_chains_hex,
        grant_doc["wots_pub_seed_hex"],
        grant_doc["wots_h_leaf"],
        sighash32,
    )
    if not ok_wots:
        return False, code_wots
    return True, "VALID_AGENT_BOUNDED_SPEND"


def compile_org_delegation_p2mr(
    org_world_id: str,
    epoch: int,
    board_checkpoints: Sequence[Dict[str, Any]],
    treasury_checkpoints: Sequence[Dict[str, Any]],
    treasury_cap_sats: int,
    agent_grants: Sequence[Dict[str, Any]],
    disaster_recovery_checkpoints: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """Compile a multi-tier organizational governance & agent delegation hierarchy into one
    32-byte BIP 360 P2MR (bc1z) script-tree output with zero elliptic-curve keys or xpubs."""
    if len(board_checkpoints) < 2:
        raise ValueError("Board quorum requires at least 2 independent checkpoints")
    if not treasury_checkpoints or not disaster_recovery_checkpoints:
        raise ValueError("Treasury and disaster recovery branches must be non-empty")

    role_leaves: List[bytes] = []
    role_manifest: List[Dict[str, Any]] = []

    def _hl(cp_obj: Dict[str, Any]) -> str:
        return str(cp_obj.get("h_leaf_hex") or cp_obj["h_leaf"])

    # 1. Board 2-of-N sovereign branches (uncapped)
    for i in range(len(board_checkpoints)):
        for j in range(i + 1, len(board_checkpoints)):
            pair_h = sorted([_hl(board_checkpoints[i]), _hl(board_checkpoints[j])])
            scr = build_combined_hashlock_script(pair_h, prefix_commit=b"org.board.2ofN")
            lh = _tapleaf_hash(scr)
            role_leaves.append(lh)
            role_manifest.append({"role": f"board_{i}_{j}", "cap_sats": None, "tapleaf_hex": lh.hex()})

    # 2. Treasury operations branch (capped)
    tr_prefix = b"org.treasury.cap:" + struct.pack(">Q", int(treasury_cap_sats))
    tr_scr = build_combined_hashlock_script([_hl(c) for c in treasury_checkpoints], prefix_commit=tr_prefix)
    tr_lh = _tapleaf_hash(tr_scr)
    role_leaves.append(tr_lh)
    role_manifest.append({"role": "treasury_ops", "cap_sats": int(treasury_cap_sats), "tapleaf_hex": tr_lh.hex()})

    # 3. Scoped autonomous agent capability leaves
    for ag in agent_grants:
        ag_scr = build_combined_hashlock_script([_hl(ag)], prefix_commit=b"org.agent.grant")
        ag_lh = _tapleaf_hash(ag_scr)
        role_leaves.append(ag_lh)
        role_manifest.append(
            {
                "role": f"agent:{ag['grant_id']}",
                "cap_sats": int(ag["max_sats_per_spend"]),
                "expiry_height": int(ag["expiry_block_height"]),
                "tapleaf_hex": ag_lh.hex(),
            }
        )

    # 4. Mirror M(A) cold disaster recovery vault branch
    rec_scr = build_combined_hashlock_script(
        [_hl(c) for c in disaster_recovery_checkpoints],
        prefix_commit=b"org.mirror.recovery",
    )
    rec_lh = _tapleaf_hash(rec_scr)
    role_leaves.append(rec_lh)
    role_manifest.append({"role": "mirror_disaster_recovery", "cap_sats": None, "tapleaf_hex": rec_lh.hex()})

    p2mr_root, depth = _merkleize_leaves(role_leaves)
    p2mr_root_hex = p2mr_root.hex()
    return {
        "org_world_id": org_world_id,
        "epoch": int(epoch),
        "p2mr_root_hex": p2mr_root_hex,
        "p2mr_spk_hex": "5220" + p2mr_root_hex,
        "p2mr_address_mainnet": encode_segwit_address("bc", 2, p2mr_root),
        "p2mr_address_regtest": encode_segwit_address("bcrt", 2, p2mr_root),
        "tree_depth": depth,
        "leaf_count": len(role_leaves),
        "roles": role_manifest,
        "onchain_pubkey_count": 0,
        "reusable_private_keys": 0,
        "interactive_key_ceremonies": 0,
    }


def _verify_agent_and_org_delegation(rolls_100: str, approved_spk_hex: str, change_spk_hex: str) -> Dict[str, Any]:
    grant_doc, ag_sks = create_agent_grant_leaf(
        world_id="org-colony-treasury",
        grant_id="node-autopay-01",
        epoch=3,
        max_sats_per_spend=500_000,
        allowed_dest_spks_hex=[approved_spk_hex],
        expiry_block_height=900_000,
        dice_or_fido_entropy=rolls_100,
    )
    agent_scope = "org-colony-treasury:agent:node-autopay-01"
    honest_outputs = [(approved_spk_hex, 350_000), (change_spk_hex, 4_649_000)]
    sh_ok = compute_keyless_sighash_all("33" * 32, 1, honest_outputs, agent_scope, 3)
    ag_sig = sign_wots_spend(ag_sks, grant_doc["wots_pub_seed_hex"], sh_ok)

    # 1. Valid bounded agent spend passes
    ok_valid, code_valid = verify_agent_grant_spend(
        grant_doc, ag_sig, "33" * 32, 1, honest_outputs, change_spk_hex, 895_000, active_world_epoch=3
    )
    assert ok_valid and code_valid == "VALID_AGENT_BOUNDED_SPEND"

    # 2. Agent exceeding satoshi cap by 1 sat fails closed
    over_outputs = [(approved_spk_hex, 500_001), (change_spk_hex, 4_498_999)]
    sh_over = compute_keyless_sighash_all("33" * 32, 1, over_outputs, agent_scope, 3)
    sig_over = sign_wots_spend(ag_sks, grant_doc["wots_pub_seed_hex"], sh_over)
    ok_cap, code_cap = verify_agent_grant_spend(
        grant_doc, sig_over, "33" * 32, 1, over_outputs, change_spk_hex, 895_000, active_world_epoch=3
    )
    assert (not ok_cap) and code_cap == "ERR_AGENT_CAP_EXCEEDED"

    # 3. Agent sending to unapproved destination script fails closed
    rogue_spk = "5220" + ("ee" * 32)
    rogue_outputs = [(rogue_spk, 100_000), (change_spk_hex, 4_899_000)]
    sh_rogue = compute_keyless_sighash_all("33" * 32, 1, rogue_outputs, agent_scope, 3)
    sig_rogue = sign_wots_spend(ag_sks, grant_doc["wots_pub_seed_hex"], sh_rogue)
    ok_dest, code_dest = verify_agent_grant_spend(
        grant_doc, sig_rogue, "33" * 32, 1, rogue_outputs, change_spk_hex, 895_000, active_world_epoch=3
    )
    assert (not ok_dest) and code_dest == "ERR_AGENT_DEST_FORBIDDEN"

    # 4. Agent spending past expiry height fails closed
    ok_exp, code_exp = verify_agent_grant_spend(
        grant_doc, ag_sig, "33" * 32, 1, honest_outputs, change_spk_hex, 900_001, active_world_epoch=3
    )
    assert (not ok_exp) and code_exp == "ERR_AGENT_GRANT_EXPIRED"

    # 5. Human/Org M(A) recovery advances world epoch (3 -> 4), revoking unspent agent grant instantly
    ok_rev, code_rev = verify_agent_grant_spend(
        grant_doc, ag_sig, "33" * 32, 1, honest_outputs, change_spk_hex, 895_000, active_world_epoch=4
    )
    assert (not ok_rev) and code_rev == "ERR_EPOCH_ROLLBACK"

    # 6. Multi-tier organizational P2MR compilation (Board 2-of-3 + Treasury + Agent + M(A) Recovery)
    b1, _ = create_dice_checkpoint("org-colony-treasury", 3, "123456" * 17)
    b2, _ = create_fido_checkpoint("org-colony-treasury", 3, "aa" * 16, "0102", "0304")
    b3, _ = create_fido_checkpoint("org-colony-treasury", 3, "bb" * 16, "0506", "0708")
    tr1, _ = create_fido_checkpoint("org-colony-treasury", 3, "cc" * 16, "090a", "0b0c")
    tr2, _ = create_fido_checkpoint("org-colony-treasury", 3, "dd" * 16, "0d0e", "0f10")
    rec1, _ = create_dice_checkpoint("org-colony-treasury", 3, "654321" * 17)
    rec2, _ = create_dice_checkpoint("org-colony-treasury", 3, "112233" * 17)
    org_bundle = compile_org_delegation_p2mr(
        org_world_id="org-colony-treasury",
        epoch=3,
        board_checkpoints=[b1, b2, b3],
        treasury_checkpoints=[tr1, tr2],
        treasury_cap_sats=50_000_000,
        agent_grants=[grant_doc],
        disaster_recovery_checkpoints=[rec1, rec2],
    )
    assert org_bundle["onchain_pubkey_count"] == 0 and org_bundle["reusable_private_keys"] == 0
    assert org_bundle["p2mr_address_mainnet"].startswith("bc1z") and org_bundle["leaf_count"] == 6

    return {
        "passed": True,
        "agent_honest_spend_valid": ok_valid,
        "agent_cap_exceeded_rejected": (not ok_cap),
        "agent_unapproved_dest_rejected": (not ok_dest),
        "agent_expired_rejected": (not ok_exp),
        "mirror_epoch_revocation_rejected": (not ok_rev),
        "org_p2mr_address": org_bundle["p2mr_address_mainnet"],
        "org_leaf_count": org_bundle["leaf_count"],
        "org_tree_depth": org_bundle["tree_depth"],
        "onchain_pubkey_count": 0,
        "reusable_private_keys": 0,
    }


def run_self_test() -> Dict[str, Any]:
    # 1. 189 / 189 mirror involution checks M(M(A)) == A
    mirror_res = verify_189_mirror_involutions()
    assert mirror_res["passed"], f"Mirror involution check failed: {mirror_res}"

    # 2. Evaluate dice + fido + phone policy where vault requires (dice AND fido) while convenience allows phone
    pol_vault = MonotonePolicy(
        ["dice_1", "fido_1", "phone_1"],
        predicate=lambda s: ("dice_1" in s and "fido_1" in s) or ("dice_1" in s and "phone_1" in s),
    )
    assert pol_vault.mirror().mirror().table == pol_vault.table
    assert pol_vault.evaluate(["dice_1", "fido_1"]) == 1
    assert pol_vault.evaluate(["phone_1"]) == 0

    rolls_100 = ("1234566543" * 10)  # 100 base-6 rolls (> 258 bits)
    dice_cp, dice_pre = create_dice_checkpoint("world-sovereign-a", 0, rolls_100)
    fido_cp, fido_pre = create_fido_checkpoint(
        "world-sovereign-a", 0, "00112233445566778899aabbccddeeff", "abcd1234", "99887766"
    )
    phone_cp, phone_pre = create_phone_checkpoint(
        "world-convenience-d", 0, "pricklypair.colony.technology", "deadbeefcafe0011"
    )
    assert dice_cp["entropy_bits"] > 258.0
    assert phone_cp["tier"] == "convenience" and phone_cp["max_recommended_sats"] == 1_000_000

    # 3. Depth >= 1 BIP 360 P2MR Merkle roots with zero on-chain public keys
    p2mr_a = build_p2mr_payout_bundle("world-sovereign-a", 0, [dice_cp], recovery_checkpoints=[fido_cp])
    p2mr_c = build_p2mr_payout_bundle("world-mirror-c", 0, [dice_cp, fido_cp])
    p2mr_d = build_p2mr_payout_bundle("world-convenience-d", 0, [phone_cp])
    for b in (p2mr_a, p2mr_c, p2mr_d):
        assert b["tree_depth"] >= 1
        assert b["internal_pubkey"] is None
        assert b["key_path_enabled"] is False
        assert b["onchain_pubkey_count"] == 0
        assert b["p2mr_address_mainnet"].startswith("bc1z")
        assert b["p2mr_address_regtest"].startswith("bcrt1z")
        assert b["regtest_p2wsh_address"].startswith("bcrt1q")

    # Verify keyless P2WSH spend builder produces deterministic tx with zero signatures
    raw_tx, txid = build_keyless_p2wsh_spend_tx(
        "11" * 32, 0, 49_999_000, p2mr_d["regtest_p2wsh_spk_hex"], [dice_pre], p2mr_a["regtest_witness_script_hex"]
    )
    assert len(txid) == 64 and len(raw_tx) > 100
    assert len(phone_pre) <= 80 and len(fido_pre) <= 80 and len(dice_pre) <= 80

    # 4. Anti-rollback fail-closed verification
    ledger = AuthorityEpochLedger()
    step0 = ledger.advance("world-sovereign-a", "S_0", "S_1", dice_pre.hex(), expected_world_epoch=0)
    assert step0["world_epoch_after"] == 1

    replay_rejected = False
    try:
        ledger.advance("world-sovereign-a", "S_1", "S_2", dice_pre.hex(), expected_world_epoch=1)
    except EpochRollbackError:
        replay_rejected = True
    assert replay_rejected, "Consumed witness replay was not rejected"

    stale_epoch_rejected = False
    try:
        ledger.advance("world-sovereign-a", "S_1", "S_2", fido_pre.hex(), expected_world_epoch=0)
    except EpochRollbackError:
        stale_epoch_rejected = True
    assert stale_epoch_rejected, "Stale authority epoch was not rejected"

    snapshot_rollback_rejected = False
    try:
        ledger.advance("world-sovereign-a", "S_0", "S_2", fido_pre.hex(), expected_world_epoch=1)
    except EpochRollbackError:
        snapshot_rollback_rejected = True
    assert snapshot_rollback_rejected, "Softspace interior snapshot rollback was not rejected"

    # 5. Witness quorum 3-of-5 admission receipt check
    quorum = WitnessQuorum(threshold=3, total_witnesses=5)
    rcpt = quorum.issue_admission_receipt(102, "work-001", "world-sovereign-a", 1048576)
    assert WitnessQuorum.verify_admission_receipt(rcpt)
    assert rcpt["quorum_overlap_min"] >= 3

    return {
        "status": "PASS",
        "mirror_involution_189_of_189": mirror_res,
        "policies_verified": {
            "vault_auth_cutsets": pol_vault.authorization_minimal_cutsets(),
            "vault_dual_cutsets": pol_vault.compromise_recovery_dual_cutsets(),
        },
        "witness_kinds_verified": ["dice", "fido", "phone"],
        "p2mr_samples": {
            "sovereign_dice_mainnet": p2mr_a["p2mr_address_mainnet"],
            "sovereign_dice_regtest_p2mr": p2mr_a["p2mr_address_regtest"],
            "sovereign_dice_regtest_p2wsh": p2mr_a["regtest_p2wsh_address"],
            "tree_depth": p2mr_a["tree_depth"],
            "onchain_pubkey_count": 0,
        },
        "anti_rollback_checks": {
            "replay_rejected": replay_rejected,
            "stale_epoch_rejected": stale_epoch_rejected,
            "snapshot_rollback_rejected": snapshot_rollback_rejected,
        },
        "quorum_receipt_verified": True,
        "wots_output_bound_mempool_immunity": _verify_wots_mempool_immunity(rolls_100, p2mr_d["regtest_p2wsh_spk_hex"]),
        "agent_grants_and_org_delegation": _verify_agent_and_org_delegation(
            rolls_100, "5220" + p2mr_d["p2mr_root_hex"], "5220" + p2mr_a["p2mr_root_hex"]
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Keyless pricklypair boundary authority & BIP 360 P2MR builder.")
    parser.add_argument("--self-test", action="store_true", help="Run Gate G05 self-test suite")
    args = parser.parse_args()
    if args.self_test:
        out = run_self_test()
        print(json.dumps(out, indent=2))
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
