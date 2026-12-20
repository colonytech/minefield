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
import hmac
import json
import math
import secrets
import struct
import sys
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple


class EpochRollbackError(RuntimeError):
    """Raised fail-closed on any authority epoch replay, rollback, or stale state transition."""


# ---------------------------------------------------------------------------
# Bech32m (BIP 350) for native BIP 360 P2MR (SegWit v2)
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

    # 73-byte one-time preimage (<= 80-byte standard witness stack item size)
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


def _merkleize_leaves_with_proofs(leaf_hashes: List[bytes]) -> Tuple[bytes, int, List[List[bytes]]]:
    """build a depth >= 1 commutative tapbranch merkle tree and per-leaf inclusion proofs.

    corresponds directly to leanonme.p2mr_spec.merkle_root and extract_leaf_and_proof.
    """
    if len(leaf_hashes) < 2:
        raise ValueError("bip 360 p2mr builder requires >= 2 leaves so tree depth >= 1")
    level: List[Tuple[bytes, List[int]]] = [(h, [i]) for i, h in enumerate(leaf_hashes)]
    proofs: List[List[bytes]] = [[] for _ in leaf_hashes]
    depth = 0
    while len(level) > 1:
        nxt: List[Tuple[bytes, List[int]]] = []
        i = 0
        while i < len(level):
            if i + 1 < len(level):
                left_h, left_idxs = level[i]
                right_h, right_idxs = level[i + 1]
                for idx in left_idxs:
                    proofs[idx].append(right_h)
                for idx in right_idxs:
                    proofs[idx].append(left_h)
                nxt.append((_tapbranch_hash(left_h, right_h), left_idxs + right_idxs))
                i += 2
            else:
                nxt.append(level[i])
                i += 1
        level = nxt
        depth += 1
    return level[0][0], depth, proofs


def _merkleize_leaves(leaf_hashes: List[bytes]) -> Tuple[bytes, int]:
    root, depth, _ = _merkleize_leaves_with_proofs(leaf_hashes)
    return root, depth


def fold_p2mr_merkle_proof(leaf_hash: bytes, siblings: Sequence[bytes]) -> bytes:
    """fold commutative tapbranch siblings bottom-up from leaf_hash to merkle root."""
    cur = bytes(leaf_hash)
    for sib in siblings:
        if len(sib) != 32:
            raise ValueError(f"merkle sibling must be 32 bytes, got {len(sib)}")
        cur = _tapbranch_hash(cur, bytes(sib))
    return cur


def parse_witness_program(spk_hex: str) -> Tuple[int, bytes]:
    """decode a segwit scriptpubkey into (witness_version, witness_program)."""
    spk = bytes.fromhex(spk_hex)
    if len(spk) < 4:
        raise ValueError("scriptpubkey too short for witness program")
    op_ver = spk[0]
    if op_ver == 0x00:
        witver = 0
    elif 0x51 <= op_ver <= 0x60:
        witver = op_ver - 0x50
    else:
        raise ValueError(f"non-segwit leading opcode: 0x{op_ver:02x}")
    prog_len = spk[1]
    if prog_len != len(spk) - 2:
        raise ValueError(f"witness program length mismatch: header={prog_len} actual={len(spk) - 2}")
    return witver, spk[2:]


def extract_hashlock_hashes(leaf_script: bytes) -> List[bytes]:
    """parse a canonical keyless hashlock leaf script and return expected sha256 digests in stack order.

    rejects any script containing signature opcodes (op_checksig / op_checksigverify /
    op_checkmultisig / op_checksigadd) or non-canonical opcodes.
    """
    forbidden_sig_ops = {0xAC, 0xAD, 0xAE, 0xAF, 0xBA}
    idx = 0
    n = len(leaf_script)
    if n < 35:
        raise ValueError("leaf script too short for keyless hashlock")

    # Optional prefix push + OP_DROP (e.g. convenience cap tag)
    if leaf_script[idx] != 0xA8:
        op = leaf_script[idx]
        idx += 1
        if 1 <= op <= 0x4B:
            push_len = op
        elif op == 0x4C and idx < n:
            push_len = leaf_script[idx]
            idx += 1
        else:
            raise ValueError(f"unexpected prefix opcode 0x{op:02x} in keyless leaf script")
        if idx + push_len >= n or leaf_script[idx + push_len] != 0x75:
            raise ValueError("missing op_drop after prefix tag in keyless leaf script")
        idx += push_len + 1

    hashes_pop_order: List[bytes] = []
    while idx < n:
        if leaf_script[idx] in forbidden_sig_ops:
            raise ValueError(f"forbidden signature opcode 0x{leaf_script[idx]:02x} in keyless leaf script")
        if leaf_script[idx] != 0xA8:
            raise ValueError(f"expected op_sha256 (0xa8) at offset {idx}, got 0x{leaf_script[idx]:02x}")
        idx += 1
        if idx + 34 > n or leaf_script[idx] != 0x20:
            raise ValueError(f"expected 32-byte hash push at offset {idx}")
        idx += 1
        h_bytes = leaf_script[idx : idx + 32]
        idx += 32
        cmp_op = leaf_script[idx]
        idx += 1
        if idx < n:
            if cmp_op != 0x88:
                raise ValueError(f"expected op_equalverify (0x88) for non-final clause, got 0x{cmp_op:02x}")
        else:
            if cmp_op != 0x87:
                raise ValueError(f"expected op_equal (0x87) for final clause, got 0x{cmp_op:02x}")
        hashes_pop_order.append(h_bytes)

    if not hashes_pop_order:
        raise ValueError("leaf script contains zero hashlock clauses")
    # Script pops top of witness stack first, so witness push order is reversed.
    return list(reversed(hashes_pop_order))


def build_combined_hashlock_script(h_leaves_hex: Sequence[str], prefix_commit: Optional[bytes] = None) -> bytes:
    """build k-of-k keyless hash-preimage script (with optional prefix tag)."""
    if not h_leaves_hex:
        raise ValueError("at least one checkpoint h_leaf required")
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
    """build canonical depth >= 1 native bip 360 p2mr (segwit v2) script-tree commitment."""
    if not primary_checkpoints:
        raise ValueError("primary_checkpoints must be non-empty")

    primary_h_list = [cp["h_leaf_hex"] for cp in primary_checkpoints]
    if len(primary_checkpoints) == 1 and primary_checkpoints[0].get("leaf_script_hex"):
        primary_leaf_script = bytes.fromhex(primary_checkpoints[0]["leaf_script_hex"])
    else:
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
        if len(recovery_checkpoints) == 1 and recovery_checkpoints[0].get("leaf_script_hex"):
            rec_script = bytes.fromhex(recovery_checkpoints[0]["leaf_script_hex"])
        else:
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
    p2mr_root, tree_depth, sibling_paths = _merkleize_leaves_with_proofs(leaf_hashes)
    assert tree_depth >= 1

    for idx, item in enumerate(leaves_meta):
        sibs = sibling_paths[idx]
        item["merkle_siblings_hex"] = [s.hex() for s in sibs]
        # BIP 360 native P2MR control block: 1-byte leaf version (0xc0) || 32*d-byte merkle path (zero internal pubkey)
        item["control_block_hex"] = (bytes([0xC0]) + b"".join(sibs)).hex()

    # BIP 360 Pay-to-Merkle-Root witness v2 program: OP_2 (0x52) + PUSH32 (0x20) + 32-byte Merkle root
    p2mr_spk = b"\x52\x20" + p2mr_root
    p2mr_addr_mainnet = encode_segwit_address("bc", 2, p2mr_root)
    p2mr_addr_regtest = encode_segwit_address("bcrt", 2, p2mr_root)

    return {
        "world_id": world_id,
        "epoch": epoch,
        "bip": "bip-360-p2mr",
        "witness_version": 2,
        "internal_pubkey": None,
        "key_path_enabled": False,
        "onchain_pubkey_count": 0,
        "tree_depth": tree_depth,
        "p2mr_root_hex": p2mr_root.hex(),
        "p2mr_script_pubkey_hex": p2mr_spk.hex(),
        "p2mr_address_mainnet": p2mr_addr_mainnet,
        "p2mr_address_regtest": p2mr_addr_regtest,
        "primary_leaf_script_hex": leaves_meta[0]["script_hex"],
        "primary_merkle_siblings_hex": leaves_meta[0]["merkle_siblings_hex"],
        "primary_control_block_hex": leaves_meta[0]["control_block_hex"],
        "leaves": leaves_meta,
    }


def verify_native_p2mr_redemption(
    p2mr_spk_hex: str,
    preimages: Sequence[bytes],
    leaf_script_hex: str,
    control_block_hex: str,
    consumed_hashes: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """verify native bip 360 p2mr redemption directly matching leanonme.p2mr_spec.p2mr_redemption_valid.

    enforces fail-closed:
      1. native segwit v2 32-byte witness program (`5220<32B>`); rejects segwit v0 surrogates.
      2. non-empty merkle sibling path (tree depth >= 1) and keyless control block (`0xc0 || siblings`).
      3. keyless hashlock leaf script (zero signature opcodes) matching exact sha256(preimage) digests.
      4. commutative tapbranch merkle fold opens exactly to the committed 32-byte p2mr root.
      5. anti-replay check against consumed_hashes when supplied.
    """
    try:
        witver, committed_root = parse_witness_program(p2mr_spk_hex)
    except Exception as exc:
        return {"ok": False, "error": "err_invalid_witness_program", "detail": str(exc)}

    if witver == 0:
        return {"ok": False, "error": "err_segwit_v0_surrogate_rejected", "witness_version": witver}
    if witver != 2 or len(committed_root) != 32:
        return {"ok": False, "error": "err_non_p2mr_witness_program", "witness_version": witver, "program_len": len(committed_root)}

    try:
        cb = bytes.fromhex(control_block_hex)
        leaf_script = bytes.fromhex(leaf_script_hex)
    except Exception as exc:
        return {"ok": False, "error": "err_malformed_witness_hex", "detail": str(exc)}

    if len(cb) < 33 or ((len(cb) - 1) % 32) != 0:
        return {"ok": False, "error": "err_invalid_p2mr_control_block", "control_block_bytes": len(cb)}
    leaf_version = cb[0] & 0xFE
    if leaf_version != 0xC0:
        return {"ok": False, "error": "err_unsupported_leaf_version", "leaf_version": leaf_version}
    siblings = [cb[1 + 32 * i : 1 + 32 * (i + 1)] for i in range((len(cb) - 1) // 32)]
    if len(siblings) < 1:
        return {"ok": False, "error": "err_merkle_depth_lt_1"}

    try:
        expected_hashes = extract_hashlock_hashes(leaf_script)
    except Exception as exc:
        return {"ok": False, "error": "err_invalid_leaf_script", "detail": str(exc)}

    if len(preimages) != len(expected_hashes):
        return {
            "ok": False,
            "error": "err_preimage_count_mismatch",
            "expected": len(expected_hashes),
            "provided": len(preimages),
        }

    consumed_set = set(consumed_hashes) if consumed_hashes is not None else set()
    preimage_hashes_hex: List[str] = []
    for pre, exp_h in zip(preimages, expected_hashes):
        obs_h = hashlib.sha256(pre).digest()
        if obs_h != exp_h:
            return {"ok": False, "error": "err_preimage_mismatch"}
        h_hex = exp_h.hex()
        if h_hex in consumed_set:
            return {"ok": False, "error": "err_preimage_replay", "h_leaf_hex": h_hex}
        preimage_hashes_hex.append(h_hex)

    leaf_hash = _tapleaf_hash(leaf_script, leaf_version=leaf_version)
    recomputed_root = fold_p2mr_merkle_proof(leaf_hash, siblings)
    if recomputed_root != committed_root:
        return {
            "ok": False,
            "error": "err_merkle_root_mismatch",
            "recomputed_root_hex": recomputed_root.hex(),
            "committed_root_hex": committed_root.hex(),
        }

    return {
        "ok": True,
        "status": "verified",
        "witness_version": 2,
        "p2mr_root_hex": committed_root.hex(),
        "merkle_depth": len(siblings),
        "leaf_hash_hex": leaf_hash.hex(),
        "preimage_hashes_hex": preimage_hashes_hex,
        "onchain_pubkey_count": 0,
        "signature_count": 0,
    }


def build_native_p2mr_spend_tx(
    prev_txid_hex: str,
    prev_vout: int,
    output_value_sats: int,
    dest_p2mr_spk_hex: str,
    preimages: Sequence[bytes],
    leaf_script_hex: str,
    control_block_hex: str,
    source_p2mr_spk_hex: Optional[str] = None,
) -> Tuple[str, str]:
    """serialize a native bip 360 segwit v2 p2mr transaction spending purely via one-time hash preimages.

    witness stack: [preimages..., leaf_script, control_block(0xc0 || merkle_siblings)].
    zero ecdsa, zero schnorr, zero internal public key, zero op_checksig.
    returns (raw_tx_hex, txid_hex).
    """
    prev_hash_le = bytes.fromhex(prev_txid_hex)[::-1]
    if len(prev_hash_le) != 32:
        raise ValueError("prev_txid_hex must be 32 bytes")
    dest_ver, dest_prog = parse_witness_program(dest_p2mr_spk_hex)
    if dest_ver != 2 or len(dest_prog) != 32:
        raise ValueError(f"destination must be native bip 360 p2mr v2 (5220<32B>), got v{dest_ver} len={len(dest_prog)}")
    if source_p2mr_spk_hex is not None:
        ver = verify_native_p2mr_redemption(source_p2mr_spk_hex, preimages, leaf_script_hex, control_block_hex)
        if not ver["ok"]:
            raise ValueError(f"native p2mr redemption failed verification: {ver}")

    dest_spk = bytes.fromhex(dest_p2mr_spk_hex)
    leaf_script = bytes.fromhex(leaf_script_hex)
    control_block = bytes.fromhex(control_block_hex)

    version = struct.pack("<I", 2)
    marker_flag = b"\x00\x01"
    txin = prev_hash_le + struct.pack("<I", prev_vout) + b"\x00" + struct.pack("<I", 0xFFFFFFFE)
    txins = b"\x01" + txin
    txout = struct.pack("<Q", output_value_sats) + _compact_size(len(dest_spk)) + dest_spk
    txouts = b"\x01" + txout
    locktime = struct.pack("<I", 0)

    stack_items = list(preimages) + [leaf_script, control_block]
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
#    bound to registered one-time WOTS-SHA256 witness commitments
# ---------------------------------------------------------------------------

QUORUM_CONSENSUS_MIN_THRESHOLD = 3  # consensus floor: >= 3 distinct registered witnesses per receipt
QUORUM_CONSENSUS_TOTAL_WITNESSES = 5  # consensus witness-set size
QUORUM_SEAL_TREE_HEIGHT = 4  # 2^4 = 16 one-time leaves per witness per generation: 15 seals + 1 rollover
QUORUM_SEAL_BATCH_RECEIPTS = 4096  # transcript entries sealed per batch unless an export seals sooner
QUORUM_RETAINED_SEALS = 4  # sealed batches kept exportable (bounded resident state)

_QUORUM_RECEIPT_SCHEMA = "colony.pricklypair.admission-receipt.v2"
_QUORUM_REGISTRY_SCHEMA = "colony.pricklypair.witness-registry.v1"
_QUORUM_SEAL_SCHEMA = "colony.pricklypair.quorum-seal.v1"
_QUORUM_RECEIPT_UNSEALED_KEYS = ("receipt_id", "receipt_digest", "quorum_seal")
_QUORUM_REGISTRY_KEYS = (
    "schema", "quorum_threshold", "quorum_total", "seal_tree_height", "witnesses", "generation_rollovers",
    "registry_root_hex",
)
_QUORUM_ROLLOVER_KEYS = ("generation", "attestations")
_QUORUM_REGISTRY_WITNESS_KEYS = ("witness_id", "seal_roots_hex")
_QUORUM_COMMIT_KEYS = ("witness_id", "preimage_hex", "commit_hex")
_QUORUM_PROOF_KEYS = ("leaf_index", "merkle_branch_hex", "seal")
_QUORUM_SEAL_KEYS = (
    "schema", "seal_index", "receipt_count", "receipts_root_hex", "witness_registry_root_hex", "attestations",
)
_QUORUM_ATTESTATION_KEYS = ("witness_id", "pub_seed_hex", "leaf_commit_hex", "sig_chains_hex", "auth_path_hex")
_QUORUM_EMPTY_RECEIPT_LEAF = hashlib.sha256(b"pricklypair.quorum.receipt-empty.v1\x00").digest()
_QUORUM_INDEX_LIMIT = 1 << 62
_QUORUM_ROLLOVER_MEMO: Dict[bytes, bool] = {}  # verified rollover certificates, keyed by every verified input


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _clone_json(obj: Any) -> Any:
    return json.loads(json.dumps(obj))


def _strict_int(value: Any) -> int:
    """Exact integers only: bool, float, and string encodings are nonconforming."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("nonconforming integer field")
    return value


def _strict_hex(value: Any, byte_len: int) -> bytes:
    """Canonical lowercase hex of one fixed byte length (no separators, no alternate case)."""
    if not isinstance(value, str) or len(value) != 2 * byte_len or value != value.lower():
        raise ValueError("nonconforming hex field")
    raw = bytes.fromhex(value)
    if len(raw) != byte_len:
        raise ValueError("nonconforming hex field")
    return raw


def _strict_keys(obj: Any, keys: Sequence[str]) -> Dict[str, Any]:
    """Exact key set: a consensus object carries its canonical fields and nothing else."""
    if not isinstance(obj, dict) or set(obj.keys()) != set(keys):
        raise ValueError("nonconforming field set")
    return obj


def _quorum_receipt_leaf(leaf_index: int, receipt_digest: bytes) -> bytes:
    return hashlib.sha256(
        b"pricklypair.quorum.receipt-leaf.v1\x00" + struct.pack(">Q", leaf_index) + receipt_digest
    ).digest()


def _quorum_receipt_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"pricklypair.quorum.receipt-node.v1\x00" + left + right).digest()


def _quorum_receipt_levels(receipt_digests: Sequence[bytes]) -> List[List[bytes]]:
    """Merkle levels over index-bound receipt leaves, padded to a power of two with one fixed empty leaf."""
    if not receipt_digests:
        raise ValueError("A quorum seal covers at least one receipt")
    depth = (len(receipt_digests) - 1).bit_length()
    level = [_quorum_receipt_leaf(i, d) for i, d in enumerate(receipt_digests)]
    level.extend([_QUORUM_EMPTY_RECEIPT_LEAF] * ((1 << depth) - len(level)))
    levels = [level]
    while len(level) > 1:
        level = [_quorum_receipt_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        levels.append(level)
    return levels


def _quorum_seal_leaf(generation: int, leaf_index: int, leaf_commit: bytes) -> bytes:
    return hashlib.sha256(
        b"pricklypair.quorum.seal-leaf.v1\x00" + struct.pack(">II", generation, leaf_index) + leaf_commit
    ).digest()


def _quorum_seal_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"pricklypair.quorum.seal-node.v1\x00" + left + right).digest()


def _quorum_walk_branch(
    node: bytes,
    index: int,
    branch: Sequence[bytes],
    node_fn: Callable[[bytes, bytes], bytes],
) -> bytes:
    """Fold a Merkle branch upward; the leaf index bits fix every left/right position."""
    for lvl, sibling in enumerate(branch):
        node = node_fn(sibling, node) if (index >> lvl) & 1 else node_fn(node, sibling)
    return node


def _quorum_seal_digest(registry_root: bytes, seal_index: int, receipt_count: int, receipts_root: bytes) -> bytes:
    return hashlib.sha256(
        b"pricklypair.quorum.seal.v1\x00"
        + registry_root
        + struct.pack(">QQ", seal_index, receipt_count)
        + receipts_root
    ).digest()


def _quorum_rollover_digest(registry_root: bytes, generation: int, generation_roots: Sequence[bytes]) -> bytes:
    """Statement the witnesses of generation g-1 attest to register every witness's generation-g root."""
    return hashlib.sha256(
        b"pricklypair.quorum.rollover.v1\x00"
        + registry_root
        + struct.pack(">II", generation, len(generation_roots))
        + b"".join(generation_roots)
    ).digest()


def _quorum_parse_attestations(
    attestations: Any,
    witness_order: Dict[str, int],
    tree_height: int,
    eligible: Optional[set] = None,
) -> Optional[List[Tuple[str, List[str], str, bytes, List[bytes]]]]:
    """Canonical attestation list: exact fields, fixed WOTS-SHA256 sizes, registry order, eligible witnesses.

    Returns None when a witness label is unregistered, repeated, out of registry order, or outside
    `eligible`; raises on any structural anomaly.
    """
    if not isinstance(attestations, list) or len(attestations) > len(witness_order):
        raise ValueError("nonconforming attestation list")
    parsed = []
    last_order = -1
    for att in attestations:
        _strict_keys(att, _QUORUM_ATTESTATION_KEYS)
        wid = att["witness_id"]
        sig_chains = att["sig_chains_hex"]
        auth_path = att["auth_path_hex"]
        if (
            not isinstance(sig_chains, list)
            or len(sig_chains) != WOTS_LEN
            or not isinstance(auth_path, list)
            or len(auth_path) != tree_height
        ):
            raise ValueError("nonconforming attestation sizes")
        for chain_hex in sig_chains:
            _strict_hex(chain_hex, 32)
        pub_seed_hex = _strict_hex(att["pub_seed_hex"], 16).hex()
        leaf_commit = _strict_hex(att["leaf_commit_hex"], 32)
        auth_nodes = [_strict_hex(node, 32) for node in auth_path]
        if not isinstance(wid, str) or witness_order.get(wid, -1) <= last_order:
            return None
        if eligible is not None and wid not in eligible:
            return None
        last_order = witness_order[wid]
        parsed.append((wid, sig_chains, pub_seed_hex, leaf_commit, auth_nodes))
    return parsed


def _quorum_open_attestations(
    parsed: Sequence[Tuple[str, List[str], str, bytes, List[bytes]]],
    digest: bytes,
    generation: int,
    leaf_index: int,
    witness_order: Dict[str, int],
    registered_roots: Sequence[Sequence[bytes]],
    meter: Dict[str, int],
) -> bool:
    """Every listed WOTS-SHA256 attestation opens `digest` against its witness's registered root."""
    for wid, sig_chains, pub_seed_hex, leaf_commit, auth_nodes in parsed:
        roots = registered_roots[witness_order[wid]]
        if generation >= len(roots):
            return False
        meter["wots_openings"] += 1
        opened, _ = verify_wots_spend(sig_chains, pub_seed_hex, leaf_commit.hex(), digest)
        if not opened:
            return False
        meter["merkle_nodes"] += 1 + len(auth_nodes)
        opened_root = _quorum_walk_branch(
            _quorum_seal_leaf(generation, leaf_index, leaf_commit), leaf_index, auth_nodes, _quorum_seal_node
        )
        if opened_root != roots[generation]:
            return False
    return True


def _quorum_generation_chain_opens(
    registry_root: bytes,
    generation: int,
    threshold: int,
    tree_height: int,
    witness_order: Dict[str, int],
    registered_roots: Sequence[Sequence[bytes]],
    rollovers: Sequence[Dict[str, Any]],
    meter: Dict[str, int],
) -> bool:
    """Rollover certificates 1..generation each open against the previous generation's registered roots.

    Certificate g carries >= threshold registry-ordered WOTS-SHA256 attestations, signed with the
    reserved last leaf of generation g-1, over the digest of every witness's generation-g root. A
    verified certificate is memoized under a key that covers every input of its verification.
    """
    try:
        rollover_leaf = (1 << tree_height) - 1
        ordered_ids = sorted(witness_order, key=witness_order.get)
        for gen in range(1, generation + 1):
            gen_roots = [roots[gen] for roots in registered_roots]
            gen_atts = rollovers[gen - 1]["attestations"]
            memo_key = hashlib.sha256(
                b"pricklypair.quorum.rollover-memo.v1\x00"
                + registry_root
                + struct.pack(">III", gen, threshold, tree_height)
                + b"".join(roots[gen - 1] for roots in registered_roots)
                + b"".join(gen_roots)
                + _canonical_json(ordered_ids)
                + _canonical_json(gen_atts)
            ).digest()
            if _QUORUM_ROLLOVER_MEMO.get(memo_key):
                continue
            parsed = _quorum_parse_attestations(gen_atts, witness_order, tree_height)
            if parsed is None or len(parsed) < threshold:
                return False
            meter["digest_hashes"] += 1
            if not _quorum_open_attestations(
                parsed,
                _quorum_rollover_digest(registry_root, gen, gen_roots),
                gen - 1,
                rollover_leaf,
                witness_order,
                registered_roots,
                meter,
            ):
                return False
            if len(_QUORUM_ROLLOVER_MEMO) >= 1024:
                _QUORUM_ROLLOVER_MEMO.clear()
            _QUORUM_ROLLOVER_MEMO[memo_key] = True
        return True
    except Exception:
        return False


def _wots_leaf_commitment(secret_roots: Sequence[bytes], pub_seed: bytes) -> str:
    """One-time WOTS-SHA256 leaf commitment (same `h_wots` form `verify_wots_spend` recomputes)."""
    public_ends: List[bytes] = []
    for k, sk_k in enumerate(secret_roots):
        cur = sk_k
        for s in range(WOTS_W - 1):
            cur = _wots_step(cur, k, s, pub_seed)
        public_ends.append(cur)
    return hashlib.sha256(b"pricklypair.p2mr.wots.v1\x00" + pub_seed + b"".join(public_ends)).hexdigest()


def compute_witness_registry_root(witness_registry: Dict[str, Any]) -> str:
    """Registry root committing the quorum parameters and every witness's genesis seal root.

    The root is the complete trust anchor of a registry: generation-0 roots are committed here, and
    every later generation is accepted only through a rollover certificate that the previous
    generation's witnesses attest, so the chain back to this root authenticates every root a seal
    can open against.
    """
    body = {
        "schema": _QUORUM_REGISTRY_SCHEMA,
        "quorum_threshold": _strict_int(witness_registry["quorum_threshold"]),
        "quorum_total": _strict_int(witness_registry["quorum_total"]),
        "seal_tree_height": _strict_int(witness_registry["seal_tree_height"]),
        "witnesses": [
            {
                "witness_id": str(w["witness_id"]),
                "genesis_seal_root_hex": _strict_hex(w["seal_roots_hex"][0], 32).hex(),
            }
            for w in witness_registry["witnesses"]
        ],
    }
    return hashlib.sha256(b"pricklypair.quorum.registry.v1\x00" + _canonical_json(body)).hexdigest()


class WitnessQuorum:
    """Independent keyless hash-preimage witness quorum for fair share admission.

    Registration: before any receipt exists, every witness registers a Merkle root over one-time
    WOTS-SHA256 seal leaves (zero elliptic-curve keys). `witness_registry()` returns those public
    registered commitments; `registry_root_hex` commits the quorum parameters and genesis roots.
    When a generation's seal leaves are consumed, its witnesses attest the next generation's roots
    with their reserved rollover leaf, so every later root chains back to `registry_root_hex`.

    Admission: `issue_admission_receipt` appends one hash-preimage receipt to the quorum transcript
    (two SHA-256 calls per witness, so the admission hot path stays in microseconds).

    Binding: `seal_pending_receipts` closes the pending transcript batch under one Merkle root and
    one output-bound WOTS-SHA256 attestation per participating witness. `sealed_receipt` returns the
    portable bound form (receipt + Merkle branch + seal).

    Verification: `check_admission_receipt` accepts a receipt only when its digest folds into a seal
    whose attestations open against the registered witness commitments for at least the consensus
    threshold (>= 3 of 5) of distinct witnesses that also committed to that receipt. The threshold
    is read from the registered commitments and the consensus floor, and every other outcome
    resolves fail-closed.
    """

    def __init__(
        self,
        threshold: int = 3,
        total_witnesses: int = 5,
        seed_tag: Optional[str] = None,
        seal_tree_height: int = QUORUM_SEAL_TREE_HEIGHT,
        seal_batch_receipts: int = QUORUM_SEAL_BATCH_RECEIPTS,
        retained_seals: int = QUORUM_RETAINED_SEALS,
    ) -> None:
        if threshold < 1 or threshold > total_witnesses:
            raise ValueError("Invalid quorum threshold")
        if not (1 <= int(seal_tree_height) <= 16) or int(seal_batch_receipts) < 1 or int(retained_seals) < 1:
            raise ValueError("Invalid quorum seal parameters")
        self.threshold = threshold
        self.total_witnesses = total_witnesses
        self.witness_ids = [f"witness_{i}" for i in range(total_witnesses)]
        self.seal_tree_height = int(seal_tree_height)
        self.seal_batch_receipts = int(seal_batch_receipts)
        self.retained_seals = int(retained_seals)
        self._seed_tag = seed_tag
        self._nonce_counter = 0

        # Witness-held one-time secret roots: fresh OS entropy per witness by default. A `seed_tag`
        # derives them reproducibly from a public lab tag, for deterministic test vectors only.
        if seed_tag is None:
            self._witness_seeds = [secrets.token_bytes(32) for _ in self.witness_ids]
        else:
            self._witness_seeds = [
                hashlib.sha256(
                    b"pricklypair.quorum.witness-seed.v1\x00"
                    + str(seed_tag).encode("utf-8")
                    + b"\x00"
                    + wid.encode("utf-8")
                ).digest()
                for wid in self.witness_ids
            ]
        self._witness_tags = [
            hashlib.sha256(b"pricklypair.quorum.witness-tag.v1\x00" + seed).digest() for seed in self._witness_seeds
        ]

        self._seal_roots: List[List[bytes]] = [[] for _ in self.witness_ids]
        self._seal_trees: Dict[Tuple[int, int], Tuple[List[str], List[List[bytes]]]] = {}
        self._rollovers: List[Dict[str, Any]] = []
        self._seals_per_generation = (1 << self.seal_tree_height) - 1  # the last leaf attests the rollover
        self.registry_root_hex = ""
        self._ensure_generation(0)
        self.registry_root_hex = compute_witness_registry_root(self.witness_registry())

        self._seal_counter = 0
        self._pending: List[bytes] = []
        self._pending_index: Dict[bytes, int] = {}
        self._pending_participants: set = set()
        self._seals: Dict[int, Tuple[Dict[str, Any], List[bytes]]] = {}
        self._sealed_locations: Dict[bytes, Tuple[int, int]] = {}

    # -- registration -------------------------------------------------------

    def _seal_leaf_keys(self, w_idx: int, generation: int, leaf_index: int) -> Tuple[bytes, List[bytes]]:
        ctx = struct.pack(">II", generation, leaf_index)
        pub_seed = hashlib.sha256(
            b"pricklypair.quorum.wots.pubseed.v1\x00" + self._witness_tags[w_idx] + ctx
        ).digest()[:16]
        seed = self._witness_seeds[w_idx]
        secret_roots = [
            hashlib.sha256(b"pricklypair.quorum.wots.sk.v1\x00" + seed + ctx + struct.pack(">B", k)).digest()
            for k in range(WOTS_LEN)
        ]
        return pub_seed, secret_roots

    def _attest(self, w_idx: int, generation: int, leaf_index: int, digest: bytes) -> Dict[str, Any]:
        """One WOTS-SHA256 attestation of `digest` under the witness's one-time leaf (generation, leaf_index)."""
        pub_seed, secret_roots = self._seal_leaf_keys(w_idx, generation, leaf_index)
        commits, tree_levels = self._seal_trees[(w_idx, generation)]
        return {
            "witness_id": self.witness_ids[w_idx],
            "pub_seed_hex": pub_seed.hex(),
            "leaf_commit_hex": commits[leaf_index],
            "sig_chains_hex": sign_wots_spend(secret_roots, pub_seed.hex(), digest),
            "auth_path_hex": [
                tree_levels[lvl][(leaf_index >> lvl) ^ 1].hex() for lvl in range(self.seal_tree_height)
            ],
        }

    def _ensure_generation(self, generation: int) -> None:
        """Register one-time leaves through `generation`: one Merkle root per witness per generation.

        Generation 0 is committed by `registry_root_hex`. Each later generation is registered by a
        rollover certificate: every witness attests the new roots with the reserved last leaf of the
        previous generation, so the registry stays verifiable from its root alone.
        """
        while len(self._seal_roots[0]) <= generation:
            gen = len(self._seal_roots[0])
            new_roots: List[bytes] = []
            for w_idx in range(self.total_witnesses):
                commits: List[str] = []
                for leaf_index in range(1 << self.seal_tree_height):
                    pub_seed, secret_roots = self._seal_leaf_keys(w_idx, gen, leaf_index)
                    commits.append(_wots_leaf_commitment(secret_roots, pub_seed))
                level = [_quorum_seal_leaf(gen, j, bytes.fromhex(c)) for j, c in enumerate(commits)]
                levels = [level]
                while len(level) > 1:
                    level = [_quorum_seal_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
                    levels.append(level)
                self._seal_trees[(w_idx, gen)] = (commits, levels)
                new_roots.append(levels[-1][0])
            if gen > 0:
                rollover_digest = _quorum_rollover_digest(bytes.fromhex(self.registry_root_hex), gen, new_roots)
                self._rollovers.append(
                    {
                        "generation": gen,
                        "attestations": [
                            self._attest(w_idx, gen - 1, self._seals_per_generation, rollover_digest)
                            for w_idx in range(self.total_witnesses)
                        ],
                    }
                )
            for w_idx in range(self.total_witnesses):
                self._seal_roots[w_idx].append(new_roots[w_idx])
                self._seal_trees.pop((w_idx, gen - 1), None)  # a fully consumed generation keeps only its root

    def witness_registry(self) -> Dict[str, Any]:
        """Public registered witness commitments (one seal-leaf Merkle root per witness per generation)."""
        return {
            "schema": _QUORUM_REGISTRY_SCHEMA,
            "quorum_threshold": self.threshold,
            "quorum_total": self.total_witnesses,
            "seal_tree_height": self.seal_tree_height,
            "witnesses": [
                {"witness_id": wid, "seal_roots_hex": [root.hex() for root in self._seal_roots[i]]}
                for i, wid in enumerate(self.witness_ids)
            ],
            "generation_rollovers": _clone_json(self._rollovers),
            "registry_root_hex": self.registry_root_hex,
        }

    # -- admission ----------------------------------------------------------

    def issue_admission_receipt(
        self,
        epoch_height: int,
        work_id: str,
        contributor_world: str,
        work_weight: int,
        timestamp_ns: Optional[int] = None,
        participating_indices: Optional[Sequence[int]] = None,
    ) -> Dict[str, Any]:
        """Append one admission receipt to the quorum transcript (bound form: `sealed_receipt`)."""
        ts_ns = int(timestamp_ns if timestamp_ns is not None else time.time_ns())
        if participating_indices is None:
            indices = list(range(self.total_witnesses))
        else:
            indices = sorted({int(i) for i in participating_indices})
            if any(i < 0 or i >= self.total_witnesses for i in indices):
                raise ValueError("Participating witness index outside the registered witness set")
        if len(indices) < self.threshold:
            raise ValueError("Insufficient participating witnesses for quorum")

        receipt_body: Dict[str, Any] = {
            "schema": _QUORUM_RECEIPT_SCHEMA,
            "epoch_height": int(epoch_height),
            "work_id": work_id,
            "contributor_world": contributor_world,
            "work_weight": str(work_weight),
            "timestamp_ns": ts_ns,
            "quorum_threshold": self.threshold,
            "quorum_total": self.total_witnesses,
            "quorum_overlap_min": max(1, 2 * len(indices) - self.total_witnesses),
            "witness_registry_root_hex": self.registry_root_hex,
        }
        statement = WitnessQuorum._receipt_statement(receipt_body)
        self._nonce_counter += 1
        commits = []
        for idx in indices:
            preimage = hashlib.sha256(
                b"pricklypair.quorum.receipt-preimage.v2\x00"
                + self._witness_seeds[idx]
                + struct.pack(">Q", self._nonce_counter)
                + statement
            ).digest()
            commit_hex = hashlib.sha256(
                b"pricklypair.witness.v1\x00" + preimage + b"\x00" + statement
            ).hexdigest()
            commits.append(
                {
                    "witness_id": self.witness_ids[idx],
                    "preimage_hex": preimage.hex(),
                    "commit_hex": commit_hex,
                }
            )
        receipt_body["witness_commits"] = commits

        receipt_digest = hashlib.sha256(_canonical_json(receipt_body)).hexdigest()
        receipt_body["receipt_id"] = f"rcpt-{receipt_digest[:16]}"
        receipt_body["receipt_digest"] = receipt_digest

        digest = bytes.fromhex(receipt_digest)
        self._pending_index[digest] = len(self._pending)
        self._pending.append(digest)
        self._pending_participants.update(indices)
        if len(self._pending) >= self.seal_batch_receipts:
            self.seal_pending_receipts()
        return receipt_body

    @staticmethod
    def _receipt_statement(receipt: Dict[str, Any]) -> bytes:
        return (
            f"{receipt['epoch_height']}:{receipt['work_id']}:{receipt['contributor_world']}:"
            f"{receipt['work_weight']}:{receipt['timestamp_ns']}"
        ).encode("utf-8")

    # -- binding ------------------------------------------------------------

    def seal_pending_receipts(self) -> Optional[Dict[str, Any]]:
        """Seal the pending transcript batch: one Merkle root, one WOTS-SHA256 attestation per witness."""
        if not self._pending:
            return None
        seal_index = self._seal_counter
        self._seal_counter += 1  # each one-time seal leaf index is consumed exactly once
        digests = self._pending
        participants = sorted(self._pending_participants)
        self._pending, self._pending_index, self._pending_participants = [], {}, set()

        generation, leaf_index = divmod(seal_index, self._seals_per_generation)
        self._ensure_generation(generation)
        receipts_root = _quorum_receipt_levels(digests)[-1][0]
        seal_digest = _quorum_seal_digest(
            bytes.fromhex(self.registry_root_hex), seal_index, len(digests), receipts_root
        )
        attestations = [self._attest(w_idx, generation, leaf_index, seal_digest) for w_idx in participants]
        seal = {
            "schema": _QUORUM_SEAL_SCHEMA,
            "seal_index": seal_index,
            "receipt_count": len(digests),
            "receipts_root_hex": receipts_root.hex(),
            "witness_registry_root_hex": self.registry_root_hex,
            "attestations": attestations,
        }
        self._seals[seal_index] = (seal, digests)
        for i, digest in enumerate(digests):
            self._sealed_locations[digest] = (seal_index, i)
        for old_index in [k for k in self._seals if k <= seal_index - self.retained_seals]:
            _, old_digests = self._seals.pop(old_index)
            for digest in old_digests:
                if self._sealed_locations.get(digest, (None, None))[0] == old_index:
                    del self._sealed_locations[digest]
        return _clone_json(seal)

    def sealed_receipt(self, receipt: Dict[str, Any], attestation_limit: Optional[int] = None) -> Dict[str, Any]:
        """Portable bound form of a receipt this quorum issued: receipt + Merkle branch + quorum seal.

        The seal lists, in registry order, the attestations of exactly the witnesses that committed
        to this receipt. `attestation_limit` (>= threshold) trims that list to a compact k-of-n proof.
        """
        body = {key: val for key, val in receipt.items() if key not in _QUORUM_RECEIPT_UNSEALED_KEYS}
        digest_hex = hashlib.sha256(_canonical_json(body)).hexdigest()
        if digest_hex != receipt.get("receipt_digest"):
            raise ValueError("Receipt body differs from its recorded digest")
        digest = bytes.fromhex(digest_hex)
        if digest in self._pending_index:
            self.seal_pending_receipts()
        location = self._sealed_locations.get(digest)
        if location is None:
            raise KeyError("Receipt is outside this quorum's retained transcript")
        seal_index, leaf_index = location
        seal, digests = self._seals[seal_index]
        levels = _quorum_receipt_levels(digests)
        committed = {wc["witness_id"] for wc in body["witness_commits"]}
        attestations = [att for att in seal["attestations"] if att["witness_id"] in committed]
        if attestation_limit is not None:
            if int(attestation_limit) < self.threshold:
                raise ValueError("A bound receipt carries at least the quorum threshold of attestations")
            attestations = attestations[: int(attestation_limit)]
        receipt_seal = dict(seal)
        receipt_seal["attestations"] = attestations
        sealed = _clone_json(body)
        sealed["receipt_id"] = f"rcpt-{digest_hex[:16]}"
        sealed["receipt_digest"] = digest_hex
        sealed["quorum_seal"] = {
            "leaf_index": leaf_index,
            "merkle_branch_hex": [levels[lvl][(leaf_index >> lvl) ^ 1].hex() for lvl in range(len(levels) - 1)],
            "seal": _clone_json(receipt_seal),
        }
        return sealed

    # -- verification -------------------------------------------------------

    @staticmethod
    def check_admission_receipt(
        receipt: Any,
        witness_registry: Any,
        min_threshold: int = QUORUM_CONSENSUS_MIN_THRESHOLD,
        required_total: int = QUORUM_CONSENSUS_TOTAL_WITNESSES,
        stats: Optional[Dict[str, int]] = None,
    ) -> Tuple[bool, str]:
        """Stateless bound verification of one sealed admission receipt against registered commitments.

        Returns `(True, "VALID_WITNESS_QUORUM_BOUND")` or `(False, <code>)`. The accepted form is
        canonical: exact field sets, lowercase hex, registry-ordered witnesses, and every listed
        attestation opening against a registered commitment. A seal in generation g > 0 additionally
        requires the rollover certificates 1..g, each attested by the previous generation's witnesses,
        so the registry root alone anchors every root that is opened. Any other input resolves to a
        rejection, so the check is fail-closed for every caller.
        """
        if not isinstance(witness_registry, dict):
            return False, "ERR_WITNESS_REGISTRY_REQUIRED"
        meter = stats if stats is not None else {}
        for key in ("wots_openings", "merkle_nodes", "digest_hashes"):
            meter.setdefault(key, 0)

        # (a) Registered witness commitments and consensus quorum parameters.
        try:
            _strict_keys(witness_registry, _QUORUM_REGISTRY_KEYS)
            k_reg = _strict_int(witness_registry["quorum_threshold"])
            n_reg = _strict_int(witness_registry["quorum_total"])
            tree_height = _strict_int(witness_registry["seal_tree_height"])
            witnesses = witness_registry["witnesses"]
            rollovers = witness_registry["generation_rollovers"]
            if witness_registry["schema"] != _QUORUM_REGISTRY_SCHEMA:
                return False, "ERR_WITNESS_REGISTRY_NONCONFORMING"
            if n_reg != int(required_total) or not (int(min_threshold) <= k_reg <= n_reg):
                return False, "ERR_WITNESS_REGISTRY_NONCONFORMING"
            if not (1 <= tree_height <= 16) or not isinstance(witnesses, list) or len(witnesses) != n_reg:
                return False, "ERR_WITNESS_REGISTRY_NONCONFORMING"
            witness_order: Dict[str, int] = {}
            registered_roots: List[List[bytes]] = []
            for entry in witnesses:
                _strict_keys(entry, _QUORUM_REGISTRY_WITNESS_KEYS)
                wid = entry["witness_id"]
                roots = entry["seal_roots_hex"]
                if not isinstance(wid, str) or wid in witness_order or not isinstance(roots, list) or not roots:
                    return False, "ERR_WITNESS_REGISTRY_NONCONFORMING"
                witness_order[wid] = len(registered_roots)
                registered_roots.append([_strict_hex(r, 32) for r in roots])
            generations = len(registered_roots[0])
            if any(len(roots) != generations for roots in registered_roots):
                return False, "ERR_WITNESS_REGISTRY_NONCONFORMING"
            if not isinstance(rollovers, list) or len(rollovers) != generations - 1:
                return False, "ERR_WITNESS_REGISTRY_NONCONFORMING"
            for position, rollover in enumerate(rollovers):
                _strict_keys(rollover, _QUORUM_ROLLOVER_KEYS)
                if _strict_int(rollover["generation"]) != position + 1:
                    return False, "ERR_WITNESS_REGISTRY_NONCONFORMING"
            registry_root_hex = compute_witness_registry_root(witness_registry)
            meter["digest_hashes"] += 1
            if registry_root_hex != witness_registry["registry_root_hex"]:
                return False, "ERR_WITNESS_REGISTRY_NONCONFORMING"
            registry_root = bytes.fromhex(registry_root_hex)
        except Exception:
            return False, "ERR_WITNESS_REGISTRY_NONCONFORMING"

        try:
            if not isinstance(receipt, dict):
                return False, "ERR_WITNESS_RECEIPT_MALFORMED"

            # (b) Declared quorum parameters equal the registered ones at or above the consensus floor.
            k_rcpt = _strict_int(receipt["quorum_threshold"])
            if k_rcpt < int(min_threshold):
                return False, "ERR_QUORUM_THRESHOLD_BELOW_CONSENSUS"
            if (
                k_rcpt != k_reg
                or _strict_int(receipt["quorum_total"]) != n_reg
                or receipt["witness_registry_root_hex"] != registry_root_hex
            ):
                return False, "ERR_WITNESS_REGISTRY_MISMATCH"

            # (c) Receipt digest over every field except its own identifiers and the attached seal.
            body = {key: val for key, val in receipt.items() if key not in _QUORUM_RECEIPT_UNSEALED_KEYS}
            digest_hex = hashlib.sha256(_canonical_json(body)).hexdigest()
            meter["digest_hashes"] += 1
            if digest_hex != receipt["receipt_digest"] or receipt["receipt_id"] != f"rcpt-{digest_hex[:16]}":
                return False, "ERR_RECEIPT_DIGEST_MISMATCH"

            # (d) Hash-preimage commits: registry-ordered distinct witnesses, each bound to the statement.
            statement = WitnessQuorum._receipt_statement(receipt)
            commits = receipt["witness_commits"]
            if not isinstance(commits, list) or len(commits) > n_reg:
                return False, "ERR_WITNESS_COMMITMENT_MISMATCH"
            committed = set()
            last_order = -1
            for wc in commits:
                _strict_keys(wc, _QUORUM_COMMIT_KEYS)
                wid = wc["witness_id"]
                if not isinstance(wid, str) or witness_order.get(wid, -1) <= last_order:
                    return False, "ERR_WITNESS_COMMITMENT_MISMATCH"
                last_order = witness_order[wid]
                preimage = _strict_hex(wc["preimage_hex"], 32)
                expected = hashlib.sha256(
                    b"pricklypair.witness.v1\x00" + preimage + b"\x00" + statement
                ).hexdigest()
                meter["digest_hashes"] += 1
                if expected != wc["commit_hex"]:
                    return False, "ERR_WITNESS_COMMITMENT_MISMATCH"
                committed.add(wid)
            if len(committed) < k_reg:
                return False, "ERR_WITNESS_QUORUM_BELOW_THRESHOLD"

            # (e) Merkle branch from the receipt digest into the sealed transcript root.
            if "quorum_seal" not in receipt:
                return False, "ERR_RECEIPT_UNSEALED"
            proof = _strict_keys(receipt["quorum_seal"], _QUORUM_PROOF_KEYS)
            seal = _strict_keys(proof["seal"], _QUORUM_SEAL_KEYS)
            seal_index = _strict_int(seal["seal_index"])
            receipt_count = _strict_int(seal["receipt_count"])
            leaf_index = _strict_int(proof["leaf_index"])
            branch_hex = proof["merkle_branch_hex"]
            if (
                seal["schema"] != _QUORUM_SEAL_SCHEMA
                or not (0 <= seal_index < _QUORUM_INDEX_LIMIT)
                or not (1 <= receipt_count < _QUORUM_INDEX_LIMIT)
                or not (0 <= leaf_index < receipt_count)
                or not isinstance(branch_hex, list)
                or len(branch_hex) != (receipt_count - 1).bit_length()
                or seal["witness_registry_root_hex"] != registry_root_hex
            ):
                return False, "ERR_RECEIPT_SEAL_MISMATCH"
            branch = [_strict_hex(sib, 32) for sib in branch_hex]
            receipts_root = _quorum_walk_branch(
                _quorum_receipt_leaf(leaf_index, bytes.fromhex(digest_hex)), leaf_index, branch, _quorum_receipt_node
            )
            meter["merkle_nodes"] += 1 + len(branch)
            if receipts_root != _strict_hex(seal["receipts_root_hex"], 32):
                return False, "ERR_RECEIPT_SEAL_MISMATCH"

            # (f) Attestation structure (no hashing yet): canonical fields, fixed WOTS-SHA256 sizes,
            #     registry order, and only witnesses that committed to this receipt.
            try:
                parsed = _quorum_parse_attestations(seal["attestations"], witness_order, tree_height, committed)
            except Exception:
                return False, "ERR_RECEIPT_SEAL_MISMATCH"
            if parsed is None:
                return False, "ERR_WITNESS_COMMITMENT_MISMATCH"
            if len(parsed) < k_reg:
                return False, "ERR_WITNESS_QUORUM_BELOW_THRESHOLD"

            # (g) The seal's generation chains back to the registry root: rollover certificates 1..g,
            #     each attested by the previous generation's witnesses on their reserved last leaf.
            seals_per_generation = (1 << tree_height) - 1
            generation, ots_leaf = divmod(seal_index, seals_per_generation)
            if generation >= generations:
                return False, "ERR_WITNESS_COMMITMENT_MISMATCH"
            if not _quorum_generation_chain_opens(
                registry_root, generation, k_reg, tree_height, witness_order, registered_roots, rollovers, meter
            ):
                return False, "ERR_WITNESS_REGISTRY_NONCONFORMING"

            # (h) Every listed WOTS-SHA256 attestation opens the seal against its registered commitment.
            seal_digest = _quorum_seal_digest(registry_root, seal_index, receipt_count, receipts_root)
            meter["digest_hashes"] += 1
            if not _quorum_open_attestations(
                parsed, seal_digest, generation, ots_leaf, witness_order, registered_roots, meter
            ):
                return False, "ERR_WITNESS_COMMITMENT_MISMATCH"
            return True, "VALID_WITNESS_QUORUM_BOUND"
        except Exception:
            return False, "ERR_WITNESS_RECEIPT_MALFORMED"

    @staticmethod
    def verify_admission_receipt(
        receipt: Any,
        witness_registry: Any = None,
        min_threshold: int = QUORUM_CONSENSUS_MIN_THRESHOLD,
        required_total: int = QUORUM_CONSENSUS_TOTAL_WITNESSES,
    ) -> bool:
        """True only for a sealed receipt bound to `witness_registry` at the consensus threshold."""
        ok, _ = WitnessQuorum.check_admission_receipt(receipt, witness_registry, min_threshold, required_total)
        return ok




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


def _verify_witness_quorum_binding() -> Dict[str, Any]:
    """Bound 3-of-5 admission receipts: registered commitments, sealed transcript, negative controls."""
    quorum = WitnessQuorum(threshold=3, total_witnesses=5)
    registry = quorum.witness_registry()
    statement_args = (102, "work-001", "world-sovereign-a", 1048576)
    rcpt = quorum.issue_admission_receipt(*statement_args)
    assert rcpt["quorum_overlap_min"] >= 3
    assert rcpt["witness_registry_root_hex"] == registry["registry_root_hex"]

    # A transcript entry verifies only in its sealed form, and only against registered commitments.
    ok_unsealed, code_unsealed = WitnessQuorum.check_admission_receipt(rcpt, registry)
    assert not ok_unsealed and code_unsealed == "ERR_RECEIPT_UNSEALED"
    sealed = quorum.sealed_receipt(rcpt)
    opening_stats: Dict[str, int] = {}
    ok_bound, code_bound = WitnessQuorum.check_admission_receipt(sealed, registry, stats=opening_stats)
    assert ok_bound and code_bound == "VALID_WITNESS_QUORUM_BOUND"
    assert WitnessQuorum.verify_admission_receipt(sealed, registry)
    assert opening_stats["wots_openings"] == 5
    compact = quorum.sealed_receipt(rcpt, attestation_limit=3)
    assert WitnessQuorum.verify_admission_receipt(compact, registry)
    assert len(compact["quorum_seal"]["seal"]["attestations"]) == 3
    assert not WitnessQuorum.verify_admission_receipt(sealed)  # registered commitments are required
    ok_noreg, code_noreg = WitnessQuorum.check_admission_receipt(sealed, None)
    assert not ok_noreg and code_noreg == "ERR_WITNESS_REGISTRY_REQUIRED"

    # Negative control 1: receipt assembled outside the quorum with a self-chosen preimage and threshold 1.
    stmt = (f"{statement_args[0]}:{'00' * 32}:outside-party:1:0").encode("utf-8")
    outside_pre = hashlib.sha256(b"assembled outside the quorum object").digest()
    outside = {
        "schema": "colony.pricklypair.admission-receipt.v1",
        "epoch_height": statement_args[0],
        "work_id": "00" * 32,
        "contributor_world": "outside-party",
        "work_weight": "1",
        "timestamp_ns": 0,
        "quorum_threshold": 1,
        "quorum_total": 5,
        "quorum_overlap_min": 1,
        "witness_commits": [
            {
                "witness_id": "witness_0",
                "preimage_hex": outside_pre.hex(),
                "commit_hex": hashlib.sha256(
                    b"pricklypair.witness.v1\x00" + outside_pre + b"\x00" + stmt
                ).hexdigest(),
            }
        ],
    }
    outside["receipt_digest"] = hashlib.sha256(_canonical_json(outside)).hexdigest()
    ok_t1, code_t1 = WitnessQuorum.check_admission_receipt(outside, registry)
    assert not ok_t1 and code_t1 == "ERR_QUORUM_THRESHOLD_BELOW_CONSENSUS"

    # Negative control 2: an outside 3-of-5 quorum copies the public registry root and seals with its
    # own witness secrets; its attestations open to commitments the registry never registered.
    outside_quorum = WitnessQuorum(threshold=3, total_witnesses=5)
    outside_quorum.registry_root_hex = registry["registry_root_hex"]
    outside_sealed = outside_quorum.sealed_receipt(
        outside_quorum.issue_admission_receipt(102, "work-outside", "outside-party", 1 << 64)
    )
    ok_out, code_out = WitnessQuorum.check_admission_receipt(outside_sealed, registry)
    assert not ok_out and code_out == "ERR_WITNESS_COMMITMENT_MISMATCH"

    # Negative control 3: a sealed receipt whose weight is altered, with its commits and digest recomputed.
    altered = _clone_json(sealed)
    altered["work_weight"] = str(1048576 * 1000)
    altered_stmt = WitnessQuorum._receipt_statement(altered)
    for wc in altered["witness_commits"]:
        wc["commit_hex"] = hashlib.sha256(
            b"pricklypair.witness.v1\x00" + bytes.fromhex(wc["preimage_hex"]) + b"\x00" + altered_stmt
        ).hexdigest()
    altered_body = {k: v for k, v in altered.items() if k not in _QUORUM_RECEIPT_UNSEALED_KEYS}
    altered["receipt_digest"] = hashlib.sha256(_canonical_json(altered_body)).hexdigest()
    altered["receipt_id"] = f"rcpt-{altered['receipt_digest'][:16]}"
    ok_alt, code_alt = WitnessQuorum.check_admission_receipt(altered, registry)
    assert not ok_alt and code_alt == "ERR_RECEIPT_SEAL_MISMATCH"

    # Negative control 4: a seal trimmed to two attestations stays under the 3-of-5 consensus floor.
    trimmed = _clone_json(sealed)
    trimmed["quorum_seal"]["seal"]["attestations"] = trimmed["quorum_seal"]["seal"]["attestations"][:2]
    ok_trim, code_trim = WitnessQuorum.check_admission_receipt(trimmed, registry)
    assert not ok_trim and code_trim == "ERR_WITNESS_QUORUM_BELOW_THRESHOLD"

    # Negative control 5: one witness attestation presented under three witness labels.
    relabelled = _clone_json(sealed)
    one_att = relabelled["quorum_seal"]["seal"]["attestations"][0]
    relabelled["quorum_seal"]["seal"]["attestations"] = [
        dict(one_att, witness_id=wid) for wid in ("witness_0", "witness_1", "witness_2")
    ]
    ok_rel, code_rel = WitnessQuorum.check_admission_receipt(relabelled, registry)
    assert not ok_rel and code_rel == "ERR_WITNESS_COMMITMENT_MISMATCH"

    # Negative control 6: registered commitments restated with threshold 1 (below the consensus floor).
    lowered = _clone_json(registry)
    lowered["quorum_threshold"] = 1
    lowered["registry_root_hex"] = compute_witness_registry_root(lowered)
    ok_low, code_low = WitnessQuorum.check_admission_receipt(sealed, lowered)
    assert not ok_low and code_low == "ERR_WITNESS_REGISTRY_NONCONFORMING"

    # Negative control 7: fewer than `threshold` distinct participating witnesses issue nothing.
    sub_threshold_issue_rejected = False
    try:
        quorum.issue_admission_receipt(102, "work-002", "world-sovereign-a", 1, participating_indices=[0, 0, 1])
    except ValueError:
        sub_threshold_issue_rejected = True
    assert sub_threshold_issue_rejected

    # Generation rollover: once the 15 seal leaves of generation 0 are consumed, the witnesses attest
    # the generation-1 roots with their reserved leaf. The registry root stays constant and a receipt
    # sealed in generation 1 opens through that certificate.
    seals_per_generation = (1 << registry["seal_tree_height"]) - 1
    later = sealed
    while later["quorum_seal"]["seal"]["seal_index"] < seals_per_generation:
        later = quorum.sealed_receipt(
            quorum.issue_admission_receipt(102, f"work-g1-{quorum._seal_counter}", "world-sovereign-a", 1),
            attestation_limit=3,
        )
    rolled_registry = quorum.witness_registry()
    assert rolled_registry["registry_root_hex"] == registry["registry_root_hex"]
    assert len(rolled_registry["generation_rollovers"]) == 1
    ok_rolled, _ = WitnessQuorum.check_admission_receipt(later, rolled_registry)
    assert ok_rolled and WitnessQuorum.verify_admission_receipt(sealed, rolled_registry)
    ok_stale, code_stale = WitnessQuorum.check_admission_receipt(later, registry)
    assert not ok_stale and code_stale == "ERR_WITNESS_COMMITMENT_MISMATCH"

    # Negative control 8: the registered registry restated under the same root hex with one outside
    # root appended per witness, and an outside receipt sealed in that appended generation. Without a
    # rollover certificate from the registered generation-0 witnesses the appended roots carry no authority.
    outside_later = outside_sealed
    while outside_later["quorum_seal"]["seal"]["seal_index"] < seals_per_generation:
        outside_later = outside_quorum.sealed_receipt(
            outside_quorum.issue_admission_receipt(102, f"work-outside-{outside_quorum._seal_counter}", "outside-party", 1)
        )
    outside_registry = outside_quorum.witness_registry()
    restated = _clone_json(registry)
    for position, entry in enumerate(restated["witnesses"]):
        entry["seal_roots_hex"].append(outside_registry["witnesses"][position]["seal_roots_hex"][1])
    restated["generation_rollovers"] = _clone_json(outside_registry["generation_rollovers"])
    assert compute_witness_registry_root(restated) == registry["registry_root_hex"]
    ok_app, code_app = WitnessQuorum.check_admission_receipt(outside_later, restated)
    assert not ok_app and code_app == "ERR_WITNESS_REGISTRY_NONCONFORMING"

    return {
        "passed": True,
        "consensus_threshold": QUORUM_CONSENSUS_MIN_THRESHOLD,
        "consensus_total_witnesses": QUORUM_CONSENSUS_TOTAL_WITNESSES,
        "witness_commitment_kind": "wots_sha256_one_time_seal_leaves",
        "onchain_pubkey_count": 0,
        "sealed_receipt_valid": ok_bound,
        "wots_openings_full_proof": opening_stats["wots_openings"],
        "wots_openings_compact_proof": 3,
        "unsealed_receipt_rejected": code_unsealed,
        "registry_absent_rejected": code_noreg,
        "outside_threshold_1_receipt_rejected": code_t1,
        "outside_quorum_copying_registry_root_rejected": code_out,
        "altered_weight_receipt_rejected": code_alt,
        "sub_threshold_seal_rejected": code_trim,
        "relabelled_attestation_rejected": code_rel,
        "registry_threshold_below_consensus_rejected": code_low,
        "sub_threshold_issue_rejected": sub_threshold_issue_rejected,
        "generation_rollover_chain_valid": ok_rolled,
        "registry_root_constant_across_generations": True,
        "pre_rollover_registry_snapshot_rejected": code_stale,
        "appended_outside_generation_rejected": code_app,
    }


# ---------------------------------------------------------------------------
# 6. 20 B Da'at (0xDA02) & 160 B HWM1-ORACLE ("HWMO") Envelopes
#    Byte-exact parity with draft-lmtlssss-softspace-04 & canonical hwm1_oracle
# ---------------------------------------------------------------------------

MAGIC_DAAT20 = 0xDA02
DAAT20_BYTES = 20
MAGIC_HWMO = 0x4F4D5748  # "HWMO" LE
HWM1_ORACLE160_BYTES = 160
DEFAULT_DAAT_K0 = 0x7012CAFE2026A5A5
DEFAULT_DAAT_K1 = 0x9E3779B97F4A7C15
DEFAULT_MINEFIELD_SEAL_KEY = b"MINEFIELD224S9V4"
MINEFIELD_DOMAIN_AUTHORITY = 0x4D464155  # "MFAU"
_U64_MASK = 0xFFFFFFFFFFFFFFFF
_U32_MASK = 0xFFFFFFFF


def _rol64(x: int, n: int) -> int:
    x &= _U64_MASK
    return ((x << n) | (x >> (64 - n))) & _U64_MASK


def _sipround(v0: int, v1: int, v2: int, v3: int) -> Tuple[int, int, int, int]:
    v0 = (v0 + v1) & _U64_MASK
    v1 = _rol64(v1, 13) ^ v0
    v0 = _rol64(v0, 32)
    v2 = (v2 + v3) & _U64_MASK
    v3 = _rol64(v3, 16) ^ v2
    v0 = (v0 + v3) & _U64_MASK
    v3 = _rol64(v3, 21) ^ v0
    v2 = (v2 + v1) & _U64_MASK
    v1 = _rol64(v1, 17) ^ v2
    v2 = _rol64(v2, 32)
    return v0, v1, v2, v3


def siphash24_128(key16: bytes, msg: bytes) -> bytes:
    """Canonical SipHash-2-4-128 matching canonical hwm1_oracle & draft-lmtlssss-softspace-04."""
    if len(key16) != 16:
        raise ValueError("siphash24_128 requires a 16-byte key")
    k0, k1 = struct.unpack("<2Q", key16)
    v0 = 0x736F6D6570736575 ^ k0
    v1 = 0x646F72616E646F6D ^ k1 ^ 0xEE
    v2 = 0x6C7967656E657261 ^ k0
    v3 = 0x7465646279746573 ^ k1
    full = (len(msg) // 8) * 8
    for off in range(0, full, 8):
        (m,) = struct.unpack_from("<Q", msg, off)
        v3 ^= m
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
        v0 ^= m
    b = (len(msg) & 0xFF) << 56
    for i, byte in enumerate(msg[full:]):
        b |= byte << (8 * i)
    v3 ^= b
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0 ^= b
    v2 ^= 0xEE
    for _ in range(4):
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    h0 = (v0 ^ v1 ^ v2 ^ v3) & _U64_MASK
    v1 ^= 0xDD
    for _ in range(4):
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    h1 = (v0 ^ v1 ^ v2 ^ v3) & _U64_MASK
    return struct.pack("<2Q", h0, h1)


def merkle16_sha256(payload: bytes) -> bytes:
    """16-shard parallel binary Merkle-SHA256 matching canonical HWM1-ORACLE."""
    n = len(payload)
    chunk = (n + 15) // 16 if n else 0
    lv = []
    for i in range(16):
        off = i * chunk
        part = payload[off : min(off + chunk, n)] if off < n else b""
        lv.append(hashlib.sha256(part).digest())
    while len(lv) > 1:
        lv = [hashlib.sha256(lv[2 * i] + lv[2 * i + 1]).digest() for i in range(len(lv) // 2)]
    return lv[0]


def arx_mix64(x: int, k: int) -> int:
    """IMP-3 64-bit ARX mixer matching canonical hwm1_oracle::arx_mix64."""
    v = (x ^ k) & _U64_MASK
    v = (v * 0xBF58476D1CE4E5B9) & _U64_MASK
    v ^= v >> 30
    v = (v * 0x94D049BB133111EB) & _U64_MASK
    v ^= v >> 31
    return v & _U64_MASK


def seal_daat20(
    tag: int,
    arity: int,
    ref_id: int,
    epoch: int,
    rel_code: int,
    k0: int = DEFAULT_DAAT_K0,
    k1: int = DEFAULT_DAAT_K1,
) -> bytes:
    """Seal a canonical 20 B Da'at frame (0xDA02 + IMP-3 ARX MAC32)."""
    prefix16 = struct.pack(
        "<HBBIII",
        MAGIC_DAAT20,
        tag & 0xFF,
        arity & 0xFF,
        ref_id & _U32_MASK,
        epoch & _U32_MASK,
        rel_code & _U32_MASK,
    )
    w0, w1 = struct.unpack("<2Q", prefix16)
    mix = arx_mix64(w0 ^ k0, w1 ^ k1)
    mac32 = (mix ^ (mix >> 32)) & _U32_MASK
    return prefix16 + struct.pack("<I", mac32)


def verify_daat20(
    frame: bytes,
    k0: int = DEFAULT_DAAT_K0,
    k1: int = DEFAULT_DAAT_K1,
) -> Dict[str, Any]:
    """Fail-closed constant-time verifier for 20 B Da'at frames."""
    if len(frame) != DAAT20_BYTES:
        return {"ok": False, "status": "nonconforming_peer", "reason": "daat20_length_mismatch"}
    magic, tag, arity, ref_id, epoch, rel_code, mac32 = struct.unpack("<HBBIIII", frame)
    if magic != MAGIC_DAAT20:
        return {"ok": False, "status": "altered", "reason": "daat20_magic_mismatch"}
    expected = seal_daat20(tag, arity, ref_id, epoch, rel_code, k0=k0, k1=k1)
    if not hmac.compare_digest(expected[16:20], frame[16:20]):
        return {"ok": False, "status": "altered", "reason": "daat20_mac32_mismatch"}
    return {
        "ok": True,
        "status": "verified",
        "reason": "ok",
        "tag": tag,
        "arity": arity,
        "ref_id": ref_id,
        "epoch": epoch,
        "rel_code": rel_code,
        "mac32": mac32,
    }


def seal_hwm1_oracle160(
    flags: int,
    epoch: int,
    dk_chain: bytes,
    prev_hash: bytes,
    world_root: bytes,
    payload: bytes,
    sip_key: bytes = DEFAULT_MINEFIELD_SEAL_KEY,
) -> bytes:
    """Seal a canonical 160 B HWM1-ORACLE ('HWMO') verification envelope."""
    if len(dk_chain) != 32 or len(prev_hash) != 32 or len(world_root) != 32 or len(sip_key) != 16:
        raise ValueError("Invalid HWM1-ORACLE field lengths")
    m16 = merkle16_sha256(payload)
    prefix144 = (
        struct.pack("<IIQ", MAGIC_HWMO, flags & _U32_MASK, epoch & _U64_MASK)
        + dk_chain
        + prev_hash
        + world_root
        + m16
    )
    sip16 = siphash24_128(sip_key, prefix144)
    return prefix144 + sip16


def verify_hwm1_oracle160(
    frame: bytes,
    payload: bytes,
    sip_key: bytes = DEFAULT_MINEFIELD_SEAL_KEY,
) -> Dict[str, Any]:
    """Fail-closed constant-time verifier for 160 B HWM1-ORACLE ('HWMO') frames."""
    if len(frame) != HWM1_ORACLE160_BYTES:
        return {"ok": False, "status": "nonconforming_peer", "reason": "oracle160_length_mismatch"}
    magic, flags, epoch = struct.unpack_from("<IIQ", frame, 0)
    if magic != MAGIC_HWMO:
        return {"ok": False, "status": "altered", "reason": "oracle160_magic_mismatch"}
    expected_merkle = merkle16_sha256(payload)
    if not hmac.compare_digest(expected_merkle, frame[112:144]):
        return {"ok": False, "status": "altered", "reason": "oracle160_merkle16_mismatch"}
    expected_sip = siphash24_128(sip_key, frame[0:144])
    if not hmac.compare_digest(expected_sip, frame[144:160]):
        return {"ok": False, "status": "altered", "reason": "oracle160_siphash128_mismatch"}
    return {
        "ok": True,
        "status": "verified",
        "reason": "ok",
        "flags": flags,
        "epoch": epoch,
        "dk_chain_hex": frame[16:48].hex(),
        "prev_hash_hex": frame[48:80].hex(),
        "world_root_hex": frame[80:112].hex(),
        "payload_merkle16_hex": frame[112:144].hex(),
        "siphash128_hex": frame[144:160].hex(),
    }


def seal_quorum_daat20_envelope(
    receipt: Dict[str, Any],
    registry_root_hex: str,
    sip_key: bytes = DEFAULT_MINEFIELD_SEAL_KEY,
    k0: int = DEFAULT_DAAT_K0,
    k1: int = DEFAULT_DAAT_K1,
) -> Dict[str, Any]:
    """Bind a keyless pricklypair quorum admission receipt into a 20 B Da'at + 160 B HWM1-ORACLE envelope."""
    payload = _canonical_json(receipt)
    reg_root_b = _strict_hex(registry_root_hex, 32)
    rcpt_dig_b = _strict_hex(receipt.get("receipt_digest"), 32)
    epoch_h = int(receipt.get("epoch_height", 0))
    world_root = hashlib.sha256(b"pricklypair.daat20.quorum.v1\x00" + reg_root_b + rcpt_dig_b).digest()
    dk_chain = hashlib.sha256(b"DKCH" + world_root).digest()
    oracle160 = seal_hwm1_oracle160(
        flags=MINEFIELD_DOMAIN_AUTHORITY,
        epoch=epoch_h,
        dk_chain=dk_chain,
        prev_hash=reg_root_b,
        world_root=world_root,
        payload=payload,
        sip_key=sip_key,
    )
    (ref_id,) = struct.unpack_from("<I", world_root, 0)
    (rel_code,) = struct.unpack_from("<I", oracle160, 144)
    daat20 = seal_daat20(
        tag=1,
        arity=QUORUM_CONSENSUS_MIN_THRESHOLD,
        ref_id=ref_id,
        epoch=epoch_h,
        rel_code=rel_code,
        k0=k0,
        k1=k1,
    )
    return {
        "schema": "colony.pricklypair.daat20-hwm1-envelope.v1",
        "epoch": epoch_h,
        "world_root_hex": world_root.hex(),
        "daat20_hex": daat20.hex(),
        "oracle160_hex": oracle160.hex(),
        "daat20_bytes": len(daat20),
        "oracle160_bytes": len(oracle160),
    }


def verify_quorum_daat20_envelope(
    envelope: Dict[str, Any],
    receipt: Dict[str, Any],
    registry_root_hex: str,
    sip_key: bytes = DEFAULT_MINEFIELD_SEAL_KEY,
    k0: int = DEFAULT_DAAT_K0,
    k1: int = DEFAULT_DAAT_K1,
) -> Dict[str, Any]:
    """Fail-closed constant-time verification of a quorum 20 B Da'at + 160 B HWM1-ORACLE envelope."""
    try:
        daat20 = bytes.fromhex(str(envelope.get("daat20_hex", "")))
        oracle160 = bytes.fromhex(str(envelope.get("oracle160_hex", "")))
        reg_root_b = _strict_hex(registry_root_hex, 32)
        rcpt_dig_b = _strict_hex(receipt.get("receipt_digest"), 32)
    except Exception:
        return {"ok": False, "status": "nonconforming_peer", "reason": "envelope_decode_failed"}

    payload = _canonical_json(receipt)
    epoch_h = int(receipt.get("epoch_height", 0))
    dres = verify_daat20(daat20, k0=k0, k1=k1)
    if not dres["ok"]:
        return dres
    ores = verify_hwm1_oracle160(oracle160, payload, sip_key=sip_key)
    if not ores["ok"]:
        return ores

    expected_world_root = hashlib.sha256(b"pricklypair.daat20.quorum.v1\x00" + reg_root_b + rcpt_dig_b).digest()
    expected_dk = hashlib.sha256(b"DKCH" + expected_world_root).digest()
    (exp_ref_id,) = struct.unpack_from("<I", expected_world_root, 0)
    (exp_rel_code,) = struct.unpack_from("<I", oracle160, 144)

    if (
        ores["flags"] != MINEFIELD_DOMAIN_AUTHORITY
        or ores["epoch"] != epoch_h
        or not hmac.compare_digest(bytes.fromhex(ores["prev_hash_hex"]), reg_root_b)
        or not hmac.compare_digest(bytes.fromhex(ores["world_root_hex"]), expected_world_root)
        or not hmac.compare_digest(bytes.fromhex(ores["dk_chain_hex"]), expected_dk)
        or dres["arity"] != QUORUM_CONSENSUS_MIN_THRESHOLD
        or dres["ref_id"] != exp_ref_id
        or dres["epoch"] != (epoch_h & _U32_MASK)
        or dres["rel_code"] != exp_rel_code
    ):
        return {"ok": False, "status": "state_mismatch", "reason": "quorum_envelope_binding_mismatch"}
    return {
        "ok": True,
        "status": "verified",
        "reason": "ok",
        "epoch": epoch_h,
        "daat20_bytes": len(daat20),
        "oracle160_bytes": len(oracle160),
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
        assert b["p2mr_script_pubkey_hex"].startswith("5220") and len(b["p2mr_script_pubkey_hex"]) == 68
        assert len(b["primary_merkle_siblings_hex"]) >= 1

    # Verify native BIP 360 P2MR redemption across primary, mirror-recovery, 2-of-2, and convenience leaves
    ver_a_prim = verify_native_p2mr_redemption(
        p2mr_a["p2mr_script_pubkey_hex"],
        [dice_pre],
        p2mr_a["leaves"][0]["script_hex"],
        p2mr_a["leaves"][0]["control_block_hex"],
    )
    assert ver_a_prim["ok"] and ver_a_prim["witness_version"] == 2 and ver_a_prim["merkle_depth"] >= 1
    ver_a_rec = verify_native_p2mr_redemption(
        p2mr_a["p2mr_script_pubkey_hex"],
        [fido_pre],
        p2mr_a["leaves"][1]["script_hex"],
        p2mr_a["leaves"][1]["control_block_hex"],
    )
    assert ver_a_rec["ok"]
    ver_c_2of2 = verify_native_p2mr_redemption(
        p2mr_c["p2mr_script_pubkey_hex"],
        [dice_pre, fido_pre],
        p2mr_c["primary_leaf_script_hex"],
        p2mr_c["primary_control_block_hex"],
    )
    assert ver_c_2of2["ok"]
    ver_d_phone = verify_native_p2mr_redemption(
        p2mr_d["p2mr_script_pubkey_hex"],
        [phone_pre],
        p2mr_d["primary_leaf_script_hex"],
        p2mr_d["primary_control_block_hex"],
    )
    assert ver_d_phone["ok"]

    # Negative controls proving leanonme.p2mr_spec fail-closed rejection:
    v0_surr = verify_native_p2mr_redemption(
        "0020" + p2mr_a["p2mr_root_hex"],
        [dice_pre],
        p2mr_a["primary_leaf_script_hex"],
        p2mr_a["primary_control_block_hex"],
    )
    assert (not v0_surr["ok"]) and v0_surr["error"] == "err_segwit_v0_surrogate_rejected"

    bad_pre = bytes([dice_pre[0] ^ 1]) + dice_pre[1:]
    v_bad_pre = verify_native_p2mr_redemption(
        p2mr_a["p2mr_script_pubkey_hex"],
        [bad_pre],
        p2mr_a["primary_leaf_script_hex"],
        p2mr_a["primary_control_block_hex"],
    )
    assert (not v_bad_pre["ok"]) and v_bad_pre["error"] == "err_preimage_mismatch"

    bad_root_spk = "5220" + ("ff" * 32)
    v_bad_root = verify_native_p2mr_redemption(
        bad_root_spk,
        [dice_pre],
        p2mr_a["primary_leaf_script_hex"],
        p2mr_a["primary_control_block_hex"],
    )
    assert (not v_bad_root["ok"]) and v_bad_root["error"] == "err_merkle_root_mismatch"

    v_replay = verify_native_p2mr_redemption(
        p2mr_a["p2mr_script_pubkey_hex"],
        [dice_pre],
        p2mr_a["primary_leaf_script_hex"],
        p2mr_a["primary_control_block_hex"],
        consumed_hashes=ver_a_prim["preimage_hashes_hex"],
    )
    assert (not v_replay["ok"]) and v_replay["error"] == "err_preimage_replay"

    # Verify native BIP 360 P2MR spend builder produces deterministic SegWit v2 tx with zero signatures
    raw_tx, txid = build_native_p2mr_spend_tx(
        "11" * 32,
        0,
        49_999_000,
        p2mr_d["p2mr_script_pubkey_hex"],
        [dice_pre],
        p2mr_a["primary_leaf_script_hex"],
        p2mr_a["primary_control_block_hex"],
        source_p2mr_spk_hex=p2mr_a["p2mr_script_pubkey_hex"],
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

    # 5. Witness quorum 3-of-5 admission receipts bound to registered witness commitments
    quorum_binding = _verify_witness_quorum_binding()
    assert quorum_binding["passed"]

    # 6. 20 B Da'at & 160 B HWM1-ORACLE quorum envelope check
    q_demo = WitnessQuorum(threshold=3, total_witnesses=5)
    q_reg = q_demo.witness_registry()
    q_rcpt = q_demo.sealed_receipt(q_demo.issue_admission_receipt(102, "work-daat20-01", "world-sovereign-a", 4096))
    q_env = seal_quorum_daat20_envelope(q_rcpt, q_reg["registry_root_hex"])
    q_env_ver = verify_quorum_daat20_envelope(q_env, q_rcpt, q_reg["registry_root_hex"])
    if not q_env_ver["ok"]:
        raise RuntimeError(f"Quorum Da'at-20/HWM1-ORACLE verification failed: {q_env_ver}")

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
            "sovereign_dice_p2mr_spk_hex": p2mr_a["p2mr_script_pubkey_hex"],
            "tree_depth": p2mr_a["tree_depth"],
            "onchain_pubkey_count": 0,
            "native_p2mr_redemption_verified": True,
            "segwit_v0_surrogate_rejected": True,
            "bad_preimage_rejected": True,
            "altered_root_rejected": True,
            "preimage_replay_rejected": True,
        },
        "anti_rollback_checks": {
            "replay_rejected": replay_rejected,
            "stale_epoch_rejected": stale_epoch_rejected,
            "snapshot_rollback_rejected": snapshot_rollback_rejected,
        },
        "quorum_receipt_verified": True,
        "witness_quorum_binding": quorum_binding,
        "daat20_and_hwm1_oracle160": {
            "verified": q_env_ver["ok"],
            "daat20_bytes": DAAT20_BYTES,
            "oracle160_bytes": HWM1_ORACLE160_BYTES,
        },
        "wots_output_bound_mempool_immunity": _verify_wots_mempool_immunity(rolls_100, p2mr_d["p2mr_script_pubkey_hex"]),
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
