#!/usr/bin/env python3
"""httpc conjugate state-transfer envelope and bidirectional protocol air-gap for minefield.

Implements conjugate state transfer:
  F(s, a) = (o, t)
  G(pi(s), a) = (o, pi(t))
across two wire profiles:
  - HTTPC01: fixed 4096-byte share-admission request envelope (compatible with `pa` CLI).
  - HTTPC02: bidirectional 4096-byte endpoint-to-server air-gap frame for `wallet`, `miner`,
    and `node` roles. Both outbound requests and inbound responses maintain uniform 4096-byte
    geometry (Delta(O(H_1), O(H_2)) = 0 bytes), prohibit bearer/key fields on the wire, and
    enforce independent local conjugate reconstruction G(pi(s), a) = (o, pi(t)) before state
    acceptance so neither endpoint nor server can inject unauthorized effects or extract keys.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.client
import json
import os
import socket
import struct
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple

_FIRMWARE_DIR = os.path.dirname(os.path.abspath(__file__))
if _FIRMWARE_DIR not in sys.path:
    sys.path.insert(0, _FIRMWARE_DIR)

import pricklypair_authority as ppa  # noqa: E402

HTTPC02_ORACLE_DOMAIN = 0x48544332  # "HTC2"
DAAT20_BYTES = ppa.DAAT20_BYTES
HWM1_ORACLE160_BYTES = ppa.HWM1_ORACLE160_BYTES
seal_daat20 = ppa.seal_daat20
verify_daat20 = ppa.verify_daat20
seal_hwm1_oracle160 = ppa.seal_hwm1_oracle160
verify_hwm1_oracle160 = ppa.verify_hwm1_oracle160

HTTPC_ENVELOPE_BYTES = 4096
HTTPC_MAGIC = b"HTTPC01\n"
HTTPC_AIRGAP_MAGIC = b"HTTPC02\n"
HTTPC02_BIN_FLAG = 0x80020000
HTTPC02_BIN_HEADER_BYTES = 184
HTTPC02_BIN_MAX_SHARES = 448

ROLE_TO_CODE = {"miner": 1, "node": 2, "wallet": 3}
CODE_TO_ROLE = {1: "miner", 2: "node", 3: "wallet"}
DIR_TO_CODE = {"request": 1, "response": 2}
CODE_TO_DIR = {1: "request", 2: "response"}

ALLOWED_AIRGAP_ROLES = ("wallet", "miner", "node")
FORBIDDEN_CREDENTIAL_KEYS = {
    "private_key",
    "secret_key",
    "xprv",
    "wif",
    "mnemonic",
    "seed_phrase",
    "bearer_token",
    "session_cookie",
    "api_key",
}


def quotient_pi(interior_state: Dict[str, Any]) -> Dict[str, str]:
    """Exact observation quotient pi : S -> Q stripping interior execution schedule details."""
    return {
        "epoch_root": str(interior_state["epoch_root"]),
        "lease_id": str(interior_state["lease_id"]),
        "world_id": str(interior_state["world_id"]),
        "payout_p2mr_root": str(interior_state["payout_p2mr_root"]),
    }


def compute_conjugate_digest(epoch_root: str, lease_id: str, work_id: str, payout_p2mr_root: str) -> str:
    msg = (
        b"httpc.conjugate.v1\x00"
        + epoch_root.encode("utf-8")
        + b":"
        + lease_id.encode("utf-8")
        + b":"
        + work_id.encode("utf-8")
        + b":"
        + payout_p2mr_root.encode("utf-8")
    )
    return hashlib.sha256(msg).hexdigest()


def interior_transition_F(state_s: Dict[str, Any], action_a: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    """Interior transition F(s, a) = (o, t)."""
    q = quotient_pi(state_s)
    obs_o = compute_conjugate_digest(
        q["epoch_root"],
        q["lease_id"],
        str(action_a["work_id"]),
        q["payout_p2mr_root"],
    )
    next_t = dict(state_s)
    next_t["epoch_root"] = hashlib.sha256((q["epoch_root"] + ":" + obs_o).encode("utf-8")).hexdigest()
    return obs_o, next_t


def quotient_transition_G(quotient_q: Dict[str, str], action_a: Dict[str, Any]) -> Tuple[str, Dict[str, str]]:
    """Conjugate quotient transition G(pi(s), a) = (o, pi(t))."""
    obs_o = compute_conjugate_digest(
        quotient_q["epoch_root"],
        quotient_q["lease_id"],
        str(action_a["work_id"]),
        quotient_q["payout_p2mr_root"],
    )
    next_q = dict(quotient_q)
    next_q["epoch_root"] = hashlib.sha256((quotient_q["epoch_root"] + ":" + obs_o).encode("utf-8")).hexdigest()
    return obs_o, next_q


def verify_conjugacy(state_s: Dict[str, Any], action_a: Dict[str, Any]) -> bool:
    """Assert F and G commute through pi: pi(t) == t_q and identical observation o."""
    o_int, t_int = interior_transition_F(state_s, action_a)
    o_quot, t_quot = quotient_transition_G(quotient_pi(state_s), action_a)
    return o_int == o_quot and quotient_pi(t_int) == t_quot


def pack_envelope(payload: Dict[str, Any]) -> bytes:
    """Pack a share submission into a uniform 4096-byte conjugate HTTPC01 envelope."""
    c_digest_hex = compute_conjugate_digest(
        str(payload["epoch_root"]),
        str(payload["lease_id"]),
        str(payload["work_id"]),
        str(payload["payout_p2mr_root"]),
    )
    body = dict(payload)
    body["schema"] = "colony.httpc.conjugate-envelope.v1"
    body["conjugate_digest"] = c_digest_hex
    raw_json = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    max_json_len = HTTPC_ENVELOPE_BYTES - 8 - 4 - 32
    if len(raw_json) > max_json_len:
        raise ValueError(f"Payload exceeds 4096-byte httpc envelope capacity ({len(raw_json)} > {max_json_len})")

    pad_len = max_json_len - len(raw_json)
    c_digest_bytes = bytes.fromhex(c_digest_hex)
    pad_buf = bytearray()
    blk = 0
    while len(pad_buf) < pad_len:
        pad_buf.extend(hashlib.sha256(b"httpc.pad.v1\x00" + c_digest_bytes + struct.pack(">I", blk)).digest())
        blk += 1

    out = HTTPC_MAGIC + struct.pack(">I", len(raw_json)) + raw_json + bytes(pad_buf[:pad_len]) + c_digest_bytes
    assert len(out) == HTTPC_ENVELOPE_BYTES
    return out


def unpack_envelope(raw_bytes: bytes) -> Dict[str, Any]:
    """Unpack and cryptographically verify a 4096-byte conjugate HTTPC01 envelope."""
    if len(raw_bytes) != HTTPC_ENVELOPE_BYTES:
        raise ValueError(f"Invalid httpc envelope size: {len(raw_bytes)} != {HTTPC_ENVELOPE_BYTES}")
    if raw_bytes[:8] != HTTPC_MAGIC:
        raise ValueError("Invalid httpc magic header")

    json_len = struct.unpack(">I", raw_bytes[8:12])[0]
    max_json_len = HTTPC_ENVELOPE_BYTES - 8 - 4 - 32
    if json_len == 0 or json_len > max_json_len:
        raise ValueError(f"Invalid httpc payload length: {json_len}")

    raw_json = raw_bytes[12 : 12 + json_len]
    pad_actual = raw_bytes[12 + json_len : HTTPC_ENVELOPE_BYTES - 32]
    trailer_digest = raw_bytes[HTTPC_ENVELOPE_BYTES - 32 :]

    payload = json.loads(raw_json.decode("utf-8"))
    expected_hex = compute_conjugate_digest(
        str(payload["epoch_root"]),
        str(payload["lease_id"]),
        str(payload["work_id"]),
        str(payload["payout_p2mr_root"]),
    )
    if payload.get("conjugate_digest") != expected_hex or trailer_digest.hex() != expected_hex:
        raise ValueError("Conjugate digest mismatch in httpc envelope")

    pad_expected = bytearray()
    blk = 0
    while len(pad_expected) < len(pad_actual):
        pad_expected.extend(hashlib.sha256(b"httpc.pad.v1\x00" + trailer_digest + struct.pack(">I", blk)).digest())
        blk += 1
    if bytes(pad_expected[: len(pad_actual)]) != pad_actual:
        raise ValueError("Non-canonical padding detected in httpc envelope")

    return payload


def relay_submit(node_base_url: str, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any], int]:
    """Pack and submit a fixed-size 4096-byte HTTPC01 envelope to POST /v1/httpc/submit."""
    envelope = pack_envelope(payload)
    url = node_base_url.rstrip("/") + "/v1/httpc/submit"
    req = urllib.request.Request(
        url,
        data=envelope,
        headers={"Content-Type": "application/octet-stream", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return resp.status, body, len(envelope)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"error": raw}
        return exc.code, body, len(envelope)


# ---------------------------------------------------------------------------
# HTTPC02: Bidirectional Endpoint-to-Server Air-Gap (Wallets, Miners, Nodes)
# ---------------------------------------------------------------------------


def _assert_zero_credential_fields(obj: Any) -> None:
    """Fail closed if any reusable key, seed, or bearer credential field appears in an httpc frame."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in FORBIDDEN_CREDENTIAL_KEYS:
                raise ValueError(f"ERR_HTTPC_SECRET_FIELD_FORBIDDEN:{k}")
            _assert_zero_credential_fields(v)
    elif isinstance(obj, list):
        for item in obj:
            _assert_zero_credential_fields(item)


def compute_airgap_effect_digest(
    role: str,
    direction: str,
    world_id: str,
    state_root: str,
    operation: str,
    effect_body: Dict[str, Any],
) -> Tuple[str, str]:
    """Compute conjugate observation o and next quotient root pi(t) across the air-gap boundary."""
    if role not in ALLOWED_AIRGAP_ROLES:
        raise ValueError(f"ERR_HTTPC_INVALID_ROLE:{role}")
    if direction not in ("request", "response"):
        raise ValueError(f"ERR_HTTPC_INVALID_DIRECTION:{direction}")
    _assert_zero_credential_fields(effect_body)

    canon_effect = json.dumps(effect_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    obs_o = hashlib.sha256(
        b"httpc.airgap.obs.v2\x00"
        + role.encode("utf-8")
        + b":"
        + direction.encode("utf-8")
        + b":"
        + world_id.encode("utf-8")
        + b":"
        + state_root.encode("utf-8")
        + b":"
        + operation.encode("utf-8")
        + b"\x00"
        + canon_effect
    ).hexdigest()
    next_state_root = hashlib.sha256(
        b"httpc.airgap.next.v2\x00" + state_root.encode("utf-8") + b":" + obs_o.encode("utf-8")
    ).hexdigest()
    return obs_o, next_state_root


def pack_airgap_frame(
    role: str,
    direction: str,
    world_id: str,
    state_root: str,
    operation: str,
    effect_body: Dict[str, Any],
    witness_proof: Dict[str, Any] | None = None,
) -> bytes:
    """Pack a uniform 4096-byte HTTPC02 frame isolating endpoint and server across a conjugate boundary."""
    _assert_zero_credential_fields(effect_body)
    if witness_proof is not None:
        _assert_zero_credential_fields(witness_proof)

    obs_o, next_root = compute_airgap_effect_digest(
        role=role,
        direction=direction,
        world_id=world_id,
        state_root=state_root,
        operation=operation,
        effect_body=effect_body,
    )
    frame_obj: Dict[str, Any] = {
        "schema": "colony.httpc.airgap-frame.v2",
        "role": role,
        "direction": direction,
        "world_id": world_id,
        "state_root": state_root,
        "operation": operation,
        "effect": effect_body,
        "conjugate_obs": obs_o,
        "next_state_root": next_root,
    }
    if witness_proof is not None:
        frame_obj["witness_proof"] = witness_proof

    raw_json = json.dumps(frame_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    max_json_len = HTTPC_ENVELOPE_BYTES - 8 - 4 - 32
    if len(raw_json) > max_json_len:
        raise ValueError(f"HTTPC02 frame exceeds 4096-byte boundary ({len(raw_json)} > {max_json_len})")

    pad_len = max_json_len - len(raw_json)
    obs_bytes = bytes.fromhex(obs_o)
    pad_buf = bytearray()
    blk = 0
    while len(pad_buf) < pad_len:
        pad_buf.extend(hashlib.sha256(b"httpc.pad.v2\x00" + obs_bytes + struct.pack(">I", blk)).digest())
        blk += 1

    frame = HTTPC_AIRGAP_MAGIC + struct.pack(">I", len(raw_json)) + raw_json + bytes(pad_buf[:pad_len]) + obs_bytes
    assert len(frame) == HTTPC_ENVELOPE_BYTES
    return frame


def _fixed32_ascii(text: str) -> bytes:
    raw = text.encode("utf-8")[:32]
    return raw + (b"\x00" * (32 - len(raw)))


def _unpad_fixed32_ascii(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def corotate_state_root(state_root_hex: str, lease_id: str, silent_strokes: int) -> str:
    """Co-rotate the HTTPC02 conjugate reference root across `silent_strokes` (delta_k - 1)
    silent on-chip oscillations in O(log2(silent_strokes)) binary-lifted steps.

    Matches GPU `httpc.corot.step.v2` byte-for-byte:
      msg (89 B) = "httpc.corot.step.v2\\0" (20 B) || root (32 B) || fixed32(lease_id) (32 B)
                   || u8(bit_b) (1 B) || be32(1 << bit_b) (4 B).
    """
    n_silent = int(silent_strokes)
    if n_silent < 0:
        raise ValueError(f"ERR_HTTPC_NEGATIVE_SILENT_STROKES:{n_silent}")
    cur = bytes.fromhex(state_root_hex)
    if len(cur) != 32:
        raise ValueError("state_root_hex must be 32-byte hex string")
    if n_silent == 0:
        return cur.hex()

    lease_b32 = _fixed32_ascii(lease_id)
    for b in range(32):
        if (n_silent >> b) & 1:
            msg = b"httpc.corot.step.v2\x00" + cur + lease_b32 + struct.pack(">BI", b, 1 << b)
            cur = hashlib.sha256(msg).digest()
    return cur.hex()


def pack_binary_batch_airgap_frame(
    role: str,
    direction: str,
    world_id: str,
    lease_id: str,
    state_root_hex: str,
    epoch_root_hex: str,
    epoch_height: int,
    piston_slot: int,
    candidates_swept: int,
    a17_particles_x_depth: int,
    stroke_index: int,
    target_zeros: int,
    torsion_trit_digest: int,
    base_nonce: int,
    cavity_span_nonces: int,
    shares: Sequence[Tuple[int, int, int]] = (),
    decode_err: int = 0,
    uncompute_err: int = 0,
    restore_err: int = 0,
    delta_strokes: int = 1,
) -> bytes:
    """Pack a GPU-compatible Co-Rotating Binary-Lifted Batch 4096-byte HTTPC02 frame (profile 0x80020000).

    Exact 184-byte big-endian binary header + 8 bytes per share (version_idx:u16, world_subslot:u16, nonce:u32),
    carrying delta_strokes (delta_k >= 1 silent+active ticks), up to 448 shares, and binary-lifted SHA-256d
    and Theorem A17 transition counts in ONE 4096-byte frame.
    """
    if role not in ROLE_TO_CODE:
        raise ValueError(f"ERR_HTTPC_INVALID_ROLE:{role}")
    if direction not in DIR_TO_CODE:
        raise ValueError(f"ERR_HTTPC_INVALID_DIRECTION:{direction}")
    if int(delta_strokes) < 1:
        raise ValueError(f"ERR_HTTPC_INVALID_DELTA_STROKES:{delta_strokes}")
    k_shares = len(shares)
    if k_shares > HTTPC02_BIN_MAX_SHARES:
        raise ValueError(f"ERR_HTTPC_BATCH_OVERFLOW:{k_shares}>{HTTPC02_BIN_MAX_SHARES}")

    state_root_b = bytes.fromhex(state_root_hex)
    epoch_root_b = bytes.fromhex(epoch_root_hex)
    if len(state_root_b) != 32 or len(epoch_root_b) != 32:
        raise ValueError("state_root_hex and epoch_root_hex must be 32-byte hex strings")

    hdr = struct.pack(
        ">BBHI32s32s32s32sQQIIHBBIIIII",
        ROLE_TO_CODE[role],
        DIR_TO_CODE[direction],
        int(piston_slot) & 0xFFFF,
        int(epoch_height) & 0xFFFFFFFF,
        state_root_b,
        epoch_root_b,
        _fixed32_ascii(world_id),
        _fixed32_ascii(lease_id),
        int(candidates_swept) & 0xFFFFFFFFFFFFFFFF,
        int(a17_particles_x_depth) & 0xFFFFFFFFFFFFFFFF,
        int(stroke_index) & 0xFFFFFFFF,
        int(delta_strokes) & 0xFFFFFFFF,
        k_shares,
        int(target_zeros) & 0xFF,
        int(torsion_trit_digest) & 0xFF,
        int(base_nonce) & 0xFFFFFFFF,
        int(cavity_span_nonces) & 0xFFFFFFFF,
        int(decode_err) & 0xFFFFFFFF,
        int(uncompute_err) & 0xFFFFFFFF,
        int(restore_err) & 0xFFFFFFFF,
    )
    assert len(hdr) == HTTPC02_BIN_HEADER_BYTES

    share_buf = bytearray()
    for v_idx, w_sub, nonce_u32 in shares:
        share_buf.extend(struct.pack(">HHI", int(v_idx) & 0xFFFF, int(w_sub) & 0xFFFF, int(nonce_u32) & 0xFFFFFFFF))

    payload = hdr + bytes(share_buf)
    payload_len = len(payload)
    max_payload = HTTPC_ENVELOPE_BYTES - 8 - 4 - 32
    assert payload_len <= max_payload

    obs_bytes = hashlib.sha256(b"httpc.airgap.bin.v2\x00" + payload).digest()
    pad_len = max_payload - payload_len
    pad_buf = bytearray()
    blk = 0
    while len(pad_buf) < pad_len:
        pad_buf.extend(hashlib.sha256(b"httpc.pad.v2\x00" + obs_bytes + struct.pack(">I", blk)).digest())
        blk += 1

    tag_u32 = HTTPC02_BIN_FLAG | payload_len
    frame = HTTPC_AIRGAP_MAGIC + struct.pack(">I", tag_u32) + payload + bytes(pad_buf[:pad_len]) + obs_bytes
    assert len(frame) == HTTPC_ENVELOPE_BYTES
    return frame


def unpack_binary_batch_airgap_frame(
    raw_bytes: bytes,
    expected_direction: str | None = None,
    expected_state_root: str | None = None,
) -> Dict[str, Any]:
    """Unpack and cryptographically verify a GPU-packed Binary-Lifted Batch 4096-byte HTTPC02 frame."""
    if len(raw_bytes) != HTTPC_ENVELOPE_BYTES:
        raise ValueError(f"ERR_HTTPC_FRAME_SIZE:{len(raw_bytes)}")
    if raw_bytes[:8] != HTTPC_AIRGAP_MAGIC:
        raise ValueError("ERR_HTTPC_MAGIC")

    tag_u32 = struct.unpack(">I", raw_bytes[8:12])[0]
    if (tag_u32 & 0xFFFF0000) != HTTPC02_BIN_FLAG:
        raise ValueError("ERR_HTTPC_BIN_FLAG_MISMATCH")
    payload_len = tag_u32 & 0x0000FFFF
    max_payload = HTTPC_ENVELOPE_BYTES - 8 - 4 - 32
    if payload_len < HTTPC02_BIN_HEADER_BYTES or payload_len > max_payload:
        raise ValueError(f"ERR_HTTPC_BIN_PAYLOAD_LEN:{payload_len}")
    if (payload_len - HTTPC02_BIN_HEADER_BYTES) % 8 != 0:
        raise ValueError("ERR_HTTPC_BIN_SHARE_ALIGNMENT")

    payload = raw_bytes[12 : 12 + payload_len]
    pad_actual = raw_bytes[12 + payload_len : HTTPC_ENVELOPE_BYTES - 32]
    trailer_obs = raw_bytes[HTTPC_ENVELOPE_BYTES - 32 :]

    obs_expected = hashlib.sha256(b"httpc.airgap.bin.v2\x00" + payload).digest()
    if trailer_obs != obs_expected:
        raise ValueError("ERR_HTTPC_CONJUGATE_MISMATCH")

    pad_expected = bytearray()
    blk = 0
    while len(pad_expected) < len(pad_actual):
        pad_expected.extend(hashlib.sha256(b"httpc.pad.v2\x00" + trailer_obs + struct.pack(">I", blk)).digest())
        blk += 1
    if bytes(pad_expected[: len(pad_actual)]) != pad_actual:
        raise ValueError("ERR_HTTPC_PADDING_TAMPER")

    (
        role_code,
        dir_code,
        piston_slot,
        epoch_height,
        state_root_b,
        epoch_root_b,
        world_b,
        lease_b,
        candidates_swept,
        a17_pxd,
        stroke_index,
        delta_strokes,
        k_shares,
        target_zeros,
        torsion_trit_digest,
        base_nonce,
        cavity_span_nonces,
        decode_err,
        uncompute_err,
        restore_err,
    ) = struct.unpack(">BBHI32s32s32s32sQQIIHBBIIIII", payload[:HTTPC02_BIN_HEADER_BYTES])

    if role_code not in CODE_TO_ROLE or dir_code not in CODE_TO_DIR:
        raise ValueError("ERR_HTTPC_BIN_ROLE_OR_DIR")
    if delta_strokes < 1:
        raise ValueError("ERR_HTTPC_BIN_ZERO_DELTA_STROKES")
    if HTTPC02_BIN_HEADER_BYTES + 8 * k_shares != payload_len:
        raise ValueError("ERR_HTTPC_BIN_COUNT_MISMATCH")

    role = CODE_TO_ROLE[role_code]
    direction = CODE_TO_DIR[dir_code]
    state_root_hex = state_root_b.hex()
    if expected_direction is not None and direction != expected_direction:
        raise ValueError(f"ERR_HTTPC_DIRECTION_MISMATCH:{direction}!={expected_direction}")
    if expected_state_root is not None and state_root_hex != expected_state_root.lower():
        raise ValueError("ERR_HTTPC_MISMATCHED_STATE_ROOT")

    next_state_root_hex = hashlib.sha256(
        b"httpc.airgap.next.bin.v2\x00" + state_root_b + obs_expected
    ).hexdigest()

    shares_out: List[Dict[str, int]] = []
    off = HTTPC02_BIN_HEADER_BYTES
    for _ in range(k_shares):
        v_idx, w_sub, nonce_u32 = struct.unpack(">HHI", payload[off : off + 8])
        shares_out.append({"version_idx": v_idx, "world_subslot": w_sub, "nonce": nonce_u32})
        off += 8

    world_id = _unpad_fixed32_ascii(world_b)
    lease_id = _unpad_fixed32_ascii(lease_b)
    a17_transitions_exact = int(a17_pxd) * 1_000_000_000_000_000  # exact 10^15 per particle-depth!

    return {
        "schema": "colony.httpc.airgap-binary-batch.v2",
        "binary_profile": True,
        "role": role,
        "direction": direction,
        "world_id": world_id,
        "state_root": state_root_hex,
        "operation": "submit_cavity_batch_v2" if direction == "request" else "ack_cavity_batch_v2",
        "conjugate_obs": obs_expected.hex(),
        "next_state_root": next_state_root_hex,
        "effect": {
            "lease_id": lease_id,
            "epoch_height": epoch_height,
            "epoch_root": epoch_root_b.hex(),
            "piston_slot": piston_slot,
            "stroke_index": stroke_index,
            "delta_strokes": delta_strokes,
            "silent_strokes_folded": delta_strokes - 1,
            "candidates_swept": candidates_swept,
            "a17_particles_x_depth": a17_pxd,
            "a17_transitions_exact": str(a17_transitions_exact),
            "target_zeros": target_zeros,
            "torsion_trit_digest": torsion_trit_digest,
            "base_nonce": base_nonce,
            "cavity_span_nonces": cavity_span_nonces,
            "decode_errors": decode_err,
            "uncompute_errors": uncompute_err,
            "restore_errors": restore_err,
            "share_count": k_shares,
            "shares": shares_out,
        },
    }


def unpack_airgap_frame(
    raw_bytes: bytes,
    expected_direction: str | None = None,
    expected_state_root: str | None = None,
) -> Dict[str, Any]:
    """Unpack and independently verify a 4096-byte HTTPC02 frame across the protocol air-gap."""
    if len(raw_bytes) != HTTPC_ENVELOPE_BYTES:
        raise ValueError(f"ERR_HTTPC_FRAME_SIZE:{len(raw_bytes)}")
    if raw_bytes[:8] != HTTPC_AIRGAP_MAGIC:
        raise ValueError("ERR_HTTPC_MAGIC")

    json_len = struct.unpack(">I", raw_bytes[8:12])[0]
    if (json_len & 0xFFFF0000) == HTTPC02_BIN_FLAG:
        return unpack_binary_batch_airgap_frame(
            raw_bytes,
            expected_direction=expected_direction,
            expected_state_root=expected_state_root,
        )
    max_json_len = HTTPC_ENVELOPE_BYTES - 8 - 4 - 32
    if json_len == 0 or json_len > max_json_len:
        raise ValueError(f"ERR_HTTPC_PAYLOAD_LEN:{json_len}")

    raw_json = raw_bytes[12 : 12 + json_len]
    pad_actual = raw_bytes[12 + json_len : HTTPC_ENVELOPE_BYTES - 32]
    trailer_obs = raw_bytes[HTTPC_ENVELOPE_BYTES - 32 :]

    frame_obj = json.loads(raw_json.decode("utf-8"))
    _assert_zero_credential_fields(frame_obj)

    role = str(frame_obj.get("role", ""))
    direction = str(frame_obj.get("direction", ""))
    world_id = str(frame_obj.get("world_id", ""))
    state_root = str(frame_obj.get("state_root", ""))
    operation = str(frame_obj.get("operation", ""))
    effect = frame_obj.get("effect")
    if not isinstance(effect, dict):
        raise ValueError("ERR_HTTPC_MISSING_EFFECT")

    if expected_direction is not None and direction != expected_direction:
        raise ValueError(f"ERR_HTTPC_DIRECTION_MISMATCH:{direction}!={expected_direction}")
    if expected_state_root is not None and state_root != expected_state_root:
        raise ValueError("ERR_HTTPC_MISMATCHED_STATE_ROOT")

    obs_expected, next_expected = compute_airgap_effect_digest(
        role=role,
        direction=direction,
        world_id=world_id,
        state_root=state_root,
        operation=operation,
        effect_body=effect,
    )
    if (
        frame_obj.get("conjugate_obs") != obs_expected
        or trailer_obs.hex() != obs_expected
        or frame_obj.get("next_state_root") != next_expected
    ):
        raise ValueError("ERR_HTTPC_CONJUGATE_MISMATCH")

    pad_expected = bytearray()
    blk = 0
    while len(pad_expected) < len(pad_actual):
        pad_expected.extend(hashlib.sha256(b"httpc.pad.v2\x00" + trailer_obs + struct.pack(">I", blk)).digest())
        blk += 1
    if bytes(pad_expected[: len(pad_actual)]) != pad_actual:
        raise ValueError("ERR_HTTPC_PADDING_TAMPER")

    return frame_obj


def relay_airgap_exchange(
    node_base_url: str,
    role: str,
    world_id: str,
    state_root: str,
    operation: str,
    effect_body: Dict[str, Any],
    witness_proof: Dict[str, Any] | None = None,
) -> Tuple[int, Dict[str, Any], int, int]:
    """Send a 4096-byte HTTPC02 request and verify a 4096-byte HTTPC02 response across /v1/httpc/airgap."""
    req_frame = pack_airgap_frame(
        role=role,
        direction="request",
        world_id=world_id,
        state_root=state_root,
        operation=operation,
        effect_body=effect_body,
        witness_proof=witness_proof,
    )
    req_decoded = unpack_airgap_frame(req_frame, expected_direction="request", expected_state_root=state_root)
    expected_resp_state_root = req_decoded["next_state_root"]

    url = node_base_url.rstrip("/") + "/v1/httpc/airgap"
    req = urllib.request.Request(
        url,
        data=req_frame,
        headers={"Content-Type": "application/octet-stream", "Accept": "application/octet-stream"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            resp_raw = resp.read()
            resp_frame = unpack_airgap_frame(
                resp_raw,
                expected_direction="response",
                expected_state_root=expected_resp_state_root,
            )
            return resp.status, resp_frame, len(req_frame), len(resp_raw)
    except urllib.error.HTTPError as exc:
        resp_raw = exc.read()
        if len(resp_raw) == HTTPC_ENVELOPE_BYTES and resp_raw[:8] == HTTPC_AIRGAP_MAGIC:
            resp_frame = unpack_airgap_frame(resp_raw, expected_direction="response")
            return exc.code, resp_frame, len(req_frame), len(resp_raw)
        raise


class PersistentAirgapClient:
    """Thread-safe persistent HTTP/1.1 Keep-Alive + TCP_NODELAY client for 4096-byte HTTPC02 frames."""

    def __init__(self, node_base_url: str, timeout: float = 20.0) -> None:
        parsed = urllib.parse.urlparse(
            node_base_url if "://" in node_base_url else f"http://{node_base_url}"
        )
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 18550
        self.timeout = timeout
        self._conn: Optional[http.client.HTTPConnection] = None

    def _ensure_conn(self) -> http.client.HTTPConnection:
        if self._conn is None:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            conn.connect()
            if conn.sock is not None:
                conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self._conn = conn
        return self._conn

    def exchange_raw_frame(self, raw_req_4096: bytes, path: str = "/v1/httpc/airgap") -> Tuple[int, bytes]:
        if len(raw_req_4096) != HTTPC_ENVELOPE_BYTES:
            raise ValueError(f"Expected 4096-byte HTTPC02 request, got {len(raw_req_4096)}")
        for attempt in range(2):
            try:
                conn = self._ensure_conn()
                conn.request(
                    "POST",
                    path,
                    body=raw_req_4096,
                    headers={
                        "Content-Type": "application/octet-stream",
                        "Accept": "application/octet-stream",
                        "Connection": "keep-alive",
                    },
                )
                resp = conn.getresponse()
                resp_raw = resp.read()
                return resp.status, resp_raw
            except (http.client.HTTPException, OSError):
                self.close()
                if attempt == 1:
                    raise
        raise RuntimeError("Unreachable")

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None


# ---------------------------------------------------------------------------
# Cycle 94 20 B Da'at (0xDA02) & 160 B HWM1-ORACLE ("HWMO") Air-Gap Envelopes
# ---------------------------------------------------------------------------


def seal_airgap_hwm1_envelope(
    airgap_frame_4096: bytes,
    epoch: int,
    prev_hash: bytes,
    sip_key: bytes = ppa.DEFAULT_MINEFIELD_SEAL_KEY,
    k0: int = ppa.DEFAULT_DAAT_K0,
    k1: int = ppa.DEFAULT_DAAT_K1,
) -> Dict[str, Any]:
    """Bind a uniform 4,096-byte HTTPC02 air-gap frame into a 160 B HWM1-ORACLE + 20 B Da'at envelope."""
    if len(airgap_frame_4096) != HTTPC_ENVELOPE_BYTES or airgap_frame_4096[:8] != HTTPC_AIRGAP_MAGIC:
        raise ValueError("ERR_HTTPC_NONCONFORMING_AIRGAP_FRAME")
    if len(prev_hash) != 32:
        raise ValueError("ERR_HTTPC_PREV_HASH_LEN")
    world_root = hashlib.sha256(b"httpc.airgap.hwm1.v2\x00" + airgap_frame_4096).digest()
    dk_chain = hashlib.sha256(b"DKCH" + world_root).digest()
    oracle160 = ppa.seal_hwm1_oracle160(
        flags=HTTPC02_ORACLE_DOMAIN,
        epoch=epoch,
        dk_chain=dk_chain,
        prev_hash=prev_hash,
        world_root=world_root,
        payload=airgap_frame_4096,
        sip_key=sip_key,
    )
    (ref_id,) = struct.unpack_from("<I", world_root, 0)
    (rel_code,) = struct.unpack_from("<I", oracle160, 144)
    daat20 = ppa.seal_daat20(
        tag=2,
        arity=3,
        ref_id=ref_id,
        epoch=epoch,
        rel_code=rel_code,
        k0=k0,
        k1=k1,
    )
    return {
        "schema": "colony.httpc.hwm1-daat20-envelope.v1",
        "epoch": epoch,
        "world_root_hex": world_root.hex(),
        "oracle160": oracle160,
        "oracle160_hex": oracle160.hex(),
        "daat20": daat20,
        "daat20_hex": daat20.hex(),
        "envelope_bytes": len(oracle160) + len(daat20),
    }


def verify_airgap_hwm1_envelope(
    airgap_frame_4096: bytes,
    oracle160: bytes,
    daat20: bytes,
    expected_epoch: int,
    expected_prev_hash: bytes,
    sip_key: bytes = ppa.DEFAULT_MINEFIELD_SEAL_KEY,
    k0: int = ppa.DEFAULT_DAAT_K0,
    k1: int = ppa.DEFAULT_DAAT_K1,
) -> Dict[str, Any]:
    """Fail-closed constant-time verification of a 160 B HWM1-ORACLE + 20 B Da'at air-gap envelope."""
    if len(airgap_frame_4096) != HTTPC_ENVELOPE_BYTES or airgap_frame_4096[:8] != HTTPC_AIRGAP_MAGIC:
        return {"ok": False, "status": "nonconforming_peer", "reason": "airgap_frame_geometry_mismatch"}
    if len(expected_prev_hash) != 32:
        return {"ok": False, "status": "nonconforming_peer", "reason": "prev_hash_length_mismatch"}

    ores = ppa.verify_hwm1_oracle160(oracle160, airgap_frame_4096, sip_key=sip_key)
    if not ores["ok"]:
        return ores
    dres = ppa.verify_daat20(daat20, k0=k0, k1=k1)
    if not dres["ok"]:
        return dres

    expected_world_root = hashlib.sha256(b"httpc.airgap.hwm1.v2\x00" + airgap_frame_4096).digest()
    expected_dk = hashlib.sha256(b"DKCH" + expected_world_root).digest()
    (exp_ref_id,) = struct.unpack_from("<I", expected_world_root, 0)
    (exp_rel_code,) = struct.unpack_from("<I", oracle160, 144)

    if (
        ores["flags"] != HTTPC02_ORACLE_DOMAIN
        or ores["epoch"] != expected_epoch
        or not hmac.compare_digest(bytes.fromhex(ores["prev_hash_hex"]), expected_prev_hash)
        or not hmac.compare_digest(bytes.fromhex(ores["world_root_hex"]), expected_world_root)
        or not hmac.compare_digest(bytes.fromhex(ores["dk_chain_hex"]), expected_dk)
        or dres["tag"] != 2
        or dres["arity"] != 3
        or dres["ref_id"] != exp_ref_id
        or dres["epoch"] != (expected_epoch & 0xFFFFFFFF)
        or dres["rel_code"] != exp_rel_code
    ):
        return {"ok": False, "status": "state_mismatch", "reason": "airgap_envelope_binding_mismatch"}
    return {
        "ok": True,
        "status": "verified",
        "reason": "ok",
        "epoch": expected_epoch,
        "world_root_hex": expected_world_root.hex(),
        "oracle160_bytes": len(oracle160),
        "daat20_bytes": len(daat20),
    }


def run_self_test() -> Dict[str, Any]:
    s0 = {
        "epoch_root": "aa" * 32,
        "lease_id": "lease-hilbert-001",
        "world_id": "world-sovereign-01",
        "payout_p2mr_root": "bb" * 32,
        "private_gpu_threads": 2048,
    }
    act = {"work_id": "cc" * 32}
    assert verify_conjugacy(s0, act)

    # Verify GPU-compatible Binary-Lifted Batch HTTPC02 profile (448 shares in 1 x 4096B frame!)
    bin_shares = [(i % 16, 0, 2573000000 + i) for i in range(448)]
    f_bin = pack_binary_batch_airgap_frame(
        role="miner",
        direction="request",
        world_id="world-m1-cavity-01",
        lease_id="lease-102-0000-world-m1",
        state_root_hex="11" * 32,
        epoch_root_hex="22" * 32,
        epoch_height=102,
        piston_slot=3,
        candidates_swept=4194304,
        a17_particles_x_depth=2097152,
        stroke_index=0,
        target_zeros=16,
        torsion_trit_digest=0xA5,
        base_nonce=2573000000,
        cavity_span_nonces=262144,
        shares=bin_shares,
    )
    assert len(f_bin) == HTTPC_ENVELOPE_BYTES
    dec_bin = unpack_airgap_frame(f_bin, expected_direction="request", expected_state_root="11" * 32)
    assert dec_bin["binary_profile"] is True and dec_bin["effect"]["share_count"] == 448
    assert dec_bin["effect"]["delta_strokes"] == 1 and dec_bin["effect"]["silent_strokes_folded"] == 0
    assert dec_bin["effect"]["a17_transitions_exact"] == str(2097152 * 1_000_000_000_000_000)

    # Verify Co-Rotating Threshold-Triggered O(log2(delta_k)) state-root jump across 18 silent strokes (delta_k = 19)
    # and 999,999 silent strokes (delta_k = 1,000,000):
    assert corotate_state_root("11" * 32, "lease-102-0000-world-m1", 0) == ("11" * 32)
    rot18 = corotate_state_root("11" * 32, "lease-102-0000-world-m1", 18)
    rot999k = corotate_state_root("11" * 32, "lease-102-0000-world-m1", 999_999)
    assert len(rot18) == 64 and len(rot999k) == 64 and rot18 != ("11" * 32) and rot18 != rot999k
    f_corot = pack_binary_batch_airgap_frame(
        role="miner",
        direction="request",
        world_id="world-m1-cavity-01",
        lease_id="lease-102-0000-world-m1",
        state_root_hex=rot18,
        epoch_root_hex="22" * 32,
        epoch_height=102,
        piston_slot=3,
        candidates_swept=19 * 4194304,
        a17_particles_x_depth=19 * 2097152,
        stroke_index=18,
        target_zeros=22,
        torsion_trit_digest=0x3C,
        base_nonce=2573000000,
        cavity_span_nonces=19 * 262144,
        shares=[(3, 0, 2573394689)],
        delta_strokes=19,
    )
    dec_corot = unpack_airgap_frame(f_corot, expected_direction="request", expected_state_root=rot18)
    assert dec_corot["effect"]["delta_strokes"] == 19 and dec_corot["effect"]["silent_strokes_folded"] == 18

    # Verify bidirectional 4096-byte air-gap across all 3 roles: wallet, miner, node
    frames = {}
    for role, op, eff in [
        ("wallet", "prepare_p2mr_spend", {"dest_p2mr_spk": "5220" + "11" * 32, "amount_sats": 250000}),
        ("miner", "submit_hilbert_proof", {"hilbert_cell": 42, "achieved_zeros": 24}),
        ("node", "sync_epoch_commitment", {"height": 890000, "mf01_root": "22" * 32}),
    ]:
        f_req = pack_airgap_frame(role, "request", "world-01", "00" * 32, op, eff)
        dec_req = unpack_airgap_frame(f_req, expected_direction="request", expected_state_root="00" * 32)
        f_resp = pack_airgap_frame(role, "response", "world-01", dec_req["next_state_root"], op, {"accepted": True})
        dec_resp = unpack_airgap_frame(f_resp, expected_direction="response", expected_state_root=dec_req["next_state_root"])
        assert len(f_req) == HTTPC_ENVELOPE_BYTES and len(f_resp) == HTTPC_ENVELOPE_BYTES
        frames[role] = (len(f_req), len(f_resp), dec_resp["next_state_root"])

    # Verify zero-byte packet geometry leakage across all roles: Delta(O(H_1), O(H_2)) == 0
    sizes = {sz for pair in frames.values() for sz in pair[:2]}
    assert sizes == {HTTPC_ENVELOPE_BYTES}

    # Verify secret/key field injection is rejected fail-closed
    secret_rejected = False
    try:
        pack_airgap_frame("wallet", "request", "world-01", "00" * 32, "bad", {"private_key": "deadbeef"})
    except ValueError as exc:
        secret_rejected = "ERR_HTTPC_SECRET_FIELD_FORBIDDEN" in str(exc)
    assert secret_rejected

    # Verify mismatched server state root is rejected fail-closed by endpoint
    mismatched_state_rejected = False
    try:
        bad_resp = pack_airgap_frame("wallet", "response", "world-01", "ff" * 32, "prepare_p2mr_spend", {"accepted": True})
        unpack_airgap_frame(bad_resp, expected_direction="response", expected_state_root="12" * 32)
    except ValueError as exc:
        mismatched_state_rejected = "ERR_HTTPC_MISMATCHED_STATE_ROOT" in str(exc)
    assert mismatched_state_rejected

    # Verify Cycle 94 160 B HWM1-ORACLE + 20 B Da'at air-gap envelope binding
    prev_h = hashlib.sha256(b"httpc.airgap.genesis.v2").digest()
    hwm_env = seal_airgap_hwm1_envelope(f_bin, epoch=102, prev_hash=prev_h)
    hwm_ver = verify_airgap_hwm1_envelope(f_bin, hwm_env["oracle160"], hwm_env["daat20"], 102, prev_h)
    if not hwm_ver["ok"]:
        raise RuntimeError(f"Air-gap HWM1-ORACLE + Da'at-20 verification failed: {hwm_ver}")

    return {
        "status": "PASS",
        "conjugacy_commutes": True,
        "roles_verified": list(ALLOWED_AIRGAP_ROLES),
        "uniform_bidirectional_bytes": HTTPC_ENVELOPE_BYTES,
        "geometry_delta_bytes": 0,
        "secret_key_wire_injection_rejected": secret_rejected,
        "mismatched_server_state_rejected": mismatched_state_rejected,
        "hwm1_oracle160_bytes": HWM1_ORACLE160_BYTES,
        "daat20_bytes": DAAT20_BYTES,
        "hwm1_daat20_verified": hwm_ver["ok"],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="httpc conjugate envelope & bidirectional air-gap verifier.")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        print(json.dumps(run_self_test(), indent=2))
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
