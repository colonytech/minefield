#!/usr/bin/env python3
"""httpc conjugate state-transfer envelope and padded admission relay for minefield.

Implements conjugate state transfer:
  F(s, a) = (o, t)
  G(pi(s), a) = (o, pi(t))
with fixed-size 4096-byte admission envelopes so network observers observe uniform
packet geometry across all share classes: Delta(O(H_1), O(H_2)) <= epsilon (= 0 bytes).
"""

import hashlib
import json
import struct
import urllib.error
import urllib.request
from typing import Any, Dict, Tuple

HTTPC_ENVELOPE_BYTES = 4096
HTTPC_MAGIC = b"HTTPC01\n"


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
    """Pack a share submission into a uniform 4096-byte conjugate httpc envelope."""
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
    """Unpack and cryptographically verify a 4096-byte conjugate httpc envelope."""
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

    # Verify deterministic padding integrity
    pad_expected = bytearray()
    blk = 0
    while len(pad_expected) < len(pad_actual):
        pad_expected.extend(hashlib.sha256(b"httpc.pad.v1\x00" + trailer_digest + struct.pack(">I", blk)).digest())
        blk += 1
    if bytes(pad_expected[: len(pad_actual)]) != pad_actual:
        raise ValueError("Non-canonical padding detected in httpc envelope")

    return payload


def relay_submit(node_base_url: str, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any], int]:
    """Pack and submit a fixed-size 4096-byte httpc envelope to POST /v1/httpc/submit."""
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
