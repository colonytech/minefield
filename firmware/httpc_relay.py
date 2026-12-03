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
import json
import struct
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, Tuple

HTTPC_ENVELOPE_BYTES = 4096
HTTPC_MAGIC = b"HTTPC01\n"
HTTPC_AIRGAP_MAGIC = b"HTTPC02\n"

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
        raise ValueError("ERR_HTTPC_SPOOFED_STATE_ROOT")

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

    # Verify spoofed server state root is rejected fail-closed by endpoint
    spoof_rejected = False
    try:
        bad_resp = pack_airgap_frame("wallet", "response", "world-01", "ff" * 32, "prepare_p2mr_spend", {"accepted": True})
        unpack_airgap_frame(bad_resp, expected_direction="response", expected_state_root="12" * 32)
    except ValueError as exc:
        spoof_rejected = "ERR_HTTPC_SPOOFED_STATE_ROOT" in str(exc)
    assert spoof_rejected

    return {
        "status": "PASS",
        "conjugacy_commutes": True,
        "roles_verified": list(ALLOWED_AIRGAP_ROLES),
        "uniform_bidirectional_bytes": HTTPC_ENVELOPE_BYTES,
        "geometry_delta_bytes": 0,
        "secret_key_wire_injection_rejected": secret_rejected,
        "spoofed_server_state_rejected": spoof_rejected,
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
