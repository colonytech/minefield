#!/usr/bin/env python3
"""Isolated, -O-immune Wave 2 seal & envelope verifier for minefield.

Audits:
  1. IMP-9 O(changed) 224 B additive-PRF incremental state seals in minefield_node.py
     (64 B 4-carrier Pass-H header + 160 B HWM1-ORACLE, involutory undo memcmp == 0,
     exhaustive 1,792/1,792 single-bit altered-state rejection + payload tamper refusal).
  2. In-process MinefieldNodeState incremental state-seal commits & involutory rollback
     (zero sockets bound or opened; live background daemons strictly untouched).
  3. 20 B Da'at (0xDA02, exhaustive 160/160 altered-bit catch) & 160 B HWM1-ORACLE ("HWMO",
     exhaustive 1,280/1,280 altered-bit catch) envelopes in pricklypair_authority.py & httpc_relay.py.

Runs identically under `python3 -O firmware/test_wave2_seals.py` (zero bare `assert`s).
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from typing import Any, Dict

FIRMWARE_DIR = os.path.dirname(os.path.abspath(__file__))
if FIRMWARE_DIR not in sys.path:
    sys.path.insert(0, FIRMWARE_DIR)

import httpc_relay  # noqa: E402
import minefield_node as mn  # noqa: E402
import pricklypair_authority as ppa  # noqa: E402


def _check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(f"WAVE2_SEAL_CHECK_FAILED: {msg}")


def test_imp9_224b_incremental_seal() -> Dict[str, Any]:
    slab = bytes(((i * 37 + 11) & 0xFF) for i in range(4096))
    vault = mn.Imp9StateSealVault(
        slab,
        domain=mn.MINEFIELD_STATE_SEAL_DOMAIN,
        epoch=1,
        key16=mn.MINEFIELD_STATE_SEAL_KEY,
    )
    _check(vault.verify(1), "initial IMP-9 vault verify(1) failed")
    seal_e1 = vault.pack_224()
    _check(len(seal_e1) == mn.SS_SEAL_224_BYTES == 224, f"seal length {len(seal_e1)} != 224")

    ver_e1 = mn.verify_imp9_state_seal_224(
        seal_e1, slab, domain=mn.MINEFIELD_STATE_SEAL_DOMAIN, expected_epoch=1, key16=mn.MINEFIELD_STATE_SEAL_KEY
    )
    _check(ver_e1["ok"] and ver_e1["status"] == "verified", f"verify e1 failed: {ver_e1}")

    particles_e1 = vault.particles_bytes()
    patch_bytes = bytes([0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x17, 0x99, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x09])
    offset = 512
    mutated = bytearray(slab)
    mutated[offset : offset + len(patch_bytes)] = patch_bytes
    mutated_bytes = bytes(mutated)

    patch = vault.commit_range(1, 2, offset, patch_bytes)
    _check(len(patch["entries"]) <= 3, f"O(changed) touched {len(patch['entries'])} carriers (> 3)")
    _check(vault.verify(2), "post-commit verify(2) failed")

    seal_e2_inc = vault.pack_224()
    fresh_e2 = mn.Imp9StateSealVault(
        mutated_bytes,
        domain=mn.MINEFIELD_STATE_SEAL_DOMAIN,
        epoch=2,
        key16=mn.MINEFIELD_STATE_SEAL_KEY,
    )
    seal_e2_fresh = fresh_e2.pack_224()
    _check(seal_e2_inc == seal_e2_fresh, "incremental epoch-2 seal diverges from fresh epoch-2 seal")

    # Exact involutory undo (2 -> 1): bit-exact memcmp == 0
    vault.patch_toggle(patch)
    _check(vault.verify(1), "post-undo verify(1) failed")
    _check(vault.particles_bytes() == particles_e1, "undo particles_bytes mismatch")
    _check(vault.pack_224() == seal_e1, "undo seal224 mismatch")

    # Exact involutory redo (1 -> 2): bit-exact memcmp == 0
    vault.patch_toggle(patch)
    _check(vault.verify(2), "post-redo verify(2) failed")
    _check(vault.pack_224() == seal_e2_inc, "redo seal224 mismatch")

    # Exhaustive 1,792/1,792 single-bit tamper audit across all 224 bytes
    rejected_224 = 0
    for byte_i in range(mn.SS_SEAL_224_BYTES):
        for bit in range(8):
            altered = bytearray(seal_e1)
            altered[byte_i] ^= 1 << bit
            res = mn.verify_imp9_state_seal_224(
                bytes(altered),
                slab,
                domain=mn.MINEFIELD_STATE_SEAL_DOMAIN,
                expected_epoch=1,
                key16=mn.MINEFIELD_STATE_SEAL_KEY,
            )
            if (not res["ok"]) and res["status"] == "altered":
                rejected_224 += 1
    _check(rejected_224 == 1792, f"expected 1792/1792 seal224 rejections, got {rejected_224}")

    # Negative control: single-bit payload mutation
    altered_payload = bytearray(slab)
    altered_payload[1024] ^= 0x01
    p_res = mn.verify_imp9_state_seal_224(
        seal_e1,
        bytes(altered_payload),
        domain=mn.MINEFIELD_STATE_SEAL_DOMAIN,
        expected_epoch=1,
        key16=mn.MINEFIELD_STATE_SEAL_KEY,
    )
    _check((not p_res["ok"]) and p_res["status"] == "altered", f"payload tamper not rejected: {p_res}")

    return {
        "seal_bytes": len(seal_e1),
        "total_carriers": len(vault.particles),
        "touched_carriers": len(patch["entries"]),
        "o_changed_matches_fresh": True,
        "undo_memcmp_zero": True,
        "redo_memcmp_zero": True,
        "seal224_tamper_rejected": rejected_224,
        "seal224_tamper_total": 1792,
        "payload_tamper_rejected": True,
        "seal_e1_hex": seal_e1.hex(),
        "seal_e2_hex": seal_e2_inc.hex(),
    }


def test_inprocess_minefield_node_state_seals() -> Dict[str, Any]:
    # Pure in-process state machine: btc_rpc=None, mainnet_splice=False -> zero sockets touched!
    node = mn.MinefieldNodeState(btc_rpc=None, target_zeros_share=16, mainnet_splice=False)
    v0 = node.state_seal_verify()
    _check(v0["ok"] and v0["status"] == "verified", f"node initial seal failed: {v0}")
    seal0 = node.state_seal_224_bytes()
    ep0 = node.state_seal_epoch
    _check(len(seal0) == 224 and ep0 == 0, f"unexpected initial seal state: len={len(seal0)} ep={ep0}")

    rolls = "123456" * 17
    cp, _ = ppa.create_dice_checkpoint("world-wave2-isolated", 0, rolls)
    bundle = ppa.build_p2mr_payout_bundle("world-wave2-isolated", 0, [cp])
    node.register_world(
        {
            "world_id": "world-wave2-isolated",
            "payout_script_hex": bundle["regtest_p2wsh_spk_hex"],
            "payout_p2mr_root_hex": bundle["p2mr_root_hex"],
        }
    )
    v1 = node.state_seal_verify()
    _check(v1["ok"] and node.state_seal_epoch == 1, f"node register_world seal failed: {v1}")
    _check(node.last_state_seal_patch is not None, "missing O(changed) patch after register_world")
    touched_reg = len(node.last_state_seal_patch["entries"])
    _check(touched_reg <= 3, f"register_world touched too many carriers: {touched_reg}")

    code, lease = node.issue_lease({"world_id": "world-wave2-isolated", "version_idx": 0, "count": 65536})
    _check(code == 200 and "lease_id" in lease, f"issue_lease failed: {code} {lease}")
    v2 = node.state_seal_verify()
    _check(v2["ok"] and node.state_seal_epoch == 2, f"node issue_lease seal failed: {v2}")
    seal2 = node.state_seal_224_bytes()
    patch_1_to_2 = node.last_state_seal_patch
    _check(patch_1_to_2 is not None, "missing patch after issue_lease")

    # Verify involutory undo/redo on the live MinefieldNodeState vault
    vault_ref = node.state_seal_vault
    _check(vault_ref is not None, "state_seal_vault missing")
    vault_ref.patch_toggle(patch_1_to_2)
    _check(vault_ref.verify(1), "node vault undo to epoch 1 failed")
    vault_ref.patch_toggle(patch_1_to_2)
    _check(vault_ref.verify(2) and vault_ref.pack_224() == seal2, "node vault redo failed")

    return {
        "initial_epoch": ep0,
        "final_epoch": node.state_seal_epoch,
        "register_world_touched_carriers": touched_reg,
        "node_vault_undo_redo_exact": True,
        "zero_sockets_touched": True,
    }


def test_pricklypair_authority_envelopes() -> Dict[str, Any]:
    quorum = ppa.WitnessQuorum(threshold=3, total_witnesses=5)
    reg = quorum.witness_registry()
    rcpt = quorum.sealed_receipt(quorum.issue_admission_receipt(102, "work-wave2-auth-01", "world-wave2-auth", 65536))
    env = ppa.seal_quorum_daat20_envelope(rcpt, reg["registry_root_hex"])
    ver = ppa.verify_quorum_daat20_envelope(env, rcpt, reg["registry_root_hex"])
    _check(ver["ok"] and ver["status"] == "verified", f"quorum envelope verify failed: {ver}")

    daat20 = bytes.fromhex(env["daat20_hex"])
    oracle160 = bytes.fromhex(env["oracle160_hex"])
    _check(len(daat20) == 20 and len(oracle160) == 160, "invalid quorum envelope byte sizes")

    # Exhaustive 160/160 single-bit tamper rejection on 20 B Da'at
    daat_rejected = 0
    for byte_i in range(20):
        for bit in range(8):
            bad = bytearray(daat20)
            bad[byte_i] ^= 1 << bit
            r = ppa.verify_daat20(bytes(bad))
            if (not r["ok"]) and r["status"] == "altered":
                daat_rejected += 1
    _check(daat_rejected == 160, f"pricklypair Da'at-20 tamper catch {daat_rejected}/160")

    # Exhaustive 1,280/1,280 single-bit tamper rejection on 160 B HWM1-ORACLE
    rcpt_payload = json.dumps(rcpt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    oracle_rejected = 0
    for byte_i in range(160):
        for bit in range(8):
            bad = bytearray(oracle160)
            bad[byte_i] ^= 1 << bit
            r = ppa.verify_hwm1_oracle160(bytes(bad), rcpt_payload)
            if (not r["ok"]) and r["status"] == "altered":
                oracle_rejected += 1
    _check(oracle_rejected == 1280, f"pricklypair HWM1-ORACLE160 tamper catch {oracle_rejected}/1280")

    # Negative control: mutated receipt weight refused fail-closed
    bad_rcpt = json.loads(json.dumps(rcpt))
    bad_rcpt["work_weight"] = "999999999"
    bad_ver = ppa.verify_quorum_daat20_envelope(env, bad_rcpt, reg["registry_root_hex"])
    _check(not bad_ver["ok"], f"mutated receipt not rejected: {bad_ver}")

    ppa_self = ppa.run_self_test()
    _check(ppa_self.get("status") == "PASS", f"pricklypair_authority self-test failed: {ppa_self}")

    return {
        "daat20_tamper_rejected": daat_rejected,
        "daat20_tamper_total": 160,
        "oracle160_tamper_rejected": oracle_rejected,
        "oracle160_tamper_total": 1280,
        "mutated_receipt_rejected": True,
        "pricklypair_self_test_pass": True,
    }


def test_httpc_relay_envelopes() -> Dict[str, Any]:
    f_json = httpc_relay.pack_airgap_frame(
        "node", "request", "world-wave2-relay", "11" * 32, "sync_epoch_commitment", {"height": 102, "mf01_root": "22" * 32}
    )
    f_bin = httpc_relay.pack_binary_batch_airgap_frame(
        role="miner",
        direction="request",
        world_id="world-wave2-relay",
        lease_id="lease-102-0000-wave2",
        state_root_hex="11" * 32,
        epoch_root_hex="22" * 32,
        epoch_height=102,
        piston_slot=1,
        candidates_swept=4194304,
        a17_particles_x_depth=2097152,
        stroke_index=0,
        target_zeros=16,
        torsion_trit_digest=0x5A,
        base_nonce=2573000000,
        cavity_span_nonces=262144,
        shares=[(0, 0, 2573394689)],
    )
    prev_h = hashlib.sha256(b"minefield.httpc.prev.wave2").digest()

    for label, frame in (("json_httpc02", f_json), ("binary_httpc02", f_bin)):
        env = httpc_relay.seal_airgap_hwm1_envelope(frame, epoch=102, prev_hash=prev_h)
        ver = httpc_relay.verify_airgap_hwm1_envelope(frame, env["oracle160"], env["daat20"], 102, prev_h)
        _check(ver["ok"] and ver["status"] == "verified", f"{label} envelope verify failed: {ver}")

    env_bin = httpc_relay.seal_airgap_hwm1_envelope(f_bin, epoch=102, prev_hash=prev_h)
    oracle160 = env_bin["oracle160"]
    daat20 = env_bin["daat20"]

    daat_rejected = 0
    for byte_i in range(20):
        for bit in range(8):
            bad = bytearray(daat20)
            bad[byte_i] ^= 1 << bit
            r = httpc_relay.verify_airgap_hwm1_envelope(f_bin, oracle160, bytes(bad), 102, prev_h)
            if (not r["ok"]) and r["status"] == "altered":
                daat_rejected += 1
    _check(daat_rejected == 160, f"httpc_relay Da'at-20 tamper catch {daat_rejected}/160")

    oracle_rejected = 0
    for byte_i in range(160):
        for bit in range(8):
            bad = bytearray(oracle160)
            bad[byte_i] ^= 1 << bit
            r = httpc_relay.verify_airgap_hwm1_envelope(f_bin, bytes(bad), daat20, 102, prev_h)
            if (not r["ok"]) and r["status"] == "altered":
                oracle_rejected += 1
    _check(oracle_rejected == 1280, f"httpc_relay HWM1-ORACLE160 tamper catch {oracle_rejected}/1280")

    # Negative controls: 1-bit flip inside 4,096 B HTTPC02 payload + state_mismatch epoch/prev_hash
    bad_frame = bytearray(f_bin)
    bad_frame[64] ^= 0x01
    r_frame = httpc_relay.verify_airgap_hwm1_envelope(bytes(bad_frame), oracle160, daat20, 102, prev_h)
    _check((not r_frame["ok"]) and r_frame["status"] == "altered", f"4096 B frame tamper not caught: {r_frame}")

    r_epoch = httpc_relay.verify_airgap_hwm1_envelope(f_bin, oracle160, daat20, 103, prev_h)
    _check((not r_epoch["ok"]) and r_epoch["status"] == "state_mismatch", f"epoch mismatch not caught: {r_epoch}")

    wrong_prev = hashlib.sha256(b"minefield.httpc.prev.wrong").digest()
    r_prev = httpc_relay.verify_airgap_hwm1_envelope(f_bin, oracle160, daat20, 102, wrong_prev)
    _check((not r_prev["ok"]) and r_prev["status"] == "state_mismatch", f"prev_hash mismatch not caught: {r_prev}")

    relay_self = httpc_relay.run_self_test()
    _check(relay_self.get("status") == "PASS", f"httpc_relay self-test failed: {relay_self}")

    return {
        "json_and_binary_httpc02_verified": True,
        "daat20_tamper_rejected": daat_rejected,
        "daat20_tamper_total": 160,
        "oracle160_tamper_rejected": oracle_rejected,
        "oracle160_tamper_total": 1280,
        "frame4096_tamper_rejected": True,
        "epoch_and_prev_state_mismatch_rejected": True,
        "httpc_relay_self_test_pass": True,
    }


def main() -> int:
    summary = {
        "schema": "colony.minefield.wave2-seals-audit.v1",
        "status": "PASS",
        "o_immune": True,
        "zero_live_daemons_touched": True,
        "imp9_seal224": test_imp9_224b_incremental_seal(),
        "minefield_node_state": test_inprocess_minefield_node_state_seals(),
        "pricklypair_authority": test_pricklypair_authority_envelopes(),
        "httpc_relay": test_httpc_relay_envelopes(),
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
