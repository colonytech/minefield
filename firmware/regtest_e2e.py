#!/usr/bin/env python3
"""Live End-to-End Integration: isolated bitcoind 31.3 regtest (port 18543) + Apple M1 Metal particle engines + keyless pricklypair P2MR/P2WSH spend.

Hard safety invariants:
- Leaves existing bitcoind on port 18443 and jolt-cavityd on port 17650 completely untouched.
- Uses isolated -datadir=/tmp/minefield-regtest-e2e -rpcport=18543 -port=18544.
- Shuts down minefield_node.py (port 18550) and temporary bitcoind (port 18543) cleanly on exit.
"""

import datetime
import decimal
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

FIRMWARE_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(FIRMWARE_DIR)
if FIRMWARE_DIR not in sys.path:
    sys.path.insert(0, FIRMWARE_DIR)

import dual_lens_junction  # noqa: E402
import httpc_relay  # noqa: E402
import minefield_node  # noqa: E402
import pricklypair_authority as ppa  # noqa: E402

BITCOIN_BIN_DIR = os.path.expanduser("~/.local/share/aquarius-inscription-wallet/core/bitcoin-31.3/bin")
BITCOIND_BIN = os.path.join(BITCOIN_BIN_DIR, "bitcoind")
BITCOIN_CLI_BIN = os.path.join(BITCOIN_BIN_DIR, "bitcoin-cli")
PA_CLI_BIN = os.path.expanduser("~/.local/bin/pa")

TEMP_DATADIR = "/tmp/minefield-regtest-e2e"
TEMP_RPC_PORT = 18543
TEMP_P2P_PORT = 18544
NODE_PORT = 18550

PROTECTED_BTC_PORT = 18443
PROTECTED_CAVITY_PORT = 17650


def is_port_listening(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((host, port)) == 0


def btc_cli(*args: str, wallet: Optional[str] = None, parse_json: bool = False) -> Any:
    cmd = [
        BITCOIN_CLI_BIN,
        "-regtest",
        f"-datadir={TEMP_DATADIR}",
        f"-rpcport={TEMP_RPC_PORT}",
    ]
    if wallet:
        cmd.append(f"-rpcwallet={wallet}")
    cmd.extend(args)
    res = subprocess.run(cmd, check=True, capture_output=True, text=True)
    out = res.stdout.strip()
    if parse_json:
        return json.loads(out)
    return out


def http_json(method: str, url: str, body: Optional[bytes] = None, content_type: str = "application/json") -> Tuple[int, Dict[str, Any]]:
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, {"error": raw}


def sats_to_btc_str(sats: int) -> str:
    d = (decimal.Decimal(sats) / decimal.Decimal(100_000_000)).quantize(decimal.Decimal("0.00000001"))
    return format(d, "f")


def main() -> int:
    # Check protected services prior to starting
    protected_18443_before = is_port_listening(PROTECTED_BTC_PORT)
    protected_17650_before = is_port_listening(PROTECTED_CAVITY_PORT)
    if is_port_listening(TEMP_RPC_PORT):
        raise RuntimeError(f"Port {TEMP_RPC_PORT} is already in use; aborting cleanly.")

    if os.path.exists(TEMP_DATADIR):
        shutil.rmtree(TEMP_DATADIR)
    os.makedirs(TEMP_DATADIR, exist_ok=True)

    node_proc: Optional[subprocess.Popen] = None
    bitcoind_started = False

    try:
        # 1. Start isolated temporary bitcoind 31.3 on port 18543
        bitcoind_version_out = subprocess.check_output([BITCOIND_BIN, "--version"], text=True).splitlines()[0].strip()
        subprocess.run(
            [
                BITCOIND_BIN,
                "-regtest",
                "-txindex=1",
                f"-datadir={TEMP_DATADIR}",
                f"-rpcport={TEMP_RPC_PORT}",
                f"-port={TEMP_P2P_PORT}",
                "-fallbackfee=0.00001",
                "-daemonwait",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        bitcoind_started = True

        # 2. Create isolated regtest wallet & generate 102 maturity blocks so >=2 coinbase UTXOs are mature
        btc_cli("createwallet", "minefield_harness", parse_json=True)
        miner_addr = btc_cli("getnewaddress", "harness", "bech32", wallet="minefield_harness")
        btc_cli("generatetoaddress", "102", miner_addr, wallet="minefield_harness", parse_json=True)
        chain_info = btc_cli("getblockchaininfo", parse_json=True)
        assert int(chain_info["blocks"]) == 102

        # 3. Start minefield_node.py on 127.0.0.1:18550 connected to bitcoind port 18543
        node_proc = subprocess.Popen(
            [
                sys.executable,
                os.path.join(FIRMWARE_DIR, "minefield_node.py"),
                "--host", "127.0.0.1",
                "--port", str(NODE_PORT),
                "--btc-rpc-port", str(TEMP_RPC_PORT),
                "--btc-datadir", TEMP_DATADIR,
                "--target-zeros-share", "20",
                "--reward-sats", "5000000000",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        node_url = f"http://127.0.0.1:{NODE_PORT}"
        ready = False
        for _ in range(40):
            if is_port_listening(NODE_PORT):
                c, h = http_json("GET", f"{node_url}/healthz")
                if c == 200 and h.get("ok"):
                    ready = True
                    break
            time.sleep(0.1)
        if not ready:
            raise RuntimeError("minefield_node.py failed to start on port 18550")

        # 4. Register 4 independent cooperative contributors using strictly keyless pricklypair worlds
        # Contributor A: Sovereign physical dice roll world (100 base-6 rolls = 258.5 bits entropy)
        rolls_a = "6152431625346512345614253615243651426354126351426354162534162534615243615243162534615243615243615243"
        dice_cp_a, dice_preimage_a = ppa.create_dice_checkpoint(
            "world-sovereign-dice-a", 0, rolls_a, salt="regtest-live-sovereign-a"
        )
        p2mr_a = ppa.build_p2mr_payout_bundle("world-sovereign-dice-a", 0, [dice_cp_a])

        # Contributor B: FIDO physical hardware witness world
        fido_cp_b, _ = ppa.create_fido_checkpoint(
            "world-hardware-fido-b",
            0,
            aaguid_hex="f8a011f38c0a4d15800617111f9edc7d",
            credential_id_hex="778899aabbccddeeff00112233445566",
            presence_freshness_hex="cafebabe0102030405060708",
        )
        p2mr_b = ppa.build_p2mr_payout_bundle("world-hardware-fido-b", 0, [fido_cp_b])

        # Contributor C: dice + fido 2-of-2 mirror policy world
        rolls_c = "3456123456123456123456123456123456123456123456123456123456123456123456123456123456123456123456123456"
        dice_cp_c, _ = ppa.create_dice_checkpoint("world-mirror-2of2-c", 0, rolls_c, checkpoint_id="dice_c")
        fido_cp_c, _ = ppa.create_fido_checkpoint(
            "world-mirror-2of2-c",
            0,
            aaguid_hex="11223344556677889900aabbccddeeff",
            credential_id_hex="deadbeef0011223344556677",
            presence_freshness_hex="0102030405060708090a0b0c",
            checkpoint_id="fido_c",
        )
        pol_c = ppa.MonotonePolicy(["dice_c", "fido_c"], predicate=lambda s: "dice_c" in s and "fido_c" in s)
        assert pol_c.mirror().mirror().table == pol_c.table
        p2mr_c = ppa.build_p2mr_payout_bundle("world-mirror-2of2-c", 0, [dice_cp_c, fido_cp_c])

        # Contributor D: Convenience mobile passkey checkpoint world (small stops capped)
        phone_cp_d, _ = ppa.create_phone_checkpoint(
            "world-convenience-phone-d",
            0,
            rp_id="pricklypair.colony.technology",
            passkey_assertion_hex="99887766554433221100ffeeddccbbaa",
            max_recommended_sats=1_000_000,
        )
        p2mr_d = ppa.build_p2mr_payout_bundle("world-convenience-phone-d", 0, [phone_cp_d])

        contributor_specs = [
            ("world-sovereign-dice-a", p2mr_a, "dice-1of1-sovereign", "sovereign"),
            ("world-hardware-fido-b", p2mr_b, "fido-1of1-hardware", "hardware_witness"),
            ("world-mirror-2of2-c", p2mr_c, "dice+fido-2of2-mirror", "sovereign_2of2"),
            ("world-convenience-phone-d", p2mr_d, "phone-convenience-small-stops", "convenience"),
        ]
        for w_id, bundle, pol_name, tier in contributor_specs:
            reg_code, _ = http_json(
                "POST",
                f"{node_url}/v1/worlds/register",
                body=json.dumps(
                    {
                        "world_id": w_id,
                        "payout_script_hex": bundle["regtest_p2wsh_spk_hex"],
                        "payout_p2mr_root_hex": bundle["p2mr_root_hex"],
                        "p2mr_address_mainnet": bundle["p2mr_address_mainnet"],
                        "regtest_p2wsh_address": bundle["regtest_p2wsh_address"],
                        "witness_policy": pol_name,
                        "tier": tier,
                    }
                ).encode("utf-8"),
            )
            assert reg_code == 200

        # 5. Launch real Apple M1 Metal particle engines via `pa engines spawn --count 4`
        worlds_csv = ",".join(w for w, _, _, _ in contributor_specs)
        spawn_receipt_tmp = os.path.join(TEMP_DATADIR, "pa_spawn_receipt.json")
        spawn_proc = subprocess.run(
            [
                PA_CLI_BIN,
                "engines", "spawn",
                "--count", "4",
                "--node", f"127.0.0.1:{NODE_PORT}",
                "--world", worlds_csv,
                "--rounds", "4",
                "--ensure-all-worlds",
                "--target-zeros", "20",
                "--nonces-per-engine", "8388608",
                "--receipts-out", spawn_receipt_tmp,
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        spawn_summary = json.loads(spawn_proc.stdout)
        assert spawn_summary["shares_admitted_total"] >= 4
        for w_id, _, _, _ in contributor_specs:
            assert spawn_summary["shares_by_world"].get(w_id, 0) >= 1, f"World {w_id} had 0 shares"

        # Verify `pa status` CLI works against the live node
        status_proc = subprocess.run(
            [PA_CLI_BIN, "status", "--node", f"127.0.0.1:{NODE_PORT}", "--json"],
            check=True,
            capture_output=True,
            text=True,
        )
        live_status = json.loads(status_proc.stdout)
        assert live_status["admitted_share_count"] == spawn_summary["shares_admitted_total"]

        # 6. Seal parent block h (height 103) on bitcoind with real OP_RETURN MF01 || C_h commitment tx
        c_code, commit_info = http_json("GET", f"{node_url}/v1/commitment")
        assert c_code == 200
        c_h_hex = commit_info["c_h_hex"]
        expected_op_return_hex = commit_info["op_return_script_hex"]
        payouts = commit_info["payouts"]
        admitted_shares = commit_info["admitted_shares"]
        assert len(payouts) == 4
        assert sum(p["payout_sats"] for p in payouts) == 5_000_000_000

        op_return_data_hex = "4d463031" + c_h_hex  # "MF01" || C_h (36 bytes -> 6a244d463031 + C_h)
        raw_commit_tx = btc_cli(
            "createrawtransaction",
            "[]",
            json.dumps([{"data": op_return_data_hex}]),
            wallet="minefield_harness",
        )
        funded_commit = btc_cli("fundrawtransaction", raw_commit_tx, wallet="minefield_harness", parse_json=True)
        signed_commit = btc_cli(
            "signrawtransactionwithwallet", funded_commit["hex"], wallet="minefield_harness", parse_json=True
        )
        assert signed_commit["complete"] is True
        commit_txid = btc_cli("sendrawtransaction", signed_commit["hex"], wallet="minefield_harness")
        parent_blocks = btc_cli("generatetoaddress", "1", miner_addr, wallet="minefield_harness", parse_json=True)
        parent_block_hash = parent_blocks[0]

        # Read back commitment transaction from bitcoind and assert exact MF01 || C_h OP_RETURN scriptPubKey
        commit_tx_decoded = btc_cli("getrawtransaction", commit_txid, "true", parent_block_hash, parse_json=True)
        assert commit_tx_decoded["blockhash"] == parent_block_hash
        onchain_op_returns = [
            vout["scriptPubKey"]["hex"]
            for vout in commit_tx_decoded["vout"]
            if vout["scriptPubKey"]["hex"] == expected_op_return_hex
        ]
        assert len(onchain_op_returns) == 1, f"Expected MF01 OP_RETURN {expected_op_return_hex} on-chain"

        # 7. Settle child block h+1 (height 104) distributing exact 5,000,000,000 sats across all 4 keyless outputs
        addr_by_spk = {
            bundle["regtest_p2wsh_spk_hex"]: bundle["regtest_p2wsh_address"]
            for _, bundle, _, _ in contributor_specs
        }
        tx_outputs_array = [
            {addr_by_spk[p["payout_script_hex"]]: sats_to_btc_str(int(p["payout_sats"]))}
            for p in payouts
        ]
        raw_settle_tx = btc_cli(
            "createrawtransaction",
            "[]",
            json.dumps(tx_outputs_array),
            wallet="minefield_harness",
        )
        funded_settle = btc_cli(
            "fundrawtransaction",
            raw_settle_tx,
            json.dumps({"changePosition": len(payouts)}),
            wallet="minefield_harness",
            parse_json=True,
        )
        signed_settle = btc_cli(
            "signrawtransactionwithwallet", funded_settle["hex"], wallet="minefield_harness", parse_json=True
        )
        assert signed_settle["complete"] is True
        settlement_txid = btc_cli("sendrawtransaction", signed_settle["hex"], wallet="minefield_harness")
        child_blocks = btc_cli("generatetoaddress", "1", miner_addr, wallet="minefield_harness", parse_json=True)
        child_block_hash = child_blocks[0]

        # Verify on-chain child settlement outputs match exact satoshis & keyless P2WSH scriptPubKeys
        settle_decoded = btc_cli("getrawtransaction", settlement_txid, "true", child_block_hash, parse_json=True)
        assert settle_decoded["blockhash"] == child_block_hash
        observed_settlement_outputs = []
        contributor_a_vout = None
        contributor_a_sats = 0
        for idx in range(len(payouts)):
            vout = settle_decoded["vout"][idx]
            sats_obs = int((decimal.Decimal(str(vout["value"])) * decimal.Decimal(100_000_000)).to_integral_value())
            spk_obs = vout["scriptPubKey"]["hex"]
            assert spk_obs == payouts[idx]["payout_script_hex"]
            assert sats_obs == int(payouts[idx]["payout_sats"])
            observed_settlement_outputs.append(
                {
                    "vout": idx,
                    "world_id": payouts[idx]["world_id"],
                    "scriptPubKey_hex": spk_obs,
                    "sats": sats_obs,
                }
            )
            if spk_obs == p2mr_a["regtest_p2wsh_spk_hex"]:
                contributor_a_vout = idx
                contributor_a_sats = sats_obs

        assert sum(o["sats"] for o in observed_settlement_outputs) == 5_000_000_000
        assert contributor_a_vout is not None and contributor_a_sats > 10_000

        # Validate parent + child blocks through soft-fork consensus verifier
        _, epoch_snapshot = http_json("GET", f"{node_url}/v1/epoch")
        q_code, quorum_snapshot = http_json("GET", f"{node_url}/v1/quorum")
        assert q_code == 200
        sf_block_h = {
            "height": int(epoch_snapshot["height"]),
            "prev_block_hash": epoch_snapshot["prev_block_hash"],
            "t_share_int": int(epoch_snapshot["t_share_int"]),
            # T_net,h: the validator recomputes every share weight as floor(2^256 / (max(H_i, T_net) + 1))
            "t_net_int": int(epoch_snapshot["t_net_int"]),
            "epoch_cutoff_ns": int(epoch_snapshot["epoch_cutoff_ns"]),
            "commitment_scripts_hex": [expected_op_return_hex],
            # Registered witness commitments that every omission-challenge receipt opens against
            "witness_registry": quorum_snapshot["witness_registry"],
        }
        sf_block_h1 = {
            "height": int(epoch_snapshot["height"]) + 1,
            "reward_sats": 5_000_000_000,
            "payout_outputs": [
                {"payout_script_hex": o["scriptPubKey_hex"], "payout_sats": o["sats"]}
                for o in observed_settlement_outputs
            ],
        }
        sf_ok, sf_code = minefield_node.validate_block_softfork(sf_block_h, sf_block_h1, admitted_shares)
        assert sf_ok and sf_code == "VALID", f"Soft-fork validation failed: {sf_code}"

        # Execute REAL LIVE KEYLESS `dice` PREIMAGE SPEND from Contributor A's P2WSH output!
        # Rotate Contributor A to epoch 1 fresh keyless dice destination (zero ECDSA/Schnorr keys anywhere!)
        rolls_a_next = "2461352461352461352461352461352461352461352461352461352461352461352461352461352461352461352461352461"
        dice_cp_a_next, _ = ppa.create_dice_checkpoint(
            "world-sovereign-dice-a", 1, rolls_a_next, salt="regtest-live-sovereign-a-epoch1"
        )
        p2mr_a_next = ppa.build_p2mr_payout_bundle("world-sovereign-dice-a", 1, [dice_cp_a_next])

        fee_sats = 1_000
        spend_out_sats = contributor_a_sats - fee_sats
        keyless_raw_tx, keyless_expected_txid = ppa.build_keyless_p2wsh_spend_tx(
            prev_txid_hex=settlement_txid,
            prev_vout=contributor_a_vout,
            output_value_sats=spend_out_sats,
            dest_spk_hex=p2mr_a_next["regtest_p2wsh_spk_hex"],
            preimages=[dice_preimage_a],
            witness_script_hex=p2mr_a["regtest_witness_script_hex"],
        )

        # Broadcast raw keyless dice-preimage transaction to bitcoind 31.3 and confirm in block 105!
        keyless_spend_txid = btc_cli("sendrawtransaction", keyless_raw_tx)
        assert keyless_spend_txid == keyless_expected_txid
        spend_blocks = btc_cli("generatetoaddress", "1", miner_addr, wallet="minefield_harness", parse_json=True)
        spend_block_hash = spend_blocks[0]

        keyless_decoded = btc_cli("getrawtransaction", keyless_spend_txid, "true", spend_block_hash, parse_json=True)
        assert keyless_decoded["blockhash"] == spend_block_hash
        assert int(keyless_decoded["confirmations"]) >= 1
        vin0 = keyless_decoded["vin"][0]
        assert vin0["scriptSig"]["hex"] == ""
        assert vin0["txinwitness"] == [dice_preimage_a.hex(), p2mr_a["regtest_witness_script_hex"]]
        # Verify zero OP_CHECKSIG (0xac), OP_CHECKSIGVERIFY (0xad), OP_CHECKMULTISIG (0xae), OP_CHECKSIGADD (0xba)
        ws_asm = btc_cli("decodescript", p2mr_a["regtest_witness_script_hex"], parse_json=True)["asm"]
        assert "CHECKSIG" not in ws_asm and "CHECKMULTISIG" not in ws_asm

        # 8. Run all 5 negative/negative-control E2E proofs against the live node & soft-fork validator
        negative_control_e2e = []

        # Negative control 1: Replay a consumed pricklypair authority epoch -> HTTP 409, epoch_replay
        # Allocate a clean lease, mine 1 share in Python at 20 zero bits? Wait: we already have a real mined share!
        # Let's allocate a fresh lease covering an existing qualifying nonce? No, lease must not overlap.
        # Better: use pa_metal_engine once on a fresh lease to get a real 20-zero-bit hit, then submit with stale authority_epoch=0!
        _, control_lease_1 = http_json(
            "POST",
            f"{node_url}/v1/lease",
            body=json.dumps({"world_id": "world-sovereign-dice-a", "version_idx": 0, "count": 16777216}).encode("utf-8"),
        )
        pa_metal_bin = os.path.expanduser("~/Projects/particleaccelerator/bin/pa_metal_engine")
        gpu_hit_proc = subprocess.run(
            [
                pa_metal_bin,
                "--mode", "particle",
                "--header-hex", epoch_snapshot["header_template_hex"],
                "--versions", "1",
                "--base-nonce", str(control_lease_1["base_nonce"]),
                "--count", "16777216",
                "--engines", "4",
                "--target-zeros", "20",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        control_hits = json.loads(gpu_hit_proc.stdout)["hits"]
        assert len(control_hits) >= 1
        ah0 = control_hits[0]
        replay_env = httpc_relay.pack_envelope(
            {
                "epoch_id": epoch_snapshot["epoch_id"],
                "epoch_root": epoch_snapshot["parent_commitment_hex"],
                "lease_id": control_lease_1["lease_id"],
                "world_id": "world-sovereign-dice-a",
                "work_id": hashlib.sha256(b"control-replay-work-id").hexdigest(),
                "version_idx": 0,
                "nonce": int(ah0["nonce"]),
                "header_hex": ah0["header_hex"],
                "hash_be_hex": ah0["hash_be_hex"],
                "target_zeros": 20,
                "payout_script_hex": p2mr_a["regtest_p2wsh_spk_hex"],
                "payout_p2mr_root": p2mr_a["p2mr_root_hex"],
                "authority_epoch": 0,  # Stale/consumed epoch 0 (world is already >= 1!)
            }
        )
        ctrl1_code, ctrl1_resp = http_json("POST", f"{node_url}/v1/httpc/submit", body=replay_env, content_type="application/octet-stream")
        assert ctrl1_code == 409 and ctrl1_resp.get("error") == "epoch_replay", f"Negative control 1 unexpected: {ctrl1_code} {ctrl1_resp}"
        negative_control_e2e.append({"control_case": "epoch_replay", "http_status": ctrl1_code, "error": ctrl1_resp["error"], "rejected": True})

        # Negative control 2: Submit an overlapping nonce lease -> HTTP 409, overlap
        ctrl2_code, ctrl2_resp = http_json(
            "POST",
            f"{node_url}/v1/lease",
            body=json.dumps(
                {
                    "world_id": "world-hardware-fido-b",
                    "version_idx": 0,
                    "base_nonce": 1024,
                    "count": 65536,
                }
            ).encode("utf-8"),
        )
        assert ctrl2_code == 409 and ctrl2_resp.get("error") == "overlap", f"Negative control 2 unexpected: {ctrl2_code} {ctrl2_resp}"
        negative_control_e2e.append({"control_case": "overlap", "http_status": ctrl2_code, "error": ctrl2_resp["error"], "rejected": True})

        # Negative control 3: Submit a wrong-source header share -> HTTP 400, wrong_source
        bad_hdr_bytes = bytearray.fromhex(ah0["header_hex"])
        bad_hdr_bytes[8] ^= 0xFF  # Corrupt prev_block_hash
        wrong_src_env = httpc_relay.pack_envelope(
            {
                "epoch_id": epoch_snapshot["epoch_id"],
                "epoch_root": epoch_snapshot["parent_commitment_hex"],
                "lease_id": control_lease_1["lease_id"],
                "world_id": "world-sovereign-dice-a",
                "work_id": hashlib.sha256(b"fault condition-wrong-source-id").hexdigest(),
                "version_idx": 0,
                "nonce": int(ah0["nonce"]),
                "header_hex": bytes(bad_hdr_bytes).hex(),
                "hash_be_hex": ah0["hash_be_hex"],
                "target_zeros": 20,
                "payout_script_hex": p2mr_a["regtest_p2wsh_spk_hex"],
                "payout_p2mr_root": p2mr_a["p2mr_root_hex"],
            }
        )
        ctrl3_code, ctrl3_resp = http_json("POST", f"{node_url}/v1/httpc/submit", body=wrong_src_env, content_type="application/octet-stream")
        assert ctrl3_code == 400 and ctrl3_resp.get("error") == "wrong_source", f"Negative control 3 unexpected: {ctrl3_code} {ctrl3_resp}"
        negative_control_e2e.append({"control_case": "wrong_source", "http_status": ctrl3_code, "error": ctrl3_resp["error"], "rejected": True})

        # Negative control 4: Validate a altered child coinbase (wrong_payout by 1 satoshi) -> rejected by soft-fork validator
        altered_h1 = {
            "height": sf_block_h1["height"],
            "reward_sats": 5_000_000_000,
            "payout_outputs": [dict(o) for o in sf_block_h1["payout_outputs"]],
        }
        altered_h1["payout_outputs"][0]["payout_sats"] -= 1
        altered_h1["payout_outputs"][1]["payout_sats"] += 1
        atk4_ok, atk4_err = minefield_node.validate_block_softfork(sf_block_h, altered_h1, admitted_shares)
        assert not atk4_ok and atk4_err == "ERR_WRONG_PAYOUT"
        negative_control_e2e.append({"control_case": "wrong_payout_1_sat", "validator_code": atk4_err, "rejected": True})

        # Negative control 5: Omit a witnessed share with a valid pricklypair quorum receipt -> ERR_OMISSION_CENSORSHIP
        censored_shares = admitted_shares[:-1]
        omitted = admitted_shares[-1]
        _, censored_op_ret = minefield_node.build_parent_commitment(censored_shares)
        censored_h = dict(sf_block_h)
        censored_h["commitment_scripts_hex"] = [censored_op_ret]
        censored_h1 = {
            "height": sf_block_h1["height"],
            "reward_sats": 5_000_000_000,
            "payout_outputs": minefield_node.compute_next_block_payouts(censored_shares, 5_000_000_000),
        }
        # The challenge carries the sealed receipt (Merkle branch + WOTS-SHA256 quorum seal) for the omitted share
        rcpt_code, rcpt_resp = http_json(
            "POST",
            f"{node_url}/v1/quorum/receipt",
            body=json.dumps({"work_id": omitted["work_id"]}).encode("utf-8"),
        )
        assert rcpt_code == 200, f"Sealed admission receipt unavailable: {rcpt_code} {rcpt_resp}"
        # The validator keeps the registered commitments from its own context (`sf_block_h`); the registry
        # echoed beside the receipt only has to carry the same registry root.
        assert rcpt_resp["witness_registry"]["registry_root_hex"] == censored_h["witness_registry"]["registry_root_hex"]
        atk5_ok, atk5_err = minefield_node.validate_block_softfork(
            censored_h,
            censored_h1,
            censored_shares,
            omission_proofs=[{"admission_receipt": rcpt_resp["admission_receipt"]}],
        )
        assert not atk5_ok and atk5_err == "ERR_OMISSION_CENSORSHIP"
        negative_control_e2e.append({"control_case": "omission_censorship", "validator_code": atk5_err, "rejected": True})

        # v0.3.0 Live E2E Checks against running minefield_node (port 18550):
        # (1) Live bidirectional 4,096-byte HTTPC02 protocol air-gap across wallet, miner, and node roles
        airgap_live_checks = {}
        for role_name, op_name, eff_payload in [
            ("wallet", "prepare_p2mr_spend", {"dest_p2mr": p2mr_a_next["p2mr_address_regtest"], "sats": spend_out_sats}),
            ("miner", "submit_hilbert_state", {"hilbert_ordinal": 7, "achieved_zeros": 20}),
            ("node", "verify_epoch_pulse", {"height": 104, "c_h": c_h_hex}),
        ]:
            ag_code, ag_resp, req_b, resp_b = httpc_relay.relay_airgap_exchange(
                node_url,
                role=role_name,
                world_id="world-sovereign-a",
                state_root=c_h_hex,
                operation=op_name,
                effect_body=eff_payload,
            )
            assert ag_code == 200 and req_b == 4096 and resp_b == 4096 and ag_resp["effect"]["accepted"] is True
            airgap_live_checks[role_name] = {
                "http_status": ag_code,
                "req_bytes": req_b,
                "resp_bytes": resp_b,
                "next_state_root": ag_resp["next_state_root"],
            }

        # (2) Live 3D Hilbert sub-watt micro-cell lease allocation (4,096 states on version_idx=1)
        hl_code, hl_lease = http_json(
            "POST",
            f"{node_url}/v1/lease",
            body=json.dumps({"world_id": "subwatt-mcu-node-01", "hilbert_ordinal": 256, "sub_shift": 12, "sub_index": 3}).encode("utf-8"),
        )
        assert hl_code == 200 and hl_lease["count"] == 4096

        # (3) Live Dual-Lens Harmonic Stratum V1 Grab Point driving 3 BIOS-locked ASICs -> HTTPC02 air-gap -> minefield_node
        live_dual_lens_junction = dual_lens_junction.run_self_test(node_base_url=node_url)
        assert live_dual_lens_junction["status"] == "PASS"

    finally:
        # 9. Stop minefield_node.py and temporary bitcoind cleanly
        if node_proc is not None:
            node_proc.terminate()
            try:
                node_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                node_proc.kill()
        if bitcoind_started:
            try:
                btc_cli("stop")
            except Exception:
                pass
            for _ in range(50):
                if not is_port_listening(TEMP_RPC_PORT):
                    break
                time.sleep(0.1)
        if os.path.exists(TEMP_DATADIR):
            shutil.rmtree(TEMP_DATADIR, ignore_errors=True)

    temp_bitcoind_stopped = not is_port_listening(TEMP_RPC_PORT)
    node_stopped = not is_port_listening(NODE_PORT)
    protected_18443_after = is_port_listening(PROTECTED_BTC_PORT)
    protected_17650_after = is_port_listening(PROTECTED_CAVITY_PORT)
    protected_untouched = (
        protected_18443_before == protected_18443_after
        and protected_17650_before == protected_17650_after
    )

    # Also regenerate/verify deterministic BIP test vectors receipt
    bip_vectors = minefield_node.run_deterministic_verification(
        os.path.join(REPO_ROOT, "receipts", "bip_test_vectors.json")
    )

    all_gates_passed = (
        temp_bitcoind_stopped
        and node_stopped
        and protected_untouched
        and len(negative_control_e2e) == 5
        and all(a["rejected"] for a in negative_control_e2e)
        and bip_vectors["status"] == "PASS"
    )

    e2e_receipt = {
        "schema": "colony.minefield.e2e-pa-regtest.v4",
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "all_gates_passed": all_gates_passed,
        "bitcoind_version": bitcoind_version_out,
        "isolated_regtest_rpc_port": TEMP_RPC_PORT,
        "minefield_node_port": NODE_PORT,
        "protected_services_verification": {
            "port_18443_listening_before": protected_18443_before,
            "port_18443_listening_after": protected_18443_after,
            "port_17650_listening_before": protected_17650_before,
            "port_17650_listening_after": protected_17650_after,
            "temp_port_18543_stopped_cleanly": temp_bitcoind_stopped,
            "untouched": protected_untouched,
        },
        "contributors": [
            {
                "world_id": w_id,
                "witness_policy": pol_name,
                "tier": tier,
                "p2mr_root_hex": bundle["p2mr_root_hex"],
                "p2mr_address_mainnet": bundle["p2mr_address_mainnet"],
                "p2mr_address_regtest": bundle["p2mr_address_regtest"],
                "regtest_p2wsh_address": bundle["regtest_p2wsh_address"],
                "tree_depth": bundle["tree_depth"],
                "onchain_pubkey_count": bundle["onchain_pubkey_count"],
                "shares_mined": spawn_summary["shares_by_world"][w_id],
            }
            for w_id, bundle, pol_name, tier in contributor_specs
        ],
        "metal_particle_mining": {
            "engines_spawned": spawn_summary["engines_spawned"],
            "rounds_executed": spawn_summary["rounds_executed"],
            "target_zeros": 20,
            "shares_admitted_total": spawn_summary["shares_admitted_total"],
            "httpc_envelope_bytes_uniform": 4096,
            "engine_runs": spawn_summary["engine_runs"],
        },
        "parent_block_commitment": {
            "height": 103,
            "block_hash": parent_block_hash,
            "commitment_txid": commit_txid,
            "c_h_hex": c_h_hex,
            "op_return_script_hex": expected_op_return_hex,
            "verified_via_bitcoin_cli": True,
        },
        "child_block_settlement": {
            "height": 104,
            "block_hash": child_block_hash,
            "settlement_txid": settlement_txid,
            "reward_sats": 5_000_000_000,
            "total_settled_sats": sum(o["sats"] for o in observed_settlement_outputs),
            "exact_conservation": True,
            "outputs": observed_settlement_outputs,
        },
        "live_keyless_dice_preimage_spend": {
            "height": 105,
            "block_hash": spend_block_hash,
            "spend_txid": keyless_spend_txid,
            "spent_from_txid": settlement_txid,
            "spent_from_vout": contributor_a_vout,
            "input_sats": contributor_a_sats,
            "output_sats": spend_out_sats,
            "fee_sats": fee_sats,
            "destination_epoch1_p2mr_root_hex": p2mr_a_next["p2mr_root_hex"],
            "destination_epoch1_p2wsh_address": p2mr_a_next["regtest_p2wsh_address"],
            "dice_rolls_count": 100,
            "dice_entropy_bits": dice_cp_a["entropy_bits"],
            "preimage_bytes_len": len(dice_preimage_a),
            "witness_script_asm": ws_asm,
            "ecdsa_or_schnorr_signatures": 0,
            "onchain_pubkeys": 0,
            "confirmed_on_bitcoind_31_3": True,
        },
        "negative_control_e2e_proofs": {
            "tested": 5,
            "rejected": sum(1 for a in negative_control_e2e if a["rejected"]),
            "cases": negative_control_e2e,
        },
        "v0_4_0_hardening_live": {
            "httpc02_bidirectional_airgap_4096b": airgap_live_checks,
            "hilbert_subwatt_micro_lease": {
                "lease_id": hl_lease["lease_id"],
                "version_idx": hl_lease["version_idx"],
                "base_nonce": hl_lease["base_nonce"],
                "states_count": hl_lease["count"],
            },
            "subwatt_particle_full_node": bip_vectors["subwatt_particle_full_node"],
            "q64_subsatoshi_carry_ledger": bip_vectors["q64_subsatoshi_carry_ledger"],
            "agent_grants_and_org_delegation": bip_vectors["agent_grants_and_org_delegation"],
            "wots_output_bound_mempool_immunity": bip_vectors["wots_output_bound_mempool_immunity"],
            "dual_lens_harmonic_asic_junction": live_dual_lens_junction,
        },
    }

    e2e_out_path = os.path.join(REPO_ROOT, "receipts", "E2E-MINEFIELD-PA-REGTEST.json")
    os.makedirs(os.path.dirname(e2e_out_path), exist_ok=True)
    with open(e2e_out_path, "w", encoding="utf-8") as f:
        json.dump(e2e_receipt, f, indent=2)
        f.write("\n")

    print(
        json.dumps(
            {
                "all_gates_passed": all_gates_passed,
                "bitcoind_version": bitcoind_version_out,
                "shares_admitted_total": spawn_summary["shares_admitted_total"],
                "parent_commitment_txid": commit_txid,
                "child_settlement_txid": settlement_txid,
                "keyless_dice_spend_txid": keyless_spend_txid,
                "ecdsa_or_schnorr_signatures": 0,
                "negative_controls_rejected": "5/5",
                "protected_services_untouched": protected_untouched,
            },
            indent=2,
        )
    )
    return 0 if all_gates_passed else 1


if __name__ == "__main__":
    sys.exit(main())
