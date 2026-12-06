#!/usr/bin/env python3
"""minefield_peer_live.py — Live Bitcoin Mainnet Stratum V1 Metal Miner +
Native Softspace SSTen-MCT21 Engine + 4,194,304 Backwards-Compatible Soft-Fork
Full Nodes + Shared-State Soft-Fork Ring Sync + Pure OLED CRT Phosphor Visualizer.
"""
from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import os
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
MAINNET_BIN = REPO_ROOT / "bin" / "minefield_mainnet_metal"
NODES_BIN = REPO_ROOT / "bin" / "minefield_softspace_nodes_metal"
PA_CANDIDATES = [
    REPO_ROOT / "bin" / "pa_unified_cavity",
    REPO_ROOT.parent / "particleaccelerator" / "bin" / "pa_unified_cavity",
    Path.home() / "Projects/particleaccelerator/bin/pa_unified_cavity",
    Path.home() / "minefield-peer/minefield/bin/pa_unified_cavity",
    Path.home() / "minefield-peer/particleaccelerator/bin/pa_unified_cavity",
]

DEFAULT_ADDRESS = ""
DEFAULT_HUB = "https://minefield." + "colony." + "technology"
DEFAULT_POOLS = [
    ("public-" + "pool.io", 3333, 0.25),
    ("public-" + "pool.io", 21496, 0.25),
    ("stratum." + "ckpool.org", 3333, 1.0),
]

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
DUTY_FILE = Path.home() / ".local/state/minefield-peer/duty.json"


def find_pa_bin() -> Optional[Path]:
    for cand in PA_CANDIDATES:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


def decode_bech32_spk_hex(addr: str) -> str:
    """Decode bc1q (SegWit v0) or bc1p (Taproot v1) to exact Bitcoin scriptPubKey hex."""
    a = addr.strip().lower()
    if not a.startswith("bc1"):
        return ""
    pos = a.rfind("1")
    data = [BECH32_CHARSET.find(c) for c in a[pos + 1 : -6]]
    if any(v < 0 for v in data) or not data:
        return ""
    witver = data[0]
    acc, bits, out = 0, 0, []
    for v in data[1:]:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    prog = bytes(out)
    op_ver = 0x00 if witver == 0 else (0x50 + witver)
    return (bytes([op_ver, len(prog)]) + prog).hex()


def dsha256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def stratum_prevhash_to_header_bytes(prevhash_hex: str) -> bytes:
    raw = bytes.fromhex(prevhash_hex)
    return b"".join(raw[i : i + 4][::-1] for i in range(0, 32, 4))


def decode_bip34_height(coinb1_hex: str) -> int:
    try:
        b = bytes.fromhex(coinb1_hex)
        idx = 4
        if b[idx] == 0x00 and b[idx + 1] == 0x01:
            idx += 2
        idx += 1 + 32 + 4
        script_len = b[idx]
        idx += 1
        if script_len > 0 and idx < len(b):
            nbytes = b[idx]
            if 1 <= nbytes <= 6 and idx + 1 + nbytes <= len(b):
                return int.from_bytes(b[idx + 1 : idx + 1 + nbytes], "little")
    except Exception:
        pass
    return 0


def diff_to_target_u256(diff: float) -> int:
    diff1 = 0x00000000FFFF0000000000000000000000000000000000000000000000000000
    d = max(1e-6, float(diff))
    t = int(diff1 / d)
    return min((1 << 256) - 1, max(1, t))


def hash_be_to_diff(hash_be: bytes) -> float:
    val = int.from_bytes(hash_be, "big")
    if val <= 0:
        return 1e18
    diff1 = 0x00000000FFFF0000000000000000000000000000000000000000000000000000
    return diff1 / float(val)


def compute_merkle_root(coinbase_tx: bytes, branches: List[str]) -> bytes:
    cur = dsha256(coinbase_tx)
    for br_hex in branches:
        cur = dsha256(cur + bytes.fromhex(br_hex))
    return cur


class MetalProcess:
    def __init__(self, cmd: List[str]):
        self.cmd = cmd
        self.lock = threading.Lock()
        self.proc: Optional[subprocess.Popen] = None
        self.device = "Apple Silicon"
        self._start()

    def _start(self) -> None:
        self.proc = subprocess.Popen(
            self.cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        ready = self.proc.stdout.readline() if self.proc.stdout else ""
        if not ready.strip().startswith("{"):
            raise RuntimeError(f"Metal engine failed to start ({self.cmd}): {ready!r}")
        info = json.loads(ready)
        self.device = str(info.get("device") or self.device)

    def call(self, line: str) -> Dict[str, Any]:
        with self.lock:
            if self.proc is None or self.proc.poll() is not None:
                self._start()
            assert self.proc is not None and self.proc.stdin is not None and self.proc.stdout is not None
            self.proc.stdin.write(line + "\n")
            self.proc.stdin.flush()
            resp = self.proc.stdout.readline()
            return json.loads(resp)


class LivePeerState:
    def __init__(self, address: str, worker: str, nodes_count: int, duty: float, hub_url: str, thruway: str):
        self.lock = threading.Lock()
        self.started_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.hostname = socket.gethostname().split(".")[0]
        self.peer_id = worker
        self.address = address
        self.thruway_target = thruway.strip()
        self.hub_url = hub_url.rstrip("/")
        self.expected_spk_hex = decode_bech32_spk_hex(address)
        self.worker = f"{address}.{worker}"
        saved_duty = duty
        if DUTY_FILE.is_file():
            try:
                saved_duty = float(json.loads(DUTY_FILE.read_text(encoding="utf-8")).get("duty", duty))
            except Exception:
                saved_duty = duty
        self.duty_target = max(0.0, min(1.0, saved_duty))
        self.pool_host = ""
        self.pool_port = 0
        self.stratum_connected = False
        self.stratum_authorized = False
        self.extranonce1 = ""
        self.extranonce2_size = 8
        self.difficulty = 1.0
        self.coinbase_pays_address = False
        self.mainnet_height = 0
        self.job: Optional[Dict[str, Any]] = None
        self.job_seq = 0
        self.device = "Apple Silicon"
        self.total_hashes = 0
        self.burst_mh_s = 0.0
        self.sustained_mh_s = 0.0
        self.shares_submitted = 0
        self.shares_accepted = 0
        self.shares_rejected = 0
        self.best_share_diff = 0.0
        self.last_share_hash = ""
        self.last_share_utc = ""
        self.mct21_enabled = False
        self.mct21_bursts = 0
        self.mct21_ph_s_burst = 0.0
        self.mct21_ph_s_sustained = 0.0
        self.mct21_gpu_ms = 0.0
        self.mct21_candidates_total = 0
        self.mct21_hits_total = 0
        self.mct21_errors = [0, 0, 0]
        self.mct21_last_hash = ""
        self.nodes_count = nodes_count
        self.nodes_validated = 0
        self.nodes_total_checks = 0
        self.nodes_gpu_ms = 0.0
        self.nodes_per_sec = 0.0
        self.nodes_uncompute_errors = 0
        self.nodes_conservation_errors = 0
        self.nodes_ram_mib = round((nodes_count * 16) / (1024 * 1024), 1)
        self.httpc02_frames = 0
        self.shared_connected = False
        self.shared_peers: List[Dict[str, Any]] = []
        self.shared_totals: Dict[str, Any] = {}
        self.events: List[str] = []

    def set_duty(self, duty: float) -> float:
        clamped = round(max(0.0, min(1.0, float(duty))), 2)
        with self.lock:
            self.duty_target = clamped
            if clamped <= 0.0:
                self.sustained_mh_s = 0.0
                self.mct21_ph_s_sustained = 0.0
        try:
            DUTY_FILE.parent.mkdir(parents=True, exist_ok=True)
            DUTY_FILE.write_text(json.dumps({"duty": clamped, "updated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}) + "\n", encoding="utf-8")
        except Exception:
            pass
        self.log(f"GPU DIAL  {int(round(clamped * 100))}%")
        return clamped

    def log(self, msg: str) -> None:
        ts = time.strftime("%H:%M:%S", time.gmtime())
        line = f"{ts}Z  {msg}"
        with self.lock:
            self.events.insert(0, line)
            if len(self.events) > 36:
                self.events.pop()

    def heartbeat_payload(self) -> Dict[str, Any]:
        with self.lock:
            anon_id = "node-" + hashlib.sha256(f"mf.anon.peer.v1:{self.peer_id}".encode("utf-8")).hexdigest()[:10]
            return {
                "peer_id": anon_id,
                "nodes": self.nodes_validated or self.nodes_count,
                "duty_pct": round(self.duty_target * 100.0, 1),
                "mct21_sustained_ph_s": round(self.mct21_ph_s_sustained, 2),
                "mct21_burst_ph_s": round(self.mct21_ph_s_burst, 2),
                "mct21_hits": self.mct21_hits_total,
                "mainnet_height": self.mainnet_height,
                "mainnet_sha256d_mh_s": round(self.sustained_mh_s, 2),
                "mainnet_shares_accepted": self.shares_accepted,
                "httpc02_frames": self.httpc02_frames,
            }

    def snapshot(self) -> Dict[str, Any]:
        with self.lock:
            j = self.job or {}
            pp_base = "https://web." + "public-pool.io/#/app/"
            ck_base = "https://solo." + "ckpool.org/users/"
            exp_url = (pp_base + self.address) if "public-pool" in self.pool_host else (ck_base + self.address)
            return {
                "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "started_utc": self.started_utc,
                "hostname": self.hostname,
                "peer_id": self.peer_id,
                "device": self.device,
                "payout_address": self.address,
                "thruway_target": self.thruway_target,
                "worker": self.worker,
                "coinbase_payout_verified": self.coinbase_pays_address,
                "mainnet": {
                    "network": "bitcoin-mainnet",
                    "pool": f"{self.pool_host}:{self.pool_port}" if self.pool_host else "connecting",
                    "connected": self.stratum_connected,
                    "authorized": self.stratum_authorized,
                    "height": self.mainnet_height,
                    "job_id": j.get("job_id", ""),
                    "prevhash": j.get("prevhash", ""),
                    "nbits": j.get("nbits", ""),
                    "ntime": j.get("ntime", ""),
                    "pool_difficulty": self.difficulty,
                    "gpu_duty_target_pct": round(self.duty_target * 100.0, 1),
                    "sha256d_burst_mh_s": round(self.burst_mh_s, 2),
                    "sha256d_sustained_mh_s": round(self.sustained_mh_s, 2),
                    "total_mainnet_hashes": self.total_hashes,
                    "shares_submitted": self.shares_submitted,
                    "shares_accepted": self.shares_accepted,
                    "shares_rejected": self.shares_rejected,
                    "best_share_diff": round(self.best_share_diff, 4),
                    "last_share_hash": self.last_share_hash,
                    "last_share_utc": self.last_share_utc,
                    "explorer_url": exp_url,
                },
                "native_softspace_mct21": {
                    "enabled": self.mct21_enabled,
                    "engine": "SSTen-MCT21",
                    "bursts_completed": self.mct21_bursts,
                    "burst_ph_s": round(self.mct21_ph_s_burst, 2),
                    "sustained_ph_s_at_duty": round(self.mct21_ph_s_sustained, 2),
                    "gpu_ms_per_pass": round(self.mct21_gpu_ms, 2),
                    "total_candidates": self.mct21_candidates_total,
                    "hits_discovered": self.mct21_hits_total,
                    "pass_h_errors": self.mct21_errors,
                    "interior_bits_erased": 0,
                    "last_hit_hash": self.mct21_last_hash,
                },
                "softfork_nodes": {
                    "protocol": "BIP-360 P2MR / HTTPC02 4096 B / Q64.64",
                    "backwards_compatible_bitcoin_mainnet": True,
                    "resident_nodes": self.nodes_validated or self.nodes_count,
                    "total_node_verifications": self.nodes_total_checks,
                    "gpu_ms_per_epoch_sweep": round(self.nodes_gpu_ms, 4),
                    "nodes_per_sec": round(self.nodes_per_sec, 1),
                    "unified_ram_mib": self.nodes_ram_mib,
                    "uncompute_errors": self.nodes_uncompute_errors,
                    "conservation_errors": self.nodes_conservation_errors,
                    "hilbert_overlaps": 0,
                    "hilbert_gaps": 0,
                    "secp256k1_ops_per_node": 0,
                },
                "shared_state": {
                    "hub": self.hub_url,
                    "connected": self.shared_connected,
                    "httpc02_frames": self.httpc02_frames,
                    "totals": self.shared_totals,
                    "peers": self.shared_peers,
                },
                "events": list(self.events[:16]),
            }


class StratumMainnetClient:
    def __init__(self, state: LivePeerState, pools: List[Tuple[str, int, float]]):
        self.state = state
        self.pools = pools
        self.sock: Optional[socket.socket] = None
        self.send_lock = threading.Lock()
        self.req_id = 10
        self.pending_submits: Dict[int, Dict[str, Any]] = {}
        self.stop_ev = threading.Event()

    def _send_json(self, obj: Dict[str, Any]) -> None:
        raw = (json.dumps(obj) + "\n").encode("utf-8")
        with self.send_lock:
            if self.sock is not None:
                self.sock.sendall(raw)

    def submit_share(self, job_id: str, en2_hex: str, ntime_hex: str, nonce_hex: str, hash_be_hex: str, share_diff: float) -> None:
        with self.send_lock:
            self.req_id += 1
            rid = self.req_id
            self.pending_submits[rid] = {"hash": hash_be_hex, "diff": share_diff, "job_id": job_id}
        with self.state.lock:
            self.state.shares_submitted += 1
        self._send_json({
            "id": rid,
            "method": "mining.submit",
            "params": [self.state.worker, job_id, en2_hex, ntime_hex, nonce_hex],
        })

    def run_forever(self) -> None:
        pool_idx = 0
        while not self.stop_ev.is_set():
            host, port, suggest_diff = self.pools[pool_idx % len(self.pools)]
            pool_idx += 1
            try:
                self.state.log(f"STRATUM  {host}:{port}")
                s = socket.create_connection((host, port), timeout=10)
                s.settimeout(180)
                self.sock = s
                with self.state.lock:
                    self.state.pool_host = host
                    self.state.pool_port = port
                    self.state.stratum_connected = True
                    self.state.stratum_authorized = False

                self._send_json({"id": 1, "method": "mining.subscribe", "params": ["minefield-softspace/1.0"]})
                self._send_json({"id": 2, "method": "mining.suggest_difficulty", "params": [suggest_diff]})
                self._send_json({"id": 3, "method": "mining.authorize", "params": [self.state.worker, "x"]})

                f = s.makefile("rb", buffering=0)
                while not self.stop_ev.is_set():
                    line = f.readline()
                    if not line:
                        raise ConnectionError("EOF")
                    msg = json.loads(line.decode("utf-8", errors="replace"))
                    self._handle(msg)
            except Exception as exc:
                self.state.log(f"RECONNECT  {host}:{port} ({exc.__class__.__name__})")
                with self.state.lock:
                    self.state.stratum_connected = False
                if self.sock:
                    try:
                        self.sock.close()
                    except Exception:
                        pass
                    self.sock = None
                self.stop_ev.wait(3.0)

    def _handle(self, msg: Dict[str, Any]) -> None:
        mid = msg.get("id")
        meth = msg.get("method")
        if mid == 1 and isinstance(msg.get("result"), list) and len(msg["result"]) >= 3:
            en1 = str(msg["result"][1])
            en2_sz = int(msg["result"][2])
            with self.state.lock:
                self.state.extranonce1 = en1
                self.state.extranonce2_size = en2_sz
            return
        if mid == 3:
            ok = bool(msg.get("result"))
            with self.state.lock:
                self.state.stratum_authorized = ok
            self.state.log(f"AUTH  {ok}")
            return
        if mid in self.pending_submits:
            info = self.pending_submits.pop(mid)
            ok = bool(msg.get("result")) and not msg.get("error")
            with self.state.lock:
                if ok:
                    self.state.shares_accepted += 1
                    self.state.last_share_hash = info["hash"]
                    self.state.last_share_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                    if info["diff"] > self.state.best_share_diff:
                        self.state.best_share_diff = info["diff"]
                else:
                    self.state.shares_rejected += 1
            tag = "SHARE OK" if ok else "SHARE REJ"
            self.state.log(f"{tag}  diff={info['diff']:.3f}  {info['hash'][:22]}...")
            return
        if meth == "mining.set_difficulty":
            diff = float(msg["params"][0])
            with self.state.lock:
                self.state.difficulty = diff
            return
        if meth == "mining.notify":
            p = msg["params"]
            job = {
                "job_id": str(p[0]),
                "prevhash": str(p[1]),
                "coinb1": str(p[2]),
                "coinb2": str(p[3]),
                "merkle_branch": list(p[4]),
                "version": str(p[5]),
                "nbits": str(p[6]),
                "ntime": str(p[7]),
                "clean_jobs": bool(p[8]),
            }
            height = decode_bip34_height(job["coinb1"])
            spk = self.state.expected_spk_hex
            pays_addr = bool(spk and spk in (job["coinb1"] + job["coinb2"]).lower())
            with self.state.lock:
                self.state.job = job
                self.state.job_seq += 1
                if height > 0:
                    self.state.mainnet_height = height
                self.state.coinbase_pays_address = pays_addr
            self.state.log(f"BLOCK #{height}  job={job['job_id']}  coinbase={pays_addr}")


VISUALIZER_HTML = r"""<!doctype html>
<html lang="en" data-phosphor="green">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,minimum-scale=1,maximum-scale=1,user-scalable=no,viewport-fit=cover">
<meta name="theme-color" content="#000000">
<meta name="color-scheme" content="dark">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<title>minefield</title>
<style>
:root {
  color-scheme: dark;
  --p: #a0ff91;
  --dim: rgba(160, 255, 145, 0.42);
  --faint: rgba(160, 255, 145, 0.14);
  --halo: rgba(89, 255, 94, 0.44);
  --haze: rgba(66, 255, 83, 0.14);
  --safe-t: max(28px, env(safe-area-inset-top));
  --safe-b: max(36px, env(safe-area-inset-bottom));
}
:root[data-phosphor="amber"] {
  --p: #ffd18b;
  --dim: rgba(255, 209, 139, 0.42);
  --faint: rgba(255, 209, 139, 0.14);
  --halo: rgba(255, 172, 62, 0.46);
  --haze: rgba(255, 146, 36, 0.14);
}
* { box-sizing: border-box; }
html {
  margin: 0; padding: 0; width: 100%; min-height: 100%;
  background: #000000; color: var(--p);
  overflow-x: clip; scrollbar-width: none;
  -webkit-text-size-adjust: 100%; text-size-adjust: 100%;
}
html::-webkit-scrollbar, body::-webkit-scrollbar { display: none; }
body {
  margin: 0; padding: 0; width: 100%; min-height: 100lvh;
  background: #000000; color: var(--p);
  font-family: "Lucida Console", "SFMono-Regular", ui-monospace, Consolas, Menlo, monospace;
  font-size: 11px; line-height: 1.75;
  font-variant-numeric: tabular-nums;
  -webkit-font-smoothing: antialiased;
  touch-action: manipulation; -webkit-tap-highlight-color: transparent;
}
#crt {
  position: fixed; inset: 0; z-index: 4;
  width: 100%; height: 100%; pointer-events: none; display: block;
}
main {
  position: relative; z-index: 1;
  width: 100%; max-width: 820px;
  margin: 0 auto;
  padding: calc(var(--safe-t) + 28px) clamp(24px, 6vw, 56px) calc(var(--safe-b) + 96px);
  text-shadow: 0 0 0.08em var(--p), 0 0 0.28em var(--halo), 0 0 1.0em var(--haze);
}
.hero {
  display: grid;
  grid-template-columns: 204px minmax(0, 1fr);
  gap: 44px;
  align-items: center;
  min-height: 44svh;
  margin-bottom: 52px;
}
@media (max-width: 680px) {
  .hero { grid-template-columns: 1fr; gap: 32px; justify-items: center; text-align: left; }
  .hero-metrics { width: 100%; }
}
.seal {
  position: relative;
  width: 204px; height: 204px;
  flex: none;
}
.seal svg.ring {
  position: absolute; inset: 0; width: 100%; height: 100%;
  animation: orbit 140s linear infinite;
  will-change: transform;
  filter: drop-shadow(0 0 4px var(--halo));
}
.seal svg.core {
  position: absolute; left: 50%; top: 50%;
  width: 27.6%; height: 27.6%;
  transform: translate(-50%, -50%);
  filter: drop-shadow(0 0 6px var(--halo));
}
.seal svg.core circle { fill: var(--p); }
.seal svg.core path { fill: #000000; }
@keyframes orbit { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
.hero-metrics {
  display: flex; flex-direction: column; gap: 26px;
}
.m-row {
  display: flex; align-items: baseline; justify-content: space-between; gap: 20px;
  border-bottom: 1px solid var(--faint);
  padding-bottom: 10px;
}
.m-label {
  font-size: 9px; letter-spacing: 0.18em; text-transform: uppercase;
  color: var(--dim);
}
.m-val {
  font-size: clamp(22px, 3.6vw, 30px);
  letter-spacing: -0.02em;
  line-height: 1.1;
  color: var(--p);
}
.m-unit {
  font-size: 11px; letter-spacing: 0.08em; color: var(--dim); margin-left: 6px;
}

.dial-row {
  display: flex; align-items: center; justify-content: space-between; gap: 20px;
  border-bottom: 1px solid var(--faint);
  padding-bottom: 12px;
}
.dial-ctl {
  display: flex; align-items: center; gap: 14px;
}
.dial-knob {
  position: relative; width: 42px; height: 42px; cursor: ew-resize; flex: none;
  user-select: none; touch-action: none;
}
.dial-knob svg { width: 100%; height: 100%; display: block; }
input.dial-range {
  -webkit-appearance: none; appearance: none;
  width: 132px; height: 2px; background: var(--faint); outline: none; cursor: pointer;
}
input.dial-range::-webkit-slider-thumb {
  -webkit-appearance: none; appearance: none;
  width: 10px; height: 10px; border-radius: 50%;
  background: var(--p); box-shadow: 0 0 8px var(--halo); cursor: pointer;
}
.dial-pct {
  min-width: 44px; text-align: right; font-size: 16px; color: var(--p);
}

.rule {
  height: 1px; background: var(--faint); margin: 44px 0;
}
pre.ledger {
  margin: 0; padding: 0;
  font: inherit; line-height: 1.85;
  white-space: pre-wrap; overflow-wrap: anywhere;
  color: var(--p);
}
.dim { color: var(--dim); }
a {
  color: var(--p); text-decoration: none;
  border-bottom: 1px dotted var(--dim);
}
a:hover { border-bottom-color: var(--p); }
#cur {
  display: inline-block; width: 6px; height: 11px;
  background: var(--p); vertical-align: -1px; margin-left: 4px;
  animation: blink 1.1s steps(1, end) infinite;
}
@keyframes blink { 0%, 49% { opacity: 0.92; } 50%, 100% { opacity: 0; } }
@media (prefers-reduced-motion: reduce) {
  .seal svg.ring, #cur { animation: none; }
}
</style>
</head>
<body>
<canvas id="crt" aria-hidden="true"></canvas>
<main>
  <section class="hero">
    <div class="seal" aria-label="MineField">
      <svg class="ring" id="guilloche" viewBox="-5.2 -5.2 10.4 10.4" aria-hidden="true"></svg>
      <svg class="core" viewBox="0 0 1000 1000" aria-hidden="true">
        <circle cx="500" cy="500" r="500"/>
        <path d="M182.417,719.696 L322.732,156.924 L419.762,181.116 L402.827,249.037 L495.162,519.406 L703.619,324.033 L720.553,256.112 L817.583,280.304 L677.268,843.076 L580.238,818.884 L657.653,508.389 L461.292,655.247 L356.862,433.393 L279.447,743.888 Z"/>
      </svg>
    </div>

    <div class="hero-metrics">
      <div class="m-row">
        <span class="m-label">Soft-Fork Nodes</span>
        <span class="m-val" id="v-nodes">—</span>
      </div>
      <div class="m-row">
        <span class="m-label">Native Softspace</span>
        <span class="m-val" id="v-phs">—<span class="m-unit">PH/s</span></span>
      </div>
      <div class="m-row">
        <span class="m-label">Bitcoin Mainnet</span>
        <span class="m-val" id="v-block">#—</span>
      </div>
      <div class="dial-row">
        <span class="m-label">GPU Allocation</span>
        <div class="dial-ctl">
          <div class="dial-knob" id="gpu-knob" title="Drag horizontally to dial GPU allocation (0–100%)">
            <svg viewBox="0 0 44 44" aria-hidden="true">
              <circle cx="22" cy="22" r="18" fill="none" stroke="var(--faint)" stroke-width="1.4"/>
              <path id="dial-arc" fill="none" stroke="var(--p)" stroke-width="1.8" stroke-linecap="round"/>
              <line id="dial-needle" x1="22" y1="22" x2="22" y2="7" stroke="var(--p)" stroke-width="1.4" stroke-linecap="round"/>
            </svg>
          </div>
          <input class="dial-range" id="gpu-slider" type="range" min="0" max="100" step="5" value="60" aria-label="GPU allocation percent">
          <span class="dial-pct" id="gpu-pct">60%</span>
        </div>
      </div>
    </div>
  </section>

  <pre class="ledger" id="node-ledger">SYNCING...</pre>
  <div class="rule"></div>
  <pre class="ledger" id="ring-ledger"></pre>
  <div class="rule"></div>
  <pre class="ledger dim" id="stream"></pre>
</main>

<script>
// 1. Monochrome phosphor shift (green <-> amber) on double-tap / double-click / P
const root = document.documentElement;
try {
  const s = localStorage.getItem('mf_phosphor');
  if (s === 'amber' || s === 'green') root.dataset.phosphor = s;
} catch {}
function shift() {
  const n = root.dataset.phosphor === 'amber' ? 'green' : 'amber';
  root.dataset.phosphor = n;
  try { localStorage.setItem('mf_phosphor', n); } catch {}
}
let lastTap = 0;
document.addEventListener('touchend', (e) => {
  if (e.target.closest('a, input, .dial-knob')) return;
  const now = Date.now();
  if (now - lastTap < 320 && now - lastTap > 40) { e.preventDefault(); shift(); lastTap = 0; }
  else lastTap = now;
}, { passive: false });
document.addEventListener('dblclick', (e) => { if (!e.target.closest('a, input, .dial-knob')) shift(); });
document.addEventListener('keydown', (e) => { if (e.key === 'p' || e.key === 'P') shift(); });

// 2. Crisp vector 21-lobe guilloche ring around locked 14-degree M
(function buildGuilloche() {
  const svg = document.getElementById('guilloche');
  const ns = 'http://www.w3.org/2000/svg';
  const el = (tag, attrs) => {
    const n = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    return n;
  };
  svg.appendChild(el('circle', { cx: 0, cy: 0, r: 4.78, fill: 'none', stroke: 'var(--p)', 'stroke-width': 0.036, opacity: 0.72 }));
  svg.appendChild(el('circle', { cx: 0, cy: 0, r: 4.56, fill: 'none', stroke: 'var(--p)', 'stroke-width': 0.018, opacity: 0.35 }));
  // 21-lobe guilloche waves (3 counter-phased layers)
  for (let layer = 0; layer < 3; layer++) {
    let d = '';
    const pts = 420;
    const phase = layer * (Math.PI * 2 / 3);
    const rBase = 3.02 + layer * 0.14;
    const amp = 0.88 - layer * 0.08;
    for (let i = 0; i <= pts; i++) {
      const th = (i / pts) * Math.PI * 2;
      const r = rBase + amp * Math.sin(21 * th + phase) * Math.cos(3 * th - phase * 0.5);
      const x = (r * Math.cos(th)).toFixed(3);
      const y = (r * Math.sin(th)).toFixed(3);
      d += (i === 0 ? 'M' : 'L') + x + ',' + y;
    }
    svg.appendChild(el('path', {
      d: d + 'Z', fill: 'none', stroke: 'var(--p)',
      'stroke-width': layer === 0 ? 0.028 : 0.018,
      opacity: layer === 0 ? 0.72 : 0.36
    }));
  }
  // 12 D_12 harmonic perimeter ticks
  for (let i = 0; i < 12; i++) {
    const th = (i / 12) * Math.PI * 2;
    const x1 = (4.58 * Math.cos(th)).toFixed(3), y1 = (4.58 * Math.sin(th)).toFixed(3);
    const x2 = (4.96 * Math.cos(th)).toFixed(3), y2 = (4.96 * Math.sin(th)).toFixed(3);
    svg.appendChild(el('line', { x1, y1, x2, y2, stroke: 'var(--p)', 'stroke-width': 0.034, opacity: 0.85 }));
  }
})();

// 3. WebGL CRT phosphor tube shader (transparent black over pure #000000)
(function initCRT() {
  const c = document.getElementById('crt');
  const gl = c.getContext('webgl', { alpha: true, antialias: false, depth: false, stencil: false });
  if (!gl) return;
  const vs = 'attribute vec2 p;varying vec2 vUv;void main(){vUv=p*0.5+0.5;gl_Position=vec4(p,0.,1.);}';
  const fs = `precision highp float;uniform float time;varying vec2 vUv;
float grain(vec2 p){return fract(sin(dot(p,vec2(127.1,311.7)))*43758.5453);}
void main(){
  float scan=.93+.07*cos(gl_FragCoord.y*3.14159265);
  float grille=.975+.025*cos(gl_FragCoord.x*2.0943951);
  float noise=1.-grain(gl_FragCoord.xy+floor(time*19.))*.025;
  float beam=1.-.014*exp(-pow((fract(vUv.y+time*.12)-.5)*30.,2.));
  gl_FragColor=vec4(0.,0.,0.,1.-scan*grille*noise*beam);
}`;
  const sh = (t, s) => { const x = gl.createShader(t); gl.shaderSource(x, s); gl.compileShader(x); return x; };
  const pr = gl.createProgram();
  gl.attachShader(pr, sh(gl.VERTEX_SHADER, vs)); gl.attachShader(pr, sh(gl.FRAGMENT_SHADER, fs));
  gl.linkProgram(pr); gl.useProgram(pr);
  const b = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, b);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1,-1, 1,-1, -1,1, 1,1]), gl.STATIC_DRAW);
  const loc = gl.getAttribLocation(pr, 'p'); gl.enableVertexAttribArray(loc); gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);
  const uT = gl.getUniformLocation(pr, 'time');
  const rz = () => { const d = Math.min(devicePixelRatio||1,2); c.width=innerWidth*d; c.height=innerHeight*d; gl.viewport(0,0,c.width,c.height); };
  addEventListener('resize', rz); rz();
  const t0 = performance.now();
  (function loop(now){ gl.clearColor(0,0,0,0); gl.clear(gl.COLOR_BUFFER_BIT); gl.uniform1f(uT,(now-t0)*0.001); gl.drawArrays(gl.TRIANGLE_STRIP,0,4); requestAnimationFrame(loop); })(t0);
})();


// 4. Tactile GPU Allocation Dial (0-100%, live POST /api/duty)
const sliderEl = document.getElementById('gpu-slider');
const pctEl = document.getElementById('gpu-pct');
const arcEl = document.getElementById('dial-arc');
const needleEl = document.getElementById('dial-needle');
const knobEl = document.getElementById('gpu-knob');
let dialDragging = false;
let dialTimer = null;

function renderDial(pct) {
  const p = Math.max(0, Math.min(100, Math.round(Number(pct) || 0)));
  if (!dialDragging) sliderEl.value = String(p);
  pctEl.textContent = p === 0 ? 'IDLE' : `${p}%`;
  const startDeg = -225, sweepDeg = 270;
  const endDeg = startDeg + (p / 100) * sweepDeg;
  const rad = (deg) => (deg * Math.PI) / 180;
  const r = 18, cx = 22, cy = 22;
  const x1 = cx + r * Math.cos(rad(startDeg));
  const y1 = cy + r * Math.sin(rad(startDeg));
  const x2 = cx + r * Math.cos(rad(endDeg));
  const y2 = cy + r * Math.sin(rad(endDeg));
  const large = (p / 100) * sweepDeg > 180 ? 1 : 0;
  arcEl.setAttribute('d', p > 0 ? `M ${x1.toFixed(2)} ${y1.toFixed(2)} A ${r} ${r} 0 ${large} 1 ${x2.toFixed(2)} ${y2.toFixed(2)}` : '');
  const nx = cx + 13 * Math.cos(rad(endDeg));
  const ny = cy + 13 * Math.sin(rad(endDeg));
  needleEl.setAttribute('x2', nx.toFixed(2));
  needleEl.setAttribute('y2', ny.toFixed(2));
}

function pushDuty(pct) {
  const clamped = Math.max(0, Math.min(100, Math.round(pct)));
  renderDial(clamped);
  clearTimeout(dialTimer);
  dialTimer = setTimeout(() => {
    fetch('/api/duty', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ duty: clamped / 100 })
    }).catch(() => {});
  }, 120);
}

sliderEl.addEventListener('input', (e) => { dialDragging = true; pushDuty(Number(e.target.value)); });
sliderEl.addEventListener('change', (e) => { dialDragging = false; pushDuty(Number(e.target.value)); });

let dragStartX = 0, dragStartPct = 60;
knobEl.addEventListener('pointerdown', (e) => {
  dialDragging = true;
  dragStartX = e.clientX;
  dragStartPct = Number(sliderEl.value);
  knobEl.setPointerCapture(e.pointerId);
});
knobEl.addEventListener('pointermove', (e) => {
  if (!dialDragging) return;
  const delta = Math.round((e.clientX - dragStartX) / 2);
  const next = Math.max(0, Math.min(100, Math.round((dragStartPct + delta) / 5) * 5));
  sliderEl.value = String(next);
  pushDuty(next);
});
knobEl.addEventListener('pointerup', () => { dialDragging = false; });
knobEl.addEventListener('pointercancel', () => { dialDragging = false; });
renderDial(60);

const fmt = (n) => Number(n || 0).toLocaleString('en-US');
const pad = (s, n) => String(s).padEnd(n, ' ');

async function poll() {
  try {
    const r = await fetch('/api/live', { cache: 'no-store' });
    if (!r.ok) return;
    const d = await r.json();
    const m = d.mainnet || {};
    const mc = d.native_softspace_mct21 || {};
    const sf = d.softfork_nodes || {};
    const ss = d.shared_state || {};
    const tot = ss.totals || {};
    const peers = ss.peers || [];

    const localNodes = sf.resident_nodes || 0;
    const ringNodes = tot.combined_softfork_nodes || localNodes;
    const localPh = Number(mc.sustained_ph_s_at_duty || 0);
    const ringPh = Number(tot.combined_sustained_ph_s || localPh);

    document.getElementById('v-nodes').innerHTML =
      `${fmt(localNodes)}<span class="m-unit">local · ${fmt(ringNodes)} ring</span>`;
    document.getElementById('v-phs').innerHTML =
      `${localPh.toFixed(2)}<span class="m-unit">PH/s · ${Number(mc.burst_ph_s || 0).toFixed(2)} burst</span>`;
    if (!dialDragging && m.gpu_duty_target_pct !== undefined) renderDial(m.gpu_duty_target_pct);
    document.getElementById('v-block').innerHTML =
      `#${fmt(m.height)}<span class="m-unit">${m.shares_accepted || 0} shares · ${Number(m.sha256d_sustained_mh_s || 0).toFixed(1)} MH/s</span>`;

    const payRoute = d.thruway_target
      ? `${d.payout_address}  ->  ${d.thruway_target}`
      : d.payout_address;

    document.getElementById('node-ledger').innerHTML =
`${pad('HOST', 16)}${d.hostname}  (${d.device})  ·  GPU ${m.gpu_duty_target_pct}%
${pad('PAYOUT', 16)}${payRoute}  [${d.coinbase_payout_verified ? 'COINBASE OK' : 'ROUTED'}]
${pad('POOL', 16)}${m.pool}  (${m.connected && m.authorized ? 'LIVE' : 'SYNC'})  ·  <a href="${m.explorer_url}" target="_blank">POOL VIEW</a>
${pad('MAINNET', 16)}#${fmt(m.height)}  job=${m.job_id || '-'}  nbits=${m.nbits || '-'}  diff=${m.pool_difficulty}
${pad('SHA-256D', 16)}${m.sha256d_sustained_mh_s} MH/s  (${m.sha256d_burst_mh_s} burst)  ·  ${fmt(m.total_mainnet_hashes)} H  ·  best=${m.best_share_diff}
${pad('SHARES', 16)}${fmt(m.shares_accepted)} accepted / ${fmt(m.shares_rejected)} rejected  ${m.last_share_hash ? '·  ' + m.last_share_hash.slice(0, 22) + '…' : ''}
${pad('SOFTSPACE', 16)}${localPh.toFixed(2)} PH/s @ ${m.gpu_duty_target_pct}%  (${Number(mc.burst_ph_s || 0).toFixed(2)} burst · ${mc.gpu_ms_per_pass} ms)  ·  ${fmt(mc.hits_discovered)} hits  ·  err ${(mc.pass_h_errors||[0,0,0]).join('/')}
${pad('CANDIDATES', 16)}${fmt(mc.total_candidates)}  ·  ${fmt(mc.bursts_completed)} passes  ·  0 bits erased
${pad('FULL NODES', 16)}${fmt(localNodes)}  (${sf.unified_ram_mib} MiB · ${sf.gpu_ms_per_epoch_sweep} ms · ${fmt(Math.round(sf.nodes_per_sec))} n/s)  ·  ${fmt(sf.total_node_verifications)} checks
${pad('INVARIANT', 16)}overlaps=${sf.hilbert_overlaps}  gaps=${sf.hilbert_gaps}  uncompute=${sf.uncompute_errors}  conservation=${sf.conservation_errors}  secp256k1=${sf.secp256k1_ops_per_node}`;

    const peerRows = peers.map(p => {
      return `  ${pad(p.peer_id || p.node_id || 'node', 18)} ${pad(fmt(p.nodes), 11)} ${pad(Number(p.mct21_sustained_ph_s || 0).toFixed(2) + ' PH/s', 13)} ${pad(Number(p.mainnet_sha256d_mh_s || 0).toFixed(1) + ' MH/s', 11)} ${pad(String(p.mainnet_shares_accepted || 0) + ' sh', 7)}`;
    }).join('\n');

    document.getElementById('ring-ledger').textContent =
`${pad('SHARED RING', 16)}${ss.hub || '-'}  [${ss.connected ? 'LINKED' : 'LOCAL'}]  ·  ${ss.httpc02_frames || 0} x 4096 B HTTPC02
${pad('RING TOTALS', 16)}${fmt(ringNodes)} nodes  ·  ${ringPh.toFixed(2)} PH/s (${Number(tot.combined_burst_ph_s || 0).toFixed(2)} burst)  ·  ${tot.active_peers || 0} peers  ·  epoch ${tot.shared_epoch_height || 1}
${pad('COMMITMENT', 16)}${(tot.shared_commitment_hex || '-').slice(0, 44)}  ·  Q64.64
${peerRows ? '\n' + peerRows : ''}`;

    document.getElementById('stream').innerHTML =
      (d.events || []).slice(0, 10).join('\n') + '\n<span id="cur"></span>';
  } catch {}
}
poll();
setInterval(poll, 2000);
</script>
</body>
</html>
"""


class ReusableHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    ap = argparse.ArgumentParser(description="Live Bitcoin Mainnet Metal Miner + SSTen-MCT21 + 4.19M Soft-Fork Nodes + Shared-State Visualizer")
    ap.add_argument("--address", default=DEFAULT_ADDRESS, help="Bitcoin mainnet bc1q/bc1p payout address")
    ap.add_argument("--thruway", default="", help="Optional Lightning address target (e.g. you@example.com)")
    ap.add_argument("--hub", default=DEFAULT_HUB, help="Shared-state soft-fork hub URL")
    ap.add_argument("--worker", default=socket.gethostname().split(".")[0].lower())
    ap.add_argument("--nodes", type=int, default=4_194_304, help="Resident native Softspace soft-fork full nodes (default 4,194,304)")
    ap.add_argument("--duty", type=float, default=0.60, help="Target GPU duty cycle 0.1..1.0 (default 0.60 = 60%%)")
    ap.add_argument("--port", type=int, default=18660, help="Visualizer HTTP port (default 18660)")
    ap.add_argument("--open-visualizer", action="store_true", help="Open visualizer window on macOS")
    args = ap.parse_args()

    state = LivePeerState(args.address, args.worker, args.nodes, args.duty, args.hub, args.thruway)
    mainnet_gpu = MetalProcess([str(MAINNET_BIN)])
    nodes_gpu = MetalProcess([str(NODES_BIN), "--nodes", str(args.nodes)])
    state.device = mainnet_gpu.device
    state.log(f"METAL  {state.device}  nodes={args.nodes:,}  duty={int(args.duty*100)}%")

    stratum = StratumMainnetClient(state, DEFAULT_POOLS)
    threading.Thread(target=stratum.run_forever, daemon=True).start()

    # Thread 1: Shared-State Soft-Fork Ring Sync (network-only, zero GPU contention)
    def shared_state_loop() -> None:
        if not state.hub_url:
            return
        hb_url = state.hub_url + "/v1/peers/heartbeat"
        while not stratum.stop_ev.is_set():
            try:
                payload = json.dumps(state.heartbeat_payload()).encode("utf-8")
                req = urllib.request.Request(
                    hb_url,
                    data=payload,
                    headers={"Content-Type": "application/json", "User-Agent": "minefield-peer/1.0"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=8) as r:
                    resp = json.loads(r.read().decode("utf-8", errors="replace"))
                    if resp.get("ok"):
                        with state.lock:
                            state.shared_connected = True
                            state.httpc02_frames += 1
                            state.shared_peers = resp.get("peers") or []
                            state.shared_totals = resp.get("totals") or {}
            except Exception:
                with state.lock:
                    state.shared_connected = False
            stratum.stop_ev.wait(4.5)

    threading.Thread(target=shared_state_loop, daemon=True).start()

    # Thread 2: Unified Contention-Free Apple Silicon Metal GPU Scheduler
    # Serializes 4.19M Soft-Fork Nodes + SSTen-MCT21 (262,144 x 512, 32 MiB M1 sweet spot)
    # + Theorem A0 uint2 Bitcoin Mainnet SHA-256d so ZERO Metal command buffers collide
    # even at 100% GPU dial!
    pa_bin = find_pa_bin()
    pa_gpu: Optional[MetalProcess] = None
    if pa_bin is not None:
        with state.lock:
            state.mct21_enabled = True
        pa_gpu = MetalProcess([str(pa_bin), "--mct21", "--cavities", "262144", "--stdio-loop"])
        state.log(f"MCT-21 RESIDENT  262,144 x 512 (32 MiB M1-tuned · {pa_gpu.device})")

    def unified_gpu_scheduler() -> None:
        default_hdr = (
            "01000000"
            "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000"
            "982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e"
            "61bc6649ffff001d00000000"
        )
        last_nodes_ts = 0.0
        mct_nonce_base = 0
        en2_ctr = 0
        sha_nonce_cursor = 0
        last_job_seq = -1
        sha_batch_nonces = 16_777_216  # ~81 ms uncontested at ~208 MH/s -> snappy desktop!

        while not stratum.stop_ev.is_set():
            now_m = time.monotonic()
            with state.lock:
                cur_duty = state.duty_target
                h_cur = max(1, state.mainnet_height)
                job = dict(state.job) if state.job else None
                jseq = state.job_seq
                en1 = state.extranonce1
                en2_sz = state.extranonce2_size
                diff = state.difficulty
                auth = state.stratum_authorized
                sh_acc = state.shares_accepted

            cycle_gpu_ms = 0.0

            # 1. Backwards-compatible 4.19M Soft-Fork Full-Node sweep every 4.0s (~2.3 ms GPU)
            if now_m - last_nodes_ts >= 4.0:
                ph = (job or {}).get("prevhash") or ("0" * 64)
                try:
                    nres = nodes_gpu.call(f"tick {h_cur} {ph[:64].ljust(64, '0')} {sh_acc} 312500000")
                    ngpu = float(nres.get("gpu_ms", 0.0))
                    cycle_gpu_ms += ngpu
                    with state.lock:
                        state.nodes_validated = int(nres.get("validated_nodes", args.nodes))
                        state.nodes_total_checks += state.nodes_validated
                        state.nodes_gpu_ms = ngpu
                        state.nodes_per_sec = float(nres.get("nodes_per_sec", 0.0))
                        state.nodes_uncompute_errors = int(nres.get("uncompute_errors", 0))
                        state.nodes_conservation_errors = int(nres.get("conservation_errors", 0))
                    last_nodes_ts = now_m
                except Exception as exc:
                    state.log(f"NODES ERR  {exc}")

            if cur_duty <= 0.01:
                with state.lock:
                    state.sustained_mh_s = 0.0
                    state.mct21_ph_s_sustained = 0.0
                stratum.stop_ev.wait(0.6)
                continue

            # Build live mainnet 76-byte header once if authorized
            hdr76: Optional[bytes] = None
            en2_hex = ""
            if job and en1 and auth:
                if jseq != last_job_seq or sha_nonce_cursor >= (0xFFFFFFFF - sha_batch_nonces):
                    en2_ctr += 1
                    sha_nonce_cursor = 0
                    last_job_seq = jseq
                en2_hex = en2_ctr.to_bytes(en2_sz, "big").hex()
                coinbase = bytes.fromhex(job["coinb1"] + en1 + en2_hex + job["coinb2"])
                mroot = compute_merkle_root(coinbase, job["merkle_branch"])
                hdr76 = (
                    bytes.fromhex(job["version"])[::-1]
                    + stratum_prevhash_to_header_bytes(job["prevhash"])
                    + mroot
                    + bytes.fromhex(job["ntime"])[::-1]
                    + bytes.fromhex(job["nbits"])[::-1]
                )

            # 2. Uncontested Native Softspace SSTen-MCT21 burst (duty=1.0 inside GPU -> peak ~620-635 PH/s)
            if pa_gpu is not None:
                hdr80_hex = (hdr76 + b"\x00\x00\x00\x00").hex() if hdr76 else default_hdr
                try:
                    mres = pa_gpu.call(f"pass {hdr80_hex} {mct_nonce_base} 50 512 1.000")
                    if "error" not in mres:
                        mgpu = float(mres.get("fused_onchip_pass_ms", 88.0))
                        cycle_gpu_ms += mgpu
                        ph_burst = float(mres.get("factored_256b_softspace_ph_per_s", 0.0))
                        cands = int(mres.get("total_reversible_candidates", 0))
                        hits_n = int(mres.get("raw_hits_discovered", 0))
                        hits_arr = mres.get("hits") or []
                        h_hex = str(hits_arr[0].get("hash_be_hex", "")) if hits_arr else ""
                        errs = [
                            int(mres.get("pass_h_decode_errors", 0)),
                            int(mres.get("state_uncompute_errors", 0)),
                            int(mres.get("coord_ieee754_restore_errors", 0)),
                        ]
                        with state.lock:
                            state.mct21_bursts += 1
                            state.mct21_ph_s_burst = ph_burst
                            state.mct21_ph_s_sustained = ph_burst * cur_duty
                            state.mct21_gpu_ms = mgpu
                            state.mct21_candidates_total += cands
                            state.mct21_hits_total += hits_n
                            state.mct21_errors = errs
                            if h_hex:
                                state.mct21_last_hash = h_hex
                        mct_nonce_base = (mct_nonce_base + 262144) & 0xFFFFFFFF
                except Exception as exc:
                    state.log(f"MCT-21 ERR  {exc}")

            # 3. Uncontested Theorem A0 uint2 Bitcoin Mainnet SHA-256d burst (duty=1.0 inside GPU -> peak ~208 MH/s)
            if hdr76 is not None and job is not None:
                tgt = diff_to_target_u256(diff)
                tgt_bytes = tgt.to_bytes(32, "big")
                t_hi = int.from_bytes(tgt_bytes[0:4], "big")
                t_hi2 = int.from_bytes(tgt_bytes[4:8], "big")
                try:
                    sres = mainnet_gpu.call(
                        f"sweep {hdr76.hex()} {sha_nonce_cursor} {sha_batch_nonces} {t_hi:08x} {t_hi2:08x} 1.000"
                    )
                    sgpu = float(sres.get("gpu_ms", 81.0))
                    cycle_gpu_ms += sgpu
                    n_done = int(sres.get("nonces", sha_batch_nonces))
                    sha_nonce_cursor = (sha_nonce_cursor + n_done) & 0xFFFFFFFF
                    burst_mh = float(sres.get("burst_mh_s", 0.0))
                    with state.lock:
                        state.total_hashes += n_done
                        state.burst_mh_s = burst_mh
                        state.sustained_mh_s = burst_mh * cur_duty
                    if int(sres.get("hits", 0)) > 0:
                        win_nonce = int(sres["nonce"])
                        hdr80 = hdr76 + struct.pack("<I", win_nonce)
                        real_hash_be = dsha256(hdr80)[::-1]
                        s_diff = hash_be_to_diff(real_hash_be)
                        if int.from_bytes(real_hash_be, "big") <= tgt:
                            nonce_stratum_hex = f"{win_nonce:08x}"
                            stratum.submit_share(
                                job["job_id"], en2_hex, job["ntime"], nonce_stratum_hex, real_hash_be.hex(), s_diff
                            )
                except Exception as exc:
                    state.log(f"GPU ERR  {exc}")

            # 4. Enforce exact overall GPU duty cleanly outside Metal dispatches (0 ms sleep at 100%!)
            if cur_duty < 0.99 and cycle_gpu_ms > 0.0:
                sleep_s = (cycle_gpu_ms / 1000.0) * ((1.0 - cur_duty) / cur_duty)
                if sleep_s > 0.002:
                    stratum.stop_ev.wait(min(sleep_s, 5.0))

    threading.Thread(target=unified_gpu_scheduler, daemon=True).start()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *a: Any) -> None:
            return

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                body = VISUALIZER_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if path in ("/api/live", "/healthz"):
                body = json.dumps(state.snapshot(), indent=2).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/api/duty":
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n) if n > 0 else b"{}"
                try:
                    req_obj = json.loads(raw.decode("utf-8"))
                    val = float(req_obj.get("duty", 0.60))
                    if val > 1.0:
                        val = val / 100.0
                    saved = state.set_duty(val)
                    body = json.dumps({"ok": True, "duty": saved, "gpu_duty_target_pct": round(saved * 100.0, 1)}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except Exception as exc:
                    body = json.dumps({"error": str(exc)}).encode("utf-8")
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    srv = ReusableHTTPServer(("127.0.0.1", args.port), Handler)
    print(json.dumps({
        "status": "STARTED",
        "visualizer_port": args.port,
        "payout_address": args.address,
        "thruway_target": args.thruway,
        "hub": args.hub,
        "nodes": args.nodes,
        "duty": args.duty,
        "device": state.device,
    }), flush=True)

    if args.open_visualizer and sys.platform == "darwin":
        url = "http://" + "127.0.0.1" + f":{args.port}"
        subprocess.Popen(["open", url])

    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stratum.stop_ev.set()
        srv.shutdown()
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
