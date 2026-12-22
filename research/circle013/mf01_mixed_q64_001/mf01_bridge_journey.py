#!/usr/bin/env python3
"""MF01 laboratory commitment bridge: stock-valid signed signet differential."""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import replace

HERE = Path(__file__).resolve().parent
RUNTIME = HERE / "CIRCLE010-consensus"
if not RUNTIME.is_dir():
    RUNTIME = HERE.parent / "CIRCLE010-consensus"
CORE_SOURCE = RUNTIME / "dependencies/bitcoin-28.1"
sys.path.insert(0, str(RUNTIME / "source"))
sys.path.insert(0, str(CORE_SOURCE / "test/functional"))

from field_codec import Member, Packet, Plan, allocate, dh, encode, frozen_weights, h, opreturn, source_id, target
import field_codec
from test_framework.blocktools import add_witness_commitment, script_BIP34_coinbase_height
from test_framework.key import ECKey
from test_framework.messages import CBlock, CBlockHeader, COutPoint, CTransaction, CTxIn, CTxOut, ser_string, ser_uint256
from test_framework.script import CScript, CScriptOp, LegacySignatureHash, OP_CHECKSIG, OP_RETURN, SIGHASH_ALL

PRIVATE_KEY = (42).to_bytes(32, "big")  # Test key, never a funds key.
SIGNET_HEADER = bytes.fromhex("ecc7daa2")
POW_LIMIT_BITS = 0x1e0377ae
SATOSHIS = 5_000_000_000


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Node:
    def __init__(self, index: int, path: Path, binary: Path, challenge: bytes):
        self.index, self.path, self.binary, self.challenge = index, path, binary, challenge
        self.rpc_port, self.p2p_port = free_port(), free_port()
        self.process = None

    def start(self):
        self.path.mkdir(parents=True, exist_ok=False)
        args = [str(self.binary), "-signet", "-signetchallenge=" + self.challenge.hex(),
                "-datadir=" + str(self.path), "-port=" + str(self.p2p_port),
                "-rpcport=" + str(self.rpc_port), "-server=1", "-listen=0",
                "-connect=0", "-dnsseed=0", "-fixedseeds=0", "-discover=0",
                "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", "-dbcache=24",
                "-par=1", "-assumevalid=0", "-checklevel=4", "-checkblocks=0",
                "-debug=bench", "-logtimestamps=0", "-printtoconsole=0"]
        log = (self.path / "process.log").open("wb")
        self.process = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)
        self.log = log
        for _ in range(300):
            if self.process.poll() is not None:
                raise RuntimeError((self.path / "process.log").read_text()[-3000:])
            try:
                return self.call("getblockchaininfo")
            except (FileNotFoundError, ConnectionError, OSError, ValueError, RuntimeError):
                time.sleep(0.05)
        raise RuntimeError("node start timeout")

    def call(self, method: str, *params):
        cookie = (self.path / "signet/.cookie").read_text().strip()
        headers = {"Content-Type": "application/json",
                   "Authorization": "Basic " + base64.b64encode(cookie.encode()).decode()}
        body = json.dumps({"jsonrpc": "2.0", "id": self.index, "method": method,
                           "params": list(params)}).encode()
        req = urllib.request.Request("http://127.0.0.1:" + str(self.rpc_port), body, headers)
        try:
            with urllib.request.urlopen(req, timeout=40) as response:
                result = json.loads(response.read())
        except urllib.error.HTTPError as error:
            result = json.loads(error.read())
        if result.get("error"):
            raise RuntimeError({"method": method, "error": result["error"]})
        return result["result"]

    def stop(self):
        if self.process and self.process.poll() is None:
            try:
                self.call("stop")
                self.process.wait(timeout=15)
            except Exception:
                self.process.terminate()
                self.process.wait(timeout=5)
        if getattr(self, "log", None):
            self.log.close()


def block_header(block: CBlock) -> bytes:
    return CBlockHeader.serialize(block)


def signet_txs(block: CBlock, challenge: bytes):
    """Mirror Bitcoin Core's signet.cpp and contrib/signet/miner signing message."""
    txs = block.vtx[:]
    txs[0] = CTransaction(txs[0])
    txs[0].vout[-1].scriptPubKey += CScriptOp.encode_op_pushdata(SIGNET_HEADER)
    for tx in txs:
        tx.rehash()
    root = block.get_merkle_root([ser_uint256(tx.sha256) for tx in txs])
    sd = (block.nVersion.to_bytes(4, "little", signed=True) +
          ser_uint256(block.hashPrevBlock) + ser_uint256(root) +
          block.nTime.to_bytes(4, "little"))
    to_spend = CTransaction()
    to_spend.version = 0
    to_spend.vin = [CTxIn(COutPoint(0, 0xffffffff),
                          b"\x00" + CScriptOp.encode_op_pushdata(sd), 0)]
    to_spend.vout = [CTxOut(0, challenge)]
    to_spend.rehash()
    spend = CTransaction()
    spend.version = 0
    spend.vin = [CTxIn(COutPoint(to_spend.sha256, 0), b"", 0)]
    spend.vout = [CTxOut(0, bytes(CScript([OP_RETURN])))]
    return spend


def make_unsigned(height: int, parent: str, timestamp: int, bits: int,
                  outputs: list[tuple[int, bytes]], tag: bytes, version: int = 0x20000000) -> CBlock:
    coinbase = CTransaction()
    coinbase.vin = [CTxIn(COutPoint(0, 0xffffffff),
                           bytes(script_BIP34_coinbase_height(height)) +
                           CScriptOp.encode_op_pushdata(tag), 0xffffffff)]
    coinbase.vout = [CTxOut(amount, script) for amount, script in outputs]
    coinbase.rehash()
    block = CBlock()
    block.nVersion = version
    block.hashPrevBlock = int(parent, 16)
    block.nTime, block.nBits, block.nNonce = timestamp, bits, 0
    block.vtx = [coinbase]
    add_witness_commitment(block)
    block.vtx[0].vout[-1].scriptPubKey = bytes(block.vtx[0].vout[-1].scriptPubKey)
    assert len(block.vtx[0].vout[-1].scriptPubKey) == 38
    return block


def sign_and_solve(block: CBlock, challenge: bytes, key: ECKey, limit: int = 30_000_000):
    signing_tx = signet_txs(block, challenge)
    digest, error = LegacySignatureHash(CScript(challenge), signing_tx, 0, SIGHASH_ALL)
    assert error is None
    signature = key.sign_ecdsa(digest, rfc6979=True) + bytes([SIGHASH_ALL])
    signing_tx.vin[0].scriptSig = bytes(CScript([signature]))
    solution = ser_string(signing_tx.vin[0].scriptSig) + b"\x00"  # empty scriptWitness stack
    block.vtx[0].vout[-1].scriptPubKey += CScriptOp.encode_op_pushdata(SIGNET_HEADER + solution)
    block.vtx[0].rehash()
    block.hashMerkleRoot = block.calc_merkle_root()
    prefix = block_header(block)[:76]
    threshold = target(block.nBits)
    for nonce in range(limit):
        header = prefix + struct.pack("<I", nonce)
        if int.from_bytes(dh(header), "little") <= threshold:
            block.nNonce = nonce
            block.rehash()
            return {"block": block.serialize().hex(), "header": header.hex(),
                    "hash": dh(header)[::-1].hex(), "nonce": nonce,
                    "signet_signature_bytes": len(solution),
                    "witness_script_bytes": len(block.vtx[0].vout[-1].scriptPubKey)}
    raise RuntimeError("PoW search limit reached: " + str(limit))


def find_share(base: CBlock, bits: int, limit: int = 30_000_000) -> int:
    prefix = block_header(base)[:76]
    threshold = min(target(POW_LIMIT_BITS), target(bits) << 12)
    for nonce in range(limit):
        if int.from_bytes(dh(prefix + struct.pack("<I", nonce)), "little") <= threshold:
            return nonce
    raise RuntimeError("share search limit reached: " + str(limit))


def find_share_after(base: CBlock, bits: int, start: int, limit: int = 30_000_000) -> int:
    prefix = block_header(base)[:76]
    threshold = min(target(POW_LIMIT_BITS), target(bits) << 12)
    for nonce in range(start, limit):
        if int.from_bytes(dh(prefix + struct.pack("<I", nonce)), "little") <= threshold:
            return nonce
    raise RuntimeError("second share search limit reached: " + str(limit))


def mf01_script(root: bytes) -> bytes:
    assert len(root) == 32
    return b"\x6a\x24MF01" + root


def mf01_leaves(network: bytes, base_header: bytes, packet: Packet) -> list[tuple[bytes, bytes]]:
    """Independent binary codec for the first native share-only commitment."""
    out = []
    net_target = target(struct.unpack_from("<I", base_header, 72)[0])
    for nonce in packet.nonces:
        header = base_header[:76] + struct.pack("<I", nonce)
        wid = field_codec.work_id(network, header)
        owner_index = field_codec.owner(packet.plan, nonce)
        script = packet.plan.members[owner_index].script
        achieved_le = dh(header)
        effective = max(int.from_bytes(achieved_le, "little"), net_target)
        weight_le = ((1 << 256) // (effective + 1)).to_bytes(32, "little")
        leaf = b"\x01" + wid + bytes([len(script)]) + script + achieved_le + weight_le
        out.append((wid, dh(b"\x00" + leaf)))
    return sorted(out, key=lambda pair: pair[0])


def mf01_root(network: bytes, base_header: bytes, packet: Packet) -> bytes:
    level = [leaf_hash for _, leaf_hash in mf01_leaves(network, base_header, packet)]
    if not level:
        return bytes(32)
    while len(level) > 1:
        if len(level) & 1:
            level.append(level[-1])
        level = [dh(b"\x01" + left + right) for left, right in zip(level[::2], level[1::2])]
    return level[0]


def normalized_base(block: CBlock, packet: Packet) -> CBlock:
    base = copy.deepcopy(block)
    base.vtx[0].vout[0].scriptPubKey = opreturn(replace(packet, source=bytes(32), nonces=()))
    base.vtx[0].vout[-2].scriptPubKey = mf01_script(bytes(32))
    base.vtx[0].vout[-1].scriptPubKey = base.vtx[0].vout[-1].scriptPubKey[:38]
    base.vtx[0].rehash()
    base.hashMerkleRoot = base.calc_merkle_root()
    return base


def node_reasons(node: Node, blockhash: str) -> list[str]:
    path = node.path / "signet/debug.log"
    if not path.exists():
        return []
    return re.findall(r"MineFieldVerify hash=" + re.escape(blockhash) +
                      r"[^\n]*?reason=([^ ]+)", path.read_text(errors="replace"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--patched", type=Path, default=RUNTIME / "dependencies/bitcoin-28.1/src/bitcoind")
    parser.add_argument("--stock", type=Path, default=RUNTIME / "bin/bitcoind-28.1-unmodified")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    key = ECKey()
    key.set(PRIVATE_KEY, True)
    challenge = bytes(CScript([key.get_pubkey().get_bytes(), OP_CHECKSIG]))
    assert challenge.hex() == "2102fe8d1eb1bcb3432b1db5833ff5f2226d9cb5e65cee430558c18ed3a3c86ce1afac"
    nodes = [Node(i, output / ("patched" + str(i) if i < 3 else "stock"),
                  args.patched if i < 3 else args.stock, challenge) for i in range(4)]
    receipt = {"schema": "minefield.mf01-native-bridge.v1", "challenge": challenge.hex(),
               "network": "isolated custom signet", "patched_nodes": 3, "unmodified_controls": 1,
               "peer_connections": 0, "cases": {},
               "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               "consensus_header_sha256": hashlib.sha256(
                   (RUNTIME / "source/minefield_consensus.h").read_bytes()).hexdigest(),
               "patched_binary_sha256": hashlib.sha256(args.patched.read_bytes()).hexdigest(),
               "stock_binary_sha256": hashlib.sha256(args.stock.read_bytes()).hexdigest()}
    try:
        for node in nodes:
            node.start()
        genesis = nodes[0].call("getblockhash", 0)
        assert all(node.call("getblockhash", 0) == genesis for node in nodes)
        network = bytes.fromhex(genesis)
        genesis_bits = int(nodes[0].call("getblockheader", genesis)["bits"], 16)
        receipt["genesis"] = genesis
        receipt["genesis_bits"] = hex(genesis_bits)
        field_codec.REGTEST_LIMIT = target(POW_LIMIT_BITS)
        plan = Plan(h(b"CIRCLE011 signed signet program"), b"\x52", (Member(0, 1 << 32, b"\x51"),))
        tip = genesis
        parent_header = None
        parent_packet = None
        timestamp = int(time.time()) - 20
        for height in range(1, 5):
            template = nodes[0].call("getblocktemplate", {"rules": ["signet", "segwit", "minefield"]})
            assert template["height"] == height and template["previousblockhash"] == tip
            assert template["signet_challenge"] == challenge.hex()
            bits = int(template["bits"], 16)
            version = template["version"]
            timestamp = max(timestamp + 1, int(template["mintime"]), int(template["curtime"]))
            if height == 1:
                packet = None
                payouts = [(SATOSHIS, b"\x51")]
            elif height == 2:
                packet = Packet(height, network, bytes(32), plan)
                payouts = [(SATOSHIS, plan.members[0].script)]
            else:
                weights = frozen_weights(parent_header, parent_packet)
                payouts = [(amount, script) for script, amount in allocate(parent_packet.plan, weights, SATOSHIS)]
                packet = Packet(height, network, bytes(32), plan)
            outputs = ([(0, opreturn(packet))] if packet else []) + payouts
            if packet:
                outputs.append((0, mf01_script(bytes(32))))
            tag = b"CIRCLE011-SIGNET-" + bytes([height])
            if height == 3:
                base = make_unsigned(height, tip, timestamp, bits, outputs, tag, version)
                share = find_share(base, bits)
                share2 = find_share_after(base, bits, share + 1)
                source = source_id(network, block_header(base))
                packet = replace(packet, source=source, nonces=(share, share2))
                outputs[0] = (0, opreturn(packet))
                root = mf01_root(network, block_header(base), packet)
                outputs[-1] = (0, mf01_script(root))
                receipt["cases"]["source"] = {"canonical_unsigned_source": source.hex(),
                    "base_share_nonces": [share, share2], "base_header_prefix": block_header(base)[:76].hex(),
                    "mf01_root": root.hex(), "mf01_leaf_hashes": [leaf.hex() for _, leaf in mf01_leaves(network,block_header(base),packet)]}
            block = make_unsigned(height, tip, timestamp, bits, outputs, tag, version)
            good = sign_and_solve(block, challenge, key)
            if height == 3:
                signed_source = source_id(network, block_header(block))
                canonical = normalized_base(block, packet)
                reconstructed = source_id(network, block_header(canonical))
                assert reconstructed == packet.source, (reconstructed.hex(), packet.source.hex())
                receipt["cases"]["source"].update({
                    "reconstructed_from_signed_block": reconstructed.hex(),
                    "signed_candidate_header_source": signed_source.hex(),
                    "canonical_unsigned_witness_script_bytes": len(canonical.vtx[0].vout[-1].scriptPubKey),
                    "signed_witness_script_bytes": len(block.vtx[0].vout[-1].scriptPubKey),
                })
            if height in (2, 3):
                changed_scripts = {}
                if height == 2:
                    changed_scripts = {
                        "bad_magic": b"\x6a\x24MF02" + bytes(32),
                        "short_commitment": b"\x6a\x23MF01" + bytes(31),
                        "nonminimal_push": b"\x6a\x4c\x24MF01" + bytes(32),
                        "wrong_empty_root": mf01_script(b"\x01" + bytes(31)),
                    }
                else:
                    leaves = [leaf for _, leaf in mf01_leaves(network, block_header(base), packet)]
                    assert len(leaves) == 2
                    changed_scripts = {
                        "wrong_leaf_order": mf01_script(dh(b"\x01" + leaves[1] + leaves[0])),
                        "duplicated_leaf": mf01_script(dh(b"\x01" + leaves[0] + leaves[0])),
                        "root_bitflip": mf01_script(bytes([root[0] ^ 1]) + root[1:]),
                    }
                for case_name, changed_script in changed_scripts.items():
                    changed_outputs = list(outputs)
                    changed_outputs[-1] = (0, changed_script)
                    bad = sign_and_solve(make_unsigned(height, tip, timestamp, bits,
                                                       changed_outputs, tag, version), challenge, key)
                    patched_returns = [node.call("submitblock", bad["block"]) for node in nodes[:3]]
                    stock_return = nodes[3].call("submitblock", bad["block"])
                    expected_reason = "bad-mf01-root" if case_name in (
                        "wrong_empty_root", "wrong_leaf_order", "duplicated_leaf", "root_bitflip") else "bad-mf01-format"
                    reasons = [node_reasons(node, bad["hash"]) for node in nodes[:3]]
                    assert stock_return is None and patched_returns == [expected_reason] * 3, (
                        case_name, patched_returns, stock_return, reasons)
                    assert all(expected_reason in values for values in reasons)
                    assert all(node.call("getbestblockhash") == tip for node in nodes[:3])
                    stock_block = nodes[3].call("getblock", bad["hash"], 1)
                    assert stock_block["height"] == height and stock_block["hash"] == bad["hash"]
                    nodes[3].call("invalidateblock", bad["hash"])
                    assert nodes[3].call("getbestblockhash") == tip
                    receipt["cases"][case_name] = {
                        "hash": bad["hash"], "height": height, "stock_return": stock_return,
                        "stock_readback": {k: stock_block[k] for k in ("hash", "height", "confirmations")},
                        "patched_returns": patched_returns, "patched_reasons": reasons,
                        "expected_reason": expected_reason,
                        "coinbase_mf01_script_hex": changed_script.hex(),
                    }
                    (output / (case_name + ".hex")).write_text(bad["block"] + "\n")
            if height == 4:
                mutated = list(outputs)
                assert len(mutated) == 4 and mutated[1][0] >= 1
                mutated[1] = (mutated[1][0] - 1, mutated[1][1])
                mutated[2] = (mutated[2][0] + 1, mutated[2][1])
                altered = sign_and_solve(make_unsigned(height, tip, timestamp, bits, mutated, tag, version), challenge, key)
                (output / "altered-block4.hex").write_text(altered["block"] + "\n")
                patched = [node.call("submitblock", altered["block"]) for node in nodes[:3]]
                stock = nodes[3].call("submitblock", altered["block"])
                reasons = [node_reasons(node, altered["hash"]) for node in nodes[:3]]
                assert stock is None and all(isinstance(value, str) and value.startswith("bad-mf-") for value in patched), (patched, stock, reasons)
                assert all("bad-mf-payout-amount" in values for values in reasons), reasons
                assert nodes[3].call("getbestblockhash") == altered["hash"]
                stock_readback = nodes[3].call("getblock", altered["hash"], 1)
                assert stock_readback["hash"] == altered["hash"] and stock_readback["height"] == height
                assert stock_readback["confirmations"] == 1
                nodes[3].call("invalidateblock", altered["hash"])
                receipt["cases"]["conserved_total_payout_change"] = {
                    "hash": altered["hash"], "patched_returns": patched, "patched_reasons": reasons,
                    "stock_return": stock, "stock_accepted": True,
                    "stock_getblock": {field: stock_readback[field] for field in ("hash", "height", "confirmations")},
                    "total_sats": sum(amount for amount, _ in mutated)}
            answers = [node.call("submitblock", good["block"]) for node in nodes]
            assert answers == [None] * 4, (height, answers, good["hash"])
            assert all(node.call("getbestblockhash") == good["hash"] for node in nodes)
            readbacks = [node.call("getblock", good["hash"], 1) for node in nodes]
            assert all(value["hash"] == good["hash"] and value["height"] == height and
                       value["confirmations"] == 1 for value in readbacks)
            parent_packet = packet
            parent_header = bytes.fromhex(good["header"])
            tip = good["hash"]
            receipt["cases"]["block" + str(height)] = {"hash": tip, "height": height,
                "returns": answers,
                "getblock_readbacks": [{field: value[field] for field in ("hash", "height", "confirmations")}
                                       for value in readbacks],
                "nonce": good["nonce"], "bits": template["bits"],
                "signet_signature_bytes": good["signet_signature_bytes"],
                "witness_script_bytes": good["witness_script_bytes"], "coinbase_outputs": len(outputs) + 1,
                "payout_sats": sum(amount for amount, _ in payouts)}
            (output / ("block" + str(height) + ".hex")).write_text(good["block"] + "\n")
            print("accepted", height, tip, flush=True)
        assert receipt["cases"]["conserved_total_payout_change"]["stock_accepted"]
        receipt["final_heights"] = [node.call("getblockcount") for node in nodes]
        receipt["final_tips"] = [node.call("getbestblockhash") for node in nodes]
        receipt["observed_peer_counts"] = [node.call("getconnectioncount") for node in nodes]
        assert receipt["final_heights"] == [4] * 4 and receipt["final_tips"] == [tip] * 4
        assert receipt["observed_peer_counts"] == [0] * 4
        receipt["status"] = "PASS_MF01_LAB_BRIDGE_SIGNED_SIGNET"
        (output / "RESULT.json").write_text(json.dumps(receipt, indent=2) + "\n")
        print(json.dumps({"status": receipt["status"], "tip": tip, "result": str(output / "RESULT.json")}))
    except Exception as error:
        receipt["status"] = "ERROR"
        receipt["error"] = repr(error)
        (output / "RESULT.json").write_text(json.dumps(receipt, indent=2) + "\n")
        raise
    finally:
        for node in nodes:
            node.stop()


if __name__ == "__main__":
    main()
