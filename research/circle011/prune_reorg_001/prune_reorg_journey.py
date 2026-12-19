#!/usr/bin/env python3
"""Private CIRCLE011 continuation: actual pruned Core chain, recent fork, and source replay.

Failure modes checked: (1) the parent ledger is unavailable after pruning old
blocks, (2) restart loses the active source, (3) an alternate branch reuses an
orphan's source, and (4) a pruned validator follows an ordinary valid reorg.
This lab does not test assumeutxo snapshot import or a deep reorg below pruneheight.
"""
from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
ROOT = next((path for path in (
    HERE / "CIRCLE010-consensus",
    HERE.parent.parent / "circle010" / "consensus",
) if (path / "raw" / "WORK_FIXTURE.json").exists()), None)
if ROOT is None:
    raise RuntimeError("CIRCLE010 runtime package or private research/circle010/consensus is required")
sys.path.insert(0, str(ROOT / "source"))

from inherited_core_net import Node, RpcError  # noqa: E402
from blocks import next_block, qualified, record_from_rpc  # noqa: E402
from field_codec import packet_from_json  # noqa: E402

BIN = Path(os.environ.get("MINEFIELD_CORE_BIN", str(ROOT / "bin" / "bitcoind-circle010")))
if not BIN.is_file():
    raise RuntimeError("Set MINEFIELD_CORE_BIN to the patched Bitcoin Core 28.1 binary")
OUT = HERE / "prune_reorg_run"
RESULT = HERE / "PRUNE_REORG_RESULT.json"


class LabNode(Node):
    def __init__(self, idx: int, path: Path, prune: bool):
        super().__init__(idx, path)
        self.prune = prune

    def start(self):
        self.path.mkdir(parents=True, exist_ok=True)
        args = [str(BIN), "-regtest", f"-datadir={self.path}",
                f"-port={self.p2p}", f"-rpcport={self.rpcport}", "-server=1",
                "-listen=1", "-bind=127.0.0.1", "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1", "-connect=0", "-dnsseed=0",
                "-fixedseeds=0", "-discover=0", "-dbcache=24", "-par=1",
                "-assumevalid=0", "-printtoconsole=0", "-logtimestamps=0",
                "-prune=550" if self.prune else "-txindex=1"]
        if self.prune:
            args.append("-fastprune=1")
        self.console = (self.path / "process.log").open("ab")
        self.proc = subprocess.Popen(args, stdout=self.console, stderr=self.console)
        for _ in range(400):
            if self.proc.poll() is not None:
                raise RuntimeError((self.path / "process.log").read_text()[-4000:])
            try:
                self.call("getblockchaininfo")
                return
            except Exception:
                time.sleep(.025)
        raise RuntimeError("Core startup deadline")


def submit(node: LabNode, record: dict):
    answer = node.call("submitblock", record["block"])
    assert answer in (None, "duplicate"), (node.idx, record["height"], answer)
    assert node.call("getbestblockhash") == record["hash"]


def wait_tip(node: LabNode, tip: str):
    for _ in range(250):
        if node.call("getbestblockhash") == tip:
            return
        time.sleep(.04)
    raise AssertionError(("tip sync", node.idx, tip, node.call("getbestblockhash")))


def connect(a: LabNode, b: LabNode):
    a.call("addnode", f"127.0.0.1:{b.p2p}", "onetry")
    for _ in range(100):
        if a.call("getconnectioncount") and b.call("getconnectioncount"):
            return
        time.sleep(.05)
    raise AssertionError("P2P connection deadline")


def disconnect(a: LabNode, b: LabNode):
    for n in (a, b):
        for peer in n.call("getpeerinfo"):
            try:
                n.call("disconnectnode", "", peer["id"])
            except RpcError:
                pass
    for _ in range(100):
        if a.call("getconnectioncount") == b.call("getconnectioncount") == 0:
            return
        time.sleep(.04)
    raise AssertionError("P2P partition deadline")


def branch(node: LabNode, head: dict, plan, label: str, length: int):
    records = []
    for i in range(length):
        tag = f"CIRCLE011-{label}-{i}".encode()
        base = next_block(head, plan, (), tag)
        work = qualified(base, 8)
        block = next_block(head, plan, work, tag)
        submit(node, block)
        records.append(block)
        head = block
    return records


def main():
    assert not RESULT.exists() and not OUT.exists(), "Fresh run only: preserve earlier evidence"
    archival = LabNode(0, OUT / "archival", False)
    pruned = LabNode(1, OUT / "pruned", True)
    record = {"schema": "minefield.circle011.prune-reorg.v1",
              "source": "CIRCLE010 patched Bitcoin Core 28.1 runtime, private regtest activation at height 2",
              "tests": {}}
    try:
        archival.start()
        pruned.start()
        fixture = json.loads((ROOT / "raw" / "WORK_FIXTURE.json").read_text())
        for block in fixture["blocks"]:
            submit(archival, block)
            submit(pruned, block)
        assert pruned.call("getblockchaininfo")["pruned"]
        connect(archival, pruned)
        # -fastprune on regtest uses small block files. A sufficiently long chain
        # permits RPC pruning of source blocks while keeping the 288-block horizon.
        for _ in range(6):
            archival.call("generatetodescriptor", 100, "raw(51)")
        tip = archival.call("getbestblockhash")
        wait_tip(pruned, tip)
        height = pruned.call("getblockcount")
        assert height == 604, height
        prune_request = height - 288
        pruned.call("pruneblockchain", prune_request)
        info = pruned.call("getblockchaininfo")
        old_hash = pruned.call("getblockhash", 2)
        try:
            pruned.call("getblock", old_hash, 0)
            old_body_missing = False
        except RpcError:
            old_body_missing = True
        assert old_body_missing and info["pruneheight"] > 2, info
        record["tests"]["actual_prune"] = {
            "height": height, "pruneheight": info["pruneheight"],
            "historical_height_2_body_unavailable": old_body_missing,
            "current_tip": tip,
        }
        # Both the last source block and the child payout must validate after
        # old ancestors are absent. The pruned node constructs the candidate.
        parent = record_from_rpc(pruned, tip)
        plan = packet_from_json(fixture["blocks"][2]["packet"]).plan
        base = next_block(parent, plan, (), b"CIRCLE011-PRUNED-SOURCE")
        work = qualified(base, 16)
        source = next_block(parent, plan, work, b"CIRCLE011-PRUNED-SOURCE")
        submit(pruned, source)
        wait_tip(archival, source["hash"])
        child = next_block(source, plan, (), b"CIRCLE011-PRUNED-SETTLE")
        submit(pruned, child)
        wait_tip(archival, child["hash"])
        record["tests"]["frontier_and_payout"] = {
            "source_height": source["height"], "qualified_shares": len(work),
            "source": source["hash"], "settlement": child["hash"],
            "two_node_tip_match": True,
        }
        pruned.stop()
        pruned.start()
        connect(archival, pruned)
        wait_tip(pruned, child["hash"])
        record["tests"]["restart"] = {
            "pruned_tip": pruned.call("getbestblockhash"),
            "pruneheight": pruned.call("getblockchaininfo")["pruneheight"],
        }
        disconnect(archival, pruned)
        a = branch(archival, child, plan, "A", 2)
        b = branch(pruned, child, plan, "B", 3)
        connect(archival, pruned)
        wait_tip(archival, b[-1]["hash"])
        assert archival.call("getblockheader", a[-1]["hash"])["confirmations"] == -1
        assert pruned.call("getblockheader", a[-1]["hash"])["confirmations"] == -1
        displaced = packet_from_json(a[0]["packet"])
        candidate = next_block(b[-1], plan, displaced.nonces, b"CIRCLE011-RELOCATED")
        altered = next_block(b[-1], plan, displaced.nonces, b"CIRCLE011-RELOCATED",
                             packet_override=replace(packet_from_json(candidate["packet"]),
                                                     source=displaced.source))
        verdicts = [n.call("submitblock", altered["block"]) for n in (archival, pruned)]
        assert verdicts == ["bad-mf-source", "bad-mf-source"], verdicts
        record["tests"]["recent_reorg_and_cross_branch"] = {
            "old_branch": [x["hash"] for x in a],
            "new_branch": [x["hash"] for x in b],
            "both_active_tip": b[-1]["hash"],
            "altered_block": altered["hash"],
            "invalid_reasons": verdicts,
        }
        record["status"] = "PASS_ACTUAL_PRUNE_FRONTIER_RESTART_REORG"
    except Exception:
        record["status"] = "FAIL"
        record["traceback"] = traceback.format_exc()
        raise
    finally:
        for node in (archival, pruned):
            node.stop()
        record["processes_stopped"] = all(n.proc is None or n.proc.poll() is not None for n in (archival, pruned))
        RESULT.write_text(json.dumps(record, indent=2) + "\n")
        print(json.dumps(record, indent=2), flush=True)


if __name__ == "__main__":
    main()
