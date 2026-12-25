#!/usr/bin/env python3
"""Native Core 28.1 custom-signet P2P relay and admission differential.

The signed, solved blocks are exact outputs from signet_002. A fresh node
network receives each block at one entry point. Each other node must reach
the expected tip through P2P, or record a consensus rejection after receipt.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import socket
import subprocess
import time
import urllib.error
import urllib.request

HERE = Path(__file__).resolve().parent
CHALLENGE = "2102fe8d1eb1bcb3432b1db5833ff5f2226d9cb5e65cee430558c18ed3a3c86ce1afac"
NAMES = ("patched0", "patched1", "patched2", "stock")


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def block_hash(raw_hex: str) -> str:
    header = bytes.fromhex(raw_hex[:160])
    assert len(header) == 80
    return hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1].hex()


def await_value(label: str, get, predicate, seconds: float = 30):
    end = time.monotonic() + seconds
    last = None
    while time.monotonic() < end:
        try:
            last = get()
            if predicate(last):
                return last
        except (RuntimeError, ConnectionError, OSError):
            pass
        time.sleep(.05)
    raise AssertionError((label, last))


class Node:
    def __init__(self, index: int, directory: Path, binary: Path):
        self.index, self.path, self.binary = index, directory, binary
        self.p2p, self.rpc = free_port(), free_port()
        self.process = None
        self.console = None

    def start(self):
        self.path.mkdir(parents=True, exist_ok=False)
        args = [str(self.binary), "-signet", "-signetchallenge=" + CHALLENGE,
                "-datadir=" + str(self.path), "-port=" + str(self.p2p),
                "-rpcport=" + str(self.rpc), "-server=1", "-listen=1",
                "-bind=127.0.0.1", "-connect=0", "-dnsseed=0",
                "-fixedseeds=0", "-discover=0", "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1", "-dbcache=24", "-par=1",
                "-assumevalid=0", "-checklevel=4", "-checkblocks=0",
                "-debug=net", "-debug=validation", "-debug=bench",
                "-logtimestamps=0", "-printtoconsole=0"]
        self.console = (self.path / "process.log").open("wb")
        self.process = subprocess.Popen(args, stdout=self.console, stderr=subprocess.STDOUT)
        for _ in range(400):
            if self.process.poll() is not None:
                raise RuntimeError((self.path / "process.log").read_text()[-3000:])
            try:
                return self.call("getblockchaininfo")
            except (RuntimeError, ConnectionError, OSError, ValueError):
                time.sleep(.05)
        raise RuntimeError((self.path, "start timeout"))

    def call(self, method: str, *params):
        cookie = (self.path / "signet/.cookie").read_text().strip()
        body = json.dumps({"jsonrpc": "2.0", "id": self.index,
                           "method": method, "params": list(params)}).encode()
        req = urllib.request.Request("http://127.0.0.1:" + str(self.rpc), body,
                                     {"Content-Type": "application/json",
                                      "Authorization": "Basic " + base64.b64encode(cookie.encode()).decode()})
        try:
            with urllib.request.urlopen(req, timeout=30) as response:
                result = json.loads(response.read())
        except urllib.error.HTTPError as error:
            result = json.loads(error.read())
        if result.get("error"):
            raise RuntimeError({"method": method, "error": result["error"]})
        return result["result"]

    def debug_lines(self, blockhash: str) -> list[str]:
        path = self.path / "signet/debug.log"
        if not path.exists():
            return []
        return [line for line in path.read_text(errors="replace").splitlines()
                if blockhash in line or "bad-mf01-carry" in line][-30:]

    def peers(self):
        return [{k: p[k] for k in ("id", "addr", "inbound", "version", "subver")
                 if k in p} for p in self.call("getpeerinfo")]

    def stop(self):
        if self.process and self.process.poll() is None:
            try:
                self.call("stop")
                self.process.wait(timeout=20)
            except Exception:
                self.process.terminate()
                self.process.wait(timeout=5)
        if self.console:
            self.console.close()


def connect(central: Node, receivers: list[Node]):
    for node in receivers:
        central.call("addnode", "127.0.0.1:" + str(node.p2p), "onetry")
    def ready(peers, count):
        return (len(peers) == count and
                all(p.get("version", 0) > 0 and p.get("subver") for p in peers))
    await_value("outbound handshakes", central.peers,
                lambda peers: ready(peers, len(receivers)))
    for node in receivers:
        await_value("inbound handshake " + str(node.index), node.peers,
                    lambda peers: ready(peers, 1))
    return {NAMES[node.index]: node.peers() for node in [central] + receivers}


def submit_and_wait(producer: Node, receivers: list[Node], raw: str, height: int):
    expected = block_hash(raw)
    answer = producer.call("submitblock", raw)
    assert answer is None, (height, answer)
    observed = {}
    for node in [producer] + receivers:
        await_value("P2P tip " + NAMES[node.index], lambda n=node: n.call("getbestblockhash"),
                    lambda value: value == expected)
        block = node.call("getblock", expected, 1)
        assert block["hash"] == expected and block["height"] == height
        observed[NAMES[node.index]] = {
            "tip": node.call("getbestblockhash"), "height": node.call("getblockcount"),
            "getblock": {k: block[k] for k in ("hash", "height", "confirmations")},
        }
    return {"hash": expected, "producer_submitblock": answer, "nodes": observed}


def phase(directory: Path, patched: Path, stock: Path, fixture: dict, negative: bool):
    nodes = [Node(i, directory / NAMES[i], patched if i < 3 else stock) for i in range(4)]
    result = {"mode": "altered_carry" if negative else "valid_relay", "blocks": {}}
    try:
        for node in nodes:
            node.start()
        genesis = nodes[0].call("getblockhash", 0)
        assert all(node.call("getblockhash", 0) == genesis for node in nodes)
        result["genesis"] = genesis
        if negative:
            producer, receivers = nodes[3], nodes[:3]
        else:
            producer, receivers = nodes[0], nodes[1:]
        result["handshakes_before_blocks"] = connect(producer, receivers)
        for height in range(1, 6 if negative else 7):
            result["blocks"]["block" + str(height)] = submit_and_wait(
                producer, receivers, fixture["block" + str(height)], height)
            print(result["mode"], "accepted", height, flush=True)
        if negative:
            raw = fixture["vault_root_bitflip"]
            altered = block_hash(raw)
            result["altered_block_hash"] = altered
            result["handshakes_before_altered"] = {NAMES[n.index]: n.peers() for n in nodes}
            answer = producer.call("submitblock", raw)
            assert answer is None
            await_value("stock altered tip", lambda: producer.call("getbestblockhash"),
                        lambda value: value == altered)
            stock_readback = producer.call("getblock", altered, 1)
            assert stock_readback["height"] == 6
            reasons = {}
            for node in receivers:
                lines = await_value(
                    "patched P2P rejection " + NAMES[node.index],
                    lambda n=node: n.debug_lines(altered),
                    lambda lines: any(re.search(
                        r"MineFieldVerify hash=" + re.escape(altered) +
                        r"[^\n]*reason=bad-mf01-carry", line) for line in lines),
                    seconds=45)
                assert node.call("getblockcount") == 5
                assert node.call("getbestblockhash") == block_hash(fixture["block5"])
                reasons[NAMES[node.index]] = {"reason": "bad-mf01-carry",
                    "height": 5, "tip": node.call("getbestblockhash"), "debug": lines}
            result["altered"] = {
                "stock_submitblock": answer,
                "stock_getblock": {k: stock_readback[k] for k in ("hash", "height", "confirmations")},
                "patched_rejections": reasons,
                "peers_after_rejection": {NAMES[n.index]: n.peers() for n in nodes}}
        result["final_heights"] = {NAMES[n.index]: n.call("getblockcount") for n in nodes}
        result["final_tips"] = {NAMES[n.index]: n.call("getbestblockhash") for n in nodes}
        result["status"] = "PASS"
        return result
    finally:
        for node in nodes:
            node.stop()
        result["processes_stopped"] = all(n.process is None or n.process.poll() is not None
                                          for n in nodes)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--patched", type=Path, required=True)
    parser.add_argument("--stock", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, default=HERE / "fixtures")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    fixture = {name: (args.fixtures / (name + ".hex")).read_text().strip()
               for name in ("block1", "block2", "block3", "block4", "block5", "block6", "vault_root_bitflip")}
    result = {"schema": "minefield.circle013.mf01-mixed-connected-signet.v1",
              "network": "isolated custom P2PK signet",
              "challenge": CHALLENGE, "public_peers": 0,
              "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "patched_binary_sha256": hashlib.sha256(args.patched.read_bytes()).hexdigest(),
              "stock_binary_sha256": hashlib.sha256(args.stock.read_bytes()).hexdigest(),
              "fixtures": {name: {"sha256": hashlib.sha256(
                  (args.fixtures / (name + ".hex")).read_bytes()).hexdigest(),
                  "blockhash": block_hash(raw)} for name, raw in fixture.items()},
              "phases": {}}
    try:
        result["phases"]["valid"] = phase(
            output / "valid", args.patched, args.stock, fixture, False)
        result["phases"]["altered"] = phase(
            output / "altered", args.patched, args.stock, fixture, True)
        assert all(p["status"] == "PASS" and p["processes_stopped"]
                   for p in result["phases"].values())
        result["status"] = "PASS_MF01_MIXED_Q64_CONNECTED_RELAY"
    except Exception as error:
        result["status"] = "ERROR"
        result["error"] = repr(error)
        raise
    finally:
        (output / "RESULT.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps({"status": result["status"], "result": str(output / "RESULT.json")}),
              flush=True)


if __name__ == "__main__":
    main()
