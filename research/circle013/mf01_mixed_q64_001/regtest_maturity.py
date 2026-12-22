#!/usr/bin/env python3
"""Stock Core coinbase maturity and BIP360-shaped witness control."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from io import BytesIO
from pathlib import Path

import mf01_bridge_journey as legacy
from mixed_journey import h, p2mr, tapleaf

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(legacy.CORE_SOURCE / "test/functional"))
from test_framework.address import ADDRESS_BCRT1_P2WSH_OP_TRUE, program_to_witness
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import CScript


class RegNode:
    def __init__(self, path: Path, binary: Path):
        self.path,self.binary=path,binary
        self.rpc_port,self.p2p_port=legacy.free_port(),legacy.free_port()
        self.process=None

    def start(self):
        self.path.mkdir(parents=True,exist_ok=False)
        self.log=(self.path/"process.log").open("wb")
        args=[str(self.binary),"-regtest","-datadir="+str(self.path),
              "-port="+str(self.p2p_port),"-rpcport="+str(self.rpc_port),
              "-server=1","-listen=0","-connect=0","-dnsseed=0",
              "-rpcbind=127.0.0.1","-rpcallowip=127.0.0.1",
              "-printtoconsole=0","-dbcache=24"]
        self.process=subprocess.Popen(args,stdout=self.log,stderr=subprocess.STDOUT)
        for _ in range(500):
            if self.process.poll() is not None:
                raise RuntimeError((self.path/"process.log").read_text()[-2000:])
            try:
                if self.call("getblockcount")==0:return
            except (ConnectionError,OSError,FileNotFoundError,RuntimeError):pass
            time.sleep(.05)
        raise RuntimeError("regtest startup timeout")

    def call(self, method: str, *params):
        cookie=(self.path/"regtest/.cookie").read_text().strip()
        body=json.dumps({"jsonrpc":"2.0","id":"mf01-maturity",
                         "method":method,"params":list(params)}).encode()
        req=urllib.request.Request("http://127.0.0.1:"+str(self.rpc_port),body,
              {"Content-Type":"application/json",
               "Authorization":"Basic "+base64.b64encode(cookie.encode()).decode()})
        try:
            with urllib.request.urlopen(req,timeout=60) as response:
                answer=json.loads(response.read())
        except urllib.error.HTTPError as error:
            answer=json.loads(error.read())
        if answer.get("error"):
            raise RuntimeError({"method":method,"error":answer["error"]})
        return answer["result"]

    def stop(self):
        if self.process and self.process.poll() is None:
            try:self.call("stop");self.process.wait(timeout=15)
            except Exception:self.process.terminate();self.process.wait(timeout=5)
        if hasattr(self,"log"):self.log.close()


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--stock",type=Path,default=legacy.RUNTIME/"bin/bitcoind-28.1-unmodified")
    parser.add_argument("--mixed-receipt",type=Path,required=True)
    args=parser.parse_args()
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    node=RegNode(output/"stock",args.stock)
    receipt={"schema":"minefield.mf01-stock-maturity-control.v1",
             "stock_binary_sha256":hashlib.sha256(args.stock.read_bytes()).hexdigest(),
             "source_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    try:
        node.start()
        preimage=h(b"MF01/LabVaultSecret/v1\0")
        lock_hash=h(preimage)
        mixed=json.loads(args.mixed_receipt.read_text())
        assert mixed["mixed"]["vault_lock"]==lock_hash.hex()
        carry_root=bytes.fromhex(mixed["q64"]["carry_root"])
        leaf=b"\xa8\x20"+lock_hash+b"\x88\x20"+carry_root+b"\x75\x51"
        vault_script=b"\x52\x20"+tapleaf(leaf)
        assert vault_script.hex()==mixed["q64"]["vault_script"]
        address=program_to_witness(2,vault_script[2:])
        block1_hash=node.call("generatetoaddress",1,address)[0]
        block1=node.call("getblock",block1_hash,2)
        coinbase=block1["tx"][0]
        vault_vout=next(v["n"] for v in coinbase["vout"]
                        if v["scriptPubKey"]["hex"]==vault_script.hex())
        vault_sats=5_000_000_000
        tx=CTransaction()
        tx.version=2
        tx.vin=[CTxIn(COutPoint(int(coinbase["txid"],16),vault_vout),b"",0xffffffff)]
        dest=bytes.fromhex("0020"+h(b"\x51").hex())
        tx.vout=[CTxOut(vault_sats-1000,CScript(dest))]
        tx.wit.vtxinwit=[CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack=[preimage,leaf,b"\xc1"]
        tx.rehash()
        raw=tx.serialize().hex()
        try:
            early=node.call("generateblock",ADDRESS_BCRT1_P2WSH_OP_TRUE,[raw])
        except RuntimeError as error:
            early=str(error)
        assert node.call("getblockcount")==1,early
        assert "premature-spend-of-coinbase" in early,early
        node.call("generatetoaddress",99,ADDRESS_BCRT1_P2WSH_OP_TRUE)
        assert node.call("getblockcount")==100
        mature=node.call("generateblock",ADDRESS_BCRT1_P2WSH_OP_TRUE,[raw])
        assert node.call("getblockcount")==101
        included=node.call("getblock",mature["hash"],2)
        assert len(included["tx"])==2 and included["tx"][1]["txid"]==tx.hash
        assert node.call("gettxout",coinbase["txid"],vault_vout) is None
        receipt.update({"network":"stock Core 28.1 regtest","vault_height":1,
                        "vault_block":block1_hash,"vault_txid":coinbase["txid"],
                        "vault_vout":vault_vout,"vault_script":vault_script.hex(),
                        "tapleaf_script":leaf.hex(),"control_block":"c1",
                        "spend_txid":tx.hash,"spend_raw_hex":raw,
                        "early_reject":early,"early_height":1,
                        "mature_height":101,"mature_block":mature["hash"],
                        "included_txid":included["tx"][1]["txid"],
                        "vault_unspent_after_spend":False,
                        "status":"PASS_STOCK_COINBASE_MATURITY_AND_V2_WITNESS"})
        print(json.dumps({"status":receipt["status"],"result":str(output/"RESULT.json")}))
    except Exception as error:
        receipt["status"]="ERROR";receipt["error"]=repr(error)
        raise
    finally:
        node.stop()
        receipt["process_stopped"]=node.process is None or node.process.poll() is not None
        (output/"RESULT.json").write_text(json.dumps(receipt,indent=2)+"\n")


if __name__=="__main__":main()
