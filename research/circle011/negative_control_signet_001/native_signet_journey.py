#!/usr/bin/env python3
"""Private test: five unmodified Bitcoin Core nodes on an isolated OP_TRUE custom signet.
Native signet transport/reorg validation fixture. It DOES NOT implement MineField's rule.
"""
import json
import os
import subprocess
from test_framework.messages import CBlockHeader, from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.blocktools import create_block, create_coinbase, add_witness_commitment

class MinefieldSignetJourney(BitcoinTestFramework):
    def set_test_params(self):
        self.chain='signet'
        self.num_nodes=5
        self.setup_clean_chain=True
        self.extra_args=[['-signetchallenge=51','-discover=0','-dnsseed=0'] for _ in range(self.num_nodes)]

    def setup_network(self):
        self.setup_nodes()
        for i in range(1,5):self.connect_nodes(0,i)

    def mine(self,node,count):
        mined=[]
        for _ in range(count):
            template=node.getblocktemplate({"rules":["signet","segwit"]})
            block=create_block(tmpl=template,coinbase=create_coinbase(template["height"]))
            add_witness_commitment(block)
            rawhead=CBlockHeader.serialize(block).hex()
            solved=subprocess.run(["/mnt/data/minefield-next-lab/bitcoin-28.1/src/bitcoin-util","grind",rawhead],capture_output=True,text=True,check=True,timeout=90)
            solvedhead=from_hex(CBlockHeader(),solved.stdout.strip())
            block.nNonce=solvedhead.nNonce
            block.rehash()
            response=node.submitblock(block.serialize().hex())
            assert response is None, ("block rejection",response)
            mined.append(block.hash)
        return mined

    def run_test(self):
        result={'schema':'minefield.circle011.custom-signet-native.v1','network':'custom isolated OP_TRUE signet','binary_version':self.nodes[0].getnetworkinfo()['subversion'],'number_of_unmodified_nodes':5,'minefield_consensus_rule_active':False,'cases':{}}
        self.mine(self.nodes[0],3)
        self.sync_blocks()
        head=self.nodes[0].getbestblockhash()
        assert all(x.getbestblockhash()==head for x in self.nodes)
        result['cases']['signet_five_nodes_initial']={'height':3,'tip':head,'agree':True}
        self.stop_node(4)
        self.mine(self.nodes[0],2)
        self.sync_blocks(self.nodes[:4])
        assert_equal(self.nodes[0].getblockcount(),5)
        self.start_node(4)
        self.connect_nodes(0,4)
        self.sync_blocks()
        head=self.nodes[0].getbestblockhash()
        assert all(x.getbestblockhash()==head for x in self.nodes)
        result['cases']['offline_node_catchup']={'height':5,'tip':head,'agree':True}
        # Isolate one producer; it mines a competing branch while connected peers extend the other.
        self.disconnect_nodes(0,1)
        self.mine(self.nodes[1],1)
        losing=self.nodes[1].getbestblockhash()
        self.mine(self.nodes[0],2)
        winning=self.nodes[0].getbestblockhash()
        assert losing!=winning
        self.connect_nodes(0,1)
        self.sync_blocks()
        assert all(x.getbestblockhash()==winning for x in self.nodes)
        assert_equal(self.nodes[1].getblockcount(),7)
        result['cases']['competing_branch_reorg']={'height':7,'orphan_tip':losing,'accepted_tip':winning,'agree':True}
        # Persistence through native restart.
        for i in range(5):self.restart_node(i)
        for i in range(1,5):self.connect_nodes(0,i)
        self.sync_blocks()
        assert all(x.getbestblockhash()==winning for x in self.nodes)
        result['cases']['restart_persistence']={'height':7,'tip':winning,'agree':True}
        result['status']='PASS_UNMODIFIED_CUSTOM_SIGNET_BASELINE'
        target='/mnt/data/minefield-next-lab/CIRCLE011-NEGATIVE-CONTROL-SIGNET-001/NATIVE_SIGNET_RESULT.json'
        with open(target,'w') as f:json.dump(result,f,indent=2)
        self.log.info('MINEFIELD_NATIVE_RESULT='+json.dumps(result,sort_keys=True))
if __name__=='__main__':MinefieldSignetJourney(__file__).main()
