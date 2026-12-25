# Exact testnet4 block: local stock Core branch validation

The exact 179-byte JOB-15 block targets testnet4 height 167,276. Its SHA256d header is `0000000043772c33e40244cf2ebb6148d8c1bc929ec2cdda890012cce83864a7`, extending `0000000041110979b0f0c55e0f8ce327243d1cebd5d4bbb3c95721462ffc4bfe`. Run `python3 verify_job15.py` to check the full block bytes, parent, nBits target, BIP34 coinbase, transaction and Merkle root against `JOB-15.receipt.json`.

Unmodified Core 32.1 loaded and verified its official height-150,000 AssumeUTXO snapshot. At the relay window its active tip was on an equal-work fork. The direct native worker therefore skipped submission against the mismatched parent. A later side-branch `submitblock` returned `inconclusive`, and an explicit local `preciousblock` selected the exact candidate. Core then reported active height 167,276, one transaction, and one local confirmation. The background historical chainstate was still validating. Public peer and explorer readback has not confirmed this block; the receipt records the local operator branch choice separately from the public P2P send.

The `JOB-15.block.hex` and `JOB-15.receipt.json` files hold the complete proof object and stock-node observations. This result establishes local stock Core contextual acceptance of the exact testnet4 block. Public propagation remains the next network gate.
