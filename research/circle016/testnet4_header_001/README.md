# CIRCLE016 — exact testnet4 header in stock Core

The 179-byte testnet4 block at height 167264 has an exact header receipt from unmodified Bitcoin Core 28.1. The 80-byte header hashes to `00000000ef7c352041c9acd40a9d18da0b4c881f95697cd74bbc0c505c4c0302`, below its `1d00ffff` target. It links to the observed height-167263 parent. The block contains one BIP34 coinbase transaction with a 5,000,000,000 sat output; its transaction ID matches the header Merkle root.

On M6, `submitheader` returned `null` with exit code zero. `getblockheader` then indexed this hash at height 167264 with `confirmations: -1`. The stock node was in initial block download, with 53,934 blocks and 167,264 headers at readback. This establishes contextual header acceptance and indexing through the stock header path.

M1 sent the exact 179-byte block as a direct P2P `block` message to three peers at 20:13:45.003 UTC. M6 sent it to five more peers at 20:13:45.102 UTC. Checked peers returned competing children of the same parent, and both public explorer queries returned 404 for this hash. Public full-block acceptance and active-chain inclusion remain open. The stock node has not run `submitblock` on this candidate.

Run `python3 research/circle016/testnet4_header_001/verify.py` from the repository root. It recomputes the parent and candidate hashes, target check, coinbase height and payout, and Merkle root from the [exact bytes](fixtures/block-167264.hex). The [result](RESULT.json) and [stock Core readback](fixtures/stock-header-10.json) bind the shareable bytes to frozen private receipts at `colonytech/particleaccelerator` commit `b943e8ac821f2c7819e7c4da4c3f01e1beebf1c9`. The next live-height run must add stock full-block acceptance and independent propagation readback.
