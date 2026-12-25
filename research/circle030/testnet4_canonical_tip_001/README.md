# circle030: canonical testnet4 tip continuation

This run builds a height-167,327 block on the branch that public testnet4 peers served at height 167,326. A public peer supplied the exact 267-byte witness block `000000000f7355308682e7fe51293fde21128f3e68b7ceaeabc1f28cc5acba97`. Stock Core held the same bytes as a valid side block. Its time `1797748534` permits a minimum-difficulty child at `1797749735`, with compact target `1d00ffff`.

The Apple M1 Vessel80 job at private particleaccelerator revision `693f69e4098ab62cc23fc6a09cde0e4417e33ce7` bound 4,194,304 native roots to BIP34 coinbase transactions. Its fused pass took 132.8174 ms and emitted 1,024 headers. Exact SHA256d checks on those headers found zero public target hits; the decode, uncompute, and restore error counts were zero. The native coordinate rate describes its represented domain. Exact Bitcoin target checks are counted separately.

An exact nonce continuation on one emitted root checked 1,420,741,014 positions and found `00000000a82729ae00e045cc6135467dd5443166b541bb4d16ca20a22bc17bf5`. The 155-byte block contains one BIP34 height-167,327 coinbase and time `1797749735`. The parent link, Merkle root, and Bitcoin target pass independent saved checks.

At the public time window, eight connected testnet4 peers each requested the exact witness block by `getdata`. The P2P worker sent the full 155-byte block to all eight. Five later full-block readback rounds returned no exact block. Stock Core returned `inconclusive` for `submitblock`, stored the exact block at height 167,327, and marked it as a side branch with confirmations −1. The peer request and send prove public network submission; external storage and active-chain adoption remain open.

Run `python3 verify_saved.py` in this directory. It checks the external parent, all 1,024 emitted Merkle roots and exact hashes, the target-valid winner, the Core side-block readback, and eight peer requests and sends. `RESULT.json` records the observed gates. `NATIVE-FULL.json`, `EXACT-CANDIDATE.json`, `PARENT-P2P.json`, `BLOCK.hex`, `CORE-READBACK.json`, and `PEER-P2P.json` preserve the run. The private Vessel80 source and binary stay in particleaccelerator.
