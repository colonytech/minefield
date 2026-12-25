# CIRCLE015 — exact SHA256d regtest blocks

Two complete 240-byte blocks from the native particle engine reached unmodified Bitcoin Core 28.1 on isolated regtest. Core returned `null` from `submitblock` and reported each block as its height-one tip in a fresh node. The first run covered 65,536 distinct 80-byte headers and recorded 270 group minima with an eight-bit zero prefix. The nested selector covered 16, 256, and 4,096 distinct headers at depths one, two, and three. Its output witness came from an XOR copy; reverse recomputation cleared the recorded SHA, count, and traversal scratch. The public [receipt](RESULT.json) binds the source and stock-node results held in private `colonytech/particleaccelerator`.

| Path | Exact headers | Measured time | Accepted block |
| --- | ---: | ---: | --- |
| Grouped SHA256d search | 65,536 | 22.8 ms host elapsed, including launch | `00035ef8c41b…57101a7` |
| Nested depth 1 | 16 | 15.335 ms GPU | Same fixture as depth 3 |
| Nested depth 2 | 256 | 150.557 ms GPU | Same fixture as depth 3 |
| Nested depth 3 | 4,096 | 2,456.879 ms GPU | `7e8d01b38306…1a5e3cfc9` |

The 22.8 ms row is the grouped SHA path. A separate native reversible roundtrip of 65,536 headers took 265.234 ms GPU including mesh and selected-witness rechecks; its timing is a different engine phase. The nested run used a 120-byte job and a 52-byte output with zero per-leaf tape. Its measured process memory was 13.58–13.70 MB across these three depths. Physical time rose with exact SHA256d coverage. These measurements establish stock-node regtest acceptance and bounded source-state restoration. A 500+ YH/s rate, physical erasure-free operation, and a public testnet block remain separate proof gates.

Run `python3 research/circle015/exact_regtest_001/verify.py` from the repository root. The verifier recomputes both block hashes, coinbase transaction ID and Merkle root, target checks, all 65,536 grouped headers, and every leaf and first witness at each nested depth. The [fixtures](fixtures/) contain the exact accepted block bytes and the recorded grouped hits. Stock Core acceptance, GPU time, and state restoration are recorded in the pinned private source receipts; the public bytes permit independent block and SHA checks.
