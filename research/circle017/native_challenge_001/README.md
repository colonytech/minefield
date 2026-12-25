# Native SHA256d challenge: stock Core regtest

The verifier issued a fresh 32-byte coinbase salt after the M1 Metal producer reported ready. The salt changed the Merkle root in every 80-byte header. It used a monotonic observer clock, reconstructed every emitted share, and checked each SHA256d digest against the target. The native sweep counter reports complete header checks; the independent verifier checks the emitted shares and derives a separate target-search estimate.

| Gate | Reported complete headers / wall time | Independently verified shares | Effective rate, 95% lower bound | Stock Core result |
| --- | ---: | ---: | ---: | --- |
| Isolated regtest | 243,269,632 / 20.002 s | 5 at 24 zero bits | 1.65 MH/s | Core 28.1 active h1, exact 189-byte block readback |
| Connected regtest | 58,720,256 / 5.001 s | 14 at 16 zero bits | 0.111 MH/s | Two Core 28.1 nodes, active h1; receiver synced one block over P2P |

The connected receiver independently returned block hash `00000021d5aebb89ca218117072a18b07a91c5ada9e0f84f3787d8de833d05bb` and the same 189-byte block. The first run used a separate isolated Core node; its hash is `000000da2a38ab782923666e785e138df5dc6aab103cd034a28f27123d90f89e`. Both challenge receipts retain the salt, full block, monotonic wall time, share coordinates, and native telemetry. The two Core receipts retain active-chain and byte-readback results.

Run `python3 verify.py` here to reconstruct every public share, validate its target, recalculate the share-rate bound, and compare both stock Core block readbacks. The native Metal producer and adapter remain in private `particleaccelerator` commit `2672bc28e8e2ab447fc508c6c14a2601a770a28e`. The current proof establishes exact SHA256d work and connected regtest propagation at the measured rates. The 500+ YH/s effective target-search gate requires new fresh high-difficulty challenges, independent shares, and stock network acceptance.
