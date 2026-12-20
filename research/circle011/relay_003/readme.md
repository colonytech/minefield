# circle011 connected signet relay and admission

this gate runs four bitcoin core 28.1 nodes on one isolated custom p2pk signet. three nodes use the mfcl v0.2.0 consensus patch; one uses unmodified core. all peers share the signet challenge `2102fe8d1eb1bcb3432b1db5833ff5f2226d9cb5e65cee430558c18ed3a3c86ce1afac`. each node listens only on loopback. explicit connections replace discovery, and no public peers participate.

the five `fixtures/*.hex` files preserve the signed and solved blocks from [signet_002](../signet_002/readme.md). their hashes and source file hashes are in [result.json](result.json). this gate reuses accepted block bytes to test the network path; it does not mine new headers.

## observed p2p journey

the valid phase starts four fresh nodes. one patched node submits signed blocks 1 through 4. its two patched peers and the stock control receive them over p2p and accept each block. all four nodes read back each block through core rpc and finish at the same height-4 tip. the driver records three outbound and three inbound completed peer handshakes before submission: each peer reports protocol version `70016` and `/Satoshi:28.1.0/`.

the altered phase starts four fresh nodes. stock core connects directly to all three patched peers. stock alone receives the signed valid blocks 1 through 3 by rpc, and all patched peers acquire them through p2p. from the shared height-3 tip, stock alone receives the signed, pow-valid altered block 4 by rpc. it moves one satoshi between two child payout recipients while keeping the five-billion-satoshi total. stock accepts and reads back height 4. each patched peer records the altered compact-block header and a pow-valid block, then logs `MineFieldVerify ... reason=bad-mf-payout-amount` and remains at the valid height-3 tip. the exact peer records, block hashes, rpc readbacks, and relevant validation lines are in [result.json](result.json).

## replay

build the patched core 28.1 executable from the [circle010 installer and patch](../../circle010/consensus/readme.md) with the [circle011 signet consensus header](../signet_002/observed/src/minefield_consensus.h). retain a separate unmodified core 28.1 executable. run the driver from any working directory with absolute binary and fresh output paths:

`python3 relay_journey.py --output /path/to/new-run --patched /path/to/patched/bitcoind --stock /path/to/stock/bitcoind`

the driver starts and stops all eight node instances across its two phases. its result records the executed source sha-256, both binary sha-256 values, all five fixture hashes, and whether every process stopped. a new build may have a different binary hash; use the source and observed rpc decisions as the repeatable gate.

this is native connected relay and admission for the laboratory mfcl rule. it does not activate the full public mf01 draft or propagate on public testnet.
