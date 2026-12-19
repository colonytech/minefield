# CIRCLE011 connected signet relay and admission

This gate runs four Bitcoin Core 28.1 nodes on one isolated custom P2PK signet. Three nodes use the MFCL v0.2.0 consensus patch; one uses unmodified Core. All peers share the signet challenge `2102fe8d1eb1bcb3432b1db5833ff5f2226d9cb5e65cee430558c18ed3a3c86ce1afac`. Each node listens only on loopback. Explicit connections replace discovery, and no public peers participate.

The five `fixtures/*.hex` files preserve the signed and solved blocks from [signet_002](../signet_002/README.md). Their hashes and source file hashes are in [RESULT.json](RESULT.json). This gate reuses accepted block bytes to test the network path; it does not mine new headers.

## Observed P2P journey

The valid phase starts four fresh nodes. One patched node submits signed blocks 1 through 4. Its two patched peers and the stock control receive them over P2P and accept each block. All four nodes read back each block through Core RPC and finish at the same height-4 tip. The driver records three outbound and three inbound completed peer handshakes before submission: each peer reports protocol version `70016` and `/Satoshi:28.1.0/`.

The altered phase starts four fresh nodes. Stock Core connects directly to all three patched peers. Stock alone receives the signed valid blocks 1 through 3 by RPC, and all patched peers acquire them through P2P. From the shared height-3 tip, stock alone receives the signed, PoW-valid altered block 4 by RPC. It moves one satoshi between two child payout recipients while keeping the five-billion-satoshi total. Stock accepts and reads back height 4. Each patched peer records the altered compact-block header and a PoW-valid block, then logs `MineFieldVerify ... reason=bad-mf-payout-amount` and remains at the valid height-3 tip. The exact peer records, block hashes, RPC readbacks, and relevant validation lines are in [RESULT.json](RESULT.json).

## Replay

Build the patched Core 28.1 executable from the [CIRCLE010 installer and patch](../../circle010/consensus/README.md) with the [CIRCLE011 signet consensus header](../signet_002/observed/src/minefield_consensus.h). Retain a separate unmodified Core 28.1 executable. Run the driver from any working directory with absolute binary and fresh output paths:

`python3 relay_journey.py --output /path/to/new-run --patched /path/to/patched/bitcoind --stock /path/to/stock/bitcoind`

The driver starts and stops all eight node instances across its two phases. Its result records the executed source SHA-256, both binary SHA-256 values, all five fixture hashes, and whether every process stopped. A new build may have a different binary hash; use the source and observed RPC decisions as the repeatable gate.

This is native connected relay and admission for the laboratory MFCL rule. It does not activate the full public MF01 draft or propagate on public testnet.
