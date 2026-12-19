# CIRCLE011: signer-authenticated custom signet consensus gate

Private laboratory source and receipt, 2026-12-19. The base is the accepted CIRCLE010 MFCL v0.2.0 Bitcoin Core 28.1 experiment at `research/circle010/consensus`. This package supplies its custom signet delta. The exact upstream Core 28.1 source archive has SHA256 `c5ae2dd041c7f9d9b7c722490ba5a9d624f7e9a089c67090615e1ba4ad0883ba`.

The rule activates at height 2 on regtest and on the one custom signet whose challenge is `2102fe8d1eb1bcb3432b1db5833ff5f2226d9cb5e65cee430558c18ed3a3c86ce1afac`. The challenge is a P2PK script for laboratory scalar 42. The patch parses the BIP325 solution attached to the witness commitment. For work-source calculation it reconstructs the unique unsigned coinbase by clearing source/nonces in the MFCL packet and removing the appended signet solution. Bitcoin Core checks the real signed block. The base CIRCLE010 `validation.cpp` integration enforces its payout and share rule.

## Contents

- `src/minefield_consensus.h`: complete CIRCLE011 consensus header, installed through the CIRCLE010 Core patch helper.
- `patches/circle011-signet-delta.patch`: exact header delta against accepted CIRCLE010, with path `src/minefield/consensus.h` in a patched Core tree.
- `signet_journey.py`: four isolated Core nodes, BIP325 signatures, actual PoW, source-bound share, valid settlement, and an altered payout differential.
- `proof/RESULT.json`: observed native Core RPC decisions, block readbacks, source reconstruction, hashes, heights, and peer counts.
- `proof/blocks/`: serialized signed blocks 1–4 and the signed, re-solved altered block 4.

## Replay from the private CIRCLE010 bundle

Unpack the accepted CIRCLE010 runtime as a directory named `CIRCLE010-consensus` beside this package. Use its original Core source archive and bundled toolchain. Run these commands from the parent of both directories:

```sh
cp CIRCLE011-private-signet/src/minefield_consensus.h CIRCLE010-consensus/source/minefield_consensus.h
ln -sf aclocal-1.17 CIRCLE010-consensus/sysroot/usr/bin/aclocal
ln -sf automake-1.17 CIRCLE010-consensus/sysroot/usr/bin/automake
python3 CIRCLE010-consensus/source/build_internal.py --jobs 4
python3 CIRCLE011-private-signet/signet_journey.py --output CIRCLE011-replay
```

The CIRCLE010 builder copies the updated header into the clean Core source tree and rebuilds `dependencies/bitcoin-28.1/src/bitcoind`. The journey finds the adjacent `CIRCLE010-consensus` directory, uses that rebuilt binary and the bundled unmodified control, and starts all four nodes on loopback with `-listen=0 -connect=0`. The output directory must be new. On a successful replay, inspect `CIRCLE011-replay/RESULT.json` and its `status` field. Block hashes and shares change with the timestamp; the consensus decisions and source reconstruction are the repeatable gate.

## Observed gate

The final receipt records four valid signed blocks accepted by three patched nodes and one unmodified Core control, with sixteen Core `getblock` readbacks. Height 3 has an actual source-bound share; its source reconstructed from the signed block matches the packet. The height-4 altered block moves one satoshi between two planned recipients while keeping the 5,000,000,000 satoshi total. The unmodified control accepts it and reads it back at height 4; every patched node returns `bad-mf-payout-amount`. All nodes then accept the valid height-4 block and finish on one tip with zero peer connections.

This gate uses independent RPC block submission. Peer relay/admission, pruning and snapshot boundaries, long reorg behavior on custom signet, public testnet activation, and alignment of this private MFCL v0.2.0 rule with the public MF01 v0.4.1 draft remain separate work. The CIRCLE010 regtest receipt covers its prior regtest cases; this package adds the signed custom signet case.
