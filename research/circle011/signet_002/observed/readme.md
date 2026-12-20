# circle011: signer-authenticated custom signet consensus gate

private laboratory source and receipt, 2026-12-19. the base is the accepted circle010 mfcl v0.2.0 bitcoin core 28.1 experiment at `research/circle010/consensus`. this package supplies its custom signet delta. the exact upstream core 28.1 source archive has sha256 `c5ae2dd041c7f9d9b7c722490ba5a9d624f7e9a089c67090615e1ba4ad0883ba`.

the rule activates at height 2 on regtest and on the one custom signet whose challenge is `2102fe8d1eb1bcb3432b1db5833ff5f2226d9cb5e65cee430558c18ed3a3c86ce1afac`. the challenge is a p2pk script for laboratory scalar 42. the patch parses the bip325 solution attached to the witness commitment. for work-source calculation it reconstructs the unique unsigned coinbase by clearing source/nonces in the mfcl packet and removing the appended signet solution. bitcoin core checks the real signed block. the base circle010 `validation.cpp` integration enforces its payout and share rule.

## contents

- `src/minefield_consensus.h`: complete circle011 consensus header, installed through the circle010 core patch helper.
- `patches/circle011-signet-delta.patch`: exact header delta against accepted circle010, with path `src/minefield/consensus.h` in a patched core tree.
- `signet_journey.py`: four isolated core nodes, bip325 signatures, actual pow, source-bound share, valid settlement, and an altered payout differential.
- `proof/RESULT.json`: observed native core rpc decisions, block readbacks, source reconstruction, hashes, heights, and peer counts.
- `proof/blocks/`: serialized signed blocks 1–4 and the signed, re-solved altered block 4.

## replay from the private circle010 bundle

unpack the accepted circle010 runtime as a directory named `CIRCLE010-consensus` beside this package. use its original core source archive and bundled toolchain. run these commands from the parent of both directories:

```sh
cp CIRCLE011-private-signet/src/minefield_consensus.h CIRCLE010-consensus/source/minefield_consensus.h
ln -sf aclocal-1.17 CIRCLE010-consensus/sysroot/usr/bin/aclocal
ln -sf automake-1.17 CIRCLE010-consensus/sysroot/usr/bin/automake
python3 CIRCLE010-consensus/source/build_internal.py --jobs 4
python3 CIRCLE011-private-signet/signet_journey.py --output CIRCLE011-replay
```

the circle010 builder copies the updated header into the clean core source tree and rebuilds `dependencies/bitcoin-28.1/src/bitcoind`. the journey finds the adjacent `CIRCLE010-consensus` directory, uses that rebuilt binary and the bundled unmodified control, and starts all four nodes on loopback with `-listen=0 -connect=0`. the output directory must be new. on a successful replay, inspect `CIRCLE011-replay/RESULT.json` and its `status` field. block hashes and shares change with the timestamp; the consensus decisions and source reconstruction are the repeatable gate.

## observed gate

the final receipt records four valid signed blocks accepted by three patched nodes and one unmodified core control, with sixteen core `getblock` readbacks. height 3 has an actual source-bound share; its source reconstructed from the signed block matches the packet. the height-4 altered block moves one satoshi between two planned recipients while keeping the 5,000,000,000 satoshi total. the unmodified control accepts it and reads it back at height 4; every patched node returns `bad-mf-payout-amount`. all nodes then accept the valid height-4 block and finish on one tip with zero peer connections.

this gate uses independent rpc block submission. peer relay/admission, pruning and snapshot boundaries, long reorg behavior on custom signet, public testnet activation, and alignment of this private mfcl v0.2.0 rule with the public mf01 v0.4.1 draft remain separate work. the circle010 regtest receipt covers its prior regtest cases; this package adds the signed custom signet case.
