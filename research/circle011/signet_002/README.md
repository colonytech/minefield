# CIRCLE011 signed custom signet consensus gate

`observed/` preserves the exact executed source, patch delta, signed block bytes, manifest, and native Bitcoin Core result. The observed package's README describes its original private runtime; this page gives the GitHub source route. Its laboratory P2PK scalar 42 signs the isolated custom signet only.

Three patched Core 28.1 nodes and one unmodified control accepted four signed blocks, with sixteen `getblock` readbacks. A signed and re-solved height-4 mutation moved one satoshi between recipients while conserving 5,000,000,000 lab satoshis. The stock node accepted that block; all patched nodes returned `bad-mf-payout-amount`. The height-3 source-bound share reconstructed from the signed block. All nodes finished on one tip with zero peer connections. The exact RPC record is `observed/proof/RESULT.json`.

## Replay

Start with the CIRCLE010 source in `../../circle010/consensus`. Prepare its `dependencies/bitcoin-28.1` clean Core 28.1 tree and a separate unmodified Core 28.1 executable at `bin/bitcoind-28.1-unmodified`. In a disposable checkout, copy `observed/src/minefield_consensus.h` over the CIRCLE010 `source/minefield_consensus.h` before running the CIRCLE010 installer. Build the patched Core tree so its executable is `dependencies/bitcoin-28.1/src/bitcoind`. The upstream source tree also provides Python's `test/functional/test_framework` modules.

Create a local sibling symlink from this directory named `CIRCLE010-consensus` to `../../circle010/consensus`. Run `python3 observed/signet_journey.py --output /path/to/new-run`. The script resolves the base through its parent directory and accepts `--patched` and `--stock` executable paths. Choose a new output directory for each run. Compare native RPC decisions and source reconstruction; hashes may change with timestamps. The exact observed script SHA-256 is `7ac1070d34c50c8407b1461520bca5dcf1df348a1e26688b303870371cf7c394`.

This gate is isolated block submission by RPC. Peer relay, public testnet4, and the complete MF01 v0.4.1 draft remain separate work.
