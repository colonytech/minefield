# circle011 signed custom signet consensus gate

`observed/` preserves the exact executed source, patch delta, signed block bytes, manifest, and native bitcoin core result. the observed package's readme describes its original private runtime; this page gives the github source route. its laboratory p2pk scalar 42 signs the isolated custom signet only.

three patched core 28.1 nodes and one unmodified control accepted four signed blocks, with sixteen `getblock` readbacks. a signed and re-solved height-4 mutation moved one satoshi between recipients while conserving 5,000,000,000 lab satoshis. the stock node accepted that block; all patched nodes returned `bad-mf-payout-amount`. the height-3 source-bound share reconstructed from the signed block. all nodes finished on one tip with zero peer connections. the exact rpc record is `observed/proof/RESULT.json`.

## replay

start with the circle010 source in `../../circle010/consensus`. prepare its `dependencies/bitcoin-28.1` clean core 28.1 tree and a separate unmodified core 28.1 executable at `bin/bitcoind-28.1-unmodified`. in a disposable checkout, copy `observed/src/minefield_consensus.h` over the circle010 `source/minefield_consensus.h` before running the circle010 installer. build the patched core tree so its executable is `dependencies/bitcoin-28.1/src/bitcoind`. the upstream source tree also provides python's `test/functional/test_framework` modules.

create a local sibling symlink from this directory named `CIRCLE010-consensus` to `../../circle010/consensus`. run `python3 observed/signet_journey.py --output /path/to/new-run`. the script resolves the base through its parent directory and accepts `--patched` and `--stock` executable paths. choose a new output directory for each run. compare native rpc decisions and source reconstruction; hashes may change with timestamps. the exact observed script sha-256 is `7ac1070d34c50c8407b1461520bca5dcf1df348a1e26688b303870371cf7c394`.

this gate is isolated block submission by rpc. peer relay, public testnet4, and the complete mf01 v0.4.1 draft remain separate work.
