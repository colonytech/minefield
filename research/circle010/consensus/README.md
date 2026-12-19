# CIRCLE010 native consensus reference

This is the source and input fixture for the MFCL v0.2.0 laboratory consensus rule. It patches Bitcoin Core 28.1 `Chainstate::ConnectBlock` and activates at regtest height 2. The exact observed CIRCLE010 result is in `raw/RESULT.json`. The rule constrains a block's coinbase work packet, source-bound SHA256d shares, and the next block's payout. The public `bip/bip-softspace-minefield.md` is the later MF01 v0.4.1 proposal; its full format and policy have not yet been implemented by this patch.

## Build from source

Use a clean Bitcoin Core 28.1 source tree. Its archive used in the observed lab run has SHA-256 `c5ae2dd041c7f9d9b7c722490ba5a9d624f7e9a089c67090615e1ba4ad0883ba`. Keep the unmodified tree and executable as a separate control. Copy a second source tree to `dependencies/bitcoin-28.1` in this directory. Run `python3 source/apply_core_patch.py --core dependencies/bitcoin-28.1`, then follow the upstream Core 28.1 build instructions. The installer copies the included `source/minefield_consensus.h` into Core and adds the validator, miner, and template hooks. The equivalent textual patch is in `patches/bitcoin-28.1-circle010.patch`.

The source-only record omits binaries, datadirs, OS toolchain archives, and the original receiver output used by the full CIRCLE010 journey. Its 135 KB `raw/WORK_FIXTURE.json` contains the exact bootstrap blocks required by the prune and reorg journey. The new CIRCLE011 signet and prune journeys each state their own binary and source layout. The archived CIRCLE010 receipt is an observation of the original Linux binary; a new build must record its own binary hash.

These gates use local regtest and an isolated custom signet. Public testnet4 propagation, activation, and agreement of the full MF01 draft with this executable remain explicit next steps.
