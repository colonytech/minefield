# circle010 native consensus reference

this is the source and input fixture for the mfcl v0.2.0 laboratory consensus rule. it patches bitcoin core 28.1 `Chainstate::ConnectBlock` and activates at regtest height 2. the exact observed circle010 result is in `raw/RESULT.json`. the rule constrains a block's coinbase work packet, source-bound sha256d shares, and the next block's payout. the public `bip/bip-softspace-minefield.md` is the later mf01 v0.4.1 proposal; its full format and policy have not yet been implemented by this patch.

## build from source

use a clean bitcoin core 28.1 source tree. its archive used in the observed lab run has sha-256 `c5ae2dd041c7f9d9b7c722490ba5a9d624f7e9a089c67090615e1ba4ad0883ba`. keep the unmodified tree and executable as a separate control. copy a second source tree to `dependencies/bitcoin-28.1` in this directory. run `python3 source/apply_core_patch.py --core dependencies/bitcoin-28.1`, then follow the upstream core 28.1 build instructions. the installer copies the included `source/minefield_consensus.h` into core and adds the validator, miner, and template hooks. the equivalent textual patch is in `patches/bitcoin-28.1-circle010.patch`.

the source-only record omits binaries, datadirs, os toolchain archives, and the original receiver output used by the full circle010 journey. its 135 kb `raw/WORK_FIXTURE.json` contains the exact bootstrap blocks required by the prune and reorg journey. the new circle011 signet and prune journeys each state their own binary and source layout. the archived circle010 receipt is an observation of the original linux binary; a new build must record its own binary hash.

these gates use local regtest and an isolated custom signet. public testnet4 propagation, activation, and agreement of the full mf01 draft with this executable remain explicit next steps.
