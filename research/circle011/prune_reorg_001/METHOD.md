# minefield / CIRCLE011 / pruned ledger frontier

**Status:** `PASS_ACTUAL_PRUNE_FRONTIER_RESTART_REORG` on an isolated private regtest. This experiment continues the accepted CIRCLE010 consensus patch. The activation height is 2 on regtest and remains unassigned on other networks.

## Source and assumptions

- Source archive: `MineField_CIRCLE010_Consensus_Runtime_20261103.zip`, SHA-256 `0bd0e159e4e88b13c54da71c3a03ea234448b06932ed76c9bd58f5158bbef5d0`.
- Patched executable: Bitcoin Core v28.1.0, SHA-256 `4ffbf28a47253221e911ce439ad36f725f7f32027737b9d7fe465b2f2137aa67`. Its CIRCLE010 patch installs the minefield verification rule in `Chainstate::ConnectBlock`.
- Accepted CIRCLE010 work fixture: SHA-256 `2a33aa42bd9986b258cc4a0886d8e6a1e19774cefed4452e639ce6513998c8d3`. The first four serialized blocks bootstrap the original plan, source, and settlement. The new test preserves those bytes.
- This run uses one archival and one pruned patched node, loopback P2P, no external peers, `-prune=550`, and regtest `-fastprune=1`. Later blocks use Core `generatetodescriptor` and the same proof and payout builder as CIRCLE010. The `raw(51)` descriptor is a laboratory coinbase script.
- Executed script SHA-256 `b9ab00046d8b8575b943d3cc03d1bb5251576a502935a24698832e3870ae3d64`.
- Result SHA-256 `0707f5849a09e8bbf66b75053a4ca2d7322b7b3e1fbb1b3fd1b8a05628a65d98`.

## Reproduce

Extract the CIRCLE010 runtime archive beside `prune_reorg_journey.py`, so it creates `CIRCLE010-consensus/` with `source/`, `raw/`, and `bin/`. In the private repository the script also resolves `research/circle010/consensus/`; if the compiled binary lives elsewhere, set `MINEFIELD_CORE_BIN` to its exact path. Use a fresh working directory because the script preserves an earlier run and refuses to overwrite it.

Run `python3 -B prune_reorg_journey.py`. The script writes `PRUNE_REORG_RESULT.json` and isolated node data in `prune_reorg_run/`. Each node is stopped after the run, including on failure. The output result records the block hashes, native RPC rejection reasons, and exact pruning frontier. Keep the node data and process logs with raw private evidence if this run is published.

## Acceptance

The two nodes accepted the CIRCLE010 fixture. The archival node extended the chain to height 604; the pruned node synchronized, then pruned old block files. Core reported `pruneheight=166` and its height-2 block body was unavailable. The pruned node accepted a new source block with 16 qualifying shares at height 605 and its child payout at 606. Both nodes agreed on the child tip. Restart retained that tip and prune height.

After a network partition, the archival node built a two-block branch and the pruned node built a three-block branch. Both followed the latter after reconnection. The script placed an orphaned source identity into an otherwise re-solved descendant of the active branch; both patched nodes returned `bad-mf-source`. The record is in `PRUNE_REORG_RESULT.json`.

This proves tip-frontier validation after real pruning, restart persistence, recent branch replacement, and source-bound replay rejection. The test keeps recent parent block bodies available, as Bitcoin Core pruning requires. Snapshot import, deep reorganization below the pruning frontier, custom signet activation, and public testnet propagation remain separate gates. This experiment measured no electrical energy.
