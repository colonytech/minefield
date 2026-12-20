# minefield / circle011 / pruned ledger frontier

**status:** `PASS_ACTUAL_PRUNE_FRONTIER_RESTART_REORG` on an isolated private regtest. this experiment continues the accepted circle010 consensus patch. the activation height is 2 on regtest and remains unassigned on other networks.

## source and assumptions

- source archive: `MineField_CIRCLE010_Consensus_Runtime_20261103.zip`, sha-256 `0bd0e159e4e88b13c54da71c3a03ea234448b06932ed76c9bd58f5158bbef5d0`.
- patched executable: bitcoin core v28.1.0, sha-256 `4ffbf28a47253221e911ce439ad36f725f7f32027737b9d7fe465b2f2137aa67`. its circle010 patch installs the minefield verification rule in `Chainstate::ConnectBlock`.
- accepted circle010 work fixture: sha-256 `2a33aa42bd9986b258cc4a0886d8e6a1e19774cefed4452e639ce6513998c8d3`. the first four serialized blocks bootstrap the original plan, source, and settlement. the new test preserves those bytes.
- this run uses one archival and one pruned patched node, loopback p2p, no external peers, `-prune=550`, and regtest `-fastprune=1`. later blocks use core `generatetodescriptor` and the same proof and payout builder as circle010. the `raw(51)` descriptor is a laboratory coinbase script.
- executed script sha-256 `b9ab00046d8b8575b943d3cc03d1bb5251576a502935a24698832e3870ae3d64`.
- result sha-256 `0707f5849a09e8bbf66b75053a4ca2d7322b7b3e1fbb1b3fd1b8a05628a65d98`.

## reproduce

extract the circle010 runtime archive beside `prune_reorg_journey.py`, so it creates `CIRCLE010-consensus/` with `source/`, `raw/`, and `bin/`. in the private repository the script also resolves `research/circle010/consensus/`; if the compiled binary lives elsewhere, set `MINEFIELD_CORE_BIN` to its exact path. use a fresh working directory because the script preserves an earlier run and refuses to overwrite it.

run `python3 -B prune_reorg_journey.py`. the script writes `PRUNE_REORG_RESULT.json` and isolated node data in `prune_reorg_run/`. each node is stopped after the run, including on failure. the output result records the block hashes, native rpc rejection reasons, and exact pruning frontier. keep the node data and process logs with raw private evidence if this run is published.

## acceptance

the two nodes accepted the circle010 fixture. the archival node extended the chain to height 604; the pruned node synchronized, then pruned old block files. core reported `pruneheight=166` and its height-2 block body was unavailable. the pruned node accepted a new source block with 16 qualifying shares at height 605 and its child payout at 606. both nodes agreed on the child tip. restart retained that tip and prune height.

after a network partition, the archival node built a two-block branch and the pruned node built a three-block branch. both followed the latter after reconnection. the script placed an orphaned source identity into an otherwise re-solved descendant of the active branch; both patched nodes returned `bad-mf-source`. the record is in `PRUNE_REORG_RESULT.json`.

this proves tip-frontier validation after real pruning, restart persistence, recent branch replacement, and source-bound replay rejection. the test keeps recent parent block bodies available, as bitcoin core pruning requires. snapshot import, deep reorganization below the pruning frontier, custom signet activation, and public testnet propagation remain separate gates. this experiment measured no electrical energy.
