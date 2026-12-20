# mf01 connected signet relay

this run connects four bitcoin core 28.1 nodes on an isolated, signer-authenticated custom signet. three nodes load the mf01 laboratory bridge, and one runs unmodified core. each peer completes a bitcoin p2p handshake before the blocks arrive. the source header and signed block fixtures come from the [native mf01 bridge](../readme.md).

in the valid phase, patched node 0 submits the four signed, sha256d proof-of-work-valid blocks. the other three nodes receive them through p2p. all four nodes read back the same height-four block, `00000363e16d0b563ad90ac306f83d6d0efacefcbbf012338f9dd91ee2283677`.

in the altered phase, the stock node submits and announces valid blocks at heights one and two, then a signed, re-solved height-three block with one mf01 root bit changed. the stock node accepts and reads back `000002a6705314a4cd0d86ca8ba352f874546235218073275d066e760b1670a0`. each patched peer receives the block, logs `bad-mf01-root`, and retains the valid height-two tip `000002989226ce1ce9017e0952d44409381bca1f92c0a1a09f0a5c32ed5d6036`. the peer links remain connected after rejection. both phases stop all node processes.

`RESULT.json` records peer handshakes, submission, block readback, rejection lines, chain tips, process stops, source hashes, binary hashes, and fixture hashes. rebuild the patched core 28.1 runtime from the companion source header, then run `relay_journey.py` with explicit patched and stock binary paths and the included `fixtures` directory. this is an isolated signet p2p proof of the share-only mf01 commitment bridge. the full public mf01 rule still needs node receipts, q64.64 carry, p2mr spend rules, omission, finality, and activation.
