# MF01 connected signet relay

This run connects four Bitcoin Core 28.1 nodes on an isolated, signer-authenticated custom signet. Three nodes load the MF01 laboratory bridge, and one runs unmodified Core. Each peer completes a Bitcoin P2P handshake before the blocks arrive. The source header and signed block fixtures come from the [native MF01 bridge](../README.md).

In the valid phase, patched node 0 submits the four signed, SHA256d proof-of-work-valid blocks. The other three nodes receive them through P2P. All four nodes read back the same height-four block, `00000363e16d0b563ad90ac306f83d6d0efacefcbbf012338f9dd91ee2283677`.

In the altered phase, the stock node submits and announces valid blocks at heights one and two, then a signed, re-solved height-three block with one MF01 root bit changed. The stock node accepts and reads back `000002a6705314a4cd0d86ca8ba352f874546235218073275d066e760b1670a0`. Each patched peer receives the block, logs `bad-mf01-root`, and retains the valid height-two tip `000002989226ce1ce9017e0952d44409381bca1f92c0a1a09f0a5c32ed5d6036`. The peer links remain connected after rejection. Both phases stop all node processes.

`RESULT.json` records peer handshakes, submission, block readback, rejection lines, chain tips, process stops, source hashes, binary hashes, and fixture hashes. Rebuild the patched Core 28.1 runtime from the companion source header, then run `relay_journey.py` with explicit patched and stock binary paths and the included `fixtures` directory. This is an isolated signet P2P proof of the share-only MF01 commitment bridge. The full public MF01 rule still needs node receipts, Q64.64 carry, P2MR spend rules, omission, finality, and activation.
