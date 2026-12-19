# MF01 native commitment bridge

This laboratory bridge extends MFCL v0.2.0 on regtest height 2 and one signer-authenticated custom signet. It proves a fixed MF01 coinbase commitment and exact old-node validity. It carries the already validated MFCL share packet, so it does not yet implement MF01 node receipts, Q64.64 carry, P2MR spending, omission, finality, or public activation.

## Consensus bytes

The coinbase output order is: zero-value MFCL packet at index 0; the exact worker and provider payouts in ascending script order; one zero-value MF01 output; and the optional BIP141 witness commitment last. The MF01 script is exactly 38 bytes: `6a 24 4d 46 30 31` followed by the raw 32-byte root. A different magic, push encoding, length, value, or output position fails.

For each admitted MFCL nonce, reconstruct the unsigned share header from this block: clear MFCL `source` and the nonce list, replace the MF01 root with 32 zero bytes, and strip the appended signet solution while retaining the 38-byte witness commitment. Recompute the coinbase transaction ID and block Merkle root. `Source` is `SHA256("MineField/Source/v2\0" || network_genesis_display_bytes[32] || first_76_header_bytes)`. Each share header is those 76 bytes followed by its nonce as `uint32le`. The fixed network block target comes from the header's `nBits`.

The share leaf is `01 || work_id[32] || script_len[uint8] || owner_script[script_len] || achieved_sha256d[32] || bounded_weight[uint256le]`. `work_id = SHA256("MineField/Work/v1\0" || network_genesis_display_bytes[32] || share_header[80])`. `achieved_sha256d` is the raw 32-byte double-SHA256 output in Bitcoin internal byte order. `bounded_weight = floor(2^256 / (max(uint256le(achieved_sha256d), target_from_nBits) + 1))`. The MFCL packet supplies the owner script and strictly increasing nonce list; each nonce must pass its original source-bound share target and lease check. Leaf hashes are `SHA256d(00 || leaf)`. Sort leaves by raw `work_id` bytes, reject duplicate identities, duplicate the final leaf at odd tree levels, and hash each pair as `SHA256d(01 || left[32] || right[32])`. The empty set has root 32 zero bytes. Compare this root byte for byte with the MF01 output.

The final block is signed and solved only after the full MFCL packet and MF01 root are placed in the coinbase. Unmodified Core validates its ordinary subsidy, transactions, signet solution, and SHA256d proof of work. The extra MF01 conditions apply only to patched nodes on the isolated laboratory networks.

## Native vectors

The journey builds four signed, PoW-valid blocks accepted by three patched nodes and an unmodified control. The two-share block opens the exact root. Altered blocks cover magic, short payload, nonminimal push, wrong empty root, wrong leaf order, duplicated leaf, one-bit root change, and a one-satoshi child payout shift. Stock Core accepts each altered block and reads it back; patched Core rejects it under the named MFCL or MF01 rule while retaining the valid parent.

The full MF01 implementation needs a versioned carrier for share and verified node microjoule receipts at scale, a canonical binary schema for both leaf kinds, Q64.64 carry and P2MR vault spends, objective omission/finality data, and an activation state machine. Its eventual leaf codec can reuse this observed source-normalization order and old-node differential without treating the share-only root as the final public format.
