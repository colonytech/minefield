# mf01 native commitment bridge

this laboratory bridge extends mfcl v0.2.0 on regtest height 2 and one signer-authenticated custom signet. it proves a fixed mf01 coinbase commitment and exact old-node validity. it carries the already validated mfcl share packet, so it does not yet implement mf01 node receipts, q64.64 carry, p2mr spending, omission, finality, or public activation.

## consensus bytes

the coinbase output order is: zero-value mfcl packet at index 0; the exact worker and provider payouts in ascending script order; one zero-value mf01 output; and the optional bip141 witness commitment last. the mf01 script is exactly 38 bytes: `6a 24 4d 46 30 31` followed by the raw 32-byte root. a different magic, push encoding, length, value, or output position fails.

for each admitted mfcl nonce, reconstruct the unsigned share header from this block: clear mfcl `source` and the nonce list, replace the mf01 root with 32 zero bytes, and strip the appended signet solution while retaining the 38-byte witness commitment. recompute the coinbase transaction id and block merkle root. `Source` is `SHA256("MineField/Source/v2\0" || network_genesis_display_bytes[32] || first_76_header_bytes)`. each share header is those 76 bytes followed by its nonce as `uint32le`. the fixed network block target comes from the header's `nBits`.

the share leaf is `01 || work_id[32] || script_len[uint8] || owner_script[script_len] || achieved_sha256d[32] || bounded_weight[uint256le]`. `work_id = SHA256("MineField/Work/v1\0" || network_genesis_display_bytes[32] || share_header[80])`. `achieved_sha256d` is the raw 32-byte double-sha256 output in bitcoin internal byte order. `bounded_weight = floor(2^256 / (max(uint256le(achieved_sha256d), target_from_nBits) + 1))`. the mfcl packet supplies the owner script and strictly increasing nonce list; each nonce must pass its original source-bound share target and lease check. leaf hashes are `SHA256d(00 || leaf)`. sort leaves by raw `work_id` bytes, reject duplicate identities, duplicate the final leaf at odd tree levels, and hash each pair as `SHA256d(01 || left[32] || right[32])`. the empty set has root 32 zero bytes. compare this root byte for byte with the mf01 output.

the final block is signed and solved only after the full mfcl packet and mf01 root are placed in the coinbase. unmodified core validates its ordinary subsidy, transactions, signet solution, and sha256d proof of work. the extra mf01 conditions apply only to patched nodes on the isolated laboratory networks.

## native vectors

the journey builds four signed, pow-valid blocks accepted by three patched nodes and an unmodified control. the two-share block opens the exact root. altered blocks cover magic, short payload, nonminimal push, wrong empty root, wrong leaf order, duplicated leaf, one-bit root change, and a one-satoshi child payout shift. stock core accepts each altered block and reads it back; patched core rejects it under the named mfcl or mf01 rule while retaining the valid parent.

the full mf01 implementation needs a versioned carrier for share and verified node microjoule receipts at scale, a canonical binary schema for both leaf kinds, q64.64 carry and p2mr vault spends, objective omission/finality data, and an activation state machine. its eventual leaf codec can reuse this observed source-normalization order and old-node differential without treating the share-only root as the final public format.
