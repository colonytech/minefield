# Minefield / CIRCLE011 / Negative-Control admission and custom signet

**Experiment:** NEGATIVE-CONTROL-SIGNET-001  
**Date:** 2026-11-15  
**Research computer:** isolated ChatGPT Linux workspace  
**Parent:** BUFFER-CLOSURE-001  
**Protocol basis:** private Cooperative Work and Plan Selection v0.2.0; CIRCLE010 four-patched-Core regtest reference

## Results

A clean Bitcoin Core 28.1 binary was built from the provided offline release source and local libevent source. The official `feature_signet.py` test passed. A separate five-process native-node journey used a private, isolated `-signetchallenge=51` (OP_TRUE) custom signet. It mined seven blocks, synchronized the initial three, stopped a peer for two new blocks and brought it back into agreement, constructed a competing one-block branch against a two-block branch, observed native reorganization, restarted all five Core processes and verified convergence on the same winning tip. `NATIVE_SIGNET_RESULT.json` contains the hashes and outcomes. All five processes were unmodified. This is a signet infrastructure and chain-recovery reference, not acceptance of the Minefield rule on signet. The OP_TRUE challenge is suitable for this transport and recovery test; authenticated signer-set challenge testing is a separate successor gate.

The independent protocol oracle ran real double-SHA256 over 65,536 canonical-style 80-byte headers, found 32,672 shares below the declared source target, selected 2,048 distinct included proof identities across four disjoint nonce leases, and matched every included digest under direct and retained first-compression hashing. The share-weight equation uses `floor(2^256/(target+1))`; exact payouts use integer quotient and largest remainder, with lexical script ties and a provider share of floor(R/10). The declared payout budget was 5,000,000,000 laboratory satoshis. Seven constructed invalid envelope cases were rejected: duplicate nonce, overlapping lease, wrong source, failed share target, wrong payout, cross-branch source, and incorrect work identity. The oracle operates on model envelopes and synthetic canonical prefixes, not serialized Bitcoin Core blocks. It does not claim native-node rejection of these particular cases.

A separate three-epoch software receipt replay preserved two frozen ancestor commitments, changed the third-epoch source and reproduced the distinct new tip and exact payouts without loading ancestor receipt bodies. The private Core pruning/snapshot storage extension remains open.

## New finding: on-chain indistinguishability of omitted work

The same included proof list and its on-chain commitment arise in two execution histories: (1) no further qualifying proof was submitted; (2) a valid proof was submitted but its producer excluded it. A verifier restricted to the block obtains exactly the same input in both histories. Thus an independent full node can enforce the validity and allocation of the **included** proofs, while evidence of omitted **submitted** proofs requires an additional commitment or accountable delivery record. This is an exact observational-equivalence counterexample within the specified model. It is the critical answer to the external review's censorship question.

A separately signed admission receipt is a feasible detection primitive. The lab made a 5-of-7 Ed25519 acknowledgment of one excluded, source-bound work item, verified all signatures, demonstrated that four signatures fail the threshold, and rejected a signature for the wrong work identity. Across all 441 ordered pairs of 5-member quorums, every intersection contains at least three signers. Across all 21 choices of two Byzantine signers and those 441 pairs (9,261 cases), at least one non-Byzantine signer remains in the intersection. This protects **conflicting statements in the same slot** when honest signers durably sign only one statement. Acknowledging a work item creates independently observable evidence of receipt but does not, by itself, make its inclusion a consensus requirement.

The settlement consequence is real in this declared model: adding the omitted valid proof changed its owner's payout by **671,377 satoshis** without changing the total reward. A producer's inclusion choice is therefore economically relevant even when every committed proof and total payout is valid.

## The liveness cost of accountability

At independently modeled 95% witness availability, a 5-of-7 quorum is available with probability about **99.6243%** if all seven cooperate. If two eligible signers are actively silent, the probability that all five remaining signers are online falls to **77.3781%**. This supplies a quantitative reason to separate censorship detection, protocol-validity rules, witness admission, and fallback. The assumptions are independent availability, a fixed committee, and no network-correlated outages. The figures are illustrative service-availability probabilities, not observed network uptime.

## Expert review integrated

The external review tied this design to two earlier questions: the incentive role of Bitcoin full nodes, and exact attribution of individual assets or contributions. Here the node independently validates proof identity and reward allocation. The electrical plan remains private and is bound by a separate source-linked execution certificate. Nodes must validate the compact consensus envelope; they do not need to run circuit simulation. Node service compensation is a separate economic policy from this prototype's payments to admitted work contributors.

The review's primary nonconforming peers become explicit next tests: proof selective omission, producer censorship, offline signers, source turnover, and resource-limited/pruned nodes. A common hash source can create an economic advantage for participating machines. Admission fairness, default access, and block production incentives therefore determine whether shared-state mining decentralizes participation or concentrates it around the coordinator. The 64-consumer shared-work expression is a ceiling for its admissible shared component, not a measured network-wide efficiency result.

## Evidence boundaries and next acceptance

The native signet proof covers ordinary Bitcoin Core block validity, network synchronization, reorganization and restart on an OP_TRUE custom signet. The protocol-oracle proof covers BIP-compatible source binding, real hashes, Ed25519 acknowledgments, exact integer allocation and synthetic-envelope negative-control cases. Neither result reports the Minefield consensus hook running on signet. No physical joule or ASIC claim is made by this lab. The existing CIRCLE010 four-patched-Core **regtest** acceptance remains the executed Minefield consensus reference.

**Next cursor:** CIRCLE011-SIGNET-002-PATCHED-CONSENSUS-AND-ADMISSION-ACCOUNTABILITY. Build three patched Core 28.1 nodes plus an unmodified control on a signer-authenticated custom signet; retain an independent fifth verifier if resources allow. Port the existing CIRCLE010 patch and receipt constructor, re-solve each otherwise-ordinary-valid altered block, then compare three patched verdicts with the unmodified control. Carry the parent ledger through pruning, assumeutxo/snapshot import, restart and reorg. Exercise producer selective omission and censoring with independent signed acknowledgment evidence, define inclusion-deadline semantics, and quantify incentives and service availability. Keep the physical phase-and-rail measurement experiment as a parallel component of the same CIRCLE011 global research program. Do not elevate the oracle results into native node claims.
