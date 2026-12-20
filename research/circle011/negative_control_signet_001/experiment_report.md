# minefield / circle011 / negative-control admission and custom signet

**experiment:** negative-control-signet-001  
**date:** 2026-11-15  
**research computer:** isolated chatgpt linux workspace  
**parent:** buffer-closure-001  
**protocol basis:** private cooperative work and plan selection v0.2.0; circle010 four-patched-core regtest reference

## results

a clean bitcoin core 28.1 binary was built from the provided offline release source and local libevent source. the official `feature_signet.py` test passed. a separate five-process native-node journey used a private, isolated `-signetchallenge=51` (op_true) custom signet. it mined seven blocks, synchronized the initial three, stopped a peer for two new blocks and brought it back into agreement, constructed a competing one-block branch against a two-block branch, observed native reorganization, restarted all five core processes and verified convergence on the same winning tip. `NATIVE_SIGNET_RESULT.json` contains the hashes and outcomes. all five processes were unmodified. this is a signet infrastructure and chain-recovery reference, not acceptance of the minefield rule on signet. the op_true challenge is suitable for this transport and recovery test; authenticated signer-set challenge testing is a separate successor gate.

the independent protocol oracle ran real double-sha256 over 65,536 canonical-style 80-byte headers, found 32,672 shares below the declared source target, selected 2,048 distinct included proof identities across four disjoint nonce leases, and matched every included digest under direct and retained first-compression hashing. the share-weight equation uses `floor(2^256/(target+1))`; exact payouts use integer quotient and largest remainder, with lexical script ties and a provider share of floor(r/10). the declared payout budget was 5,000,000,000 laboratory satoshis. seven constructed invalid envelope cases were rejected: duplicate nonce, overlapping lease, wrong source, failed share target, wrong payout, cross-branch source, and incorrect work identity. the oracle operates on model envelopes and synthetic canonical prefixes, not serialized bitcoin core blocks. it does not claim native-node rejection of these particular cases.

a separate three-epoch software receipt replay preserved two frozen ancestor commitments, changed the third-epoch source and reproduced the distinct new tip and exact payouts without loading ancestor receipt bodies. the private core pruning/snapshot storage extension remains open.

## new finding: on-chain indistinguishability of omitted work

the same included proof list and its on-chain commitment arise in two execution histories: (1) no further qualifying proof was submitted; (2) a valid proof was submitted but its producer excluded it. a verifier restricted to the block obtains exactly the same input in both histories. thus an independent full node can enforce the validity and allocation of the **included** proofs, while evidence of omitted **submitted** proofs requires an additional commitment or accountable delivery record. this is an exact observational-equivalence counterexample within the specified model. it is the critical answer to the external review's censorship question.

a separately signed admission receipt is a feasible detection primitive. the lab made a 5-of-7 ed25519 acknowledgment of one excluded, source-bound work item, verified all signatures, demonstrated that four signatures fail the threshold, and rejected a signature for the wrong work identity. across all 441 ordered pairs of 5-member quorums, every intersection contains at least three signers. across all 21 choices of two byzantine signers and those 441 pairs (9,261 cases), at least one non-byzantine signer remains in the intersection. this protects **conflicting statements in the same slot** when honest signers durably sign only one statement. acknowledging a work item creates independently observable evidence of receipt but does not, by itself, make its inclusion a consensus requirement.

the settlement consequence is real in this declared model: adding the omitted valid proof changed its owner's payout by **671,377 satoshis** without changing the total reward. a producer's inclusion choice is therefore economically relevant even when every committed proof and total payout is valid.

## the liveness cost of accountability

at independently modeled 95% witness availability, a 5-of-7 quorum is available with probability about **99.6243%** if all seven cooperate. if two eligible signers are actively silent, the probability that all five remaining signers are online falls to **77.3781%**. this supplies a quantitative reason to separate censorship detection, protocol-validity rules, witness admission, and fallback. the assumptions are independent availability, a fixed committee, and no network-correlated outages. the figures are illustrative service-availability probabilities, not observed network uptime.

## expert review integrated

the external review tied this design to two earlier questions: the incentive role of bitcoin full nodes, and exact attribution of individual assets or contributions. here the node independently validates proof identity and reward allocation. the electrical plan remains private and is bound by a separate source-linked execution certificate. nodes must validate the compact consensus envelope; they do not need to run circuit simulation. node service compensation is a separate economic policy from this prototype's payments to admitted work contributors.

the review's primary nonconforming peers become explicit next tests: proof selective omission, producer censorship, offline signers, source turnover, and resource-limited/pruned nodes. a common hash source can create an economic advantage for participating machines. admission fairness, default access, and block production incentives therefore determine whether shared-state mining decentralizes participation or concentrates it around the coordinator. the 64-consumer shared-work expression is a ceiling for its admissible shared component, not a measured network-wide efficiency result.

## evidence boundaries and next acceptance

the native signet proof covers ordinary bitcoin core block validity, network synchronization, reorganization and restart on an op_true custom signet. the protocol-oracle proof covers bip-compatible source binding, real hashes, ed25519 acknowledgments, exact integer allocation and synthetic-envelope negative-control cases. neither result reports the minefield consensus hook running on signet. no physical joule or asic claim is made by this lab. the existing circle010 four-patched-core **regtest** acceptance remains the executed minefield consensus reference.

**next cursor:** circle011-signet-002-patched-consensus-and-admission-accountability. build three patched core 28.1 nodes plus an unmodified control on a signer-authenticated custom signet; retain an independent fifth verifier if resources allow. port the existing circle010 patch and receipt constructor, re-solve each otherwise-ordinary-valid altered block, then compare three patched verdicts with the unmodified control. carry the parent ledger through pruning, assumeutxo/snapshot import, restart and reorg. exercise producer selective omission and censoring with independent signed acknowledgment evidence, define inclusion-deadline semantics, and quantify incentives and service availability. keep the physical phase-and-rail measurement experiment as a parallel component of the same circle011 global research program. do not elevate the oracle results into native node claims.
