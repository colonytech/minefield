```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: Shared-State Cooperative Mining, Next-Block Payback Settlement, and Keyless Boundary Authority for softspace Networks
  Authors: lmtlssss <lmtlssss@colony.technology>
  Status: Draft
  Type: Specification
  Assigned: 2026-12-03
  License: BSD-2-Clause
  Requires: 34, 141, 341, 350, 360
```

## Abstract

This document specifies a Bitcoin soft-fork consensus rule and companion four-repository firmware architecture uniting reversible **softspace** state spaces (`aquarius`), shared-state cooperative mining and deterministic next-block payback settlement (`minefield`), downloadable GPU virtual particle ASICs (`particleaccelerator`), keyless anti-rollback boundary authority (`pricklypair`), and fixed-geometry conjugate state transfer (`httpc`). Legacy reusable private-key signing is retired across every layer of this protocol. Every share authorization, witness quorum receipt, and payout output commits through quantum-resistant keyless `pricklypair` checkpoints bound to BIP 360 Pay-to-Merkle-Root (`P2MR`, `bc1z` witness v2) depth $\ge 1$ script-tree commitments with zero on-chain key-path public keys. Full nodes commit each block's admitted work Merkle root in the parent block and enforce exact proportional satoshi settlement in the next block across all verified contributors.

## Motivation

Bitcoin secures its timechain through verifiable proof of work and independent full-node validation. Three empirical shifts now converge on that consensus boundary:

- **Collaborative shared work replaces isolated racing.** Conventional fixed-function ASIC mining repeats identical header-prefix hashing in isolation while paying one winner per ten-minute block interval. Moving the shared prefix state into node-enforced consensus turns heterogeneous GPUs into cooperative contributors that earn deterministic satoshi payback in the very next block.
- **Retained-state and contracted GPU execution.** Separating interior reversible state evolution from boundary erasure eliminates redundant computation across candidate schedules. Measured hardware receipts confirm a `65.32%` GPU energy reduction on retained SHA256d execution (`STONEMINER-HARDWARE-001`: `9,001.5 J` down to `3,121.6 J` across `21,474,836,480` distinct candidates on a metered GTX 1050 Ti) and a `2.7365x` throughput speedup on Apple M1 Metal (`OPTIMAL-MINING-M1-METAL.json`: `82.24 MH/s` baseline up to `225.04 MH/s` in `particleaccelerator` fused virtual particle engines within `12.08 MiB` resident memory).
- **Retirement of reusable private keys and post-quantum exposure.** Exposed elliptic-curve public keys and long-lived ECDSA or Schnorr private keys create permanent harvest-now-decrypt-later quantum targets and key-exfiltration surfaces. Retiring reusable signing keys in favor of one-time keyless `pricklypair` hash-preimage checkpoints inside BIP 360 `P2MR` script trees removes every on-chain public key and advances the authority epoch on each spend.

## Specification

### Boundary Constitution Primitive

A **softspace** consists of a reversible interior state space $S$, a family of bijective interior transitions $F$, an exact observation quotient $\pi : S \to Q$, an external keyless authority ledger $A$ (`pricklypair`), and an externally committed settlement ledger $L$ (`minefield` on Bitcoin). Every external state transition crosses a deterministic boundary map:

$$\mathcal{B} : (S, A, L) \longrightarrow (S', A', L')$$

Consensus acceptance enforces four simultaneous invariants:

- **Quotient equivalence:** $\pi(F(S)) = O_{\text{intended}}$.
- **Mirror policy admissibility (`pricklypair`):** $P_A(O_{\text{intended}}) = 1$ under monotone access policy $A : 2^D \to \{0, 1\}$, whose compromise and recovery dual obeys $M(A)(L) = 1 - A(D \setminus L)$ with exact involution $M(M(A)) = A$ verified exhaustively across all `189` nonconstant monotone policies over $|D| \in \{1, 2, 3, 4\}$.
- **Fail-closed anti-rollback freshness:** $\text{Fresh}(A, L) = 1$, advancing $(S_i, A_e) \to (S_j, A_{e+1})$ strictly outside the reversible interior so replaying a consumed witness proof or restoring an interior snapshot fails closed with `EpochRollbackError`.
- **Exact satoshi conservation (`minefield`):** $\text{Valid}(L, L') = 1$, conserving integer satoshi rewards across parent commitment and child settlement blocks.

### Keyless `pricklypair` Witness Checkpoints and BIP 360 `P2MR` Outputs

Reusable ECDSA, Schnorr, and Ed25519 signing keys are retired. Contributors bind payout and operational authority to three keyless quantum-resistant checkpoint classes inside depth $\ge 1$ BIP 360 `P2MR` (`OP_2 <32-byte Merkle root>`, `bc1z` / `bcrt1z`) script trees with zero internal key-path public keys:

- **Sovereign physical `dice` checkpoint:** The operator rolls physical six-sided dice (`>= 50` rolls for `> 129` bits or `100` rolls for `258.496` bits of fresh entropy) to derive a compact `73`-byte one-time preimage `P_dice = "pricklypair.p2mr.dice.v1\0" || world_tag8 || epoch_be8 || entropy32` (`<= 80` bytes for standard SegWit stack admission) committed via `OP_SHA256 <SHA256(P_dice)> OP_EQUAL`. Revealing `P_dice` spends the output once and rotates the authority epoch to a fresh commitment.
- **Hardware `fido` presence witness:** Binds physical authenticator presence (`pricklypair invite --kind fido` attestation digest) into a `73`-byte epoch-bound hash-lock leaf `pricklypair.p2mr.fido.v1`, composable in `1-of-1` or `2-of-2` (`dice + fido`) mirror cutsets.
- **Convenience `phone` mobile checkpoint:** Tagged `tier: "convenience"` with explicit policy cap `max_recommended_sats: 1000000` for small everyday stops while keeping vault reserves behind `dice` and `fido` cutsets.

During transition on unpatched Bitcoin Core nodes prior to witness v2 `P2MR` activation, contributors may settle through a keyless SegWit v0 `P2WSH` adapter script `<32-byte p2mr_root> OP_DROP OP_SHA256 <32-byte H_leaf> OP_EQUAL` that commits the exact BIP 360 `P2MR` root on-chain while enforcing pure hash-preimage spending with zero `OP_CHECKSIG` opcodes.

### Shared-State Mining Object and `minefield` Reuse Law

At block height $h$, full nodes publish canonical shared epoch state $E_h$ anchored to `prev_block_hash`, network target $T_{\text{net}, h}$, share threshold $T_{\text{share}, h}$, and parent commitment $C_{h-1}$. Contributors spawn `E` virtual particle engines via `particleaccelerator` (`pa engines spawn`), acquire disjoint `(version_idx, base_nonce, count)` leases, and evaluate shared pre-rolled midstates and Block-2 message schedules in GPU registers. Under the verified `minefield` reuse law:

$$S(N) = \rho \left(1 - \frac{1}{N}\right)$$

amortizing the `46` nonce-dependent Block-2 message-schedule words across $N$ version-rolled headers eliminates duplicate schedule expansion in proportion to $\rho$. On Apple M1 Metal (`67,108,864` candidates per point across $N \in \{1, 2, 4, 5, 8\}$), least-squares fitting confirms $\rho = 0.167365$ ($R^2 = 0.981627$), matching the metered GTX 1050 Ti hardware constant ($\rho = 0.168\text{ to }0.170$) across independent GPU architectures.

### Contribution Ledger Commitment (Parent Block $h$)

Each qualifying share with 256-bit SHA256d digest integer $H_i \le T_i \le T_{\text{share}, h}$ carries deterministic integer work weight:

$$w_i = \left\lfloor \frac{2^{256}}{T_i + 1} \right\rfloor$$

Admitted shares $\mathcal{W}_h$ are sorted by `work_id`, hashed as `SHA256d("minefield.leaf.v1\0" || work_id || ":" || world_id || ":" || scriptPubKey || ":" || w_i)`, and reduced via pairwise `SHA256d` into 32-byte Merkle root $C_h$. Parent block $h$ MUST commit `OP_RETURN` script `0x6a 0x24 0x4d 0x46 0x30 0x31` (`MF01`) followed by $C_h$.

### Deterministic Next-Block Payback Settlement (Child Block $h+1$)

Child block $h+1$ settles the committed ledger $C_h$ across contributor payout scripts. Let $R_{h+1}$ denote the total available reward at height $h+1$ and $W_h = \sum_{c} w_c > 0$ denote the sum of admitted contributor weights. Each contributor $c$ receives base integer satoshis:

$$p_c = \left\lfloor \frac{R_{h+1} \cdot w_c}{W_h} \right\rfloor$$

Any integer remainder $r = R_{h+1} - \sum_c p_c$ ($0 \le r < |\mathcal{C}_h|$) allocates `+1` satoshi per contributor in descending order of $(R_{h+1} \cdot w_c) \bmod W_h$ with ascending `work_id` tie-break so exact conservation holds:

$$\sum_{c \in \mathcal{C}_h} p_c = R_{h+1}$$

Upgraded full nodes reject any block at height $h+1$ whose payout vector deviates by even `1` satoshi (`ERR_WRONG_PAYOUT`), contains duplicate `work_id` entries (`ERR_DUPLICATE_WORK_ID`), admits overlapping leases (`ERR_LEASE_OVERLAP`), references wrong-source headers (`ERR_WRONG_SOURCE`), or replays consumed `pricklypair` authority epochs (`ERR_EPOCH_ROLLBACK`).

### Conjugate Relay (`httpc`) and Omission Accountability

- **Uniform conjugate envelopes (`httpc`):** Engines submit shares inside fixed `4,096`-byte `HTTPC01` envelopes binding `(epoch_root, lease_id, work_id, payout_p2mr_root)` under conjugate transitions $F(s, a) = (o, t)$ and $G(\pi(s), a) = (o, \pi(t))$, holding packet-length leakage at $\Delta(\mathcal{O}(H_1), \mathcal{O}(H_2)) = 0$.
- **Keyless witness quorum receipts (`pricklypair`):** A `3`-of-`5` witness quorum (`overlap >= 3` when `>= 4` witnesses commit) reveals one-time hash preimages `SHA256("pricklypair.witness.v1\0" || preimage || "\0" || statement)` over `(epoch_height, work_id, contributor_world, work_weight, timestamp_ns)`.
- **Omission challenge rule:** Any full node presented with a valid pre-cutoff quorum admission receipt whose `work_id` is absent from $C_h$ rejects the censoring block (`ERR_OMISSION_CENSORSHIP`).

## Rationale and Empirical Hardware Regimes

Measured hardware and live `bitcoind 31.3.0` regtest receipts keep every empirical regime bounded and reproducible:

| Regime | Measured Metric | Hardware / Verification Scope |
|---|---|---|
| Virtual particle engine (`particleaccelerator`) | `225.04 MH/s` vs `82.24 MH/s` naive (`2.7365x`), $\rho = 0.167365$ ($R^2 = 0.9816$), `12.31 MiB` max RSS at `E = 32` | Measured on Apple M1 Metal (`Macmini9,1`, `OPTIMAL-MINING-M1-METAL.json`) |
| Metered GPU energy (`minefield`) | `65.32%` energy reduction (`9,001.5 J -> 3,121.6 J`, `522.4 MH/s`, $\rho = 0.168..0.170`) | Measured on GTX 1050 Ti (`STONEMINER-HARDWARE-001`) |
| Live regtest settlement & keyless `dice` spend | `29` Metal shares, `5,000,000,000` sats settled (`39f6b63f...`), keyless `dice` spend (`b126ba35...`, `0` signatures) | Measured on isolated `bitcoind v31.3.0` regtest (`E2E-MINEFIELD-PA-REGTEST.json`) |
| Structural circuit contraction (`aquarius` A0) | `405x` EPFL `twenty` (`5,784` gross / `11,355` net `TOPS/W` dual T4) | Measured (`Aquarius 1.8.0`) |
| Reversible CRT phase depth (`aquarius` A17) | `10^15` exact CRT steps in `22.04 mJ` boundary pass (`4.76e10 TOPS/W`) | Measured (`Aquarius 1.8.0`) |

## Backward Compatibility

This specification deploys as a **soft fork** compatible with unpatched Bitcoin full nodes. The parent `MF01` commitment uses a standard unspendable `OP_RETURN` output, next-block payback outputs obey existing subsidy-plus-fee caps, and keyless `P2WSH` adapter outputs execute natively on unmodified Bitcoin Core `v31.3.0` today while committing exact BIP 360 `P2MR` Merkle roots for post-quantum witness v2 deployment.

## Reference Implementation

The complete open-source stack spans four repositories under `colony-technology` alongside the `aquarius` reversible engine:

- **minefield** (full-node soft-fork verifier, keyless `pricklypair` P2MR builder, `httpc` conjugate relay, regtest E2E harness, and this BIP): `https://github.com/colony-technology/minefield`
- **particleaccelerator** (native Apple Metal + NVIDIA CUDA 4-kernel SHA256d engine, virtual particle ASIC CLI `pa`, and hardware proof suite): `https://github.com/colony-technology/particleaccelerator`
- **pricklypair** (keyless boundary authority, mirror policy algebra, physical `dice`, `fido`, and `phone` checkpoint socket): `https://github.com/colony-technology/pricklypair`
- **httpc** (conjugate state transfer and uniform admission relay): `https://github.com/colony-technology/httpc`
- **aquarius** (`softspace` reversible interior engine and Lean 4 formalizations): `https://github.com/aquariuslab/aquarius`

## Test Vectors

Deterministic test vectors verified via `python3 firmware/minefield_node.py --verify` (`17` keyless contributors, `33` shares conserving `5,000,000,000` satoshis with parent commitment `6a244d463031f2b80579fbe614ce139057acc6b5f5d14bc0739329a5fd5e59af04eb6f0f30b3`, plus `7/7` adversarial rejections) ship in `receipts/bip_test_vectors.json`. Live Apple M1 Metal + `bitcoind v31.3.0` regtest settlement (`39f6b63fdcec3e169b82e6a006ab045249ff1d67336a3e80749ac70bface22c5`) and live keyless `dice` preimage spend (`b126ba35c5220ca6065c215488c4db507f43642e7a2820ddb701beb91adc4970`) ship in `receipts/E2E-MINEFIELD-PA-REGTEST.json`.

## Copyright

This BIP is licensed under the BSD 2-Clause License (`BSD-2-Clause`). Companion firmware code is licensed under MIT and research receipts under CC BY 4.0.
