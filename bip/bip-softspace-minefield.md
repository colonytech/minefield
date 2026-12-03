```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: Shared-State Mining, Payback & Keyless Authority
  Authors: lmtlssss <lmtlssss@colony.technology>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
  Version: 0.2.0
  Requires: 34, 141, 341, 350, 360
```

## Abstract

This document specifies a Bitcoin soft-fork consensus upgrade and companion four-repository firmware stack designed to preserve timechain finality when reversible and contracted computation decouples trial hashing from irreversible energy expenditure. While 256-bit `SHA256d` preimage resistance remains intact against both classical and quantum search, Nakamoto longest-chain consensus relies on a separate physical premise: that accumulating partial-target chainwork ($\sim 2^{79}$ hashes per ten-minute block and $\sim 2^{95.5}$ cumulative hashes across Bitcoin history) imposes proportional Landauer heat dissipation and capital cost. Boundary-locked reversible computation (`softspace`, IETF `draft-lmtlssss-softspace-00`, DOI `10.5281/zenodo.24782017`) breaks that cost premise by executing interior bijective logic with zero logical bit erasure and confining thermodynamic cost strictly to the perimeter readout. Under winner-take-all block racing, asymmetric low-erasure compute reduces chain security to implicit trust in a dominant operator's self-restraint, since a private 51% reorganization is physically cheap yet collapses the market value of the asset.

This specification resolves that structural vulnerability through three consensus-enforced mechanisms: shared-state cooperative mining with deterministic next-block payback (`minefield` and `particleaccelerator`), keyless output-bound boundary authority inside BIP 360 Pay-to-Merkle-Root (`P2MR`) script trees (`pricklypair`), and fixed-geometry conjugate network admission (`httpc`). Full nodes anchor each epoch to live witness quorums, commit admitted work weights in parent block $h$, and enforce exact proportional satoshi settlement in child block $h+1$, flipping the game-theoretic equilibrium from destructive private racing to planetary cooperative security while retiring elliptic-curve signing keys and air-gapped key custody.

## Motivation: The Consensus Threat Model

Public discussion of Bitcoin's long-term security focuses almost exclusively on cryptographic hardness, specifically Shor's algorithm against `secp256k1` signatures and Grover's quadratic bound against `SHA256d`. Full 256-bit `SHA256d` preimage inversion requires $2^{256}$ classical evaluations or $2^{128}$ serial Grover iterations and remains computationally unreachable. However, Bitcoin's consensus ordering depends on thermodynamic proof of cost rather than full 256-bit inversion, exposing three distinct vulnerabilities that must be solved together:

- **Thermodynamic decoupling of Nakamoto chainwork (the 51% restraint paradox).** In irreversible CMOS ASICs, every trial hash overwrites intermediate registers and dissipates $\frac{1}{2}CV^2 \gg k_B T \ln 2$ of electrical heat, binding cumulative chainwork to industrial power consumption. In a boundary-locked reversible `softspace` (Aquarius Paper 1.8.0, Theorems A13 through A19), universal controlled-swap (`CSWAP`) networks evaluate non-linear boolean rounds bijectively and apply Bennett uncomputation to reset failed trial states back to zero prior to crossing the boundary cut, erasing zero interior logical bits per failed nonce. Even on stock irreversible GPUs today, retained-state schedule amortization cuts metered SHA256d energy by `65.32%` (`STONEMINER-HARDWARE-001`) and accelerates Apple M1 Metal virtual particle engines by `2.7365x` (`225.04 MH/s` in `12.08 MiB` RSS), while 300 K sapphire high-$Q$ resonator simulations project `11.7M TOPS/W` gate-level efficiency (`~30 k_B T ln 2` physical loss per swap). As marginal energy per trial hash approaches zero, a private actor with reversible or hyper-contracted hardware can synthesize heavier chainwork faster than the public network at negligible marginal cost. Because executing a 51% attack destroys confidence and drives Bitcoin's value toward zero, legacy winner-take-all consensus silently degrades into trusting that capable actors choose restraint.
- **Game-theoretic instability of winner-take-all racing.** Legacy proof of work pays `100%` of each block reward to one winner and `0%` to every other participant, forcing small operators into centralized custodial pools that control transaction selection while giving any operator who crosses `51%` capacity the ability to orphan `100%` of peer blocks. Converting mining into a node-enforced shared state with next-block coinbase payback aligns individual profit directly with collective chain security: every GPU and particle engine earns higher real purchasing-power return by contributing openly to the canonical epoch than by attacking and devaluing the ledger.
- **Elliptic-curve key exposure, mempool sniping, and air-gap fragility.** Reusable ECDSA and Schnorr keys expose over six million BTC with revealed on-chain public keys to harvest-now-decrypt-later quantum recovery and expose every active wallet during mempool broadcast. Air-gapped signing ceremonies exist solely because online hosts store reusable private keys. Retiring elliptic-curve keys in favor of one-time `pricklypair` Winternitz hash chains (`WOTS-SHA256`) inside keyless BIP 360 `P2MR` script trees and uniform `httpc` conjugate relays eliminates secret key storage on online hosts while binding every spend cryptographically to its exact destination outputs.

## Specification

### Boundary Constitution Primitive

A **softspace** comprises a reversible interior state space $S$, a family of bijective interior transitions $F$, an exact observation quotient $\pi : S \to Q$, an external keyless authority ledger $A$ (`pricklypair`), and an externally committed settlement ledger $L$ (`minefield` on Bitcoin). Every external transition crosses a deterministic boundary map:

$$\mathcal{B} : (S, A, L) \longrightarrow (S', A', L')$$

Consensus validity enforces four simultaneous conditions:

- **Quotient equivalence:** $\pi(F(S)) = O_{\text{intended}}$.
- **Mirror policy admissibility (`pricklypair`):** $P_A(O_{\text{intended}}) = 1$ under monotone policy $A : 2^D \to \{0, 1\}$, whose compromise and recovery dual obeys $M(A)(L) = 1 - A(D \setminus L)$ with exact involution $M(M(A)) = A$ verified across all `189` nonconstant monotone policies over $|D| \in \{1, 2, 3, 4\}$.
- **Fail-closed anti-rollback freshness:** $\text{Fresh}(A, L) = 1$, advancing $(S_i, A_e) \to (S_j, A_{e+1})$ strictly outside the reversible interior so replaying a consumed witness preimage or restoring an interior snapshot fails closed with `ERR_EPOCH_ROLLBACK`.
- **Exact satoshi conservation (`minefield`):** $\text{Valid}(L, L') = 1$, conserving every satoshi across parent commitment and child settlement blocks.

### Keyless `pricklypair` Authority, `WOTS-SHA256` Output Binding, and BIP 360 `P2MR`

Reusable ECDSA, Schnorr, and Ed25519 private keys are retired across wallets, miners, and witnesses. All outputs lock to depth $\ge 1$ BIP 360 Pay-to-Merkle-Root (`P2MR`, `OP_2 <32-byte Merkle root>`, `bc1z` / `bcrt1z`) script trees containing zero key-path public keys. Fresh physical entropy enters at the perimeter through three checkpoint classes:

- **Sovereign physical `dice` checkpoint:** Physical six-sided dice (`>= 50` rolls for `> 129` bits or `100` rolls for `258.496` bits of fresh entropy) seed one-time SHA-256 commitments (`pricklypair.p2mr.dice.v1`).
- **Hardware `fido` presence witness:** Physical authenticator presence (`pricklypair invite --kind fido`) commits an epoch-bound digest leaf (`pricklypair.p2mr.fido.v1`), composable in `1-of-1` or `2-of-2` (`dice + fido`) mirror cutsets.
- **Convenience `phone` mobile checkpoint:** Tagged `tier: "convenience"` with explicit policy cap `max_recommended_sats: 1000000` for small everyday spends while keeping sovereign reserves behind `dice` and `fido` branches.

To prevent public mempool observers or block producers from front-running a revealed preimage by substituting destination outputs, arbitrary spend-time transactions use keyless **Winternitz One-Time Hash Signatures (`WOTS-SHA256`, $w = 16$)** enforced via soft-fork `OP_NOP4` upgrade (`OP_CHECKBOUNDARY`):

- At UTXO funding time, the one-time checkpoint seed expands via domain-separated `SHA-256` into `67` secret 32-byte roots $sk_0, \dots, sk_{66}$ (`64` message nibbles plus `3` anti-forgery checksum nibbles) stepped `15` iterations each to endpoints $pk_k$, which compress into a single 32-byte `P2MR` leaf digest $H_{\text{wots}}$ (`0` public keys on-chain).
- At spend time, the transaction computes `sighash_all = SHA256("pricklypair.sighash_all.v1\0" || prev_outpoint || SHA256(outputs) || world_tag8 || epoch_be8)`, encodes the `64` hex nibbles $d_k \in \{0..15\}$ plus `3` checksum nibbles representing $\sum_{k=0}^{63}(15 - d_k)$, and reveals the `67` intermediate hashes (`2,144` witness bytes, `~536` vBytes).
- Modifying even one bit of any output script or satoshi amount strictly decreases at least one message or checksum nibble, requiring an attacker to invert `SHA-256` (`ERR_MEMPOOL_OUTPUT_SNIPE`). For pre-committed destination tunnels and regtest compatibility on unpatched Bitcoin Core `v31.3.0`, compact `73`-byte `P2WSH` hash-lock adapters (`<32-byte p2mr_root> OP_DROP OP_SHA256 <32-byte H_leaf> OP_EQUAL`) execute natively today.

### Shared-State Epoch, Anti-Withholding Weight Floor, and Reuse Law

At height $h$, full nodes publish canonical shared epoch state $E_h$ containing `prev_block_hash`, canonical fee-maximizing transaction template root, network target $T_{\text{net}, h}$, share threshold $T_{\text{share}, h}$, and parent commitment $C_{h-1}$. Contributors run `particleaccelerator` (`pa engines spawn`) to acquire disjoint `(version_idx, base_nonce, count)` leases and evaluate shared pre-rolled midstates. Under the verified `minefield` reuse law:

$$S(N) = \rho \left(1 - \frac{1}{N}\right)$$

amortizing the `46` nonce-dependent Block-2 schedule words across $N$ version-rolled headers eliminates duplicate expansion in proportion to $\rho$ ($\rho = 0.167365$, $R^2 = 0.981627$ on Apple M1 Metal; $\rho = 0.168\text{ to }0.170$ on GTX 1050 Ti).

To eliminate block-withholding sabotage while preventing lucky-hash lottery variance, each qualifying share with 256-bit digest integer $H_i \le T_{\text{share}, h}$ is weighted at its clamped achieved target $T_{\text{eff}, i} = \max(H_i, T_{\text{net}, h})$:

$$w_i = \left\lfloor \frac{2^{256}}{T_{\text{eff}, i} + 1} \right\rfloor$$

A share that solves the full block ($H_i \le T_{\text{net}, h}$) earns maximum bounded weight $w_{\max} = \lfloor 2^{256} / (T_{\text{net}, h} + 1) \rfloor$ and closes the epoch immediately, making block withholding strictly unprofitable while capping outlier hashes at $w_{\max}$.

### Parent Commitment ($h$) and Planetary Next-Block Payback ($h+1$)

Admitted shares $\mathcal{W}_h$ sort deterministically by `work_id`, hash into `SHA256d` leaves, and reduce to 32-byte Merkle root $C_h$ committed in parent block $h$'s coinbase via `OP_RETURN` `0x6a 0x24 0x4d 0x46 0x30 0x31` (`MF01 || C_h`).

Child block $h+1$ settles total available reward $R_{h+1} = \text{Subsidy}_{h+1} + \text{Fees}_{h+1}$ across admitted contributor weights $W_h = \sum_c w_c > 0$. Each contributor $c$ accrues exact integer satoshis:

$$p_c = \left\lfloor \frac{R_{h+1} \cdot w_c}{W_h} \right\rfloor$$

with remainder $r = R_{h+1} - \sum_c p_c$ distributed `+1` satoshi per contributor in descending order of $(R_{h+1} \cdot w_c) \bmod W_h$ (tie-break ascending `work_id`) so $\sum_c p_c = R_{h+1}$ holds identically.

To support millions of simultaneous planetary GPUs inside Bitcoin's `4,000,000` weight limit without dust bloat, contributors with $p_c \ge P_{\min}$ (`2,000` sats default, up to `M_max = 2,048` direct outputs ordered by descending $p_c$) settle as direct `P2MR` coinbase outputs in block $h+1$, while all remaining positive payouts settle into one zero-custody coinbase **`P2MR` Cooperative Rollup Output** (`OP_2 <S_root>`) committing each contributor's exact leaf `(world_id, scriptPubKey, p_c)` (`84,297` vBytes / `< 8.5%` block weight verified at `10,000` concurrent contributors conserving `312,500,000` sats).

### `httpc` Conjugate Relay, Omission Challenge, and Causal Shadow-Reorg Finality

- **Air-gap-free conjugate transport (`httpc`):** Wallets, miners, and nodes exchange state inside fixed `4,096`-byte `HTTPC01` conjugate envelopes ($F(s, a) = (o, t)$, $G(\pi(s), a) = (o, \pi(t))$), holding packet-length leakage at $\Delta(\mathcal{O}(H_1), \mathcal{O}(H_2)) = 0$. Online hosts store only public coordinates while physical witnesses release output-bound `WOTS-SHA256` preimages at spend time, removing the need for air-gapped computers.
- **Omission censorship rejection:** A `3`-of-`5` `pricklypair` witness quorum (`overlap >= 3`) issues pre-cutoff hash-preimage admission receipts over `(epoch_height, work_id, contributor_world, work_weight, timestamp_ns)`. Any full node presented with a valid pre-cutoff receipt omitted from $C_h$ rejects the censoring block (`ERR_OMISSION_CENSORSHIP`).
- **Defense against zero-erasure secret 51% shadow chains:** Each epoch commitment $C_h$ binds to the live distributed `pricklypair` Epoch Witness Quorum root exchanged across independent public node operators during epoch $h$, and online full nodes enforce a rolling settlement finality horizon of $K_{\text{final}} = 6$ settled blocks. Because arbitrary private computation cannot forge unrevealed `SHA-256` witness preimages held by independent public operators, any secret offline shadow fork attempting a deep reorganization fails consensus validation (`ERR_UNWITNESSED_PRIVATE_REORG` and `ERR_SETTLEMENT_FINALITY_LOCKED`).

## Security Analysis and Empirical Regimes

Every attack vector and hardware measurement is bounded explicitly:

| Security / Hardware Vector | Verified Mechanism or Metric | Verification Scope |
|---|---|---|
| Zero-erasure private 51% shadow reorg | Incentive flip ($p_c \cdot V > 0$) + live witness quorum binding + $K_{\text{final}} = 6$ lock (`ERR_UNWITNESSED_PRIVATE_REORG`) | Verified in `minefield_node.py --verify` |
| Mempool preimage front-running | `67`-chain `WOTS-SHA256` (`2,144` B witness, `0` pubkeys) rejects address & 1-sat tamper (`ERR_MEMPOOL_OUTPUT_SNIPE`) | Verified in `pricklypair_authority.py --self-test` |
| Block-withholding sabotage | Achieved-target clamping $T_{\text{eff}} = \max(H_i, T_{\text{net}})$ awards maximum bounded weight $w_{\max}$ to block hits | Verified in `minefield_node.py --verify` |
| Planetary coinbase UTXO scaling | `10,000` GPUs conserve `312,500,000` sats in `84,297` vB (`< 8.5%` block weight) via `P2MR` rollup root | Verified in `bip_test_vectors.json` |
| Share omission censorship | `3`-of-`5` `pricklypair` quorum admission receipt invalidates censoring parent (`ERR_OMISSION_CENSORSHIP`) | Verified on live regtest & `ADVERSARIAL-SIGNET-001` |
| Virtual particle engine (`particleaccelerator`) | `225.04 MH/s` vs `82.24 MH/s` naive (`2.7365x`), $\rho = 0.167365$ ($R^2 = 0.9816$), `12.31 MiB` max RSS at `E = 32` | Measured on Apple M1 Metal (`OPTIMAL-MINING-M1-METAL.json`) |
| Metered GPU energy (`minefield`) | `65.32%` energy reduction (`9,001.5 J -> 3,121.6 J`, `522.4 MH/s`, $\rho = 0.168..0.170`) | Measured on GTX 1050 Ti (`STONEMINER-HARDWARE-001`) |
| Live regtest settlement & keyless spend | `29` Metal shares, `5,000,000,000` sats settled (`39f6b63f...`), keyless `dice` spend (`b126ba35...`, `0` signatures) | Measured on `bitcoind v31.3.0` (`E2E-MINEFIELD-PA-REGTEST.json`) |
| Physical reversible resonator (`aquarius` A19) | `11.7M TOPS/W` gate / `23,400 TOPS/W` gross INT8 (`~30 k_B T ln 2` per swap at `2 W` perimeter power) | 300 K 3D sapphire simulation (`Prototype 1.5.0`) |

## Backward Compatibility

This proposal deploys as a **soft fork** compatible with unpatched Bitcoin full nodes. Parent `MF01` commitments use standard unspendable `OP_RETURN` outputs, child payback outputs and `P2MR` rollup roots obey existing subsidy-plus-fee caps and 100-block maturity rules, `OP_CHECKBOUNDARY` redefines upgradable `OP_NOP4` cleanly inside witness scripts, and `P2WSH` keyless hash-lock adapters execute on unmodified Bitcoin Core `v31.3.0` today.

## Reference Implementation

- **minefield** (full-node soft-fork verifier, `WOTS-SHA256` & `P2MR` authority, `10k` rollup engine, `httpc` relay, regtest E2E, and this BIP): `https://github.com/colony-technology/minefield`
- **particleaccelerator** (native Apple Metal + NVIDIA CUDA 4-kernel SHA256d engine, `pa` CLI, and M1 optimality suite): `https://github.com/colony-technology/particleaccelerator`
- **pricklypair** (keyless boundary authority, `189`-policy mirror algebra, `dice` / `fido` / `phone` socket): `https://github.com/colony-technology/pricklypair`
- **httpc** (conjugate state transfer and fixed-geometry relay, v0.3.0): `https://github.com/colony-technology/httpc`
- **softspace** (IETF `draft-lmtlssss-softspace-00`, Zenodo DOI `10.5281/zenodo.24782017`): `https://github.com/colony-technology/softspace`

## Test Vectors

Reproducible vectors verified via `python3 firmware/pricklypair_authority.py --self-test` and `python3 firmware/minefield_node.py --verify` (`189/189` mirror involutions, `67`-chain `WOTS-SHA256` mempool-snipe rejection, `17`-contributor `5,000,000,000`-sat conservation, `10,000`-GPU `312,500,000`-sat `P2MR` rollup conservation, anti-withholding weight clamping, unwitnessed shadow-reorg rejection, and `7/7` block-level adversarial rejections) ship in `receipts/bip_test_vectors.json` and `receipts/E2E-MINEFIELD-PA-REGTEST.json`.

## Copyright

This BIP is licensed under the BSD 2-Clause License (`BSD-2-Clause`). Companion firmware code is licensed under MIT and research receipts under CC BY 4.0.
