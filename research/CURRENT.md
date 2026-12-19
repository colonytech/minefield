# Minefield / CIRCLE011

Current: `CIRCLE011-PERSISTENT-LEDGER-AND-MULTISOURCE-EPOCHS`  
Last accepted: `CIRCLE011-RELAY-003` (connected native signet relay and rejection), `CIRCLE011-SIGNET-002` (signed native consensus differential) and `CIRCLE011-PRUNE-REORG-001` (pruned tip frontier, restart and recent reorganization); prior `STONEMINER-HARDWARE-001`
Next: `CIRCLE011-LIVE-TIP-PUBLIC-TESTNET4-SIGNAL`
Repository branch: `main`  
Research: [UNIFIED_RESEARCH.md](research/circle011/UNIFIED_RESEARCH.md)  
Equations: [PHASE_TO_ENERGY_MATHEMATICS.md](research/circle011/PHASE_TO_ENERGY_MATHEMATICS.md)  
Prediction data: [PREDICTION_REGISTER.json](research/circle011/PREDICTION_REGISTER.json)

## Results

| Source | Result | Test or model |
| --- | --- | --- |
| CIRCLE011-RELAY-003 | Four fully handshaken Core 28.1 peers accepted four signed blocks through P2P; stock announced a signed payout mutation, while three patched peers observed its PoW-valid block, rejected it under MFCL, and retained the height-three tip | Isolated P2PK custom signet; [source and receipt](circle011/relay_003/README.md) |
| CIRCLE011-SIGNET-002 | Three patched and one unmodified Core 28.1 nodes accepted four signed custom-signet blocks; 16 block readbacks; a conserved-total one-satoshi payout mutation was accepted by stock and rejected by each patched node as `bad-mf-payout-amount` | Isolated P2PK custom signet, native validation, zero peers; [source and receipt](circle011/signet_002/README.md) |
| CIRCLE011-PRUNE-REORG-001 | Height 604 with `pruneheight=166`; pruned node accepted source at 605 and payout at 606, retained the tip after restart, followed a recent three-block fork and rejected a cross-branch source on both nodes | Two patched regtest nodes, native pruning and reorganization; [source and receipt](circle011/prune_reorg_001/README.md) |
| COHERENCE001 | `S(N)=ρ(1−1/N)`; 105/105 configurations; 589,056 exact outputs | Identical admissible requests and retained source state |
| CIRCLE010 | Four patched Bitcoin Core validators; 141 distinct primary work items; 17 payout outputs; 5,000,000,000 lab sats | Block validation, payout conservation and rejection controls |
| CIRCLE010 | Planner CPU −98.54% across 18 matched pairs; additional verification CPU −32.42% | Paired CPU measurements |
| CLOCK-BOUNDARY-001 T1 | 21/21 phase-law cases; maximum relative sampling difference 1.274% | Gaussian oscillator model |
| CLOCK-BOUNDARY-001 T1B | 18/18 marker-loss and drift cases; maximum difference 0.065% | Mixed phase model; 12.706% marker-loss threshold for stated parameters |
| CLOCK-BOUNDARY-001 T2 | 786,432 SHA256d candidates per steady and pulse schedule; zero digest differences; 3,027 share-target and 197 easy-target hits | Exact software SHA256d; virtual pulse schedule |
| CLOCK-BOUNDARY-001 T3 | 3,027 signed source-bound shares; five invalid controls rejected; frozen 2,010-share ancestor; alternate 1,040-share third source | Software ledger, snapshot and reorganization model |
| CLOCK-BOUNDARY-001 T4 | `E_block ∝ D/η` | Complete-system energy model; `η` is effective hashes per joule |

| COMPOSITION-ENERGY-001 | 64 matched SHA256d identities; exact rational state/cost; complete model energy −24.861153%; continuous lower bound −24.101017%; all-time rail floor ≥0.813972874 | Quadratic retained composition and rational RLC error enclosure |
| BUFFER-CLOSURE-001 | 64 distinct SHA256d identities; exact source/loss/storage balance; complete model energy −30.579762%; reversible capacity 82.327997× lower; peak step-power 15.957045× lower; continuous rail floor 0.800784 | State-dependent prefix monoid and exact 16-lane RLC/paired-load model |
| NEGATIVE-CONTROL-SIGNET-001 | Five unmodified Core 28.1 custom-signet nodes, seven blocks, offline/reorg/restart; separate real-SHA256d oracle with 2,048 included proofs, seven nonconforming cases, signed witnesses and payout conservation | Native signet network baseline and independent negative-control protocol oracle; patched Core signet next |

| STONEMINER-HARDWARE-001 | 21,474,836,480 distinct SHA256d candidates through three paths, the same four verified hits; 9,001.5 J against 3,121.6 J by the card's own meter; `S(N)=ρ(1−1/N)` on hardware with ρ 0.168 to 0.170 in joules for N = 2 to 5; order alone −19.6% energy per candidate; live 522.4 MH/s, 15 of 15 shares accepted | GTX 1050 Ti, GPU board power by the card's sensor; external reference ccminer at 404 to 433 MH/s (best outside kernel 433) |

## Equations and predictions

Phase order for `N` equal phasors with independent Gaussian error `σ`:

`G(N,σ)=1+(N−1)exp(−σ²)`

Marker-loss probability `l`, jitter `σ_j`, and epoch drift `σ_d`:

`G=1+(N−1)exp(−σ_j²)[(1−l)+l exp(−σ_d²/2)]²`

For `N` identical periodic current lanes at offsets `θ_j=2πj/N`, harmonics whose index is not divisible by `N` cancel. With independent Gaussian tracking errors, their expected leakage is `N[1−exp(−m²σ²)]`. The 99.17% simulated phase-RMS reduction from BEAM gives a small-error leakage factor of `0.0083²` if that measured error maps to the interleaving offset error. The phase compiler must establish that mapping.

For a voltage ratio `v`, a reusable dynamic-work fraction `f`, and retained-cost fraction `r`:

`e_dynamic=v²[(1−f)+fr]`

The example of a 0.80 V to 0.68 V supply gives a dynamic-energy factor of `0.7225`. With `f=0.1` and `r=0.0146`, the scenario factor is `0.65130485`. The measured rail and switching fractions will set the device result.

`E_block,new/E_block,old = (D_new/D_old)(η_old/η_new)`. Difficulty ×1,000 and energy per block ÷1,000 require complete effective hashes/J ×1,000,000.


Quadratic retained energy includes cross-terms: `Q=Q_A+F_A^T Q_B F_A`, `q=q_A+F_A^T(q_B+2Q_B b_A)`, `d=d_A+d_B+q_B^T b_A+b_A^T Q_B b_A`. The exact-rational model gives a complete reduction of 24.861153% at its declared parameters. Across the continuous RLC enclosure, the complete-energy reduction is at least 24.101017% and minimum rail voltage is at least 0.813972874 for a 0.8 floor. [Model and proof](research/circle011/COMPOSITION_ENERGY_THEOREM.md) and [error certificate](research/circle011/CONTINUOUS_ERROR_RESULT.json).

## BUFFER-CLOSURE-001

Source work, resistor loss and stored-energy change close exactly at every bilinear RLC step. The paired schedule reaches the global minimum buffer excursion in the declared 64-work family. The fixed-energy order-only capacity reduction is 5.6×. The constant-input continuous voltage floor is `249V/250`, with minimum permitted supply `200/249`; the modeled tuned supply `201/250` yields 0.800784. A parameter box retains at least 21.602557% modeled complete-energy saving with full declared overhead. [Theorem](research/circle011/buffer_closure_001/BUFFER_CLOSURE_THEOREM.md) · [Exact results](research/circle011/buffer_closure_001/BUFFER_CLOSURE_RESULT.json) · [Vector traces](research/circle011/buffer_closure_001/BUFFER_TRACE.svg).

## NEGATIVE-CONTROL-SIGNET-001

Five unmodified Bitcoin Core 28.1 nodes accepted seven mined blocks on isolated OP_TRUE custom signet, recovering after an offline peer, competing chain and restart. Separately, the negative-control protocol oracle processed 65,536 actual SHA256d candidate headers, checked 2,048 included proofs with direct and retained hashing, rejected seven invalid model-envelope cases and allocated 5 billion laboratory satoshis exactly. An omitted qualifying proof changes owner payout by 671,377 lab sats in the declared example; an included-only block cannot prove whether omitted work was submitted. Independent 5-of-7 Ed25519 acknowledgments make receipt observable outside consensus with an explicit liveness tradeoff. Patched-node signet consensus remains the next test. [Full report](research/circle011/negative_control_signet_001/EXPERIMENT_REPORT.md), [protocol results](research/circle011/negative_control_signet_001/NEGATIVE_CONTROL_RESULT.json), [native signet results](research/circle011/negative_control_signet_001/NATIVE_SIGNET_RESULT.json).

## STONEMINER-HARDWARE-001

The lab's first hardware confirmation. One GTX 1050 Ti, its own power samples as the meter. The same 21,474,836,480 distinct candidates (block 1's header in five versions, every nonce) went through the first kernel, the retained kernel and the retained five-header kernel; each returned the same four hits, every hash rechecked on the CPU. Energy with setup included: 9,001.5 J, 3,496.2 J and 3,121.6 J. At steady load the card holds about 69 W and moves its clock, so its rate is its hashes per joule: 0.4041 J per million candidates for the first kernel at 1,695 MHz, 0.1301 for the retained five-header kernel at 1,923 MHz. The reuse law holds on the device with ρ between 0.168 and 0.170 in joules for N = 2 to 5 (P01). Grouping the same lanes so that they execute in step takes 19.6% of the energy per candidate away with identical instructions and data (P16); the order of the candidates themselves changes nothing. ccminer's kernels run 404 to 433 MH/s on the same card (released 2.3.1: 404 to 417; the stronger unmerged one: 430 to 433): the first kernel was 2.5 times slower than the best of them, the retained five-header path is 22% faster and the one-header path 6%. The grouping carries to their stronger kernel, which this lab did not write: two changed launch lines take it from 431 to 457 MH/s. The meter is GPU board power, uncalibrated; a wall meter, a second device and lane currents are the hardware follow-up. [Report](research/circle011/stoneminer_hardware_001/EXPERIMENT_REPORT.md) · [Result record](research/circle011/stoneminer_hardware_001/STONEMINER_HARDWARE_RESULT.json) · [Manifest](research/circle011/stoneminer_hardware_001/EXPERIMENT_MANIFEST.json) · [Source repository](https://github.com/colonytech/minefield).

## Next experiment

1. Repeat the M1 signal's actual SHA256d block acceptance on public testnet4 with normal peer propagation and an unmodified Core node. Keep the experimental MFCL validity rule on isolated custom signet until a deployment proposal and activation design are agreed.
2. Align the executable MFCL v0.2.0 packet and settlement rule with the public MF01 v0.4.2 BIP draft. Specify exact consensus bytes, activation, old-node validity, and rejection vectors before seeking adoption.
3. Exercise snapshot import, deeper reorganization near pruning limits, proof omission, producer censorship and witnessed submission deadlines.
4. Extend the hardware energy record with a whole-machine wall meter, a second device, and lane-current measurements.

The [CIRCLE010 source and fixture](circle010/consensus/README.md) and the CIRCLE011 receipts are in this repository. The first custom-signet differential used RPC with zero peers; CIRCLE011-RELAY-003 added connected P2P relay and native rejection. The M1 testnet4 result is an isolated genesis-branch block accepted by unmodified Core with network disabled. Public propagation and activation have not yet been observed.

## Files

- [Quadratic energy theorem](research/circle011/COMPOSITION_ENERGY_THEOREM.md)
- [Exact model results](research/circle011/COMPOSITION_ENERGY_RESULT.json)
- [Continuous error bounds](research/circle011/CONTINUOUS_ERROR_RESULT.json)

- [CLOCK-BOUNDARY-001 report](experiments/VOLT002-CIRCLE004-20261103/13-clock-boundary-001-20261106/05_DISCOVERY_REPORT.md)
- [Experiment manifest](experiments/VOLT002-CIRCLE004-20261103/13-clock-boundary-001-20261106/FINAL_MANIFEST.json)
- [Experiment handoff](experiments/VOLT002-CIRCLE004-20261103/13-clock-boundary-001-20261106/NEXT_HANDOFF.json)
- [Public source repository](https://github.com/colonytech/minefield)

Experiment source commit: `8452923ff85ea616430b8ea9a2392720c1956e57`  
Synthesis source commit: `73d89369fc62375084b1babfe5d5086cd795ad39`  
SHC path: `/MineField-Workspace/`

Model source commit: `85ff7f9a8e19a01e139cfde04eec90f45c63d07d`
