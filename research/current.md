# minefield / current proof cursor

BIP v0.4.17 retains the circle013–030 receipts and records qbit and pricklypair 0.3.0 as application-layer work. A fresh native exact-field regtest job checked 4,194,304 full headers and emitted a 16-byte witness accepted by two connected stock Core nodes. A matched pre-target Hamming sample found 203 versus 240 control hits at eight leading zero bits; faster target-valid witness yield remains the mining gate. Connected regtest MFCL v3 and signed custom signet have exact Core readback. Public testnet4 served a valid side block to eight requesting peers; external active-chain readback remains open. The 11,148.8967 YH/s native value counts represented coordinates, while 1,024 emitted headers received exact SHA256d checks in the one-command regtest loop. Next: target-preserving selection, complete MF01 verifier including origin-backed carry and P2MR, objective node energy, and public relay against live difficulty.

# minefield / circle011

current: `CIRCLE011-PERSISTENT-LEDGER-AND-MULTISOURCE-EPOCHS`  
last accepted: `CIRCLE011-RELAY-003` (connected native signet relay and rejection), `CIRCLE011-SIGNET-002` (signed native consensus differential) and `CIRCLE011-PRUNE-REORG-001` (pruned tip frontier, restart and recent reorganization); prior `STONEMINER-HARDWARE-001`
next: `CIRCLE011-LIVE-TIP-PUBLIC-TESTNET4-SIGNAL`
repository branch: `main`  
research: [unified_research.md](research/circle011/unified_research.md)  
equations: [phase_to_energy_mathematics.md](research/circle011/phase_to_energy_mathematics.md)  
prediction data: [prediction_register.json](research/circle011/prediction_register.json)

## results

| source | result | test or model |
| --- | --- | --- |
| circle011-relay-003 | four fully handshaken core 28.1 peers accepted four signed blocks through p2p; stock announced a signed payout mutation, while three patched peers observed its pow-valid block, rejected it under mfcl, and retained the height-three tip | isolated p2pk custom signet; [source and receipt](circle011/relay_003/readme.md) |
| circle011-signet-002 | three patched and one unmodified core 28.1 nodes accepted four signed custom-signet blocks; 16 block readbacks; a conserved-total one-satoshi payout mutation was accepted by stock and rejected by each patched node as `bad-mf-payout-amount` | isolated p2pk custom signet, native validation, zero peers; [source and receipt](circle011/signet_002/readme.md) |
| circle011-prune-reorg-001 | height 604 with `pruneheight=166`; pruned node accepted source at 605 and payout at 606, retained the tip after restart, followed a recent three-block fork and rejected a cross-branch source on both nodes | two patched regtest nodes, native pruning and reorganization; [source and receipt](circle011/prune_reorg_001/readme.md) |
| coherence001 | `S(N)=ρ(1−1/N)`; 105/105 configurations; 589,056 exact outputs | identical admissible requests and retained source state |
| circle010 | four patched bitcoin core validators; 141 distinct primary work items; 17 payout outputs; 5,000,000,000 lab sats | block validation, payout conservation and rejection controls |
| circle010 | planner cpu −98.54% across 18 matched pairs; additional verification cpu −32.42% | paired cpu measurements |
| clock-boundary-001 t1 | 21/21 phase-law cases; maximum relative sampling difference 1.274% | gaussian oscillator model |
| clock-boundary-001 t1b | 18/18 marker-loss and drift cases; maximum difference 0.065% | mixed phase model; 12.706% marker-loss threshold for stated parameters |
| clock-boundary-001 t2 | 786,432 sha256d candidates per steady and pulse schedule; zero digest differences; 3,027 share-target and 197 easy-target hits | exact software sha256d; virtual pulse schedule |
| clock-boundary-001 t3 | 3,027 signed source-bound shares; five invalid controls rejected; frozen 2,010-share ancestor; alternate 1,040-share third source | software ledger, snapshot and reorganization model |
| clock-boundary-001 t4 | `E_block ∝ D/η` | complete-system energy model; `η` is effective hashes per joule |

| composition-energy-001 | 64 matched sha256d identities; exact rational state/cost; complete model energy −24.861153%; continuous lower bound −24.101017%; all-time rail floor ≥0.813972874 | quadratic retained composition and rational rlc error enclosure |
| buffer-closure-001 | 64 distinct sha256d identities; exact source/loss/storage balance; complete model energy −30.579762%; reversible capacity 82.327997× lower; peak step-power 15.957045× lower; continuous rail floor 0.800784 | state-dependent prefix monoid and exact 16-lane rlc/paired-load model |
| negative-control-signet-001 | five unmodified core 28.1 custom-signet nodes, seven blocks, offline/reorg/restart; separate real-sha256d oracle with 2,048 included proofs, seven nonconforming cases, signed witnesses and payout conservation | native signet network baseline and independent negative-control protocol oracle; patched core signet next |

| stoneminer-hardware-001 | 21,474,836,480 distinct sha256d candidates through three paths, the same four verified hits; 9,001.5 j against 3,121.6 j by the card's own meter; `S(N)=ρ(1−1/N)` on hardware with ρ 0.168 to 0.170 in joules for n = 2 to 5; order alone −19.6% energy per candidate; live 522.4 mh/s, 15 of 15 shares accepted | gtx 1050 ti, gpu board power by the card's sensor; external reference ccminer at 404 to 433 mh/s (best outside kernel 433) |

## equations and predictions

phase order for `N` equal phasors with independent gaussian error `σ`:

`G(N,σ)=1+(N−1)exp(−σ²)`

marker-loss probability `l`, jitter `σ_j`, and epoch drift `σ_d`:

`G=1+(N−1)exp(−σ_j²)[(1−l)+l exp(−σ_d²/2)]²`

for `N` identical periodic current lanes at offsets `θ_j=2πj/N`, harmonics whose index is not divisible by `N` cancel. with independent gaussian tracking errors, their expected leakage is `N[1−exp(−m²σ²)]`. the 99.17% simulated phase-rms reduction from beam gives a small-error leakage factor of `0.0083²` if that measured error maps to the interleaving offset error. the phase compiler must establish that mapping.

for a voltage ratio `v`, a reusable dynamic-work fraction `f`, and retained-cost fraction `r`:

`e_dynamic=v²[(1−f)+fr]`

the example of a 0.80 v to 0.68 v supply gives a dynamic-energy factor of `0.7225`. with `f=0.1` and `r=0.0146`, the scenario factor is `0.65130485`. the measured rail and switching fractions will set the device result.

`E_block,new/E_block,old = (D_new/D_old)(η_old/η_new)`. difficulty ×1,000 and energy per block ÷1,000 require complete effective hashes/j ×1,000,000.


quadratic retained energy includes cross-terms: `Q=Q_A+F_A^T Q_B F_A`, `q=q_A+F_A^T(q_B+2Q_B b_A)`, `d=d_A+d_B+q_B^T b_A+b_A^T Q_B b_A`. the exact-rational model gives a complete reduction of 24.861153% at its declared parameters. across the continuous rlc enclosure, the complete-energy reduction is at least 24.101017% and minimum rail voltage is at least 0.813972874 for a 0.8 floor. [model and proof](research/circle011/composition_energy_theorem.md) and [error certificate](research/circle011/continuous_error_result.json).

## buffer-closure-001

source work, resistor loss and stored-energy change close exactly at every bilinear rlc step. the paired schedule reaches the global minimum buffer excursion in the declared 64-work family. the fixed-energy order-only capacity reduction is 5.6×. the constant-input continuous voltage floor is `249V/250`, with minimum permitted supply `200/249`; the modeled tuned supply `201/250` yields 0.800784. a parameter box retains at least 21.602557% modeled complete-energy saving with full declared overhead. [theorem](research/circle011/buffer_closure_001/buffer_closure_theorem.md) · [exact results](research/circle011/buffer_closure_001/buffer_closure_result.json) · [vector traces](research/circle011/buffer_closure_001/buffer_trace.svg).

## negative-control-signet-001

five unmodified bitcoin core 28.1 nodes accepted seven mined blocks on isolated op_true custom signet, recovering after an offline peer, competing chain and restart. separately, the negative-control protocol oracle processed 65,536 actual sha256d candidate headers, checked 2,048 included proofs with direct and retained hashing, rejected seven invalid model-envelope cases and allocated 5 billion laboratory satoshis exactly. an omitted qualifying proof changes owner payout by 671,377 lab sats in the declared example; an included-only block cannot prove whether omitted work was submitted. independent 5-of-7 ed25519 acknowledgments make receipt observable outside consensus with an explicit liveness tradeoff. patched-node signet consensus remains the next test. [full report](research/circle011/negative_control_signet_001/experiment_report.md), [protocol results](research/circle011/negative_control_signet_001/negative_control_result.json), [native signet results](research/circle011/negative_control_signet_001/native_signet_result.json).

## stoneminer-hardware-001

the lab's first hardware confirmation. one gtx 1050 ti, its own power samples as the meter. the same 21,474,836,480 distinct candidates (block 1's header in five versions, every nonce) went through the first kernel, the retained kernel and the retained five-header kernel; each returned the same four hits, every hash rechecked on the cpu. energy with setup included: 9,001.5 j, 3,496.2 j and 3,121.6 j. at steady load the card holds about 69 w and moves its clock, so its rate is its hashes per joule: 0.4041 j per million candidates for the first kernel at 1,695 mhz, 0.1301 for the retained five-header kernel at 1,923 mhz. the reuse law holds on the device with ρ between 0.168 and 0.170 in joules for n = 2 to 5 (p01). grouping the same lanes so that they execute in step takes 19.6% of the energy per candidate away with identical instructions and data (p16); the order of the candidates themselves changes nothing. ccminer's kernels run 404 to 433 mh/s on the same card (released 2.3.1: 404 to 417; the stronger unmerged one: 430 to 433): the first kernel was 2.5 times slower than the best of them, the retained five-header path is 22% faster and the one-header path 6%. the grouping carries to their stronger kernel, which this lab did not write: two changed launch lines take it from 431 to 457 mh/s. the meter is gpu board power, uncalibrated; a wall meter, a second device and lane currents are the hardware follow-up. [report](research/circle011/stoneminer_hardware_001/experiment_report.md) · [result record](research/circle011/stoneminer_hardware_001/stoneminer_hardware_result.json) · [manifest](research/circle011/stoneminer_hardware_001/experiment_manifest.json) · [source repository](https://github.com/colonytech/minefield).

## next experiment

1. repeat the m1 signal's actual sha256d block acceptance on public testnet4 with normal peer propagation and an unmodified core node. keep the experimental mfcl validity rule on isolated custom signet until a deployment proposal and activation design are agreed.
2. align the executable mfcl v0.2.0 packet and settlement rule with the public mf01 v0.4.2 bip draft. specify exact consensus bytes, activation, old-node validity, and rejection vectors before seeking adoption.
3. exercise snapshot import, deeper reorganization near pruning limits, proof omission, producer censorship and witnessed submission deadlines.
4. extend the hardware energy record with a whole-machine wall meter, a second device, and lane-current measurements.

the [circle010 source and fixture](circle010/consensus/readme.md) and the circle011 receipts are in this repository. the first custom-signet differential used rpc with zero peers; circle011-relay-003 added connected p2p relay and native rejection. the m1 testnet4 result is an isolated genesis-branch block accepted by unmodified core with network disabled. public propagation and activation have not yet been observed.

## files

- [quadratic energy theorem](research/circle011/composition_energy_theorem.md)
- [exact model results](research/circle011/composition_energy_result.json)
- [continuous error bounds](research/circle011/continuous_error_result.json)

- [clock-boundary-001 report](experiments/volt002-circle004-20261103/13-clock-boundary-001-20261106/05_discovery_report.md)
- [experiment manifest](experiments/volt002-circle004-20261103/13-clock-boundary-001-20261106/final_manifest.json)
- [experiment handoff](experiments/volt002-circle004-20261103/13-clock-boundary-001-20261106/next_handoff.json)
- [public source repository](https://github.com/colonytech/minefield)

experiment source commit: `8452923ff85ea616430b8ea9a2392720c1956e57`  
synthesis source commit: `73d89369fc62375084b1babfe5d5086cd795ad39`  
shc path: `/MineField-Workspace/`

model source commit: `85ff7f9a8e19a01e139cfde04eec90f45c63d07d`
