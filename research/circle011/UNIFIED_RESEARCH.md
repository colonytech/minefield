# Minefield / CIRCLE011 research

Date: 2026-11-06  
Branch: `main`  
Last experiment: `CLOCK-BOUNDARY-001`  
Next experiment: `CLOCK-BOUNDARY-002`

## 1. System

Minefield connects retained exact computation, timed electrical execution, verifiable contributions, and deterministic Bitcoin settlement. Each component has its own evidence. The system now has one common work identity, one timing and source epoch, one validation rule, and one energy objective.

The unifying mechanism is **retained state + a small common boundary + exact local work + independent settlement**.

The network timing marker defines an epoch. Local machines retain their source program and phase plan. Each machine executes a distinct admitted work interval. Receipts bind the resulting proofs to the source. Full nodes independently validate the committed contributions and enforce the exact payout rule. The persistent ledger carries accepted work across new epochs and reorganizations.

The engineering objective is to minimize **complete joules per distinct verified work unit**. It includes hashing, source planning, clock delivery, transport, validation, supply conversion, idle power, and cooling. An economic view records both joules per settled satoshi and satoshis per joule. Actual energy measurement and participant attribution are separate required data channels.

## 2. Experiments

| Foundation | Accepted evidence | Function in the unified system |
| --- | --- | --- |
| Stored Compute, CARRY and exact cut algebra | Exact Boolean derivatives, bounded carry states, source-conditioned reuse, and earlier target/circuit receipts | Retain intermediate state and update only affected computation |
| COHERENCE001, 2026-10-31 | Reuse law `S(N)=ρ(1−1/N)` for identical admissible requests. The reported 105 configurations and 589,056 outputs match the construction | Establish the shared-work economy and its admissibility condition |
| BEAM003/004 | Folded SHA hardware, event-clocked state, and lower clock-event activity. The earlier digital studies report 85–87% fewer selected register-clock events | Remove physical transitions from retained and idle logic |
| COHERENCE005 | Reported 65.5399× modeled directional concentration over 64 sources | Select collective modes through phase control |
| FIELD002 / VOLT001 | Retained phase/voltage control. VOLT001 recovered 0.259426 mV modeled headroom and 0.0431617% modeled source-energy reduction | Convert phase response into admitted electrical programs |
| NETWORK001/002 | Four Bitcoin Core nodes, 16 clocked SHA lanes, 17 recipients, reorganization recovery. Earlier pipeline: 33.01% less operational CPU and 71.87% less framed application traffic | Connect real work, independent nodes, and contributor settlement |
| CIRCLE010 | Four patched validators enforced valid and invalid blocks, 141 distinct primary work items, 17 exact payouts, and 5,000,000,000 laboratory satoshis. The retained planner reduced paired CPU by 98.54%. The retained added validator reduced median paired thread CPU by 32.42% | Establish a bounded, independent, enforceable collective-work and payout rule |
| CIRCLE010 closed source | Fifteen actual digital rail commands, 272 matching SHA256d outputs, five independent numerical electrical audits, 0.454906% modeled ideal-source energy reduction | Bind the same source and execution certificate to the consensus journey |
| COMMS001, 2026-11-05 | Analytical `E_old=1+k` and `E_new=r+qk`. The `q=0.02` value is a communication sensitivity parameter | Provide the transport-cost term and a fiber-coexistence research route |
| CLOCK-BOUNDARY-001 | T1 21/21 and T1B 18/18 phase-model cases. T2 786,432 exact SHA256d candidates per schedule. T3 3,027 signed source-bound receipts and snapshot/reorganization replay. T4 complete-system energy frontier | Join the clock, exact work, ledger persistence model, and energy equation |

Source paths, test conditions, negative cases and hashes are in each experiment manifest.

## 3. Epoch timing

The shared network ping is a narrow **time boundary**. It distributes an epoch reference instead of a complete execution history. Calibrated receivers account for path delay. Local oscillators then produce their own phase-controlled work.

For `N` equal phasors with independent Gaussian phase error `σ`, the exact expected normalized coherent intensity is:

\[
G(N,\sigma)=1+(N-1)e^{-\sigma^2}.
\]

For a missed-marker probability `l`, residual jitter `σ_j`, and single-epoch drift `σ_d`, CLOCK-BOUNDARY-001 established the exact mixed model:

\[
G(N,\sigma_j,\sigma_d,l)=1+(N-1)e^{-\sigma_j^2}
\left[(1-l)+le^{-\sigma_d^2/2}\right]^2.
\]

T1 and T1B matched their registered Monte Carlo gates. At 1 MHz and 10 ns residual jitter, the stated 600-second/0.0001-Hz drift case allows a 12.706% missed-marker probability at the defined 16-node order threshold. This is a design value for that model.

The marker controls an epoch. SHA256d still evaluates exact admitted headers. A new timestamp or control mode does not create extra cryptographic work identity. The signed receipt and consensus source bind the exact candidate.

## 4. Current interleaving

The global clock can maintain coherence while the electrical compiler deliberately staggers local switching phases. These two forms of phase control serve different purposes. The epoch reference aligns the system. The local offsets can cancel unwanted supply-current harmonics.

For 16 identical periodic lane-current waveforms, set `θ_j=2πj/16`. The `m`-th Fourier harmonic contains:

\[
S_m=\sum_{j=0}^{15}e^{im\theta_j}.
\]

The geometric sum gives `S_m=0` for harmonics 1 through 15. The DC component and multiples of the sixteenth harmonic remain. This is an exact circuit-model identity for identical lane waveforms and exact offsets.

With independent Gaussian phase errors `ε_j` of standard deviation `σ`, the exact expected harmonic leakage for each canceled harmonic is:

\[
\mathbb E|S_m|^2=16(1-e^{-m^2\sigma^2}).
\]

At small `mσ`, the leakage is approximately `16m²σ²`. A 99.17% reduction in **error around the commanded interleaving offsets** therefore predicts about `14,516×` less phase-error leakage power in this limit. BEAM's earlier 99.17% simulated phase-RMS result is the available controller evidence. The next integration must map that recorded phase metric to interleaved offset-tracking error. This mapping is part of the phase compiler, not a new qualification of the cryptographic proof.

For unequal machines, the compiler minimizes a weighted current spectrum rather than imposing uniform offsets. Let `Î_{jm}` be lane `j`'s harmonic current and `R_m` the real dissipative supply impedance at harmonic `m`. The electrical objective includes:

\[
E_{\mathrm{rail,ripple}}=T\sum_{m\geq1}R_m
\left|\sum_j\widehat I_{jm}e^{im\theta_j}\right|^2.
\]

The power-delivery impedance maps the current spectrum into voltage droop. The voltage margin then sets a permitted supply voltage. Dynamic switching energy scales with `C_eff V²` for an unchanged activity pattern. These equations define the complete phase-to-voltage calculation.

## 5. Energy equations

Let `f` be the share of dynamic work eligible for exact reuse. Let `r` be its retained cost fraction. Let `v` be the ratio of the new supply voltage to the reference voltage. The affected dynamic-energy ratio is:

\[
\boxed{e_{\mathrm{dynamic}}=v^2[(1-f)+fr]}.
\]

This is a prediction function. It can include the measured reuse fraction, selected commands, cell capacitance, and safe voltage margin.

For a transparent design point, choose a 0.65 V minimum logic rail. A margin change from 0.15 V to 0.03 V changes the supply from 0.80 V to 0.68 V. The equivalent switching-energy ratio is `0.7225`, a 27.75% reduction. If 10% of that dynamic work also reaches `r=0.0146`, the ratio becomes `0.65130485`, a 34.8695% reduction in the modeled dynamic component. The `r` value transfers the measured planning-CPU fraction into an explicit design scenario. The actual hardware switching fraction remains an input to the compiler.

The complete budget is:

\[
E_{\mathrm{complete}}=E_{\mathrm{hash}}+E_{\mathrm{plan}}+
E_{\mathrm{clock}}+E_{\mathrm{optical}}+E_{\mathrm{transport}}+
E_{\mathrm{verify}}+E_{\mathrm{conversion}}+
E_{\mathrm{idle}}+E_{\mathrm{cooling}}.
\]

The optimization minimizes `E_complete / distinct verified work`. It also maintains exact work coverage, local voltage limits, safe current peaks, receipt uniqueness, node acceptance, and fixed settlement rules.

The CIRCLE011 T4 scaling law is:

\[
\frac{E_{\mathrm{block,new}}}{E_{\mathrm{block,old}}}
=\frac{D_{\mathrm{new}}}{D_{\mathrm{old}}}
\frac{\eta_{\mathrm{old}}}{\eta_{\mathrm{new}}},
\qquad \eta=\frac{\text{effective hashes}}{\text{complete joules}}.
\]

The 1,000× difficulty and 1,000× lower block-energy frontier therefore requires 1,000,000× complete-system hash efficiency. T4 calculates the required budget for each nonnegative cost component.

The ten-minute pulse is the logical epoch boundary. The physical active-work duration is an independent control parameter. The existing Poisson work law defines the discovery distribution. The electrical optimizer accounts for duty factor, peak power, and thermal response.

## 6. Consensus and economics

CIRCLE010's private BIP v0.2.0 defines a canonical block source, disjoint nonce leases, bounded included proofs, source-bound work identity, exact integer weights, and child-block settlement. It uses a committed parent ledger to avoid a source/payout dependency. Four patched Core nodes enforced the added rule. An unmodified control accepted the ordinary-valid sequence and a conserved-total payout mutation that patched nodes rejected.

The accepted rule has 256-member and 4,096-extra-proof limits. A direct verifier uses `3N` SHA compression blocks for `N` positive extra proofs. The retained first-block verifier uses `1+2N`. The full-node experiment observed 32.42% lower paired CPU inside the added verification operation.

CLOCK-BOUNDARY-001 then bound 3,027 signed share receipts to three changing software source epochs. The model froze 2,010 ancestor shares and replayed an alternate tip with 1,040 valid shares. Five nonconforming receipt conditions failed. The integer allocation conserved the laboratory subsidy in every tested epoch.

The next construction puts that persistent signed ledger into the existing patched Bitcoin Core path. It retains the original source identity and immutable accepted CIRCLE010 fixtures. It adds parent-ledger state across pruning, snapshot import, restart, source turnover, and reorganization.

The economic design ties verified work and exact settlement to resource cost. Work receipts prove assigned contribution under the rule. Meter data supplies the joules. The protocol must define delayed fees, selective omission, proof inclusion, fairness under the bounded member list, and node-led activation. Broad validating-node adoption can make the efficiency gain a public coordination benefit. Partial adoption can create a concentration advantage. These are one incentive-design problem, not separate research programs.

## 7. Evidence and next measurements

| Object | State | Source of truth |
| --- | --- | --- |
| Exact reusable work and carry mathematics | Accepted under specified shared-input conditions | Historical SC/CARRY and COHERENCE001 source, curated Z index |
| Clock and phase-order equations | Exact model; 39/39 CIRCLE011 simulation cases accepted | CLOCK-BOUNDARY-001 T1/T1B files |
| Time-rescheduled SHA256d | 786,432 identical candidates per schedule, zero digest differences | CLOCK-BOUNDARY-001 T2 transcript and receipts |
| Signed source ledger | Accepted in software model, including alternate tip | CLOCK-BOUNDARY-001 T3 files |
| Full-node consensus and settlement | Accepted four-node archival regtest reference | CIRCLE010 complete source and BIP v0.2.0 |
| Field compiler and rail response | Accepted digital execution and numerical source model | CIRCLE010 coherent-field certificate and raw traces |
| Uniform phase interleaving and jitter leakage | Exact Fourier/Gaussian model; prediction for Minefield hardware | `PHASE_TO_ENERGY_MATHEMATICS.md` |
| Exact source work, reversible storage and peak step power | Accepted rational state-conditioned prefix model; 64 distinct SHA256d work IDs | `buffer_closure_001/BUFFER_CLOSURE_THEOREM.md` |
| Physical clock-to-supply transfer | Engineering optimization input | Next CIRCLE011 integrated electrical receipt |
| Persisted ledger in patched Core under pruning/reorg | Engineering integration input | Next CIRCLE011 four-node receipt |
| Whole-system joules per verified work and per satoshi | First card-metered receipt (GPU board power): STONEMINER-HARDWARE-001. Whole-system meter is the target | `stoneminer_hardware_001/STONEMINER_HARDWARE_RESULT.json`; next: wall-metered receipt |

The closing experiment runs the same work source, lease plan, and exact candidate coverage in three schedules: asynchronous, shared-clock fixed-rail, and shared-clock adaptive-rail. It includes a heterogeneous logical and device path, independent four-node checks, frozen snapshots, and controlled source changes. It records per-component joules, allowed voltage, rail spectrum, phase error, timing-marker loss, peak power, and deterministic payout.

Publish each result to `main`, then update the prediction register and three root pointers after readback.

## 8. Source paths

**Read first:** `/MineField-Workspace/CURRENT.md`, `LAB_HEAD.json`, and `NEXT_HANDOFF.json`.

**This synthesis:** `/MineField-Workspace/research/circle011/UNIFIED_RESEARCH.md` and private Forgejo `research/circle011/UNIFIED_RESEARCH.md` on `main`.

**Prediction mathematics:** `research/circle011/PHASE_TO_ENERGY_MATHEMATICS.md`.

**Prediction register:** `research/circle011/PREDICTION_REGISTER.json`.

**Accepted most recent receipts:** `/MineField-Workspace/experiments/VOLT002-CIRCLE004-20261103/13-clock-boundary-001-20261106/`.

**Full-node source and BIP:** `research/circle010/consensus/` and `research/circle010/consensus/docs/bip-cooperative-work-and-plan-selection-v0.2.0.md`.

**Optical coexistence model:** `/MineField-Workspace/experiments/COMMS001-QUANTUM-COEXIST-20261105/`.

**Historical data and dependency index:** `/MineField-Workspace/curated/Z-20261102-r2/ACTIVE_RESEARCH_INDEX.md`.

**Next experiment:** Apply the accepted state-dependent prefix-energy envelopes to extracted lane currents, capacitor/ESR limits, timing, control losses and complete joules; close the persisted ledger in patched Core under snapshots, pruning and reorganization.

## CIRCLE011 negative-control signet and admission accountability (2026-11-15)

The external expert review identifies full-node attribution, hidden producer censorship, source ownership and adverse economic concentration as core protocol risks. The accepted native five-node OP_TRUE signet fixture demonstrates real block network recovery but runs unmodified Core. The separate source-bound SHA256d oracle demonstrates included-work validity, exact conservation, omitted-proof indistinguishability, signed 5-of-7 receipt availability and payout effects. Producer admission fairness and node enforcement are separate gates. The next patched-signet test includes a legacy control and signer-authenticated challenge, with source-turnover, pruning and snapshot recovery. Physical phase/rail tests continue in the active CIRCLE011 program. [Evidence](research/circle011/negative_control_signet_001/EXPERIMENT_REPORT.md).

## CIRCLE011 first hardware confirmation (2026-11-16)

STONEMINER-HARDWARE-001 puts two of the lab's statements on a physical device for the first time. One GTX 1050 Ti, metered by its own power samples, ran the same 21,474,836,480 distinct SHA256d candidates through three execution paths with identical verified output.

**Reuse (P01).** N headers that differ only in rolled version bits share the second block's message schedule. Cost per candidate follows `S(N)=ρ(1−1/N)` for N = 2 to 5 with ρ between 0.168 and 0.170 in card-metered joules and between 0.158 and 0.168 in time. At N = 6 the kernel no longer fits its registers and leaves the law.

**Joules per distinct verified work (P09).** 9,001.5 J for the first kernel, 3,121.6 J for the retained five-header path, setup included; 0.4041 against 0.1301 J per million candidates at steady load. The card holds its power near 69 W and moves its clock (1,695 MHz under the first kernel, 1,923 MHz under the retained one), so on this device the rate is the energy efficiency. The figure is GPU board power by the card's sensor; host, conversion, cooling and validation are outside it.

**Order (P16, new).** With identical instructions and identical candidates, grouping the same 24 warps so that they execute in step takes 19.6% of the energy per candidate away and raises the rate by 27.0%. The order of the candidates themselves has no measurable effect: SHA-256 leaves nothing of the difference between two candidates after a few rounds. On this device order pays at instruction issue. Whether the same holds at the supply rail (P06, P11, P12) needs hardware with lane currents; a GPU exposes none.

**Outside reference.** ccminer's kernels run 404 to 433 MH/s on the same card: the released 2.3.1 kernel 404 to 417, a stronger unmerged one 430 to 433. The lab's first kernel was 2.5 times slower than the best of them; the retained five-header path is 22% faster and takes 19% less energy per candidate; the one-header path is 6% faster. The factor of 3 between the lab's first and current kernels is not a margin over the field. The grouping of P16 carries to the stronger outside kernel: with two launch lines changed it goes from 431 to 457 MH/s and still passes its own check, so the order of execution is a property of the device and not of this lab's kernel.

**Negative cases.** Raising the clock offset hung the card twice (+280 MHz; +240 MHz from cold after passing warm): an offset sets no ceiling on the real clock. Six headers are slower than five. Warp counts that do not divide by 4 are slower than their neighbours.

Files: `research/circle011/stoneminer_hardware_001/`; kernel source and run records on branch `stoneminer`.
