# minefield / circle011 research

date: 2026-11-06  
branch: `main`  
last experiment: `CLOCK-BOUNDARY-001`  
next experiment: `CLOCK-BOUNDARY-002`

## 1. system

minefield connects retained exact computation, timed electrical execution, verifiable contributions, and deterministic bitcoin settlement. each component has its own evidence. the system now has one common work identity, one timing and source epoch, one validation rule, and one energy objective.

the unifying mechanism is **retained state + a small common boundary + exact local work + independent settlement**.

the network timing marker defines an epoch. local machines retain their source program and phase plan. each machine executes a distinct admitted work interval. receipts bind the resulting proofs to the source. full nodes independently validate the committed contributions and enforce the exact payout rule. the persistent ledger carries accepted work across new epochs and reorganizations.

the engineering objective is to minimize **complete joules per distinct verified work unit**. it includes hashing, source planning, clock delivery, transport, validation, supply conversion, idle power, and cooling. an economic view records both joules per settled satoshi and satoshis per joule. actual energy measurement and participant attribution are separate required data channels.

## 2. experiments

| foundation | accepted evidence | function in the unified system |
| --- | --- | --- |
| stored compute, carry and exact cut algebra | exact boolean derivatives, bounded carry states, source-conditioned reuse, and earlier target/circuit receipts | retain intermediate state and update only affected computation |
| coherence001, 2026-10-31 | reuse law `S(N)=ρ(1−1/N)` for identical admissible requests. the reported 105 configurations and 589,056 outputs match the construction | establish the shared-work economy and its admissibility condition |
| beam003/004 | folded sha hardware, event-clocked state, and lower clock-event activity. the earlier digital studies report 85–87% fewer selected register-clock events | remove physical transitions from retained and idle logic |
| coherence005 | reported 65.5399× modeled directional concentration over 64 sources | select collective modes through phase control |
| field002 / volt001 | retained phase/voltage control. volt001 recovered 0.259426 mv modeled headroom and 0.0431617% modeled source-energy reduction | convert phase response into admitted electrical programs |
| network001/002 | four bitcoin core nodes, 16 clocked sha lanes, 17 recipients, reorganization recovery. earlier pipeline: 33.01% less operational cpu and 71.87% less framed application traffic | connect real work, independent nodes, and contributor settlement |
| circle010 | four patched validators enforced valid and invalid blocks, 141 distinct primary work items, 17 exact payouts, and 5,000,000,000 laboratory satoshis. the retained planner reduced paired cpu by 98.54%. the retained added validator reduced median paired thread cpu by 32.42% | establish a bounded, independent, enforceable collective-work and payout rule |
| circle010 closed source | fifteen actual digital rail commands, 272 matching sha256d outputs, five independent numerical electrical audits, 0.454906% modeled ideal-source energy reduction | bind the same source and execution certificate to the consensus journey |
| comms001, 2026-11-05 | analytical `E_old=1+k` and `E_new=r+qk`. the `q=0.02` value is a communication sensitivity parameter | provide the transport-cost term and a fiber-coexistence research route |
| clock-boundary-001 | t1 21/21 and t1b 18/18 phase-model cases. t2 786,432 exact sha256d candidates per schedule. t3 3,027 signed source-bound receipts and snapshot/reorganization replay. t4 complete-system energy frontier | join the clock, exact work, ledger persistence model, and energy equation |

source paths, test conditions, negative cases and hashes are in each experiment manifest.

## 3. epoch timing

the shared network ping is a narrow **time boundary**. it distributes an epoch reference instead of a complete execution history. calibrated receivers account for path delay. local oscillators then produce their own phase-controlled work.

for `N` equal phasors with independent gaussian phase error `σ`, the exact expected normalized coherent intensity is:

\[
g(n,\sigma)=1+(n-1)e^{-\sigma^2}.
\]

for a missed-marker probability `l`, residual jitter `σ_j`, and single-epoch drift `σ_d`, clock-boundary-001 established the exact mixed model:

\[
g(n,\sigma_j,\sigma_d,l)=1+(n-1)e^{-\sigma_j^2}
\left[(1-l)+le^{-\sigma_d^2/2}\right]^2.
\]

t1 and t1b matched their registered monte carlo gates. at 1 mhz and 10 ns residual jitter, the stated 600-second/0.0001-hz drift case allows a 12.706% missed-marker probability at the defined 16-node order threshold. this is a design value for that model.

the marker controls an epoch. sha256d still evaluates exact admitted headers. a new timestamp or control mode does not create extra cryptographic work identity. the signed receipt and consensus source bind the exact candidate.

## 4. current interleaving

the global clock can maintain coherence while the electrical compiler deliberately staggers local switching phases. these two forms of phase control serve different purposes. the epoch reference aligns the system. the local offsets can cancel unwanted supply-current harmonics.

for 16 identical periodic lane-current waveforms, set `θ_j=2πj/16`. the `m`-th fourier harmonic contains:

\[
s_m=\sum_{j=0}^{15}e^{im\theta_j}.
\]

the geometric sum gives `S_m=0` for harmonics 1 through 15. the dc component and multiples of the sixteenth harmonic remain. this is an exact circuit-model identity for identical lane waveforms and exact offsets.

with independent gaussian phase errors `ε_j` of standard deviation `σ`, the exact expected harmonic leakage for each canceled harmonic is:

\[
\mathbb e|s_m|^2=16(1-e^{-m^2\sigma^2}).
\]

at small `mσ`, the leakage is approximately `16m²σ²`. a 99.17% reduction in **error around the commanded interleaving offsets** therefore predicts about `14,516×` less phase-error leakage power in this limit. beam's earlier 99.17% simulated phase-rms result is the available controller evidence. the next integration must map that recorded phase metric to interleaved offset-tracking error. this mapping is part of the phase compiler, not a new qualification of the cryptographic proof.

for unequal machines, the compiler minimizes a weighted current spectrum rather than imposing uniform offsets. let `Î_{jm}` be lane `j`'s harmonic current and `R_m` the real dissipative supply impedance at harmonic `m`. the electrical objective includes:

\[
e_{\mathrm{rail,ripple}}=t\sum_{m\geq1}r_m
\left|\sum_j\widehat i_{jm}e^{im\theta_j}\right|^2.
\]

the power-delivery impedance maps the current spectrum into voltage droop. the voltage margin then sets a permitted supply voltage. dynamic switching energy scales with `C_eff V²` for an unchanged activity pattern. these equations define the complete phase-to-voltage calculation.

## 5. energy equations

let `f` be the share of dynamic work eligible for exact reuse. let `r` be its retained cost fraction. let `v` be the ratio of the new supply voltage to the reference voltage. the affected dynamic-energy ratio is:

\[
\boxed{e_{\mathrm{dynamic}}=v^2[(1-f)+fr]}.
\]

this is a prediction function. it can include the measured reuse fraction, selected commands, cell capacitance, and safe voltage margin.

for a transparent design point, choose a 0.65 v minimum logic rail. a margin change from 0.15 v to 0.03 v changes the supply from 0.80 v to 0.68 v. the equivalent switching-energy ratio is `0.7225`, a 27.75% reduction. if 10% of that dynamic work also reaches `r=0.0146`, the ratio becomes `0.65130485`, a 34.8695% reduction in the modeled dynamic component. the `r` value transfers the measured planning-cpu fraction into an explicit design scenario. the actual hardware switching fraction remains an input to the compiler.

the complete budget is:

\[
e_{\mathrm{complete}}=e_{\mathrm{hash}}+e_{\mathrm{plan}}+
e_{\mathrm{clock}}+e_{\mathrm{optical}}+e_{\mathrm{transport}}+
e_{\mathrm{verify}}+e_{\mathrm{conversion}}+
e_{\mathrm{idle}}+e_{\mathrm{cooling}}.
\]

the optimization minimizes `E_complete / distinct verified work`. it also maintains exact work coverage, local voltage limits, safe current peaks, receipt uniqueness, node acceptance, and fixed settlement rules.

the circle011 t4 scaling law is:

\[
\frac{e_{\mathrm{block,new}}}{e_{\mathrm{block,old}}}
=\frac{d_{\mathrm{new}}}{d_{\mathrm{old}}}
\frac{\eta_{\mathrm{old}}}{\eta_{\mathrm{new}}},
\qquad \eta=\frac{\text{effective hashes}}{\text{complete joules}}.
\]

the 1,000× difficulty and 1,000× lower block-energy frontier therefore requires 1,000,000× complete-system hash efficiency. t4 calculates the required budget for each nonnegative cost component.

the ten-minute pulse is the logical epoch boundary. the physical active-work duration is an independent control parameter. the existing poisson work law defines the discovery distribution. the electrical optimizer accounts for duty factor, peak power, and thermal response.

## 6. consensus and economics

circle010's private bip v0.2.0 defines a canonical block source, disjoint nonce leases, bounded included proofs, source-bound work identity, exact integer weights, and child-block settlement. it uses a committed parent ledger to avoid a source/payout dependency. four patched core nodes enforced the added rule. an unmodified control accepted the ordinary-valid sequence and a conserved-total payout mutation that patched nodes rejected.

the accepted rule has 256-member and 4,096-extra-proof limits. a direct verifier uses `3N` sha compression blocks for `N` positive extra proofs. the retained first-block verifier uses `1+2N`. the full-node experiment observed 32.42% lower paired cpu inside the added verification operation.

clock-boundary-001 then bound 3,027 signed share receipts to three changing software source epochs. the model froze 2,010 ancestor shares and replayed an alternate tip with 1,040 valid shares. five nonconforming receipt conditions failed. the integer allocation conserved the laboratory subsidy in every tested epoch.

the next construction puts that persistent signed ledger into the existing patched bitcoin core path. it retains the original source identity and immutable accepted circle010 fixtures. it adds parent-ledger state across pruning, snapshot import, restart, source turnover, and reorganization.

the economic design ties verified work and exact settlement to resource cost. work receipts prove assigned contribution under the rule. meter data supplies the joules. the protocol must define delayed fees, selective omission, proof inclusion, fairness under the bounded member list, and node-led activation. broad validating-node adoption can make the efficiency gain a public coordination benefit. partial adoption can create a concentration advantage. these are one incentive-design problem, not separate research programs.

## 7. evidence and next measurements

| object | state | source of truth |
| --- | --- | --- |
| exact reusable work and carry mathematics | accepted under specified shared-input conditions | historical sc/carry and coherence001 source, curated z index |
| clock and phase-order equations | exact model; 39/39 circle011 simulation cases accepted | clock-boundary-001 t1/t1b files |
| time-rescheduled sha256d | 786,432 identical candidates per schedule, zero digest differences | clock-boundary-001 t2 transcript and receipts |
| signed source ledger | accepted in software model, including alternate tip | clock-boundary-001 t3 files |
| full-node consensus and settlement | accepted four-node archival regtest reference | circle010 complete source and bip v0.2.0 |
| field compiler and rail response | accepted digital execution and numerical source model | circle010 coherent-field certificate and raw traces |
| uniform phase interleaving and jitter leakage | exact fourier/gaussian model; prediction for minefield hardware | `PHASE_TO_ENERGY_MATHEMATICS.md` |
| exact source work, reversible storage and peak step power | accepted rational state-conditioned prefix model; 64 distinct sha256d work ids | `buffer_closure_001/BUFFER_CLOSURE_THEOREM.md` |
| physical clock-to-supply transfer | engineering optimization input | next circle011 integrated electrical receipt |
| persisted ledger in patched core under pruning/reorg | engineering integration input | next circle011 four-node receipt |
| whole-system joules per verified work and per satoshi | first card-metered receipt (gpu board power): stoneminer-hardware-001. whole-system meter is the target | `stoneminer_hardware_001/STONEMINER_HARDWARE_RESULT.json`; next: wall-metered receipt |

the closing experiment runs the same work source, lease plan, and exact candidate coverage in three schedules: asynchronous, shared-clock fixed-rail, and shared-clock adaptive-rail. it includes a heterogeneous logical and device path, independent four-node checks, frozen snapshots, and controlled source changes. it records per-component joules, allowed voltage, rail spectrum, phase error, timing-marker loss, peak power, and deterministic payout.

publish each result to `main`, then update the prediction register and three root pointers after readback.

## 8. source paths

**read first:** `/MineField-Workspace/CURRENT.md`, `LAB_HEAD.json`, and `NEXT_HANDOFF.json`.

**this synthesis:** `/MineField-Workspace/research/circle011/UNIFIED_RESEARCH.md` and private forgejo `research/circle011/UNIFIED_RESEARCH.md` on `main`.

**prediction mathematics:** `research/circle011/PHASE_TO_ENERGY_MATHEMATICS.md`.

**prediction register:** `research/circle011/PREDICTION_REGISTER.json`.

**accepted most recent receipts:** `/MineField-Workspace/experiments/VOLT002-CIRCLE004-20261103/13-clock-boundary-001-20261106/`.

**full-node source and bip:** `research/circle010/consensus/` and `research/circle010/consensus/docs/bip-cooperative-work-and-plan-selection-v0.2.0.md`.

**optical coexistence model:** `/MineField-Workspace/experiments/COMMS001-QUANTUM-COEXIST-20261105/`.

**historical data and dependency index:** `/MineField-Workspace/curated/Z-20261102-r2/ACTIVE_RESEARCH_INDEX.md`.

**next experiment:** apply the accepted state-dependent prefix-energy envelopes to extracted lane currents, capacitor/esr limits, timing, control losses and complete joules; close the persisted ledger in patched core under snapshots, pruning and reorganization.

## circle011 negative-control signet and admission accountability (2026-11-15)

the external expert review identifies full-node attribution, hidden producer censorship, source ownership and adverse economic concentration as core protocol risks. the accepted native five-node op_true signet fixture demonstrates real block network recovery but runs unmodified core. the separate source-bound sha256d oracle demonstrates included-work validity, exact conservation, omitted-proof indistinguishability, signed 5-of-7 receipt availability and payout effects. producer admission fairness and node enforcement are separate gates. the next patched-signet test includes a legacy control and signer-authenticated challenge, with source-turnover, pruning and snapshot recovery. physical phase/rail tests continue in the active circle011 program. [evidence](research/circle011/negative_control_signet_001/experiment_report.md).

## circle011 first hardware confirmation (2026-11-16)

stoneminer-hardware-001 puts two of the lab's statements on a physical device for the first time. one gtx 1050 ti, metered by its own power samples, ran the same 21,474,836,480 distinct sha256d candidates through three execution paths with identical verified output.

**reuse (p01).** n headers that differ only in rolled version bits share the second block's message schedule. cost per candidate follows `S(N)=ρ(1−1/N)` for n = 2 to 5 with ρ between 0.168 and 0.170 in card-metered joules and between 0.158 and 0.168 in time. at n = 6 the kernel no longer fits its registers and leaves the law.

**joules per distinct verified work (p09).** 9,001.5 j for the first kernel, 3,121.6 j for the retained five-header path, setup included; 0.4041 against 0.1301 j per million candidates at steady load. the card holds its power near 69 w and moves its clock (1,695 mhz under the first kernel, 1,923 mhz under the retained one), so on this device the rate is the energy efficiency. the figure is gpu board power by the card's sensor; host, conversion, cooling and validation are outside it.

**order (p16, new).** with identical instructions and identical candidates, grouping the same 24 warps so that they execute in step takes 19.6% of the energy per candidate away and raises the rate by 27.0%. the order of the candidates themselves has no measurable effect: sha-256 leaves nothing of the difference between two candidates after a few rounds. on this device order pays at instruction issue. whether the same holds at the supply rail (p06, p11, p12) needs hardware with lane currents; a gpu exposes none.

**outside reference.** ccminer's kernels run 404 to 433 mh/s on the same card: the released 2.3.1 kernel 404 to 417, a stronger unmerged one 430 to 433. the lab's first kernel was 2.5 times slower than the best of them; the retained five-header path is 22% faster and takes 19% less energy per candidate; the one-header path is 6% faster. the factor of 3 between the lab's first and current kernels is not a margin over the field. the grouping of p16 carries to the stronger outside kernel: with two launch lines changed it goes from 431 to 457 mh/s and still passes its own check, so the order of execution is a property of the device and not of this lab's kernel.

**negative cases.** raising the clock offset hung the card twice (+280 mhz; +240 mhz from cold after passing warm): an offset sets no ceiling on the real clock. six headers are slower than five. warp counts that do not divide by 4 are slower than their neighbours.

files: `research/circle011/stoneminer_hardware_001/`; kernel source and run records on branch `stoneminer`.
