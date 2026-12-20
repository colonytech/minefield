# minefield / phase-to-energy equations

circle011 · 2026-11-06 · phase, current, voltage and energy models.

## 1. model inputs and limits

- the observed beam phase metric can use a different reference from the commanded interleaving offsets.
- lane waveforms can have different amplitudes or harmonic content.
- power-delivery impedance and parasitic coupling can move the minimum away from uniform spacing.
- a small ripple value can coexist with unchanged dc power and logic switching energy.
- a lower supply voltage can violate the actual timing and noise margin.
- clock distribution, conversion, optical equipment, idle power, or cooling can exceed the reduced ripple loss.
- a pulse can move energy into peak-power and thermal limits.

the next optimization measures these parameters.

## 2. exact harmonic identity

let `N` identical periodic current sources use offsets `θ_j=2πj/N`. the phase sum for harmonic index `m` is:

\[
s_m=\sum_{j=0}^{n-1}e^{i2\pi mj/n}.
\]

for integer `m` that is not a multiple of `N`, set `z=e^{i2πm/N}`. the geometric sum gives `(1-z^N)/(1-z)=0`. for multiples of `N`, every summand equals one, and `S_m=N`. thus `N=16` cancels harmonics 1 through 15 exactly in the ideal model. dc current remains `N` times the lane average.

## 3. exact independent-jitter leakage law

let the actual phase be `θ_j+ε_j`. the errors are independent, zero-mean gaussian variables with variance `σ²`. expand the squared amplitude and take the expectation:

\[
\begin{aligned}
\mathbb e|\sum_j e^{im(\theta_j+\epsilon_j)}|^2
&=n+e^{-m^2\sigma^2}(|s_m|^2-n).
\end{aligned}
\]

for a canceled harmonic, `S_m=0`, so:

\[
\boxed{l_m(n,\sigma)=n(1-e^{-m^2\sigma^2})}.
\]

for small `mσ`, `L_m≈Nm²σ²`. the result is exact for the stated error distribution. it concerns the ripple power of that harmonic, not the whole device energy.

with a 99.17% error-rms reduction, the residual error factor is `0.0083`. the small-error leakage ratio is `0.0083²=0.00006889`. its inverse is about `14,516.0`.

for one transparent 16-lane, first-harmonic case, set the original offset error to `0.1 rad`. the new error is `0.00083 rad`. the exact normalized leakage fractions are `1−exp(−0.1²)=0.00995017` and `1−exp(−0.00083²)=0.000000688900`. their ratio is about `14,443.6`.

the prior beam record reports a 99.17% simulated phase-rms decrease. its commanded reference must be mapped to this offset-error variable before the numerical gain above becomes a beam electrical prediction. that mapping is the active phase-controller cut.

## 4. general physical network law

let `Î_jm` be the complex current coefficient for lane `j`, harmonic `m`. let `Z(ω)` be the local power-delivery impedance. the combined ripple current is:

\[
i_m(\boldsymbol\theta)=\sum_j\widehat i_{jm}e^{im\theta_j}.
\]

the supply-voltage coefficient is `ΔV_m=Z(mω)I_m`. for a dissipative impedance with real part `R_m≥0`, the harmonic contribution to rail loss is proportional to:

\[
e_{\mathrm{ripple}}(\boldsymbol\theta)
=t\sum_{m\geq1}r_m|i_m(\boldsymbol\theta)|^2.
\]

use measured or circuit-derived lane spectra and impedance to solve:

\[
\underset{\boldsymbol\theta,v}{\operatorname{minimize}}
\quad e_{\mathrm{complete}}(\boldsymbol\theta,v)
\]

subject to valid digital timing, safe current peaks, permitted voltage droop, exact header coverage, and required work completion. the compiler can assign unequal offsets when the lane-current spectra differ.

## 5. voltage headroom and work reuse

write `V_supply=V_logic+ΔV_guard`. for an equivalent switching pattern, dynamic energy is proportional to `C_eff V_supply²`. for a scenario with `V_logic=0.65 V`, `ΔV_guard` changing from `0.15 V` to `0.03 V`, the dynamic-energy factor is `(0.68/0.80)²=0.7225`.

if a fraction `f` of dynamic work has retained ratio `r`, the combined factor is:

\[
e_{\mathrm{dynamic}}=(v_{\mathrm{new}}/v_{\mathrm{old}})^2[(1-f)+fr].
\]

for `f=0.1`, `r=0.0146`, and the stated voltage point, the factor is `0.65130485`. this predicts 34.869515% less energy in the affected dynamic component. the value `r=0.0146` is a scenario transfer from the accepted planner-cpu improvement. the complete-system calculation uses the actual switching-work fraction and separate overhead costs.

## 6. complete-system energy

set `η = distinct effective hashes / complete joules`. for fixed bitcoin difficulty `D`, the independent-trial model gives expected block energy proportional to `D/η`.

for a difficulty factor `g_D` and energy-per-block factor `g_E`, the required efficiency improvement is:

\[
\frac{\eta_{\mathrm{new}}}{\eta_{\mathrm{old}}}=\frac{g_d}{g_e}.
\]

the stated `g_D=1000` and `g_E=0.001` target requires `10^6` times greater complete effective hashes per joule. the component law from clock-boundary-001 t4 must hold for all nonnegative energy terms. local ripple cancellation and source reuse are two contributions to this budget. the complete-system objective includes both terms.

## 7. signed demand and exact reversible capacity

for a zero-net supply-deviation history `D(t)`, the exact ideal energy buffer has `C_min=max(D)-min(D)`. for affine state maps, source work and every chronological prefix are retained as quadratic functions of the incoming state. prefix functions compose by substitution into each ordered interval. the paired +/-d workload of buffer-closure-001 reaches `C_min=V²[(1-f)+fr]*d_max/16`, with 5.6× less buffer capacity from ordering alone at equal total energy and gross exchange. the normalized continuous constant-drive rlc equilibrium gives rail `249V/250`, so `V=201/250` retains a floor of `0.800784` and yields a 30.579762% complete-model energy saving against synchronous execution. see [proof](buffer_closure_001/buffer_closure_theorem.md) and [data](buffer_closure_001/buffer_closure_result.json).

## 8. next measurements

use the same source-bound candidate set for three executions: asynchronous reference, clocked fixed rail, and clocked adaptive rail. record actual phase offsets, residual error, current harmonics, impedance, droop, safe voltage, logic activity, and each energy term. compare exact sha256d digests and committed work receipts. replay snapshots and reorganizations through four patched core validators.

the output is one phase-to-energy coefficient map, one complete joules-per-distinct-work result, and one compatible persisted-ledger receipt. update the current private bip and the three global cursor files through one accepted promotion.
