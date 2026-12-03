# Minefield / phase-to-energy equations

CIRCLE011 · 2026-11-06 · phase, current, voltage and energy models.

## 1. Model inputs and limits

- The observed BEAM phase metric can use a different reference from the commanded interleaving offsets.
- Lane waveforms can have different amplitudes or harmonic content.
- Power-delivery impedance and parasitic coupling can move the minimum away from uniform spacing.
- A small ripple value can coexist with unchanged DC power and logic switching energy.
- A lower supply voltage can violate the actual timing and noise margin.
- Clock distribution, conversion, optical equipment, idle power, or cooling can exceed the reduced ripple loss.
- A pulse can move energy into peak-power and thermal limits.

The next optimization measures these parameters.

## 2. Exact harmonic identity

Let `N` identical periodic current sources use offsets `θ_j=2πj/N`. The phase sum for harmonic index `m` is:

\[
S_m=\sum_{j=0}^{N-1}e^{i2\pi mj/N}.
\]

For integer `m` that is not a multiple of `N`, set `z=e^{i2πm/N}`. The geometric sum gives `(1-z^N)/(1-z)=0`. For multiples of `N`, every summand equals one, and `S_m=N`. Thus `N=16` cancels harmonics 1 through 15 exactly in the ideal model. DC current remains `N` times the lane average.

## 3. Exact independent-jitter leakage law

Let the actual phase be `θ_j+ε_j`. The errors are independent, zero-mean Gaussian variables with variance `σ²`. Expand the squared amplitude and take the expectation:

\[
\begin{aligned}
\mathbb E|\sum_j e^{im(\theta_j+\epsilon_j)}|^2
&=N+e^{-m^2\sigma^2}(|S_m|^2-N).
\end{aligned}
\]

For a canceled harmonic, `S_m=0`, so:

\[
\boxed{L_m(N,\sigma)=N(1-e^{-m^2\sigma^2})}.
\]

For small `mσ`, `L_m≈Nm²σ²`. The result is exact for the stated error distribution. It concerns the ripple power of that harmonic, not the whole device energy.

With a 99.17% error-RMS reduction, the residual error factor is `0.0083`. The small-error leakage ratio is `0.0083²=0.00006889`. Its inverse is about `14,516.0`.

For one transparent 16-lane, first-harmonic case, set the original offset error to `0.1 rad`. The new error is `0.00083 rad`. The exact normalized leakage fractions are `1−exp(−0.1²)=0.00995017` and `1−exp(−0.00083²)=0.000000688900`. Their ratio is about `14,443.6`.

The prior BEAM record reports a 99.17% simulated phase-RMS decrease. Its commanded reference must be mapped to this offset-error variable before the numerical gain above becomes a BEAM electrical prediction. That mapping is the active phase-controller cut.

## 4. General physical network law

Let `Î_jm` be the complex current coefficient for lane `j`, harmonic `m`. Let `Z(ω)` be the local power-delivery impedance. The combined ripple current is:

\[
I_m(\boldsymbol\theta)=\sum_j\widehat I_{jm}e^{im\theta_j}.
\]

The supply-voltage coefficient is `ΔV_m=Z(mω)I_m`. For a dissipative impedance with real part `R_m≥0`, the harmonic contribution to rail loss is proportional to:

\[
E_{\mathrm{ripple}}(\boldsymbol\theta)
=T\sum_{m\geq1}R_m|I_m(\boldsymbol\theta)|^2.
\]

Use measured or circuit-derived lane spectra and impedance to solve:

\[
\underset{\boldsymbol\theta,V}{\operatorname{minimize}}
\quad E_{\mathrm{complete}}(\boldsymbol\theta,V)
\]

subject to valid digital timing, safe current peaks, permitted voltage droop, exact header coverage, and required work completion. The compiler can assign unequal offsets when the lane-current spectra differ.

## 5. Voltage headroom and work reuse

Write `V_supply=V_logic+ΔV_guard`. For an equivalent switching pattern, dynamic energy is proportional to `C_eff V_supply²`. For a scenario with `V_logic=0.65 V`, `ΔV_guard` changing from `0.15 V` to `0.03 V`, the dynamic-energy factor is `(0.68/0.80)²=0.7225`.

If a fraction `f` of dynamic work has retained ratio `r`, the combined factor is:

\[
e_{\mathrm{dynamic}}=(V_{\mathrm{new}}/V_{\mathrm{old}})^2[(1-f)+fr].
\]

For `f=0.1`, `r=0.0146`, and the stated voltage point, the factor is `0.65130485`. This predicts 34.869515% less energy in the affected dynamic component. The value `r=0.0146` is a scenario transfer from the accepted planner-CPU improvement. The complete-system calculation uses the actual switching-work fraction and separate overhead costs.

## 6. Complete-system energy

Set `η = distinct effective hashes / complete joules`. For fixed Bitcoin difficulty `D`, the independent-trial model gives expected block energy proportional to `D/η`.

For a difficulty factor `g_D` and energy-per-block factor `g_E`, the required efficiency improvement is:

\[
\frac{\eta_{\mathrm{new}}}{\eta_{\mathrm{old}}}=\frac{g_D}{g_E}.
\]

The stated `g_D=1000` and `g_E=0.001` target requires `10^6` times greater complete effective hashes per joule. The component law from CLOCK-BOUNDARY-001 T4 must hold for all nonnegative energy terms. Local ripple cancellation and source reuse are two contributions to this budget. The complete-system objective includes both terms.

## 7. Signed demand and exact reversible capacity

For a zero-net supply-deviation history `D(t)`, the exact ideal energy buffer has `C_min=max(D)-min(D)`. For affine state maps, source work and every chronological prefix are retained as quadratic functions of the incoming state. Prefix functions compose by substitution into each ordered interval. The paired +/-d workload of BUFFER-CLOSURE-001 reaches `C_min=V²[(1-f)+fr]*d_max/16`, with 5.6× less buffer capacity from ordering alone at equal total energy and gross exchange. The normalized continuous constant-drive RLC equilibrium gives rail `249V/250`, so `V=201/250` retains a floor of `0.800784` and yields a 30.579762% complete-model energy saving against synchronous execution. See [proof](buffer_closure_001/BUFFER_CLOSURE_THEOREM.md) and [data](buffer_closure_001/BUFFER_CLOSURE_RESULT.json).

## 8. Next measurements

Use the same source-bound candidate set for three executions: asynchronous reference, clocked fixed rail, and clocked adaptive rail. Record actual phase offsets, residual error, current harmonics, impedance, droop, safe voltage, logic activity, and each energy term. Compare exact SHA256d digests and committed work receipts. Replay snapshots and reorganizations through four patched Core validators.

The output is one phase-to-energy coefficient map, one complete joules-per-distinct-work result, and one compatible persisted-ledger receipt. Update the current private BIP and the three global cursor files through one accepted promotion.
