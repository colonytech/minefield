# Minefield / signed energy and optimal reversible capacity

**BUFFER-CLOSURE-001 · 2026-11-09 · CIRCLE011**

## Result

The accepted quadratic state/cost composition now carries the entire signed
energy-demand trajectory. In a 64-work, 16-lane, four-epoch SHA256d experiment,
the phase-balanced retained schedule at supply `201/250` gives the following
exact-model comparisons against synchronous execution at supply `1`:

| Quantity | Synchronous reference | Phase-balanced retained | Change |
| --- | ---: | ---: | ---: |
| Complete source energy | 76.802855334888 | 53.316724634440 | −30.579762% |
| Minimum reversible storage | 15.000861631126 | 0.182208510000 | 82.327997× less |
| Maximum step-average source power | 64.803624982935 | 4.061129329653 | 15.957045× less |
| Peak modeled lane-drive current | 0.160000000000 | 0.008040000000 | 19.900498× less |
| Continuous rail minimum | sampled: 0.961187713311 | exact: 0.800784000000 | required floor 0.800000 |
| Distinct SHA256d work IDs | 64 | 64 | identical digest set |

For fixed supply `17/20` and fixed retained implementation, the `grouped` and
`paired` orders have **identical source energy (57.708951431250)** and
**identical positive exchange (3.991631875)**. Their required reversible
capacities are respectively **1.14046625** and **0.2036546875**: a **5.6×
capacity reduction from order alone**. The paired order attains the exact
global minimum in the declared one-work-per-tick workload family.

These are normalized circuit-model quantities, not measured device joules or
amps. The digest inputs are real SHA256d computations. The per-work switching
weights are declared synthetic coefficients derived from digest bytes.

## 1. Exact state, accumulated energy, and signed demand

An interval acts on an initial state `x` by

\[
S_A(x)=F_Ax+b_A,\qquad J_A(x)=x^\mathsf T Q_Ax+q_A^\mathsf T x+d_A.
\]

`J` is the completed work account. Let `w_A(x)` be the interval's signed work
at a specified buffer port. Let `P_A(x)` be the **ordered set of cumulative
signed-work polynomials at every interval boundary**, including the zero
prefix. If `B` follows `A`, then

\[
\begin{aligned}
S_{AB}&=S_B\circ S_A,\\
J_{AB}&=J_A+J_B\circ S_A,\\
w_{AB}&=w_A+w_B\circ S_A,\\
P_{AB}&=P_A\;\Vert\;
\{w_A+p\circ S_A:p\in P_B\setminus\{0\}\}.
\end{aligned}
\]

Here `||` is chronological concatenation, and the final zero in the last
expression means the first zero *entry*, not removal of every numerical zero.
State-dependent quadratic cross-terms are retained by substitution. This
composition is associative because each prefix identifies the same physical
time boundary for every parenthesization. Direct chronology, a balanced tree,
and three-piece factorization agree exactly in rational arithmetic.

The two state-dependent envelopes are

\[
M_A(x)=\max_{p\in P_A}p(x),\qquad
m_A(x)=\min_{p\in P_A}p(x).
\]

An ideal reversible buffer feeding a zero-net signed-demand cycle obeys
`b(t)=b(0)-D(t)`. Therefore

\[
\boxed{C_{\min}(x)=M_A(x)-m_A(x),\qquad b(0)=M_A(x)}.
\]

In a discrete step whose signed demand is uniform over the clock step, extrema
occur at step boundaries, so this capacity is exact for the stated model. For
a continuous nonuniform waveform the same theorem applies to the complete
continuous prefix envelope, or to certified enclosures of its extrema.

## 2. Energy balance at every circuit step

The inherited normalized two-state RLC model uses

\[
A=\begin{pmatrix}-\tfrac12&-1\\1&-\tfrac12\end{pmatrix},\quad
B=\begin{pmatrix}0\\-\tfrac1{100}\end{pmatrix},\quad h=\tfrac14.
\]

Its exact rational bilinear step is

\[
x_{k+1}=\frac1{293}\begin{pmatrix}251&-64\\64&251\end{pmatrix}x_k
+\frac{Vu_k}{7325}\begin{pmatrix}2\\-17\end{pmatrix}.
\]

Let `x_mid=(x_k+x_{k+1})/2`, `U=|x|²/2`, and `u_k` be the number of
lane requests in the step. Taking the inner product of the bilinear equation
with `x_mid` yields an **exact discrete first-law identity**:

\[
\underbrace{-h\frac{Vu_k}{100}(x_{\rm mid})_2}_{W_{\rm RLC,drive}}
=\underbrace{\frac{|x_{k+1}|^2-|x_k|^2}{2}}_{\Delta U}
+\underbrace{\frac h2|x_{\rm mid}|^2}_{W_R}.
\]

`W_R` is nonnegative resistor loss. The signed drive work includes both
stored-energy change and resistor loss. The complete external source account
then adds logic switching, pulse loss, control, preparation, retained storage,
and the declared fixed overhead **once**.

Every one of the 320 modeled circuit steps across the five experiment arms
satisfies this equality as a polynomial in the starting RLC state. The work
source and loss-plus-storage totals agree for the full horizon.

## 3. The exact capacity optimum

The 64 distinct SHA256d headers are divided into 32 pairs. For each pair,
the first digest selects `d=1+(first_digest_byte mod 5)` and assigns declared
switching weights `1+d/16` and `1-d/16`. Each epoch has eight pairs and
total weight 16.

At one request per tick, constant electrical drive and fixed overhead cancel
when the source demand is compared to that arm's constant average supply.
Only the weight deviations remain. For a retained switching price `a(V)`,
each pair has signed deviations

\[
+a(V)\frac d{16},\qquad -a(V)\frac d{16},\qquad
a(V)=V^2[(1-f)+fr].
\]

Placing opposite members together causes the buffer demand to traverse
`[0,a(V)d/16]` and return to zero. Because each valid order contains a
step with magnitude `a(V)d_max/16`, every valid order has capacity at least
that amount. Adjacent pairing reaches the bound:

\[
\boxed{C_{\min}^{\rm paired}=
V^2[(1-f)+fr]\frac{d_{\max}}{16}}.
\]

All four epochs have `d_max=5` in the observed seeded workload. Grouping all
high-weight members before low-weight members gives capacity
`a(V)*max_epoch(sum(d_i))/16`, while adjacent pairing gives `a(V)*5/16`.
For the recorded digests, the ratio is exactly **28/5 = 5.6**.

This comparison preserves the same SHA outputs, circuit state, supply,
switching energy, overhead, gross positive exchange, and per-tick peak power.
Only chronology changes. It isolates **reversible capacity as an independent
optimization objective**.

## 4. Continuous voltage floor and compounding

With one pulse at each tick and initial state
`x0(V)=(V/125,-V/250)`, the RLC state is the equilibrium of both the exact
continuous differential equation and its bilinear discretization. The state
is constant for the complete run. Thus the rail voltage is exactly

\[
V_{\rm rail}=V+\left(x_0\right)_2=\frac{249}{250}V.
\]

A floor `V_rail >= 4/5` requires `V >= 200/249` (approximately 0.803213).
The chosen supply `201/250=0.804` leaves rail voltage `0.800784` throughout
the continuous execution. At that supply, a separately initialized constant
drive can rise to `250/201` times the nominal drive before reaching the
same voltage floor.

The inherited complete energy model used `V=0.85`. The tighter continuous
equilibrium analysis permits this specific model to operate at `0.804`,
raising its computed total-energy saving from **24.861153%** to
**30.579762%** against the same synchronous reference. The source-loss
account here uses the exact bilinear midpoint identity, so the reference
energy differs from the prior trapezoidal account by 0.000229 model units.

For the parameter box `f in [0.08,0.12]`, `r in [0.01,0.04]`,
`V in [0.804,0.82]`, and incremental overhead at most `0.12D`, monotonicity
gives the exact bound

\[
1-V^2[(1-f)+fr]-\frac3{25}
\ge\frac{405063}{1562500}.
\]

Charging the entire overhead allowance, and using the modeled rail-loss
nonincrease, gives at least **21.602556842% saving of complete reference
energy** throughout this specified parameter box. The voltage floor holds
throughout the same box for the constant-drive equilibrium.

## 5. Next circuit transfer

The modeled buffer is an **energy capacity**, separate from electrical
capacitance. A physical conversion requires `C=2E/(V_hi²−V_lo²)` for the
specified permitted voltage window, along with ESR, current bandwidth,
converter efficiency, and recovery losses. The power numbers above are
clock-step averages; an RTL switching waveform will resolve within-step peaks.

Apply this exact prefix algebra to extracted lane-current time series,
power-distribution impedance, a permitted rail voltage window, and controller
losses. Retain the resulting capacitor requirement, peak current, total
joules, thermal export, and each distinct SHA256d work identity in the same
source-bound receipt. Then run the existing four-Core-node snapshot,
pruning, restart, and reorganization closure.

## Replay

`python3 BUFFER_CLOSURE_MODEL.py` regenerates
`BUFFER_CLOSURE_RESULT.json` and `SOURCE_POWER_TRACES.json`.

`python3 PLOT_BUFFER_TRACES.py` regenerates the vector
`BUFFER_TRACE.svg`. The independent chronological evaluation, state map,
polynomial cost, interval prefix sequence, altered-leaf composition, and
negative chronology control run as assertions inside the source.

Predecessor: `research/circle011/COMPOSITION_ENERGY_THEOREM.md`.

