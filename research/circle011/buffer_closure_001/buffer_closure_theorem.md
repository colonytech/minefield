# minefield / signed energy and optimal reversible capacity

**buffer-closure-001 · 2026-11-09 · circle011**

## result

the accepted quadratic state/cost composition now carries the entire signed
energy-demand trajectory. in a 64-work, 16-lane, four-epoch sha256d experiment,
the phase-balanced retained schedule at supply `201/250` gives the following
exact-model comparisons against synchronous execution at supply `1`:

| quantity | synchronous reference | phase-balanced retained | change |
| --- | ---: | ---: | ---: |
| complete source energy | 76.802855334888 | 53.316724634440 | −30.579762% |
| minimum reversible storage | 15.000861631126 | 0.182208510000 | 82.327997× less |
| maximum step-average source power | 64.803624982935 | 4.061129329653 | 15.957045× less |
| peak modeled lane-drive current | 0.160000000000 | 0.008040000000 | 19.900498× less |
| continuous rail minimum | sampled: 0.961187713311 | exact: 0.800784000000 | required floor 0.800000 |
| distinct sha256d work ids | 64 | 64 | identical digest set |

for fixed supply `17/20` and fixed retained implementation, the `grouped` and
`paired` orders have **identical source energy (57.708951431250)** and
**identical positive exchange (3.991631875)**. their required reversible
capacities are respectively **1.14046625** and **0.2036546875**: a **5.6×
capacity reduction from order alone**. the paired order attains the exact
global minimum in the declared one-work-per-tick workload family.

these are normalized circuit-model quantities, not measured device joules or
amps. the digest inputs are real sha256d computations. the per-work switching
weights are declared synthetic coefficients derived from digest bytes.

## 1. exact state, accumulated energy, and signed demand

an interval acts on an initial state `x` by

\[
s_a(x)=f_ax+b_a,\qquad j_a(x)=x^\mathsf t q_ax+q_a^\mathsf t x+d_a.
\]

`J` is the completed work account. let `w_A(x)` be the interval's signed work
at a specified buffer port. let `P_A(x)` be the **ordered set of cumulative
signed-work polynomials at every interval boundary**, including the zero
prefix. if `B` follows `A`, then

\[
\begin{aligned}
s_{ab}&=s_b\circ s_a,\\
j_{ab}&=j_a+j_b\circ s_a,\\
w_{ab}&=w_a+w_b\circ s_a,\\
p_{ab}&=p_a\;\vert\;
\{w_a+p\circ s_a:p\in p_b\setminus\{0\}\}.
\end{aligned}
\]

here `||` is chronological concatenation, and the final zero in the last
expression means the first zero *entry*, not removal of every numerical zero.
state-dependent quadratic cross-terms are retained by substitution. this
composition is associative because each prefix identifies the same physical
time boundary for every parenthesization. direct chronology, a balanced tree,
and three-piece factorization agree exactly in rational arithmetic.

the two state-dependent envelopes are

\[
m_a(x)=\max_{p\in p_a}p(x),\qquad
m_a(x)=\min_{p\in p_a}p(x).
\]

an ideal reversible buffer feeding a zero-net signed-demand cycle obeys
`b(t)=b(0)-D(t)`. therefore

\[
\boxed{c_{\min}(x)=m_a(x)-m_a(x),\qquad b(0)=m_a(x)}.
\]

in a discrete step whose signed demand is uniform over the clock step, extrema
occur at step boundaries, so this capacity is exact for the stated model. for
a continuous nonuniform waveform the same theorem applies to the complete
continuous prefix envelope, or to certified enclosures of its extrema.

## 2. energy balance at every circuit step

the inherited normalized two-state rlc model uses

\[
a=\begin{pmatrix}-\tfrac12&-1\\1&-\tfrac12\end{pmatrix},\quad
b=\begin{pmatrix}0\\-\tfrac1{100}\end{pmatrix},\quad h=\tfrac14.
\]

its exact rational bilinear step is

\[
x_{k+1}=\frac1{293}\begin{pmatrix}251&-64\\64&251\end{pmatrix}x_k
+\frac{vu_k}{7325}\begin{pmatrix}2\\-17\end{pmatrix}.
\]

let `x_mid=(x_k+x_{k+1})/2`, `U=|x|²/2`, and `u_k` be the number of
lane requests in the step. taking the inner product of the bilinear equation
with `x_mid` yields an **exact discrete first-law identity**:

\[
\underbrace{-h\frac{vu_k}{100}(x_{\rm mid})_2}_{w_{\rm rlc,drive}}
=\underbrace{\frac{|x_{k+1}|^2-|x_k|^2}{2}}_{\delta u}
+\underbrace{\frac h2|x_{\rm mid}|^2}_{w_r}.
\]

`W_R` is nonnegative resistor loss. the signed drive work includes both
stored-energy change and resistor loss. the complete external source account
then adds logic switching, pulse loss, control, preparation, retained storage,
and the declared fixed overhead **once**.

every one of the 320 modeled circuit steps across the five experiment arms
satisfies this equality as a polynomial in the starting rlc state. the work
source and loss-plus-storage totals agree for the full horizon.

## 3. the exact capacity optimum

the 64 distinct sha256d headers are divided into 32 pairs. for each pair,
the first digest selects `d=1+(first_digest_byte mod 5)` and assigns declared
switching weights `1+d/16` and `1-d/16`. each epoch has eight pairs and
total weight 16.

at one request per tick, constant electrical drive and fixed overhead cancel
when the source demand is compared to that arm's constant average supply.
only the weight deviations remain. for a retained switching price `a(V)`,
each pair has signed deviations

\[
+a(v)\frac d{16},\qquad -a(v)\frac d{16},\qquad
a(v)=v^2[(1-f)+fr].
\]

placing opposite members together causes the buffer demand to traverse
`[0,a(V)d/16]` and return to zero. because each valid order contains a
step with magnitude `a(V)d_max/16`, every valid order has capacity at least
that amount. adjacent pairing reaches the bound:

\[
\boxed{c_{\min}^{\rm paired}=
v^2[(1-f)+fr]\frac{d_{\max}}{16}}.
\]

all four epochs have `d_max=5` in the observed seeded workload. grouping all
high-weight members before low-weight members gives capacity
`a(V)*max_epoch(sum(d_i))/16`, while adjacent pairing gives `a(V)*5/16`.
for the recorded digests, the ratio is exactly **28/5 = 5.6**.

this comparison preserves the same sha outputs, circuit state, supply,
switching energy, overhead, gross positive exchange, and per-tick peak power.
only chronology changes. it isolates **reversible capacity as an independent
optimization objective**.

## 4. continuous voltage floor and compounding

with one pulse at each tick and initial state
`x0(V)=(V/125,-V/250)`, the rlc state is the equilibrium of both the exact
continuous differential equation and its bilinear discretization. the state
is constant for the complete run. thus the rail voltage is exactly

\[
v_{\rm rail}=v+\left(x_0\right)_2=\frac{249}{250}v.
\]

a floor `V_rail >= 4/5` requires `V >= 200/249` (approximately 0.803213).
the chosen supply `201/250=0.804` leaves rail voltage `0.800784` throughout
the continuous execution. at that supply, a separately initialized constant
drive can rise to `250/201` times the nominal drive before reaching the
same voltage floor.

the inherited complete energy model used `V=0.85`. the tighter continuous
equilibrium analysis permits this specific model to operate at `0.804`,
raising its computed total-energy saving from **24.861153%** to
**30.579762%** against the same synchronous reference. the source-loss
account here uses the exact bilinear midpoint identity, so the reference
energy differs from the prior trapezoidal account by 0.000229 model units.

for the parameter box `f in [0.08,0.12]`, `r in [0.01,0.04]`,
`V in [0.804,0.82]`, and incremental overhead at most `0.12D`, monotonicity
gives the exact bound

\[
1-v^2[(1-f)+fr]-\frac3{25}
\ge\frac{405063}{1562500}.
\]

charging the entire overhead allowance, and using the modeled rail-loss
nonincrease, gives at least **21.602556842% saving of complete reference
energy** throughout this specified parameter box. the voltage floor holds
throughout the same box for the constant-drive equilibrium.

## 5. next circuit transfer

the modeled buffer is an **energy capacity**, separate from electrical
capacitance. a physical conversion requires `C=2E/(V_hi²−V_lo²)` for the
specified permitted voltage window, along with esr, current bandwidth,
converter efficiency, and recovery losses. the power numbers above are
clock-step averages; an rtl switching waveform will resolve within-step peaks.

apply this exact prefix algebra to extracted lane-current time series,
power-distribution impedance, a permitted rail voltage window, and controller
losses. retain the resulting capacitor requirement, peak current, total
joules, thermal export, and each distinct sha256d work identity in the same
source-bound receipt. then run the existing four-core-node snapshot,
pruning, restart, and reorganization closure.

## replay

`python3 BUFFER_CLOSURE_MODEL.py` regenerates
`BUFFER_CLOSURE_RESULT.json` and `SOURCE_POWER_TRACES.json`.

`python3 PLOT_BUFFER_TRACES.py` regenerates the vector
`BUFFER_TRACE.svg`. the independent chronological evaluation, state map,
polynomial cost, interval prefix sequence, altered-leaf composition, and
negative chronology control run as assertions inside the source.

predecessor: `research/circle011/COMPOSITION_ENERGY_THEOREM.md`.

