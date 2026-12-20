# minefield / retained state and quadratic energy

2026-11-07 · circle011 · source: the accepted circle010 retained field and clock-boundary-001.

## exact composition

for interval \(a\), let

\[
x'=f_ax+b_a,\qquad j_a(x)=x^\mathsf tq_ax+q_a^\mathsf tx+d_a,\quad q_a=q_a^\mathsf t.
\]

when \(b\) follows \(a\), the combined state and cost coefficients are

\[
\begin{aligned}
f&=f_bf_a,&b&=f_bb_a+b_b,\\
q&=q_a+f_a^\mathsf tq_bf_a,\\
q&=q_a+f_a^\mathsf t(q_b+2q_bb_a),\\
d&=d_a+d_b+q_b^\mathsf tb_a+b_a^\mathsf tq_bb_a.
\end{aligned}
\]

proof: substitute \(f_ax+b_a\) into \(j_b\), then collect quadratic, linear and constant terms. composition is associative because its state maps compose and its costs add along the trajectory. the circle010 affine-energy covector is the case \(q=0\). an ordered tree carries these coefficients and permits local interval replacement. direct chronology, retained evaluation, range factorization and local substitution agree exactly in rational arithmetic.

## electrical system and execution

the normalized two-state rlc model is

\[
\dot x=ax+bu,\quad
a=\begin{pmatrix}-1/2&-1\\1&-1/2\end{pmatrix},\quad
b=\begin{pmatrix}0\\-1/100\end{pmatrix}.
\]

with step \(h=1/4\), the rational tustin transition is

\[
f_t=(i-ha/2)^{-1}(i+ha/2)=
\frac1{293}\begin{pmatrix}251&-64\\64&251\end{pmatrix},\quad
b_t=\frac{vu}{7325}\begin{pmatrix}2\\-17\end{pmatrix}.
\]

each step charges trapezoidal rail loss \(h[x^\mathsf twx+x'^\mathsf twx']/2\), where \(w=\operatorname{diag}(1/2,1/2)\). its other terms are pulse loss \((vu/100)^2/512\), logic switching, clock/control, preparation and retained storage. end-state storage contributes \((x_t^\mathsf thx_t-x_0^\mathsf thx_0)/2\), \(h=i\).

both schedules start at the mean-load equilibrium \(x_0(v)=(v/125,-v/250)\). each of four epochs completes 16 distinct candidates. the synchronous schedule issues 16 pulses at one tick; the interleaved schedule issues one per tick. the 64 sha256d digests on complete 80-byte bitcoin-style headers agree exactly across traversal orders. the same 64 work identities finish each epoch.

the retained arm uses \(v=0.85\), reusable switching fraction \(f=0.10\) and retained switching ratio \(r=0.02\). baseline overhead is \(0.2d\), with additional preparation \(0.02d\), retained storage \(0.02d\), and control \(0.01d\) in the retained arm. \(d=64\) units of baseline logic switching. all coefficients are declared model inputs.

| arm | complete modeled energy | minimum sampled rail voltage |
| --- | ---: | ---: |
| synchronous, \(v=1\) | 76.803083936746 | 0.961187713311 |
| interleaved, \(v=1\) | 76.800652500000 | 0.996000000000 |
| interleaved, retained, \(v=1\) | 73.728652500000 | 0.996000000000 |
| interleaved, retained, \(v=0.85\) | 57.708951431250 | 0.846600000000 |

the complete finite-step saving is **24.86115338965%**. both schedules satisfy the declared voltage floor of \(0.8\).

## guaranteed parameter box

\[
e_0-e_1=d\{1-v^2[(1-f)+fr]\}+(o_0-o_1)
 +(e_{\mathrm{rail},0}-e_{\mathrm{rail},1}).
\]

for \(f\in[0.08,0.12]\), \(r\in[0.01,0.04]\), \(v\in[0.83,0.88]\), and \(0\le o_1-o_0\le0.12d\), the largest dynamic factor occurs at the endpoint \(v=0.88,f=0.08,r=0.04\). the interleaved rail term is no greater than its reference term throughout this model range. exact fraction arithmetic gives

\[
e_0-e_1\ge0.16507392d,
\]

which is **13.75560764% of the stated complete baseline energy**. this bound charges the full allowed overhead increase.

## continuous-time error enclosure

the finite model has zero rounding error. an 18th-order rational matrix-exponential expansion, a geometric tail bound, and the contractive rlc flow bound the tustin state error at every sample. the continuous resistor-energy integral is enclosed with

\[
|p''|\le2\|w\|_2(\|\dot x\|_2^2+\|x\|_2\|\ddot x\|_2),\quad p=x^\mathsf twx.
\]

including endpoint and terminal-storage errors yields **0.260511289 normalized energy units per schedule**. the finite model's 19.094132505-unit gain therefore has a continuous rlc-model lower bound of **18.573109928 units**, or **24.101016666% of complete reference energy**.

the all-time rail-voltage bound uses the derivative within each constant-input interval. its minimum is at least **0.813972874**, above the \(0.8\) floor. both arms use the same explicit steady-state initialization rule, including at tick zero.

## evidence and next transfer

the accepted circle010 source is research/circle010/coherent_field/source/retained_field.cpp. its independent review records the chronological covector proof and the original initialization/numerical certificate gaps. its closed-source certificate records 272 identical sha256d outputs and a 0.4549064292% source-energy reduction in the earlier circuit model. this new result advances the cost algebra, numerical enclosure, and complete model-energy comparison while preserving those receipts.

files: composition_energy_model.py, continuous_error_enclosure.py, composition_energy_result.json, continuous_error_result.json.

next: map measured or circuit-derived lane activity, capacitance, impedance, timing limits and controller cost into these coefficients; compare complete joules per distinct verified work under the same circle011 cursor.
