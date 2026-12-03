# Minefield / retained state and quadratic energy

2026-11-07 · CIRCLE011 · source: the accepted CIRCLE010 retained field and CLOCK-BOUNDARY-001.

## Exact composition

For interval \(A\), let

\[
x'=F_Ax+b_A,\qquad J_A(x)=x^\mathsf TQ_Ax+q_A^\mathsf Tx+d_A,\quad Q_A=Q_A^\mathsf T.
\]

When \(B\) follows \(A\), the combined state and cost coefficients are

\[
\begin{aligned}
F&=F_BF_A,&b&=F_Bb_A+b_B,\\
Q&=Q_A+F_A^\mathsf TQ_BF_A,\\
q&=q_A+F_A^\mathsf T(q_B+2Q_Bb_A),\\
d&=d_A+d_B+q_B^\mathsf Tb_A+b_A^\mathsf TQ_Bb_A.
\end{aligned}
\]

Proof: substitute \(F_Ax+b_A\) into \(J_B\), then collect quadratic, linear and constant terms. Composition is associative because its state maps compose and its costs add along the trajectory. The CIRCLE010 affine-energy covector is the case \(Q=0\). An ordered tree carries these coefficients and permits local interval replacement. Direct chronology, retained evaluation, range factorization and local substitution agree exactly in rational arithmetic.

## Electrical system and execution

The normalized two-state RLC model is

\[
\dot x=Ax+Bu,\quad
A=\begin{pmatrix}-1/2&-1\\1&-1/2\end{pmatrix},\quad
B=\begin{pmatrix}0\\-1/100\end{pmatrix}.
\]

With step \(h=1/4\), the rational Tustin transition is

\[
F_T=(I-hA/2)^{-1}(I+hA/2)=
\frac1{293}\begin{pmatrix}251&-64\\64&251\end{pmatrix},\quad
b_T=\frac{Vu}{7325}\begin{pmatrix}2\\-17\end{pmatrix}.
\]

Each step charges trapezoidal rail loss \(h[x^\mathsf TWx+x'^\mathsf TWx']/2\), where \(W=\operatorname{diag}(1/2,1/2)\). Its other terms are pulse loss \((Vu/100)^2/512\), logic switching, clock/control, preparation and retained storage. End-state storage contributes \((x_T^\mathsf THx_T-x_0^\mathsf THx_0)/2\), \(H=I\).

Both schedules start at the mean-load equilibrium \(x_0(V)=(V/125,-V/250)\). Each of four epochs completes 16 distinct candidates. The synchronous schedule issues 16 pulses at one tick; the interleaved schedule issues one per tick. The 64 SHA256d digests on complete 80-byte Bitcoin-style headers agree exactly across traversal orders. The same 64 work identities finish each epoch.

The retained arm uses \(V=0.85\), reusable switching fraction \(f=0.10\) and retained switching ratio \(r=0.02\). Baseline overhead is \(0.2D\), with additional preparation \(0.02D\), retained storage \(0.02D\), and control \(0.01D\) in the retained arm. \(D=64\) units of baseline logic switching. All coefficients are declared model inputs.

| Arm | Complete modeled energy | Minimum sampled rail voltage |
| --- | ---: | ---: |
| Synchronous, \(V=1\) | 76.803083936746 | 0.961187713311 |
| Interleaved, \(V=1\) | 76.800652500000 | 0.996000000000 |
| Interleaved, retained, \(V=1\) | 73.728652500000 | 0.996000000000 |
| Interleaved, retained, \(V=0.85\) | 57.708951431250 | 0.846600000000 |

The complete finite-step saving is **24.86115338965%**. Both schedules satisfy the declared voltage floor of \(0.8\).

## Guaranteed parameter box

\[
E_0-E_1=D\{1-v^2[(1-f)+fr]\}+(O_0-O_1)
 +(E_{\mathrm{rail},0}-E_{\mathrm{rail},1}).
\]

For \(f\in[0.08,0.12]\), \(r\in[0.01,0.04]\), \(v\in[0.83,0.88]\), and \(0\le O_1-O_0\le0.12D\), the largest dynamic factor occurs at the endpoint \(v=0.88,f=0.08,r=0.04\). The interleaved rail term is no greater than its reference term throughout this model range. Exact fraction arithmetic gives

\[
E_0-E_1\ge0.16507392D,
\]

which is **13.75560764% of the stated complete baseline energy**. This bound charges the full allowed overhead increase.

## Continuous-time error enclosure

The finite model has zero rounding error. An 18th-order rational matrix-exponential expansion, a geometric tail bound, and the contractive RLC flow bound the Tustin state error at every sample. The continuous resistor-energy integral is enclosed with

\[
|P''|\le2\|W\|_2(\|\dot x\|_2^2+\|x\|_2\|\ddot x\|_2),\quad P=x^\mathsf TWx.
\]

Including endpoint and terminal-storage errors yields **0.260511289 normalized energy units per schedule**. The finite model's 19.094132505-unit gain therefore has a continuous RLC-model lower bound of **18.573109928 units**, or **24.101016666% of complete reference energy**.

The all-time rail-voltage bound uses the derivative within each constant-input interval. Its minimum is at least **0.813972874**, above the \(0.8\) floor. Both arms use the same explicit steady-state initialization rule, including at tick zero.

## Evidence and next transfer

The accepted CIRCLE010 source is research/circle010/coherent_field/source/retained_field.cpp. Its independent review records the chronological covector proof and the original initialization/numerical certificate gaps. Its closed-source certificate records 272 identical SHA256d outputs and a 0.4549064292% source-energy reduction in the earlier circuit model. This new result advances the cost algebra, numerical enclosure, and complete model-energy comparison while preserving those receipts.

Files: COMPOSITION_ENERGY_MODEL.py, CONTINUOUS_ERROR_ENCLOSURE.py, COMPOSITION_ENERGY_RESULT.json, CONTINUOUS_ERROR_RESULT.json.

Next: map measured or circuit-derived lane activity, capacitance, impedance, timing limits and controller cost into these coefficients; compare complete joules per distinct verified work under the same CIRCLE011 cursor.
