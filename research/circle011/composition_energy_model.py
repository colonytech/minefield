#!/usr/bin/env python3
"""Exact rational interval-cost composition and a 16-lane RLC model.

The model is a bilinear-transform discretization of a damped RLC state
equation. Fractions make its finite-step results free of roundoff.
Research failure modes: wrong interval order, lost Q cross-term, changed
work IDs, inconsistent initial state, forgotten overhead, missing
end-state storage cost, and near-boundary numerical admission.
"""

from dataclasses import dataclass
from fractions import Fraction as F
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).parent
V0 = F(1)
V1 = F(17, 20)
FRAC_RETAINED = F(1, 10)
RETAINED_RATIO = F(1, 50)
N_LANES = 16
EPOCHS = 4
STEPS = N_LANES * EPOCHS
R = F(1, 2)
G = F(1, 2)
L = F(1)
C = F(1)
H = F(1, 4)
LOCAL_PEAK_COEF = F(1, 512)
LOAD_GAIN = F(1, 100)
VOLTAGE_FLOOR = F(4, 5)
BASE_OVERHEAD_FRACTION = F(1, 5)
RETAINED_PREP_FRACTION = F(1, 50)
RETAINED_STORAGE_FRACTION = F(1, 50)
RETAINED_CONTROL_FRACTION = F(1, 100)


def M(a, b, c, d):
    return ((F(a), F(b)), (F(c), F(d)))


I = M(1, 0, 0, 1)
Z = M(0, 0, 0, 0)
ZV = (F(0), F(0))
W = M(R, 0, 0, G)
H_STORAGE = M(L, 0, 0, C)


def add_v(a, b):
    return (a[0] + b[0], a[1] + b[1])


def sub_v(a, b):
    return (a[0] - b[0], a[1] - b[1])


def mul_v(a, scalar):
    return (a[0] * scalar, a[1] * scalar)


def dot(a, b):
    return a[0] * b[0] + a[1] * b[1]


def add_m(a, b):
    return M(a[0][0] + b[0][0], a[0][1] + b[0][1],
             a[1][0] + b[1][0], a[1][1] + b[1][1])


def mul_m(a, scalar):
    return M(*(scalar * a[i][j] for i in range(2) for j in range(2)))


def mv(a, x):
    return (dot(a[0], x), dot(a[1], x))


def mm(a, b):
    return M(a[0][0] * b[0][0] + a[0][1] * b[1][0],
             a[0][0] * b[0][1] + a[0][1] * b[1][1],
             a[1][0] * b[0][0] + a[1][1] * b[1][0],
             a[1][0] * b[0][1] + a[1][1] * b[1][1])


def tr(a):
    return M(a[0][0], a[1][0], a[0][1], a[1][1])


def inv(a):
    d = a[0][0] * a[1][1] - a[0][1] * a[1][0]
    assert d
    return mul_m(M(a[1][1], -a[0][1], -a[1][0], a[0][0]), 1 / d)


def quad(x, a):
    return dot(x, mv(a, x))


@dataclass(frozen=True)
class Op:
    Fm: tuple
    b: tuple
    Q: tuple
    q: tuple
    d: F

    def state(self, x):
        return add_v(mv(self.Fm, x), self.b)

    def cost(self, x):
        return quad(x, self.Q) + dot(self.q, x) + self.d


IDENTITY = Op(I, ZV, Z, ZV, F(0))


def compose(a, b):
    """a acts first, then b; retain all state-dependent cross-terms."""
    at = tr(a.Fm)
    return Op(
        mm(b.Fm, a.Fm),
        add_v(mv(b.Fm, a.b), b.b),
        add_m(a.Q, mm(mm(at, b.Q), a.Fm)),
        add_v(a.q, mv(at, add_v(b.q, mul_v(mv(b.Q, a.b), 2)))),
        a.d + b.d + dot(b.q, a.b) + quad(a.b, b.Q))


class Tree:
    def __init__(self, leaves):
        self.length = len(leaves)
        self.cap = 1
        while self.cap < len(leaves):
            self.cap *= 2
        self.nodes = [IDENTITY] * (2 * self.cap)
        for index, op in enumerate(leaves):
            self.nodes[self.cap + index] = op
        for index in range(self.cap - 1, 0, -1):
            self.nodes[index] = compose(
                self.nodes[index * 2], self.nodes[index * 2 + 1])

    def range(self, first, last):
        left = IDENTITY
        right = IDENTITY
        first += self.cap
        last += self.cap
        while first < last:
            if first & 1:
                left = compose(left, self.nodes[first])
                first += 1
            if last & 1:
                last -= 1
                right = compose(self.nodes[last], right)
            first //= 2
            last //= 2
        return compose(left, right)


def circuit():
    # Continuous reference: dx/dt = A x + B u, with normalized R,L,C,G.
    a = M(-R / L, -1 / L, 1 / C, -G / C)
    b = (F(0), -1 / C)
    half = H / 2
    left = add_m(I, mul_m(a, -half))
    right = add_m(I, mul_m(a, half))
    forward = mm(inv(left), right)
    input_gain = mul_v(mv(inv(left), b), H * LOAD_GAIN)
    # One explicit initial-state rule for both schedules at any supply V:
    # x0(V) = (I-F)^-1 (B_h * V * mean_load).
    return forward, input_gain


F_STEP, INPUT_STEP = circuit()


def nominal_initial(voltage):
    return mv(inv(add_m(I, mul_m(F_STEP, -1))),
              mul_v(INPUT_STEP, voltage))


def make_leaf(u, voltage, logic_price, overhead_per_step):
    b = mul_v(INPUT_STEP, voltage * u)
    ft = tr(F_STEP)
    q_matrix = mul_m(add_m(W, mm(mm(ft, W), F_STEP)), H / 2)
    q_vector = mul_v(mv(mm(ft, W), b), H)
    constant = H * quad(b, W) / 2
    constant += LOCAL_PEAK_COEF * (LOAD_GAIN * u * voltage) ** 2
    constant += logic_price * u
    constant += overhead_per_step
    return Op(F_STEP, b, q_matrix, q_vector, constant)


def schedule(kind):
    if kind == "synchronous":
        return [F(N_LANES if t % N_LANES == 0 else 0) for t in range(STEPS)]
    if kind == "interleaved":
        return [F(1) for _ in range(STEPS)]
    raise ValueError(kind)


def direct(leaves, start):
    state = start
    energy = F(0)
    voltages = [state[1]]
    for leaf in leaves:
        energy += leaf.cost(state)
        state = leaf.state(state)
        voltages.append(state[1])
    return state, energy, min(voltages), max(voltages)


def run_case(kind, voltage, retained):
    work = schedule(kind)
    assert sum(work) == F(STEPS)
    assert [sum(work[t:t+N_LANES]) for t in range(0, STEPS, N_LANES)] == [
        F(N_LANES)] * EPOCHS
    scaling = (1 - FRAC_RETAINED) + FRAC_RETAINED * RETAINED_RATIO if retained else F(1)
    logic_price = voltage**2 * scaling
    preparation = RETAINED_PREP_FRACTION if retained else F(0)
    storage = RETAINED_STORAGE_FRACTION if retained else F(0)
    control = RETAINED_CONTROL_FRACTION if retained else F(0)
    overhead_per_step = (
        BASE_OVERHEAD_FRACTION + preparation + storage + control)
    leaves = [make_leaf(u, voltage, logic_price, overhead_per_step) for u in work]
    start = nominal_initial(voltage)
    finish, summed, vmin, vmax = direct(leaves, start)
    tree = Tree(leaves)
    total = tree.range(0, len(leaves))
    assert total.state(start) == finish
    assert total.cost(start) == summed
    # Include end-state energy, explicitly, on the same finite horizon.
    terminal = (quad(finish, H_STORAGE) - quad(start, H_STORAGE)) / 2
    terminal_op = Op(I, ZV, mul_m(H_STORAGE, F(1, 2)), ZV, F(0))
    charged = compose(total, terminal_op).cost(start) - quad(start, H_STORAGE) / 2
    assert charged == summed + terminal
    assert voltage + vmin >= VOLTAGE_FLOOR
    # Range factorization and local substitution represent source changes.
    split = compose(tree.range(0, 13), tree.range(13, len(leaves)))
    assert split.cost(start) == summed and split.state(start) == finish
    index = 13
    replacement = make_leaf(work[index] + 1, voltage, logic_price, overhead_per_step)
    edited = compose(compose(tree.range(0, index), replacement),
                     tree.range(index + 1, len(leaves)))
    edited_direct = leaves.copy()
    edited_direct[index] = replacement
    edited_state, edited_cost, _, _ = direct(edited_direct, start)
    assert edited.cost(start) == edited_cost and edited.state(start) == edited_state
    return {
        "name": kind + ("_retained" if retained else "_reference"),
        "voltage": str(voltage),
        "work": int(sum(work)),
        "logic_dynamic": str(sum(u * logic_price for u in work)),
        "preparation": str(preparation * STEPS),
        "retained_storage": str(storage * STEPS),
        "control_increment": str(control * STEPS),
        "baseline_overhead": str(BASE_OVERHEAD_FRACTION * STEPS),
        "total_model_energy": str(charged),
        "rail_and_storage_energy": str(charged - sum(u * logic_price for u in work)
                                       - overhead_per_step * STEPS),
        "absolute_min_supply_rail_voltage": str(voltage + vmin),
        "rail_min": str(vmin), "rail_max": str(vmax),
        "terminal_energy": str(terminal),
        "float_energy": float(charged),
        "float_rail_energy": float(charged - sum(u * logic_price for u in work)
                                   - overhead_per_step * STEPS),
        "float_absolute_min_rail_voltage": float(voltage + vmin),
        "float_rail_min": float(vmin),
        "float_rail_max": float(vmax),
        "exact_direct_retained_match": True,
        "exact_local_substitution_match": True,
    }


def sha_identity():
    # Complete 80-byte Bitcoin block-header layout, with distinct nonce IDs.
    prefix = (
        (0x20000000).to_bytes(4, "little")
        + bytes.fromhex("12" * 32)
        + hashlib.sha256(b"Minefield CIRCLE011 model work").digest()
        + (1_795_000_000).to_bytes(4, "little")
        + (0x207FFFFF).to_bytes(4, "little"))
    assert len(prefix) == 76
    work = {
        i: hashlib.sha256(hashlib.sha256(
            prefix + i.to_bytes(4, "little")
        ).digest()).hexdigest()
        for i in range(STEPS)
    }
    chronological = [work[i] for i in range(STEPS)]
    phase_order = [work[i] for offset in range(N_LANES)
                   for i in range(offset, STEPS, N_LANES)]
    assert sorted(chronological) == sorted(phase_order)
    assert len(set(work.values())) == STEPS
    return {"distinct_work": STEPS, "sha256d_outputs_compared": STEPS,
            "digest_multiset_match": True,
            "header_bytes": 80,
            "nonce_range": [0, STEPS-1],
            "header_prefix_sha256": hashlib.sha256(prefix).hexdigest(),
            "reference_set_commitment": hashlib.sha256(
                "".join(sorted(work.values())).encode()).hexdigest()}


def bound(reference_rail):
    # Monotonicity on 0 <= f <= 1 and 0 <= r <= 1:
    # the worst dynamic ratio uses vmax, fmin and rmax.
    fmin, fmax = F(2, 25), F(3, 25)
    rmin, rmax = F(1, 100), F(1, 25)
    vmin, vmax = F(83, 100), F(88, 100)
    extra_max = F(3, 25)
    maximum = vmax * vmax * (1 - fmin + fmin * rmax)
    savings_floor = 1 - maximum - extra_max
    assert savings_floor > 0
    for f in (fmin, fmax):
        for r in (rmin, rmax):
            for v in (vmin, vmax):
                for extra in (F(0), extra_max):
                    assert 1 - v*v*((1-f)+f*r) - extra >= savings_floor
    # The interleaved rail is in steady state, so its dissipative energy
    # scales quadratically with V. The endpoint bounds every voltage here.
    rail_at_max = F(run_case("interleaved", vmax, True)["rail_and_storage_energy"])
    assert rail_at_max <= reference_rail
    return {
        "ranges": {
            "f": [str(fmin), str(fmax)],
            "r": [str(rmin), str(rmax)],
            "v": [str(vmin), str(vmax)],
            "extra_overhead_per_baseline_dynamic": [str(F(0)), str(extra_max)]},
        "maximum_dynamic_ratio": str(maximum),
        "guaranteed_total_saving_per_baseline_dynamic": str(savings_floor),
        "guaranteed_total_saving_pct_of_baseline_dynamic": float(100 * savings_floor),
        "basis": "Exact rational monotone interval bound; overhead increment fully charged",
        "rail_condition": "interleaved rail energy <= reference rail energy throughout voltage interval",
        "rail_condition_verified": True,
    }


def main():
    base = run_case("synchronous", V0, False)
    phase = run_case("interleaved", V0, False)
    phase_and_reuse = run_case("interleaved", V0, True)
    new = run_case("interleaved", V1, True)
    e0 = F(base["total_model_energy"])
    e1 = F(new["total_model_energy"])
    assert e1 < e0
    bound_result = bound(F(base["rail_and_storage_energy"]))
    bound_result["guaranteed_total_saving_pct_of_baseline_complete_energy"] = float(
        100 * F(bound_result["guaranteed_total_saving_per_baseline_dynamic"])
        * STEPS / e0)
    report = {
        "schema": "minefield.circle011.composition-bound001.v1",
        "status": "PASS_EXACT_RATIONAL_FINITE_MODEL",
        "model": "2-state Tustin RLC with quadratic per-step cost and terminal storage",
        "units": "normalized model energy and current/voltage states",
        "equations": {
            "state": "x_next = F*x + b",
            "cost": "J(x) = x^T Q x + q^T x + d",
            "composition": "Q=Qa+Fa^T*Qb*Fa; q=qa+Fa^T*(qb+2*Qb*ba); d=da+db+qb^T*ba+ba^T*Qb*ba",
            "initial_state": "x0(V)=(I-F)^-1 * B_h * V * mean_load",
            "terminal_energy": "0.5*(xT^T*H*xT-x0^T*H*x0)"
        },
        "conditions": {"lanes": N_LANES, "epochs": EPOCHS,
                       "steps": STEPS, "dt_model": str(H),
                       "R": str(R), "G": str(G), "L": str(L), "C": str(C),
                       "load_gain": str(LOAD_GAIN),
                       "voltage_floor": str(VOLTAGE_FLOOR),
                       "baseline_voltage": str(V0), "new_voltage": str(V1),
                       "f": str(FRAC_RETAINED), "r": str(RETAINED_RATIO)},
        "baseline": base, "phase_only": phase,
        "phase_and_reuse_fixed_rail": phase_and_reuse,
        "changed": new,
        "modeled_energy_ratio": str(e1 / e0),
        "modeled_energy_reduction_pct": float(100 * (1 - e1/e0)),
        "sha256d": sha_identity(),
        "robust_parameter_bound": bound_result,
        "rounding": "Every finite-step state and energy coefficient is a Fraction",
        "numerical_error_in_discrete_model": "0",
        "continuous_model_transfer": "Tustin discretization; physical RLC and switching parameters must be calibrated",
        "source_evidence": [
            "research/circle010/coherent_field/raw/SOURCE_CLOSED_CERTIFICATE.json",
            "research/circle010/coherent_field/docs/INDEPENDENT_REVIEW.md",
            "research/circle011/phase_to_energy_mathematics.md"],
    }
    target = HERE / "COMPOSITION_BOUND_001_result.json"
    target.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({
        "status": report["status"],
        "baseline_energy": base["float_energy"],
        "phase_only_energy": phase["float_energy"],
        "phase_and_reuse_energy": phase_and_reuse["float_energy"],
        "changed_energy": new["float_energy"],
        "reduction_pct": report["modeled_energy_reduction_pct"],
        "robust_saving_floor_pct_of_D": bound_result["guaranteed_total_saving_pct_of_baseline_dynamic"],
        "robust_saving_floor_pct_of_total": bound_result["guaranteed_total_saving_pct_of_baseline_complete_energy"],
        "sha256d_outputs": report["sha256d"]["sha256d_outputs_compared"]}, indent=2))


if __name__ == "__main__":
    main()
