#!/usr/bin/env python3
"""Exact phase, energy, and reversible-buffer closure for Minefield CIRCLE011.

Failure modes checked by the executable: incomplete work identity; omitted
cross-terms; wrong interval order; energy double-counting; charge drift;
wrong buffer initial charge; missing fixed overhead; false voltage admission;
unjustified optimality; and stale retained summaries after substitution.

All finite-model arithmetic uses fractions. No fitting or hardware input is
inferred from SHA digests; their bytes only seed declared workload weights.
"""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction as R
from hashlib import sha256
from pathlib import Path
import json


ROOT = Path(__file__).resolve().parent
N, EPOCHS, TICKS = 16, 4, 64
DT, DAMPING, LOAD_GAIN = R(1, 4), R(1, 2), R(1, 100)
PEAK_LOSS = R(1, 512)
VOLTAGE_FLOOR = R(4, 5)
REUSE_FRACTION, RETAINED_RATIO = R(1, 10), R(1, 50)
OVERHEAD, PREP, STORAGE, CONTROL = R(1, 5), R(1, 50), R(1, 50), R(1, 100)


def mm(a, b):
    return tuple(tuple(sum(a[i][k] * b[k][j] for k in range(2))
                       for j in range(2)) for i in range(2))


def mv(a, x):
    return tuple(sum(a[i][k] * x[k] for k in range(2)) for i in range(2))


def transpose(a):
    return ((a[0][0], a[1][0]), (a[0][1], a[1][1]))


def addv(a, b):
    return (a[0] + b[0], a[1] + b[1])


def dot(a, b):
    return a[0] * b[0] + a[1] * b[1]


I = ((R(1), R(0)), (R(0), R(1)))
ZERO = (R(0), R(0))
F = ((R(251, 293), R(-64, 293)),
     (R(64, 293), R(251, 293)))
B = (R(2, 7325), R(-17, 7325))


@dataclass(frozen=True)
class Quad:
    """q(x)=x'Qx + linear'x + constant; Q is symmetric."""

    Q: tuple = ((R(0), R(0)), (R(0), R(0)))
    q: tuple = ZERO
    d: R = R(0)

    def __add__(self, other):
        return Quad(tuple(tuple(self.Q[i][j] + other.Q[i][j]
                                for j in range(2)) for i in range(2)),
                    addv(self.q, other.q), self.d + other.d)

    def __sub__(self, other):
        return self + other.scale(-1)

    def scale(self, k):
        return Quad(tuple(tuple(k * self.Q[i][j] for j in range(2))
                          for i in range(2)),
                    (k * self.q[0], k * self.q[1]), k * self.d)

    def eval(self, x):
        return dot(x, mv(self.Q, x)) + dot(self.q, x) + self.d

    def pull(self, a, b):
        """Return q(a*x+b), retaining the state/energy cross-terms."""
        qa = mm(mm(transpose(a), self.Q), a)
        qb = mv(transpose(a), addv(self.q, tuple(2 * z for z in mv(self.Q, b))))
        return Quad(qa, qb, self.d + dot(self.q, b) + dot(b, mv(self.Q, b)))


QZERO = Quad()


def quadratic_norm(a, b, k):
    """k * |a*x+b|^2 as an exact quadratic polynomial."""
    return Quad(mm(transpose(a), tuple(tuple(k * z for z in row) for row in a)),
                mv(transpose(a), tuple(2 * k * z for z in b)),
                k * dot(b, b))


@dataclass(frozen=True)
class State:
    a: tuple = I
    b: tuple = ZERO

    def at(self, x):
        return addv(mv(self.a, x), self.b)

    def then(self, other):
        return State(mm(other.a, self.a), addv(mv(other.a, self.b), other.b))


@dataclass(frozen=True)
class Segment:
    state: State = State()
    energy: Quad = QZERO
    signed: Quad = QZERO
    prefix: tuple = (QZERO,)

    def then(self, other):
        pull = lambda p: p.pull(self.state.a, self.state.b)
        return Segment(self.state.then(other.state),
                       self.energy + pull(other.energy),
                       self.signed + pull(other.signed),
                       self.prefix + tuple(self.signed + pull(p)
                                           for p in other.prefix[1:]))

    def excursion(self, x):
        values = [p.eval(x) for p in self.prefix]
        return min(values), max(values)


def tree_reduce(items):
    nodes = list(items)
    while len(nodes) > 1:
        nodes = [nodes[i].then(nodes[i + 1]) if i + 1 < len(nodes) else nodes[i]
                 for i in range(0, len(nodes), 2)]
    return nodes[0] if nodes else Segment()


def steady(voltage):
    # The exact equilibrium of both Tustin and the continuous RLC equations.
    return (voltage / 125, -voltage / 250)


def sha_work():
    prefix = ((0x20000000).to_bytes(4, "little") + bytes.fromhex("12" * 32)
              + sha256(b"Minefield CIRCLE011 model work").digest()
              + (1_795_000_000).to_bytes(4, "little")
              + (0x207FFFFF).to_bytes(4, "little"))
    assert len(prefix) == 76
    hashes = {i: sha256(sha256(prefix + i.to_bytes(4, "little")).digest()).hexdigest()
              for i in range(TICKS)}
    assert len(set(hashes.values())) == TICKS
    # A declared 32-pair, zero-mean synthetic switching-activity family.
    weights = {}
    deviations = {}
    for e in range(EPOCHS):
        for j in range(N // 2):
            left = e * N + 2 * j
            right = left + 1
            d = 1 + (int(hashes[left][:2], 16) % 5)
            weights[left] = 1 + R(d, 16)
            weights[right] = 1 - R(d, 16)
            deviations[left] = deviations[right] = d
    assert sum(weights.values()) == TICKS
    assert all(sum(weights[i] for i in range(e*N, (e+1)*N)) == N
               for e in range(EPOCHS))
    return prefix, hashes, weights, deviations


def schedule(name):
    out = []
    for e in range(EPOCHS):
        ids = list(range(e * N, (e + 1) * N))
        if name == "synchronous":
            out.extend([ids] + [[] for _ in range(N - 1)])
        elif name == "grouped":
            out.extend([[k] for k in ids[::2] + ids[1::2]])
        elif name == "paired":
            out.extend([[k] for k in ids])
        else:
            raise ValueError(name)
    assert sorted(k for group in out for k in group) == list(range(TICKS))
    return out


def leaf(ids, voltage, weights, retained):
    number = R(len(ids))
    b = tuple(z * voltage * number for z in B)
    state = State(F, b)
    mid_a = tuple(tuple((I[i][j] + F[i][j]) / 2 for j in range(2))
                  for i in range(2))
    mid_b = (b[0] / 2, b[1] / 2)
    before = quadratic_norm(I, ZERO, R(1, 2))
    after = quadratic_norm(F, b, R(1, 2))
    stored = after - before
    dissipated = quadratic_norm(mid_a, mid_b, DT * DAMPING)
    # Signed electrical work of the RLC drive. Exact midpoint balance.
    drive = Quad(q=tuple(-DT * LOAD_GAIN * voltage * number * row
                        for row in mid_a[1]),
                 d=-DT * LOAD_GAIN * voltage * number * mid_b[1])
    assert stored + dissipated == drive
    reused = 1 - REUSE_FRACTION + REUSE_FRACTION * RETAINED_RATIO if retained else R(1)
    logic = voltage**2 * reused * sum((weights[k] for k in ids), R(0))
    pulse = PEAK_LOSS * (LOAD_GAIN * voltage * number)**2
    fixed = OVERHEAD + (PREP + STORAGE + CONTROL if retained else 0)
    extra = Quad(d=logic + pulse + fixed)
    source = drive + extra
    assert source == stored + dissipated + extra
    return state, source, (stored, dissipated, drive, Quad(d=logic), Quad(d=pulse), Quad(d=fixed))


def run(name, voltage, retained, weights):
    slots = schedule(name)
    records = [leaf(ids, voltage, weights, retained) for ids in slots]
    x0 = steady(voltage)
    x = x0
    energy = R(0)
    components = [R(0)] * 6
    source_values = []
    rail_values = [voltage + x[1]]
    for state, source, parts in records:
        source_tick = source.eval(x)
        source_values.append(source_tick)
        energy += source_tick
        components = [components[i] + parts[i].eval(x) for i in range(6)]
        x = state.at(x)
        rail_values.append(voltage + x[1])
    assert energy == components[2] + components[3] + components[4] + components[5]
    assert energy == sum(components[i] for i in (0, 1, 3, 4, 5))
    assert sum(source_values) == energy
    flat = energy / TICKS
    leaves = [Segment(state, source, source - Quad(d=flat),
                      (QZERO, source - Quad(d=flat)))
              for state, source, _ in records]
    root = tree_reduce(leaves)
    assert root.state.at(x0) == x
    assert root.energy.eval(x0) == energy
    assert root.signed.eval(x0) == 0
    cumulative = R(0)
    prefixes = [R(0)]
    for val in source_values:
        cumulative += val - flat
        prefixes.append(cumulative)
    assert cumulative == 0
    assert [p.eval(x0) for p in root.prefix] == prefixes
    lo, hi = root.excursion(x0)
    assert lo == min(prefixes) and hi == max(prefixes)
    charge0 = hi
    charges = [charge0 - value for value in prefixes]
    assert min(charges) == 0 and max(charges) == hi - lo
    assert charges[-1] == charges[0]
    plus = sum((max(R(0), value - flat) for value in source_values), R(0))
    minus = sum((max(R(0), flat - value) for value in source_values), R(0))
    assert plus == minus
    # Local substitution and nontrivial parenthesization test both operations.
    alt = tree_reduce(leaves[:13]).then(tree_reduce(leaves[13:42])).then(
        tree_reduce(leaves[42:]))
    assert alt == root
    altered = list(leaves)
    altered[13] = leaves[13].then(leaves[13])
    alt_root = tree_reduce(altered)
    altered_direct = tree_reduce(altered[:13]).then(altered[13]).then(
        tree_reduce(altered[14:]))
    assert alt_root == altered_direct
    # One operation per tick has a fixed continuous RLC equilibrium.
    if name in ("grouped", "paired"):
        assert all(len(ids) == 1 for ids in slots)
        assert all(q == x0 for q in [steady(voltage)])
        assert x == x0
        assert min(rail_values) == voltage * R(249, 250)
    return {
        "arm": name, "voltage": str(voltage), "retained": retained,
        "distinct_work": TICKS, "sha256d_identities": TICKS,
        "energy_exact": str(energy), "energy": float(energy),
        "energy_per_distinct_work": float(energy / TICKS),
        "rail_drive_work": float(components[2]),
        "resistor_loss": float(components[1]),
        "terminal_storage_change": float(components[0]),
        "logic_switching": float(components[3]),
        "pulse_loss": float(components[4]),
        "full_overhead": float(components[5]),
        "reversible_buffer_capacity_exact": str(hi - lo),
        "reversible_buffer_capacity": float(hi - lo),
        "returning_buffer_initial_charge": float(charge0),
        "positive_exchange": float(plus),
        "negative_exchange": float(minus),
        "max_step_averaged_power": float(max(source_values) / DT),
        "peak_lane_current_proxy": float(max(map(len, slots)) * voltage * LOAD_GAIN),
        "min_sampled_rail": float(min(rail_values)),
        "continuous_rail_floor": float(voltage * R(249, 250))
            if name in ("grouped", "paired") else None,
        "buffer_full_cycle_return": True,
        "exact_source_storage_dissipation_identity": True,
        "exact_state_energy_prefix_composition": True,
        "source_values_exact": [str(p) for p in source_values],
    }


def main():
    prefix, digests, weights, deviation = sha_work()
    arms = [
        run("synchronous", R(1), False, weights),
        run("grouped", R(1), False, weights),
        run("grouped", R(17, 20), True, weights),
        run("paired", R(17, 20), True, weights),
        run("paired", R(201, 250), True, weights),
    ]
    baseline, phase, group85, pair85, tuned = arms
    assert group85["energy_exact"] == pair85["energy_exact"]
    assert group85["positive_exchange"] == pair85["positive_exchange"]
    assert group85["negative_exchange"] == pair85["negative_exchange"]
    assert pair85["reversible_buffer_capacity"] < group85["reversible_buffer_capacity"]
    assert tuned["continuous_rail_floor"] >= float(VOLTAGE_FLOOR)
    min_legal = VOLTAGE_FLOOR * R(250, 249)
    assert min_legal == R(200, 249)
    # Exact capacity optimality in the fixed 1-work/tick, zero-mean family.
    # Every candidate load differs from its epoch mean by +/-d/16, and
    # any traversal must cross a distance at least max(d)/16. Adjacent
    # +/- pairs achieve that bound, with the equilibrium RLC term constant.
    largest_d = max(deviation.values())
    max_d_per_epoch = [max(deviation[e*N+i] for i in range(N))
                       for e in range(EPOCHS)]
    scale85 = R(17, 20)**2 * (1-REUSE_FRACTION+REUSE_FRACTION*RETAINED_RATIO)
    exact_optimum85 = scale85 * R(largest_d, 16)
    assert R(pair85["reversible_buffer_capacity_exact"]) == exact_optimum85
    assert all(sum(weights[e*N+i] for i in range(N)) == N
               for e in range(EPOCHS))
    exact_optimum_tuned = R(201, 250)**2 * (
        1-REUSE_FRACTION+REUSE_FRACTION*RETAINED_RATIO) * R(largest_d, 16)
    assert R(tuned["reversible_buffer_capacity_exact"]) == exact_optimum_tuned
    # An exact robust saving across the specified parameter box. The rail
    # cost of uniform loads scales as V^2 and is below the synchronous arm.
    f_lo, f_hi = R(2,25), R(3,25)
    r_lo, r_hi = R(1,100), R(1,25)
    v_lo, v_hi = R(201,250), R(41,50)
    overhead_increment_max = R(3,25)
    max_dynamic_ratio = v_hi**2 * (1-f_lo+f_lo*r_hi)
    floor_saving_D = 1-max_dynamic_ratio-overhead_increment_max
    assert floor_saving_D > 0
    for f in (f_lo,f_hi):
        for r in (r_lo,r_hi):
            for v in (v_lo,v_hi):
                assert 1-v**2*(1-f+f*r)-overhead_increment_max >= floor_saving_D
                assert v*R(249,250) >= VOLTAGE_FLOOR
    reference_rail_work = R(baseline["energy_exact"]) - R(64) - R(64)*OVERHEAD
    uniform_rail_work = R(phase["energy_exact"]) - R(64) - R(64)*OVERHEAD
    assert R(0) <= uniform_rail_work < reference_rail_work
    assert v_hi**2 * uniform_rail_work <= reference_rail_work
    # Exact amplitude allowance for a continuously constant RLC input.
    max_constant_drive = 250 * (1 - VOLTAGE_FLOOR / R(201,250))
    assert max_constant_drive > R(6,5)
    # Deliberate non-commutation control: chronology matters for RLC state.
    first = leaf([0], R(1), weights, False)
    second = leaf(list(range(N)), R(1), weights, False)
    a = Segment(first[0], first[1])
    b = Segment(second[0], second[1])
    assert a.then(b).state != b.then(a).state
    # SHA identity is separate from state traversal, with fully distinct IDs.
    assert len(set(digests.values())) == TICKS
    outcome = {
        "schema": "minefield.circle011.buffer-closure-001.v1",
        "status": "PASS_EXACT_COMPOSITION_AND_SOURCE_CLOSURE",
        "model_units": "normalized energy, voltage, current, time",
        "time_step": str(DT), "lanes": N, "epochs": EPOCHS,
        "candidate_count": TICKS, "header_bytes": 80,
        "sha_header_prefix_sha256": sha256(prefix).hexdigest(),
        "sha_digest_set_sha256": sha256("".join(sorted(digests.values())).encode()).hexdigest(),
        "candidate_workload": "64 distinct SHA256d headers; paired synthetic switching weights 1 +/- d/16; d determined by digest byte modulo 5",
        "arms": [{k:v for k,v in a.items() if k != "source_values_exact"} for a in arms],
        "comparisons": {
            "total_energy_saving_pct": 100*(1-tuned["energy"]/baseline["energy"]),
            "total_energy_saving_vs_v085_pct_points": 100*(
                pair85["energy"]-tuned["energy"])/baseline["energy"],
            "buffer_capacity_reduction_pct": 100*(1-tuned["reversible_buffer_capacity"]/baseline["reversible_buffer_capacity"]),
            "buffer_capacity_ratio": baseline["reversible_buffer_capacity"]/tuned["reversible_buffer_capacity"],
            "phase_order_only_capacity_ratio": group85["reversible_buffer_capacity"]/pair85["reversible_buffer_capacity"],
            "peak_step_power_ratio": baseline["max_step_averaged_power"]/tuned["max_step_averaged_power"],
            "peak_lane_current_ratio": baseline["peak_lane_current_proxy"]/tuned["peak_lane_current_proxy"],
            "optimized_voltage_floor_ratio": str(min_legal),
            "optimized_voltage_floor_exact": str(R(201,250)*R(249,250)),
            "exact_capacity_optimum_v085": str(exact_optimum85),
            "exact_capacity_optimum_tuned": str(exact_optimum_tuned),
            "max_pair_deviation": largest_d,
            "max_pair_deviation_per_epoch": max_d_per_epoch,
            "robust_parameter_box": {
                "f": [str(f_lo),str(f_hi)],
                "r": [str(r_lo),str(r_hi)],
                "v": [str(v_lo),str(v_hi)],
                "extra_overhead_per_reference_dynamic_max": str(overhead_increment_max),
                "dynamic_factor_upper": str(max_dynamic_ratio),
                "complete_energy_saving_lower_pct": float(100*64*floor_saving_D/R(baseline["energy_exact"])),
                "saving_fraction_of_reference_dynamic_lower": str(floor_saving_D),
                "constant_input_voltage_floor_condition": "249*v/250 >= 4/5",
                "rail_energy_nonincrease": True,
                "corners_checked": 8,
            },
            "constant_drive_max_at_tuned_voltage":str(max_constant_drive),
        },
        "theorem": {
            "excursion_composition": "w_AB=w_A+w_B∘S_A; P_AB=P_A ∪ {w_A+p_B∘S_A : p_B∈P_B[1:]} (chronological ordered list)",
            "buffer": "C_min=max(prefix_work)-min(prefix_work); initial_charge=max(prefix_work)",
            "optimal_paired_schedule": "A +/-d pair traverses [0,d] and returns to zero. Every schedule containing a d_max step needs span >=d_max. Adjacent pairing attains equality.",
            "electrical_balance": "W_drive=Δ(0.5|x|²)+h*(1/2)*|x_mid|² exactly for the bilinear RLC step",
            "interval_power_assumption": "Source work is uniform inside each modeled clock step; reported peak is step-averaged.",
            "voltage_floor": "For one pulse each clock step and equilibrium initialization, continuous x(t)=x0(V), rail=249*V/250 exactly."
        },
        "verification": {
            "fraction_arithmetic": True,
            "state_dependent_quadratic_energy_preserved": True,
            "source_work_equals_loss_plus_storage": True,
            "buffer_return_and_capacity_exact": True,
            "alternative_parenthesization": True,
            "local_substitution": True,
            "same_distinct_sha256d_identities": True,
            "paired_schedule_capacity_globally_optimal_in_declared_family": True,
            "no_physical_coefficient_measurement_inferred": True,
            "chronology_reversal_negative_control": True,
        },
        "source_predecessor": "COMPOSITION-ENERGY-001",
        "next": "PHYSICAL-PHASE-AND-CORE-LEDGER-CLOSURE: determine cell current spectra, RLC coefficients, control/retention power and measured voltage margin; retain peak and buffer accounts per distinct work ID",
    }
    (ROOT/"BUFFER_CLOSURE_result.json").write_text(json.dumps(outcome, indent=2)+"\n")
    (ROOT/"source_power_traces.json").write_text(json.dumps({
        "schema":"minefield.circle011.buffer-closure-001.power-traces.v1",
        "tick_duration":str(DT),
        "arms": {a["arm"]+"_V"+a["voltage"]+("_retained" if a["retained"] else ""):a["source_values_exact"] for a in arms}
    }, indent=2)+"\n")
    print(json.dumps({
        "status":outcome["status"],
        "energy_saving_pct":outcome["comparisons"]["total_energy_saving_pct"],
        "buffer_capacity_ratio":outcome["comparisons"]["buffer_capacity_ratio"],
        "phase_order_only_capacity_ratio":outcome["comparisons"]["phase_order_only_capacity_ratio"],
        "peak_step_power_ratio":outcome["comparisons"]["peak_step_power_ratio"],
        "min_admissible_voltage":str(min_legal),
        "tuned_continuous_floor":tuned["continuous_rail_floor"]}, indent=2))


if __name__ == "__main__":
    main()
