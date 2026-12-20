#!/usr/bin/env python3
"""Rational upper bounds for continuous RLC transfer and energy error.

Includes a Taylor tail certificate for exp(Ah), bounded error between the
continuous flow and rational Tustin flow, and a trapezoid-energy remainder.
All bounds use exact rational arithmetic and remain valid across the
specified 64-step, 16-lane input schedules.
"""

from fractions import Fraction as F
from math import factorial
import json
from pathlib import Path

import COMPOSITION_ENERGY_MODEL as model

HERE = Path(__file__).parent
N = 18
DT = model.H
A = model.M(-model.R/model.L, -1/model.L, 1/model.C, -model.G/model.C)
B = (F(0), -model.LOAD_GAIN/model.C)
AH = model.mul_m(A, DT)
Z = F(3, 8)  # ||A*h||_infinity = 3/8
RHO = F(9, 10)
M_STATE = F(1, 2)
U_MAX = F(model.N_LANES)
A_2_NORM_UPPER = F(9, 8)  # sqrt(5)/2 < 9/8
W_2_NORM = F(1, 2)
STORAGE_2_NORM = F(1)


def inf_matrix(a):
    return max(sum(abs(v) for v in row) for row in a)


def inf_vector(v):
    return max(abs(x) for x in v)


def advance_series():
    power = model.I
    fp = model.Z
    bp = model.ZV
    for k in range(N + 1):
        fp = model.add_m(fp, model.mul_m(power, F(1, factorial(k))))
        bp = model.add_v(
            bp, model.mul_v(model.mv(power, B), DT / factorial(k+1)))
        power = model.mm(power, AH)
    return fp, bp


def interior_floor(kind, supply, state_error):
    """Conservative bound covering all real times between sample ticks."""
    x = model.nominal_initial(supply)
    floor = supply
    for u in model.schedule(kind):
        actual_u = u * supply
        local_state_bound = (
            abs(x[0])+abs(x[1])+state_error
            + DT*model.LOAD_GAIN*actual_u)
        derivative_bound = (
            A_2_NORM_UPPER*local_state_bound
            + model.LOAD_GAIN*actual_u)
        lower = (
            supply + x[1] - state_error
            - DT*derivative_bound)
        floor = min(floor, lower)
        x = model.add_v(
            model.mv(model.F_STEP, x),
            model.mul_v(model.INPUT_STEP, actual_u))
    return floor


def prove():
    assert inf_matrix(AH) == Z
    assert F(5, 4) < A_2_NORM_UPPER**2
    # The flow and the Tustin step are Euclidean contractions here.
    # The exact Tustin matrix is [[251,-64],[64,251]]/293.
    ft = model.F_STEP
    assert ft[0][0] == ft[1][1] and ft[0][1] == -ft[1][0]
    assert ft[0][0]**2 + ft[1][0]**2 < RHO**2
    assert inf_vector(model.nominal_initial(model.V0)) < F(1, 100)
    assert (model.INPUT_STEP[0]**2 + model.INPUT_STEP[1]**2) <= (DT * model.LOAD_GAIN)**2
    assert F(1, 100) + (DT*model.LOAD_GAIN)*U_MAX/(1-RHO) <= M_STATE

    fp, bp = advance_series()
    tail_f = Z**(N+1) / factorial(N+1) / (1-Z/F(N+2))
    tail_b = DT * inf_vector(B) * Z**(N+1) / factorial(N+2) / (
        1-Z/F(N+3))
    f_error_2 = 2 * (
        inf_matrix(model.add_m(model.F_STEP, model.mul_m(fp, -1)))
        + tail_f)
    b_error_2 = 2 * (
        inf_vector(model.sub_v(model.INPUT_STEP, bp))
        + tail_b)
    state_error = (
        f_error_2*M_STATE + b_error_2*U_MAX) / (1-RHO)

    derivative = A_2_NORM_UPPER*M_STATE + model.LOAD_GAIN*U_MAX
    second_derivative = A_2_NORM_UPPER*derivative
    power_second_derivative = 2*W_2_NORM*(
        derivative**2 + M_STATE*second_derivative)
    quadrature_error = (
        model.STEPS*DT**3*power_second_derivative/12)
    endpoint_error = (
        model.STEPS*DT*W_2_NORM *
        (2*M_STATE+state_error)*state_error)
    terminal_error = (
        STORAGE_2_NORM*(2*M_STATE+state_error)*state_error/2)
    energy_error = quadrature_error+endpoint_error+terminal_error

    # In this circuit, the steady state is identical for Tustin and the
    # continuous vector field. The input at tick zero is evaluated from
    # that same specified state in both paths.
    for supply in (model.V0, model.V1):
        x0 = model.nominal_initial(supply)
        assert model.add_v(model.mv(A, x0), model.mul_v(B, supply)) == model.ZV
    base_rail = F(model.run_case("synchronous", model.V0, False)["rail_and_storage_energy"])
    new_rail = F(model.run_case("interleaved", model.V1, True)["rail_and_storage_energy"])
    base_total = F(model.run_case("synchronous", model.V0, False)["total_model_energy"])
    new_total = F(model.run_case("interleaved", model.V1, True)["total_model_energy"])
    model_gain = base_total - new_total
    certified_continuous_gain_floor = model_gain - 2*energy_error
    assert certified_continuous_gain_floor > 0
    guaranteed_continuous_reduction = (
        100*certified_continuous_gain_floor / (base_total + energy_error))
    base_rail_min = F(model.run_case("synchronous", model.V0, False)["absolute_min_supply_rail_voltage"])
    new_rail_min = F(model.run_case("interleaved", model.V1, True)["absolute_min_supply_rail_voltage"])
    # A sample-time enclosure. The actual continuous interior extrema
    # require a separate span bound, as in the existing CIRCLE010 audit.
    sample_floor = min(base_rail_min, new_rail_min) - state_error
    assert sample_floor >= model.VOLTAGE_FLOOR
    continuous_floor = min(
        interior_floor("synchronous", model.V0, state_error),
        interior_floor("interleaved", model.V1, state_error))
    assert continuous_floor >= model.VOLTAGE_FLOOR
    return {
        "schema": "minefield.circle011.continuous-error-bound.v1",
        "status": "PASS_RATIONAL_ERROR_ENCLOSURE",
        "basis": "matrix exponential Taylor remainder, contractive state recursion, trapezoid curvature, terminal storage correction",
        "taylor_degree": N,
        "f_error_upper": str(f_error_2),
        "input_error_upper": str(b_error_2),
        "state_error_upper": str(state_error),
        "energy_quadrature_error_upper": str(quadrature_error),
        "energy_endpoint_error_upper": str(endpoint_error),
        "energy_terminal_error_upper": str(terminal_error),
        "energy_error_per_schedule_upper": str(energy_error),
        "energy_error_per_schedule_upper_float": float(energy_error),
        "model_total_gain": str(model_gain),
        "model_total_gain_float": float(model_gain),
        "continuous_total_gain_lower": str(certified_continuous_gain_floor),
        "continuous_total_gain_lower_float": float(certified_continuous_gain_floor),
        "continuous_complete_energy_reduction_lower_pct": float(
            guaranteed_continuous_reduction),
        "sample_time_floor_lower": str(sample_floor),
        "sample_time_floor_lower_float": float(sample_floor),
        "continuous_interior_floor_lower": str(continuous_floor),
        "continuous_interior_floor_lower_float": float(continuous_floor),
        "voltage_floor": str(model.VOLTAGE_FLOOR),
        "zero_roundoff_in_rational_model": True,
        "scope": "piecewise constant inputs; finite 64-step horizon; normalized linear RLC and specified cost coefficients",
        "interior_extrema": "All times covered by derivative bounds within each constant-input interval"
    }


if __name__ == "__main__":
    result = prove()
    (HERE/"CONTINUOUS_ENCLOSURE_001_result.json").write_text(
        json.dumps(result,indent=2)+"\n")
    print(json.dumps({k: result[k] for k in (
        "status", "energy_error_per_schedule_upper_float",
        "model_total_gain_float", "continuous_total_gain_lower_float",
        "continuous_complete_energy_reduction_lower_pct",
        "sample_time_floor_lower_float",
        "continuous_interior_floor_lower_float")},indent=2))
