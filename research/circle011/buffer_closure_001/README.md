# BUFFER-CLOSURE-001

Exact state-conditioned energy, reversible-buffer capacity, and peak-power
analysis. The model preserves 64 distinct SHA256d work identities and uses the
accepted CIRCLE011 rational RLC transition.

Run from this directory:

`python3 BUFFER_CLOSURE_MODEL.py`

`python3 PLOT_BUFFER_TRACES.py`

Files: `BUFFER_CLOSURE_THEOREM.md` (equations and results),
`BUFFER_CLOSURE_RESULT.json` (machine-readable evidence),
`SOURCE_POWER_TRACES.json` (exact per-tick rational work),
`BUFFER_TRACE.svg` (vector plot), and the two executable Python files.

Authenticated publication uses `PUBLISH_TO_SHC_MAC.py` through the existing
`mini-envstack` loader on the enrolled Mac.

Source and model evidence belong to the private SHC Minefield repository.
The next experiment measures circuit current waveforms, rail impedance,
recovery efficiency, and physical capacitor requirements, together with
the existing four-node persistent consensus ledger.
