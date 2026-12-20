#!/usr/bin/env python3
"""Record the runnable private Minefield experiment and its evidence bytes."""

import hashlib
import json
from pathlib import Path
import platform

HERE=Path(__file__).resolve().parent
names=[
    "buffer_closure_model.py",
    "plot_buffer_traces.py",
    "build_manifest.py",
    "PUBLISH_TO_SHC_MAC.py",
    "buffer_closure_theorem.md",
    "readme.md",
    "BUFFER_CLOSURE_result.json",
    "source_power_traces.json",
    "buffer_trace.svg",
]
proof=json.loads((HERE/"BUFFER_CLOSURE_result.json").read_text())
assert proof["status"]=="PASS_EXACT_COMPOSITION_AND_SOURCE_CLOSURE"
files={name:{"size":(HERE/name).stat().st_size,
             "sha256":hashlib.sha256((HERE/name).read_bytes()).hexdigest()}
       for name in names}
manifest={
    "schema":"minefield.circle011.buffer-closure-001.manifest.v1",
    "experiment":"BUFFER-CLOSURE-001",
    "date":"2026-11-09",
    "compute_environment":"ChatGPT internal Linux workspace",
    "python":platform.python_version(),
    "dependencies":"Python 3 standard library; Inkscape used only for local SVG preview",
    "source_predecessor":"COMPOSITION-ENERGY-001",
    "work_items":64,
    "work_commitment":proof["sha_digest_set_sha256"],
    "assertions":"PASS for exact RLC source balance, quadratic composition, buffer return, independent chronology, local replacement, optimal pair ordering and voltage bound",
    "evidence":files,
    "main_source_path":"research/circle011/buffer_closure_001/",
    "next":"CIRCLE011-CLOCK-BOUNDARY-002-PHYSICAL-PHASE-AND-CORE-LEDGER-CLOSURE",
}
(HERE/"EXPERIMENT_manifest.json").write_text(json.dumps(manifest,indent=2)+"\n")
print(json.dumps({"experiment":manifest["experiment"],"files":len(files),
                  "result":proof["status"]},indent=2))
