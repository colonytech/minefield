#!/usr/bin/env python3
"""Render the exact experiment's cumulative-demand and power traces as SVG."""

from fractions import Fraction as F
from pathlib import Path
import json
from xml.sax.saxutils import escape


ROOT = Path(__file__).resolve().parent
traces = json.loads((ROOT/"SOURCE_POWER_TRACES.json").read_text())["arms"]
names = [k for k in traces if k.startswith("synchronous_V1") or
         k.startswith("grouped_V17/20") or
         k.startswith("paired_V17/20") or
         k.startswith("paired_V201/250")]
assert len(names) == 4
colors = {names[0]:"#222222", names[1]:"#656565",
          names[2]:"#0b6b74", names[3]:"#c65d2a"}
labels = {names[0]:"synchronous V=1", names[1]:"grouped V=.85",
          names[2]:"paired V=.85", names[3]:"paired V=.804"}
means = {k:sum((F(v) for v in traces[k]),F(0))/64 for k in names}
cumulative = {}
for k in names:
    s = F(0)
    values = [s]
    for v in traces[k]:
        s += F(v)-means[k]
        values.append(s)
    assert s == 0
    cumulative[k] = values

W,H=1260,850
left,right=105,1210
top0,bot0=100,422
top1,bot1=518,762
all_c=[float(v) for seq in cumulative.values() for v in seq]
lo,hi=min(all_c),max(all_c)
pmax=max(float(F(v)/F(1,4)) for k in names for v in traces[k])

def sx(i):
    return left+(right-left)*i/64

def sy0(y):
    return bot0-(float(y)-lo)/(hi-lo)*(bot0-top0)

def sy1(y):
    return bot1-float(y)/pmax*(bot1-top1)

out=[f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
     '<rect width="100%" height="100%" fill="#f8f7f3"/>',
     '<g font-family="Helvetica,Arial,sans-serif" fill="#202020">',
     '<text x="105" y="46" font-size="19" letter-spacing="3">MINEFIELD / CIRCLE011 / BUFFER CLOSURE</text>',
     '<text x="105" y="73" font-size="12" letter-spacing="1.7">64 EXACT WORK IDENTITIES  ·  16 LANES  ·  4 EPOCHS</text>',
     '<text x="105" y="91" font-size="12">Cumulative signed demand · normalized energy</text>',
     '<text x="105" y="502" font-size="12">Source work per tick ÷ Δt · normalized step-average power</text>']
for a,b in [(top0,bot0),(top1,bot1)]:
    out.append(f'<rect x="{left}" y="{a}" width="{right-left}" height="{b-a}" fill="none" stroke="#b7b7b2" stroke-width="1"/>')
    for i in range(0,65,16):
        x=sx(i)
        out.append(f'<path d="M{x:.3f} {a} V{b}" stroke="#d5d4ce" stroke-width=".8"/>')
        if a==top1:
            out.append(f'<text x="{x:.3f}" y="{b+19}" font-size="11" text-anchor="middle">{i}</text>')
for y in [lo,0,hi]:
    if lo<=y<=hi:
        out.append(f'<path d="M{left} {sy0(y):.3f} H{right}" stroke="#d6d4cc" stroke-width=".8"/>')
        out.append(f'<text x="{left-9}" y="{sy0(y)+3:.3f}" text-anchor="end" font-size="10">{y:.1f}</text>')
for y in [0,pmax/2,pmax]:
    out.append(f'<path d="M{left} {sy1(y):.3f} H{right}" stroke="#d6d4cc" stroke-width=".8"/>')
    out.append(f'<text x="{left-9}" y="{sy1(y)+3:.3f}" text-anchor="end" font-size="10">{y:.0f}</text>')
for k in names:
    p=cumulative[k]
    path=" ".join(("M" if i==0 else "L")+f"{sx(i):.3f},{sy0(z):.3f}" for i,z in enumerate(p))
    out.append(f'<path d="{path}" fill="none" stroke="{colors[k]}" stroke-width="2"/>')
    vals=[float(F(q)/F(1,4)) for q in traces[k]]
    step=[f"M{sx(0):.3f},{sy1(vals[0]):.3f}"]
    for i,y in enumerate(vals):
        step.append(f"H{sx(i+1):.3f}")
        if i+1<len(vals):step.append(f"V{sy1(vals[i+1]):.3f}")
    out.append(f'<path d="{" ".join(step)}" fill="none" stroke="{colors[k]}" stroke-width="1.5"/>')
out.append('<text x="1210" y="801" font-size="11" text-anchor="end">Clock tick / 0.25 normalized time</text>')
for i,k in enumerate(names):
    x=105+i*280
    out.append(f'<line x1="{x}" x2="{x+33}" y1="824" y2="824" stroke="{colors[k]}" stroke-width="3"/>')
    out.append(f'<text x="{x+43}" y="828" font-size="12">{escape(labels[k])}</text>')
out += ['</g>','</svg>']
(ROOT/"BUFFER_TRACE.svg").write_text("\n".join(out)+"\n")
print("BUFFER_TRACE.svg",W,H,"lines",len(out))
