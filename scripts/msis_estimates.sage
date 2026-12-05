"""
MSIS estimates (l2 norm), q = 12289, n = 1024 rows (module rank 16, ring degree 64).

A: binding of c_P = A_m m + A_phi phi, matrix [A_m | A_phi].
B: Falcon-1024 forgery, matrix [I | B] (reference).
C: credential assumption, matrix [I | B | C] with C = [A_m | A_D | A_phi].
"""

import os
import sys
sys.path.insert(0, os.environ.get(
    "LATTICE_ESTIMATOR_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lattice-estimator"),
))

from estimator import *
from estimator.sis_lattice import SISLattice

N_RING = 64
q = 12289
n = 1024
BETA_FALCON_SQ = 70265242
PHI_BOUND = 74
LS = [8, 32]


def run(m, bound, tag):
    params = SIS.Parameters(n=n, q=q, m=m, length_bound=bound, norm=2, tag=tag)
    print(params)
    print(f"  optimal subdimension (uncapped): {floor(SISLattice._opt_sis_d(params))}, available m: {m}")
    res = SIS.estimate(params)
    best = None
    for name, cost in res.items():
        r = cost["rop"]
        print(f"  {name}: log2(rop) = {float(log(r, 2)) if r < oo else 'oo (no attack)'}, d = {cost.get('d')}")
        if r < oo and (best is None or r < best[1]["rop"]):
            best = (name, cost)
    if best is None:
        print("  cheapest: none (estimator finds no attack)")
        return None
    print(f"  cheapest: {best[0]}, log2(rop) = {float(log(best[1]['rop'], 2)):.2f}")
    print()
    return float(log(best[1]["rop"], 2))


print("== A: binding of c_P ==")
for l in LS:
    run(N_RING * (l + 32), sqrt(N_RING * l) + 2 * PHI_BOUND, f"A_binding_l{l}")

print("== B: Falcon-1024 forgery ==")
b = run(2048, sqrt(BETA_FALCON_SQ), "B_falcon1024")

print("== C: credential assumption ==")
for l in LS:
    B_m2 = N_RING * l + 1597440 + 4 * PHI_BOUND**2
    c = run(N_RING * (32 + l + 120 + 32), sqrt(BETA_FALCON_SQ + B_m2), f"C_cred_l{l}")
    if b is not None and c is not None:
        print(f"  log2 cost C - B (l={l}): {c - b:+.2f}\n")
