# LNP proof system parameters for the precomputation proof pi_P: knowledge of
# w = [tD_dec, phi, s1|s2, tau, u1|u2] with l2-norm bounds (tau binary) and Aw + t = 0 mod p,
# the CRT encoding mod p = FALCON_MOD * RMLDSA_MOD of its two equations (see
# offline_statement_A in src/anon_cred.py). Independent of the number of attributes.
#
# wlinf is left at its default max(wl2), a bound on linf of the extracted witness.

from math import sqrt
from anon_cred_config import (FALCON_DEG, FALCON_MOD, FALCON_RANK, FALCON_U_NORMSQ, PHI_L2_BOUND,
                              RMLDSA_DEG, RMLDSA_MOD, RMLDSA_K, RMLDSA_L, RMLDSA_SPLIT, TD_DIM,
                              TD_NORMSQ, NORMSQ_S1S2, OFFLINE_MOD)

assert RMLDSA_DEG == RMLDSA_SPLIT * FALCON_DEG
assert OFFLINE_MOD == FALCON_MOD * RMLDSA_MOD

vname = "offline_param"

deg = FALCON_DEG          # ring Rp degree d
mod = OFFLINE_MOD         # ring Rp modulus p

# (number of polynomials, l2-norm bound, binary) per block of w
_blocks = [
    (TD_DIM,                                sqrt(TD_NORMSQ),        0),   # tD_dec
    (2 * FALCON_RANK,                       PHI_L2_BOUND,           0),   # phi
    ((RMLDSA_L + RMLDSA_K) * RMLDSA_SPLIT,  sqrt(NORMSQ_S1S2),      0),   # s1|s2
    (FALCON_RANK,                           0,                      1),   # tau
    (2 * FALCON_RANK,                       sqrt(FALCON_U_NORMSQ),  0),   # u1|u2
]
ncols = sum(n for n, _, _ in _blocks)

dim = (FALCON_RANK + RMLDSA_K * RMLDSA_SPLIT, ncols)   # dimensions of A in Rp^(m,n)

wpart = []
_start = 0
for _n, _, _ in _blocks:
    wpart.append(list(range(_start, _start + _n)))
    _start += _n
wl2  = [b for _, b, _ in _blocks]
wbin = [b for _, _, b in _blocks]
