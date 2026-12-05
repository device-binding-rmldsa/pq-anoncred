"""
Hardness estimate for the MLWE assumption underlying hiding of com_P = AM*m + APHI*phi
in anon_cred.py (device-binding BLNS anonymous credentials).

APHI is a FALCON_RANK x 32 = 16 x 32 matrix over R_q, R_q = Z_q[X]/(X^64+1), q = 12289
(FALCON_RANK = 16 for Falcon-1024, i.e. 1024/64).
phi is sampled with coefficients uniform in [-2, 2], so APHI*phi is a "knapsack"-style pseudorandom value.

Since APHI has more columns (32) than rows (16), split APHI = [A1 | A2] with A1 a 16x16
invertible block (whp over R_q) and A2 the remaining 16x16 block, and phi = (phi1, phi2)
accordingly. Then

    APHI*phi = A1*phi1 + A2*phi2 = A1*(phi1 + A1^{-1}*A2*phi2).

Distinguishing APHI*phi from uniform is equivalent (up to the negligible probability
that A1 is singular) to distinguishing (A1^{-1}*A2, phi1 + A1^{-1}*A2*phi2) from
(A1^{-1}*A2, uniform) -- i.e. a standard, balanced MLWE_{n=64,k=16,l=16,q=12289}
decision instance where both "secret" (phi2) and "error" (phi1) are uniform in [-2, 2].
"""

import os
import sys
sys.path.insert(0, os.environ.get(
    "LATTICE_ESTIMATOR_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lattice-estimator"),
))

from estimator import *

n_ring = 64
q = 12289
module_rank = 16         # k = l = 16 after the square-split reduction (FALCON_RANK for Falcon-1024)
eta = 2                  # phi has coefficients in [-eta, eta]

n_lwe = n_ring * module_rank   # secret dimension
m_lwe = n_ring * module_rank   # number of samples

Xs = ND.Uniform(-eta, eta)
Xe = ND.Uniform(-eta, eta)

params = LWE.Parameters(n=n_lwe, q=q, Xs=Xs, Xe=Xe, m=m_lwe, tag="anon_cred-com_P-hiding")

print(params)
print()
results = LWE.estimate(params)
