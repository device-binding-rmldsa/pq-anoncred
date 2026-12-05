# Create a header file with LNP proof system parameters for the online proof, i.e. for
# proving knowledge of a witness w in Rp^n (Rp = Zp[X]/(X^d + 1))
# such that
#
#   1. w satisfies a linear relation over Rp: Aw + t = 0
#   2. each element in a partition of w either ..
#      2.1 has binary coefficients only
#      2.2 satisfies an l2-norm bound
#
# Here Aw + t = 0 is APHI*phi + AM*m_priv + AM_pub*m_pub - com_P = 0, i.e. the precomputed com_P
# (which absorbs the whole Falcon credential equation: u1,u2,tau,tD_dec) opens to the attribute
# vector m, with the disclosed attributes m_pub moved into t.

from anon_cred_config import FALCON_DEG, FALCON_MOD, FALCON_RANK, NUM_ATTR, PHI_L2_BOUND

vname = f"online_param_{NUM_ATTR}"   # variable name, one per number of attributes

deg   = FALCON_DEG               # ring Rp degree d
mod   = FALCON_MOD             # ring Rp modulus p
dim   = (FALCON_RANK, 2*FALCON_RANK + NUM_ATTR)             # dimensions of A in Rp^(m,n)

wpart = [ list(range(0, 2*FALCON_RANK)), list(range(2*FALCON_RANK, 2*FALCON_RANK + NUM_ATTR)) ]  # partition of w    : [phi], [msg]
wl2   = [ PHI_L2_BOUND,   0 ]  # l2-norm bounds    : l2(phi) <= PHI_L2_BOUND
wbin  = [     0,     1 ]  # binary coeffs     : msg is binary
#wrej  = [     0,     1 ]  # rejection sampling: on m only

# Optional: some linf-norm bound on w.
# Tighter bounds result in smaller proofs.
# If not specified, the default is the naive bound max(1,floor(max(wl2))).
wlinf = 19 # optional linf: some linf-norm bound on w.
