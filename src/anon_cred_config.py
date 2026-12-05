"""
    Single source of truth for parameters shared between anon_cred.py
    and the LNP proof parameter specs of the online proof
    (codegen/anon_cred_online_params.py) and of the precomputation proof
    (codegen/anon_cred_offline_params.py).

    NUM_ATTR is read from the ANON_CRED_NUM_ATTR environment variable (default 8), both by the
    codegen, which generates the online-proof params for one number of attributes, and at
    runtime, which picks the matching params (see `make NUM_ATTR_SET=...`).
"""
import os
import re

FALCON_DEG = 64
FALCON_MOD = 12289
FALCON_RANK = 1024 // FALCON_DEG  # module rank of Falcon-1024 <-> FALCON_RING^FALCON_RANK iso
FALCON_SIGMA = 168  # stddev of the Falcon-1024 preimage coefficients (u1,u2)
FALCON_U_NORMSQ = 70265242  # Falcon-1024's squared l2-norm bound on (u1,u2)
TAU_BYTES = FALCON_RANK * FALCON_DEG // 8  # tau is a binary FALCON_RANK-dim vector

# number of independently-revealable attributes, each FALCON_DEG bits (8 bytes)
_num_attr = os.environ.get("ANON_CRED_NUM_ATTR", "8")
if not re.fullmatch(r"[0-9]+", _num_attr) or int(_num_attr) < 1:
    raise ValueError(f"ANON_CRED_NUM_ATTR must be a positive integer, got {_num_attr!r}")
NUM_ATTR = int(_num_attr)


class MissingOnlineParams(ImportError):
    """ Raised by anon_cred when imported with a NUM_ATTR whose online-proof params have not
        been generated. """
    pass


# the blinding randomness phi of com_P: 2048 coefficients uniform in [-2, 2], resampled if the
# l2-norm exceeds the bound (probability at most 2^-237)
PHI_COEFF_BOUND = 2
PHI_L2_BOUND = 74

# key-rerandomizable ML-DSA-65
RMLDSA_MOD = 8380417
RMLDSA_DEG = 256
RMLDSA_K = 6                        # rows of A, i.e. dimension of t
RMLDSA_L = 5                        # columns of A
RMLDSA_SPLIT = RMLDSA_DEG // FALCON_DEG   # deg-FALCON_DEG polynomials per ML-DSA polynomial

# balanced decomposition of t_D: 5 digits of base 32, in [-16, 16) and the top one in [-4, 4].
# The bounds are set for this configuration only (checked in anon_cred.py).
TD_LOG_BASE = 5
TD_PARTS = 5
TD_BASE = 1 << TD_LOG_BASE
TD_DIM = RMLDSA_K * RMLDSA_SPLIT * TD_PARTS
TD_TOP_BOUND = 4
TD_NORMSQ = 1597440                 # worst case: 6*256*(4*16^2 + 4^2)

# squared l2-norm bound on (s'_1, s'_2) with coefficients in [-4, 4]: worst case
NORMSQ_S1S2 = 4**2 * RMLDSA_DEG * (RMLDSA_L + RMLDSA_K)

# modulus of the precomputation proof's relation (CRT of its two equations)
OFFLINE_MOD = FALCON_MOD * RMLDSA_MOD
