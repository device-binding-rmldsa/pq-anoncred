# API for key-rerandomizable ML-DSA-65 (rML-DSA), following the paper's notation:
#   KeyGen() -> (bsk, bvk),  bvk = (rho_A, t_D) with t_D uncompressed
#   RandSK(bsk, rho) -> sk
#   RandVK(bvk, rho) -> (vk, aux),  vk = (rho_A, t'_1),  aux = t'_0
#   Sign(sk, M) -> sig,  Vfy(vk, M, sig) -> bool (unmodified ML-DSA verification)
# See the main for an example using the functions.
from lazer import polyring_t, polyvec_t
from _rmldsa_cffi import ffi, lib

RMLDSA_MOD = 8380417
RMLDSA_MOD_LOG = 23
RMLDSA_D = 13                       # rounding parameter d of Power2Round
RMLDSA_DEG = 256
RMLDSA_K = 6                        # rows of A, i.e. dimension of t
RMLDSA_L = 5                        # columns of A
RMLDSA_T_BYTES = RMLDSA_K * RMLDSA_DEG * 4   # raw int32 encoding of t_D
RMLDSA_T_PACKED_BYTES = RMLDSA_K * RMLDSA_DEG * RMLDSA_MOD_LOG // 8  # 23-bit packing of t_D (for size reports)
RMLDSA_VK_BYTES = 1952              # standard ML-DSA-65 public key (rho_A, t'_1)
RMLDSA_T0_BYTES = RMLDSA_K * 416    # standard ML-DSA packing of t'_0 (for size reports)
RMLDSA_SIG_BYTES = 3309
RMLDSA_RING = polyring_t(RMLDSA_DEG, RMLDSA_MOD)

def _rho_A():
  buf = ffi.new("uint8_t [32]")
  lib.py_rmldsa_rho_A(buf)
  return bytes(buf)

# the global matrix seed rho_A, shared by all users
RMLDSA_RHO_A = _rho_A()

def _polyveck_to_polyvec(p):
  return polyvec_t(RMLDSA_RING, RMLDSA_K,
                   [p.vec[i].coeffs[j] for i in range(RMLDSA_K) for j in range(RMLDSA_DEG)])

# KeyGen: return (bsk, bvk), with bvk = (rho_A, t_D) and t_D the raw int32 encoding of the
# uncompressed t (coefficients in [0, q))
def rmldsa_keygen():
  t_D = ffi.new("uint8_t []", RMLDSA_T_BYTES)
  bsk = ffi.new("uint8_t []", 1440)
  lib.py_rmldsa_keygen(t_D, bsk)
  return bsk, (RMLDSA_RHO_A, bytes(t_D))

# decode the raw int32 encoding of t (as in bvk) into a polyvec_t
def rmldsa_t_to_polyvec(t_bytes: bytes):
  t32 = ffi.cast("int32_t *", ffi.from_buffer(t_bytes))
  t = polyvec_t(RMLDSA_RING, RMLDSA_K, [t32[i] for i in range(RMLDSA_K*RMLDSA_DEG)])
  t.redc()
  return t

# RandVK: rerandomize bvk = (rho_A, t_D) with randomness rho (64 bytes) into
# (vk, aux), where vk = (rho_A, t'_1) is a packed ML-DSA public key (bytes) and
# aux = t'_0 is a polyvec_t with coefficients in (-2^(d-1), 2^(d-1)]
def rmldsa_rand_vk(bvk, rho: bytes):
  rho_A, t_D = bvk
  assert rho_A == RMLDSA_RHO_A and len(t_D) == RMLDSA_T_BYTES
  vk = ffi.new("uint8_t []", RMLDSA_VK_BYTES)
  t0 = ffi.new("polyveck *")
  lib.py_rmldsa_rand_vk(vk, t0, ffi.from_buffer(t_D), ffi.new("uint8_t []", rho))
  return bytes(vk), _polyveck_to_polyvec(t0[0])

# unpack vk into its seed rho_A (bytes) and its high-order bits t'_1 (polyvec_t)
def rmldsa_unpack_vk(vk: bytes):
  assert len(vk) == RMLDSA_VK_BYTES
  rho_A = ffi.new("uint8_t [32]")
  t1 = ffi.new("polyveck *")
  lib.py_rmldsa_unpack_vk(rho_A, t1, ffi.from_buffer(vk))
  return bytes(rho_A), _polyveck_to_polyvec(t1[0])

# RandSK: rerandomize bsk into sk using randomness rho (64 bytes)
def rmldsa_rand_sk(bsk, rho: bytes):
  sk = ffi.new("rerand_signing_key*")
  rho_ffi = ffi.new("uint8_t []", rho)
  lib.py_rmldsa_rand_sk(sk, bsk, rho_ffi)
  return sk

# Sign: sign a message msg using the signing key sk
def rmldsa_sign(msg: bytes, sk):
  sig = ffi.new("uint8_t []", RMLDSA_SIG_BYTES)
  msg_ptr = ffi.new("uint8_t []", msg)
  lib.py_rmldsa_sign(sig, msg_ptr, len(msg), sk)
  return bytes(sig)

# Vfy: signature verification of sig for message msg under verification key vk
def rmldsa_verify(sig, msg: bytes, vk: bytes):
  if len(vk) != RMLDSA_VK_BYTES:
    return False
  if not isinstance(sig, bytes) or len(sig) != RMLDSA_SIG_BYTES:
    return False
  msg_ptr = ffi.new("uint8_t []", msg)
  vfy = lib.py_rmldsa_verify(sig, msg_ptr, len(msg), ffi.from_buffer(vk))
  return vfy == 0

# get public matrix A = ExpA(rho_A) of dimension 6x5 as a list of 6 polyvec_t of length 5
def rmldsa_get_matrix():
  mat_ptr = ffi.new("polyvecl []", RMLDSA_K)
  lib.py_rmldsa_matrix_expand(mat_ptr)

  mat = [polyvec_t(RMLDSA_RING, RMLDSA_L,
            [mat_ptr[i].vec[j].coeffs[k] for j in range(RMLDSA_L) for k in range(RMLDSA_DEG)])
        for i in range(RMLDSA_K)]
  return mat

# ExpS: expand rho (64 bytes) into the polyvec_t s'_1 and s'_2 with coefficients in [-4, 4]
def rmldsa_secret_expand(rho: bytes):
  s1_ptr = ffi.new("polyvecl *")
  s2_ptr = ffi.new("polyveck *")
  rho_ffi = ffi.new("uint8_t []", rho)
  lib.py_rmldsa_secret_expand(s1_ptr, s2_ptr, rho_ffi)

  s1_coeffs = [s1_ptr[0].vec[i].coeffs[j] for i in range(RMLDSA_L) for j in range(RMLDSA_DEG)]
  s2_coeffs = [s2_ptr[0].vec[i].coeffs[j] for i in range(RMLDSA_K) for j in range(RMLDSA_DEG)]

  s1 = polyvec_t(RMLDSA_RING, RMLDSA_L, s1_coeffs)
  s2 = polyvec_t(RMLDSA_RING, RMLDSA_K, s2_coeffs)
  return s1, s2

if __name__ == "__main__":

  bsk, bvk = rmldsa_keygen()

  rho = bytes(range(64))

  vk, aux = rmldsa_rand_vk(bvk, rho)
  sk = rmldsa_rand_sk(bsk, rho)

  msg = bytes(range(10))
  sig = rmldsa_sign(msg, sk)

  assert rmldsa_verify(sig, msg, vk)

  # aux = t'_0 lies in (-2^(d-1), 2^(d-1)]
  half = 1 << (RMLDSA_D - 1)
  assert all(-half < x <= half for i in range(RMLDSA_K) for x in aux.get_elem(i).to_list(in64bits=True))

  # 2^d * t'_1 + t'_0 == t_D + A*s'_1 + s'_2 (mod q)
  rho_A, t1 = rmldsa_unpack_vk(vk)
  assert rho_A == RMLDSA_RHO_A
  A = rmldsa_get_matrix()
  s1, s2 = rmldsa_secret_expand(rho)
  As1 = polyvec_t(RMLDSA_RING, RMLDSA_K, [A[i] * s1 for i in range(RMLDSA_K)])
  lhs = t1 * (1 << RMLDSA_D) + aux
  rhs = rmldsa_t_to_polyvec(bvk[1]) + As1 + s2
  coeffs = lambda v: [x % RMLDSA_MOD for i in range(RMLDSA_K) for x in v.get_elem(i).to_list(in64bits=True)]
  assert coeffs(lhs) == coeffs(rhs)
  print("rmldsa self-test OK")
