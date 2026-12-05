# python3 rmldsa_cffi_build.py
#
# Builds the _rmldsa_cffi extension exposing the key-rerandomizable
# ML-DSA (rmldsa) native code under native/.

import os
import cffi

HERE = os.path.dirname(os.path.abspath(__file__))
NATIVE_DIR = os.path.join(HERE, "..", "native")

cdefs = """
typedef struct
{
  int32_t coeffs[256];
} poly;

typedef struct
{
  poly vec[5];
} polyvecl;

typedef struct
{
  poly vec[6];
} polyveck;

typedef struct
{
  ...;
} rerand_signing_key;

int py_rmldsa_keygen(uint8_t pk_base[6144], uint8_t sk_base[1440]);
int py_rmldsa_rand_vk(uint8_t vk[1952], polyveck *t0, const uint8_t pk_base[6144], const uint8_t rho[64]);
int py_rmldsa_rand_sk(rerand_signing_key *sk_out, const uint8_t sk_base[1440], const uint8_t rho[64]);
int py_rmldsa_sign(uint8_t sig[3309], const uint8_t *msg, size_t msglen, const void *sk);
int py_rmldsa_verify(const uint8_t *sig, const uint8_t *msg, size_t msglen, const uint8_t vk[1952]);
void py_rmldsa_matrix_expand(polyvecl mat[6]);
void py_rmldsa_secret_expand(polyvecl *s1, polyveck *s2, const uint8_t rho[64]);
void py_rmldsa_unpack_vk(uint8_t rho_A[32], polyveck *t1, const uint8_t vk[1952]);
void py_rmldsa_rho_A(uint8_t rho_A[32]);
"""

source = """
#include "rmldsa_py.h"
"""

ffibuilder = cffi.FFI()
ffibuilder.cdef(cdefs)
ffibuilder.set_source(
    "_rmldsa_cffi",
    source,
    libraries=["rmldsa"],
    include_dirs=[NATIVE_DIR],
    library_dirs=[NATIVE_DIR],
    runtime_library_dirs=[NATIVE_DIR],
)

if __name__ == "__main__":
    ffibuilder.compile(verbose=True)
