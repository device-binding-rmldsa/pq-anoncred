/*
 * Wrapper for key-rerandomizable ML-DSA-65 signatures.
 * See dilithium_rerand.h and dilithium_rerand.c for the definition and
 * implementation of the functions exposed by this wrapper.
 *
 * Unlike the rest of native/rmldsa/, this file is not part of the
 * upstream research artifact: it was added by the device-binding project
 * to expose the artifact's C API to Python via CFFI.
*/
#ifndef PY_RMLDSA
#define PY_RMLDSA

#include <stddef.h>
#include <stdint.h>
#include "dilithium_rerand.h"

// generates base values pk and sk
int py_rmldsa_keygen(uint8_t pk_base[6144], uint8_t sk_base[1440]);

// rerandomizes pk_base with randomness rho into the verification key
// vk = (rho_A, t1') and the auxiliary information t0' (the low-order bits of t')
int py_rmldsa_rand_vk(uint8_t vk[1952],
                      polyveck *t0,
                      const uint8_t pk_base[6144],
                      const uint8_t rho[64]);

// rerandomizes sk_base into sk_out with randomness rho
int py_rmldsa_rand_sk(rerand_signing_key *sk_out,
                      const uint8_t sk_base[1440],
                      const uint8_t rho[64]);

// signature algorithm for key-rerandomizable signatures
int py_rmldsa_sign(uint8_t sig[3309],
                   const uint8_t *msg, size_t msglen,
                   const void *sk);

// standard verification algorithm
int py_rmldsa_verify(const uint8_t *sig,
                     const uint8_t *msg, size_t msglen,
                     const uint8_t vk[1952]);

// expands seed into the global public matrix (in coefficient form)
void py_rmldsa_matrix_expand(polyvecl mat[6]);

// expands seed into secrets s1, s2 following MLDSA-65 distribution
void py_rmldsa_secret_expand(polyvecl *s1, polyveck *s2, const uint8_t rho[64]);

// unpacks a verification key vk into its seed rho_A and high-order bits t1
void py_rmldsa_unpack_vk(uint8_t rho_A[32], polyveck *t1, const uint8_t vk[1952]);

// copies the global matrix seed rho_A
void py_rmldsa_rho_A(uint8_t rho_A[32]);

#endif