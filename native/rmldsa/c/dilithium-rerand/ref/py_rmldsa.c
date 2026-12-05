/*
 * Wrapper for key-rerandomizable ML-DSA-65 signatures.
 *
 * Unlike the rest of native/rmldsa/, this file is not part of the
 * upstream research artifact: it was added by the device-binding project
 * to expose the artifact's C API to Python via CFFI.
 */
#include "py_rmldsa.h"
#include "dilithium_rerand.h"
#include "packing.h"
#include "reduce.h"

int py_rmldsa_keygen(
  uint8_t pk_base[6144],
  uint8_t sk_base[1440]
)
{
  return rerand_keygen(pk_base, sk_base);
}

// copied from dilithium_rerand.c
static void unpack_t_raw(polyveck *t, const uint8_t *in) {
    for (unsigned int i = 0; i < K; i++) {
        for (unsigned int j = 0; j < N; j++) {
            unsigned int off = (i * N + j) * 4;
            t->vec[i].coeffs[j] = (int32_t)((uint32_t)in[off + 0]
                                           | ((uint32_t)in[off + 1] <<  8)
                                           | ((uint32_t)in[off + 2] << 16)
                                           | ((uint32_t)in[off + 3] << 24));
        }
    }
}

/*
 * RandVK(bvk=(rho_A, t), rho):
 *   A := ExpA(rho_A)
 *   (s1', s2') := ExpS(rho)
 *   t^r := t + A*s1' + s2'
 *   (t1^r, t0^r) := Power2Round(t^r, d)
 *   return (vk=(rho_A, t1^r), aux=t0^r)
 * Same as rerand_rand_vk, but also outputs the low-order bits t0^r, with
 * coefficients in (-2^{d-1}, 2^{d-1}].
 */
int py_rmldsa_rand_vk(
  uint8_t vk[1952],
  polyveck *t0,
  const uint8_t pk_base[6144],
  const uint8_t rho[64]
)
{
  polyveck t, t_r, t1, s2p;
  polyvecl s1p, mat[K];

  unpack_t_raw(&t, pk_base);

  // A := ExpA(rho_A)
  PQCLEAN_MLDSA65_CLEAN_polyvec_matrix_expand(mat, RERAND_RHO_A);

  // (s1', s2') := ExpS(rho)
  PQCLEAN_MLDSA65_CLEAN_polyvecl_uniform_eta(&s1p, rho, 0);
  PQCLEAN_MLDSA65_CLEAN_polyveck_uniform_eta(&s2p, rho, L);

  // t^r := t + A*s1' + s2'
  PQCLEAN_MLDSA65_CLEAN_polyvecl_ntt(&s1p);
  PQCLEAN_MLDSA65_CLEAN_polyvec_matrix_pointwise_montgomery(&t_r, mat, &s1p);
  PQCLEAN_MLDSA65_CLEAN_polyveck_reduce(&t_r);
  PQCLEAN_MLDSA65_CLEAN_polyveck_invntt_tomont(&t_r);
  PQCLEAN_MLDSA65_CLEAN_polyveck_add(&t_r, &t_r, &s2p);
  PQCLEAN_MLDSA65_CLEAN_polyveck_add(&t_r, &t_r, &t);
  PQCLEAN_MLDSA65_CLEAN_polyveck_reduce(&t_r);
  PQCLEAN_MLDSA65_CLEAN_polyveck_caddq(&t_r);

  // (t1^r, t0^r) := Power2Round(t^r, d)
  PQCLEAN_MLDSA65_CLEAN_polyveck_power2round(&t1, t0, &t_r);

  // vk = (rho_A, t1^r), packed as a standard ML-DSA-65 public key
  PQCLEAN_MLDSA65_CLEAN_pack_pk(vk, RERAND_RHO_A, &t1);
  return 0;
}

int py_rmldsa_rand_sk(
  rerand_signing_key *sk_out,
  const uint8_t sk_base[1440],
  const uint8_t rho[64]
)
{
  return rerand_rand_sk(sk_out, sk_base, rho);
}

int py_rmldsa_sign(
  uint8_t sig[3309],
  const uint8_t *msg, 
  size_t msglen,
  const void *sk
)
{
  size_t siglen;
  return rerand_sign(sig, &siglen, msg, msglen, sk);
}

int py_rmldsa_verify(
  const uint8_t *sig, 
  const uint8_t *msg, 
  size_t msglen,
  const uint8_t vk[1952]
)
{
  return rerand_verify(sig, 3309, msg, msglen, vk);
}

void py_rmldsa_matrix_expand(polyvecl mat[6]){
  unsigned i, j, k;

  PQCLEAN_MLDSA65_CLEAN_polyvec_matrix_expand(mat, RERAND_RHO_A);

  for(i=0;i<K;i++){
    for(j=0;j<L;j++){
      PQCLEAN_MLDSA65_CLEAN_poly_invntt_tomont(&mat[i].vec[j]);
      for(k=0;k<N;k++){
        mat[i].vec[j].coeffs[k] = 
              PQCLEAN_MLDSA65_CLEAN_montgomery_reduce(mat[i].vec[j].coeffs[k]);
      }
    }
  }
}

void py_rmldsa_secret_expand(polyvecl *s1, polyveck *s2, const uint8_t rho[64]){
  PQCLEAN_MLDSA65_CLEAN_polyvecl_uniform_eta(s1, rho, 0);
  PQCLEAN_MLDSA65_CLEAN_polyveck_uniform_eta(s2, rho, L);
}

void py_rmldsa_unpack_vk(uint8_t rho_A[32], polyveck *t1, const uint8_t vk[1952]){
  PQCLEAN_MLDSA65_CLEAN_unpack_pk(rho_A, t1, vk);
}

void py_rmldsa_rho_A(uint8_t rho_A[32]){
  for (unsigned i = 0; i < SEEDBYTES; i++)
    rho_A[i] = RERAND_RHO_A[i];
}
