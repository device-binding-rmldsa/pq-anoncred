/*
 * Copyright 2026 Signal Messenger, LLC.
 *
 * Rerandomizable ML-DSA-65 signatures — implementation.
 * See dilithium_rerand.h for API documentation.
 */
#include "dilithium_rerand.h"
#include "fips202.h"
#include "packing.h"
#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "randombytes.h"
#include "sign.h"
#include "symmetric.h"
#include <string.h>

/* ------------------------------------------------------------------ */
/* System-wide matrix seed                                            */
/*                                                                    */
/* python3 -c "import hashlib; print(hashlib.sha3_256(                */
/*   b'PQ-Private-Groups-RerandSig-ML-DSA-65-v1').hexdigest())"       */
/* ------------------------------------------------------------------ */
const uint8_t RERAND_RHO_A[SEEDBYTES] = {
    0xa1, 0x97, 0x9c, 0x9d, 0xc1, 0x6f, 0xba, 0x05,
    0x03, 0xe9, 0x68, 0x9e, 0x80, 0x50, 0x1c, 0x41,
    0xf9, 0xae, 0xd7, 0x0f, 0xf1, 0xa3, 0x47, 0x02,
    0x5c, 0x4b, 0x75, 0x24, 0xb5, 0x19, 0x6a, 0x04,
};

/* ------------------------------------------------------------------ */
/* Helper: store polyveck t as raw int32 little-endian bytes           */
/* ------------------------------------------------------------------ */
static void pack_t_raw(uint8_t *out, const polyveck *t) {
    for (unsigned int i = 0; i < K; i++) {
        for (unsigned int j = 0; j < N; j++) {
            int32_t c = t->vec[i].coeffs[j];
            unsigned int off = (i * N + j) * 4;
            out[off + 0] = (uint8_t)(c >>  0);
            out[off + 1] = (uint8_t)(c >>  8);
            out[off + 2] = (uint8_t)(c >> 16);
            out[off + 3] = (uint8_t)(c >> 24);
        }
    }
}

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

static void pack_secret_base(uint8_t *out,
                             const uint8_t key[SEEDBYTES],
                             const polyvecl *s1,
                             const polyveck *s2) {
    unsigned int i;

    memcpy(out, key, SEEDBYTES);
    out += SEEDBYTES;

    for (i = 0; i < L; ++i) {
        PQCLEAN_MLDSA65_CLEAN_polyeta_pack(out + i * POLYETA_PACKEDBYTES, &s1->vec[i]);
    }
    out += L * POLYETA_PACKEDBYTES;

    for (i = 0; i < K; ++i) {
        PQCLEAN_MLDSA65_CLEAN_polyeta_pack(out + i * POLYETA_PACKEDBYTES, &s2->vec[i]);
    }
}

static void unpack_secret_base(uint8_t key[SEEDBYTES],
                               polyvecl *s1,
                               polyveck *s2,
                               const uint8_t *in) {
    unsigned int i;

    memcpy(key, in, SEEDBYTES);
    in += SEEDBYTES;

    for (i = 0; i < L; ++i) {
        PQCLEAN_MLDSA65_CLEAN_polyeta_unpack(&s1->vec[i], in + i * POLYETA_PACKEDBYTES);
    }
    in += L * POLYETA_PACKEDBYTES;

    for (i = 0; i < K; ++i) {
        PQCLEAN_MLDSA65_CLEAN_polyeta_unpack(&s2->vec[i], in + i * POLYETA_PACKEDBYTES);
    }
}

/* ------------------------------------------------------------------ */
/* rerand_keygen                                                      */
/* ------------------------------------------------------------------ */
int rerand_keygen(uint8_t pk_base[RERAND_PUBLIC_BASE_BYTES],
                  uint8_t sk_base[RERAND_SECRET_BASE_BYTES]) {
    const uint8_t *rho_A = RERAND_RHO_A;
    uint8_t seedbuf[2 * SEEDBYTES + CRHBYTES];
    const uint8_t *rhoprime, *key;
    polyvecl mat[K];
    polyvecl s1, s1hat;
    polyveck s2;
    polyveck t_full;  /* uncompressed t = A*s1 + s2 */

    /* Sample random seed, derive rhoprime and key */
    randombytes(seedbuf, SEEDBYTES);
    seedbuf[SEEDBYTES + 0] = K;
    seedbuf[SEEDBYTES + 1] = L;
    shake256(seedbuf, 2 * SEEDBYTES + CRHBYTES, seedbuf, SEEDBYTES + 2);
    /* rho slot in seedbuf is NOT used — we use rho_A instead */
    rhoprime = seedbuf + SEEDBYTES;
    key = rhoprime + CRHBYTES;

    /* Expand shared matrix A from system-wide seed */
    PQCLEAN_MLDSA65_CLEAN_polyvec_matrix_expand(mat, rho_A);

    /* Sample short vectors s1 and s2 */
    PQCLEAN_MLDSA65_CLEAN_polyvecl_uniform_eta(&s1, rhoprime, 0);
    PQCLEAN_MLDSA65_CLEAN_polyveck_uniform_eta(&s2, rhoprime, L);

    /* t = A*s1 + s2 */
    s1hat = s1;
    PQCLEAN_MLDSA65_CLEAN_polyvecl_ntt(&s1hat);
    PQCLEAN_MLDSA65_CLEAN_polyvec_matrix_pointwise_montgomery(&t_full, mat, &s1hat);
    PQCLEAN_MLDSA65_CLEAN_polyveck_reduce(&t_full);
    PQCLEAN_MLDSA65_CLEAN_polyveck_invntt_tomont(&t_full);
    PQCLEAN_MLDSA65_CLEAN_polyveck_add(&t_full, &t_full, &s2);
    PQCLEAN_MLDSA65_CLEAN_polyveck_caddq(&t_full);

    /* Output 1: public base = t (uncompressed) */
    pack_t_raw(pk_base, &t_full);

    /* Output 2: secret base = key || s1 || s2 */
    pack_secret_base(sk_base, key, &s1, &s2);

    return 0;
}

/* ------------------------------------------------------------------ */
/* rerand_rand_vk                                                     */
/* ------------------------------------------------------------------ */
int rerand_rand_vk(uint8_t vk[PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES],
                   const uint8_t pk_base[RERAND_PUBLIC_BASE_BYTES],
                   const uint8_t rho[CRHBYTES]) {
    polyveck t, t_prime, t1, t0;
    polyvecl rho1, mat[K];
    polyveck rho2;

    /* Unpack public base */
    unpack_t_raw(&t, pk_base);

    /* Expand A from the global shared seed */
    PQCLEAN_MLDSA65_CLEAN_polyvec_matrix_expand(mat, RERAND_RHO_A);

    /* Expand rerandomization vectors (rho1, rho2) = ExpandS(rho) */
    PQCLEAN_MLDSA65_CLEAN_polyvecl_uniform_eta(&rho1, rho, 0);
    PQCLEAN_MLDSA65_CLEAN_polyveck_uniform_eta(&rho2, rho, L);

    /* t' = t + A*rho1 + rho2 */
    PQCLEAN_MLDSA65_CLEAN_polyvecl_ntt(&rho1);
    PQCLEAN_MLDSA65_CLEAN_polyvec_matrix_pointwise_montgomery(&t_prime, mat, &rho1);
    PQCLEAN_MLDSA65_CLEAN_polyveck_reduce(&t_prime);
    PQCLEAN_MLDSA65_CLEAN_polyveck_invntt_tomont(&t_prime);
    PQCLEAN_MLDSA65_CLEAN_polyveck_add(&t_prime, &t_prime, &rho2);
    PQCLEAN_MLDSA65_CLEAN_polyveck_add(&t_prime, &t_prime, &t);
    PQCLEAN_MLDSA65_CLEAN_polyveck_reduce(&t_prime);
    PQCLEAN_MLDSA65_CLEAN_polyveck_caddq(&t_prime);

    /* (t1', t0') = Power2Round(t') */
    t1 = t_prime;
    PQCLEAN_MLDSA65_CLEAN_polyveck_power2round(&t1, &t0, &t1);

    /* vk = pack_pk(rho_A, t1') — standard ML-DSA-65 public key */
    PQCLEAN_MLDSA65_CLEAN_pack_pk(vk, RERAND_RHO_A, &t1);

    return 0;
}

/* ------------------------------------------------------------------ */
/* rerand_rand_sk                                                     */
/* ------------------------------------------------------------------ */
int rerand_rand_sk(rerand_signing_key *sk_out,
                   const uint8_t sk_base[RERAND_SECRET_BASE_BYTES],
                   const uint8_t rho[CRHBYTES]) {
    uint8_t key[SEEDBYTES];
    polyvecl s1, rho1;
    polyveck s2, rho2;
    polyveck t_prime, t1;
    polyvecl mat[K];
    uint8_t pk_buf[PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES];

    /* Unpack base secret key */
    unpack_secret_base(key, &s1, &s2, sk_base);

    /* Expand rerandomization vectors (rho1, rho2) = ExpandS(rho) */
    PQCLEAN_MLDSA65_CLEAN_polyvecl_uniform_eta(&rho1, rho, 0);
    PQCLEAN_MLDSA65_CLEAN_polyveck_uniform_eta(&rho2, rho, L);

    /* s1' = s1 + rho1, s2' = s2 + rho2 */
    PQCLEAN_MLDSA65_CLEAN_polyvecl_add(&sk_out->s1, &s1, &rho1);
    PQCLEAN_MLDSA65_CLEAN_polyveck_add(&sk_out->s2, &s2, &rho2);

    PQCLEAN_MLDSA65_CLEAN_polyvec_matrix_expand(mat, RERAND_RHO_A);
    PQCLEAN_MLDSA65_CLEAN_polyvecl_ntt(&sk_out->s1);
    PQCLEAN_MLDSA65_CLEAN_polyvec_matrix_pointwise_montgomery(&t_prime, mat, &sk_out->s1);
    PQCLEAN_MLDSA65_CLEAN_polyveck_reduce(&t_prime);
    PQCLEAN_MLDSA65_CLEAN_polyveck_invntt_tomont(&t_prime);
    PQCLEAN_MLDSA65_CLEAN_polyveck_add(&t_prime, &t_prime, &sk_out->s2);
    PQCLEAN_MLDSA65_CLEAN_polyveck_reduce(&t_prime);
    PQCLEAN_MLDSA65_CLEAN_polyveck_caddq(&t_prime);


    /* (t1', t0') = Power2Round(t') */
    t1 = t_prime;
    PQCLEAN_MLDSA65_CLEAN_polyveck_power2round(&t1, &sk_out->t0, &t1);

    /* tr' = H(pk') where pk' = (rho_A, t1') */
    PQCLEAN_MLDSA65_CLEAN_pack_pk(pk_buf, RERAND_RHO_A, &t1);
    shake256(sk_out->tr, TRBYTES, pk_buf,
             PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES);

    /* Copy rho_A and key */
    memcpy(sk_out->rho, RERAND_RHO_A, SEEDBYTES);
    memcpy(sk_out->key, key, SEEDBYTES);

    /* Keep rerandomized signing material in NTT form. */
    PQCLEAN_MLDSA65_CLEAN_polyveck_ntt(&sk_out->s2);
    PQCLEAN_MLDSA65_CLEAN_polyveck_ntt(&sk_out->t0);

    return 0;
}

size_t rerand_signing_key_size(void) {
    return sizeof(rerand_signing_key);
}

/* ------------------------------------------------------------------ */
/* rerand_sign                                                        */
/*                                                                    */
/* Fork of PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx that:      */
/*   1. Takes a rerand_signing_key with NTT-domain polynomials        */
/*   2. Uses GAMMA1 - 2*BETA and GAMMA2 - 2*BETA for rejection       */
/* ------------------------------------------------------------------ */
int rerand_sign(uint8_t sig[PQCLEAN_MLDSA65_CLEAN_CRYPTO_BYTES],
                size_t *siglen,
                const uint8_t *msg, size_t msglen,
                const void *sk_void) {
    unsigned int n;
    const rerand_signing_key *sk = (const rerand_signing_key *)sk_void;
    /*
     * Buffer layout (must be contiguous for rhoprime derivation):
     *   key (SEEDBYTES) | rnd (RNDBYTES) | mu (CRHBYTES) | rhoprime (CRHBYTES)
     * Then: rhoprime = SHAKE256(key || rnd || mu)
     */
    uint8_t seedbuf[SEEDBYTES + RNDBYTES + 2 * CRHBYTES];
    uint8_t *key_buf, *rnd, *mu, *rhoprime;
    uint16_t nonce = 0;
    polyvecl mat[K], y, z;
    polyveck w1, w0, h;
    poly cp;
    shake256incctx state;

    key_buf = seedbuf;
    rnd = key_buf + SEEDBYTES;
    mu = rnd + RNDBYTES;
    rhoprime = mu + CRHBYTES;

    /* Copy key into contiguous buffer */
    memcpy(key_buf, sk->key, SEEDBYTES);

    /* Compute mu = CRH(tr, 0, 0, msg) — empty context string */
    {
        uint8_t ctx_header[2] = {0, 0};  /* mode=0, ctxlen=0 */
        shake256_inc_init(&state);
        shake256_inc_absorb(&state, sk->tr, TRBYTES);
        shake256_inc_absorb(&state, ctx_header, 2);
        shake256_inc_absorb(&state, msg, msglen);
        shake256_inc_finalize(&state);
        shake256_inc_squeeze(mu, CRHBYTES, &state);
        shake256_inc_ctx_release(&state);
    }

    /* rhoprime = CRH(key || rnd || mu) — standard FIPS 204 nonce derivation
     * key, rnd, mu are contiguous in seedbuf */
    randombytes(rnd, RNDBYTES);
    shake256(rhoprime, CRHBYTES, key_buf, SEEDBYTES + RNDBYTES + CRHBYTES);

    /* Expand matrix. Secret material is already stored in NTT form. */
    PQCLEAN_MLDSA65_CLEAN_polyvec_matrix_expand(mat, sk->rho);

rej:
    /* Sample intermediate vector y */
    PQCLEAN_MLDSA65_CLEAN_polyvecl_uniform_gamma1(&y, rhoprime, nonce++);

    /* Matrix-vector multiplication */
    z = y;
    PQCLEAN_MLDSA65_CLEAN_polyvecl_ntt(&z);
    PQCLEAN_MLDSA65_CLEAN_polyvec_matrix_pointwise_montgomery(&w1, mat, &z);
    PQCLEAN_MLDSA65_CLEAN_polyveck_reduce(&w1);
    PQCLEAN_MLDSA65_CLEAN_polyveck_invntt_tomont(&w1);

    /* Decompose w and call the random oracle */
    PQCLEAN_MLDSA65_CLEAN_polyveck_caddq(&w1);
    PQCLEAN_MLDSA65_CLEAN_polyveck_decompose(&w1, &w0, &w1);
    PQCLEAN_MLDSA65_CLEAN_polyveck_pack_w1(sig, &w1);

    shake256_inc_init(&state);
    shake256_inc_absorb(&state, mu, CRHBYTES);
    shake256_inc_absorb(&state, sig, K * POLYW1_PACKEDBYTES);
    shake256_inc_finalize(&state);
    shake256_inc_squeeze(sig, CTILDEBYTES, &state);
    shake256_inc_ctx_release(&state);
    PQCLEAN_MLDSA65_CLEAN_poly_challenge(&cp, sig);
    PQCLEAN_MLDSA65_CLEAN_poly_ntt(&cp);

    /* Compute z, reject if it reveals secret */
    PQCLEAN_MLDSA65_CLEAN_polyvecl_pointwise_poly_montgomery(&z, &cp, &sk->s1);
    PQCLEAN_MLDSA65_CLEAN_polyvecl_invntt_tomont(&z);
    PQCLEAN_MLDSA65_CLEAN_polyvecl_add(&z, &z, &y);
    PQCLEAN_MLDSA65_CLEAN_polyvecl_reduce(&z);

    /* *** THE KEY CHANGE: 2*BETA instead of BETA *** */
    if (PQCLEAN_MLDSA65_CLEAN_polyvecl_chknorm(&z, GAMMA1 - 2 * BETA)) {
        goto rej;
    }

    /* Check that subtracting cs2 does not change high bits of w and low bits
     * do not reveal secret information */
    PQCLEAN_MLDSA65_CLEAN_polyveck_pointwise_poly_montgomery(&h, &cp, &sk->s2);
    PQCLEAN_MLDSA65_CLEAN_polyveck_invntt_tomont(&h);
    PQCLEAN_MLDSA65_CLEAN_polyveck_sub(&w0, &w0, &h);
    PQCLEAN_MLDSA65_CLEAN_polyveck_reduce(&w0);

    /* *** THE KEY CHANGE: 2*BETA instead of BETA *** */
    if (PQCLEAN_MLDSA65_CLEAN_polyveck_chknorm(&w0, GAMMA2 - 2 * BETA)) {
        goto rej;
    }

    /* Compute hints for w1 */
    PQCLEAN_MLDSA65_CLEAN_polyveck_pointwise_poly_montgomery(&h, &cp, &sk->t0);
    PQCLEAN_MLDSA65_CLEAN_polyveck_invntt_tomont(&h);
    PQCLEAN_MLDSA65_CLEAN_polyveck_reduce(&h);
    if (PQCLEAN_MLDSA65_CLEAN_polyveck_chknorm(&h, GAMMA2)) {
        goto rej;
    }

    PQCLEAN_MLDSA65_CLEAN_polyveck_add(&w0, &w0, &h);
    n = PQCLEAN_MLDSA65_CLEAN_polyveck_make_hint(&h, &w0, &w1);
    if (n > OMEGA) {
        goto rej;
    }

    /* Write signature — standard ML-DSA-65 format */
    PQCLEAN_MLDSA65_CLEAN_pack_sig(sig, sig, &z, &h);
    *siglen = PQCLEAN_MLDSA65_CLEAN_CRYPTO_BYTES;
    return 0;
}

/* ------------------------------------------------------------------ */
/* rerand_verify — just delegates to standard ML-DSA-65               */
/* ------------------------------------------------------------------ */
int rerand_verify(const uint8_t *sig, size_t siglen,
                  const uint8_t *msg, size_t msglen,
                  const uint8_t vk[PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES]) {
    return PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify(sig, siglen, msg, msglen, vk);
}
