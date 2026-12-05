/*
 * Copyright 2026 Signal Messenger, LLC.
 *
 * Rerandomizable ML-DSA-65 signatures.
 *
 * Based on PQClean ML-DSA-65 (FIPS 204).
 * Construction from: "A Quantum-Safe Private Group System for Signal
 *                     from Key Re-Randomizable Signatures"
 *
 * Changes from standard ML-DSA-65:
 *   1. Fixed system-wide matrix seed rho_A (all users share A)
 *   2. Uncompressed public base t (23-bit coefficients, not Power2Round)
 *   3. Doubled rejection bounds in signing: GAMMA1-2*BETA, GAMMA2-2*BETA
 *   4. Verification is UNCHANGED (standard ML-DSA-65)
 */
#ifndef DILITHIUM_RERAND_H
#define DILITHIUM_RERAND_H

#include <stddef.h>
#include <stdint.h>
#include "params.h"
#include "polyvec.h"

/*
 * The uncompressed public base stores full t coefficients (mod q, 23 bits each).
 * Format: K polynomials × N coefficients × 4 bytes (int32_t, stored little-endian).
 * We do NOT bit-pack to 23 bits — the cost is ~1.5 KB extra vs 23-bit packing,
 * but the code is much simpler and this is stored once per user.
 */
#define RERAND_T_UNPACKED_BYTES (K * N * 4)

/*
 * Public base = uncompressed t (K*N*4 bytes).
 * The shared matrix seed rho_A is a system parameter, not serialized.
 */
#define RERAND_PUBLIC_BASE_BYTES RERAND_T_UNPACKED_BYTES

/*
 * Secret base = key (32 bytes) || packed s1 || packed s2.
 * This is rerand-native key material, not a standard ML-DSA secret key.
 *
 * The uncompressed public base already stores t, so the secret base only keeps
 * the secret material needed to derive rerandomized signing keys.
 */
#define RERAND_SECRET_BASE_BYTES (SEEDBYTES + (L + K) * POLYETA_PACKEDBYTES)

/*
 * Rerandomized signing key — kept as NTT-domain polynomials in memory.
 *
 * Standard ML-DSA packs s1,s2 with 4 bits/coeff (range [-4,4]).
 * After rerandomization, coefficients are in [-8,8] and don't fit
 * in 4 bits. Rather than defining a new packing format, we keep the signing
 * state unpacked in the representation used by the signing algorithm.
 */
typedef struct {
    uint8_t rho[SEEDBYTES];    /* matrix seed (rho_A, system-wide) */
    uint8_t key[SEEDBYTES];    /* K value from base keygen          */
    uint8_t tr[TRBYTES];       /* H(rho_A || t1') for rerand pk     */
    polyvecl s1;               /* rerandomized s1', stored in NTT form */
    polyveck s2;               /* rerandomized s2', stored in NTT form */
    polyveck t0;               /* t0' from Power2Round(t'), stored in NTT form */
} rerand_signing_key;

/*
 * System-wide seed for the shared matrix A.
 * All users expand the same A = ExpandA(RERAND_RHO_A).
 * This is required for unlinkability: if rho_A were per-user,
 * it would appear in the rerandomized vk and trivially link users.
 *
 * The seed is SHA3-256("PQ-Private-Groups-RerandSig-ML-DSA-65-v1").
 */
extern const uint8_t RERAND_RHO_A[SEEDBYTES];

/*
 * Generate a base key pair.
 *
 * Outputs:
 *   pk_base  — uncompressed public base (RERAND_PUBLIC_BASE_BYTES bytes)
 *              Format: t (K*N int32s, little-endian)
 *   sk_base  — rerand-native secret base (RERAND_SECRET_BASE_BYTES bytes)
 *              Format: key || s1 || s2
 *
 * Returns 0 on success.
 */
int rerand_keygen(uint8_t pk_base[RERAND_PUBLIC_BASE_BYTES],
                  uint8_t sk_base[RERAND_SECRET_BASE_BYTES]);

/*
 * Derive a pseudonym verification key.
 *
 * Given a public base and rerandomization seed rho (64 bytes),
 * produces a standard ML-DSA-65 public key (1952 bytes).
 *
 *   (rho1, rho2) = ExpandS(rho)
 *   t' = t + A*rho1 + rho2
 *   (t1', _) = Power2Round(t')
 *   vk = pack_pk(rho_A, t1')
 *
 * Returns 0 on success.
 */
int rerand_rand_vk(uint8_t vk[PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES],
                   const uint8_t pk_base[RERAND_PUBLIC_BASE_BYTES],
                   const uint8_t rho[CRHBYTES]);

/*
 * Derive a rerandomized signing key.
 *
 * Given a rerand-native secret base and rerandomization seed rho,
 * produces a rerand_signing_key struct (kept in memory, not serialized).
 *
 *   (rho1, rho2) = ExpandS(rho)
 *   s1' = s1 + rho1, s2' = s2 + rho2
 *   t' = A*s1' + s2'
 *   (t1', t0') = Power2Round(t')
 *   tr' = H(rho_A || t1')
 *   store s1', s2', t0' in NTT form for signing
 *   key unchanged from base sk
 *
 * Returns 0 on success.
 */
int rerand_rand_sk(rerand_signing_key *sk_out,
                   const uint8_t sk_base[RERAND_SECRET_BASE_BYTES],
                   const uint8_t rho[CRHBYTES]);

size_t rerand_signing_key_size(void);

/*
 * Debug/helper: derive the standard verification key using the same
 * secret-base path as `rerand_rand_sk`.
 */
/*
 * Sign with a rerandomized key.
 *
 * Identical to ML-DSA-65 signing except:
 *   - Rejection check uses GAMMA1 - 2*BETA (was GAMMA1 - BETA)
 *   - Rejection check uses GAMMA2 - 2*BETA (was GAMMA2 - BETA)
 * This squares the expected signing iterations (~25 vs ~5).
 *
 * Takes a rerand_signing_key with NTT-domain polynomials instead of a
 * byte-packed sk.
 * Context string is not supported (set to empty) — group protocol
 * doesn't use ML-DSA context strings.
 *
 * Returns 0 on success.
 */
int rerand_sign(uint8_t sig[PQCLEAN_MLDSA65_CLEAN_CRYPTO_BYTES],
                size_t *siglen,
                const uint8_t *msg, size_t msglen,
                const void *sk);

/*
 * Verify — delegates directly to standard ML-DSA-65 verify.
 * Provided for API completeness; callers may use the PQClean function directly.
 */
int rerand_verify(const uint8_t *sig, size_t siglen,
                  const uint8_t *msg, size_t msglen,
                  const uint8_t vk[PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES]);

#endif /* DILITHIUM_RERAND_H */
