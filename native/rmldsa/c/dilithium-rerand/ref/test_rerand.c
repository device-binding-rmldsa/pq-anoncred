/*
 * Copyright 2026 Signal Messenger, LLC.
 *
 * Basic tests for rerandomizable ML-DSA-65 signatures.
 */
#include "dilithium_rerand.h"
#include "params.h"
#include "randombytes.h"
#include "sign.h"
#include <stdio.h>
#include <string.h>

static int test_roundtrip(void) {
    uint8_t pk_base[RERAND_PUBLIC_BASE_BYTES];
    uint8_t sk_base[RERAND_SECRET_BASE_BYTES];
    uint8_t rho[CRHBYTES];
    uint8_t vk[PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES];
    rerand_signing_key rsk;
    uint8_t sig[PQCLEAN_MLDSA65_CLEAN_CRYPTO_BYTES];
    size_t siglen;
    const uint8_t msg[] = "test message for rerandomizable signature";

    /* Generate base key pair */
    rerand_keygen(pk_base, sk_base);

    /* Sample rerandomization seed */
    randombytes(rho, CRHBYTES);

    /* Derive pseudonym keys */
    rerand_rand_vk(vk, pk_base, rho);
    rerand_rand_sk(&rsk, sk_base, rho);

    /* Sign and verify */
    if (rerand_sign(sig, &siglen, msg, sizeof(msg), &rsk) != 0) {
        printf("FAIL: rerand_sign returned error\n");
        return 1;
    }

    if (rerand_verify(sig, siglen, msg, sizeof(msg), vk) != 0) {
        printf("FAIL: signature did not verify\n");
        return 1;
    }

    printf("PASS: roundtrip (keygen -> rand_sk/rand_vk -> sign -> verify)\n");
    return 0;
}

static int test_wrong_rho(void) {
    uint8_t pk_base[RERAND_PUBLIC_BASE_BYTES];
    uint8_t sk_base[RERAND_SECRET_BASE_BYTES];
    uint8_t rho1[CRHBYTES], rho2[CRHBYTES];
    uint8_t vk[PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES];
    rerand_signing_key rsk;
    uint8_t sig[PQCLEAN_MLDSA65_CLEAN_CRYPTO_BYTES];
    size_t siglen;
    const uint8_t msg[] = "mismatch test";

    rerand_keygen(pk_base, sk_base);
    randombytes(rho1, CRHBYTES);
    randombytes(rho2, CRHBYTES);

    /* Sign with rho1, verify with vk from rho2 — must fail */
    rerand_rand_sk(&rsk, sk_base, rho1);
    rerand_rand_vk(vk, pk_base, rho2);

    rerand_sign(sig, &siglen, msg, sizeof(msg), &rsk);

    if (rerand_verify(sig, siglen, msg, sizeof(msg), vk) == 0) {
        printf("FAIL: signature verified under wrong rho\n");
        return 1;
    }

    printf("PASS: mismatched rho correctly rejected\n");
    return 0;
}

static int test_standard_verify(void) {
    uint8_t pk_base[RERAND_PUBLIC_BASE_BYTES];
    uint8_t sk_base[RERAND_SECRET_BASE_BYTES];
    uint8_t rho[CRHBYTES];
    uint8_t vk[PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES];
    rerand_signing_key rsk;
    uint8_t sig[PQCLEAN_MLDSA65_CLEAN_CRYPTO_BYTES];
    size_t siglen;
    const uint8_t msg[] = "standard interop test";

    rerand_keygen(pk_base, sk_base);
    randombytes(rho, CRHBYTES);
    rerand_rand_vk(vk, pk_base, rho);
    rerand_rand_sk(&rsk, sk_base, rho);
    rerand_sign(sig, &siglen, msg, sizeof(msg), &rsk);

    /* Verify using standard ML-DSA-65 verify (not our wrapper) */
    if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify(sig, siglen,
                                                  msg, sizeof(msg), vk) != 0) {
        printf("FAIL: standard ML-DSA-65 verify rejected our signature\n");
        return 1;
    }

    printf("PASS: standard ML-DSA-65 verify accepts rerandomized signature\n");
    return 0;
}

static int test_multiple_rerandomizations(void) {
    uint8_t pk_base[RERAND_PUBLIC_BASE_BYTES];
    uint8_t sk_base[RERAND_SECRET_BASE_BYTES];
    const uint8_t msg[] = "multi-rerand test";

    rerand_keygen(pk_base, sk_base);

    for (int i = 0; i < 10; i++) {
        uint8_t rho[CRHBYTES];
        uint8_t vk[PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES];
        rerand_signing_key rsk;
        uint8_t sig[PQCLEAN_MLDSA65_CLEAN_CRYPTO_BYTES];
        size_t siglen;

        randombytes(rho, CRHBYTES);
        rerand_rand_vk(vk, pk_base, rho);
        rerand_rand_sk(&rsk, sk_base, rho);
        rerand_sign(sig, &siglen, msg, sizeof(msg), &rsk);

        if (rerand_verify(sig, siglen, msg, sizeof(msg), vk) != 0) {
            printf("FAIL: iteration %d did not verify\n", i);
            return 1;
        }
    }

    printf("PASS: 10 different rerandomizations all verify\n");
    return 0;
}

int main(void) {
    int failures = 0;

    failures += test_roundtrip();
    failures += test_wrong_rho();
    failures += test_standard_verify();
    failures += test_multiple_rerandomizations();

    printf("\n%s (%d failures)\n",
           failures == 0 ? "ALL TESTS PASSED" : "SOME TESTS FAILED",
           failures);

    return failures;
}
