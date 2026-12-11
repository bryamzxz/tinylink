// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)
//
// ML-KEM-768 (crypto/mlkem768.c) against the system OpenSSL (>= 3.5, its
// own FIPS 203 implementation), live, on random inputs:
//  - keygen from the same 64-byte seed: identical ek and dk bytes;
//  - OpenSSL encapsulates to the key, mlkem768_decaps recovers its secret;
//  - mlkem768_encaps encapsulates, OpenSSL decapsulates the same secret;
//  - tampered (one bit, one byte, random) ciphertexts: both sides return
//    the same implicit-rejection secret.
// Optional, like the nghttp2 interop: the Makefile builds it only when
// pkg-config finds libcrypto >= 3.5 and prints a skip notice otherwise;
// a libcrypto without ML-KEM is reported the same way at run time.

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#ifndef MLKEM768_WITH_ENCAPS   /* mlkem768.c is built with it (Makefile) */
#define MLKEM768_WITH_ENCAPS
#endif
#include "mlkem768.h"

#define N_KEYS 300

static int fails;
static mlkem768_ws_t ws;

static void report(const char *name, int bad)
{
    printf("[%s] %s\n", name, bad ? "FAIL" : "OK");
    fails += bad != 0;
}

static uint64_t rng_s = 0xd1b54a32d192ed03ULL;
static uint8_t rnd8(void)
{
    rng_s ^= rng_s << 13;
    rng_s ^= rng_s >> 7;
    rng_s ^= rng_s << 17;
    return (uint8_t)(rng_s >> 24);
}

static EVP_PKEY *ossl_keygen(const uint8_t seed[64])
{
    EVP_PKEY *pk = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, (void *)seed, 64),
        OSSL_PARAM_construct_end(),
    };
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_params(ctx, params) <= 0
        || EVP_PKEY_generate(ctx, &pk) <= 0) {
        pk = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pk;
}

static int ossl_encaps(EVP_PKEY *pk, uint8_t ct[MLKEM768_CT_LEN], uint8_t ss[32])
{
    size_t cl = MLKEM768_CT_LEN, sl = 32;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL);
    const int ok = ctx != NULL && EVP_PKEY_encapsulate_init(ctx, NULL) > 0
                   && EVP_PKEY_encapsulate(ctx, ct, &cl, ss, &sl) > 0
                   && cl == MLKEM768_CT_LEN && sl == 32;
    EVP_PKEY_CTX_free(ctx);
    return ok ? 0 : -1;
}

static int ossl_decaps(EVP_PKEY *pk, uint8_t ss[32], const uint8_t ct[MLKEM768_CT_LEN])
{
    size_t sl = 32;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL);
    const int ok = ctx != NULL && EVP_PKEY_decapsulate_init(ctx, NULL) > 0
                   && EVP_PKEY_decapsulate(ctx, ss, &sl, ct, MLKEM768_CT_LEN) > 0 && sl == 32;
    EVP_PKEY_CTX_free(ctx);
    return ok ? 0 : -1;
}

int main(void)
{
    static uint8_t ek[MLKEM768_EK_LEN], dk[MLKEM768_DK_LEN], ct[MLKEM768_CT_LEN];
    static uint8_t oek[MLKEM768_EK_LEN], odk[MLKEM768_DK_LEN];
    uint8_t seed[64], m[32], s1[32], s2[32];

    EVP_PKEY_CTX *probe = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    if (probe == NULL) {
        printf("mlkem768 openssl differential: skipped — this libcrypto has no ML-KEM-768\n");
        return 0;
    }
    EVP_PKEY_CTX_free(probe);
    printf("against %s\n", OpenSSL_version(OPENSSL_VERSION));

    int bad_kg = 0, bad_od = 0, bad_eo = 0, bad_tamper = 0, bad_api = 0;
    for (int t = 0; t < N_KEYS; t++) {
        for (int i = 0; i < 64; i++) seed[i] = t == 0 ? 0 : t == 1 ? 0xff : rnd8();
        mlkem768_keygen(&ws, ek, dk, seed);
        EVP_PKEY *pk = ossl_keygen(seed);
        if (pk == NULL) {
            bad_api++;
            continue;
        }
        size_t el = sizeof(oek), dl = sizeof(odk);
        if (EVP_PKEY_get_raw_public_key(pk, oek, &el) <= 0 || EVP_PKEY_get_raw_private_key(pk, odk, &dl) <= 0) {
            bad_api++;
        }
        bad_kg += el != sizeof(ek) || dl != sizeof(dk) || memcmp(ek, oek, el) != 0 || memcmp(dk, odk, dl) != 0;

        /* OpenSSL -> us */
        bad_api += ossl_encaps(pk, ct, s1) != 0;
        mlkem768_decaps(&ws, s2, ct, dk);
        bad_od += memcmp(s1, s2, 32) != 0;

        /* us -> OpenSSL */
        for (int i = 0; i < 32; i++) m[i] = rnd8();
        bad_eo += mlkem768_encaps(&ws, ct, s1, ek, m) != 0;
        bad_api += ossl_decaps(pk, s2, ct) != 0;
        bad_eo += memcmp(s1, s2, 32) != 0;

        /* tampered: one bit, one byte, or the whole ciphertext */
        const size_t pos = ((size_t)rnd8() << 8 | rnd8()) % MLKEM768_CT_LEN;
        if (t % 3 == 0) {
            ct[pos] ^= (uint8_t)(1u << (rnd8() & 7));
        } else if (t % 3 == 1) {
            ct[pos] = (uint8_t)(ct[pos] + 1 + rnd8() % 255);
        } else {
            for (size_t i = 0; i < sizeof(ct); i++) ct[i] = rnd8();
        }
        mlkem768_decaps(&ws, s1, ct, dk);
        bad_api += ossl_decaps(pk, s2, ct) != 0;
        bad_tamper += memcmp(s1, s2, 32) != 0;
        EVP_PKEY_free(pk);
    }
    char name[128];
    snprintf(name, sizeof(name), "openssl: keygen from %d seeds (incl. all-0 / all-1): same ek and dk bytes", N_KEYS);
    report(name, bad_kg);
    snprintf(name, sizeof(name), "openssl encapsulates, mlkem768_decaps agrees, %d keys", N_KEYS);
    report(name, bad_od);
    snprintf(name, sizeof(name), "mlkem768_encaps, openssl decapsulates the same secret, %d keys", N_KEYS);
    report(name, bad_eo);
    snprintf(name, sizeof(name), "tampered ciphertexts: same implicit-rejection secret as openssl, %d keys", N_KEYS);
    report(name, bad_tamper);
    report("openssl API calls all succeeded", bad_api);
    if (fails == 0) {
        printf("\nALL OK\n");
        return 0;
    }
    printf("\n%d FAILURES\n", fails);
    return 1;
}
