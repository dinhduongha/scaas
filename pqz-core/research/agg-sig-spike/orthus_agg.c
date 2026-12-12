/* SPDX-License-Identifier: Apache-2.0
 * Adapted from aggsig.c of https://github.com/lazer-crypto/labrador at 18b6814 (Copyright (C) 2026, IBM Corp., Apache
 * License 2.0), for the SCaaS aggregate-signature spike (research only, UNAUDITED). Changes against aggsig.c:
 *  - the number of signatures and the mode come from the command line;
 *  - mode "real": each block i gets its own target c_i = HashToPoint(salt_i || msg_i) (round-3 Falcon, the library's
 *    hash_to_point_vartime) over a random 40-byte salt and 32-byte message, carried as a fifth, preprocessed vector
 *    (c_i,0 | c_i,1 | 0 | 0), and constraints 0 and 1 become  <sig, key> + p*m_j - c_i,j = 0  (upstream: = t_j, one
 *    fixed t for every block); mode "fixed" is upstream's statement;
 *  - each signature is checked by Falcon's own verify_raw before it enters the witness;
 *  - the verifier's work is timed as preprocessing (the commitment to every preprocessed vector: keys, and in "real"
 *    mode the targets) plus ort_pack_verify; a negative control changes one target and must be rejected;
 *  - one line "RESULT {json}" at the end.
 */
#include "comkey.h"
#include "falcon_poly.h"
#include "inner.h"
#include "orthus_pack.h"
#include "randombytes.h"
#include "timing.h"
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef __wasi__
#include <sys/resource.h>
#endif
#include <time.h>

#define LENVEC 4

static size_t SIGS;
static int REAL;
static size_t NVEC;
static polx mone; /* -1; the constraint keeps a reference to it (polxvec_init_frompolx), so it must outlive main */

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + 1e-9 * ts.tv_nsec;
}

static void aggsig_statement_init(ort_statement st, polx one, polx p, polxvec t) {
    ort_statement_init(st, SIGS, NVEC, LENVEC);

    /* s1_0 | s1_1 | s2_0 | s2_1 */
    st->normsq[0] = 34034726;
    st->normty[0] = L2EXACT;
    st->preprocess[0] = 0;
    /* 1 | 0 | h_0 | x*h_1 */
    st->normsq[1] = 1.2 * pow(falcon_prime->p / 2, 2) * 512 / 3;
    st->normty[1] = NONORM;
    st->preprocess[1] = 1;
    /* 0 | 1 | h_1 | h_0 */
    st->normsq[2] = 1.2 * pow(falcon_prime->p / 2, 2) * 512 / 3;
    st->normty[2] = NONORM;
    st->preprocess[2] = 0;
    /* m_0 | m_1 | 0 | 0 */
    st->normsq[3] = 960535963;
    st->normty[3] = L2APPROX;
    st->preprocess[3] = 0;
    if (REAL) {
        /* c_0 | c_1 | 0 | 0: the per-signature target, public, committed by the verifier */
        st->normsq[4] = 1.2 * pow(falcon_prime->p / 2, 2) * 512 / 3;
        st->normty[4] = NONORM;
        st->preprocess[4] = 1;
    }

    ort_cnstset_init(st->cs, 6);

    for (int j = 0; j < 2; j++) {
        /* j = 0: s1_0 + h_0*s2_0 + x*h_1*s2_1 + p*m_0 = t_0 ; j = 1: s1_1 + h_1*s2_0 + h_0*s2_1 + p*m_1 = t_1 */
        sparsecnst_init(st->cs->sparse[j], 1);
        quadfunc_init(st->cs->sparse[j]->quad, 1, 1);
        st->cs->sparse[j]->quad->rows[0] = 0;
        st->cs->sparse[j]->quad->cols[0] = 1 + j;
        polx_copy(st->cs->sparse[j]->quad->coeffs[0], one);
        if (REAL) {
            polx_neg(mone, one);
            linfunc_init(st->cs->sparse[j]->lin, 1, 2, 2);
            st->cs->sparse[j]->lin->off[0] = LENVEC * 3 + j;
            polxvec_init_frompolx(st->cs->sparse[j]->lin->phi[0], p);
            st->cs->sparse[j]->lin->off[1] = LENVEC * 4 + j;
            polxvec_init_frompolx(st->cs->sparse[j]->lin->phi[1], mone);
        } else {
            linfunc_init(st->cs->sparse[j]->lin, 1, 1, 1);
            st->cs->sparse[j]->lin->off[0] = LENVEC * 3 + j;
            polxvec_init_frompolx(st->cs->sparse[j]->lin->phi[0], p);
            polxvec_init_subvec(t, t, j, 1, 1);
            polxvec_copy(st->cs->sparse[j]->b, t);
            polxvec_init_subvec(t, t, 0, 1, 0);
        }
    }

    /* 3rd vector, first poly is 0 */
    sparsecnst_init(st->cs->sparse[2], 1);
    linfunc_init(st->cs->sparse[2]->lin, 1, 1, 1);
    st->cs->sparse[2]->lin->off[0] = LENVEC * 2;
    polxvec_init_frompolx(st->cs->sparse[2]->lin->phi[0], one);
    /* 3rd vector, second poly is 1 */
    sparsecnst_init(st->cs->sparse[3], 1);
    linfunc_init(st->cs->sparse[3]->lin, 1, 1, 1);
    st->cs->sparse[3]->lin->off[0] = LENVEC * 2 + 1;
    polxvec_init_frompolx(st->cs->sparse[3]->lin->phi[0], one);
    polxvec_monomial(st->cs->sparse[3]->b, 0, 0, 1);
    /* consistency of h_1 between 2nd and 3rd vectors */
    sparsecnst_init(st->cs->sparse[4], 1);
    linfunc_init(st->cs->sparse[4]->lin, 1, 2, 2);
    st->cs->sparse[4]->lin->off[0] = LENVEC + 3;
    polxvec_init_frompolx(st->cs->sparse[4]->lin->phi[0], one);
    st->cs->sparse[4]->lin->off[1] = LENVEC * 2 + 2;
    polxvec_init(st->cs->sparse[4]->lin->phi[1], 1, 1);
    polxvec_monomial(st->cs->sparse[4]->lin->phi[1], 0, 1, -1);
    /* consistency of h_0 between 2nd and 3rd vectors */
    sparsecnst_init(st->cs->sparse[5], 1);
    linfunc_init(st->cs->sparse[5]->lin, 1, 2, 2);
    st->cs->sparse[5]->lin->off[0] = LENVEC + 2;
    polxvec_init_frompolx(st->cs->sparse[5]->lin->phi[0], one);
    st->cs->sparse[5]->lin->off[1] = LENVEC * 2 + 3;
    polxvec_init(st->cs->sparse[5]->lin->phi[1], 1, 1);
    polxvec_monomial(st->cs->sparse[5]->lin->phi[1], 0, 0, -1);
}

/* c = HashToPoint(salt || msg), round-3 Falcon, as uint16 in [0, q), and split into the two degree-256 halves. */
static void target(uint16_t c[FALCON_N], poly c_y[2], const uint8_t salt[40], const uint8_t msg[32]) {
    inner_shake256_context sc;
    inner_shake256_init(&sc);
    inner_shake256_inject(&sc, salt, 40);
    inner_shake256_inject(&sc, msg, 32);
    inner_shake256_flip(&sc);
    Zf(hash_to_point_vartime)(&sc, c, FALCON_LOGN);
    for (size_t i = 0; i < FALCON_N / N; i++)
        for (size_t j = 0; j < N; j++)
            c_y[i]->c[j] = c[j * FALCON_N / N + i];
    polyvec_center(c_y, 1, 2, falcon_prime);
}

static size_t checked = 0;

static void aggsig_witness_init(ort_witness wt, poly *one_y, const poly t_y[2], const polxvec t) {
    size_t i;
    uint8_t pk[FALCON_PKLEN], sk[FALCON_SKLEN], salt[40], msg[32];
    alignas(8) uint8_t tmp[8 * FALCON_N];
    uint16_t c[FALCON_N], hntt[FALCON_N];
    int16_t s2big[FALCON_N];
    polxvec s1, s2, h, m, tt;
    poly *s1_y, *s2_y, *h_y, *m_y, c_y[2];
    int64_t normsq;

    polxvec_init(s1, 2, 1);
    polxvec_init(s2, 2, 1);
    polxvec_init(h, 2, 1);
    polxvec_init(m, 2, 1);
    polxvec_init(tt, 2, 1);
    s1_y = s1->proj[K - 1];
    s2_y = s2->proj[K - 1];
    h_y = h->proj[K - 1];
    m_y = m->proj[K - 1];

    ort_witness_init(wt, SIGS, NVEC, LENVEC);

    for (i = 0; i < SIGS; i++) {
        falcon_keygen(sk, pk);
        if (REAL) {
            randombytes(salt, 40);
            randombytes(msg, 32);
            target(c, c_y, salt, msg);
            polxvec_frompolyvec(tt, c_y, 1, 2, pow(falcon_prime->p, 2) / 12.0);
        }
        const poly *ty = REAL ? (const poly *)c_y : t_y;
        while (1) {
            falcon_preimage_sample(s1_y, s2_y, ty, sk);
            normsq = polyvec_sprodz(s1_y, s1_y, 1, 1, 2);
            normsq += polyvec_sprodz(s2_y, s2_y, 1, 1, 2);
            if (normsq <= 34034726)
                break;
        }
        if (REAL) { /* Falcon's own verification on the hashed point: an independent check of every signature */
            if (Zf(modq_decode)(hntt, FALCON_LOGN, pk + 1, FALCON_PKLEN - 1) != FALCON_PKLEN - 1)
                abort();
            Zf(to_ntt_monty)(hntt, FALCON_LOGN);
            for (size_t a = 0; a < FALCON_N / N; a++)
                for (size_t b = 0; b < N; b++)
                    s2big[b * FALCON_N / N + a] = (int16_t)s2_y[a]->c[b];
            if (!Zf(verify_raw)(c, s2big, hntt, FALCON_LOGN, tmp)) {
                fprintf(stderr, "ERROR: signature %zu fails Falcon verify_raw\n", i);
                exit(1);
            }
            checked++;
        }
        falcon_decode_pubkey(h_y, pk);
        polyvec_center(h_y, 1, 2, falcon_prime);

        polyvec_copy(&wt->block[i]->s[0][0], s1_y, 1, 1, 2);
        polyvec_copy(&wt->block[i]->s[0][2], s2_y, 1, 1, 2);

        polyvec_copy(&wt->block[i]->s[1][0], one_y, 1, 1, 1);
        polyvec_setzero(&wt->block[i]->s[1][1], 1, 1);
        polyvec_copy(&wt->block[i]->s[1][2], &h_y[0], 1, 1, 1);
        poly_rotate(wt->block[i]->s[1][3], h_y[1], 1);

        polyvec_setzero(&wt->block[i]->s[2][0], 1, 1);
        polyvec_copy(&wt->block[i]->s[2][1], one_y, 1, 1, 1);
        polyvec_copy(&wt->block[i]->s[2][2], &h_y[1], 1, 1, 1);
        polyvec_copy(&wt->block[i]->s[2][3], &h_y[0], 1, 1, 1);

        polxvec_frompolyvec(s1, s1_y, 1, s1->len, pow(165.74, 2));
        polxvec_frompolyvec(s2, s2_y, 1, s2->len, pow(165.74, 2));
        polxvec_frompolyvec(h, h_y, 1, h->len, pow(falcon_prime->p, 2) / 12.0);

        polxvec_sprod_extension(m, h, s2);
        polxvec_add(m, m, s1);
        polxvec_sub(m, m, REAL ? tt : t);
#if LOGQ == 32
        polxvec_scale(m, m, -1630053463);
#elif LOGQ == 36
        polxvec_scale(m, m, -1727912624);
#elif LOGQ == 38
        polxvec_scale(m, m, -65560024814);
#else
#error
#endif
        polxvec_decompose(m_y, m, 2, 1, 12);
        polyvec_neg(&wt->block[i]->s[3][0], m_y, 1, 1, 2);
        polyvec_setzero(&wt->block[i]->s[3][2], 1, 2);
        if (REAL) {
            polyvec_copy(&wt->block[i]->s[4][0], c_y, 1, 1, 2);
            polyvec_setzero(&wt->block[i]->s[4][2], 1, 2);
        }
    }
    polxvec_free(s1);
    polxvec_free(s2);
    polxvec_free(h);
    polxvec_free(m);
    polxvec_free(tt);
}

int main(int argc, char **argv) {
    alignas(16) uint8_t seed[16];
    size_t pibits;
    polxvec t;
    polx one, p;
    poly t_y[2], one_y;
    poly *incom_pre, *midcom_pre, *incom2, *midcom2;
    polz *outcom_pre, *outcom2;
    ort_statement st;
    ort_witness wt;
    ort_pack_params pp;
    ort_pack_proof pi;
    double t0, t_keys_sign, t_prove, t_pre, t_vfy, t_pre2;
    int vfy, vfy_bad = -1;

    if (argc != 3 || (strcmp(argv[2], "real") && strcmp(argv[2], "fixed"))) {
        fprintf(stderr, "usage: %s <signatures, a multiple of 16> real|fixed\n", argv[0]);
        return 2;
    }
    SIGS = strtoul(argv[1], NULL, 10);
    REAL = !strcmp(argv[2], "real");
    NVEC = REAL ? 5 : 4;
    if (SIGS == 0 || SIGS % 16) {
        fprintf(stderr, "signatures must be a positive multiple of 16\n");
        return 2;
    }

    polxvec_init(t, 2, 1);
    polyvec_setzero(&one_y, 1, 1);
    one_y->c[0] = 1;
    polx_frompoly(one, one_y, 1.0 / N);
    polx_scale(p, one, falcon_prime->p);
    randombytes(seed, 16);
    polyvec_uniform(t_y, 2, falcon_prime, seed, 0);
    polxvec_frompolyvec(t, t_y, 1, 2, pow(falcon_prime->p, 2) / 12.0);

    aggsig_statement_init(st, one, p, t);
    if (ort_pack_params_gen(pp, &pibits, st, 0)) {
        fprintf(stderr, "No parameters were found\n");
        return 1;
    }
    if (sqrt(st->normsq[0]) + (falcon_prime->p / 2.0) * sqrt(512) * sqrt(st->normsq[0]) +
            falcon_prime->p * sqrt(st->normsq[3]) * JL_INF_SLACK * sqrt(pp->pp_ort->m) + falcon_prime->p / 2.0 >
        PS_Q) {
        fprintf(stderr, "ERROR: Unsound parameters, the falcon equation could wrap around\n");
        return 1;
    }

    t0 = now();
    aggsig_witness_init(wt, &one_y, t_y, t);
    t_keys_sign = now() - t0;
    if (!ort_verify(st, wt)) {
        fprintf(stderr, "ERROR: input statement does not verify\n");
        return 1;
    }

    /* Prover side: the commitment to the preprocessed vectors, then the proof. */
    ort_comkey_init(pp->pp_ort);
    t0 = now();
    ort_pack_preprocess(&outcom_pre, &midcom_pre, &incom_pre, st, wt->block, pp);
    t_pre = now() - t0;
    t0 = now();
    ort_pack_prove(pi, outcom_pre, midcom_pre, incom_pre, st, wt, pp);
    t_prove = now() - t0;

    /* Verifier side: it recommits the public preprocessed vectors itself (keys; in "real" mode the targets too),
       from the blocks' public parts only (here the same block arrays: preprocessing reads only preprocessed
       vectors), then verifies against its own commitment. */
    t0 = now();
    ort_pack_preprocess(&outcom2, &midcom2, &incom2, st, wt->block, pp);
    t_pre2 = now() - t0;
    t0 = now();
    vfy = ort_pack_verify(outcom2, st, pp, pi);
    t_vfy = now() - t0;

    if (REAL) { /* negative control: one target coefficient changed; the verifier's commitment no longer matches */
        polz *o3;
        poly *m3, *i3;
        wt->block[0]->s[4][0]->c[0] += 1;
        ort_pack_preprocess(&o3, &m3, &i3, st, wt->block, pp);
        vfy_bad = ort_pack_verify(o3, st, pp, pi);
        free(o3);
        free(m3);
        free(i3);
    }

    double max_rss_mib = 0; /* not available on wasm32-wasi */
#ifndef __wasi__
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    max_rss_mib = ru.ru_maxrss / 1024.0;
#endif
    printf("RESULT {\"impl\": \"orthus\", \"mode\": \"%s\", \"falcon\": 512, \"n\": %zu, \"verify_ok\": %s, "
           "\"tampered_target_rejected\": %s, \"falcon_verify_raw_checked\": %zu, \"t_keys_sign_s\": %.3f, "
           "\"t_preprocess_s\": %.3f, \"t_prove_s\": %.3f, \"t_verify_preprocess_s\": %.3f, "
           "\"t_verify_s\": %.3f, \"proof_kib_estimate\": %.2f, \"max_rss_mib\": %.1f}\n",
           REAL ? "real" : "fixed", SIGS, vfy ? "true" : "false", vfy_bad == -1 ? "null" : (vfy_bad ? "false" : "true"),
           checked, t_keys_sign, t_pre, t_prove, t_pre2, t_vfy, ((double)pibits) / 8192, max_rss_mib);
    return vfy ? 0 : 1;
}
