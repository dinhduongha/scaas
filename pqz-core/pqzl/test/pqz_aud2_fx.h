/* SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
 * The honest statements of the payments with the second auditor (ops 18 and 19; pqz.h) for the bench and the differential
 * test: the Rust bench's `aud2_build` (rust/src/bench.rs), the same test RNG state and order, so the same proofs. A taxed form
 * has pqz_tax_fx.h's amounts and rule block, a form of op 18 one real leg (the last, 123,456); public fee 7, balance 1,000,000.
 * The forms are pqz_set.h's PQZ_AUD2_FORMS. It takes tax_word and TAX_KEY from pqz_tax_fx.h. UNAUDITED.
 */
#ifndef PQZ_AUD2_FX_H
#define PQZ_AUD2_FX_H

#include "pqz_tax_fx.h"

typedef struct {
    const char *name;
    uint8_t op, code;
    unsigned S, F, A, legs, copies, groups, own;
    uint32_t gr, win; /* per leg a hex digit */
    size_t stmt;
} aud2_fx_t;
#define AUD2_FX(n, o, c, S, F, A, l, cp, g, own, gr, w, b) {#n, o, c, S, F, A, l, cp, g, own, gr, w, b},
static const aud2_fx_t AUD2X[] = {PQZ_AUD2_FORMS(AUD2_FX)};
#define NAUD2X ((int)(sizeof AUD2X / sizeof AUD2X[0]))
#define AUD2_WLEN(t) PQZ_AUD2_WIT_BYTES(AUD2X[t].legs, AUD2X[t].copies, AUD2X[t].groups, AUD2X[t].A)
#define AUD2_ST_MAX (PQZ_HEADER_BYTES + 32 + 20 * PQZ_POLYVEC_BYTES + 26 * PQZ_V_BYTES) /* M = 8, A = 1, G = 8 */
#define AUD2_WIT_MAX PQZ_AUD2_WIT_BYTES(8, 8, 8, 1)
static uint8_t aud2_stmt[sizeof AUD2X / sizeof AUD2X[0]][AUD2_ST_MAX],
    aud2_wit[sizeof AUD2X / sizeof AUD2X[0]][AUD2_WIT_MAX];
static TAX_KEY KA2[11]; /* sender, eight payees (taxed: payee, tax account, fee payee), the state's auditor, C */

/* the statement and witness of form t; 0 if an encryption failed or a length is not the form's */
static int aud2_build(unsigned t) {
    static const uint8_t TAG[2][32] = {PQZ_OP18_TAG, PQZ_OP19_TAG},
                         ID[2][32] = {PQZ_PROOF_SYSTEM_AUD2_ID, PQZ_PROOF_SYSTEM_AUD2_SPLIT_ID};
    static const uint64_t AM[3] = {1000, 100, 13};
    const aud2_fx_t *X = &AUD2X[t];
    const unsigned taxed = X->op == PQZ_OP_TRANSFER_TAX_AUD2, m = X->legs, G = X->groups, own = X->A * m,
                   nv = m + 1 + own + X->copies, after = X->S && !taxed;
    static int8_t r[8][PQZ_N], rT[PQZ_N];
    static int16_t e1[8][PQZ_N], e1T[PQZ_N], e2T[1][16], e2[25][1][16], z16[1][16];
    static uint8_t us[8][PQZ_POLYVEC_BYTES], u[PQZ_POLYVEC_BYTES], v[1][PQZ_V_BYTES], zero[1][16];
    uint8_t mT[1][16], dg[8][1][16], rest[1][16];
    uint64_t left = 1000000 - 7;
    unsigned j, g, k;
    int rc = 0;
    if (m > 8 || G > 8 || nv > 25)
        return 0;
    for (j = 0; j < m; j++) {
        const uint64_t x = taxed ? AM[j] : j + 1 == m ? 123456 : 0;
        digits(dg[j][0], x), left -= x;
    }
    digits(rest[0], left), digits(mT[0], 1000000);
    short8(rT, PQZ_N, 1, PQZ_BETA_S), short16(e1T, PQZ_N, 20, PQZ_BETA_E), short16(e2T[0], 16, 20, 64);
    for (g = 0; g < G; g++)
        short8(r[g], PQZ_N, 1, PQZ_BETA_S), short16(e1[g], PQZ_N, 20, PQZ_BETA_E);
    for (j = 0; j < nv; j++)
        short16(e2[j][0], 16, 20, 64); /* the legs, v_f, the state's copies, C's */

    const uint8_t *kf[1] = {KA2[0].pk};
    uint8_t *p = aud2_stmt[t];
    memcpy(p, TAG[taxed], 32), memcpy(p + 32, ID[X->S], 32);
    for (unsigned i = PQZ_PREFIX_BYTES; i < PQZ_HEADER_BYTES; i++)
        p[i] = (uint8_t)(i * 11 + t);
    tax_word(p + PQZ_HDR_FEE, 7), tax_word(p + PQZ_HDR_AMOUNT, 0);
    tax_word(p + PQZ_HDR_LEGS, taxed || X->S ? 0 : m); /* op 1's and op 19's recipient word 0, op 7's M */
    tax_word(p + PQZ_HDR_AUDITOR_ON, X->A);
    memset(p + PQZ_HDR_SALT, 0, 16);
    if (taxed)
        tax_word(p + PQZ_HDR_TO_UA, 0);
    p += PQZ_HEADER_BYTES;
    if (taxed)
        tax_block(p, X->F), p += PQZ_TAX_BLOCK_BYTES;
    else
        memset(p, 0x66, 32), p += 32; /* payId */
    for (j = 0; j < 1 + m; j++)
        memcpy(p, KA2[j].pk, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    if (X->A)
        memcpy(p, KA2[9].pk, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    memcpy(p, KA2[10].pk, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    rc |= pqz_encrypt(kf, 1, (const uint8_t (*)[16])mT, rT, e1T, (const int16_t (*)[16])e2T, u, v);
    memcpy(p, u, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    memcpy(p, v[0], PQZ_V_BYTES), p += PQZ_V_BYTES;
    for (g = 0; g < G; g++)
        rc |= pqz_encrypt(kf, 1, (const uint8_t (*)[16])zero, r[g], e1[g], (const int16_t (*)[16])z16, us[g], v);
    for (g = 0; g < G - after; g++)
        memcpy(p, us[g], PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    for (k = 0; k < nv; k++, p += PQZ_V_BYTES) {
        const int self = k == m, c = k > m + own;
        const unsigned leg = k < m ? k : self ? 0 : k - m - 1 - (c ? own : 0);
        const uint8_t *pk[1] = {k < m ? KA2[1 + k].pk : self ? KA2[0].pk : c ? KA2[10].pk : KA2[9].pk};
        const uint8_t win[1] = {(uint8_t)(k > m ? X->win >> (4 * leg) & 15 : 0)};
        g = self ? X->own : X->gr >> (4 * leg) & 15;
        rc |= pqz_encrypt_win(pk, 1, win, (const uint8_t (*)[16])(self ? rest : dg[leg]), r[g], e1[g],
                              (const int16_t (*)[16])e2[k], u, v);
        memcpy(p, v[0], PQZ_V_BYTES);
    }
    if (after) /* R_TXS2: the sender's own u after the last v, as R_TXS */
        memcpy(p, us[X->own], PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    const int slen = (size_t)(p - aud2_stmt[t]) == X->stmt;

    p = aud2_wit[t];
    for (g = 0; g < 1 + G; g++, p += 3 * PQZ_N)
        for (k = 0; k < PQZ_N; k++) {
            p[k] = (uint8_t)(g ? r[g - 1][k] : KA2[0].s[k]);
            le16(p + PQZ_N + 2 * k, g ? e1[g - 1][k] : KA2[0].e[k]);
        }
    for (j = 0; j < nv; j++, p += 32)
        for (k = 0; k < 16; k++)
            le16(p + 2 * k, e2[j][0][k]);
    for (j = 0; j < m; j++, p += 16)
        memcpy(p, dg[j][0], 16);
    memcpy(p, rest[0], 16), p += 16;
    return rc == 0 && slen && (size_t)(p - aud2_wit[t]) == AUD2_WLEN(t);
}

/* every form, from the test RNG reseeded here (state saved and restored, so no other setup moves); 0 on a failure */
static int setup_aud2(void) {
    const uint64_t xs0 = xs;
    int ok = 1;
    xs = 0x7E57AB1EA0D20001ULL;
    for (unsigned i = 0; i < 11; i++)
        keygen(&KA2[i]);
    for (int t = 0; t < NAUD2X; t++)
        ok &= aud2_build((unsigned)t);
    xs = xs0;
    return ok;
}

#endif
