/* SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
 * R_TX_TAX's honest statements (op 16; pqz.h) for the bench and the differential test: the Rust bench's `tax_build`
 * (rust/src/bench.rs), the same test RNG state and order, so the same proofs. A net of 1,000, a tax of 100 (exactly 10 %),
 * with a fee leg a fee of 13 (at least 1 % + 3), minAmt 500, public fee 7, from a balance of 1,000,000. The including file
 * has the test RNG (`xs`, short8, short16), digits, le16, be8, keygen, and names its key type TAX_KEY. UNAUDITED.
 */
#ifndef PQZ_TAX_FX_H
#define PQZ_TAX_FX_H

/* the form t = S << 2 | F << 1 | A */
#define TAX_S(t) ((t) >> 2 & 1u)
#define TAX_FEE(t) ((t) >> 1 & 1u)
#define TAX_A(t) ((t) & 1u)
#define TAX_LEGS(t) (2 + TAX_FEE(t))
#define TAX_GROUPS(t) (1 + TAX_FEE(t) + TAX_S(t))
#define TAX_WIT_BYTES(t)                                                                                               \
    ((1 + TAX_GROUPS(t)) * 3 * PQZ_N + 32 * (TAX_LEGS(t) + 1 + TAX_A(t) * TAX_LEGS(t)) + 16 * TAX_LEGS(t) + 16)
static const size_t TAX_STLEN[8] = {PQZ_TAX000_STMT, PQZ_TAX001_STMT, PQZ_TAX010_STMT, PQZ_TAX011_STMT,
                                    PQZ_TAX100_STMT, PQZ_TAX101_STMT, PQZ_TAX110_STMT, PQZ_TAX111_STMT};
static const uint8_t TAX_CODE[8] = {PQZ_REL_TAX000, PQZ_REL_TAX001, PQZ_REL_TAX010, PQZ_REL_TAX011,
                                    PQZ_REL_TAX100, PQZ_REL_TAX101, PQZ_REL_TAX110, PQZ_REL_TAX111};
static const char *const TAX_NAME[8] = {"R_TAX000", "R_TAX001", "R_TAX010", "R_TAX011",
                                        "R_TAX100", "R_TAX101", "R_TAX110", "R_TAX111"};
static uint8_t tax_stmt[8][PQZ_TAX111_STMT], tax_wit[8][TAX_WIT_BYTES(7)];
static TAX_KEY KTX[5]; /* sender, payee, tax account, fee payee, auditor */

static void tax_word(uint8_t *p, uint64_t v) {
    memset(p, 0, 24);
    be8(p + 24, v);
}

/* the rule block: 10 %, minAmt 500, with a fee leg (f) at least 1 % + 3 */
static void tax_block(uint8_t *p, unsigned f) {
    const uint64_t w[7] = {100000, 0, 100000, 0, 500, 10000 * (uint64_t)f, 3 * (uint64_t)f};
    memset(p, 0x11, 32), memset(p + 32, 0x22, 32), memset(p + 64, f ? 0x33 : 0, 32);
    for (unsigned k = 0; k < 7; k++)
        tax_word(p + 32 * (3 + k), w[k]);
    memset(p + 320, 0x44, 32), memset(p + 352, 0x55, 32);
}

/* the statement and witness of form t; 0 if an encryption failed or a length is not the form's */
static int tax_build(unsigned t) {
    static const uint8_t TAG[32] = PQZ_TAX_OP_TAG, ID[2][32] = {PQZ_PROOF_SYSTEM_TAX_ID, PQZ_PROOF_SYSTEM_TAX_SPLIT_ID};
    static const uint64_t AM[3] = {1000, 100, 13};
    const unsigned s = TAX_S(t), f = TAX_FEE(t), a = TAX_A(t), m = TAX_LEGS(t), G = TAX_GROUPS(t), own = s ? G - 1 : 0;
    static int8_t r[3][PQZ_N], rT[PQZ_N];
    static int16_t e1[3][PQZ_N], e1T[PQZ_N], e2T[1][16], e2l[3][1][16], e2f[1][16], e2a[3][1][16], z16[1][16];
    static uint8_t u[PQZ_POLYVEC_BYTES], v[1][PQZ_V_BYTES], zero[1][16];
    uint8_t mT[1][16], dg[3][1][16], rest[1][16];
    uint64_t left = 1000000 - 7;
    unsigned j, g, k;
    int rc = 0;
    for (j = 0; j < m; j++)
        digits(dg[j][0], AM[j]), left -= AM[j];
    digits(rest[0], left), digits(mT[0], 1000000);
    short8(rT, PQZ_N, 1, PQZ_BETA_S), short16(e1T, PQZ_N, 20, PQZ_BETA_E), short16(e2T[0], 16, 20, 64);
    for (g = 0; g < G; g++)
        short8(r[g], PQZ_N, 1, PQZ_BETA_S), short16(e1[g], PQZ_N, 20, PQZ_BETA_E);
    for (j = 0; j < m; j++)
        short16(e2l[j][0], 16, 20, 64);
    short16(e2f[0], 16, 20, 64);
    for (j = 0; j < a * m; j++)
        short16(e2a[j][0], 16, 20, 64);

    const uint8_t *kf[1] = {KTX[0].pk}, *ka[1] = {KTX[4].pk};
    uint8_t *p = tax_stmt[t];
    memcpy(p, TAG, 32), memcpy(p + 32, ID[s], 32);
    for (unsigned i = PQZ_PREFIX_BYTES; i < PQZ_HEADER_BYTES; i++)
        p[i] = (uint8_t)(i * 11 + t);
    tax_word(p + PQZ_HDR_FEE, 7);
    tax_word(p + PQZ_HDR_TO_UA, 0), tax_word(p + PQZ_HDR_AMOUNT, 0), tax_word(p + PQZ_HDR_RECIPIENT, 0);
    tax_word(p + PQZ_HDR_AUDITOR_ON, a);
    memset(p + PQZ_HDR_SALT, 0, 16);
    p += PQZ_HEADER_BYTES;
    tax_block(p, f), p += PQZ_TAX_BLOCK_BYTES;
    for (j = 0; j < 1 + m; j++)
        memcpy(p, KTX[j].pk, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    if (a)
        memcpy(p, KTX[4].pk, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    rc |= pqz_encrypt(kf, 1, (const uint8_t (*)[16])mT, rT, e1T, (const int16_t (*)[16])e2T, u, v);
    memcpy(p, u, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    memcpy(p, v[0], PQZ_V_BYTES), p += PQZ_V_BYTES;
    for (g = 0; g < G; g++) {
        rc |= pqz_encrypt(kf, 1, (const uint8_t (*)[16])zero, r[g], e1[g], (const int16_t (*)[16])z16, u, v);
        memcpy(p, u, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    }
    for (j = 0; j < m; j++, p += PQZ_V_BYTES) {
        const uint8_t *pk[1] = {KTX[1 + j].pk};
        g = j == 2;
        rc |= pqz_encrypt(pk, 1, (const uint8_t (*)[16])dg[j], r[g], e1[g], (const int16_t (*)[16])e2l[j], u, v);
        memcpy(p, v[0], PQZ_V_BYTES);
    }
    rc |= pqz_encrypt(kf, 1, (const uint8_t (*)[16])rest, r[own], e1[own], (const int16_t (*)[16])e2f, u, v);
    memcpy(p, v[0], PQZ_V_BYTES), p += PQZ_V_BYTES;
    for (j = 0; j < a * m; j++, p += PQZ_V_BYTES) {
        const uint8_t win[1] = {(uint8_t)(j == 1)};
        g = j == 2;
        rc |=
            pqz_encrypt_win(ka, 1, win, (const uint8_t (*)[16])dg[j], r[g], e1[g], (const int16_t (*)[16])e2a[j], u, v);
        memcpy(p, v[0], PQZ_V_BYTES);
    }
    const int slen = (size_t)(p - tax_stmt[t]) == TAX_STLEN[t];

    p = tax_wit[t];
    for (g = 0; g < 1 + G; g++, p += 3 * PQZ_N)
        for (k = 0; k < PQZ_N; k++) {
            p[k] = (uint8_t)(g ? r[g - 1][k] : KTX[0].s[k]);
            le16(p + PQZ_N + 2 * k, g ? e1[g - 1][k] : KTX[0].e[k]);
        }
    for (j = 0; j < m + 1 + a * m; j++, p += 32)
        for (k = 0; k < 16; k++)
            le16(p + 2 * k, j < m ? e2l[j][0][k] : j == m ? e2f[0][k] : e2a[j - m - 1][0][k]);
    for (j = 0; j < m; j++, p += 16)
        memcpy(p, dg[j][0], 16);
    memcpy(p, rest[0], 16), p += 16;
    return rc == 0 && slen && (size_t)(p - tax_wit[t]) == TAX_WIT_BYTES(t);
}

/* every form, from the test RNG reseeded here (state saved and restored, so no other setup moves); 0 on a failure */
static int setup_tax(void) {
    const uint64_t xs0 = xs;
    int ok = 1;
    xs = 0x7E57AB1E7A8F0001ULL;
    for (unsigned i = 0; i < 5; i++)
        keygen(&KTX[i]);
    for (unsigned t = 0; t < 8; t++)
        ok &= tax_build(t);
    xs = xs0;
    return ok;
}

#endif
