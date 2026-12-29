/*
 * P6-SV differential test: the generic verifier (pqz_verify, the reference) against the specialised one
 * (pqz_verify_fast) on honest and mutated proofs of R_REG, R_TX, R_BURN, R_DS, R_DR, R_TX0, every R_TXM shape (op
 * 7, P6-ANON L2), R_TXS / R_TXS0 (op 1 under PQZL_SPLIT_ID, three-key spec K3-0004), R_TX_TAX and the forms of ops 18 and
 * 19 (the second auditor). Every case must get the same
 * accept / reject from both. Deterministic: everything derives from the seed argument.
 *
 *   pqz_sv_diff [n_reg] [n_tx] [muts] [seed] [fuzz] [n_burn] [n_ds] [n_dr] [n_tx0] [n_txm] [n_txs]
 *     n_*           honest proofs per relation, each on a fresh statement (new keys, amounts, fee); n_burn,
 *                   n_ds, n_dr, n_tx0 and n_txs (each of R_TXS, R_TXS0) default to n_tx; n_txm (per R_TXM shape) to 0;
 *                   each form of R_TX_TAX and of ops 18 and 19 one proof of the bench's statement when n_tx > 0
 *   PQZ_ARENA_MB    arena size (default 768 MiB)
 *     muts          rounds of the mutation list per proof (each round runs every kind once)
 *     fuzz          random multi-edit mutations per proof
 *
 * Prints JSON lines (per kind: cases, accepted by the generic verifier, mismatches; timing of the fast verifier)
 * and exits 1 on any mismatch. Built by build.sh native with the test hooks (pqz_test_mutate re-encodes a decoded
 * proof with one field changed; pqz_sv_test_prg checks the fast verifier's PRG against LaZer's).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "pqz.h"

int pqz_test_mutate(uint8_t op, const uint8_t *proof, size_t len, unsigned kind, uint64_t r1, uint64_t r2, uint8_t *out,
                    size_t *outlen);
int pqz_sv_test_prg(unsigned iters);
extern uint8_t pqz_test_last_ex[64]; /* hook: the seeds of the last pqz_prove */
void pqz_prover_seeds(uint8_t ex[64], const uint8_t rnd32[32], const uint8_t *wit, size_t wit_len,
                      const uint8_t hash0[32]);
void pqz_stmt_hash(uint8_t h[32], uint8_t op, const uint8_t *stmt, size_t len);
size_t pqz_arena_used(void);
size_t pqz_arena_peak(void);
void pqz_arena_peak_reset(void);

#define ARENA_BYTES ((size_t)768 << 20)
#define Q PQZ_Q

static uint64_t xs;
static uint64_t rnd(void) {
    xs ^= xs >> 12, xs ^= xs << 25, xs ^= xs >> 27;
    return xs * 2685821657736338717ULL;
}
static int cbd(int eta) {
    int a = 0, b = 0;
    uint64_t r = rnd();
    for (int i = 0; i < eta; i++)
        a += (r >> i) & 1, b += (r >> (32 + i)) & 1;
    return a - b;
}
static void short8(int8_t *x, unsigned n, int eta, int64_t bound) {
    int64_t s;
    do {
        s = 0;
        for (unsigned i = 0; i < n; i++)
            x[i] = (int8_t)cbd(eta), s += x[i] * x[i];
    } while (s > bound * bound);
}
static void short16(int16_t *x, unsigned n, int eta, int64_t bound) {
    int64_t s;
    do {
        s = 0;
        for (unsigned i = 0; i < n; i++)
            x[i] = (int16_t)cbd(eta), s += x[i] * x[i];
    } while (s > bound * bound);
}
static void le16(uint8_t *p, int16_t v) { p[0] = (uint8_t)v, p[1] = (uint8_t)((uint16_t)v >> 8); }
static void digits(uint8_t m[16], uint64_t x) {
    for (int i = 0; i < 16; i++)
        m[i] = (uint8_t)((x >> (4 * i)) & 15);
}
typedef struct {
    int8_t s[PQZ_N];
    int16_t e[PQZ_N];
    uint8_t pk[PQZ_POLYVEC_BYTES];
} key_t_;
static void keygen(key_t_ *k) {
    short8(k->s, PQZ_N, 1, PQZ_BETA_S);
    short16(k->e, PQZ_N, 20, PQZ_BETA_E);
    pqz_keypair_from_secret(k->s, k->e, k->pk);
}

static uint8_t reg_stmt[PQZ_REG_STMT_BYTES], reg_wit[PQZ_REG_WIT_BYTES];
static uint8_t tx_stmt[PQZ_TX_STMT_BYTES], tx_wit[PQZ_TX_WIT_BYTES];
static uint8_t tx0_stmt[PQZ_TX0_STMT_BYTES], tx0_wit[PQZ_TX0_WIT_BYTES];
static uint8_t burn_stmt[PQZ_BURN_STMT_BYTES], burn_wit[PQZ_BURN_WIT_BYTES];
static uint8_t ds_stmt[PQZ_DISC_STMT_BYTES], ds_wit[PQZ_DS_WIT_BYTES];
static uint8_t dr_stmt[PQZ_DISC_STMT_BYTES], dr_wit[PQZ_DR_WIT_BYTES];
static uint8_t txs_stmt[PQZ_TXS_STMT_BYTES], txs_wit[PQZ_TXS_WIT_BYTES];
static uint8_t txs0_stmt[PQZ_TXS0_STMT_BYTES], txs0_wit[PQZ_TXS0_WIT_BYTES];

/* R_TXM (op 7) shapes, relation 6 + t: as pqz_bench's TXB */
static const struct {
    unsigned m, a, lg;
} TXD[] = {
    {1, 1, 0},  {2, 1, 1},  {4, 1, 2}, {8, 1, 3}, {1, 0, 0}, {2, 0, 1}, {4, 0, 2}, {8, 0, 3},
#ifdef PQZ_TXM_OVERSIZE
    {16, 1, 4}, {16, 0, 4},
#endif
};
#define NTXD (int)(sizeof TXD / sizeof TXD[0])
#define TXM_ST_MAX PQZ_TXM_STMT_BYTES(PQZ_TXM_MAX_LEGS, 1)
static uint8_t txm_stmt[NTXD][TXM_ST_MAX], txm_wit[NTXD][PQZ_TXM_WIT_BYTES(PQZ_TXM_MAX_LEGS, 1)];
static char txm_name[NTXD][16];

#define TXS_REL (6 + NTXD)    /* R_TXS, then R_TXS0 (as pqz_bench's order) */
#define TAX_REL0 (8 + NTXD)   /* the eight forms of R_TX_TAX (op 16), on the bench's honest statements */
#define AUD2_REL0 (16 + NTXD) /* the forms of ops 18 and 19, on the bench's honest statements */
#define AUD2_ONE(...) +1
#define NREL                                                                                                           \
    (AUD2_REL0 PQZ_AUD2_FORMS(                                                                                         \
        AUD2_ONE)) /* R_TX0 is op 1 with the 66,560-byte statement: relations are named by index, not by op */
static const char *RN[NREL] = {"R_REG", "R_TX", "R_BURN", "R_DS", "R_DR", "R_TX0"};
static uint8_t OPS[NREL] = {PQZ_OP_REGISTER,        PQZ_OP_TRANSFER,          PQZ_OP_BURN,
                            PQZ_OP_DISCLOSE_SENDER, PQZ_OP_DISCLOSE_RECEIVER, PQZ_OP_TRANSFER};
/* the relation code of pqz_test_mutate: the op, PQZ_REL_TX0 or PQZ_REL_TXM (pqz_int.h) */
static uint8_t MOP[NREL] = {PQZ_OP_REGISTER,        PQZ_OP_TRANSFER,          PQZ_OP_BURN,
                            PQZ_OP_DISCLOSE_SENDER, PQZ_OP_DISCLOSE_RECEIVER, 0x81};
static uint8_t *STMT[NREL] = {reg_stmt, tx_stmt, burn_stmt, ds_stmt, dr_stmt, tx0_stmt};
static size_t STLEN[NREL] = {sizeof reg_stmt, sizeof tx_stmt, sizeof burn_stmt,
                             sizeof ds_stmt,  sizeof dr_stmt, sizeof tx0_stmt};
static const uint8_t *WIT[NREL] = {reg_wit, tx_wit, burn_wit, ds_wit, dr_wit, tx0_wit};
static size_t WLEN[NREL] = {sizeof reg_wit, sizeof tx_wit, sizeof burn_wit,
                            sizeof ds_wit,  sizeof dr_wit, sizeof tx0_wit};
/* first coefficient byte of the polynomial part of each statement, and its length in coefficients */
static size_t POLY0[NREL] = {PQZ_PREFIX_BYTES + 32, PQZ_HEADER_BYTES, PQZ_HEADER_BYTES,
                             PQZ_DISC_PK,           PQZ_DISC_PK,      PQZ_HEADER_BYTES};
static size_t NCOEF[NREL] = {PQZ_N,
                             (PQZ_TX_STMT_BYTES - PQZ_HEADER_BYTES) / 8,
                             (PQZ_BURN_STMT_BYTES - PQZ_HEADER_BYTES) / 8,
                             (PQZ_DISC_STMT_BYTES - PQZ_DISC_PK) / 8,
                             (PQZ_DISC_STMT_BYTES - PQZ_DISC_PK) / 8,
                             (PQZ_TX0_STMT_BYTES - PQZ_HEADER_BYTES) / 8};
static void be8(uint8_t *p, uint64_t v) {
    for (int b = 7; b >= 0; b--)
        *p++ = (uint8_t)(v >> (8 * b));
}
#define TAX_KEY key_t_
#include "pqz_aud2_fx.h"
#include "pqz_stack.h"
#include "pqz_tax_fx.h"
static void txm_tables(void) {
    for (int t = 0; t < NTXD; t++) {
        const int rel = 6 + t;
        snprintf(txm_name[t], sizeof txm_name[t], "R_TXM%u%s", TXD[t].m, TXD[t].a ? "" : "_0");
        RN[rel] = txm_name[t], OPS[rel] = PQZ_OP_TRANSFER_MULTI;
        MOP[rel] = (uint8_t)(0x70 | TXD[t].a << 3 | TXD[t].lg); /* PQZ_REL_TXM (pqz_int.h) */
        STMT[rel] = txm_stmt[t], STLEN[rel] = PQZ_TXM_STMT_BYTES(TXD[t].m, TXD[t].a);
        WIT[rel] = txm_wit[t], WLEN[rel] = PQZ_TXM_WIT_BYTES(TXD[t].m, TXD[t].a);
        POLY0[rel] = PQZ_HEADER_BYTES, NCOEF[rel] = (STLEN[rel] - PQZ_HEADER_BYTES) / 8;
    }
    for (int a = 1; a >= 0; a--) /* R_TXS (a = 1), R_TXS0: codes PQZ_REL_TXS / PQZ_REL_TXS0 (pqz_int.h) */
    {
        const int rel = TXS_REL + 1 - a;
        RN[rel] = a ? "R_TXS" : "R_TXS0", OPS[rel] = PQZ_OP_TRANSFER, MOP[rel] = (uint8_t)(a ? 0x41 : 0xc1);
        STMT[rel] = a ? txs_stmt : txs0_stmt, STLEN[rel] = a ? sizeof txs_stmt : sizeof txs0_stmt;
        WIT[rel] = a ? txs_wit : txs0_wit, WLEN[rel] = a ? sizeof txs_wit : sizeof txs0_wit;
        POLY0[rel] = PQZ_HEADER_BYTES, NCOEF[rel] = (STLEN[rel] - PQZ_HEADER_BYTES) / 8;
    }
    for (int t = 0; t < 8; t++) {
        const int rel = TAX_REL0 + t;
        RN[rel] = TAX_NAME[t], OPS[rel] = PQZ_OP_TRANSFER_TAX, MOP[rel] = TAX_CODE[t];
        STMT[rel] = tax_stmt[t], STLEN[rel] = TAX_STLEN[t], WIT[rel] = tax_wit[t],
        WLEN[rel] = TAX_WIT_BYTES((unsigned)t);
        POLY0[rel] = PQZ_HEADER_BYTES + PQZ_TAX_BLOCK_BYTES, NCOEF[rel] = (STLEN[rel] - POLY0[rel]) / 8;
    }
    for (int t = 0; t < NAUD2X; t++) {
        const int rel = AUD2_REL0 + t;
        RN[rel] = AUD2X[t].name, OPS[rel] = AUD2X[t].op, MOP[rel] = AUD2X[t].code;
        STMT[rel] = aud2_stmt[t], STLEN[rel] = AUD2X[t].stmt, WIT[rel] = aud2_wit[t], WLEN[rel] = AUD2_WLEN(t);
        POLY0[rel] = PQZ_HEADER_BYTES + (AUD2X[t].op == PQZ_OP_TRANSFER_AUD2 ? 32 : PQZ_TAX_BLOCK_BYTES);
        NCOEF[rel] = (STLEN[rel] - POLY0[rel]) / 8;
    }
}
static const uint8_t PSID[32] = PQZ_PROOF_SYSTEM_ID;             /* statement bytes 32..63 (hashed only) */
static const uint8_t PSID_SPLIT[32] = PQZ_PROOF_SYSTEM_SPLIT_ID; /* R_TXS / R_TXS0 */

/* a fresh R_REG statement: new key, message, prefix byte */
static void make_reg(void) {
    static key_t_ K;
    keygen(&K);
    memset(reg_stmt, (int)(rnd() & 255), PQZ_PREFIX_BYTES);
    memcpy(reg_stmt + 32, PSID, 32);
    for (int i = 0; i < 32; i++)
        reg_stmt[PQZ_PREFIX_BYTES + i] = (uint8_t)rnd();
    memcpy(reg_stmt + PQZ_PREFIX_BYTES + 32, K.pk, PQZ_POLYVEC_BYTES);
    for (int j = 0; j < PQZ_N; j++)
        reg_wit[j] = (uint8_t)K.s[j], le16(reg_wit + PQZ_N + 2 * j, K.e[j]);
}

/* a fresh R_TX statement (as pqz_bench.c setup): new keys, balance, amount, fee; and the R_TX0 statement of the same
   transfer without the auditor (no pk_a, v_a, e2_a; auditorOn 0) */
static void make_tx(void) {
    static key_t_ KF, KT, KA;
    keygen(&KF), keygen(&KT), keygen(&KA);
    const uint64_t B = rnd() % ((uint64_t)1 << 48), fee = rnd() % 4096 % (B + 1), v = rnd() % (B - fee + 1),
                   bp = B - v - fee;
    static int8_t r[PQZ_N], r0[PQZ_N];
    static int16_t e1[PQZ_N], e10[PQZ_N], e2[3][16], e20[1][16];
    static uint8_t uT[PQZ_POLYVEC_BYTES], vT[1][PQZ_V_BYTES], u[PQZ_POLYVEC_BYTES], vs[3][PQZ_V_BYTES];
    uint8_t mT[1][16], m[3][16];
    short8(r0, PQZ_N, 1, PQZ_BETA_S), short16(e10, PQZ_N, 20, PQZ_BETA_E), short16(e20[0], 16, 20, 64);
    digits(mT[0], B);
    const uint8_t *pkf[1] = {KF.pk};
    pqz_encrypt(pkf, 1, (const uint8_t (*)[16])mT, r0, e10, (const int16_t (*)[16])e20, uT, vT);
    short8(r, PQZ_N, 1, PQZ_BETA_S), short16(e1, PQZ_N, 20, PQZ_BETA_E);
    for (int k = 0; k < 3; k++)
        short16(e2[k], 16, 20, 64);
    digits(m[0], v), digits(m[1], bp), digits(m[2], v);
    const uint8_t *pks[3] = {KT.pk, KF.pk, KA.pk};
    pqz_encrypt(pks, 3, (const uint8_t (*)[16])m, r, e1, (const int16_t (*)[16])e2, u, vs);

    uint8_t *p = tx_stmt; /* header (pq-zero-knowledge.md §7.7): random bytes, proofSystemId, fee word, amount word 0,
                           auditorOn 1 (P6e R6) */
    for (int i = 0; i < PQZ_HEADER_BYTES; i++)
        p[i] = (uint8_t)rnd();
    memcpy(p + 32, PSID, 32);
    memset(p + PQZ_HDR_FEE, 0, 64);
    be8(p + PQZ_HDR_FEE + 24, fee);
    memset(p + PQZ_HDR_AUDITOR_ON, 0, 32);
    p[PQZ_HDR_AUDITOR_ON + 31] = 1;
    memset(p + PQZ_HDR_SALT, 0, 16), memset(p + PQZ_HDR_RECIPIENT, 0, 32); /* canonical (P6e D15) */
    p += PQZ_HEADER_BYTES;
    memcpy(p, KF.pk, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    memcpy(p, KT.pk, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    memcpy(p, KA.pk, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    memcpy(p, uT, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    memcpy(p, vT[0], PQZ_V_BYTES), p += PQZ_V_BYTES;
    memcpy(p, u, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    for (int k = 0; k < 3; k++)
        memcpy(p, vs[k], PQZ_V_BYTES), p += PQZ_V_BYTES;

    p = tx_wit;
    for (int j = 0; j < PQZ_N; j++)
        p[j] = (uint8_t)KF.s[j];
    p += PQZ_N;
    for (int j = 0; j < PQZ_N; j++)
        le16(p + 2 * j, KF.e[j]);
    p += 2 * PQZ_N;
    for (int j = 0; j < PQZ_N; j++)
        p[j] = (uint8_t)r[j];
    p += PQZ_N;
    for (int j = 0; j < PQZ_N; j++)
        le16(p + 2 * j, e1[j]);
    p += 2 * PQZ_N;
    for (int k = 0; k < 3; k++)
        for (int j = 0; j < 16; j++)
            le16(p + 32 * k + 2 * j, e2[k][j]);
    p += 96;
    for (int i = 0; i < 16; i++)
        p[i] = m[0][i], p[16 + i] = m[1][i];

    memcpy(tx0_stmt, tx_stmt, PQZ_HEADER_BYTES);
    tx0_stmt[PQZ_HDR_AUDITOR_ON + 31] = 0;
    p = tx0_stmt + PQZ_HEADER_BYTES;
    memcpy(p, KF.pk, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    memcpy(p, KT.pk, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    memcpy(p, uT, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    memcpy(p, vT[0], PQZ_V_BYTES), p += PQZ_V_BYTES;
    memcpy(p, u, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    memcpy(p, vs[0], PQZ_V_BYTES), p += PQZ_V_BYTES;
    memcpy(p, vs[1], PQZ_V_BYTES);
    memcpy(tx0_wit, tx_wit, (6 * PQZ_N) + 64);                         /* s_f, e_f, r, e1, e2_t, e2_f */
    memcpy(tx0_wit + (6 * PQZ_N) + 64, tx_wit + (6 * PQZ_N) + 96, 32); /* d, d' */
}

/* the R_TXS (a = 1) or R_TXS0 statement of make_tx's transfer (as pqz_bench.c setup_txs): R_TX's / R_TX0's statement
   under PQZL_SPLIT_ID with the sender's own v_f and u_f under fresh (r_f, e1_f, e2_f); the leg is R_TX's */
static int make_txs(int a) {
    static int8_t rf[PQZ_N];
    static int16_t e1f[PQZ_N], e2f[1][16];
    static uint8_t uf[PQZ_POLYVEC_BYTES], vf[1][PQZ_V_BYTES];
    const uint8_t *pkf[1] = {tx_stmt + PQZ_HEADER_BYTES};
    uint8_t md[1][16];
    const size_t W6 = 6 * PQZ_N, VF = PQZ_HEADER_BYTES + 4 * PQZ_POLYVEC_BYTES + PQZ_V_BYTES + PQZ_POLYVEC_BYTES +
                                      PQZ_V_BYTES; /* v_f in R_TX's statement */
    short8(rf, PQZ_N, 1, PQZ_BETA_S), short16(e1f, PQZ_N, 20, PQZ_BETA_E), short16(e2f[0], 16, 20, 64);
    memcpy(md[0], tx_wit + W6 + 96 + 16, 16); /* d' */
    int rc = pqz_encrypt(pkf, 1, (const uint8_t (*)[16])md, rf, e1f, (const int16_t (*)[16])e2f, uf, vf);
    uint8_t *st = a ? txs_stmt : txs0_stmt, *p = a ? txs_wit : txs0_wit;
    const uint8_t *base = a ? tx_stmt : tx0_stmt;
    const size_t bl = a ? sizeof tx_stmt : sizeof tx0_stmt;
    memcpy(st, base, bl);
    memcpy(st + 32, PSID_SPLIT, 32);
    memcpy(st + VF - (a ? 0 : PQZ_POLYVEC_BYTES), vf[0], PQZ_V_BYTES);
    memcpy(st + bl, uf, PQZ_POLYVEC_BYTES);
    /* witness: s_f || e_f || r || e1 || r_f || e1_f || e2_t || e2_f || [e2_a] || d || d' */
    memcpy(p, tx_wit, W6), p += W6;
    for (int j = 0; j < PQZ_N; j++)
        p[j] = (uint8_t)rf[j];
    p += PQZ_N;
    for (int j = 0; j < PQZ_N; j++)
        le16(p + 2 * j, e1f[j]);
    p += 2 * PQZ_N;
    memcpy(p, tx_wit + W6, 32), p += 32;
    for (int j = 0; j < 16; j++)
        le16(p + 2 * j, e2f[0][j]);
    p += 32;
    if (a)
        memcpy(p, tx_wit + W6 + 64, 32), p += 32;
    memcpy(p, tx_wit + W6 + 96, 32);
    return rc == 0;
}

/* a fresh R_BURN statement: new key, balance in T, amount, fee; fresh (r, e1, e2_f) for the new balance; random
   header bytes except the fee and amount words */
static void make_burn(void) {
    static key_t_ KF;
    keygen(&KF);
    const uint64_t B = rnd() % ((uint64_t)1 << 48), fee = rnd() % 4096 % (B + 1), v = rnd() % (B - fee + 1),
                   bp = B - v - fee;
    static int8_t r[PQZ_N], r0[PQZ_N];
    static int16_t e1[PQZ_N], e10[PQZ_N], e2[1][16], e20[1][16];
    static uint8_t uT[PQZ_POLYVEC_BYTES], vT[1][PQZ_V_BYTES], u[PQZ_POLYVEC_BYTES], vf[1][PQZ_V_BYTES];
    uint8_t mT[1][16], m[1][16];
    const uint8_t *pkf[1] = {KF.pk};
    short8(r0, PQZ_N, 1, PQZ_BETA_S), short16(e10, PQZ_N, 20, PQZ_BETA_E), short16(e20[0], 16, 20, 64);
    digits(mT[0], B);
    pqz_encrypt(pkf, 1, (const uint8_t (*)[16])mT, r0, e10, (const int16_t (*)[16])e20, uT, vT);
    short8(r, PQZ_N, 1, PQZ_BETA_S), short16(e1, PQZ_N, 20, PQZ_BETA_E), short16(e2[0], 16, 20, 64);
    digits(m[0], bp);
    pqz_encrypt(pkf, 1, (const uint8_t (*)[16])m, r, e1, (const int16_t (*)[16])e2, u, vf);
    uint8_t *p = burn_stmt;
    for (int i = 0; i < PQZ_HEADER_BYTES; i++)
        p[i] = (uint8_t)rnd();
    memcpy(p + 32, PSID, 32);
    memset(p + PQZ_HDR_FEE, 0, 64);
    be8(p + PQZ_HDR_FEE + 24, fee), be8(p + PQZ_HDR_AMOUNT + 24, v);
    memset(p + PQZ_HDR_SALT, 0, 32); /* burn salt 0, toUA 0, auditorOn 0 (P6e D15) */
    memset(p + PQZ_HDR_TO_UA, 0, 32), memset(p + PQZ_HDR_AUDITOR_ON, 0, 32);
    p += PQZ_HEADER_BYTES;
    memcpy(p, KF.pk, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    memcpy(p, uT, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    memcpy(p, vT[0], PQZ_V_BYTES), p += PQZ_V_BYTES;
    memcpy(p, u, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    memcpy(p, vf[0], PQZ_V_BYTES);
    p = burn_wit;
    for (int j = 0; j < PQZ_N; j++)
        p[j] = (uint8_t)KF.s[j], le16(p + PQZ_N + 2 * j, KF.e[j]);
    p += (3 * PQZ_N);
    for (int j = 0; j < PQZ_N; j++)
        p[j] = (uint8_t)r[j], le16(p + PQZ_N + 2 * j, e1[j]);
    p += (3 * PQZ_N);
    for (int j = 0; j < 16; j++)
        le16(p + 2 * j, e2[0][j]);
    memcpy(p + 32, m[0], 16);
}

/* fresh R_DS and R_DR statements (same transfer leg): new receiver key, amount, (r, e1, e2_t), random header */
static void make_disc(void) {
    static key_t_ KT;
    static int8_t r[PQZ_N];
    static int16_t e1[PQZ_N], e2[1][16];
    static uint8_t u[PQZ_POLYVEC_BYTES], vt[1][PQZ_V_BYTES];
    uint8_t m[1][16];
    keygen(&KT);
    const uint64_t v = rnd() >> (rnd() % 64);
    const uint8_t *pkt[1] = {KT.pk};
    short8(r, PQZ_N, 1, PQZ_BETA_S), short16(e1, PQZ_N, 20, PQZ_BETA_E), short16(e2[0], 16, 20, 64);
    digits(m[0], v);
    pqz_encrypt(pkt, 1, (const uint8_t (*)[16])m, r, e1, (const int16_t (*)[16])e2, u, vt);
    for (int k = 0; k < 2; k++) {
        uint8_t *st = k ? dr_stmt : ds_stmt;
        for (int i = 0; i < PQZ_DISC_PK; i++)
            st[i] = (uint8_t)rnd();
        memcpy(st + 32, PSID, 32);
        memset(st + PQZ_DISC_AMOUNT, 0, 64);
        be8(st + PQZ_DISC_AMOUNT + 24, v);
        st[PQZ_DISC_KIND + 31] = (uint8_t)(k ? 1 + rnd() % 2 : 0); /* kind word: SENDER_S 0, RECEIVER_X 1, AUDITOR 2 */
        memcpy(st + PQZ_DISC_PK, KT.pk, PQZ_POLYVEC_BYTES);
        memcpy(st + PQZ_DISC_PK + PQZ_POLYVEC_BYTES, u, PQZ_POLYVEC_BYTES);
        memcpy(st + PQZ_DISC_PK + 2 * PQZ_POLYVEC_BYTES, vt[0], PQZ_V_BYTES);
    }
    for (int j = 0; j < PQZ_N; j++)
        ds_wit[j] = (uint8_t)r[j], le16(ds_wit + PQZ_N + 2 * j, e1[j]);
    for (int j = 0; j < 16; j++)
        le16(ds_wit + (3 * PQZ_N) + 2 * j, e2[0][j]);
    for (int j = 0; j < PQZ_N; j++)
        dr_wit[j] = (uint8_t)KT.s[j], le16(dr_wit + PQZ_N + 2 * j, KT.e[j]);
}

/* a fresh R_TXM statement of shape t (pqz.h layout): new keys; balance, fee (0 one time in four); each leg real with
   probability 1/2 (else a decoy, amount 0), the amounts summing to at most balance - fee; random (r_g, e1_g) per
   group, e2 per leg, v_f and auditor copy; random header bytes except fee, amount 0, M, auditorOn, the salt form */
static void make_txm(int t) {
    const unsigned m = TXD[t].m, a = TXD[t].a, G = PQZ_TXM_GROUPS(m, a), lpg = PQZ_TXM_LPG(a);
#define MAXG_ PQZ_TXM_GROUPS(PQZ_TXM_MAX_LEGS, 1)
    static key_t_ KF, KR[PQZ_TXM_MAX_LEGS], KA;
    static int8_t r[MAXG_][PQZ_N], r0[PQZ_N];
    static int16_t e1[MAXG_][PQZ_N], e10[PQZ_N], e20[1][16], e2[PQZ_TXM_MAX_LEGS][16], e2f[1][16],
        e2a[PQZ_TXM_MAX_LEGS][16];
    static uint8_t uT[PQZ_POLYVEC_BYTES], vT[1][PQZ_V_BYTES], u[MAXG_][PQZ_POLYVEC_BYTES], ut[PQZ_POLYVEC_BYTES];
    static uint8_t v[PQZ_TXM_MAX_LEGS][PQZ_V_BYTES], vf[1][PQZ_V_BYTES], va[PQZ_TXM_MAX_LEGS][PQZ_V_BYTES];
    uint8_t mT[1][16], dg[PQZ_TXM_MAX_LEGS][16], dp[1][16];
    unsigned j, g;
    keygen(&KF), keygen(&KA);
    for (j = 0; j < m; j++)
        keygen(&KR[j]);
    const uint64_t B = rnd() % ((uint64_t)1 << 48), fee = rnd() % 4 == 0 ? 0 : rnd() % 4096 % (B + 1);
    uint64_t left = B - fee;
    for (j = 0; j < m; j++) {
        const uint64_t aj = rnd() & 1 ? rnd() % (left / 2 + 1) : 0;
        digits(dg[j], aj), left -= aj;
    }
    digits(dp[0], left);
    const uint8_t *pkf[1] = {KF.pk}, *pka[1] = {KA.pk};
    short8(r0, PQZ_N, 1, PQZ_BETA_S), short16(e10, PQZ_N, 20, PQZ_BETA_E), short16(e20[0], 16, 20, 64);
    digits(mT[0], B);
    pqz_encrypt(pkf, 1, (const uint8_t (*)[16])mT, r0, e10, (const int16_t (*)[16])e20, uT, vT);
    for (g = 0; g < G; g++)
        short8(r[g], PQZ_N, 1, PQZ_BETA_S), short16(e1[g], PQZ_N, 20, PQZ_BETA_E);
    for (j = 0; j < m; j++) {
        const uint8_t *pk1[1] = {KR[j].pk};
        short16(e2[j], 16, 20, 64), short16(e2a[j], 16, 20, 64);
        const unsigned g_ = j / lpg;
        const uint8_t win[1] = {(uint8_t)(j % lpg)}; /* the auditor copy's window (R0-1) */
        pqz_encrypt(pk1, 1, (const uint8_t (*)[16])dg[j], r[g_], e1[g_], (const int16_t (*)[16])e2[j], u[g_], &v[j]);
        if (a)
            pqz_encrypt_win(pka, 1, win, (const uint8_t (*)[16])dg[j], r[g_], e1[g_], (const int16_t (*)[16])e2a[j], ut,
                            &va[j]);
    }
    short16(e2f[0], 16, 20, 64);
    pqz_encrypt(pkf, 1, (const uint8_t (*)[16])dp, r[0], e1[0], (const int16_t (*)[16])e2f, ut, vf);

    uint8_t *p = txm_stmt[t];
    for (int i = 0; i < PQZ_HEADER_BYTES; i++)
        p[i] = (uint8_t)rnd();
    memcpy(p + 32, PSID, 32);
    memset(p + PQZ_HDR_FEE, 0, 64), be8(p + PQZ_HDR_FEE + 24, fee);
    memset(p + PQZ_HDR_LEGS, 0, 32), p[PQZ_HDR_LEGS + 31] = (uint8_t)m;
    memset(p + PQZ_HDR_AUDITOR_ON, 0, 32), p[PQZ_HDR_AUDITOR_ON + 31] = (uint8_t)a;
    memset(p + PQZ_HDR_SALT, 0, 16);
    p += PQZ_HEADER_BYTES;
    memcpy(p, KF.pk, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    for (j = 0; j < m; j++)
        memcpy(p, KR[j].pk, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    if (a)
        memcpy(p, KA.pk, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    memcpy(p, uT, PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    memcpy(p, vT[0], PQZ_V_BYTES), p += PQZ_V_BYTES;
    for (g = 0; g < G; g++)
        memcpy(p, u[g], PQZ_POLYVEC_BYTES), p += PQZ_POLYVEC_BYTES;
    for (j = 0; j < m; j++)
        memcpy(p, v[j], PQZ_V_BYTES), p += PQZ_V_BYTES;
    memcpy(p, vf[0], PQZ_V_BYTES), p += PQZ_V_BYTES;
    for (j = 0; j < m && a; j++)
        memcpy(p, va[j], PQZ_V_BYTES), p += PQZ_V_BYTES;

    p = txm_wit[t];
    for (int k = 0; k < PQZ_N; k++)
        p[k] = (uint8_t)KF.s[k], le16(p + PQZ_N + 2 * k, KF.e[k]);
    p += (3 * PQZ_N);
    for (g = 0; g < G; g++, p += (3 * PQZ_N))
        for (int k = 0; k < PQZ_N; k++)
            p[k] = (uint8_t)r[g][k], le16(p + PQZ_N + 2 * k, e1[g][k]);
    for (j = 0; j < m; j++, p += 32)
        for (int k = 0; k < 16; k++)
            le16(p + 2 * k, e2[j][k]);
    for (int k = 0; k < 16; k++)
        le16(p + 2 * k, e2f[0][k]);
    p += 32;
    for (j = 0; j < m && a; j++, p += 32)
        for (int k = 0; k < 16; k++)
            le16(p + 2 * k, e2a[j][k]);
    for (j = 0; j < m; j++, p += 16)
        memcpy(p, dg[j], 16);
    memcpy(p, dp[0], 16);
}

/* ---------------------------------------------------------------- bookkeeping */

static const char *KIND[] = {
    "honest",         "reencode",   "bitflip",    "byte_set",    "random_bytes", "truncate",
    "extend",         "stmt_coeff", "stmt_oob",   "stmt_prefix", "stmt_scalar",  "other_proof",
    "bench_k4_unary", "m_swap_z1",  "m_swap_z21", "m_swap_z3z4", "m_z1_pm1",     "m_z1_large",
    "m_z4_bound",     "m_z3_large", "m_h",        "m_hint",      "m_c",          "m_tB",
    "m_tA1",          "m_z21_pm1",  "m_swap_h",   "stmt_legs",   "stmt_auditor", "fuzz",
};
#define NK (int)(sizeof KIND / sizeof KIND[0])
#define K_M0 13 /* first decoded-field kind = pqz_test_mutate kind 0 */
static long cases[NREL][NK], acc_gen[NREL][NK], mism[NREL][NK];
static double *tf[NREL][2]; /* fast verify ms: [rel][0 honest, 1 adversarial] */
static size_t ntf[NREL][2];

static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}

#define K_AUD (NK - 2) /* stmt_auditor: the auditorOn word of R_TX / R_TX0 / R_TXM changed (P6e R6), must be rejected */
#define K_LEGS (NK - 3) /* stmt_legs: R_TXM's M word (P6-ANON R4) or R_TX_TAX's rule block changed, must be rejected */
static long aud_accepted; /* accepts of stmt_auditor / stmt_legs cases by either verifier (must be 0) */

static void check(int kind, int rel, const uint8_t *st, size_t stlen, const uint8_t *pf, size_t len) {
    const uint8_t op = OPS[rel];
    int a = pqz_verify(op, st, stlen, pf, len);
    double t0 = now_ms();
    int b = pqz_verify_fast(op, st, stlen, pf, len);
    double t = now_ms() - t0;
    if (kind == K_AUD || kind == K_LEGS)
        aud_accepted += a | b;
    tf[rel][kind != 0][ntf[rel][kind != 0]++] = t;
    cases[rel][kind]++;
    acc_gen[rel][kind] += a;
    if (a != b) {
        mism[rel][kind]++;
        printf("{\"mismatch\": \"%s\", \"rel\": \"%s\", \"generic\": %d, \"fast\": %d, \"len\": %zu}\n", KIND[kind],
               RN[rel], a, b, len);
        fflush(stdout);
    }
}

static int cmpd(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : x > y;
}
static void stats(const char *name, double *v, size_t n) {
    if (n == 0)
        return;
    qsort(v, n, sizeof(double), cmpd);
    printf("{\"timing\": \"%s\", \"n\": %zu, \"p50_ms\": %.3f, \"p99_ms\": %.3f, \"max_ms\": %.3f}\n", name, n,
           v[n / 2], v[(size_t)(0.99 * (n - 1))], v[n - 1]);
}

static uint8_t pf[PQZ_MAX_PROOF_AUD2 + 64], bad[PQZ_MAX_PROOF_AUD2 + 64], prev[NREL][PQZ_MAX_PROOF_AUD2];
static size_t prevlen[NREL];
static uint8_t st2[TXM_ST_MAX > AUD2_ST_MAX ? TXM_ST_MAX : AUD2_ST_MAX]; /* the longest statement */

static void mutate_round(int rel, const uint8_t *st, size_t stlen, size_t len, int fuzz) {
    const uint8_t op = OPS[rel];
    const int aud2 = op == PQZ_OP_TRANSFER_AUD2 || op == PQZ_OP_TRANSFER_TAX_AUD2;
    size_t n;
    /* byte level */
    memcpy(bad, pf, len);
    uint64_t bit = rnd() % (8 * len);
    bad[bit / 8] ^= (uint8_t)(1u << (bit % 8));
    check(2, rel, st, stlen, bad, len);
    memcpy(bad, pf, len);
    bad[rnd() % len] = (uint8_t)rnd();
    check(3, rel, st, stlen, bad, len);
    for (size_t i = 0; i < len; i++)
        bad[i] = (uint8_t)rnd();
    check(4, rel, st, stlen, bad, len);
    memcpy(bad, pf, len);
    check(5, rel, st, stlen, bad, rnd() & 1 ? len - 1 - rnd() % 64 : rnd() % len);
    memcpy(bad, pf, len);
    n = 1 + rnd() % 16;
    for (size_t i = 0; i < n; i++)
        bad[len + i] = rnd() & 1 ? 0 : (uint8_t)rnd();
    check(6, rel, st, stlen, bad, len + n);
    /* statement */
    memcpy(st2, st, stlen);
    size_t off = POLY0[rel] + 8 * (rnd() % NCOEF[rel]);
    uint64_t v = 0;
    for (int b = 0; b < 8; b++)
        v = (v << 8) | st2[off + b];
    v = v < Q ? (v + 1 + rnd() % 7) % Q : v;
    for (int b = 7; b >= 0; b--)
        st2[off + b] = (uint8_t)v, v >>= 8;
    check(7, rel, st2, stlen, pf, len);
    memcpy(st2, st, stlen);
    v = Q + rnd() % 1000;
    for (int b = 7; b >= 0; b--)
        st2[off + b] = (uint8_t)v, v >>= 8;
    check(8, rel, st2, stlen, pf, len);
    memcpy(st2, st, stlen);
    st2[rnd() % PQZ_PREFIX_BYTES] ^= (uint8_t)(1 + rnd() % 255);
    check(9, rel, st2, stlen, pf, len);
    if (op != PQZ_OP_REGISTER) /* the public scalars, be32 words (1 in 4 times a high byte set: non-canonical): R_TX /
                                 R_TX0 fee, R_BURN fee / amount, disclosure amount */
    {
        memcpy(st2, st, stlen);
        size_t w = op == PQZ_OP_TRANSFER || op == PQZ_OP_TRANSFER_MULTI || op == PQZ_OP_TRANSFER_TAX || aud2
                       ? PQZ_HDR_FEE
                   : op == PQZ_OP_BURN ? (rnd() & 1 ? PQZ_HDR_FEE : PQZ_HDR_AMOUNT)
                                       : PQZ_DISC_AMOUNT;
        st2[w + (rnd() % 4 == 0 ? rnd() % 24 : 30 + rnd() % 2)] ^= (uint8_t)(1 + rnd() % 15);
        check(10, rel, st2, stlen, pf, len);
    }
    if (op == PQZ_OP_TRANSFER_MULTI) /* the M word: another built M (the length then mismatches, or for (2, off) ->
                                      (1, on) with auditorOn 1 the other relation), 3, or a random high byte set */
    {
        memcpy(st2, st, stlen);
        switch (rnd() % 4) {
        case 0:
            st2[PQZ_HDR_LEGS + 31] = (uint8_t)(1u << (rnd() % 4));
            if (st2[PQZ_HDR_LEGS + 31] == st[PQZ_HDR_LEGS + 31])
                st2[PQZ_HDR_LEGS + 31] ^= 3;
            break;
        case 1:
            st2[PQZ_HDR_LEGS + 31] = 3;
            break;
        case 2:
            st2[PQZ_HDR_LEGS + 31] ^= 3, st2[PQZ_HDR_AUDITOR_ON + 31] ^= 1;
            break;
        default:
            st2[PQZ_HDR_LEGS + rnd() % 31] ^= (uint8_t)(1 + rnd() % 255);
        }
        check(K_LEGS, rel, st2, stlen, pf, len);
    }
    if (op == PQZ_OP_TRANSFER_TAX) { /* a word of the rule block, or any other byte of it */
        memcpy(st2, st, stlen);
        const unsigned w = (unsigned)(rnd() % 12), b = rnd() & 1 ? 31 : (unsigned)(rnd() % 32);
        st2[PQZ_HEADER_BYTES + 32 * w + b] ^= (uint8_t)(1 + rnd() % 255);
        check(K_LEGS, rel, st2, stlen, pf, len);
    }
    if (aud2) { /* the other id of its op, a byte of the block after the header, and of a form with M the M word */
        static const uint8_t ID[2][32] = {PQZ_PROOF_SYSTEM_AUD2_ID, PQZ_PROOF_SYSTEM_AUD2_SPLIT_ID};
        memcpy(st2, st, stlen);
        memcpy(st2 + 32, ID[memcmp(st + 32, ID[0], 32) == 0], 32);
        check(K_LEGS, rel, st2, stlen, pf, len);
        memcpy(st2, st, stlen);
        const size_t at = (size_t)(rnd() % (POLY0[rel] - PQZ_HEADER_BYTES));
        st2[PQZ_HEADER_BYTES + at] ^= (uint8_t)(1 + rnd() % 255);
        check(K_LEGS, rel, st2, stlen, pf, len);
        if (st[PQZ_HDR_LEGS + 31]) {
            memcpy(st2, st, stlen);
            st2[PQZ_HDR_LEGS + 31] = (uint8_t)(1u << (rnd() % 4));
            if (st2[PQZ_HDR_LEGS + 31] == st[PQZ_HDR_LEGS + 31])
                st2[PQZ_HDR_LEGS + 31] ^= 3;
            check(K_LEGS, rel, st2, stlen, pf, len);
        }
    }
    if (op == PQZ_OP_TRANSFER || op == PQZ_OP_TRANSFER_MULTI || op == PQZ_OP_TRANSFER_TAX ||
        aud2) /* the auditorOn word: the other form's value, 2, or a
                                                                random high byte set */
    {
        memcpy(st2, st, stlen);
        switch (rnd() % 3) {
        case 0:
            st2[PQZ_HDR_AUDITOR_ON + 31] ^= 1;
            break;
        case 1:
            st2[PQZ_HDR_AUDITOR_ON + 31] = 2;
            break;
        default:
            st2[PQZ_HDR_AUDITOR_ON + rnd() % 31] ^= (uint8_t)(1 + rnd() % 255);
        }
        check(K_AUD, rel, st2, stlen, pf, len);
    }
    if (prevlen[rel])
        check(11, rel, st, stlen, prev[rel], prevlen[rel]);
    memcpy(bad, pf, len);
    memset(bad + len / 2, 0xff, len - len / 2);
    check(12, rel, st, stlen, bad, len);
    /* decoded fields, re-encoded */
    for (unsigned k = 0; k < 14; k++) {
        n = sizeof bad;
        if (pqz_test_mutate(MOP[rel], pf, len, k, rnd(), rnd(), bad, &n))
            check(K_M0 + (int)k, rel, st, stlen, bad, n);
    }
    /* fuzz: 1..8 random edits */
    for (int f = 0; f < fuzz; f++) {
        size_t l = len;
        memcpy(bad, pf, len);
        for (int e = 1 + (int)(rnd() % 8); e > 0; e--)
            switch (rnd() % 5) {
            case 0:
                bit = rnd() % (8 * l), bad[bit / 8] ^= (uint8_t)(1u << (bit % 8));
                break;
            case 1:
                bad[rnd() % l] = (uint8_t)rnd();
                break;
            case 2: /* delete a byte */
                if (l > 1) {
                    size_t i = rnd() % l;
                    memmove(bad + i, bad + i + 1, l - i - 1), l--;
                }
                break;
            case 3: /* insert a byte */
                if (l < (aud2 ? PQZ_MAX_PROOF_AUD2 : PQZ_MAX_PROOF)) {
                    size_t i = rnd() % l;
                    memmove(bad + i + 1, bad + i, l - i), bad[i] = (uint8_t)rnd(), l++;
                }
                break;
            default: /* copy a chunk inside the proof */
            {
                size_t a = rnd() % l, b = rnd() % l, c = 1 + rnd() % 64;
                if (a + c <= l && b + c <= l)
                    memmove(bad + b, bad + a, c);
            }
            }
        check(NK - 1, rel, st, stlen, bad, l);
    }
}

/* fix A (review G-3 / H-4): a statement one byte off its relation's length, or a proof over the cap, is refused before
   the relation keys and SV tables are built and the statement is hashed: on a fresh core (pqz_init built only A) the
   arena's used mark stays put. Before the fix the keys were built first (the mark moved). */
static int bad_length_before_keys(void) {
    const struct {
        uint8_t op;
        size_t len;
        uint8_t m, a, id; /* id: 1 PQZL_AUD2_ID, 2 PQZL_AUD2_SPLIT_ID, whose cap is PQZ_MAX_PROOF_AUD2 */
    } C[] = {{PQZ_OP_REGISTER, PQZ_REG_STMT_BYTES, 0, 0, 0},
             {PQZ_OP_TRANSFER, PQZ_TX_STMT_BYTES, 0, 1, 0},
             {PQZ_OP_TRANSFER, PQZ_TX0_STMT_BYTES, 0, 0, 0},
             {PQZ_OP_BURN, PQZ_BURN_STMT_BYTES, 0, 0, 0},
             {PQZ_OP_DISCLOSE_SENDER, PQZ_DISC_STMT_BYTES, 0, 0, 0},
             {PQZ_OP_DISCLOSE_RECEIVER, PQZ_DISC_STMT_BYTES, 0, 0, 0},
             {PQZ_OP_TRANSFER_MULTI, PQZ_TXM_STMT_BYTES(2, 1), 2, 1, 0},
             {PQZ_OP_TRANSFER, PQZ_TXS_STMT_BYTES, 0, 1, 0},
             {PQZ_OP_TRANSFER, PQZ_TXS0_STMT_BYTES, 0, 0, 0},
             {PQZ_OP_TRANSFER_TAX, PQZ_TAX000_STMT, 0, 0, 0},
             {PQZ_OP_TRANSFER_AUD2, AUD2X[0].stmt, 1, 0, 1},
             {PQZ_OP_TRANSFER_AUD2, AUD2X[8].stmt, 0, 0, 2},
             {PQZ_OP_TRANSFER_TAX_AUD2, AUD2X[10].stmt, 0, 0, 1}};
    static const uint8_t ID[3][32] = {{0}, PQZ_PROOF_SYSTEM_AUD2_ID, PQZ_PROOF_SYSTEM_AUD2_SPLIT_ID};
    const size_t used = pqz_arena_used();
    int bad = 0;
    memset(st2, 0, sizeof st2);
    for (unsigned i = 0; i < sizeof C / sizeof C[0]; i++) {
        st2[PQZ_HDR_LEGS + 31] = C[i].m, st2[PQZ_HDR_AUDITOR_ON + 31] = C[i].a;
        memcpy(st2 + 32, ID[C[i].id], 32);
        const size_t cap = C[i].id ? PQZ_MAX_PROOF_AUD2 : PQZ_MAX_PROOF;
        for (int d = -1; d <= 1; d++) {
            /* d = +-1: the length one byte off; d = 0: the exact length, a proof one byte over the cap */
            const size_t sl = C[i].len + d, pl = d ? 0 : cap + 1;
            size_t len = cap;
            bad += pqz_verify(C[i].op, st2, sl, pf, pl) != 0;
            bad += pqz_verify_fast(C[i].op, st2, sl, pf, pl) != 0;
            if (d)
                bad += pqz_prove(C[i].op, st2, sl, st2, 0, st2, pf, &len) != 3; /* PQZ_ERR_INPUT */
        }
    }
    bad += pqz_arena_used() != used;
    printf("{\"bad_length_before_keys\": %d}\n", bad);
    return bad;
}

int main(int argc, char **argv) {
    const int nreg = argc > 1 ? atoi(argv[1]) : 10, ntx = argc > 2 ? atoi(argv[2]) : 5;
    const int muts = argc > 3 ? atoi(argv[3]) : 2, fuzz = argc > 5 ? atoi(argv[5]) : 10;
    const unsigned long seed = argc > 4 ? strtoul(argv[4], NULL, 0) : 1;
    const int nps[NREL] = {nreg,
                           ntx,
                           argc > 6 ? atoi(argv[6]) : ntx,
                           argc > 7 ? atoi(argv[7]) : ntx,
                           argc > 8 ? atoi(argv[8]) : ntx,
                           argc > 9 ? atoi(argv[9]) : ntx};
    const int ntxm = argc > 10 ? atoi(argv[10]) : 0, ntxs = argc > 11 ? atoi(argv[11]) : ntx;
#define NP(rel) ((rel) < 6 ? nps[rel] : (rel) >= TAX_REL0 ? ntx > 0 : (rel) >= TXS_REL ? ntxs : ntxm)
    /* every count sizes the timing tables below: refused outside 0 .. 10,000 (Codex T4-3) */
    int counts_ok = muts >= 0 && muts <= 10000 && fuzz >= 0 && fuzz <= 10000 && ntxm >= 0 && ntxm <= 10000 &&
                    ntxs >= 0 && ntxs <= 10000;
    for (int i = 0; i < 6; i++)
        counts_ok = counts_ok && nps[i] >= 0 && nps[i] <= 10000;
    if (!counts_ok) {
        printf("{\"error\": \"a count outside 0 .. 10000\"}\n");
        return 2;
    }
    const char *amb = getenv("PQZ_ARENA_MB");
    const size_t arena_bytes = amb != NULL ? (size_t)atoi(amb) << 20 : ARENA_BYTES;
    void *arena = malloc(arena_bytes);
    int fails = 0;
    if (pqz_stack_16m() != 0)
        return 1;

    xs = 0x243F6A8885A308D3ULL ^ (seed * 0x9E3779B97F4A7C15ULL);
    if (pqz_init(arena, arena_bytes) != 0) {
        printf("{\"error\": \"init\"}\n");
        return 1;
    }
    txm_tables();
    if (!setup_tax() || !setup_aud2()) {
        printf("{\"error\": \"R_TX_TAX or op 18 / 19 setup\"}\n");
        return 1;
    }
    int prg = pqz_sv_test_prg(200);
    printf("{\"prg_mismatches\": %d}\n", prg);
    fails += prg != 0;
    fails += bad_length_before_keys();
    for (int rel = 0; rel < NREL; rel++) {
        const int np = NP(rel);
        const size_t per = (size_t)np * (1 + (size_t)muts * (14 + 16 + (size_t)fuzz));
        tf[rel][0] = calloc((size_t)np + 1, sizeof(double));
        tf[rel][1] = calloc(per + 1, sizeof(double));
        if (tf[rel][0] == NULL || tf[rel][1] == NULL) {
            printf("{\"error\": \"memory for the timings\"}\n");
            return 1;
        }
    }
    for (int rel = 0; rel < NREL; rel++) {
        const uint8_t op = OPS[rel];
        const uint8_t *st = STMT[rel];
        const size_t stlen = STLEN[rel];
        for (int i = 0; i < NP(rel); i++) {
            uint8_t r32[32];
            size_t len = PQZ_MAX_PROOF_AUD2;
            int rc;
            for (int b = 0; b < 32; b++)
                r32[b] = (uint8_t)rnd();
            if (rel == 0)
                make_reg();
            else if (rel == 1 || rel == 5)
                make_tx(); /* both transfer forms */
            else if (rel == 2)
                make_burn();
            else if (rel >= TAX_REL0)
                ; /* setup_tax's or setup_aud2's statement */
            else if (rel >= TXS_REL) {
                make_tx();
                if (!make_txs(rel == TXS_REL)) {
                    printf("{\"encrypt_failed\": \"%s\"}\n", RN[rel]);
                    fails++;
                    continue;
                }
            } else if (rel >= 6)
                make_txm(rel - 6);
            else
                make_disc();
            rc = pqz_prove(op, st, stlen, WIT[rel], WLEN[rel], r32, pf, &len);
            if (rc != 0) {
                printf("{\"prove_rc\": %d, \"rel\": \"%s\", \"i\": %d}\n", rc, RN[rel], i);
                fails++;
                continue;
            }
            if (i == 0) /* the prove used exactly the hedged seeds of CTR-PQZ-0019 (P6e D6) */
            {
                uint8_t h[32], ex[64];
                pqz_stmt_hash(h, op, st, stlen);
                pqz_prover_seeds(ex, r32, WIT[rel], WLEN[rel], h);
                int same = memcmp(ex, pqz_test_last_ex, 64) == 0;
                printf("{\"rel\": \"%s\", \"prover_seeds_match\": %d}\n", RN[rel], same);
                fails += !same;
            }
            if (i == 0) /* arena working set of one verify above the base mark (A, the op's keys; the fast verifier's
                         tables for the op are built by its first call and stay below the mark) */
            {
                size_t base = pqz_arena_used(), pg, pfst, tab;
                pqz_arena_peak_reset();
                pqz_verify(op, st, stlen, pf, len);
                pg = pqz_arena_peak() - base;
                pqz_verify_fast(op, st, stlen, pf, len);
                tab = pqz_arena_used() - base;
                pqz_arena_peak_reset();
                pqz_verify_fast(op, st, stlen, pf, len);
                pfst = pqz_arena_peak() - base - tab;
                printf("{\"rel\": \"%s\", \"arena_base\": %zu, \"sv_tables\": %zu, \"verify_peak_generic\": %zu, "
                       "\"verify_peak_fast\": %zu}\n",
                       RN[rel], base, tab, pg, pfst);
            }
            check(0, rel, st, stlen, pf, len);
            {
                size_t n = sizeof bad;
                if (pqz_test_mutate(MOP[rel], pf, len, 99, rnd(), rnd(), bad, &n))
                    check(1, rel, st, stlen, bad, n);
            }
            for (int m = 0; m < muts; m++)
                mutate_round(rel, st, stlen, len, m == 0 ? fuzz : 0);
            memcpy(prev[rel], pf, len), prevlen[rel] = len;
        }
    }
    long tot = 0, totm = 0;
    for (int rel = 0; rel < NREL; rel++)
        for (int k = 0; k < NK; k++)
            if (cases[rel][k]) {
                printf("{\"rel\": \"%s\", \"kind\": \"%s\", \"cases\": %ld, \"generic_accepts\": %ld, \"mismatches\": "
                       "%ld}\n",
                       RN[rel], KIND[k], cases[rel][k], acc_gen[rel][k], mism[rel][k]);
                tot += cases[rel][k], totm += mism[rel][k];
            }
    for (int rel = 0; rel < NREL; rel++) {
        char nm[64];
        snprintf(nm, sizeof nm, "%s fast honest", RN[rel]);
        stats(nm, tf[rel][0], ntf[rel][0]);
        snprintf(nm, sizeof nm, "%s fast adversarial", RN[rel]);
        stats(nm, tf[rel][1], ntf[rel][1]);
    }
    for (int rel = TAX_REL0; rel < NREL;
         rel++) /* one honest proof of each form of R_TX_TAX and of ops 18 and 19, accepted (T1-5) */
        if (cases[rel][0] != (ntx > 0) || acc_gen[rel][0] != (ntx > 0)) {
            printf("{\"tax_forms\": \"%s\", \"honest\": %ld, \"accepted\": %ld}\n", RN[rel], cases[rel][0],
                   acc_gen[rel][0]);
            fails++;
        }
    if (aud_accepted)
        printf("{\"stmt_auditor_accepted\": %ld}\n", aud_accepted);
    fails += aud_accepted != 0;
    printf("{\"seed\": %lu, \"cases\": %ld, \"mismatches\": %ld, \"other_fails\": %d}\n", seed, tot, totm, fails);
    return totm != 0 || fails != 0;
}
