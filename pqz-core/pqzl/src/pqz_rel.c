/*
 * pqz-core relations: R_REG, R_TX (E-S1 spike), R_BURN, R_DS, R_DR and R_TXM as LaZer tbox statements
 * (pq-zero-knowledge.md §7.2 step 6, §7.4, §7.5, §7.9), the C ABI of pqz.h, proof encoding (LaZer lin-proofs.c's
 * lnp_tbox_encproof / decproof, MIT, with the bounded decoder), and the A / ABDLOP-key caches (A at pqz_init,
 * each relation's keys at its first use).
 *
 * The parameter set (pqz.h / pqz_set.h: k = PQZ_K polys per key, Delta, bit widths) is chosen at compile time; the
 * numbers below are the set n2304-kmax4096's (k = 36; the v3 set n2048-kmax1024: k = 32, R_TX m1 = 146, bits
 * d 4i+b | d' 64+4i+b | M 128+14i+b | c 352+11i+b | e_T + 2^24 517+25i+b).
 * Witness layout in the tbox vector s1 (R_TX, m1 = 163 + Z = 7 slack polys):
 *   0..35 s_f | 36..71 e_f | 72..107 r | 108..143 e1 | 144 e2_t | 145 e2_f | 146 e2_a | 147..162 bits
 * Bits (slot k = coefficient k % 64 of poly 147 + k / 64):
 *   d_i: 4i+b | d'_i: 64+4i+b | M_i: 128+16i+b | c_i + 64: 384+13i+b (i < 15) | e_T[i] + 2^26: 579+27i+b
 * Rows 1, 2 are R_q-linear equations (quadeqs with no quadratic part); rows 3-7 are Z_q-linear equations
 * on single coefficients: ct(X^-i * (...)) = 0 (tbox evaleqs). Norms: 7 exact l2 proofs, 1 binary proof.
 *
 * R_TX0 = R_TX without the auditor (CTR-PQZ-0024: no pk_a / v_a, row 5 skipped; m1 = 162 + Z = 6), op 1 with the
 *   74,752-byte statement, the same bit layout as R_TX:
 *   0..35 s_f | 36..71 e_f | 72..107 r | 108..143 e1 | 144 e2_t | 145 e2_f | 146..161 bits
 *   Op 1 is R_TX or R_TX0 by the statement length; the auditorOn header word must be 1 / 0 (P6e plan R6).
 * R_BURN = R_TX rows 1, 2, 4, 6, 7 with d = digits(amount) public (m1 = 160 + Z = 5):
 *   0..35 s_f | 36..71 e_f | 72..107 r | 108..143 e1 | 144 e2_f | 145..159 bits
 *   d'_i: 4i+b | M_i: 64+16i+b | c_i + 64: 320+13i+b (i < 15) | e_T[i] + 2^26: 515+27i+b
 * R_TXM (op 7, P6-ANON) = R_TX with M legs and G = ceil(M / 4) randomness groups (layout at shape_t below; M = 1
 *   is R_TX / R_TX0 byte for byte, with its own ABDLOP keys); the relation is named by the header's M and auditorOn
 *   words, the length must be that shape's.
 * R_DS (SENDER_S): u = A^T r + e1 (R_q rows), (pk_t^T r)_i + e2_t,i + Delta d_i - v_i = 0 (evaleqs), d public;
 *   s1 = 0..35 r | 36..71 e1 | 72 e2_t (m1 = 73 + Z = 3), no binary part.
 * R_DR (RECEIVER_X, AUDITOR): pk = A s + e (R_q rows), (u^T s)_i + (e'_i + 2^26) - 2^26 + Delta d_i - v_i = 0
 *   (evaleqs), d public; s1 = 0..35 s | 36..71 e | 72..78 bits (m1 = 79 + Z = 2), e'_i + 2^26: 27i+b.
 */
#define PQZ_HAZMAT 1 /* the raw decryption (pqz.h, CLI-UAL-0042) */
#include "lazer.h"
#include "lnp-tbox.h"
#include "memory.h"

#include "pqz.h"
#include "pqz_int.h"
#include "pqz_burn_params.h"
#include "pqz_dr_params.h"
#include "pqz_ds_params.h"
#include "pqz_reg_params.h"
#include "pqz_tx0_params.h"
#include "pqz_tx_params.h"
#include "pqz_txs0_params.h"
#include "pqz_txs_params.h"
#include "pqz_txm20_params.h"
#include "pqz_txm2_params.h"
#include "pqz_txm40_params.h"
#include "pqz_txm4_params.h"
#include "pqz_txm80_params.h"
#include "pqz_txm8_params.h"
#include "pqz_tax000_params.h"
#include "pqz_tax001_params.h"
#include "pqz_tax010_params.h"
#include "pqz_tax011_params.h"
#include "pqz_tax100_params.h"
#include "pqz_tax101_params.h"
#include "pqz_tax110_params.h"
#include "pqz_tax111_params.h"
#include "pqz_aud2m10_params.h"
#include "pqz_aud2m11_params.h"
#include "pqz_aud2m20_params.h"
#include "pqz_aud2m21_params.h"
#include "pqz_aud2m40_params.h"
#include "pqz_aud2m41_params.h"
#include "pqz_aud2m80_params.h"
#include "pqz_aud2m81_params.h"
#include "pqz_aud2s0_params.h"
#include "pqz_aud2s1_params.h"
#include "pqz_aud2t000_params.h"
#include "pqz_aud2t001_params.h"
#include "pqz_aud2t010_params.h"
#include "pqz_aud2t011_params.h"
#include "pqz_aud2t100_params.h"
#include "pqz_aud2t101_params.h"
#include "pqz_aud2t110_params.h"
#include "pqz_aud2t111_params.h"
#ifdef PQZ_TXM_OVERSIZE
#include "pqz_txm160_params.h"
#include "pqz_txm16_params.h"
#endif

#define K PQZ_K
#define DELTA PQZ_DELTA
#define NREG PQZ_K
#define DR_NBIN ((16 * PQZ_EBITS + 63) / 64) /* R_DR: e'_i + 2^26 */
/* the capacities: the largest of the set's generated debit relations (gen_set.py `capacities`, pqz_set.h) */
#define MAXL PQZ_CAP_LEGS
#define MAXG PQZ_CAP_GROUPS
/* R_TX_TAX's bound rows (PTX-0023), their bits after the debit's: rows L, U, F have 22 positions, slack digits (4 bits),
   then 21 carries + 2^21 (22 bits); row M 16 slack digits, then 15 carry bits; bit order L, U, M, F */
#define TAX_POS 22
#define TAX_CB 22
#define TAX_OFF ((int64_t)1 << 21)
#define TAX_ROW (4 * TAX_POS + TAX_CB * (TAX_POS - 1))
#define TAX_M (2 * TAX_ROW)
#define TAX_F (TAX_M + 64 + 15)
#define TAX_BITS(f) ((f) ? TAX_F + TAX_ROW : TAX_F)
#define TAX_PPM ((int64_t)1000000)
_Static_assert (PQZ_S_AUD >= 1 && PQZ_S_AUD <= 4, "S_AUD windows of 16 in the 64 coefficients of pk_a^T r_g");
#define BPRIME_S0 8 /* R_REG / R_DR z4 filler s[0]: its l2 bound, the specs' Bprime (gen_set.py; review R0-C2) */
#define NTXQ PQZ_CAP_ROWS
#define NTXE PQZ_CAP_EVALS
#define NBIN PQZ_CAP_BIN
#define NZ PQZ_CAP_NORMS
_Static_assert (NTXQ == K * (1 + MAXG) && NTXQ >= NREG && DR_NBIN <= NBIN && NTXE >= 16 && NZ >= 3, "the capacities");

typedef struct
{
  const lnp_tbox_params_struct *P;
  uint8_t op;   /* the op the relation serves */
  uint8_t code; /* the op, PQZ_REL_TX0 or PQZ_REL_TXM (M, A): names the relation in pqz_sv.c and the test hook, and is
                   the byte of its ABDLOP keys' tag (R_TX0: 0x81, its own keys; REFRESH / AUDITOR share their op's
                   relation; every R_TXM shape its own, also M = 1, which shares R_TX's / R_TX0's parameters) */
  uint8_t legs, aud; /* debit shape: legs (R_TX, R_TX0: 1; R_BURN: 0, d public; R_TXM: M), auditor copies (0 / 1) */
  int ready;         /* ABDLOP keys built (at the first prove / verify of this relation) */
  polymat_t A1, A2p, Bp;
} rel_t;

static rel_t REG = { .P = pqz_reg, .op = PQZ_OP_REGISTER, .code = PQZ_OP_REGISTER },
             TX = { .P = pqz_tx, .op = PQZ_OP_TRANSFER, .code = PQZ_OP_TRANSFER, .legs = 1, .aud = 1 },
             TX0 = { .P = pqz_tx0, .op = PQZ_OP_TRANSFER, .code = PQZ_REL_TX0, .legs = 1 },
             BURN = { .P = pqz_burn, .op = PQZ_OP_BURN, .code = PQZ_OP_BURN },
             DS = { .P = pqz_ds, .op = PQZ_OP_DISCLOSE_SENDER, .code = PQZ_OP_DISCLOSE_SENDER },
             DR = { .P = pqz_dr, .op = PQZ_OP_DISCLOSE_RECEIVER, .code = PQZ_OP_DISCLOSE_RECEIVER },
             TXS = { .P = pqz_txs, .op = PQZ_OP_TRANSFER, .code = PQZ_REL_TXS, .legs = 1, .aud = 1 },
             TXS0 = { .P = pqz_txs0, .op = PQZ_OP_TRANSFER, .code = PQZ_REL_TXS0, .legs = 1 };
/* R_TXM (op 7) by (M, auditorOn); M = 1 on R_TX's / R_TX0's parameters (P6-ANON F6) */
#define TXM_REL(p, m, lg, a) { .P = p, .op = PQZ_OP_TRANSFER_MULTI, .code = PQZ_REL_TXM (lg, a), .legs = m, .aud = a }
static rel_t TXM[] = { TXM_REL (pqz_tx, 1, 0, 1),     TXM_REL (pqz_txm2, 2, 1, 1),  TXM_REL (pqz_txm4, 4, 2, 1),
                       TXM_REL (pqz_txm8, 8, 3, 1),   TXM_REL (pqz_tx0, 1, 0, 0),   TXM_REL (pqz_txm20, 2, 1, 0),
                       TXM_REL (pqz_txm40, 4, 2, 0),  TXM_REL (pqz_txm80, 8, 3, 0),
#ifdef PQZ_TXM_OVERSIZE
                       TXM_REL (pqz_txm16, 16, 4, 1), TXM_REL (pqz_txm160, 16, 4, 0),
#endif
};
#define NTXM (sizeof TXM / sizeof TXM[0])
/* R_TX_TAX by its form S << 2 | F << 1 | A (code: pqz_set.h) */
#define TAX_REL(n, l, a) { .P = pqz_tax##n, .op = PQZ_OP_TRANSFER_TAX, .code = PQZ_REL_TAX##n, .legs = l, .aud = a }
static rel_t TAX[8] = { TAX_REL (000, 2, 0), TAX_REL (001, 2, 1), TAX_REL (010, 3, 0), TAX_REL (011, 3, 1),
                        TAX_REL (100, 2, 0), TAX_REL (101, 2, 1), TAX_REL (110, 3, 0), TAX_REL (111, 3, 1) };
static const size_t TAX_STMT[8] = { PQZ_TAX000_STMT, PQZ_TAX001_STMT, PQZ_TAX010_STMT, PQZ_TAX011_STMT,
                                    PQZ_TAX100_STMT, PQZ_TAX101_STMT, PQZ_TAX110_STMT, PQZ_TAX111_STMT };
/* the form of a relation of op 16 */
static unsigned
tax_form (const rel_t *R)
{
  unsigned t = 0;
  while (t < 7 && TAX[t].code != R->code)
    t++;
  return t;
}
/* R_TXM2, R_TXS2 (op 18), R_TX_TAX2 (op 19): the generated forms with the second auditor C (SAU-0021 to SAU-0024): the id's S, F, C's
   copies (from leg 0), the groups, v_f's group, per leg a hex digit of its group and of the window of its copies */
typedef struct
{
  uint8_t S, F, copies, groups, own;
  uint32_t grp, win;
  size_t stmt;
} aud2_t;
#define AUD2_FORM(n, o, c, S, F, A, l, cp, g, own, gr, w, b) { S, F, cp, g, own, gr, w, b },
#define AUD2_REL(n, o, c, S, F, A, l, cp, g, own, gr, w, b) { .P = pqz_##n, .op = o, .code = c, .legs = l, .aud = A },
static const aud2_t AUD2_F[] = { PQZ_AUD2_FORMS (AUD2_FORM) };
static rel_t AUD2[] = { PQZ_AUD2_FORMS (AUD2_REL) };
#define NAUD2 (sizeof AUD2 / sizeof AUD2[0])
/* the form of a relation of op 18 or 19, NULL for another */
static const aud2_t *
aud2_of (const rel_t *R)
{
  return R->op == PQZ_OP_TRANSFER_AUD2 || R->op == PQZ_OP_TRANSFER_TAX_AUD2 ? &AUD2_F[R - AUD2] : NULL;
}

/* the ids of the forms with the second auditor: 1 the split one, 0 the other, -1 any other id. The core reads this id itself: at
   n2048-kmax1024 two forms of R_TX_TAX2, one under each id, have one length (SAU-0024) */
static int
aud2_split (const uint8_t *stmt)
{
  static const uint8_t id[2][32] = { PQZ_PROOF_SYSTEM_AUD2_ID, PQZ_PROOF_SYSTEM_AUD2_SPLIT_ID };
  unsigned d[2] = { 0, 0 }; /* a loop: memcmp is not among the library's symbols (check_symbols.sh) */
  for (unsigned i = 0; i < 32; i++)
    d[0] |= stmt[32 + i] ^ id[0][i], d[1] |= stmt[32 + i] ^ id[1][i];
  return d[0] == 0 ? 0 : d[1] == 0 ? 1 : -1;
}

/* MAX_PROOF of the statement's proofSystemId (its first PQZ_PREFIX_BYTES bytes are read), as pqz-stmt's max_proof: the two ids with
   the second auditor have their own (owner 2026-12-29), every other keeps PQZ_MAX_PROOF */
size_t
pqz_max_proof (const uint8_t *stmt)
{
  return aud2_split (stmt) >= 0 ? PQZ_MAX_PROOF_AUD2 : PQZ_MAX_PROOF;
}
_Static_assert (PQZ_MAX_PROOF_AUD2 >= PQZ_MAX_PROOF, "the buffers have the larger limit");

/* a debit's sizes { legs, groups, R_q-linear rows, evaluation equations, products, binary polys, exact l2 blocks } inside the
   capacities the arrays here and in pqz_sv.c have */
int
pqz_in_caps (const unsigned x[7])
{
  static const unsigned cap[7] = { PQZ_CAP_LEGS,     PQZ_CAP_GROUPS, PQZ_CAP_ROWS, PQZ_CAP_EVALS,
                                   PQZ_CAP_PRODUCTS, PQZ_CAP_BIN,    PQZ_CAP_NORMS };
  int ok = 1;
  for (unsigned i = 0; i < 7; i++)
    ok &= x[i] <= cap[i];
  return ok;
}
static polymat_t A; /* public, the same for every relation */
static int ready;
static pqz_arena_mark_t base;

/* ---------------------------------------------------------------- helpers */

/* Q-B (review round 2): zero a vector's coefficients and its NTT copies. The arena wipe covers the call's blocks;
   this covers a secret vector that was allocated from a recycled block (the arena's free lists) */
static void
wipe_vec (polyvec_t v)
{
  unsigned i;
  _VEC_FOREACH_ELEM (v, i)
  {
    poly_ptr p = polyvec_get_elem (v, i);
    if (p->crtrep != NULL)
      pqz_zeroize (p->crtrep, _sizeof_crtrep_data (p->ring));
  }
  pqz_zeroize (v->mem, _sizeof_polyvec_data (v->ring, v->nelems));
}

static void
shake_tag (uint8_t out[32], const char *tag, const uint8_t *a, size_t alen, const uint8_t *b, size_t blen)
{
  shake128_state_t st;
  size_t n = 0;
  while (tag[n])
    n++;
  shake128_init (st);
  shake128_absorb (st, (const uint8_t *)tag, n);
  if (alen)
    shake128_absorb (st, a, alen);
  if (blen)
    shake128_absorb (st, b, blen);
  shake128_squeeze (st, out, 32);
  shake128_clear (st);
}

static void
set_c (poly_ptr p, unsigned j, int64_t v)
{
  int_set_i64 (poly_get_coeff (p, j), v);
}

/* A[i][j] from SHAKE128("SCAAS-PQZ-A-V2" || u8(i) || u8(j)): 8-byte BE words, low PQZ_LOG2Q bits (the set's; v3 42,
   n2304-kmax4096 46), accept if < q */
static void
expand_A (polymat_t A)
{
  for (unsigned i = 0; i < K; i++)
    for (unsigned j = 0; j < K; j++)
      {
        shake128_state_t st;
        uint8_t ij[2] = { (uint8_t)i, (uint8_t)j }, w[8];
        poly_ptr p = polymat_get_elem (A, i, j);
        shake128_init (st);
        shake128_absorb (st, (const uint8_t *)"SCAAS-PQZ-A-V2", 14);
        shake128_absorb (st, ij, 2);
        for (unsigned k = 0; k < PQZ_D;)
          {
            shake128_squeeze (st, w, 8);
            uint64_t v = 0;
            for (int b = 0; b < 8; b++)
              v = (v << 8) | w[b];
            v &= (((uint64_t)1) << PQZ_LOG2Q) - 1;
            if (v < PQZ_Q) /* public data: rejection on the public stream */
              {
                set_c (p, k, v > (PQZ_Q - 1) / 2 ? (int64_t)v - (int64_t)PQZ_Q : (int64_t)v);
                k++;
              }
          }
        shake128_clear (st);
        poly_tocrt (p);
      }
}

/* ABDLOP keys of R from SHAKE128("SCAAS-PQZ-ABDLOP-PP-V1" || code), code = the op (R_TX0: 0x81), built at the relation's first use and kept below
   the arena base mark, so an op never carries the keys of relations it does not use. Call with the arena released
   to the base mark (start of pqz_prove / pqz_verify); moves the mark above the keys. */
static int
rel_keys (rel_t *R)
{
  abdlop_params_srcptr tb = R->P->tbox;
  polyring_srcptr Rq = tb->ring;
  uint8_t pp[32];

  if (R->ready)
    return PQZ_OK;
  polymat_alloc (R->A1, Rq, tb->kmsis, tb->m1);
  polymat_alloc (R->A2p, Rq, tb->kmsis, tb->m2 - tb->kmsis);
  polymat_alloc (R->Bp, Rq, tb->l + tb->lext, tb->m2 - tb->kmsis);
  shake_tag (pp, "SCAAS-PQZ-ABDLOP-PP-V1", &R->code, 1, NULL, 0);
  abdlop_keygen (R->A1, R->A2p, R->Bp, pp, tb);
  /* NTT form now: a crtrep created lazily inside a call would sit above the arena mark and be dropped */
  polymat_tocrt (R->A1);
  polymat_tocrt (R->A2p);
  polymat_tocrt (R->Bp);
  if (pqz_err)
    return pqz_err; /* nothing kept: the caller releases to the old mark */
  pqz_arena_mark (&base);
  R->ready = 1;
  return PQZ_OK;
}

int
pqz_init (void *arena, size_t len)
{
  pqz_err = PQZ_OK;
  REG.ready = TX.ready = TX0.ready = BURN.ready = DS.ready = DR.ready = TXS.ready = TXS0.ready = 0;
  for (unsigned t = 0; t < NTXM; t++)
    TXM[t].ready = 0;
  for (unsigned t = 0; t < 8; t++)
    TAX[t].ready = 0;
  for (unsigned t = 0; t < NAUD2; t++)
    AUD2[t].ready = 0;
#ifdef PQZ_SV
  pqz_sv_reset ();
#endif
  pqz_arena_init (arena, len);
  polymat_alloc (A, REG.P->tbox->ring, K, K);
  expand_A (A);
  if (pqz_err)
    return pqz_err;
  pqz_arena_mark (&base);
  ready = 1;
  return PQZ_OK;
}

size_t
pqz_arena_peak_bytes (void)
{
  return pqz_arena_peak ();
}

static uint64_t
rd_be8 (const uint8_t *p)
{
  uint64_t v = 0;
  for (int b = 0; b < 8; b++)
    v = (v << 8) | p[b];
  return v;
}

static void
wr_be8 (uint8_t *p, uint64_t v)
{
  for (int b = 7; b >= 0; b--, v >>= 8)
    p[b] = (uint8_t)v;
}

/* n coefficients (be8, each < q) into poly p, centred; the rest of p zero. Returns 0 if a value is >= q. A value >= q
   is still read, as the int64 (v - q) mod 2^64 (2026-10-18: unsigned subtraction; (int64_t)v - q overflowed for v in
   [2^63, 2^63 + q), undefined behaviour; the same value the compiled code and the Rust port's keys.rs rd_poly give) */
static int
rd_poly (poly_ptr p, const uint8_t *in, unsigned n)
{
  int ok = 1;
  poly_set_zero (p);
  for (unsigned k = 0; k < n; k++)
    {
      uint64_t v = rd_be8 (in + 8 * k);
      ok &= v < PQZ_Q;
      set_c (p, k, v > (PQZ_Q - 1) / 2 ? (int64_t)(v - PQZ_Q) : (int64_t)v);
    }
  return ok;
}

static int
rd_polyvec (polyvec_t v, const uint8_t *in)
{
  int ok = 1;
  for (unsigned i = 0; i < K; i++)
    ok &= rd_poly (polyvec_get_elem (v, i), in + i * 512, PQZ_D);
  return ok;
}

static void
wr_poly (uint8_t *out, poly_ptr p, unsigned n)
{
  poly_redp (p, p); /* [0, q) */
  for (unsigned k = 0; k < n; k++)
    wr_be8 (out + 8 * k, (uint64_t)int_get_i64 (poly_get_coeff (p, k)));
}

static int16_t
rd_le16 (const uint8_t *p)
{
  return (int16_t)(p[0] | (p[1] << 8));
}

/* r = X^-i * a (negacyclic) */
static void
mul_xinv (poly_ptr r, poly_ptr a, unsigned i)
{
  poly_fromcrt (a);
  for (unsigned m = 0; m < PQZ_D; m++)
    {
      int64_t v = int_get_i64 (poly_get_coeff (a, m));
      if (m >= i)
        set_c (r, m - i, v);
      else
        set_c (r, m - i + PQZ_D, -v);
    }
}

static int64_t
l2sq_poly (poly_ptr p)
{
  int64_t s = 0;
  for (unsigned k = 0; k < PQZ_D; k++)
    {
      int64_t v = int_get_i64 (poly_get_coeff (p, k));
      s += v * v;
    }
  return s;
}

/* statement digest: SHAKE128("SCAAS-PQZ-TRANSCRIPT-V1" || op || be32(len) || stmt). be32 keeps the low 32 bits of
   len; every caller passes a relation's exact statement length (at most aud2m81's, n2816-kmax65536 364,448 B, so < 2^32; checked in
   rel_of first: review fix A),
   as Rust's u32::try_from. */
void
pqz_stmt_hash (uint8_t h[32], uint8_t op, const uint8_t *stmt, size_t len)
{
  uint8_t hdr[5] = { op, (uint8_t)(len >> 24), (uint8_t)(len >> 16), (uint8_t)(len >> 8), (uint8_t)len };
  shake_tag (h, "SCAAS-PQZ-TRANSCRIPT-V1", hdr, 5, stmt, len);
}

/* ---------------------------------------------------------------- proof encoding (LaZer lin-proofs.c) */

/* bits of coder_enc_ghint3 (v) */
static size_t
ghint_bits (polyvec_t v)
{
  size_t n = 0;
  for (unsigned i = 0; i < v->nelems; i++)
    for (unsigned k = 0; k < PQZ_D; k++)
      {
        const int64_t e = int_get_i64 (poly_get_coeff (polyvec_get_elem (v, i), k));
        n += e >= -1 && e <= 1 ? 2 : (size_t)(e >= 2 ? 2 * e - 1 : -2 * e);
      }
  return n;
}

/* the proof into out[0 .. cap); 0 if it would not fit (nothing written past cap: L-5, the entropy-coded parts are
   data-dependent), or if the encoder's length differs from the predicted one */
static int
encproof (uint8_t *out, size_t cap, size_t *len, polyvec_t tA1, polyvec_t tB, polyvec_t h, poly_t c, polyvec_t z1,
          polyvec_t z21, polyvec_t hint, polyvec_t z3, polyvec_t z4, const lnp_tbox_params_t params)
{
  polyring_srcptr Rq = params->tbox->ring;
  int_srcptr q = Rq->q;
  const unsigned int d = Rq->d;
  INTVEC_T (coeffs, d, q->nlimbs);
  const unsigned int log2q = Rq->log2q;
  const unsigned int log2omega = params->quad_eval->quad_many->log2omega;
  const unsigned int D = params->quad_eval->quad_many->dcompress->D;
  const int64_t omega = params->quad_eval->quad_many->omega;
  coder_state_t cstate;
  INT_T (mod, q->nlimbs);
  size_t bits;

  polyvec_fromcrt (z1);
  polyvec_fromcrt (z21);
  polyvec_fromcrt (z3);
  polyvec_fromcrt (z4); /* the nprime = 1 approximate l_inf filler */
  polyvec_mod (z1, z1);
  polyvec_mod (z21, z21);
  polyvec_mod (z3, z3);
  polyvec_mod (z4, z4);
  polyvec_redc (z1, z1);
  polyvec_redc (z21, z21);
  polyvec_redc (z3, z3);
  polyvec_redc (z4, z4);
  bits = (size_t)d * ((tB->nelems + h->nelems) * log2q + tA1->nelems * (log2q - D) + log2omega) + ghint_bits (hint)
         + coder_grandom3_nbits (z1, params->quad_eval->quad_many->log2stdev1)
         + coder_grandom3_nbits (z21, params->quad_eval->quad_many->log2stdev2)
         + coder_grandom3_nbits (z3, params->log2stdev3) + coder_grandom3_nbits (z4, params->log2stdev4);
  if (bits / 8 + 1 > cap) /* coder_enc_end: one pad bit, then the byte count */
    return 0;
  coder_enc_begin (cstate, out);
  polyvec_fromcrt (tB);
  polyvec_mod (tB, tB);
  polyvec_redp (tB, tB);
  coder_enc_urandom3 (cstate, tB, q, log2q);
  polyvec_fromcrt (h);
  polyvec_mod (h, h);
  polyvec_redp (h, h);
  coder_enc_urandom3 (cstate, h, q, log2q);
  int_set_one (mod);
  int_lshift (mod, mod, log2q - D);
  polyvec_fromcrt (tA1);
  polyvec_mod (tA1, tA1);
  polyvec_redp (tA1, tA1);
  coder_enc_urandom3 (cstate, tA1, mod, log2q - D);
  int_set_i64 (mod, 2 * omega + 1);
  poly_fromcrt (c);
  intvec_set (coeffs, poly_get_coeffvec (c));
  intvec_redp (coeffs, coeffs, mod);
  coder_enc_urandom (cstate, coeffs, mod, log2omega);
  coder_enc_ghint3 (cstate, hint);
  coder_enc_grandom3 (cstate, z1, params->quad_eval->quad_many->log2stdev1);
  coder_enc_grandom3 (cstate, z21, params->quad_eval->quad_many->log2stdev2);
  coder_enc_grandom3 (cstate, z3, params->log2stdev3);
  coder_enc_grandom3 (cstate, z4, params->log2stdev4);
  coder_enc_end (cstate);
  *len = coder_get_offset (cstate) >> 3;
  return *len == bits / 8 + 1;
}

int
pqz_decproof (size_t len, const uint8_t *in, polyvec_t tA1, polyvec_t tB, polyvec_t h, poly_t c, polyvec_t z1,
          polyvec_t z21, polyvec_t hint, polyvec_t z3, polyvec_t z4, const lnp_tbox_params_t params)
{
  polyring_srcptr Rq = params->tbox->ring;
  int_srcptr q = Rq->q;
  const unsigned int log2q = Rq->log2q;
  const unsigned int log2omega = params->quad_eval->quad_many->log2omega;
  const unsigned int D = params->quad_eval->quad_many->dcompress->D;
  const int64_t omega = params->quad_eval->quad_many->omega;
  coder_state_t cstate;
  INT_T (mod, q->nlimbs);

  coder_dec_begin_len (cstate, in, len);
  if (coder_dec_urandom3 (cstate, tB, q, log2q) || coder_dec_urandom3 (cstate, h, q, log2q))
    return 0;
  int_set_one (mod);
  int_lshift (mod, mod, log2q - D);
  if (coder_dec_urandom3 (cstate, tA1, mod, log2q - D))
    return 0;
  int_set_i64 (mod, 2 * omega + 1);
  if (coder_dec_urandom2 (cstate, c, mod, log2omega))
    return 0;
  intvec_redc (poly_get_coeffvec (c), poly_get_coeffvec (c), mod);
  coder_dec_ghint3 (cstate, hint);
  coder_dec_grandom3 (cstate, z1, params->quad_eval->quad_many->log2stdev1);
  coder_dec_grandom3 (cstate, z21, params->quad_eval->quad_many->log2stdev2);
  coder_dec_grandom3 (cstate, z3, params->log2stdev3);
  coder_dec_grandom3 (cstate, z4, params->log2stdev4);
  if (cstate->err || coder_dec_end (cstate) != 1)
    return 0;
  return (coder_get_offset (cstate) >> 3) == len; /* exactly the given length, no trailing bytes */
}

/* ---------------------------------------------------------------- the statements */

typedef struct
{
  rel_t *R;
  unsigned N, M;
  unsigned bits, nbin; /* evaleqs: the binary witness polys are s1[bits .. bits + nbin) */
  spolymat_ptr R2[NTXQ], R2p[NTXE];
  spolyvec_ptr r1[NTXQ], r1p[NTXE];
  poly_ptr r0[NTXQ], r0p[NTXE];
  polymat_ptr Es[NZ];
  polymat_ptr Ps;
  polymat_ptr Ds; /* nprime = 1 approximate l_inf filler: one witness poly, u = 0 */
} sys_t;

static spolyvec_ptr
new_r1 (polyring_srcptr Rq, unsigned n)
{
  spolyvec_ptr v = _alloc (sizeof (spolyvec_t));
  spolyvec_alloc (v, Rq, n, n);
  return v;
}

static poly_ptr
new_poly (polyring_srcptr Rq)
{
  poly_ptr p = _alloc (sizeof (poly_t));
  poly_alloc (p, Rq);
  poly_set_zero (p);
  return p;
}

static polymat_ptr
new_sel (polyring_srcptr Rq, unsigned rows, unsigned cols, unsigned off)
{
  polymat_ptr m = _alloc (sizeof (polymat_t));
  polymat_alloc (m, Rq, rows, cols);
  polymat_set_zero (m);
  for (unsigned i = 0; i < rows; i++)
    poly_set_one (polymat_get_elem (m, i, off + i));
  return m;
}

/* R_q-linear row: sum_j A'[i][j] x[off_x + j] + y[off_y + i] - rhs_i = 0 (A' = A or A^T) */
static void
add_lin_row (sys_t *S, unsigned idx, int transpose, unsigned i, unsigned off_x, unsigned off_y, poly_ptr rhs)
{
  rel_t *R = S->R;
  abdlop_params_srcptr tb = R->P->tbox;
  polyring_srcptr Rq = tb->ring;
  const unsigned n = 2 * (tb->m1 + R->P->quad_eval->quad_many->l);
  S->R2[idx] = NULL; /* linear: no quadratic part (the tbox uses a non-NULL R2 as scratch of NELEMS_DIAG(np)) */
  S->r1[idx] = new_r1 (Rq, n);
  for (unsigned j = 0; j < K; j++)
    poly_set (spolyvec_insert_elem (S->r1[idx], 2 * (off_x + j)),
              transpose ? polymat_get_elem (A, j, i) : polymat_get_elem (A, i, j));
  poly_set_one (spolyvec_insert_elem (S->r1[idx], 2 * (off_y + i)));
  S->r1[idx]->sorted = 0;
  spolyvec_sort (S->r1[idx]);
  S->r0[idx] = new_poly (Rq);
  if (rhs != NULL)
    poly_neg (S->r0[idx], rhs);
}

/* ---- R_REG ---- */

static int
build_reg (sys_t *S, const uint8_t *stmt, polyvec_t pk)
{
  rel_t *R = &REG;
  polyring_srcptr Rq = R->P->tbox->ring;
  S->R = R;
  S->N = NREG;
  S->M = 0;
  if (!rd_polyvec (pk, stmt + PQZ_PREFIX_BYTES + 32))
    return 0;
  for (unsigned i = 0; i < NREG; i++)
    add_lin_row (S, i, 0, i, 0, K, polyvec_get_elem (pk, i));
  S->Es[0] = new_sel (Rq, K, 2 * K, 0);
  S->Es[1] = new_sel (Rq, K, 2 * K, K);
  S->Ps = NULL;
  S->Ds = new_sel (Rq, 1, 2 * K, 0); /* s[0], l2 <= BPRIME_S0 = 8 (reg_params.sage Bprime, an l2 bound: R0-C2) */
  return 1;
}

/* ---- R_TX, R_TX0, R_BURN, R_TXM, R_TX_TAX, R_TXM2, R_TXS2 and R_TX_TAX2 (the debit relations) ---- */

/* The debit shape of a relation: M legs (R_TX / R_TX0: 1; R_BURN: 0 with d = digits(amount) public; R_TXM: M), G
   randomness groups of <= lpg legs (lpg = PQZ_TXM_LPG (A): S_AUD with the auditor, 4 without; leg j in group j / lpg,
   v_f in group 0; the auditor copy of leg j at window j mod lpg), A auditor copies on / off. One layout serves
   all (P6-ANON R1); at M = 1, G = 1 it is R_TX's / R_TX0's, at M = 0 R_BURN's:
     s1 (k = K): 0..k-1 s_f | k..2k-1 e_f | 2k + 2k g r_g | 3k + 2k g e1_g | E = 2k + 2k G: e2_j at E + j | e2_f at
         E + M | e2_{a,j} at E + M + 1 + j | (ops 18, 19) the second auditor's e2_{c,j} | bits at E + M + 1 + A M (nbin polys, PQZ_BITS_BURN + 64 M bits)
     bits: d_j at 64 j + 4 i + b | d' at 64 M + 4 i + b | M_i at 64 M + PQZ_BITS_M + MBITS i + b | c_i + 64 at
         64 M + PQZ_BITS_C + CBITS i + b (i < 15) | e_T[i] + 2^26 at 64 M + PQZ_BITS_E + EBITS i + b (pqz.h) */
typedef struct
{
  unsigned legs, groups, lpg, aud, burn, txm;
  unsigned split; /* R_TXS / R_TXS0: group 0 the leg's (r, e1), group 1 the sender's (r_f, e1_f) of u_f and v_f */
  unsigned own;   /* v_f's group: 0, or the sender's own, the last (R_TXS, R_TX_TAX with S = 1) */
  unsigned tax, fee, tb; /* R_TX_TAX, R_TX_TAX2: 1, F, the bit base of the bound rows */
  const aud2_t *a2;      /* ops 18 and 19: the form */
  unsigned copies;       /* legs with a copy for the second auditor, from leg 0 */
  unsigned E, e2f, bits, nbin, m1;      /* s1 slots (m1 without the Z slack polys) */
  unsigned dp, m, c, e;                 /* bit bases; d_j at 64 j */
  unsigned nblk, bst[NZ], bln[NZ];      /* exact-l2 blocks: s1 slots [bst, bst + bln) */
} shape_t;
#define SLOT(base, w, i, b) ((unsigned)(base) + (w) * (i) + (b))
/* leg j's group and auditor window: R_TX_TAX's payee and tax account in group 0 at windows 0 and 1, its fee payee in group 1
   at window 0 (PTX-0022); ops 18 and 19: the form's */
#define LEG_GROUP(H, j) ((H)->a2 != NULL ? ((H)->a2->grp >> 4 * (j)) & 15 : (H)->tax ? (j) == 2 : (j) / (H)->lpg)
#define LEG_WIN(H, j)                                                                                                  \
  ((H)->a2 != NULL ? ((H)->a2->win >> 4 * (j)) & 15 : (H)->tax ? ((j) == 2 ? 0 : (j)) : (j) % (H)->lpg)
/* the evaluation equations: 16 per leg, copy, v_f, row 6, row 7; R_TX_TAX's bound rows */
static unsigned
debit_evals (const shape_t *H)
{
  return 16 * (H->legs + 1 + H->aud * H->legs + H->copies + 2) + (H->tax ? TAX_POS * (2 + H->fee) + 16 : 0);
}
static int
shape_in_caps (const shape_t *H, unsigned nblk)
{
  const unsigned x[7] = { H->legs, H->groups, K * (1 + H->groups), debit_evals (H),
                          H->legs + 2 + H->aud * H->legs + H->copies, H->nbin, nblk };
  return pqz_in_caps (x);
}

static void
shape_of (const rel_t *R, shape_t *H)
{
  const aud2_t *a2 = aud2_of (R);
  const unsigned split = ((R->code & PQZ_REL_SPLIT) != 0 && R->op == PQZ_OP_TRANSFER)
                         || (R->op == PQZ_OP_TRANSFER_AUD2 && a2->S);
  const unsigned tax = R->op == PQZ_OP_TRANSFER_TAX || R->op == PQZ_OP_TRANSFER_TAX_AUD2,
                 f = R->op == PQZ_OP_TRANSFER_TAX ? tax_form (R) : 0, S = f >> 2,
                 F = a2 != NULL ? a2->F : (f >> 1) & 1;
  const unsigned M = R->legs, A = R->aud, C = a2 != NULL ? a2->copies : 0,
                 G = a2 != NULL             ? a2->groups
                     : R->op == PQZ_OP_BURN ? 1
                     : split                ? 2
                     : tax                  ? 1 + F + S
                                            : PQZ_TXM_GROUPS (M, R->aud);
  const unsigned nblk = 2 + 2 * G + M + 1 + A * M + C;
  unsigned g, z = 0;
  H->a2 = a2, H->copies = C;
  H->split = split;
  H->tax = tax, H->fee = F, H->own = a2 != NULL ? a2->own : split || S ? G - 1 : 0;
  H->legs = M, H->groups = G, H->lpg = PQZ_TXM_LPG (A), H->aud = A, H->burn = R->op == PQZ_OP_BURN;
  H->txm = R->op == PQZ_OP_TRANSFER_MULTI || (R->op == PQZ_OP_TRANSFER_AUD2 && !split);
  H->E = 2 * K + 2 * K * G, H->e2f = H->E + M, H->bits = H->e2f + 1 + A * M + C;
  H->nbin = (PQZ_BITS_BURN + 64 * M + (tax ? TAX_BITS (F) : 0) + 63) / 64, H->m1 = H->bits + H->nbin;
  H->dp = 64 * M, H->m = H->dp + PQZ_BITS_M, H->c = H->dp + PQZ_BITS_C, H->e = H->dp + PQZ_BITS_E;
  H->tb = H->dp + PQZ_BITS_BURN;
  H->nblk = 0;
  if (!shape_in_caps (H, nblk)) /* the blocks below would not fit; shape_ok refuses the shape */
    return;
  H->bst[z] = 0, H->bln[z++] = K;
  H->bst[z] = K, H->bln[z++] = K;
  for (g = 0; g < G; g++)
    {
      H->bst[z] = 2 * K + 2 * K * g, H->bln[z++] = K;
      H->bst[z] = 3 * K + 2 * K * g, H->bln[z++] = K;
    }
  /* every e2 vector its own block, bound 64 (pq-zero-knowledge.md §4.3; owner 2026-10-15, X-1: not one 64 sqrt(M) block):
     the legs' e2_j, e2_f, the auditor copies' e2_{a,j}, the second auditor's e2_{c,j}, contiguous from E */
  for (unsigned k = 0; k < M + 1 + A * M + C; k++)
    H->bst[z] = H->E + k, H->bln[z++] = 1;
  H->nblk = z;
}

/* the shape agrees with the relation's generated parameters (spec file and builder written together) and is inside the capacities */
static int
shape_ok (const rel_t *R, const shape_t *H)
{
  const lnp_tbox_params_struct *P = R->P;
  int ok = H->nbin == P->nbin && H->nblk == P->Z && H->m1 + P->Z == P->tbox->m1 && shape_in_caps (H, H->nblk);
  for (unsigned z = 0; ok && z < H->nblk; z++)
    ok &= P->n[z] == H->bln[z];
  return ok;
}

typedef struct
{
  polyvec_ptr pkf, pka, pkc, uT;      /* debit; pkc: ops 18 and 19 */
  polyvec_ptr pk[MAXL], u[MAXG];      /* debit: leg keys, group u; R_DS / R_DR: pk[0] = pk, u[0] = u */
  poly_t vT, vf, v[MAXL], va[MAXL], vc[MAXL]; /* debit; R_DS / R_DR: v[0] = v */
  uint64_t fee, amount;               /* amount: R_BURN, R_DS, R_DR */
  uint64_t rlo, tlo, rhi, thi, minamt, plo, flo; /* R_TX_TAX: the rule block's words 3 to 9 (PTX-0001) */
  unsigned win;                       /* R_DS / R_DR: the window of v (the kind word's w; R0-1) */
} txst_t;

/* coefficient term coef * bit(slot) into the evaleq vector accumulators (one poly per bit poly) */
static void
add_bit (poly_ptr acc[], unsigned slot, int64_t coef)
{
  poly_ptr p = acc[slot / 64];
  unsigned a = slot % 64; /* ct(X^-a * P) = P_a */
  int_ptr c;
  INT_T (t, 1);
  if (a == 0)
    c = poly_get_coeff (p, 0), int_set_i64 (t, coef);
  else
    c = poly_get_coeff (p, 64 - a), int_set_i64 (t, -coef);
  int_add (c, c, t);
}

/* ct(X^-i (e2 + bits)) + ct(X^-pki (pkrow^T x)) - rhs = 0: the pk product at coefficient pki (i, or 16 w + i for a v at
   window w: R0-1), the noise and the bits at coefficient i */
static void
evaleq (sys_t *S, unsigned idx, polyvec_ptr pkrow, unsigned off_x, unsigned pki, unsigned i, int e2idx, poly_ptr acc[],
        int64_t rhs)
{
  rel_t *R = S->R;
  abdlop_params_srcptr tb = R->P->tbox;
  polyring_srcptr Rq = tb->ring;
  const unsigned n = 2 * (tb->m1 + R->P->quad_eval->quad_eval->l);
  S->R2p[idx] = NULL;
  S->r1p[idx] = new_r1 (Rq, n);
  if (pkrow != NULL)
    for (unsigned j = 0; j < K; j++)
      mul_xinv (spolyvec_insert_elem (S->r1p[idx], 2 * (off_x + j)), polyvec_get_elem (pkrow, j), pki);
  if (e2idx >= 0)
    {
      poly_ptr p = spolyvec_insert_elem (S->r1p[idx], 2 * (unsigned)e2idx);
      poly_set_zero (p);
      if (i == 0)
        set_c (p, 0, 1);
      else
        set_c (p, PQZ_D - i, -1);
    }
  for (unsigned b = 0; b < S->nbin; b++)
    {
      poly_ptr p = spolyvec_insert_elem (S->r1p[idx], 2 * (S->bits + b));
      poly_set (p, acc[b]);
      poly_redc (p, p);
    }
  S->r1p[idx]->sorted = 0;
  spolyvec_sort (S->r1p[idx]);
  S->r0p[idx] = new_poly (Rq);
  set_c (S->r0p[idx], 0, rhs);
  poly_redc (S->r0p[idx], S->r0p[idx]);
}

static void
acc_zero (poly_ptr acc[], unsigned n)
{
  for (unsigned b = 0; b < n; b++)
    poly_set_zero (acc[b]);
}

static int64_t
cval (poly_ptr p, unsigned k)
{
  return int_get_i64 (poly_get_coeff (p, k));
}

static unsigned
digit (uint64_t x, unsigned i)
{
  return (unsigned)((x >> (4 * i)) & 15);
}

/* a be32 statement word that must be < 2^64 (pq-zero-knowledge.md §5: anything else is non-canonical) */
static int
rd_word64 (uint64_t *v, const uint8_t *p)
{
  int ok = 1;
  for (unsigned b = 0; b < 24; b++)
    ok &= p[b] == 0;
  *v = rd_be8 (p + 24);
  return ok;
}

static polyvec_ptr
new_vec (polyring_srcptr Rq)
{
  polyvec_ptr v = _alloc (sizeof (polyvec_t));
  polyvec_alloc (v, Rq, K);
  return v;
}

/* R_TX: header || pk_f || pk_t || pk_a || u_T || v_T || u || v_t || v_f || v_a; R_TX0: the same without pk_a and
   v_a; R_BURN: header || pk_f || u_T || v_T || u || v_f (pq-zero-knowledge.md §7.7); R_TXM: header || pk_f || pk_0 .. pk_{M-1}
   || [pk_a] || u_T || v_T || u_0 .. u_{G-1} || v_0 .. v_{M-1} || v_f || [v_{a,0} .. v_{a,M-1}] (the same order with
   M legs and G groups); ops 18 and 19: pk_c after [pk_a], the second auditor's v_{c,j} after the last v_a, op 18's payId
   after the header (hashed only). Reads fee, (R_BURN) amount, (the transfers) the auditorOn word and (R_TXM) the M word from
   the header; the rest of it is hashed only. */
static int
parse_debit (txst_t *T, polyring_srcptr Rq, const uint8_t *stmt, const shape_t *H)
{
  const uint8_t *p = stmt + PQZ_HEADER_BYTES;
  const unsigned M = H->legs, A = H->aud;
  uint64_t on = 0, legs = 0;
  unsigned j, g;
  int ok = rd_word64 (&T->fee, stmt + PQZ_HDR_FEE);
  T->amount = 0;
  if (H->burn)
    ok &= rd_word64 (&T->amount, stmt + PQZ_HDR_AMOUNT);
  else /* R6: the word says what the length says, 1 with pk_a and v_a, 0 without */
    {
      ok &= rd_word64 (&on, stmt + PQZ_HDR_AUDITOR_ON); /* two statements: on is read after the call */
      ok &= on == (uint64_t)A;
    }
  if (H->txm) /* R4: the M word names the relation (pqz_verify picked it by the word, so this holds) */
    {
      ok &= rd_word64 (&legs, stmt + PQZ_HDR_LEGS);
      ok &= legs == (uint64_t)M;
    }
  if (H->tax) /* the rule block: every word in its range, a fee payee exactly on the forms with the leg, no fee word without */
    {
      const uint8_t *q = p;
      unsigned payee = 0;
      p += PQZ_TAX_BLOCK_BYTES;
      for (j = 64; j < 96; j++)
        payee |= q[j];
      ok &= (payee != 0) == (H->fee != 0);
      ok &= rd_word64 (&T->rlo, q + 3 * 32) & rd_word64 (&T->tlo, q + 4 * 32) & rd_word64 (&T->rhi, q + 5 * 32)
            & rd_word64 (&T->thi, q + 6 * 32) & rd_word64 (&T->minamt, q + 7 * 32) & rd_word64 (&T->plo, q + 8 * 32)
            & rd_word64 (&T->flo, q + 9 * 32);
      ok &= T->rlo <= (uint64_t)TAX_PPM && T->rhi <= (uint64_t)TAX_PPM && T->plo <= (uint64_t)TAX_PPM;
      ok &= H->fee || (T->plo == 0 && T->flo == 0);
      if (!ok)
        return 0; /* no row is built from a word out of its range */
    }
  else if (H->a2 != NULL)
    p += 32; /* payId */
  T->pkf = new_vec (Rq), T->uT = new_vec (Rq);
  poly_alloc (T->vT, Rq), poly_alloc (T->vf, Rq);
  ok &= rd_polyvec (T->pkf, p), p += PQZ_POLYVEC_BYTES;
  for (j = 0; j < M; j++)
    {
      T->pk[j] = new_vec (Rq);
      ok &= rd_polyvec (T->pk[j], p), p += PQZ_POLYVEC_BYTES;
    }
  if (A)
    {
      T->pka = new_vec (Rq);
      ok &= rd_polyvec (T->pka, p), p += PQZ_POLYVEC_BYTES;
    }
  if (H->copies)
    {
      T->pkc = new_vec (Rq);
      ok &= rd_polyvec (T->pkc, p), p += PQZ_POLYVEC_BYTES;
    }
  ok &= rd_polyvec (T->uT, p), p += PQZ_POLYVEC_BYTES;
  ok &= rd_poly (T->vT, p, 16), p += PQZ_V_BYTES;
  for (g = 0; g < (H->split ? 1 : H->groups); g++)
    {
      T->u[g] = new_vec (Rq);
      ok &= rd_polyvec (T->u[g], p), p += PQZ_POLYVEC_BYTES;
    }
  for (j = 0; j < M; j++)
    {
      poly_alloc (T->v[j], Rq);
      ok &= rd_poly (T->v[j], p, 16), p += PQZ_V_BYTES;
    }
  ok &= rd_poly (T->vf, p, 16), p += PQZ_V_BYTES;
  for (j = 0; j < A * M; j++)
    {
      poly_alloc (T->va[j], Rq);
      ok &= rd_poly (T->va[j], p, 16), p += PQZ_V_BYTES;
    }
  for (j = 0; j < H->copies; j++)
    {
      poly_alloc (T->vc[j], Rq);
      ok &= rd_poly (T->vc[j], p, 16), p += PQZ_V_BYTES;
    }
  if (H->split) /* R_TXS / R_TXS0: u_f = u_1 after the last v */
    {
      T->u[1] = new_vec (Rq);
      ok &= rd_polyvec (T->u[1], p), p += PQZ_POLYVEC_BYTES;
    }
  return ok;
}

/* one of R_TX_TAX's rows L, U, F: sum_t coef[t] d_leg[t][i] + pub[i] + k[i-1] - y[i] - 16 k[i] = 0 at i < 22; a digit above
   index 15 is the constant 0, k[-1] = k[21] = 0 */
typedef struct
{
  unsigned base, leg[2];
  int64_t coef[2], pub[TAX_POS];
} bound_t;

static unsigned
tax_bounds (const txst_t *T, const shape_t *H, bound_t B[3])
{
  const unsigned n = H->fee ? 3 : 2;
  const uint64_t rate[3] = { T->rlo, T->rhi, T->plo }, lim[3] = { T->tlo, T->thi, T->flo };
  for (unsigned t = 0; t < n; t++)
    {
      const int64_t sg = t == 1 ? -1 : 1; /* L, F: 10^6 leg + (10^6 - 1) >= rate N + 10^6 lim; U the other way */
      B[t].base = H->tb + (t == 0 ? 0 : t == 1 ? TAX_ROW : TAX_F);
      B[t].leg[0] = t == 2 ? 2 : 1, B[t].coef[0] = sg * TAX_PPM;
      B[t].leg[1] = 0, B[t].coef[1] = -sg * (int64_t)rate[t];
      for (unsigned i = 0; i < TAX_POS; i++)
        B[t].pub[i] = (t != 1 && i < 16 ? (int64_t)digit ((uint64_t)TAX_PPM - 1, i) : 0)
                      - (i < 16 ? sg * TAX_PPM * (int64_t)digit (lim[t], i) : 0);
    }
  return n;
}

/* rows L, U [, F], then M: w[i] + mu[i] + m[i-1] - d_N[i] - 16 m[i] = 0; from equation e on, returns the next */
static unsigned
tax_rows (sys_t *S, const txst_t *T, const shape_t *H, poly_ptr acc[], unsigned e)
{
  bound_t B[3];
  const unsigned n = tax_bounds (T, H, B);
  unsigned i, b;
  for (unsigned t = 0; t < n; t++)
    for (i = 0; i < TAX_POS; i++)
      {
        const unsigned k = B[t].base + 4 * TAX_POS;
        int64_t rhs = B[t].pub[i];
        acc_zero (acc, H->nbin);
        for (b = 0; b < 4; b++)
          {
            for (unsigned l = 0; l < 2 && i < 16; l++)
              add_bit (acc, SLOT (64 * B[t].leg[l], 4, i, b), B[t].coef[l] * (1 << b));
            add_bit (acc, SLOT (B[t].base, 4, i, b), -((int64_t)1 << b));
          }
        if (i > 0)
          {
            for (b = 0; b < TAX_CB; b++)
              add_bit (acc, SLOT (k, TAX_CB, i - 1, b), (int64_t)1 << b);
            rhs -= TAX_OFF;
          }
        if (i < TAX_POS - 1)
          {
            for (b = 0; b < TAX_CB; b++)
              add_bit (acc, SLOT (k, TAX_CB, i, b), -((int64_t)16 << b));
            rhs += 16 * TAX_OFF;
          }
        evaleq (S, e++, NULL, 0, 0, 0, -1, acc, rhs);
      }
  for (i = 0; i < 16; i++)
    {
      const unsigned w = H->tb + TAX_M, m = w + 64;
      acc_zero (acc, H->nbin);
      for (b = 0; b < 4; b++)
        {
          add_bit (acc, SLOT (w, 4, i, b), (int64_t)1 << b);
          add_bit (acc, SLOT (0, 4, i, b), -((int64_t)1 << b));
        }
      if (i > 0)
        add_bit (acc, m + i - 1, 1);
      if (i < 15)
        add_bit (acc, m + i, -16);
      evaleq (S, e++, NULL, 0, 0, 0, -1, acc, digit (T->minamt, i));
    }
  return e;
}

/* The rows of pq-zero-knowledge.md §7.4 with M legs (P6-ANON plan §3): row 1 pk_f = A s_f + e_f; row 2 u_g = A^T r_g + e1_g
   per group; per coefficient i < 16, in this order: row 3 per leg j (pk_j^T r_{g(j)})_i + e2_j,i + Delta d_j,i - v_j,i,
   g(j) = j / lpg, row 4 (pk_f^T r_0)_i + e2_f,i + Delta d'_i - v_f,i, row 5 per leg (auditor on)
   (pk_a^T r_{g(j)})_{16 (j mod lpg) + i} + e2_{a,j},i + Delta d_j,i - v_{a,j},i (R0-1: every copy of a group its own
   coefficients),
   row 6 (u_T^T s_f)_i + Delta M_i + (e_T,i + 2^26) - 2^26 - v_T,i, row 7 (over Z, all terms < 2^17) M_i + c_{i-1}
   - d'_i - sum_j d_j,i - f_i - 16 c_i = 0. R_TX is M = 1 with the auditor, R_TX0 without (row 5 skipped); R_BURN is
   M = 0 with Delta d_i (row 4 has none: d' is the witness) and d_i (row 7) public in the constant term. One code
   path for every amount: a decoy is a leg whose digits are 0 (plan R6). */
static int
build_debit (sys_t *S, txst_t *T, const uint8_t *stmt, rel_t *R)
{
  shape_t H;
  polyring_srcptr Rq = R->P->tbox->ring;
  poly_ptr acc[NBIN];
  unsigned i, j, b, g, e = 0;

  shape_of (R, &H);
  if (!shape_ok (R, &H))
    return 0;
  const unsigned M = H.legs, A = H.aud, nbin = H.nbin, m1 = H.m1;
  S->R = R;
  S->N = K * (1 + H.groups);
  S->M = debit_evals (&H);
  S->bits = H.bits;
  S->nbin = nbin;
  if (!parse_debit (T, Rq, stmt, &H))
    return 0;
  for (b = 0; b < nbin; b++)
    acc[b] = new_poly (Rq);

  /* row 1: pk_f = A s_f + e_f ; row 2: u_g = A^T r_g + e1_g */
  for (i = 0; i < K; i++)
    add_lin_row (S, i, 0, i, 0, K, polyvec_get_elem (T->pkf, i));
  for (g = 0; g < H.groups; g++)
    for (i = 0; i < K; i++)
      add_lin_row (S, K * (1 + g) + i, 1, i, 2 * K + 2 * K * g, 3 * K + 2 * K * g, polyvec_get_elem (T->u[g], i));

  for (i = 0; i < 16; i++)
    {
      const int64_t dpub = H.burn ? digit (T->amount, i) : 0;
      /* rows 3-5: (pk^T r)_i + e2_i + Delta * digit_i - v_i = 0 */
      for (j = 0; j < M; j++)
        {
          acc_zero (acc, nbin);
          for (b = 0; b < 4; b++)
            add_bit (acc, SLOT (64 * j, 4, i, b), DELTA << b);
          evaleq (S, e++, T->pk[j], 2 * K + 2 * K * LEG_GROUP (&H, j), i, i, (int)(H.E + j), acc, -cval (T->v[j], i));
        }
      acc_zero (acc, nbin);
      for (b = 0; b < 4; b++)
        add_bit (acc, SLOT (H.dp, 4, i, b), DELTA << b);
      /* v_f under group 0, or on R_TXS / R_TXS0 under the sender's own group 1 (r_f, e1_f): CTR-PQZ-0004's row 4' */
      evaleq (S, e++, T->pkf, 2 * K + 2 * K * H.own, i, i, (int)H.e2f, acc, -cval (T->vf, i));
      for (j = 0; j < A * M; j++)
        {
          acc_zero (acc, nbin);
          for (b = 0; b < 4; b++)
            add_bit (acc, SLOT (64 * j, 4, i, b), DELTA << b);
          evaleq (S, e++, T->pka, 2 * K + 2 * K * LEG_GROUP (&H, j), 16 * LEG_WIN (&H, j) + i, i,
                  (int)(H.e2f + 1 + j), acc,
                  -cval (T->va[j], i));
        }
      for (j = 0; j < H.copies; j++) /* SAU-0022: the state's row on pk_c, at the leg's window of its group */
        {
          acc_zero (acc, nbin);
          for (b = 0; b < 4; b++)
            add_bit (acc, SLOT (64 * j, 4, i, b), DELTA << b);
          evaleq (S, e++, T->pkc, 2 * K + 2 * K * LEG_GROUP (&H, j), 16 * LEG_WIN (&H, j) + i, i,
                  (int)(H.e2f + 1 + A * M + j), acc, -cval (T->vc[j], i));
        }
      /* row 6: (u_T^T s_f)_i + Delta M_i + (e_T,i + 2^26) - 2^26 - v_T,i = 0 */
      acc_zero (acc, nbin);
      for (b = 0; b < PQZ_MBITS; b++)
        add_bit (acc, SLOT (H.m, PQZ_MBITS, i, b), DELTA << b);
      for (b = 0; b < PQZ_EBITS; b++)
        add_bit (acc, SLOT (H.e, PQZ_EBITS, i, b), (int64_t)1 << b);
      evaleq (S, e++, T->uT, 0, i, i, -1, acc, -cval (T->vT, i) - PQZ_EOFF);
      /* row 7 (over Z, all terms < 2^17): M_i + c_{i-1} - d'_i - sum_j d_j,i - f_i - 16 c_i = 0, c = cbits - 64 */
      acc_zero (acc, nbin);
      int64_t rhs = -(int64_t)digit (T->fee, i) - dpub;
      for (b = 0; b < PQZ_MBITS; b++)
        add_bit (acc, SLOT (H.m, PQZ_MBITS, i, b), (int64_t)1 << b);
      if (i >= 1)
        {
          for (b = 0; b < PQZ_CBITS; b++)
            add_bit (acc, SLOT (H.c, PQZ_CBITS, i - 1, b), (int64_t)1 << b);
          rhs -= 64;
        }
      for (b = 0; b < 4; b++)
        {
          add_bit (acc, SLOT (H.dp, 4, i, b), -((int64_t)1 << b));
          for (j = 0; j < M; j++)
            add_bit (acc, SLOT (64 * j, 4, i, b), -((int64_t)1 << b));
        }
      if (i <= 14)
        {
          for (b = 0; b < PQZ_CBITS; b++)
            add_bit (acc, SLOT (H.c, PQZ_CBITS, i, b), -((int64_t)16 << b));
          rhs += 16 * 64;
        }
      evaleq (S, e++, NULL, 0, i, i, -1, acc, rhs);
    }
  if (H.tax)
    e = tax_rows (S, T, &H, acc, e);
  if (e != S->M) /* every counted equation written, none past the tables */
    return 0;

  for (unsigned z = 0; z < H.nblk; z++)
    S->Es[z] = new_sel (Rq, H.bln[z], m1, H.bst[z]);
  S->Ps = new_sel (Rq, nbin, m1, H.bits);
  /* e2_0 (the first leg; R_TX, R_TX0: e2_t) / e2_f (R_BURN), |coefficients| <= 20 < 64 (Bprime) */
  S->Ds = new_sel (Rq, 1, m1, H.E);
  return 1;
}

/* ---- R_DS and R_DR (disclosure, pq-zero-knowledge.md §7.9) ---- */

/* opTag || proofSystemId || chainId || chainUid || token || registry || entryRef || amount || kind (32-byte words)
   || pk || u || v; amount, the kind word's window w (kind = OpeningKind + 256 w < 2^16, w < wmax; R0-1), pk, u, v enter
   the equations, the rest is hashed */
static int
parse_disc (txst_t *T, polyring_srcptr Rq, const uint8_t *stmt, unsigned wmax)
{
  const uint8_t *p = stmt + PQZ_DISC_PK;
  uint64_t kind;
  int ok = rd_word64 (&T->amount, stmt + PQZ_DISC_AMOUNT);
  ok &= rd_word64 (&kind, stmt + PQZ_DISC_KIND);
  ok &= kind >> 16 == 0 && (kind >> 8) < wmax;
  T->win = (unsigned)((kind >> 8) & 3);
  T->pk[0] = new_vec (Rq), T->u[0] = new_vec (Rq);
  poly_alloc (T->v[0], Rq);
  ok &= rd_polyvec (T->pk[0], p), p += PQZ_POLYVEC_BYTES;
  ok &= rd_polyvec (T->u[0], p), p += PQZ_POLYVEC_BYTES;
  ok &= rd_poly (T->v[0], p, 16);
  return ok;
}

/* R_DS: u = A^T r + e1; (pk^T r)_i + e2_i + Delta d_i - v_i = 0 */
static int
build_ds (sys_t *S, txst_t *T, const uint8_t *stmt)
{
  rel_t *R = &DS;
  polyring_srcptr Rq = R->P->tbox->ring;
  S->R = R;
  S->N = K;
  S->M = 16;
  S->bits = 2 * K + 1;
  S->nbin = 0;
  if (!parse_disc (T, Rq, stmt, 1)) /* R_DS: window 0 (the sender's v_t) */
    return 0;
  for (unsigned i = 0; i < K; i++)
    add_lin_row (S, i, 1, i, 0, K, polyvec_get_elem (T->u[0], i));
  for (unsigned i = 0; i < 16; i++)
    evaleq (S, i, T->pk[0], 0, i, i, 2 * K, NULL, DELTA * digit (T->amount, i) - cval (T->v[0], i));
  S->Es[0] = new_sel (Rq, K, 2 * K + 1, 0);
  S->Es[1] = new_sel (Rq, K, 2 * K + 1, K);
  S->Es[2] = new_sel (Rq, 1, 2 * K + 1, 2 * K);
  S->Ps = NULL;
  S->Ds = new_sel (Rq, 1, 2 * K + 1, 2 * K); /* e2_t, |coefficients| <= 20 < 64 (ds_params.sage Bprime) */
  return 1;
}

/* R_DR: pk = A s + e; (u^T s)_{16 w + i} + (e'_i + E) - E + Delta d_i - v_i = 0 (w the kind word's window: R0-1) */
static int
build_dr (sys_t *S, txst_t *T, const uint8_t *stmt)
{
  rel_t *R = &DR;
  polyring_srcptr Rq = R->P->tbox->ring;
  poly_ptr acc[DR_NBIN];
  S->R = R;
  S->N = K;
  S->M = 16;
  S->bits = 2 * K;
  S->nbin = DR_NBIN;
  if (!parse_disc (T, Rq, stmt, PQZ_S_AUD))
    return 0;
  for (unsigned b = 0; b < DR_NBIN; b++)
    acc[b] = new_poly (Rq);
  for (unsigned i = 0; i < K; i++)
    add_lin_row (S, i, 0, i, 0, K, polyvec_get_elem (T->pk[0], i));
  for (unsigned i = 0; i < 16; i++)
    {
      acc_zero (acc, DR_NBIN);
      for (unsigned b = 0; b < PQZ_EBITS; b++)
        add_bit (acc, PQZ_EBITS * i + b, (int64_t)1 << b);
      evaleq (S, i, T->u[0], 0, 16 * T->win + i, i, -1, acc, DELTA * digit (T->amount, i) - cval (T->v[0], i) - PQZ_EOFF);
    }
  S->Es[0] = new_sel (Rq, K, 2 * K + DR_NBIN, 0);
  S->Es[1] = new_sel (Rq, K, 2 * K + DR_NBIN, K);
  S->Ps = new_sel (Rq, DR_NBIN, 2 * K + DR_NBIN, 2 * K);
  S->Ds = new_sel (Rq, 1, 2 * K + DR_NBIN, 0); /* s[0], l2 <= BPRIME_S0 = 8 (dr_params.sage Bprime, an l2 bound: R0-C2) */
  return 1;
}


/* ---------------------------------------------------------------- prove / verify */

typedef struct
{
  polyvec_t tA1, tA2, tB, h, z1, z21, hint, z3, z4, s1, s2, m;
  poly_t c;
} pf_t;

static void
pf_alloc (pf_t *F, const lnp_tbox_params_struct *P)
{
  abdlop_params_srcptr tb = P->tbox;
  polyring_srcptr Rq = tb->ring;
  polyvec_alloc (F->tA1, Rq, tb->kmsis);
  polyvec_alloc (F->tA2, Rq, tb->kmsis);
  polyvec_alloc (F->tB, Rq, tb->l + tb->lext);
  polyvec_alloc (F->h, Rq, P->quad_eval->lambda / 2);
  polyvec_alloc (F->z1, Rq, tb->m1);
  polyvec_alloc (F->z21, Rq, tb->m2 - tb->kmsis);
  polyvec_alloc (F->hint, Rq, tb->kmsis);
  polyvec_alloc (F->z3, Rq, 256 / PQZ_D);
  polyvec_alloc (F->z4, Rq, 256 / PQZ_D);
  polyvec_alloc (F->s1, Rq, tb->m1);
  polyvec_alloc (F->s2, Rq, tb->m2);
  polyvec_alloc (F->m, Rq, tb->l + tb->lext);
  poly_alloc (F->c, Rq);
  polyvec_set_zero (F->s1);
  polyvec_set_zero (F->m);
}

#ifdef PQZ_TEST_HOOKS
/* Test-only cheating prover (bench txm_check, P6-ANON pre-review L-1; never in libpqz): when set, the debit witness's
   carry / range checks and the l2 slack refusal are skipped (a block over its bound gets upsilon 0), and the proof is
   emitted although LaZer's prover self-checks fail (rc 0 then; a rejection-loop cap still fails). The verifiers
   must reject every such proof of a false witness. */
int pqz_test_cheat;
#define CHEAT pqz_test_cheat
#else
#define CHEAT 0
#endif

#ifdef PQZ_L2DOM_POC
/* Test-only cheating prover (pqz-core/pqzl/l2dom/, never in a production build): when set, pool the l2 slack of all
   Z blocks, sum_z (B_z^2 - ||x_z||^2), and spread it greedily over the upsilon_z (each holds bitlen(B_z^2) bits), so a
   block may exceed its own B_z as long as sum_z ||x_z||^2 <= sum_z B_z^2. Checks whether the verifier enforces each
   exact-l2 equation separately. */
int pqz_l2dom_poc;
#define POC_IGNORE_ERR (pqz_l2dom_poc || CHEAT) /* and emit the proof although the prover's own self-checks fail */
#else
#define POC_IGNORE_ERR CHEAT
#endif

/* s1 slack polys: upsilon_i = binexp(B_i^2 - ||x_i||^2) */
static int
set_upsilon (const lnp_tbox_params_struct *P, polyvec_t s1, const unsigned *start, const unsigned *len)
{
  const unsigned m1 = P->tbox->m1 - P->Z;
#ifdef PQZ_L2DOM_POC
  if (pqz_l2dom_poc)
    {
      int64_t slack = 0;
      for (unsigned z = 0; z < P->Z; z++)
        {
          slack += int_get_i64 (P->l2Bsqr[z]);
          for (unsigned j = 0; j < len[z]; j++)
            slack -= l2sq_poly (polyvec_get_elem (s1, start[z] + j));
          poly_set_zero (polyvec_get_elem (s1, m1 + z));
        }
      if (slack < 0)
        return 0;
      for (unsigned z = 0; z < P->Z; z++)
        {
          /* upsilon_z carries bits 2^0 .. 2^(bitlen(B_z^2) - 1) */
          int64_t cap = ((int64_t)2 << (63 - __builtin_clzll (int_get_i64 (P->l2Bsqr[z])))) - 1;
          int64_t put = slack < cap ? slack : cap;
          INT_T (d, 2 * P->tbox->ring->q->nlimbs);
          int_set_i64 (d, put);
          int_binexp (polyvec_get_elem (s1, m1 + z), NULL, d);
          slack -= put;
        }
      if (slack > 0)
        return 0;
      return 1;
    }
#endif
  for (unsigned z = 0; z < P->Z; z++)
    {
      int64_t n2 = 0;
      for (unsigned j = 0; j < len[z]; j++)
        n2 += l2sq_poly (polyvec_get_elem (s1, start[z] + j));
      INT_T (d, 2 * P->tbox->ring->q->nlimbs);
      int_set (d, P->l2Bsqr[z]);
      INT_T (n2t, 2 * P->tbox->ring->q->nlimbs);
      int_set_i64 (n2t, n2);
      int_sub (d, d, n2t);
      int above = int_sgn (d) < 0;
      PQZ_CT_PUBLIC (&above, sizeof above); /* review E: the witness-valid verdict is public (prove fails) */
      if (above)
        {
          if (!CHEAT)
            return 0; /* witness above its norm bound */
          int_set_i64 (d, 0);
        }
      int_binexp (polyvec_get_elem (s1, m1 + z), NULL, d);
    }
  return 1;
}

/* Hedged prover seeds (pq-zero-knowledge.md CTR-PQZ-0019; P6e D6): ex[0..32) seeds the commitment randomness s2, ex[32..64)
   every mask of lnp_tbox_prove; each = SHAKE128(tag || rnd32 || wh || hash0) with tag "SCAAS-PQZ-PROVER-RND-V2" /
   "...-SUB-V2" and wh = SHAKE128("SCAAS-PQZ-PROVER-WIT-V2" || wit)[0..32). A repeated or weak rnd32 for two witnesses
   or two statements still gives unrelated masks (V1 hashed rnd32 alone). Not static: the tests check it directly. */
void
pqz_prover_seeds (uint8_t ex[64], const uint8_t rnd32[32], const uint8_t *wit, size_t wit_len,
                  const uint8_t hash0[32])
{
  uint8_t wh[64];
  shake_tag (wh, "SCAAS-PQZ-PROVER-WIT-V2", wit, wit_len, NULL, 0);
  memcpy (wh + 32, hash0, 32);
  shake_tag (ex, "SCAAS-PQZ-PROVER-RND-V2", rnd32, 32, wh, 64);
  shake_tag (ex + 32, "SCAAS-PQZ-PROVER-SUB-V2", rnd32, 32, wh, 64);
  explicit_bzero (wh, sizeof wh);
}

#ifdef PQZ_TEST_HOOKS
uint8_t pqz_test_last_ex[64]; /* the seeds the last do_prove used (test/pqz_sv_diff.c compares them) */
#endif

static int
do_prove (sys_t *S, pf_t *F, const uint8_t hash0[32], const uint8_t *wit, size_t wit_len,
          const uint8_t rnd32[32], size_t cap, uint8_t *proof, size_t *proof_len)
{
  const lnp_tbox_params_struct *P = S->R->P;
  abdlop_params_srcptr tb = P->tbox;
  uint8_t hash[32], ex[64];
  INT_T (lo, 1);
  INT_T (hi, 1);
  uint8_t buf[PQZ_MAX_PROOF_AUD2 + 4096];
  size_t len;

  pqz_prover_seeds (ex, rnd32, wit, wit_len, hash0);
#ifdef PQZ_TEST_HOOKS
  memcpy (pqz_test_last_ex, ex, 64);
#endif
  int_set_i64 (lo, -tb->nu);
  int_set_i64 (hi, tb->nu);
  polyvec_urandom_bnd (F->s2, lo, hi, ex, 0);
  memcpy (hash, hash0, 32);
  abdlop_commit (F->tA1, F->tA2, F->tB, F->s1, F->m, F->s2, S->R->A1, S->R->A2p, S->R->Bp, tb);
  pqz_ct_public_polyvec (F->tA1); /* review E: the commitment, hashed and sent (tA2, its low part, stays secret) */
  pqz_ct_public_polyvec (F->tB);
  abdlop_hashcomm (hash, F->tA1, F->tB, tb);
  lnp_tbox_prove (hash, F->tB, F->h, F->c, F->z1, F->z21, F->hint, F->z3, F->z4, F->s1, F->m, F->s2, F->tA2,
                  S->R->A1, S->R->A2p, S->R->Bp, S->R2, S->r1, S->N, S->R2p, S->r1p, S->r0p, S->M, S->Es, NULL,
                  NULL, S->Ps, NULL, NULL, S->Ds, NULL, NULL, ex + 32, P);
  explicit_bzero (ex, sizeof ex); /* secret-derived; the arena is wiped at the end of pqz_prove (Q-B) */
  if (pqz_err && !POC_IGNORE_ERR)
    return pqz_err;
  if (!encproof (buf, sizeof buf, &len, F->tA1, F->tB, F->h, F->c, F->z1, F->z21, F->hint, F->z3, F->z4, P)
      || len > cap || len > *proof_len)
    return PQZ_ERR_INPUT;
  memcpy (proof, buf, len);
  *proof_len = len;
  return CHEAT && pqz_err == PQZ_ERR_INTERNAL ? PQZ_OK : pqz_err;
}

static int
do_verify (sys_t *S, pf_t *F, const uint8_t hash0[32], size_t cap, const uint8_t *proof, size_t proof_len)
{
  const lnp_tbox_params_struct *P = S->R->P;
  uint8_t hash[32];
  if (proof_len > cap
      || !pqz_decproof (proof_len, proof, F->tA1, F->tB, F->h, F->c, F->z1, F->z21, F->hint, F->z3, F->z4, P))
    return 0;
  polyvec_mod (F->h, F->h), polyvec_redc (F->h, F->h);
  poly_mod (F->c, F->c), poly_redc (F->c, F->c);
  polyvec_mod (F->z1, F->z1), polyvec_redc (F->z1, F->z1);
  polyvec_mod (F->z21, F->z21), polyvec_redc (F->z21, F->z21);
  polyvec_mod (F->z3, F->z3), polyvec_redc (F->z3, F->z3);
  polyvec_mod (F->z4, F->z4), polyvec_redc (F->z4, F->z4);
  memcpy (hash, hash0, 32);
  abdlop_hashcomm (hash, F->tA1, F->tB, P->tbox);
  return lnp_tbox_verify (hash, F->h, F->c, F->z1, F->z21, F->hint, F->z3, F->z4, F->tA1, F->tB, S->R->A1,
                          S->R->A2p, S->R->Bp, S->R2, S->r1, S->r0, S->N, S->R2p, S->r1p, S->r0p, S->M, S->Es,
                          NULL, NULL, S->Ps, NULL, NULL, S->Ds, NULL, NULL, P)
         == 1;
}

/* n witness coefficients (int8, or int16 LE if wide) into s1[off .. off + k) */
static const uint8_t *
wit_vec (polyvec_t s1, unsigned off, const uint8_t *p, int wide)
{
  for (unsigned j = 0; j < PQZ_N; j++)
    set_c (polyvec_get_elem (s1, off + j / 64), j % 64, wide ? rd_le16 (p + 2 * j) : (int8_t)p[j]);
  return p + (wide ? 2 * PQZ_N : PQZ_N);
}

/* x / d and x % d as C's '/' and '%' (truncated, d > 0) by the fixed-step restoring division of pqz_mpn.h (review E:
   the witness values are secret, and wasm32 keeps i64.div_s / i64.rem_s even for a constant d, whose latency is the
   engine's and the CPU's) */
static int64_t
ct_sdiv (int64_t x, uint64_t d, int64_t *rem)
{
  const uint64_t s = (uint64_t)(x >> 63);
  mp_limb_t n = ((uint64_t)x ^ s) - s, dd = d;
  const uint64_t q = pqz__div (NULL, &n, 1, &dd, 1); /* n: the remainder */
  *rem = (int64_t)((n ^ s) - s);
  return (int64_t)((q ^ s) - s);
}

/* w_i = centre(v_i - (u^T s)_{off + i}), s = s1[0 .. k) */
static void
dec_w (polyring_srcptr Rq, polyvec_ptr u, poly_ptr v, polyvec_t s1, unsigned off, int64_t w[16])
{
  polyvec_t s;
  poly_t acc;
  poly_alloc (acc, Rq);
  polyvec_get_subvec (s, s1, 0, K, 1);
  polyvec_dot (acc, u, s);
  poly_fromcrt (acc);
  for (unsigned i = 0; i < 16; i++)
    {
      /* review E: secret (u^T s); reduced and centred without a branch or a division */
      int64_t wv;
      ct_sdiv (cval (v, i) - cval (acc, off + i), PQZ_Q, &wv); /* wv = (v_i - acc_{off+i}) % q */
      /* the masks through the value barrier (review round 2, Q-G): no compiler may turn them back into a branch */
      wv -= (int64_t)PQZ_Q & (int64_t)pqz_ct_barrier ((uint64_t)(((int64_t)(PQZ_Q - 1) / 2 - wv) >> 63));
      wv += (int64_t)PQZ_Q & (int64_t)pqz_ct_barrier ((uint64_t)((wv + (int64_t)(PQZ_Q - 1) / 2) >> 63));
      w[i] = wv;
    }
  poly_free (acc);
}

/* v's low width bits into the bit slots from sl on */
static void
put_bits (const shape_t *H, polyvec_t s1, unsigned sl, unsigned width, int64_t v)
{
  for (unsigned b = 0; b < width; b++, sl++)
    set_c (polyvec_get_elem (s1, H->bits + sl / 64), sl % 64, (v >> b) & 1);
}

/* R_TX_TAX: the bound rows' slack digits and carries for the legs' digits; 1 if an end carry is not 0 or a carry is out of its
   range, i.e. the payment is outside its rule (PTX-0002). No branch on a digit. */
static int
tax_bits (const txst_t *T, const shape_t *H, int64_t d[][16], polyvec_t s1)
{
  bound_t B[3];
  const unsigned n = tax_bounds (T, H, B);
  int bad = 0;
  int64_t k, v, m = 0;
  for (unsigned t = 0; t < n; t++)
    {
      k = 0;
      for (unsigned i = 0; i < TAX_POS; i++)
        {
          v = B[t].pub[i] + k;
          for (unsigned l = 0; l < 2 && i < 16; l++)
            v += B[t].coef[l] * d[B[t].leg[l]][i];
          put_bits (H, s1, B[t].base + 4 * i, 4, v & 15);
          k = v >> 4;
          if (i < TAX_POS - 1)
            {
              bad |= (k < -TAX_OFF) | (k >= TAX_OFF);
              put_bits (H, s1, B[t].base + 4 * TAX_POS + TAX_CB * i, TAX_CB, k + TAX_OFF);
            }
        }
      bad |= k != 0;
    }
  for (unsigned i = 0; i < 16; i++)
    {
      v = d[0][i] - (int64_t)digit (T->minamt, i) - m;
      put_bits (H, s1, H->tb + TAX_M + 4 * i, 4, v & 15);
      m = -(v >> 4);
      if (i < 15)
        put_bits (H, s1, H->tb + TAX_M + 64 + i, 1, m);
    }
  bad |= m != 0;
  explicit_bzero (&k, sizeof k), explicit_bzero (&v, sizeof v), explicit_bzero (&m, sizeof m); /* Q-B */
  return bad;
}

/* debit witness (R_TX, R_TX0, R_BURN, R_TXM; the layout of pqz.h) -> s1 (incl. derived M, carries, e_T); returns 0
   if inconsistent */
static int
debit_witness (txst_t *T, const uint8_t *w, polyvec_t s1, const rel_t *R)
{
  shape_t H;
  /* the relation's own ring object: LaZer asserts operands share the ring pointer */
  polyring_srcptr Rq = R->P->tbox->ring;
  const uint8_t *p = w;
  unsigned i, j, b, g;
  int64_t d[MAXL][16], dp[16], dsum[16], M[16], eT[16], c[16];

  shape_of (R, &H);
  const unsigned L = H.legs, ne2 = H.bits - H.E;
  p = wit_vec (s1, 0, p, 0);
  p = wit_vec (s1, K, p, 1);
  for (g = 0; g < H.groups; g++)
    {
      p = wit_vec (s1, 2 * K + 2 * K * g, p, 0);
      p = wit_vec (s1, 3 * K + 2 * K * g, p, 1);
    }
  for (i = 0; i < ne2; i++)
    for (j = 0; j < 16; j++)
      set_c (polyvec_get_elem (s1, H.E + i), j, rd_le16 (p + 32 * i + 2 * j));
  p += 32 * ne2;
  /* the legs' digits (R_BURN: d = digits(amount), public), d'; one path for every amount (plan R6) */
  for (i = 0; i < 16; i++)
    {
      dsum[i] = H.burn ? digit (T->amount, i) : 0;
      for (j = 0; j < L; j++)
        d[j][i] = p[16 * j + i], dsum[i] += d[j][i];
      dp[i] = p[16 * L + i];
    }

  /* decrypt T with s_f: w_i = centre(v_T,i - (u_T^T s_f)_i), M_i = round(w_i / Delta), e_T = w - Delta M */
  {
    int64_t wv[16];
    dec_w (Rq, T->uT, T->vT, s1, 0, wv);
    for (i = 0; i < 16; i++)
      {
        /* review E: round half away from zero without a branch; the mask through the barrier (Q-G) */
        const int64_t sg = (int64_t)pqz_ct_barrier ((uint64_t)(wv[i] >> 63));
        int64_t r, m = ct_sdiv (wv[i] + (((DELTA / 2) ^ sg) - sg), DELTA, &r);
        M[i] = m;
        eT[i] = wv[i] - DELTA * m;
      }
    explicit_bzero (wv, sizeof wv); /* Q-B */
  }
  /* carries: c_i = (M_i + c_{i-1} - d'_i - sum_j d_j,i - f_i) / 16, exact, c_15 = 0 (so sum_j a_j + fee <= balance).
     review E: the checks run on secret values, so they are collected without a branch ('|', not '||') and only the
     verdict (witness consistent, public: prove fails otherwise) is declassified; same verdict as the early returns */
  int64_t cprev = 0;
  int bad = 0;
  for (i = 0; i < 16; i++)
    {
      int64_t s = M[i] + cprev - dp[i] - dsum[i] - (int64_t)digit (T->fee, i);
      bad |= (s & 15) != 0;                /* s % 16 != 0 */
      c[i] = (s + ((s >> 63) & 15)) >> 4; /* s / 16 (truncated), no division (review E) */
      cprev = c[i];
    }
  bad |= c[15] != 0;
  /* ranges (the proof shows them; an honest prover checks first) */
  for (i = 0; i < 16; i++)
    {
      bad |= (dp[i] > 15) | (M[i] < 0) | (M[i] >= (1 << PQZ_MBITS)) | (c[i] < -64) | (c[i] >= (1 << PQZ_CBITS) - 64)
             | (eT[i] < -PQZ_EOFF) | (eT[i] >= PQZ_EOFF);
      for (j = 0; j < L; j++)
        bad |= d[j][i] > 15;
    }
  if (H.tax)
    bad |= tax_bits (T, &H, d, s1);
  PQZ_CT_PUBLIC (&bad, sizeof bad);
  const int ok = !bad || CHEAT;
  for (i = 0; i < 16 && ok; i++)
    for (b = 0; b < PQZ_EBITS; b++) /* the widest field */
      {
        unsigned base[4] = { H.dp, H.m, H.c, H.e };
        int64_t vals[4] = { dp[i], M[i], c[i] + 64, eT[i] + PQZ_EOFF };
        unsigned widths[4] = { 4, PQZ_MBITS, PQZ_CBITS, PQZ_EBITS },
                 n[4] = { 4, PQZ_MBITS, i < 15 ? PQZ_CBITS : 0u, PQZ_EBITS };
        for (unsigned k = 0; k < 4; k++)
          if (b < n[k])
            {
              unsigned slot = SLOT (base[k], widths[k], i, b);
              set_c (polyvec_get_elem (s1, H.bits + slot / 64), slot % 64, (vals[k] >> b) & 1);
            }
        for (j = 0; j < L && b < 4; j++)
          {
            unsigned slot = SLOT (64 * j, 4, i, b);
            set_c (polyvec_get_elem (s1, H.bits + slot / 64), slot % 64, (d[j][i] >> b) & 1);
          }
      }
  /* Q-B: amounts, carries, noise (every exit) */
  explicit_bzero (d, sizeof d), explicit_bzero (dp, sizeof dp), explicit_bzero (dsum, sizeof dsum);
  explicit_bzero (M, sizeof M), explicit_bzero (eT, sizeof eT), explicit_bzero (c, sizeof c);
  return ok;
}

/* R_DR witness -> s1: s, e and the bits of e'_i + E, e'_i = centre(v_i - (u^T s)_{16 w + i}) - Delta d_i */
static int
dr_witness (txst_t *T, const uint8_t *w, polyvec_t s1)
{
  int64_t wv[16];
  wit_vec (s1, K, wit_vec (s1, 0, w, 0), 1);
  dec_w (DR.P->tbox->ring, T->u[0], T->v[0], s1, 16 * T->win, wv);
  int bad = 0;
  for (unsigned i = 0; i < 16; i++)
    {
      int64_t e = wv[i] - DELTA * digit (T->amount, i);
      bad |= (e < -PQZ_EOFF) | (e >= PQZ_EOFF); /* review E: no branch on the secret e */
      for (unsigned b = 0; b < PQZ_EBITS; b++)
        set_c (polyvec_get_elem (s1, 2 * K + (PQZ_EBITS * i + b) / 64), (PQZ_EBITS * i + b) % 64,
               ((e + PQZ_EOFF) >> b) & 1);
    }
  PQZ_CT_PUBLIC (&bad, sizeof bad); /* review E: the verdict is public (prove fails) */
  explicit_bzero (wv, sizeof wv);   /* Q-B */
  return !bad; /* bad: not an encryption of amount under this key */
}

/* the exact statement length of relation R */
static size_t
stmt_bytes (const rel_t *R)
{
  switch (R->code)
    {
    case PQZ_OP_REGISTER:
      return PQZ_REG_STMT_BYTES;
    case PQZ_OP_TRANSFER:
      return PQZ_TX_STMT_BYTES;
    case PQZ_REL_TX0:
      return PQZ_TX0_STMT_BYTES;
    case PQZ_REL_TXS:
      return PQZ_TXS_STMT_BYTES;
    case PQZ_REL_TXS0:
      return PQZ_TXS0_STMT_BYTES;
    case PQZ_OP_BURN:
      return PQZ_BURN_STMT_BYTES;
    case PQZ_OP_DISCLOSE_SENDER:
    case PQZ_OP_DISCLOSE_RECEIVER:
      return PQZ_DISC_STMT_BYTES;
    }
  if (R->op == PQZ_OP_TRANSFER_TAX)
    return TAX_STMT[tax_form (R)];
  if (aud2_of (R) != NULL)
    return aud2_of (R)->stmt;
  return PQZ_TXM_STMT_BYTES (R->legs, R->aud);
}

/* the statement of relation R (its length checked); 0 if the statement is malformed */
static int
build (sys_t *S, txst_t *T, const rel_t *R, const uint8_t *stmt, size_t stmt_len, polyvec_t pk)
{
  if (stmt_len != stmt_bytes (R))
    return 0;
  switch (R->code)
    {
    case PQZ_OP_REGISTER:
      return build_reg (S, stmt, pk);
    case PQZ_OP_TRANSFER:
      return build_debit (S, T, stmt, &TX);
    case PQZ_REL_TX0:
      return build_debit (S, T, stmt, &TX0);
    case PQZ_REL_TXS:
      return build_debit (S, T, stmt, &TXS);
    case PQZ_REL_TXS0:
      return build_debit (S, T, stmt, &TXS0);
    case PQZ_OP_BURN:
      return build_debit (S, T, stmt, &BURN);
    case PQZ_OP_DISCLOSE_SENDER:
      return build_ds (S, T, stmt);
    case PQZ_OP_DISCLOSE_RECEIVER:
      return build_dr (S, T, stmt);
    }
  if (R->op == PQZ_OP_TRANSFER_MULTI || R->op == PQZ_OP_TRANSFER_TAX || aud2_of (R) != NULL)
    return build_debit (S, T, stmt, (rel_t *)R);
  return 0;
}

/* op 7: the R_TXM shape named by the header's M word and auditorOn word (R4: the length alone does not fix it; the
   builder then requires the length of that shape). NULL without a header, for a non-canonical word or an M that is
   not built. */
static rel_t *
txm_rel (const uint8_t *stmt, size_t stmt_len)
{
  uint64_t m, a;
  if (stmt == NULL || stmt_len < PQZ_HEADER_BYTES)
    return NULL;
  int ok = rd_word64 (&m, stmt + PQZ_HDR_LEGS);
  ok &= rd_word64 (&a, stmt + PQZ_HDR_AUDITOR_ON);
  for (unsigned t = 0; ok && t < NTXM; t++)
    if (TXM[t].legs == m && TXM[t].aud == a)
      return &TXM[t];
  return NULL;
}

/* ops 18 and 19: the form named by the id, auditorOn and M (R_TXM2) or feePayee (R_TX_TAX2). NULL without a header, for another id, a
   non-canonical word or a form the set does not generate */
static rel_t *
aud2_rel (uint8_t op, const uint8_t *stmt, size_t stmt_len)
{
  const int taxed = op == PQZ_OP_TRANSFER_TAX_AUD2;
  uint64_t m, a;
  if (stmt == NULL || stmt_len < PQZ_HEADER_BYTES + PQZ_TAX_BLOCK_BYTES)
    return NULL;
  const int S = aud2_split (stmt);
  if (S < 0) /* the id before anything else is read (SAU-0025), as rel.rs */
    return NULL;
  const int okm = rd_word64 (&m, stmt + PQZ_HDR_LEGS);
  unsigned F = 0;
  for (unsigned j = 64; taxed && j < 96; j++)
    F |= stmt[PQZ_HEADER_BYTES + j];
  F = F != 0;
  if (taxed)
    m = 2 + F;
  else if (S == 1)
    m = 1;
  else if (!okm)
    return NULL;
  if (!rd_word64 (&a, stmt + PQZ_HDR_AUDITOR_ON))
    return NULL;
  for (unsigned t = 0; t < NAUD2; t++)
    if (AUD2[t].op == op && AUD2_F[t].S == S && AUD2_F[t].F == F && AUD2[t].legs == m && AUD2[t].aud == a)
      return &AUD2[t];
  return NULL;
}

/* the relation of op; op 1 by its length: R_TX0, R_TXS, R_TXS0 (u_f appended), else R_TX; op 7 by its header words, ops 18 and 19 by the id and theirs. NULL also
   when the statement is not exactly that relation's length: every entry (prove, verify, verify_fast) checks the length
   here, before the keys or tables are built and the statement hashed (review G-3 / H-4, fix A) */
static rel_t *
rel_of (uint8_t op, const uint8_t *stmt, size_t stmt_len)
{
  rel_t *R = NULL;
  switch (op)
    {
    case PQZ_OP_REGISTER:
      R = &REG;
      break;
    case PQZ_OP_TRANSFER:
      R = stmt_len == PQZ_TX0_STMT_BYTES    ? &TX0
          : stmt_len == PQZ_TXS_STMT_BYTES  ? &TXS
          : stmt_len == PQZ_TXS0_STMT_BYTES ? &TXS0
                                            : &TX;
      break;
    case PQZ_OP_BURN:
      R = &BURN;
      break;
    case PQZ_OP_DISCLOSE_SENDER:
      R = &DS;
      break;
    case PQZ_OP_DISCLOSE_RECEIVER:
      R = &DR;
      break;
    case PQZ_OP_TRANSFER_MULTI:
      R = txm_rel (stmt, stmt_len);
      break;
    case PQZ_OP_TRANSFER_TAX: /* the form by its length (the eight differ); the parser checks auditorOn and feePayee */
      for (unsigned t = 0; t < 8; t++)
        if (stmt_len == TAX_STMT[t])
          R = &TAX[t];
      break;
    case PQZ_OP_TRANSFER_AUD2:
    case PQZ_OP_TRANSFER_TAX_AUD2:
      R = aud2_rel (op, stmt, stmt_len);
      break;
    }
  return R != NULL && stmt_len == stmt_bytes (R) ? R : NULL;
}

/* R_REG / R_DR: the z4 filler s[0] within its Bprime (an honest prover's check, review R0-C2: the bimodal rejection of
   z4 is sized for ||s[0]|| <= BPRIME_S0); the verdict is public (prove fails) */
static int
s0_ok (polyvec_t s1)
{
  int ok = l2sq_poly (polyvec_get_elem (s1, 0)) <= BPRIME_S0 * BPRIME_S0;
  PQZ_CT_PUBLIC (&ok, sizeof ok);
  return ok || CHEAT;
}

/* witness -> s1 and the l2 slack (upsilon); 0 if the witness is malformed, inconsistent or above a bound */
static int
witness (txst_t *T, const rel_t *R, const uint8_t *wit, size_t wit_len, polyvec_t s1)
{
  static const unsigned st_reg[2] = { 0, K }, ln_reg[2] = { K, K };
  static const unsigned st_ds[3] = { 0, K, 2 * K }, ln_ds[3] = { K, K, 1 };
  const unsigned *st = st_reg, *ln = ln_reg;
  shape_t H;
  switch (R->code)
    {
    case PQZ_OP_REGISTER:
      if (wit_len != PQZ_REG_WIT_BYTES)
        return 0;
      wit_vec (s1, K, wit_vec (s1, 0, wit, 0), 1);
      if (!s0_ok (s1))
        return 0;
      break;
    case PQZ_OP_DISCLOSE_SENDER:
      if (wit_len != PQZ_DS_WIT_BYTES)
        return 0;
      wit = wit_vec (s1, K, wit_vec (s1, 0, wit, 0), 1);
      for (unsigned j = 0; j < 16; j++)
        set_c (polyvec_get_elem (s1, 2 * K), j, rd_le16 (wit + 2 * j));
      st = st_ds, ln = ln_ds;
      break;
    case PQZ_OP_DISCLOSE_RECEIVER:
      if (wit_len != PQZ_DR_WIT_BYTES || !dr_witness (T, wit, s1) || !s0_ok (s1))
        return 0;
      break;
    default: /* the debit relations (R_TX, R_TX0, R_TXS, R_TXS0, R_BURN, R_TXM): pqz.h's layout, one l2 slack per block */
      if (R->code != PQZ_OP_TRANSFER && R->code != PQZ_REL_TX0 && R->code != PQZ_REL_TXS && R->code != PQZ_REL_TXS0
          && R->code != PQZ_OP_BURN
          && R->op != PQZ_OP_TRANSFER_MULTI && R->op != PQZ_OP_TRANSFER_TAX && aud2_of (R) == NULL)
        return 0;
      shape_of (R, &H);
      if (wit_len != (1 + H.groups) * 3 * PQZ_N + 32 * (H.bits - H.E) + 16 * H.legs + 16
          || !debit_witness (T, wit, s1, R))
        return 0;
      st = H.bst, ln = H.bln;
      break;
    }
  return set_upsilon (R->P, s1, st, ln);
}

/* The quadratic systems LaZer holds have about (2 m1)^2 / 2 polynomials each, of which a part grows with the lines of A
   (K a block): a m1^2 + b m1 K + c, over every measured peak of ops 18 and 19 (all forms at the four sets but
   n2048-kmax1024's aud2m81), and 5 % over it: too small an arena stops the process. Figures:
   runs/2026-12-29-second-auditor-pqz-arena.txt; the nearest peak is n2048-kmax1024's aud2t011. c_oracle.rs holds every
   prove of the C core to the answer, those of ops 18 and 19 to 5 % under it.
   wasm32's structures are smaller: 0.8 of the fit before the refit to op 19 (a = 7600, not 7750), without the 5 %. With
   a = 7750 the formula would refuse n2048-kmax1024's aud2t001 and aud2t101 in its 512 MiB. */
uint64_t
pqz_prove_arena_bytes (uint8_t op, const uint8_t *stmt, size_t stmt_len)
{
  const rel_t *R = rel_of (op, stmt, stmt_len);
  if (R == NULL)
    return 0;
  const uint64_t m1 = R->P->tbox->m1, rest = 25000 * m1 * K + ((uint64_t)16 << 20);
  if (sizeof (void *) == 4)
    return (7600 * m1 * m1 + rest) / 5 * 4;
  const uint64_t b = 7750 * m1 * m1 + rest;
  return b + b / 20;
}

int
pqz_prove (uint8_t op, const uint8_t *stmt, size_t stmt_len, const uint8_t *wit, size_t wit_len,
           const uint8_t rnd32[32], uint8_t *proof, size_t *proof_len)
{
  sys_t S;
  pf_t F;
  txst_t T;
  polyvec_t pk;
  uint8_t h[32];
  int rc = PQZ_ERR_INPUT;
  rel_t *R = rel_of (op, stmt, stmt_len);

  if (!ready)
    return PQZ_ERR_INTERNAL;
  if (R == NULL)
    return PQZ_ERR_INPUT;
  pqz_err = PQZ_OK;
  pqz_arena_release (&base);
  if (rel_keys (R))
    {
      rc = pqz_err;
      pqz_arena_release (&base);
      return rc;
    }
  memset (&S, 0, sizeof (S));
  pqz_stmt_hash (h, op, stmt, stmt_len);
  if (op == PQZ_OP_REGISTER)
    polyvec_alloc (pk, REG.P->tbox->ring, K);
  pf_alloc (&F, R->P);
  if (build (&S, &T, R, stmt, stmt_len, pk) && witness (&T, R, wit, wit_len, F.s1))
    rc = do_prove (&S, &F, h, wit, wit_len, rnd32, pqz_max_proof (stmt), proof, proof_len);
  if (pqz_err && !POC_IGNORE_ERR)
    rc = pqz_err;
  /* Q-B: the witness copy, commitment randomness, message part and tA2, then everything the call used */
  wipe_vec (F.s1), wipe_vec (F.s2), wipe_vec (F.m), wipe_vec (F.tA2);
  pqz_arena_wipe_release (&base);
  return rc;
}

int
pqz_verify (uint8_t op, const uint8_t *stmt, size_t stmt_len, const uint8_t *proof, size_t proof_len)
{
  sys_t S;
  pf_t F;
  txst_t T;
  polyvec_t pk;
  uint8_t h[32];
  int ok = 0;
  rel_t *R = rel_of (op, stmt, stmt_len);

  if (!ready || R == NULL || proof_len > pqz_max_proof (stmt)) /* before the keys and the hash (fix A) */
    return 0;
  pqz_err = PQZ_OK;
  pqz_arena_release (&base);
  if (rel_keys (R))
    {
      pqz_arena_release (&base);
      return 0;
    }
  memset (&S, 0, sizeof (S));
  pqz_stmt_hash (h, op, stmt, stmt_len);
  if (op == PQZ_OP_REGISTER)
    polyvec_alloc (pk, REG.P->tbox->ring, K);
  pf_alloc (&F, R->P);
  if (build (&S, &T, R, stmt, stmt_len, pk))
    ok = do_verify (&S, &F, h, pqz_max_proof (stmt), proof, proof_len);
  if (pqz_err)
    ok = 0;
  pqz_arena_release (&base);
  return ok;
}

#ifdef PQZ_SV
/* the specialised verifier (pqz_sv.c): same statements, same transcript, same accept / reject. Its tables for op are
   built at the first pqz_verify_fast of op, after the relation's ABDLOP keys, and kept below the base mark like
   them; a build without PQZ_SV (SV=0 ./build.sh wasm, the wallet's prover) has neither the code nor the tables */
int
pqz_verify_fast (uint8_t op, const uint8_t *stmt, size_t stmt_len, const uint8_t *proof, size_t proof_len)
{
  uint8_t h[32];
  int ok;
  rel_t *R = rel_of (op, stmt, stmt_len);

  if (!ready || R == NULL || proof_len > pqz_max_proof (stmt)) /* before the keys, the tables and the hash (fix A) */
    return 0;
  pqz_err = PQZ_OK;
  pqz_arena_release (&base);
  if (rel_keys (R) || pqz_sv_setup (R->code, R->P, A, R->A1, R->A2p, R->Bp))
    {
      pqz_arena_release (&base);
      return 0;
    }
  pqz_arena_mark (&base); /* the tables just built, if any, stay */
  pqz_stmt_hash (h, op, stmt, stmt_len);
  ok = pqz_sv_verify (R->code, h, stmt, stmt_len, proof, proof_len) == 1;
  if (pqz_err)
    ok = 0;
  pqz_arena_release (&base);
  return ok;
}
#endif

/* ---------------------------------------------------------------- client helpers (tests) */

static void
set_short (polyvec_t v, const int8_t *s8, const int16_t *s16)
{
  for (unsigned j = 0; j < PQZ_N; j++)
    set_c (polyvec_get_elem (v, j / 64), j % 64, s8 ? s8[j] : s16[j]);
}

int
pqz_keypair_from_secret (const int8_t s[PQZ_N], const int16_t e[PQZ_N], uint8_t pk[PQZ_POLYVEC_BYTES])
{
  polyring_srcptr Rq = REG.P->tbox->ring;
  polyvec_t sv, ev, t;
  if (!ready)
    return PQZ_ERR_INTERNAL; /* before pqz_init: no A */
  pqz_err = PQZ_OK;
  pqz_arena_release (&base);
  polyvec_alloc (sv, Rq, K), polyvec_alloc (ev, Rq, K), polyvec_alloc (t, Rq, K);
  set_short (sv, s, NULL);
  set_short (ev, NULL, e);
  polyvec_mul (t, A, sv);
  polyvec_fromcrt (t);
  polyvec_add (t, t, ev, 0);
  for (unsigned i = 0; i < K; i++)
    wr_poly (pk + 512 * i, polyvec_get_elem (t, i), PQZ_D);
  wipe_vec (sv), wipe_vec (ev); /* Q-B: the secret key, then the call's memory */
  pqz_arena_wipe_release (&base);
  return pqz_err;
}

int
pqz_encrypt (const uint8_t *const pks[], unsigned npk, const uint8_t msgs[][16], const int8_t r[PQZ_N],
             const int16_t e1[PQZ_N], const int16_t e2[][16], uint8_t u[PQZ_POLYVEC_BYTES],
             uint8_t vs[][PQZ_V_BYTES])
{
  return pqz_encrypt_win (pks, npk, NULL, msgs, r, e1, e2, u, vs);
}

int
pqz_encrypt_win (const uint8_t *const pks[], unsigned npk, const uint8_t win[], const uint8_t msgs[][16],
                 const int8_t r[PQZ_N], const int16_t e1[PQZ_N], const int16_t e2[][16], uint8_t u[PQZ_POLYVEC_BYTES],
                 uint8_t vs[][PQZ_V_BYTES])
{
  polyring_srcptr Rq = REG.P->tbox->ring;
  polyvec_t rv, ev, t, pk, row;
  poly_t acc;
  if (!ready)
    return PQZ_ERR_INTERNAL; /* before pqz_init: no A */
  for (unsigned k = 0; win != NULL && k < npk; k++)
    if (win[k] >= 4)
      return PQZ_ERR_INPUT;
  pqz_err = PQZ_OK;
  pqz_arena_release (&base);
  polyvec_alloc (rv, Rq, K), polyvec_alloc (ev, Rq, K), polyvec_alloc (t, Rq, K), polyvec_alloc (pk, Rq, K);
  polyvec_alloc (row, Rq, K);
  poly_alloc (acc, Rq);
  set_short (rv, r, NULL);
  set_short (ev, NULL, e1);
  for (unsigned i = 0; i < K; i++) /* u = A^T r + e1 */
    {
      for (unsigned j = 0; j < K; j++)
        poly_set (polyvec_get_elem (row, j), polymat_get_elem (A, j, i));
      polyvec_dot (polyvec_get_elem (t, i), row, rv);
    }
  polyvec_fromcrt (t);
  polyvec_add (t, t, ev, 0);
  for (unsigned i = 0; i < K; i++)
    wr_poly (u + 512 * i, polyvec_get_elem (t, i), PQZ_D);
  for (unsigned k = 0; k < npk; k++)
    {
      const unsigned o = win != NULL ? 16u * win[k] : 0;
      rd_polyvec (pk, pks[k]);
      polyvec_dot (acc, pk, rv);
      poly_fromcrt (acc);
      for (unsigned i = 0; i < 16; i++) /* v_i = (pk^T r)_{o + i} + e2_i + Delta m_i into coefficient i */
        set_c (acc, i, cval (acc, o + i) + e2[k][i] + DELTA * msgs[k][i]);
      poly_redc (acc, acc);
      wr_poly (vs[k], acc, 16);
    }
  wipe_vec (rv), wipe_vec (ev); /* Q-B: the encryption randomness, then the call's memory */
  pqz_arena_wipe_release (&base);
  return pqz_err;
}

int
pqz_decrypt_raw (const int8_t s[PQZ_N], const uint8_t u[PQZ_POLYVEC_BYTES], const uint8_t v[PQZ_V_BYTES],
                 int64_t w[16])
{
  return pqz_decrypt_raw_win (s, u, v, 0, w);
}

int
pqz_decrypt_raw_win (const int8_t s[PQZ_N], const uint8_t u[PQZ_POLYVEC_BYTES], const uint8_t v[PQZ_V_BYTES],
                     unsigned win, int64_t w[16])
{
  polyring_srcptr Rq = REG.P->tbox->ring;
  polyvec_t sv, uv;
  poly_t acc, vv;
  if (!ready)
    return PQZ_ERR_INTERNAL; /* before pqz_init: no A */
  if (win >= 4)
    return PQZ_ERR_INPUT;
  pqz_err = PQZ_OK;
  pqz_arena_release (&base);
  polyvec_alloc (sv, Rq, K), polyvec_alloc (uv, Rq, K);
  poly_alloc (acc, Rq), poly_alloc (vv, Rq);
  set_short (sv, s, NULL);
  rd_polyvec (uv, u);
  rd_poly (vv, v, 16);
  polyvec_dot (acc, uv, sv);
  poly_fromcrt (acc);
  for (unsigned i = 0; i < 16; i++) /* (u^T s) at window win into coefficients 0 .. 15 (the rest of vv is zero) */
    set_c (acc, i, cval (acc, 16 * win + i));
  for (unsigned i = 16; i < PQZ_D; i++)
    set_c (acc, i, 0);
  poly_sub (vv, vv, acc, 0);
  for (unsigned i = 0; i < 16; i++)
    w[i] = cval (vv, i);
  poly_free (vv), poly_free (acc); /* Q-B: u^T s and the plaintext; a freed block is wiped by the release below */
  wipe_vec (sv); /* Q-B: the secret key, then the call's memory */
  pqz_arena_wipe_release (&base);
  return pqz_err;
}

#ifdef PQZ_TEST_HOOKS
/* ---------------------------------------------------------------- test hook (P6-SV diff harness only; not in
   libpqz): decode a proof, change one field, re-encode. kind / r1 / r2 pick the field and the change. op names the
   relation: an op, PQZ_REL_TX0 (0x81) for R_TX0, PQZ_REL_TXS / PQZ_REL_TXS0 (0x41 / 0xc1) or PQZ_REL_TXM (M, A) for an R_TXM shape. Returns 1 and the new proof in out, or 0 if the input does not
   decode. */
static void
mut_swap (poly_ptr a, poly_ptr b)
{
  for (unsigned j = 0; j < PQZ_D; j++)
    {
      int64_t t = cval (a, j);
      set_c (a, j, cval (b, j));
      set_c (b, j, t);
    }
}

static rel_t *
rel_by_code (uint8_t code)
{
  rel_t *all[] = { &REG, &TX, &TX0, &BURN, &DS, &DR, &TXS, &TXS0 };
  for (unsigned t = 0; t < sizeof all / sizeof all[0]; t++)
    if (all[t]->code == code)
      return all[t];
  for (unsigned t = 0; t < NTXM; t++)
    if (TXM[t].code == code)
      return &TXM[t];
  for (unsigned t = 0; t < 8; t++)
    if (TAX[t].code == code)
      return &TAX[t];
  for (unsigned t = 0; t < NAUD2; t++)
    if (AUD2[t].code == code)
      return &AUD2[t];
  return NULL;
}

int
pqz_test_mutate (uint8_t op, const uint8_t *proof, size_t len, unsigned kind, uint64_t r1, uint64_t r2,
                 uint8_t *out, size_t *outlen)
{
  rel_t *R = rel_by_code (op);
  const lnp_tbox_params_struct *P = R != NULL ? R->P : REG.P;
  abdlop_params_srcptr tb = P->tbox;
  static uint8_t buf[2 * PQZ_MAX_PROOF_AUD2];
  const size_t cap = R != NULL && aud2_of (R) != NULL ? PQZ_MAX_PROOF_AUD2 : PQZ_MAX_PROOF;
  pf_t F;
  size_t n;
  int ok = 0;

  pqz_err = PQZ_OK;
  pqz_arena_release (&base);
  pf_alloc (&F, P);
  if (R == NULL || len > cap
      || !pqz_decproof (len, proof, F.tA1, F.tB, F.h, F.c, F.z1, F.z21, F.hint, F.z3, F.z4, P))
    goto done;
  polyvec_mod (F.h, F.h), polyvec_redc (F.h, F.h);
  poly_mod (F.c, F.c), poly_redc (F.c, F.c);
  polyvec_mod (F.z1, F.z1), polyvec_redc (F.z1, F.z1);
  polyvec_mod (F.z21, F.z21), polyvec_redc (F.z21, F.z21);
  polyvec_mod (F.z3, F.z3), polyvec_redc (F.z3, F.z3);
  polyvec_mod (F.z4, F.z4), polyvec_redc (F.z4, F.z4);
  const unsigned m1 = tb->m1, m2r = tb->m2 - tb->kmsis, km = tb->kmsis, c64 = (unsigned)(r2 % PQZ_D);
  const int64_t sg = (r2 >> 8) & 1 ? 1 : -1;
  poly_ptr p;
  switch (kind)
    {
    case 0: /* swap two z1 polys */
      mut_swap (polyvec_get_elem (F.z1, r1 % m1), polyvec_get_elem (F.z1, (r1 / m1 + 1 + r1 % m1) % m1));
      break;
    case 1: /* swap two z21 polys */
      mut_swap (polyvec_get_elem (F.z21, r1 % m2r), polyvec_get_elem (F.z21, (r1 / m2r + 1 + r1 % m2r) % m2r));
      break;
    case 2: /* swap a z3 poly with a z4 poly */
      mut_swap (polyvec_get_elem (F.z3, r1 % 4), polyvec_get_elem (F.z4, (r1 >> 8) % 4));
      break;
    case 3: /* z1 coefficient +-1 */
      p = polyvec_get_elem (F.z1, r1 % m1), set_c (p, c64, cval (p, c64) + sg);
      break;
    case 4: /* z1 coefficient set to +-(2^25 + r): large, near the z1 l2 bound at every set (sigma1 = 2^18 in every set's
               codegen, the bound grows only as sqrt(m1)); rejected by that norm check or, below it, by the equations
               (8b review m10: the name promises the norm path, which is not guaranteed) */
      p = polyvec_get_elem (F.z1, r1 % m1), set_c (p, c64, sg * (((int64_t)1 << 25) + (int64_t)(r1 % 1000)));
      break;
    case 5: /* z4 coefficient at / over the l_inf bound */
      p = polyvec_get_elem (F.z4, r1 % 4), set_c (p, c64, sg * (int_get_i64 (P->Bz4) + (int64_t)(r1 >> 8) % 2));
      break;
    case 6: /* z3 coefficient +-2^20: large (the same fixed magnitude at every set; the norm check or the equations
               reject it, as kind 4) */
      p = polyvec_get_elem (F.z3, r1 % 4), set_c (p, c64, cval (p, c64) + sg * ((int64_t)1 << 20));
      break;
    case 7: /* h: coefficient 0 / d/2 nonzero, or another coefficient changed */
      p = polyvec_get_elem (F.h, r1 % 2);
      set_c (p, r1 & 4 ? 0 : (r1 & 8 ? PQZ_D / 2 : c64), cval (p, r1 & 4 ? 0 : (r1 & 8 ? PQZ_D / 2 : c64)) + sg);
      break;
    case 8: /* hint coefficient +-1..1000 (|hint| = m would need 2m bits, more than PQZ_MAX_PROOF) */
      p = polyvec_get_elem (F.hint, r1 % km), set_c (p, c64, cval (p, c64) + sg * (1 + (int64_t)(r1 >> 9) % 1000));
      break;
    case 9: /* c: one coefficient to another value in [-8, 8] */
      p = F.c, set_c (p, c64, (cval (p, c64) + 8 + 1 + (int64_t)(r1 % 16)) % 17 - 8);
      break;
    case 10: /* tB coefficient */
      p = polyvec_get_elem (F.tB, r1 % (tb->l + tb->lext)), set_c (p, c64, (int64_t)(r1 % PQZ_Q));
      break;
    case 11: /* tA1 coefficient */
      p = polyvec_get_elem (F.tA1, r1 % km);
      set_c (p, c64, (int64_t)((r1 >> 8) % ((uint64_t)1 << (PQZ_LOG2Q - P->quad_eval->quad_many->dcompress->D))));
      break;
    case 12: /* z21 coefficient +-1 */
      p = polyvec_get_elem (F.z21, r1 % m2r), set_c (p, c64, cval (p, c64) + sg);
      break;
    case 13: /* swap the two h polys */
      mut_swap (polyvec_get_elem (F.h, 0), polyvec_get_elem (F.h, 1));
      break;
    case 14: /* z3 coefficient +-1 (not clamped: a coefficient at Bz3 leaves it; the P6-FS binding test, sz/fs_bind.c; not in the fuzzers' % 14) */
      p = polyvec_get_elem (F.z3, r1 % 4), set_c (p, c64, cval (p, c64) + sg);
      break;
    case 15: /* tg coefficient +1 mod q (B-1's binding test, sz/fs_bind.c; not in the fuzzers' % 14) */
      p = polyvec_get_elem (F.tB, P->quad_eval->quad_eval->l + r1 % (P->quad_eval->lambda / 2));
      set_c (p, c64, (cval (p, c64) + 1) % (int64_t)PQZ_Q);
      break;
    default: /* re-encode only */
      break;
    }
  if (encproof (buf, 2 * cap, &n, F.tA1, F.tB, F.h, F.c, F.z1, F.z21, F.hint, F.z3, F.z4, P) && pqz_err == PQZ_OK
      && n <= *outlen)
    {
      memcpy (out, buf, n);
      *outlen = n;
      ok = 1;
    }
done:
  pqz_err = PQZ_OK;
  pqz_arena_release (&base);
  return ok;
}
#endif
