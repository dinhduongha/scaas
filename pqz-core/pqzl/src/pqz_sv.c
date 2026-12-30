/*
 * pqz-core specialised verifier for R_REG, R_TX, R_TX0, R_BURN, R_DS, R_DR and R_TXM (spike P6-SV,
 * docs/research/pqz-specialised-verifier.md).
 *
 * pqz_verify_fast accepts exactly the proofs pqz_verify accepts: the same decoder, the same Fiat-Shamir transcript
 * (statement digest, commitments, ty round, z3 / z4 round, tg round, h round, the final t || v || w1 round), the same
 * challenges and the same checks. What differs is how the verifier's polynomial v is computed. lnp_tbox_verify
 * builds every equation as a sparse quadratic form over the 2 (m1 + l) interleaved witness slots (s, o(s)), folds them with
 * the Schwartz-Zippel challenges into accumulators, applies the automorphism step, folds again with mu and then
 * evaluates z^T R2 z + c r1^T z + c^2 r0 - f once. All of that is linear, so v is the same element of R_q when
 * every equation is evaluated on z directly and combined with the same scalars; that is what this file does.
 * The selection matrices of the statement are identity blocks, so e.g. the exact l2 term is
 * sum o(z_i) z_i over the k selected polynomials instead of an m1 x m1 Gram matrix.
 *
 * Ring products: complete negacyclic NTT of degree 64 over NP = PQZ_SV_NP NTT-friendly 30-bit primes (product P ~
 * 2^(30 NP)), Montgomery form throughout. An integer polynomial is held exactly while its coefficients stay below P/2 in
 * absolute value; it is then CRT-reconstructed and reduced mod q (red ()). Inputs enter as integers below 2^L (values
 * mod q, L = PQZ_LOG2Q) or as small integers (c, c^2, X^32, the all-ones polynomial); one ring product of two such
 * inputs is below 64 2^(2L) (the bounds next to each sum are given in the unit 2^98 of n2304-kmax4096, L = 46;
 * n2048-kmax1024, L = 42: 2^90; the term counts are the largest over the sets), and the largest sum formed below is < 2^(2L + 23)
 * (n2304-kmax4096: 2^115 < P/2 ~ 2^119); gen_set.py picks NP so that P/2 stays above it (asserted below), so no
 * input, honest or adversarial, can overflow it.
 *
 * PRG: LaZer's AES-256-CTR (rng.c: key = seed, nonce = le64(dom) || 0^8, 128-bit big-endian counter). The streams
 * here are public (derived from the transcript), so a table-based AES is used; the prover keeps the bitsliced one.
 *
 * No malloc, no float, no abort: working memory comes from the arena (released by the caller), every failed
 * invariant is an error return.
 */
#include "lazer.h"
#include "memory.h"

#include "pqz.h"
#include "pqz_int.h"

#ifdef PQZ_SZ_TRACE
/* P6-FS binding test only (sz/fs_bind.c, lazer#28; never in a production build): the trace hook of lazer/lnp-tbox.c,
   same kinds + 10 (the SV tag, so fs_bind sees that verify_fast took this path): 12 / 13 = seed and dom of V4 / V3,
   15 = the seed of mu (dom 0) */
extern void (*pqz_sz_trace_fn) (int kind, const uint8_t seed[32], uint64_t dom, int acc, const int64_t *v,
                                unsigned int n);
#define SV_FST(kind, seed, dom)                                                                                    \
  do                                                                                                               \
    {                                                                                                              \
      if (pqz_sz_trace_fn)                                                                                         \
        pqz_sz_trace_fn (kind, seed, dom, -1, 0, 0);                                                               \
    }                                                                                                              \
  while (0)
#else
#define SV_FST(kind, seed, dom)                                                                                    \
  do                                                                                                               \
    {                                                                                                              \
    }                                                                                                              \
  while (0)
#endif

#define NP PQZ_SV_NP
#define DEG 64
#define LAMBDA 4
#define NQL 11  /* quad_many l: y3 (4), y4 (4), beta, g (2) */
#define NQEL 9  /* quad_eval l: y3, y4, beta */
#define NPK PQZ_K /* k: polys per public key / ciphertext vector */
#define JLR 256 /* JL rows */
#define M30 ((((uint32_t)1) << 30) - 1)
_Static_assert (PQZ_LOG2Q <= 55, "lift: two folds below 2^31; jl_fold: 256 q < 2^63 and >= -q 2^(63-L) (R2-C1)");
_Static_assert (30 * NP - 1 > 2 * PQZ_LOG2Q + 23, "P / 2 above the largest sum 2^(2L + 23) (gen_set.py's NP rule)");
#define Q PQZ_Q

typedef struct
{
  uint32_t c[NP][DEG]; /* NTT domain, Montgomery form, entries in [0, 2p) */
} nt_t;
typedef struct
{
  uint64_t c[NP][DEG]; /* lazy sum of fewer than 2^31 terms in [0, 2p) */
} acc_t;

typedef struct
{
  uint32_t p, pinv;    /* pinv = -p^-1 mod 2^32 */
  uint32_t R2;         /* 2^64 mod p */
  uint32_t F1, F2;     /* 64^-1 and 64^-1 2^32 mod p: inverse-NTT scale for Montgomery / plain inputs */
  uint32_t delta;      /* 2^30 - p */
  uint64_t K;          /* a multiple of p >= 2^L (lifts signed inputs) */
  uint32_t G[NP];      /* Garner: p_j^-1 2^32 mod p, j < this prime's index */
  uint32_t zetas[DEG]; /* psi^brv(k) 2^32 mod p, psi a primitive 128th root of unity */
  uint8_t perm[DEG];   /* automorphism X -> X^-1 in the NTT domain: o(a)[s] = a[perm[s]] */
} prime_t;

static prime_t PR[NP];
static uint64_t MQ[NP], PQ; /* p_0 ... p_{i-1} mod q, P mod q */
static uint32_t HD[NP];     /* mixed-radix digits of (P - 1) / 2 */
static nt_t NJ;             /* the all-ones polynomial */
static uint32_t TE[4][256]; /* AES round tables */
static uint8_t SB[256];

/* ---------------------------------------------------------------- arithmetic mod q (values in [0, q)) */

static inline uint64_t
addq (uint64_t a, uint64_t b)
{
  return pqz_csubq (a + b);
}
static inline uint64_t
subq (uint64_t a, uint64_t b)
{
  return pqz_csubq (a + Q - b);
}
static inline uint64_t
negq (uint64_t a)
{
  return pqz_csubq (Q - a);
}
/* a, b < q (pqz_ntt.h, Barrett: any set's q; the v3 2^42 - 215 folds it replaced gave the same values) */
static inline uint64_t
mulq (uint64_t a, uint64_t b)
{
  return pqz_mulq (a, b);
}
/* x >= -q 2^(63-L) -> [0, q) (pqz_ntt.h pqz_modq_i64); below that the result would be wrong. Every caller passes
   |x| <= 256 (q - 1) <= q 2^(63-L) (L <= 55: JL fold < 256 q, statement and proof values < q, bit coefficients
   Delta 2^(MBITS-1) < q; review R2-C1) */
static inline uint64_t
modq (int64_t x)
{
  return pqz_modq_i64 (x);
}
static inline int64_t
centre (uint64_t a) /* [0, q) -> (-q/2, q/2] */
{
  return a > (Q - 1) / 2 ? (int64_t)a - (int64_t)Q : (int64_t)a;
}

/* coefficient-domain polynomials mod q */
static void
cp_auto (int64_t r[DEG], const int64_t a[DEG]) /* r = o(a) = a(X^-1), r != a */
{
  r[0] = a[0];
  r[DEG / 2] = negq (a[DEG / 2]);
  for (unsigned i = 1; i < DEG / 2; i++)
    r[i] = negq (a[DEG - i]), r[DEG - i] = negq (a[i]);
}
static void
cp_mulx (int64_t r[DEG], const int64_t a[DEG], unsigned n) /* r = X^n a, n < 64, r != a */
{
  for (unsigned i = 0; i < DEG; i++)
    r[(i + n) % DEG] = i + n < DEG ? a[i] : negq (a[i]);
}

/* ---------------------------------------------------------------- CRT / NTT over NP primes */

static inline uint32_t
mred (uint64_t t, const prime_t *P) /* t < p 2^32 -> t 2^-32 mod p, in [0, 2p) */
{
  uint32_t m = (uint32_t)t * P->pinv;
  return (uint32_t)((t + (uint64_t)m * P->p) >> 32);
}
static inline uint32_t
mmul (uint32_t a, uint32_t b, const prime_t *P) /* a b < p 2^32 */
{
  return mred ((uint64_t)a * b, P);
}
static inline uint32_t
csub (uint32_t x, uint32_t m) /* x < 2m < 2^32 -> x mod m */
{
  uint32_t t = x - m;
  return t + (m & -(t >> 31));
}
/* |x| < 2^L -> x 2^32 mod p in [0, 2p) (L <= 56: u < 2^(L+2), delta < 2^16) */
static inline uint32_t
lift (int64_t x, const prime_t *P)
{
  uint64_t u = (uint64_t)(x + (int64_t)P->K); /* < 2^(L+2) */
  u = (u & M30) + (u >> 30) * P->delta;       /* < 2^30 + 2^(L-28) delta < 2^(L-12) */
  u = (u & M30) + (u >> 30) * P->delta;       /* < 2^30 + 2^(L-42) delta < 2^31 */
  return mmul ((uint32_t)u, P->R2, P);
}

static uint64_t
powm (uint64_t b, uint64_t e, uint64_t m) /* init only, m < 2^32 */
{
  uint64_t r = 1;
  b %= m;
  for (; e; e >>= 1, b = b * b % m)
    if (e & 1)
      r = r * b % m;
  return r;
}
static int
isprime (uint32_t n)
{
  for (uint32_t d = 2; d * d <= n; d++)
    if (n % d == 0)
      return 0;
  return n > 1;
}
static unsigned
brv6 (unsigned x)
{
  unsigned r = 0;
  for (int b = 0; b < 6; b++)
    r |= ((x >> b) & 1) << (5 - b);
  return r;
}

static void
ntt_fwd (uint32_t a[DEG], const prime_t *P) /* in, out in [0, 2p) */
{
  const uint32_t p2 = 2 * P->p;
  unsigned k = 1;
  for (unsigned len = 32; len >= 1; len >>= 1)
    for (unsigned s = 0; s < DEG; s += 2 * len)
      {
        const uint32_t z = P->zetas[k++];
        for (unsigned j = s; j < s + len; j++)
          {
            uint32_t t = mmul (z, a[j + len], P), x = a[j];
            a[j + len] = csub (x + p2 - t, p2);
            a[j] = csub (x + t, p2);
          }
      }
}
static void
ntt_inv (uint32_t a[DEG], const prime_t *P, uint32_t F) /* in [0, 2p) -> F 64 a 2^-32 ... in [0, p) */
{
  const uint32_t p2 = 2 * P->p;
  unsigned k = DEG;
  for (unsigned len = 1; len < DEG; len <<= 1)
    for (unsigned s = 0; s < DEG; s += 2 * len)
      {
        const uint32_t z = P->p - P->zetas[--k];
        for (unsigned j = s; j < s + len; j++)
          {
            uint32_t x = a[j], y = a[j + len];
            a[j] = csub (x + y, p2);
            a[j + len] = mmul (z, x + p2 - y, P);
          }
      }
  for (unsigned j = 0; j < DEG; j++)
    a[j] = csub (mmul (a[j], F, P), P->p);
}

static void
fwd (nt_t *r, const int64_t a[DEG]) /* |a_j| < 2^L */
{
  for (int i = 0; i < NP; i++)
    {
      const prime_t *P = &PR[i];
      for (int j = 0; j < DEG; j++)
        r->c[i][j] = lift (a[j], P);
      ntt_fwd (r->c[i], P);
    }
}

/* residues in [0, p_i) of an integer polynomial with |coefficients| < P/2 -> coefficients mod q in [0, q) */
static void
crt (int64_t r[DEG], uint32_t x[NP][DEG])
{
  for (int j = 0; j < DEG; j++)
    {
      uint32_t a[NP];
      for (int i = 0; i < NP; i++)
        {
          const prime_t *P = &PR[i];
          uint32_t y = x[i][j];
          for (int k = 0; k < i; k++) /* Garner: a_i = ((x_i - a_0) / p_0 - a_1) / p_1 ... mod p_i */
            y = mmul (y + 2 * P->p - a[k], P->G[k], P);
          a[i] = csub (y, P->p);
        }
      int neg = 0, decided = 0; /* x > (P - 1) / 2: the integer is x - P */
      for (int i = NP - 1; i >= 0 && !decided; i--)
        if (a[i] != HD[i])
          neg = a[i] > HD[i], decided = 1;
      uint64_t v = 0;
      for (int i = 0; i < NP; i++)
        v = addq (v, mulq (a[i], MQ[i]));
      r[j] = (int64_t)(neg ? subq (v, PQ) : v);
    }
}

static void
red_nt (int64_t r[DEG], const nt_t *a) /* Montgomery form -> coefficients mod q */
{
  uint32_t x[NP][DEG];
  for (int i = 0; i < NP; i++)
    {
      memcpy (x[i], a->c[i], sizeof x[i]);
      ntt_inv (x[i], &PR[i], PR[i].F1);
    }
  crt (r, x);
}
static void
red (int64_t r[DEG], const acc_t *a) /* accumulator -> coefficients mod q */
{
  uint32_t x[NP][DEG];
  for (int i = 0; i < NP; i++)
    {
      for (int j = 0; j < DEG; j++)
        x[i][j] = mred (a->c[i][j], &PR[i]); /* plain form, [0, 2p) */
      ntt_inv (x[i], &PR[i], PR[i].F2);
    }
  crt (r, x);
}
static void
acc_nt (nt_t *r, const acc_t *a) /* accumulator -> Montgomery form, same integer polynomial */
{
  for (int i = 0; i < NP; i++)
    for (int j = 0; j < DEG; j++)
      r->c[i][j] = mmul (mred (a->c[i][j], &PR[i]), PR[i].R2, &PR[i]);
}

static inline void
nt_mul (nt_t *r, const nt_t *a, const nt_t *b)
{
  for (int i = 0; i < NP; i++)
    for (int j = 0; j < DEG; j++)
      r->c[i][j] = mmul (a->c[i][j], b->c[i][j], &PR[i]);
}
static inline void
nt_add (nt_t *r, const nt_t *a, const nt_t *b)
{
  for (int i = 0; i < NP; i++)
    for (int j = 0; j < DEG; j++)
      r->c[i][j] = csub (a->c[i][j] + b->c[i][j], 2 * PR[i].p);
}
static inline void
nt_sub (nt_t *r, const nt_t *a, const nt_t *b)
{
  for (int i = 0; i < NP; i++)
    for (int j = 0; j < DEG; j++)
      r->c[i][j] = csub (a->c[i][j] + 2 * PR[i].p - b->c[i][j], 2 * PR[i].p);
}
static inline void
nt_auto (nt_t *r, const nt_t *a) /* r = o(a), r != a */
{
  for (int i = 0; i < NP; i++)
    for (int j = 0; j < DEG; j++)
      r->c[i][j] = a->c[i][PR[i].perm[j]];
}
static inline void
acc_mul (acc_t *r, const nt_t *a, const nt_t *b) /* r += a b */
{
  for (int i = 0; i < NP; i++)
    {
      const prime_t *P = &PR[i];
      for (int j = 0; j < DEG; j++)
        r->c[i][j] += mmul (a->c[i][j], b->c[i][j], P);
    }
}
static inline void
acc_mulsub (acc_t *r, const nt_t *a, const nt_t *b) /* r -= a b */
{
  for (int i = 0; i < NP; i++)
    {
      const prime_t *P = &PR[i];
      for (int j = 0; j < DEG; j++)
        r->c[i][j] += 2 * P->p - mmul (a->c[i][j], b->c[i][j], P);
    }
}
static inline void
acc_add (acc_t *r, const nt_t *a)
{
  for (int i = 0; i < NP; i++)
    for (int j = 0; j < DEG; j++)
      r->c[i][j] += a->c[i][j];
}
static inline void
acc_sub (acc_t *r, const nt_t *a)
{
  for (int i = 0; i < NP; i++)
    for (int j = 0; j < DEG; j++)
      r->c[i][j] += 2 * PR[i].p - a->c[i][j];
}
static inline void
acc_scal (acc_t *r, const nt_t *a, uint64_t s, int sub) /* r += / -= s a, s < 2^L */
{
  for (int i = 0; i < NP; i++)
    {
      const prime_t *P = &PR[i];
      const uint32_t sm = lift ((int64_t)s, P);
      for (int j = 0; j < DEG; j++)
        {
          uint32_t t = mmul (a->c[i][j], sm, P);
          r->c[i][j] += sub ? 2 * P->p - t : t;
        }
    }
}
static void
fwd_small (nt_t *r, int64_t c0, int64_t ck, unsigned k) /* NTT of c0 + ck X^k */
{
  int64_t a[DEG] = { 0 };
  a[0] += c0;
  a[k] += ck;
  fwd (r, a);
}

static int
primes_init (void)
{
  uint32_t p = (1u << 30) - 127; /* = 1 mod 128 */
  for (int n = 0; n < NP; p -= 128)
    {
      if (!isprime (p))
        continue;
      prime_t *P = &PR[n];
      P->p = p;
      uint32_t x = p; /* Newton: p^-1 mod 2^32 */
      for (int i = 0; i < 5; i++)
        x *= 2 - p * x;
      P->pinv = -x;
      P->delta = (1u << 30) - p;
      if (P->delta >= (1u << 16))
        return 0;
      P->K = (((uint64_t)1 << PQZ_LOG2Q) / p + 1) * p;
      uint64_t R = ((uint64_t)1 << 32) % p, psi = 0;
      for (uint64_t g = 2;; g++)
        {
          psi = powm (g, (p - 1) / 128, p);
          if (powm (psi, 64, p) == p - 1)
            break;
        }
      for (unsigned k = 0; k < DEG; k++)
        P->zetas[k] = (uint32_t)(powm (psi, brv6 (k), p) * R % p);
      P->R2 = (uint32_t)(R * R % p);
      P->F1 = (uint32_t)powm (64, p - 2, p);
      P->F2 = (uint32_t)(P->F1 * R % p);
      for (int k = 0; k < n; k++)
        P->G[k] = (uint32_t)(powm (PR[k].p, p - 2, p) * R % p);
      n++;
    }
  /* automorphism as a permutation of the evaluation points: NTT(X) holds the points, NTT(-X^63) their inverses */
  for (int i = 0; i < NP; i++)
    {
      const prime_t *P = &PR[i];
      uint32_t x[DEG] = { 0 }, y[DEG] = { 0 };
      x[1] = mmul (1, P->R2, P);
      y[DEG - 1] = mmul (P->p - 1, P->R2, P);
      ntt_fwd (x, P), ntt_fwd (y, P);
      for (int s = 0; s < DEG; s++)
        {
          int t = 0;
          while (t < DEG && csub (x[t], P->p) != csub (y[s], P->p))
            t++;
          if (t == DEG)
            return 0;
          PR[i].perm[s] = (uint8_t)t;
        }
    }
  /* mod-q images of the mixed-radix weights, P mod q, (P - 1) / 2 in mixed radix */
  MQ[0] = 1;
  for (int i = 1; i < NP; i++)
    MQ[i] = mulq (MQ[i - 1], PR[i - 1].p);
  PQ = mulq (MQ[NP - 1], PR[NP - 1].p);
  uint64_t carry = 0;
  for (int i = NP - 1; i >= 0; i--)
    {
      uint64_t v = carry * PR[i].p + (PR[i].p - 1); /* digits of P - 1 are p_i - 1 */
      HD[i] = (uint32_t)(v / 2), carry = v % 2;
    }
  int64_t ones[DEG];
  for (int j = 0; j < DEG; j++)
    ones[j] = 1;
  fwd (&NJ, ones);
  /* self-check: (1 + X)(1 - X^63) = 1 + X^64 - X^63 + X  ... negacyclic: = 2 + X - X^63, through every step */
  {
    nt_t a, b, c;
    int64_t r[DEG];
    fwd_small (&a, 1, 1, 1);
    fwd_small (&b, 1, -1, DEG - 1);
    nt_mul (&c, &a, &b);
    red_nt (r, &c);
    for (int j = 0; j < DEG; j++)
      if ((uint64_t)r[j] != (j == 0 ? 2 : j == 1 ? 1 : j == DEG - 1 ? Q - 1 : 0))
        return 0;
    nt_auto (&c, &a); /* o(1 + X) = 1 - X^63 */
    red_nt (r, &c);
    for (int j = 0; j < DEG; j++)
      if ((uint64_t)r[j] != (j == 0 ? 1 : j == DEG - 1 ? Q - 1 : 0))
        return 0;
  }
  return 1;
}

/* ---------------------------------------------------------------- AES-256-CTR, LaZer's PRG (rng.c) */

static uint8_t
xt (uint8_t a)
{
  return (uint8_t)((a << 1) ^ (0x1b & -(a >> 7)));
}
static uint8_t
rotl8 (uint8_t x, int s)
{
  return (uint8_t)((x << s) | (x >> (8 - s)));
}
static void
aes_tables (void)
{
  uint8_t p = 1, q = 1;
  do /* p runs over GF(2^8)* by x 3, q = p^-1 */
    {
      p = (uint8_t)(p ^ (p << 1) ^ (p & 0x80 ? 0x1b : 0));
      q ^= (uint8_t)(q << 1);
      q ^= (uint8_t)(q << 2);
      q ^= (uint8_t)(q << 4);
      if (q & 0x80)
        q ^= 0x09;
      SB[p] = (uint8_t)(q ^ rotl8 (q, 1) ^ rotl8 (q, 2) ^ rotl8 (q, 3) ^ rotl8 (q, 4) ^ 0x63);
    }
  while (p != 1);
  SB[0] = 0x63;
  for (int x = 0; x < 256; x++)
    {
      uint32_t s = SB[x], s2 = xt ((uint8_t)s), s3 = s2 ^ s;
      uint32_t w = s2 | (s << 8) | (s << 16) | (s3 << 24); /* column bytes = rows 0..3, little-endian */
      TE[0][x] = w;
      TE[1][x] = (w << 8) | (w >> 24);
      TE[2][x] = (w << 16) | (w >> 16);
      TE[3][x] = (w << 24) | (w >> 8);
    }
}

typedef struct
{
  uint32_t rk[60];
} prg_t; /* an expanded seed */

static inline uint32_t
ld32 (const uint8_t *b)
{
  return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}
static inline void
st32 (uint8_t *b, uint32_t w)
{
  b[0] = (uint8_t)w, b[1] = (uint8_t)(w >> 8), b[2] = (uint8_t)(w >> 16), b[3] = (uint8_t)(w >> 24);
}
static inline uint32_t
subw (uint32_t w)
{
  return SB[w & 255] | (SB[(w >> 8) & 255] << 8) | (SB[(w >> 16) & 255] << 16) | ((uint32_t)SB[w >> 24] << 24);
}
static void
prg_seed (prg_t *g, const uint8_t seed[32])
{
  uint8_t rcon = 1;
  for (int i = 0; i < 8; i++)
    g->rk[i] = ld32 (seed + 4 * i);
  for (int i = 8; i < 60; i++)
    {
      uint32_t t = g->rk[i - 1];
      if (i % 8 == 0)
        t = subw ((t >> 8) | (t << 24)) ^ rcon, rcon = xt (rcon);
      else if (i % 8 == 4)
        t = subw (t);
      g->rk[i] = g->rk[i - 8] ^ t;
    }
}
static void
aes_enc (const uint32_t *rk, const uint8_t in[16], uint8_t out[16])
{
  uint32_t s0 = ld32 (in) ^ rk[0], s1 = ld32 (in + 4) ^ rk[1], s2 = ld32 (in + 8) ^ rk[2],
           s3 = ld32 (in + 12) ^ rk[3];
  for (int r = 1; r < 14; r++)
    {
      const uint32_t *k = rk + 4 * r;
      uint32_t t0 = TE[0][s0 & 255] ^ TE[1][(s1 >> 8) & 255] ^ TE[2][(s2 >> 16) & 255] ^ TE[3][s3 >> 24] ^ k[0];
      uint32_t t1 = TE[0][s1 & 255] ^ TE[1][(s2 >> 8) & 255] ^ TE[2][(s3 >> 16) & 255] ^ TE[3][s0 >> 24] ^ k[1];
      uint32_t t2 = TE[0][s2 & 255] ^ TE[1][(s3 >> 8) & 255] ^ TE[2][(s0 >> 16) & 255] ^ TE[3][s1 >> 24] ^ k[2];
      uint32_t t3 = TE[0][s3 & 255] ^ TE[1][(s0 >> 8) & 255] ^ TE[2][(s1 >> 16) & 255] ^ TE[3][s2 >> 24] ^ k[3];
      s0 = t0, s1 = t1, s2 = t2, s3 = t3;
    }
#define LASTB(a, b, c, d)                                                                                    \
  (SB[(a) & 255] | (SB[((b) >> 8) & 255] << 8) | (SB[((c) >> 16) & 255] << 16) | ((uint32_t)SB[(d) >> 24] << 24))
  st32 (out, LASTB (s0, s1, s2, s3) ^ rk[56]);
  st32 (out + 4, LASTB (s1, s2, s3, s0) ^ rk[57]);
  st32 (out + 8, LASTB (s2, s3, s0, s1) ^ rk[58]);
  st32 (out + 12, LASTB (s3, s0, s1, s2) ^ rk[59]);
#undef LASTB
}

typedef struct
{
  const prg_t *g;
  uint8_t ctr[16], ks[16];
  unsigned used;
} ctr_t;

static void
ctr_init (ctr_t *s, const prg_t *g, uint64_t dom)
{
  s->g = g;
  for (int b = 0; b < 8; b++)
    s->ctr[b] = (uint8_t)(dom >> (8 * b)), s->ctr[8 + b] = 0;
  s->used = 16;
}
static inline void
ctr_inc (uint8_t ctr[16])
{
  for (int i = 15; i >= 0 && ++ctr[i] == 0; i--)
    ;
}
static inline void
ctr_block (ctr_t *s, uint8_t out[16])
{
  aes_enc (s->g->rk, s->ctr, out);
  ctr_inc (s->ctr);
}

#ifdef __AES__
/* optional native backend (build.sh native-x86v3): AES-NI, 8 blocks in flight; same stream. The round keys of
   prg_seed are the FIPS-197 key schedule bytes in order (little-endian words), which is AES-NI's layout. */
#include <immintrin.h>
static size_t
ctr_bulk (ctr_t *s, uint8_t *out, size_t nblk)
{
  __m128i k[15];
  for (int r = 0; r < 15; r++)
    k[r] = _mm_loadu_si128 ((const __m128i *)(s->g->rk + 4 * r));
  size_t done = 0;
  for (; done + 8 <= nblk; done += 8)
    {
      __m128i x[8];
      for (int b = 0; b < 8; b++)
        x[b] = _mm_xor_si128 (_mm_loadu_si128 ((const __m128i *)s->ctr), k[0]), ctr_inc (s->ctr);
      for (int r = 1; r < 14; r++)
        for (int b = 0; b < 8; b++)
          x[b] = _mm_aesenc_si128 (x[b], k[r]);
      for (int b = 0; b < 8; b++)
        _mm_storeu_si128 ((__m128i *)(out + 16 * (done + b)), _mm_aesenclast_si128 (x[b], k[14]));
    }
  return done;
}
#else
static size_t
ctr_bulk (ctr_t *s, uint8_t *out, size_t nblk)
{
  (void)s, (void)out, (void)nblk;
  return 0;
}
#endif
static void
ctr_read (ctr_t *s, uint8_t *out, size_t n)
{
  while (n > 0)
    {
      if (s->used == 16)
        {
          size_t nb = ctr_bulk (s, out, n / 16);
          out += 16 * nb, n -= 16 * nb;
          if (n >= 16)
            {
              ctr_block (s, out);
              out += 16, n -= 16;
              continue;
            }
          ctr_block (s, s->ks);
          s->used = 0;
        }
      size_t k = 16 - s->used < n ? 16 - s->used : n;
      memcpy (out, s->ks + s->used, k);
      s->used += (unsigned)k, out += k, n -= k;
    }
}

/* values per urandom call (mu polys: 64, V rows: 256, challenge batches: <= 4 M, M = 16 (3 + 2 legs) evaluation
   equations of R_TXM with 16 legs and the auditor) */
#define URND_MAX (LAMBDA * 16 * (3 + 2 * 16))
/* LaZer urandom.c _urandom_i64: n values uniform in [0, mod) by rejection, log2mod-bit fields LSB first; a batch
   that rejects draws the missing values from the next bytes of the stream */
static int
urandom (uint64_t *v, unsigned n, uint64_t mod, unsigned log2mod, const prg_t *g, uint64_t dom)
{
  uint8_t out[(PQZ_LOG2Q * URND_MAX + 7) / 8 + 8];
  const uint64_t mask = (((uint64_t)1) << log2mod) - 1;
  ctr_t s;
  unsigned k = 0;
  if (n > URND_MAX || log2mod > PQZ_LOG2Q)
    return 0;
  ctr_init (&s, g, dom);
  while (k < n)
    {
      const unsigned l = n - k;
      const size_t outlen = (log2mod * l + 7) / 8;
      ctr_read (&s, out, outlen);
      memset (out + outlen, 0, 8);
      for (unsigned i = 0; i < l; i++)
        {
          const size_t bit = (size_t)i * log2mod;
          uint64_t w = 0;
          for (int b = 7; b >= 0; b--)
            w = (w << 8) | out[bit / 8 + b];
          w = (w >> (bit & 7)) & mask;
          if (w < mod)
            v[k++] = w;
        }
    }
  return 1;
}
#define urandom_q(v, n, g, dom) urandom ((v), (n), Q, PQZ_LOG2Q, (g), (dom))

/* Challenges of one batch of M evaluation equations, derived as lnp-tbox.c's __schwartz_zippel_accumulate2
   derives them (LAMBDA M values mod q from (seed, dom), row 2 i + h for half h of pair i). g[(2 i + h) M + j]
   weights equation j in half h (0: first accumulator, 1: second) of accumulator pair i < LAMBDA / 2. */
static int
sz_eval_challenges (uint64_t *g, const prg_t *seed, uint32_t dom, unsigned M)
{
  return urandom_q (g, LAMBDA * M, seed, dom);
}

/* intmat_urandom: row i from dom (dom << 32 | i * ncols) */
static int
urandom_mat (uint64_t V[LAMBDA][JLR], const prg_t *g, uint32_t dom)
{
  for (unsigned i = 0; i < LAMBDA; i++)
    if (!urandom_q (V[i], JLR, g, ((uint64_t)dom << 32) | (i * JLR)))
      return 0;
  return 1;
}

/* ---------------------------------------------------------------- JL fold */

static inline uint64_t
tr8 (uint64_t x) /* transpose the 8 x 8 bit matrix (byte b, bit t) -> (byte t, bit b) */
{
  uint64_t t;
  t = (x ^ (x >> 7)) & 0x00AA00AA00AA00AAULL, x ^= t ^ (t << 7);
  t = (x ^ (x >> 14)) & 0x0000CCCC0000CCCCULL, x ^= t ^ (t << 14);
  t = (x ^ (x >> 28)) & 0x00000000F0F0F0F0ULL, x ^= t ^ (t << 28);
  return x;
}

/* acc[4 j + k] = sum_{i < 256} V[k][i] R_i[j], j < ncols, R_i = LaZer _brandom (k = 1) of ncols entries from
   (seed, dom0 + i): ncols plus bits then ncols minus bits, LSB first. Eight rows at a time: T[x] = sum of the
   eight rows' challenges selected by the bits of x, indexed by each column's transposed plus / minus bits.
   |acc| < 256 q < 2^(L+8). rows: scratch of 8 ncols / 4 bytes. */
static void
jl_fold (int64_t *acc, unsigned ncols, uint64_t V[LAMBDA][JLR], const prg_t *g, uint64_t dom0, uint8_t *rows)
{
  const unsigned rb = ncols / 4, half = ncols / 8;
  int64_t T[256][LAMBDA];
  memset (acc, 0, sizeof (int64_t) * LAMBDA * ncols);
  for (unsigned i0 = 0; i0 < JLR; i0 += 8)
    {
      for (unsigned b = 0; b < 8; b++)
        {
          ctr_t s;
          ctr_init (&s, g, dom0 + i0 + b);
          ctr_read (&s, rows + b * rb, rb);
        }
      for (int k = 0; k < LAMBDA; k++)
        T[0][k] = 0;
      for (unsigned x = 1; x < 256; x++)
        for (int k = 0; k < LAMBDA; k++)
          T[x][k] = T[x & (x - 1)][k] + (int64_t)V[k][i0 + __builtin_ctz (x)];
      for (unsigned c = 0; c < half; c++)
        {
          uint64_t xp = 0, xm = 0;
          for (unsigned b = 0; b < 8; b++)
            xp |= (uint64_t)rows[b * rb + c] << (8 * b), xm |= (uint64_t)rows[b * rb + half + c] << (8 * b);
          xp = tr8 (xp), xm = tr8 (xm);
          int64_t *a = acc + (size_t)LAMBDA * 8 * c;
          for (unsigned t = 0; t < 8; t++, a += LAMBDA)
            {
              const int64_t *tp = T[(xp >> (8 * t)) & 255], *tm = T[(xm >> (8 * t)) & 255];
              for (int k = 0; k < LAMBDA; k++)
                a[k] += tp[k] - tm[k];
            }
        }
    }
}

/* ---------------------------------------------------------------- per-relation tables */

/* the capacities: the largest of the set's generated debit relations (gen_set.py `capacities`, pqz_set.h) */
#define SVL PQZ_CAP_LEGS      /* legs */
#define SVG PQZ_CAP_GROUPS    /* randomness groups */
#define SVZ PQZ_CAP_NORMS     /* exact l2 blocks: s_f, e_f, r_g, e1_g, one per e2 vector (X-1) */
#define SVPR PQZ_CAP_PRODUCTS /* evaluation-equation products */
#define SVBIN PQZ_CAP_BIN     /* binary polys */
_Static_assert (PQZ_CAP_ROWS == NPK * (1 + SVG), "a row block per group and row 1");
/* R_TX_TAX's bound rows (pqz_rel.c TAX_*), written here a second time on purpose: rows L, U, F have 22 positions, slack
   digits (4 bits), then 21 carries + 2^21 (22 bits); row M 16 slack digits, then 15 carry bits; bit order L, U, M, F */
#define SVT_POS 22
#define SVT_CB 22
#define SVT_OFF ((int64_t)1 << 21)
#define SVT_ROW (4 * SVT_POS + SVT_CB * (SVT_POS - 1))
#define SVT_M (2 * SVT_ROW)
#define SVT_F (SVT_M + 64 + 15)
#define SVT_PPM ((int64_t)1000000)
/* R_TX_TAX's codes and lengths by the form S << 2 | F << 1 | A (pqz_set.h) */
static const uint8_t SVT_CODE[8] = { PQZ_REL_TAX000, PQZ_REL_TAX001, PQZ_REL_TAX010, PQZ_REL_TAX011,
                                     PQZ_REL_TAX100, PQZ_REL_TAX101, PQZ_REL_TAX110, PQZ_REL_TAX111 };
static const size_t SVT_STMT[8] = { PQZ_TAX000_STMT, PQZ_TAX001_STMT, PQZ_TAX010_STMT, PQZ_TAX011_STMT,
                                    PQZ_TAX100_STMT, PQZ_TAX101_STMT, PQZ_TAX110_STMT, PQZ_TAX111_STMT };
static int
tax_form (uint8_t code) /* -1: not a form of R_TX_TAX */
{
  for (int t = 0; t < 8; t++)
    if (SVT_CODE[t] == code)
      return t;
  return -1;
}
/* R_TXM2, R_TXS2 (op 18), R_TX_TAX2 (op 19): the generated forms with the second auditor (pqz_set.h): the code, op, S, F, A, legs,
   C's copies (from leg 0), groups, v_f's group, per leg a hex digit of its group and of its copies' window, the length */
typedef struct
{
  uint8_t code, op, S, F, A, legs, copies, groups, own;
  uint32_t grp, win;
  size_t stmt;
} sva_t;
#define SVA_FORM(n, o, c, S, F, A, l, cp, g, own, gr, w, b) { c, o, S, F, A, l, cp, g, own, gr, w, b },
static const sva_t SVA[] = { PQZ_AUD2_FORMS (SVA_FORM) };
#define NSVA ((int)(sizeof SVA / sizeof SVA[0]))
static int
aud2_form (uint8_t code) /* -1: not a form of ops 18 and 19 */
{
  for (int t = 0; t < NSVA; t++)
    if (SVA[t].code == code)
      return t;
  return -1;
}
/* the evaluation sum (SVPR + SVBIN products of 64 terms, c up to 2^9) stays < 2^(2L + 22), gen_set.py's assumption */
_Static_assert ((SVPR + SVBIN) * 64 * 512 <= 1 << 22, "evaluation sum above 2^(2L + 22): raise gen_set.py's NP rule");
typedef struct
{
  const lnp_tbox_params_struct *P;
  int ready;
  unsigned mq, m1s, Z, kmsis, m2r, nbin, nex, N, M;
  unsigned debit, legs, groups, aud, burn, txm; /* debit relations: the shape of pqz_rel.c shape_t */
  unsigned tax, fee; /* R_TX_TAX, R_TX_TAX2: 1, F */
  const sva_t *a2;   /* ops 18 and 19: the form */
  unsigned copies;   /* legs with a copy for the second auditor, from leg 0 */
  unsigned split; /* R_TXS / R_TXS0: group 1 the sender's (r_f, e1_f) of u_f and v_f (pqz_rel.c shape_t) */
  unsigned nvec;                     /* statement vectors held (stmt_t.vec) */
  unsigned nblk, bstart[SVZ], blen[SVZ]; /* Es selections: s1 slots [bstart, bstart + blen) (pqz_rel.c new_sel) */
  unsigned pstart;                   /* Ps: slots [pstart, pstart + nbin) */
  unsigned dsel;                     /* Ds: slot dsel */
  unsigned nrb;                      /* R_q-linear rows: blocks of k, (A or A^T) x[ox..] + y[oy + i] = vec[rhs][i] */
  struct
  {
    unsigned tr, ox, oy, rhs;
  } rb[1 + SVG];
  unsigned nprod; /* evaluation equations: the products vec[v]^T x[ox..] (+ the e2 slot), folded with Gm[k] */
  struct
  {
    unsigned v, ox, win; /* win: the vec^T x part at coefficients [16 win, ..) (an auditor copy's window, R0-1) */
    int e2;
  } pr[SVPR];
  nt_t *A1, *A2p, *Bp;               /* kmsis x mq, kmsis x m2r, 12 x m2r */
  nt_t opow[SVZ];                    /* o(sum_{2^i <= B_k^2} 2^i X^i), exact l2 bound k */
  uint64_t B2[SVZ];                  /* B_k^2 */
  uint64_t z1bnd, Bz3sqr, Bz4, Bsq, inv2, inv4;
  uint64_t gamma, gammaby2, m, qm1;
  unsigned D, log2m;
} svrel_t;

/* R_REG .. R_TX0, then the R_TXM codes 0x70 .. 0x74, 0x78 .. 0x7c, then R_TXS, R_TXS0, R_TX_TAX's 8, the forms of ops 18 and 19 */
#define NSR (26 + NSVA)
static svrel_t SR[NSR];
static nt_t *SA; /* A (k x k), shared by all relations */

/* statement vectors (stmt_t.vec) */
enum
{
  V_PK, /* R_REG, R_DR: pk */
  V_PKF,
  V_PKT, /* R_DS: pk */
  V_PKA,
  V_UT,
  V_U, /* R_DS, R_DR: u */
  V_PKC,
  NVEC   /* debit: pk_j (j >= 1) at NVEC + j - 1, u_g (g >= 1) at NVEC + legs - 1 + g - 1 */
};
static unsigned
v_pk (const svrel_t *S, unsigned j) /* leg j's key (R_TX: pk_t) */
{
  return j == 0 ? V_PKT : NVEC + j - 1;
}
static unsigned
v_u (const svrel_t *S, unsigned g) /* group g's u (R_TX: u) */
{
  return g == 0 ? V_U : NVEC + (S->legs > 0 ? S->legs - 1 : 0) + g - 1;
}

static int
sv_idx (uint8_t rel) /* rel: the op, PQZ_REL_TX0, PQZ_REL_TXS / PQZ_REL_TXS0 or PQZ_REL_TXM */
{
  switch (rel)
    {
    case PQZ_OP_REGISTER:
      return 0;
    case PQZ_OP_TRANSFER:
      return 1;
    case PQZ_OP_BURN:
      return 2;
    case PQZ_OP_DISCLOSE_SENDER:
      return 3;
    case PQZ_OP_DISCLOSE_RECEIVER:
      return 4;
    case PQZ_REL_TX0:
      return 5;
    case PQZ_REL_TXS:
      return 16;
    case PQZ_REL_TXS0:
      return 17;
    }
  if (tax_form (rel) >= 0)
    return 18 + tax_form (rel);
  if (aud2_form (rel) >= 0)
    return 26 + aud2_form (rel);
  if (PQZ_REL_IS_TXM (rel) && (rel & 7) <= 4) /* 0x70 .. 0x74 -> 6 .. 10, 0x78 .. 0x7c -> 11 .. 15 */
    return 6 + 5 * (int)PQZ_REL_TXM_AUD (rel) + (rel & 7);
  return -1;
}
static int sv_ready;

static void *
tab_alloc (size_t n) /* init tables, kept; NULL on arena exhaustion (and on an earlier error of the call) */
{
  void *p = _try_alloc (n);
  if (p == NULL)
    pqz_err_set (PQZ_ERR_ARENA);
  return pqz_err ? NULL : p;
}
/* per-call working memory: freed in reverse order at the end of the call (the arena pops it; with
   -DPQZ_DEBUG_MALLOC it is libc heap, so ASan sees each block) */
#define SV_NBLK 48
static struct
{
  void *p;
  size_t n;
} svb[SV_NBLK];
static int nsvb;
static void *
sv_alloc (size_t n)
{
  void *p = _try_alloc (n);
  if (p == NULL || pqz_err || nsvb == SV_NBLK)
    {
      pqz_err_set (PQZ_ERR_ARENA);
      _free (p, n);
      return NULL;
    }
  svb[nsvb].p = p, svb[nsvb++].n = n;
  return p;
}

static void
lz_coeffs (int64_t r[DEG], poly_ptr p) /* a LaZer poly (either domain) -> coefficients, as LaZer holds them */
{
  if (p->crt)
    {
      uint64_t t[DEG];
      memcpy (t, p->crtrep, sizeof t);
      pqz_ntt_inv (t); /* [0, q) */
      for (int j = 0; j < DEG; j++)
        r[j] = (int64_t)t[j];
    }
  else
    for (int j = 0; j < DEG; j++)
      r[j] = int_get_i64 (poly_get_coeff (p, j));
}
static void
lz_fwd (nt_t *r, poly_ptr p)
{
  int64_t a[DEG];
  lz_coeffs (a, p);
  for (int j = 0; j < DEG; j++)
    a[j] = (int64_t)modq (a[j]);
  fwd (r, a);
}
static nt_t *
lz_mat (polymat_t A, unsigned rows, unsigned cols)
{
  nt_t *r = tab_alloc (sizeof (nt_t) * rows * cols);
  if (r == NULL || polymat_get_nrows (A) != rows || polymat_get_ncols (A) != cols)
    return NULL;
  for (unsigned i = 0; i < rows; i++)
    for (unsigned j = 0; j < cols; j++)
      lz_fwd (&r[i * cols + j], polymat_get_elem (A, i, j));
  return r;
}
static int
int_u64 (uint64_t *r, int_srcptr a) /* a non-negative int_t below 2^63 */
{
  for (unsigned i = 1; i < a->nlimbs; i++)
    if (a->limbs[i] != 0)
      return 0;
  *r = a->limbs[0];
  return !a->neg && *r < ((uint64_t)1 << 63);
}

int
pqz_sv_setup (uint8_t op, const lnp_tbox_params_struct *P, polymat_t A, polymat_t A1, polymat_t A2p, polymat_t Bp)
{
  abdlop_params_srcptr tb = P->tbox, qm = P->quad_eval->quad_many;
  dcompress_params_srcptr dc = qm->dcompress;
  const int idx = sv_idx (op); /* op: the relation code (the op, or PQZ_REL_TX0) */
  int ok = 1;

  if (idx < 0) /* before any slot is touched: the fail path below would clear SR[0] (R_REG) and could drop SA */
    {
      pqz_err_set (PQZ_ERR_INTERNAL);
      return pqz_err;
    }
  svrel_t *S = &SR[idx];
  if (S->ready)
    return PQZ_OK;
  if (!sv_ready)
    {
      aes_tables ();
      if (!primes_init ())
        goto fail;
      if ((SA = lz_mat (A, NPK, NPK)) == NULL)
        goto fail;
      sv_ready = 1;
    }
  memset (S, 0, sizeof *S);
  S->P = P;
  S->mq = tb->m1, S->Z = P->Z, S->m1s = tb->m1 - P->Z, S->kmsis = tb->kmsis, S->m2r = tb->m2 - tb->kmsis;
  S->nbin = P->nbin, S->nex = P->nex;
  /* the statements of pqz_rel.c (build_reg / build_debit / build_ds / build_dr); the Es blocks are contiguous from
     slot 0 in every relation (bstart = prefix sums of P->n) */
  S->nvec = NVEC;
  switch (op)
    {
    case PQZ_OP_REGISTER:
      S->N = NPK, S->M = 0, S->nblk = 2, S->dsel = 0, S->pstart = 0;
      S->nrb = 1, S->rb[0].tr = 0, S->rb[0].ox = 0, S->rb[0].oy = NPK, S->rb[0].rhs = V_PK;
      break;
    case PQZ_OP_DISCLOSE_SENDER: /* u = A^T r + e1; pk^T r + e2_t */
      S->N = NPK, S->M = 16, S->nblk = 3, S->dsel = 2 * NPK, S->pstart = 2 * NPK + 1;
      S->nrb = 1, S->rb[0].tr = 1, S->rb[0].ox = 0, S->rb[0].oy = NPK, S->rb[0].rhs = V_U;
      S->nprod = 1, S->pr[0].v = V_PKT, S->pr[0].ox = 0, S->pr[0].e2 = 2 * NPK;
      break;
    case PQZ_OP_DISCLOSE_RECEIVER: /* pk = A s + e; u^T s */
      S->N = NPK, S->M = 16, S->nblk = 2, S->dsel = 0, S->pstart = 2 * NPK;
      S->nrb = 1, S->rb[0].tr = 0, S->rb[0].ox = 0, S->rb[0].oy = NPK, S->rb[0].rhs = V_PK;
      S->nprod = 1, S->pr[0].v = V_U, S->pr[0].ox = 0, S->pr[0].e2 = -1;
      break;
    default: /* the debit relations R_TX, R_TX0, R_BURN, R_TXM (pqz_rel.c shape_t): rows 1, 2 per group; products
                pk_j^T r_g(j) + e2_j (row 3, leg j), pk_f^T r_0 + e2_f (row 4), pk_a^T r_g(j) + e2_{a,j} (row 5),
                u_T^T s_f (row 6), in that order (R_TX: pk_t, pk_f, pk_a, u_T; R_TX0: pk_t, pk_f, u_T; R_BURN: pk_f,
                u_T) */
      {
        unsigned M, A, G, E, e2f, k = 0, own = 0;
        const int tf = tax_form (op), af = aud2_form (op);
        const sva_t *a2 = S->a2 = af >= 0 ? &SVA[af] : NULL;
        if (a2 != NULL) /* SAU-0021 to SAU-0024: the generated form */
          M = a2->legs, A = a2->A, S->copies = a2->copies, S->tax = a2->op == PQZ_OP_TRANSFER_TAX_AUD2, S->fee = a2->F,
          S->split = !S->tax && a2->S, S->txm = !S->tax && !a2->S;
        else if (op == PQZ_OP_TRANSFER || op == PQZ_REL_TX0)
          M = 1, A = op == PQZ_OP_TRANSFER;
        else if (op == PQZ_REL_TXS || op == PQZ_REL_TXS0) /* K3-0004: the leg's group 0, the sender's group 1 */
          M = 1, A = op == PQZ_REL_TXS, S->split = 1;
        else if (op == PQZ_OP_BURN)
          M = 0, A = 0, S->burn = 1;
        else if (tf >= 0) /* legs payee, tax account [, fee payee]; groups payment [, fee] [, the sender's own] */
          S->tax = 1, S->fee = (unsigned)tf >> 1 & 1, M = 2 + S->fee, A = (unsigned)tf & 1;
        else /* R_TXM */
          M = PQZ_REL_TXM_LEGS (op), A = PQZ_REL_TXM_AUD (op), S->txm = 1;
        const unsigned lpg = PQZ_TXM_LPG (A); /* legs per group (pqz.h; R0-1) */
        G = a2 != NULL ? a2->groups : S->burn ? 1 : S->split ? 2 : S->tax ? 1 + S->fee + ((unsigned)tf >> 2) : PQZ_TXM_GROUPS (M, A), E = 2 * NPK + 2 * NPK * G, e2f = E + M;
        const unsigned C = S->copies;
        /* early audit 2026-12-02 (Fable PQL-3): the shape is checked before the first write into rb[] / pr[] (as
           sv.rs); rb[] holds 1 + SVG rows, pr[] SVPR products, of which this shape writes M + 1 + A M + C + 1 */
        const unsigned size[7] = { M, G, NPK * (1 + G),
                                   16 * (M + 1 + A * M + C + 2) + (S->tax ? SVT_POS * (2 + S->fee) + 16 : 0),
                                   M + 2 + A * M + C, S->nbin, 2 + 2 * G + M + 1 + A * M + C };
        if (!pqz_in_caps (size))
          goto fail;
        if (a2 != NULL)
          own = a2->own;
        else if (S->split || (S->tax && tf >> 2)) /* v_f's group: the sender's own, the last */
          own = G - 1;
#define SVLEG_G(j) (a2 != NULL ? (a2->grp >> 4 * (j)) & 15 : S->tax ? (j) == 2 : (j) / lpg)
#define SVLEG_W(j) (a2 != NULL ? (a2->win >> 4 * (j)) & 15 : S->tax ? ((j) == 2 ? 0 : (j)) : (j) % lpg)
        S->debit = 1, S->legs = M, S->groups = G, S->aud = A;
        S->nvec = NVEC + (M > 0 ? M - 1 : 0) + (G - 1);
        S->N = size[2], S->M = size[3];
        S->nblk = size[6], S->dsel = E, S->pstart = e2f + 1 + A * M + C;
        S->nrb = 1 + G;
        S->rb[0].tr = 0, S->rb[0].ox = 0, S->rb[0].oy = NPK, S->rb[0].rhs = V_PKF;
        for (unsigned g = 0; g < G; g++)
          S->rb[1 + g].tr = 1, S->rb[1 + g].ox = 2 * NPK + 2 * NPK * g, S->rb[1 + g].oy = 3 * NPK + 2 * NPK * g,
                     S->rb[1 + g].rhs = v_u (S, g);
        for (unsigned j = 0; j < M; j++, k++)
          S->pr[k].v = v_pk (S, j), S->pr[k].ox = 2 * NPK + 2 * NPK * SVLEG_G (j), S->pr[k].e2 = (int)(E + j);
        S->pr[k].v = V_PKF, S->pr[k].ox = 2 * NPK + 2 * NPK * own, S->pr[k].e2 = (int)e2f, k++;
        for (unsigned j = 0; j < A * M; j++, k++)
          S->pr[k].v = V_PKA, S->pr[k].ox = 2 * NPK + 2 * NPK * SVLEG_G (j), S->pr[k].e2 = (int)(e2f + 1 + j),
          S->pr[k].win = SVLEG_W (j);
        for (unsigned j = 0; j < C; j++, k++) /* the second auditor's copies, at the legs' windows */
          S->pr[k].v = V_PKC, S->pr[k].ox = 2 * NPK + 2 * NPK * SVLEG_G (j), S->pr[k].e2 = (int)(e2f + 1 + A * M + j),
          S->pr[k].win = SVLEG_W (j);
#undef SVLEG_G
#undef SVLEG_W
        S->pr[k].v = V_UT, S->pr[k].ox = 0, S->pr[k].e2 = -1, k++;
        S->nprod = k;
        ok &= k == size[4];
      }
    }
  ok &= S->nblk == S->Z && S->Z <= SVZ && S->nrb * NPK == S->N && S->nprod <= SVPR && S->nbin <= SVBIN;
  unsigned tot = S->nbin;
  for (unsigned i = 0; ok && i < S->nblk; i++)
    S->blen[i] = P->n[i], S->bstart[i] = tot - S->nbin, tot += P->n[i];
  ok &= S->nbin == 0 || S->pstart == tot - S->nbin;
  ok &= tot + S->Z == S->nex && tot == S->m1s && S->nex == S->mq;
  ok &= P->nprime == 1 && P->quad_eval->lambda == LAMBDA && tb->ring->d == DEG && tb->l == 0
        && tb->lext == NQL + 1 && qm->l == NQL && P->quad_eval->quad_eval->l == NQEL && qm->m1 == S->mq
        && P->quad_eval->quad_eval->m1 == S->mq && qm->kmsis == S->kmsis && tb->ring->log2q == PQZ_LOG2Q
        && qm->omega == 8 && qm->log2omega == 5 && qm->eta == 140;
  if (!ok)
    goto fail;
  /* constants */
  {
    uint64_t t;
    ok &= int_u64 (&S->Bz3sqr, P->Bz3sqr) & int_u64 (&S->Bz4, P->Bz4) & int_u64 (&S->Bsq, qm->Bsqr);
    ok &= int_u64 (&S->gamma, dc->gamma) & int_u64 (&S->gammaby2, dc->gammaby2) & int_u64 (&S->m, dc->m);
    ok &= int_u64 (&S->qm1, dc->qminus1);
    S->D = dc->D, S->log2m = dc->log2m;
    ok &= S->log2m <= PQZ_LOG2Q; /* the final-round transcript buffer in pqz_sv_verify is sized from log2m */
    S->inv2 = pqz_int_modq (tb->ring->inv2), S->inv4 = pqz_int_modq (P->inv4);
    ok &= mulq (S->inv2, 2) == 1 && mulq (S->inv4, 4) == 1 && S->qm1 == Q - 1;
    /* lnp_quad_verify: ||z1||^2 <= floor(2 m1 d 962 2^(2 log2stdev1) / 400) = floor(t 2^(2 log2stdev1 - 4) / 25)
       (400 = 2^4 25; exact). The 2^-4 keeps t 2^(2 log2stdev1 - 4) < 2^63 at log2stdev1 19 (R_TXM M = 8, 16; the
       earlier form t 2^(2 log2stdev1) < 2^62 refused those shapes at setup, so the SV rejected their honest proofs) */
    t = (uint64_t)2 * S->mq * DEG * 962;
    ok &= qm->log2stdev1 >= 2 && qm->log2stdev1 <= 20 && t < ((uint64_t)1 << (67 - 2 * qm->log2stdev1));
    S->z1bnd = ok ? (t << (2 * qm->log2stdev1 - 4)) / 25 : 0;
    /* l2_le / l2_sum need bnd < 2^62 (no wrap of the running sum); actual 2^36.7 .. 2^51.5 */
    ok &= S->Bz3sqr < ((uint64_t)1 << 62) && S->Bsq < ((uint64_t)1 << 62) && S->z1bnd < ((uint64_t)1 << 62);
    for (unsigned i = 0; ok && i < S->Z; i++)
      {
        int64_t a[DEG] = { 0 }, o[DEG];
        nt_t pw;
        ok &= int_u64 (&S->B2[i], P->l2Bsqr[i]) && S->B2[i] < ((uint64_t)1 << PQZ_LOG2Q);
        for (unsigned k = 0; k < PQZ_LOG2Q; k++) /* int_binexp (NULL, powB, B^2) */
          if (((uint64_t)1 << k) <= S->B2[i])
            a[k] = (int64_t)1 << k;
        cp_auto (o, a);
        for (int j = 0; j < DEG; j++)
          o[j] = centre ((uint64_t)o[j]);
        fwd (&pw, o);
        S->opow[i] = pw;
      }
  }
  if (!ok)
    goto fail;
  S->A1 = lz_mat (A1, S->kmsis, S->mq);
  S->A2p = S->A1 ? lz_mat (A2p, S->kmsis, S->m2r) : NULL;
  S->Bp = S->A2p ? lz_mat (Bp, NQL + 1, S->m2r) : NULL;
  if (S->Bp == NULL)
    goto fail;
  S->ready = 1;
  return PQZ_OK;
fail:
  /* the caller releases the arena to the mark before this call: a shared table built here goes with it */
  {
    int any = 0;
    for (int i = 0; i < NSR; i++)
      any |= SR[i].ready;
    if (SA != NULL && !any)
      sv_ready = 0, SA = NULL;
  }
  memset (S, 0, sizeof *S);
  pqz_err_set (PQZ_ERR_INTERNAL);
  return pqz_err;
}

void
pqz_sv_reset (void)
{
  memset (SR, 0, sizeof SR);
  sv_ready = 0, SA = NULL;
}

/* ---------------------------------------------------------------- statement */

typedef struct
{
  int64_t (*vec)[NPK][DEG];                       /* V_PK .. V_U, then the debit's further legs and groups */
  int64_t vT[16], vf[16], v[SVL][16], va[SVL][16], vc[SVL][16]; /* debit: legs, the auditors' copies; R_DS / R_DR: v[0] = v */
  uint64_t fee, amount;
  uint64_t tax[7]; /* R_TX_TAX: the rule block's words 3 to 9: rate_lo, floor, rate_hi, cap, minAmt, fee rate, fee floor */
  unsigned win; /* R_DS / R_DR: the kind word's window (pqz_rel.c parse_disc; R0-1) */
} stmt_t;

static uint64_t
rd_be8 (const uint8_t *p)
{
  uint64_t v = 0;
  for (int b = 0; b < 8; b++)
    v = (v << 8) | p[b];
  return v;
}
static int
rd_coeffs (int64_t *r, const uint8_t *in, unsigned n) /* pqz_rel.c rd_poly: every value < q */
{
  int ok = 1;
  for (unsigned k = 0; k < n; k++)
    {
      uint64_t v = rd_be8 (in + 8 * k);
      ok &= v < Q;
      r[k] = (int64_t)v;
    }
  return ok;
}
static int
rd_vec (int64_t r[NPK][DEG], const uint8_t *in)
{
  int ok = 1;
  for (unsigned i = 0; i < NPK; i++)
    ok &= rd_coeffs (r[i], in + i * 512, DEG);
  return ok;
}
static int
rd_word64 (uint64_t *v, const uint8_t *p) /* pqz_rel.c rd_word64: a be32 word < 2^64 */
{
  int ok = 1;
  for (unsigned b = 0; b < 24; b++)
    ok &= p[b] == 0;
  *v = rd_be8 (p + 24);
  return ok;
}
static int
parse_stmt (stmt_t *T, const svrel_t *S, uint8_t op, const uint8_t *stmt, size_t len)
{
  const uint8_t *p = stmt + PQZ_PREFIX_BYTES;
  int ok = 1;
  if (S->debit) /* pqz_rel.c parse_debit: header || pk_f || pk_j (legs) || [pk_a] || u_T || v_T || u_g (groups) || v_j
                   (legs) || v_f || [v_{a,j}] (ops 18, 19: pk_c after [pk_a], v_{c,j} after the last v_a, op 18's payId after the
                   header), fee (and the R_BURN amount, the transfers' auditorOn word, R_TXM's M
                   word) from the header */
    {
      const unsigned M = S->legs, A = S->aud;
      uint64_t on = 0, legs = 0;
      const size_t want = op == PQZ_OP_BURN       ? PQZ_BURN_STMT_BYTES
                          : op == PQZ_OP_TRANSFER ? PQZ_TX_STMT_BYTES
                          : op == PQZ_REL_TX0     ? PQZ_TX0_STMT_BYTES
                          : op == PQZ_REL_TXS     ? PQZ_TXS_STMT_BYTES
                          : op == PQZ_REL_TXS0    ? PQZ_TXS0_STMT_BYTES
                          : S->a2 != NULL         ? S->a2->stmt
                          : S->tax                ? SVT_STMT[tax_form (op)]
                                                  : (size_t)PQZ_TXM_STMT_BYTES (M, A);
      if (len != want)
        return 0;
      ok &= rd_word64 (&T->fee, stmt + PQZ_HDR_FEE);
      T->amount = 0;
      if (S->burn)
        ok &= rd_word64 (&T->amount, stmt + PQZ_HDR_AMOUNT);
      else /* P6e R6: 1 with pk_a and v_a, 0 without */
        {
          ok &= rd_word64 (&on, stmt + PQZ_HDR_AUDITOR_ON); /* two statements: on is read after the call */
          ok &= on == (uint64_t)A;
        }
      if (S->txm) /* R4 */
        {
          ok &= rd_word64 (&legs, stmt + PQZ_HDR_LEGS);
          ok &= legs == (uint64_t)M;
        }
      p = stmt + PQZ_HEADER_BYTES;
      if (S->tax) /* pqz_rel.c parse_debit's rule block */
        {
          unsigned payee = 0;
          for (unsigned i = 64; i < 96; i++)
            payee |= p[i];
          for (unsigned i = 0; i < 7; i++)
            ok &= rd_word64 (&T->tax[i], p + 32 * (3 + i));
          ok &= T->tax[0] <= SVT_PPM && T->tax[2] <= SVT_PPM && T->tax[5] <= SVT_PPM;
          ok &= (payee != 0) == (S->fee != 0) && (S->fee || (T->tax[5] == 0 && T->tax[6] == 0));
          if (!ok)
            return 0;
          p += PQZ_TAX_BLOCK_BYTES;
        }
      else if (S->a2 != NULL)
        p += 32; /* payId */
      ok &= rd_vec (T->vec[V_PKF], p), p += PQZ_POLYVEC_BYTES;
      for (unsigned j = 0; j < M; j++)
        ok &= rd_vec (T->vec[v_pk (S, j)], p), p += PQZ_POLYVEC_BYTES;
      if (A)
        ok &= rd_vec (T->vec[V_PKA], p), p += PQZ_POLYVEC_BYTES;
      if (S->copies)
        ok &= rd_vec (T->vec[V_PKC], p), p += PQZ_POLYVEC_BYTES;
      ok &= rd_vec (T->vec[V_UT], p), p += PQZ_POLYVEC_BYTES;
      ok &= rd_coeffs (T->vT, p, 16), p += PQZ_V_BYTES;
      for (unsigned g = 0; g < (S->split ? 1 : S->groups); g++)
        ok &= rd_vec (T->vec[v_u (S, g)], p), p += PQZ_POLYVEC_BYTES;
      for (unsigned j = 0; j < M; j++)
        ok &= rd_coeffs (T->v[j], p, 16), p += PQZ_V_BYTES;
      ok &= rd_coeffs (T->vf, p, 16), p += PQZ_V_BYTES;
      for (unsigned j = 0; j < A * M; j++)
        ok &= rd_coeffs (T->va[j], p, 16), p += PQZ_V_BYTES;
      for (unsigned j = 0; j < S->copies; j++)
        ok &= rd_coeffs (T->vc[j], p, 16), p += PQZ_V_BYTES;
      if (S->split) /* R_TXS / R_TXS0: u_f = u_1 after the last v */
        ok &= rd_vec (T->vec[v_u (S, 1)], p), p += PQZ_POLYVEC_BYTES;
      return ok;
    }
  switch (op)
    {
    case PQZ_OP_REGISTER:
      return len == PQZ_REG_STMT_BYTES && rd_vec (T->vec[V_PK], p + 32);
    case PQZ_OP_DISCLOSE_SENDER:
    case PQZ_OP_DISCLOSE_RECEIVER: /* pqz_rel.c parse_disc */
      if (len != PQZ_DISC_STMT_BYTES)
        return 0;
      ok &= rd_word64 (&T->amount, stmt + PQZ_DISC_AMOUNT);
      {
        uint64_t kind;
        ok &= rd_word64 (&kind, stmt + PQZ_DISC_KIND);
        ok &= kind >> 16 == 0 && (kind >> 8) < (op == PQZ_OP_DISCLOSE_SENDER ? 1u : (unsigned)PQZ_S_AUD);
        T->win = (unsigned)((kind >> 8) & 3);
      }
      p = stmt + PQZ_DISC_PK;
      ok &= rd_vec (T->vec[op == PQZ_OP_DISCLOSE_SENDER ? V_PKT : V_PK], p), p += PQZ_POLYVEC_BYTES;
      ok &= rd_vec (T->vec[V_U], p), p += PQZ_POLYVEC_BYTES;
      ok &= rd_coeffs (T->v[0], p, 16);
      return ok;
    }
  return 0;
}

/* evaluation equations (pqz_rel.c build_debit / build_ds / build_dr, in their order e = 0, 1, ...) folded with
   weights g[M]: sum_e g_e E_e(s) = sum_k Gm[k] P_k + sum_b Ab[b] bits_b + rho, P_k the products of svrel_t.pr
   (vec^T x (+ e2)), Gm[k] = sum over the equations on product k of g_e X^-i, Ab the weighted bit coefficients
   (add_bit: coef X^-(slot % 64) on bit poly slot / 64), rho the weighted constants */
#define TX_DELTA PQZ_DELTA
#define SLOT(base, w, i, b) ((unsigned)(base) + (w) * (i) + (b))
static void
tx_bit (int64_t Ab[][DEG], unsigned slot, int64_t coef, uint64_t g)
{
  uint64_t w = mulq (g, modq (coef));
  unsigned a = slot % DEG;
  int64_t *p = Ab[slot / DEG];
  if (a == 0)
    p[0] = (int64_t)addq ((uint64_t)p[0], w);
  else
    p[DEG - a] = (int64_t)subq ((uint64_t)p[DEG - a], w);
}
static void
tx_xinv (int64_t G[DEG], unsigned i, uint64_t g) /* G += g X^-i */
{
  if (i == 0)
    G[0] = (int64_t)addq ((uint64_t)G[0], g);
  else
    G[DEG - i] = (int64_t)subq ((uint64_t)G[DEG - i], g);
}
static unsigned
digit (uint64_t x, unsigned i)
{
  return (unsigned)((x >> (4 * i)) & 15);
}
/* R_TX_TAX's rows L, U [, F], then M (pqz_rel.c tax_rows' equation order), added to Ab; returns their constants' sum */
static uint64_t
tax_eval_fold (int64_t Ab[][DEG], const uint64_t *g, unsigned tb, const stmt_t *T, unsigned fee)
{
  const uint64_t *x = T->tax;
  const uint64_t rate[3] = { x[0], x[2], x[5] }, lim[3] = { x[1], x[3], x[6] };
  const unsigned at[3] = { 0, SVT_ROW, SVT_F }, leg[3] = { 1, 1, 2 };
  unsigned i, b, e = 0;
  uint64_t r = 0;
  for (unsigned t = 0; t < 2 + fee; t++)
    for (i = 0; i < SVT_POS; i++, e++)
      {
        const int64_t sg = t == 1 ? -1 : 1;
        const unsigned y = tb + at[t], k = y + 4 * SVT_POS;
        int64_t c = 0;
        for (b = 0; b < 4; b++)
          {
            if (i < 16)
              {
                tx_bit (Ab, SLOT (64 * leg[t], 4, i, b), sg * (SVT_PPM << b), g[e]);
                tx_bit (Ab, SLOT (0, 4, i, b), -sg * (int64_t)(rate[t] << b), g[e]);
              }
            tx_bit (Ab, SLOT (y, 4, i, b), -((int64_t)1 << b), g[e]);
          }
        if (i < 16)
          c = (t == 1 ? 0 : (int64_t)digit ((uint64_t)SVT_PPM - 1, i)) - sg * SVT_PPM * (int64_t)digit (lim[t], i);
        if (i > 0)
          {
            for (b = 0; b < SVT_CB; b++)
              tx_bit (Ab, SLOT (k, SVT_CB, i - 1, b), (int64_t)1 << b, g[e]);
            c -= SVT_OFF;
          }
        if (i < SVT_POS - 1)
          {
            for (b = 0; b < SVT_CB; b++)
              tx_bit (Ab, SLOT (k, SVT_CB, i, b), -((int64_t)16 << b), g[e]);
            c += 16 * SVT_OFF;
          }
        r = addq (r, mulq (g[e], modq (c)));
      }
  for (i = 0; i < 16; i++, e++) /* w + mu + m[i-1] - d_N - 16 m[i] */
    {
      const unsigned w = tb + SVT_M, m = w + 64;
      for (b = 0; b < 4; b++)
        {
          tx_bit (Ab, SLOT (w, 4, i, b), (int64_t)1 << b, g[e]);
          tx_bit (Ab, SLOT (0, 4, i, b), -((int64_t)1 << b), g[e]);
        }
      if (i > 0)
        tx_bit (Ab, m + i - 1, 1, g[e]);
      if (i < 15)
        tx_bit (Ab, m + i, -16, g[e]);
      r = addq (r, mulq (g[e], modq ((int64_t)digit (x[4], i))));
    }
  return r;
}
/* the debit relations (pqz_rel.c build_debit, its equation order): M legs (R_TX, R_TX0: 1; R_BURN: 0 with d =
   digits(amount) public; R_TXM: M), auditor copies on / off; bit slots d_j at 64 j, d' at 64 M, M_i at 64 M +
   PQZ_BITS_M, c_i + 64 at 64 M + PQZ_BITS_C, e_T + 2^26 at 64 M + PQZ_BITS_E (pqz.h); products as svrel_t.pr (legs,
   pk_f, auditor copies, the second auditor's, u_T) */
static void
debit_eval_fold (int64_t Gm[][DEG], int64_t Ab[][DEG], uint64_t *rho, const uint64_t *g, const stmt_t *T,
                 const svrel_t *S)
{
  const unsigned M = S->legs, A = S->aud, dp = 64 * M, mb = dp + PQZ_BITS_M, cb = dp + PQZ_BITS_C, eb = dp + PQZ_BITS_E;
  const unsigned kf = M, kC = M + 1 + A * M, kT = kC + S->copies;
  unsigned i, j, b, e = 0;
  uint64_t r = 0;
  memset (Gm, 0, sizeof (int64_t) * S->nprod * DEG);
  memset (Ab, 0, sizeof (int64_t) * S->nbin * DEG);
  for (i = 0; i < 16; i++)
    {
      const int64_t dpub = S->burn ? digit (T->amount, i) : 0;
      /* rows 3-5: (pk^T r)_i + e2_i + Delta digit_i - v_i */
      for (j = 0; j < M; j++)
        {
          tx_xinv (Gm[j], i, g[e]);
          for (b = 0; b < 4; b++)
            tx_bit (Ab, SLOT (64 * j, 4, i, b), TX_DELTA << b, g[e]);
          r = addq (r, mulq (g[e], negq ((uint64_t)T->v[j][i]))), e++;
        }
      tx_xinv (Gm[kf], i, g[e]);
      for (b = 0; b < 4; b++)
        tx_bit (Ab, SLOT (dp, 4, i, b), TX_DELTA << b, g[e]);
      r = addq (r, mulq (g[e], negq ((uint64_t)T->vf[i]))), e++;
      for (j = 0; j < A * M; j++)
        {
          tx_xinv (Gm[kf + 1 + j], i, g[e]);
          for (b = 0; b < 4; b++)
            tx_bit (Ab, SLOT (64 * j, 4, i, b), TX_DELTA << b, g[e]);
          r = addq (r, mulq (g[e], negq ((uint64_t)T->va[j][i]))), e++;
        }
      for (j = 0; j < S->copies; j++)
        {
          tx_xinv (Gm[kC + j], i, g[e]);
          for (b = 0; b < 4; b++)
            tx_bit (Ab, SLOT (64 * j, 4, i, b), TX_DELTA << b, g[e]);
          r = addq (r, mulq (g[e], negq ((uint64_t)T->vc[j][i]))), e++;
        }
      /* row 6: (u_T^T s_f)_i + Delta M_i + (e_T,i + 2^26) - 2^26 - v_T,i */
      tx_xinv (Gm[kT], i, g[e]);
      for (b = 0; b < PQZ_MBITS; b++)
        tx_bit (Ab, SLOT (mb, PQZ_MBITS, i, b), TX_DELTA << b, g[e]);
      for (b = 0; b < PQZ_EBITS; b++)
        tx_bit (Ab, SLOT (eb, PQZ_EBITS, i, b), (int64_t)1 << b, g[e]);
      r = addq (r, mulq (g[e], modq (-(int64_t)T->vT[i] - PQZ_EOFF))), e++;
      /* row 7: M_i + c_{i-1} - d'_i - sum_j d_j,i - f_i - 16 c_i (c = cbits - 64) */
      int64_t rhs = -(int64_t)digit (T->fee, i) - dpub;
      for (b = 0; b < PQZ_MBITS; b++)
        tx_bit (Ab, SLOT (mb, PQZ_MBITS, i, b), (int64_t)1 << b, g[e]);
      if (i >= 1)
        {
          for (b = 0; b < PQZ_CBITS; b++)
            tx_bit (Ab, SLOT (cb, PQZ_CBITS, i - 1, b), (int64_t)1 << b, g[e]);
          rhs -= 64;
        }
      for (b = 0; b < 4; b++)
        {
          tx_bit (Ab, SLOT (dp, 4, i, b), -((int64_t)1 << b), g[e]);
          for (j = 0; j < M; j++)
            tx_bit (Ab, SLOT (64 * j, 4, i, b), -((int64_t)1 << b), g[e]);
        }
      if (i <= 14)
        {
          for (b = 0; b < PQZ_CBITS; b++)
            tx_bit (Ab, SLOT (cb, PQZ_CBITS, i, b), -((int64_t)16 << b), g[e]);
          rhs += 16 * 64;
        }
      r = addq (r, mulq (g[e], modq (rhs))), e++;
    }
  if (S->tax)
    r = addq (r, tax_eval_fold (Ab, g + e, dp + PQZ_BITS_BURN, T, S->fee));
  *rho = r;
}
/* R_DS: (pk^T r)_i + e2_i + Delta d_i - v_i; R_DR: (u^T s)_i + (e'_i + 2^26) - 2^26 + Delta d_i - v_i */
#define DR_NBIN ((16 * PQZ_EBITS + 63) / 64)
static void
disc_eval_fold (int64_t Gm[][DEG], int64_t Ab[][DEG], uint64_t *rho, const uint64_t *g, const stmt_t *T,
                int recv)
{
  uint64_t r = 0;
  memset (Gm, 0, sizeof (int64_t) * 1 * DEG);
  memset (Ab, 0, sizeof (int64_t) * DR_NBIN * DEG);
  for (unsigned i = 0; i < 16; i++)
    {
      tx_xinv (Gm[0], i, g[i]);
      if (recv)
        for (unsigned b = 0; b < PQZ_EBITS; b++)
          tx_bit (Ab, PQZ_EBITS * i + b, (int64_t)1 << b, g[i]);
      r = addq (r, mulq (g[i], modq (TX_DELTA * digit (T->amount, i) - T->v[0][i] - (recv ? PQZ_EOFF : 0))));
    }
  *rho = r;
}
static void
eval_fold (const svrel_t *S, uint8_t op, int64_t Gm[][DEG], int64_t Ab[][DEG], uint64_t *rho, const uint64_t *g,
           const stmt_t *T)
{
  if (S->debit)
    debit_eval_fold (Gm, Ab, rho, g, T, S);
  else
    disc_eval_fold (Gm, Ab, rho, g, T, op == PQZ_OP_DISCLOSE_RECEIVER);
}

/* ---------------------------------------------------------------- verify */

typedef struct
{
  polyvec_t tA1, tB, h, z1, z21, hint, z3, z4;
  poly_t c;
} lzpf_t;

/* |x| as uint64_t: negated after the cast, so INT64_MIN gives 2^63, no signed overflow (review H-3, fix D) */
static inline uint64_t
uabs64 (int64_t x)
{
  return x < 0 ? -(uint64_t)x : (uint64_t)x;
}

static uint64_t
l2_sum (const int64_t *a, unsigned n, uint64_t bnd) /* sum a_i^2 if <= bnd, else bnd + 1; bnd < 2^62, |a_i| < 2^62 */
{
  uint64_t s = 0;
  for (unsigned i = 0; i < n; i++)
    {
      uint64_t x = uabs64 (a[i]);
      if (x >= ((uint64_t)1 << 31)) /* x^2 >= 2^62 > bnd */
        return bnd + 1;
      s += x * x;
      if (s > bnd)
        return bnd + 1;
    }
  return s;
}
static int
l2_le (const int64_t *a, unsigned n, uint64_t bnd) /* sum a_i^2 <= bnd < 2^62, |a_i| < 2^62 */
{
  return l2_sum (a, n, bnd) <= bnd;
}
static void
lz_get (int64_t *r, polyvec_t v, unsigned n) /* n polys of a LaZer polyvec -> coefficients */
{
  for (unsigned i = 0; i < n; i++)
    lz_coeffs (r + DEG * i, polyvec_get_elem (v, i));
}
/* hash = SHAKE128(hash || enc(v)): one Fiat-Shamir round over urandom-coded polys */
static void
hash_enc (uint8_t out32[32], const uint8_t hash[32], polyvec_t v, int_srcptr mod, unsigned bits, uint8_t *buf)
{
  coder_state_t cs;
  shake128_state_t hs;
  coder_enc_begin (cs, buf);
  coder_enc_urandom3 (cs, v, mod, bits);
  coder_enc_end (cs);
  shake128_init (hs);
  shake128_absorb (hs, hash, 32);
  shake128_absorb (hs, buf, coder_get_offset (cs) >> 3);
  shake128_squeeze (hs, out32, 32);
  shake128_clear (hs);
}

typedef struct
{
  nt_t *Z, *SZ;   /* nq witness slots and their automorphisms */
  int64_t *zc;    /* coefficients of slots >= mq (mod q) */
  nt_t *z21, *tB; /* m2r, 12 */
  nt_t c, cD, c2, cJ, Bp_, Bm_, cBp, cBm;
  int64_t *vR;    /* JL fold, 4 nex 64 */
  uint8_t *rows;  /* 8 JL rows */
} work_t;

static int
verify_body (const svrel_t *S, uint8_t op, const uint8_t hash_stmt[32], const uint8_t *stmt, size_t stmt_len,
             const uint8_t *proof, size_t proof_len, lzpf_t *Fp);

int
pqz_sv_verify (uint8_t op, const uint8_t hash_stmt[32], const uint8_t *stmt, size_t stmt_len,
               const uint8_t *proof, size_t proof_len)
{
  const svrel_t *S;
  lzpf_t F;
  int ok;

  if (sv_idx (op) < 0)
    return 0;
  S = &SR[sv_idx (op)];
  if (!S->ready)
    return 0;
  polyring_srcptr Rq = S->P->tbox->ring;
  nsvb = 0;
  polyvec_alloc (F.tA1, Rq, S->kmsis), polyvec_alloc (F.tB, Rq, NQL + 1), polyvec_alloc (F.h, Rq, LAMBDA / 2);
  polyvec_alloc (F.z1, Rq, S->mq), polyvec_alloc (F.z21, Rq, S->m2r), polyvec_alloc (F.hint, Rq, S->kmsis);
  polyvec_alloc (F.z3, Rq, JLR / DEG), polyvec_alloc (F.z4, Rq, JLR / DEG), poly_alloc (F.c, Rq);
  ok = pqz_err == PQZ_OK && verify_body (S, op, hash_stmt, stmt, stmt_len, proof, proof_len, &F) == 1;
  while (nsvb > 0)
    nsvb--, _free (svb[nsvb].p, svb[nsvb].n);
  poly_free (F.c), polyvec_free (F.z4), polyvec_free (F.z3), polyvec_free (F.hint), polyvec_free (F.z21);
  polyvec_free (F.z1), polyvec_free (F.h), polyvec_free (F.tB), polyvec_free (F.tA1);
  return ok && pqz_err == PQZ_OK;
}

static int
verify_body (const svrel_t *S, uint8_t op, const uint8_t hash_stmt[32], const uint8_t *stmt, size_t stmt_len,
             const uint8_t *proof, size_t proof_len, lzpf_t *Fp)
{
  const lnp_tbox_params_struct *P;
  stmt_t *T;
  work_t W;
#define F (*Fp) /* the decoded proof, owned by pqz_sv_verify */
  uint8_t hash[32], hashr[32], hash0[32], hash1[32], hash2[32], cseed[32];
  prg_t gr, g1, g2;
  polyring_srcptr Rq;
  unsigned i, j, k, h;
  int64_t a[DEG], b[DEG], r[DEG];
  acc_t acc;
  nt_t t1;

  P = S->P;
  Rq = P->tbox->ring;
  const unsigned mq = S->mq, m1s = S->m1s, Z = S->Z, km = S->kmsis, m2r = S->m2r, M = S->M;
  const unsigned nq = mq + NQL, iy3 = mq, ibeta = mq + 8, ig = mq + NQEL;
  const unsigned ntot = LAMBDA / 2 + 2 + S->N;

  /* statement (pqz_rel.c build_reg / parse_tx: every coefficient < q) */
  if ((T = sv_alloc (sizeof *T)) == NULL || (T->vec = sv_alloc (sizeof (*T->vec) * S->nvec)) == NULL
      || !parse_stmt (T, S, op, stmt, stmt_len))
    return 0;

  /* proof: the generic decoder, then the reductions of pqz_rel.c do_verify */
  if (proof_len > pqz_max_proof (stmt)) /* parse_stmt has checked the length */
    return 0;
  if (pqz_err || !pqz_decproof (proof_len, proof, F.tA1, F.tB, F.h, F.c, F.z1, F.z21, F.hint, F.z3, F.z4, P))
    return 0;
  polyvec_mod (F.h, F.h), polyvec_redc (F.h, F.h);
  poly_mod (F.c, F.c), poly_redc (F.c, F.c);
  polyvec_mod (F.z1, F.z1), polyvec_redc (F.z1, F.z1);
  polyvec_mod (F.z21, F.z21), polyvec_redc (F.z21, F.z21);
  polyvec_mod (F.z3, F.z3), polyvec_redc (F.z3, F.z3);
  polyvec_mod (F.z4, F.z4), polyvec_redc (F.z4, F.z4);

  /* working memory */
  W.Z = sv_alloc (sizeof (nt_t) * nq), W.SZ = sv_alloc (sizeof (nt_t) * nq);
  W.zc = sv_alloc (sizeof (int64_t) * DEG * nq);
  W.z21 = sv_alloc (sizeof (nt_t) * m2r), W.tB = sv_alloc (sizeof (nt_t) * (NQL + 1));
  W.vR = sv_alloc (sizeof (int64_t) * LAMBDA * S->nex * DEG);
  W.rows = sv_alloc (8 * S->nex * DEG / 4);
  int64_t *z3c = sv_alloc (sizeof (int64_t) * JLR), *z4c = sv_alloc (sizeof (int64_t) * JLR);
  int64_t *hc = sv_alloc (sizeof (int64_t) * DEG * LAMBDA / 2), *cc = sv_alloc (sizeof (int64_t) * DEG);
  int64_t *hint = sv_alloc (sizeof (int64_t) * DEG * km), *tA1 = sv_alloc (sizeof (int64_t) * DEG * km);
  int64_t *z21 = sv_alloc (sizeof (int64_t) * DEG * m2r), *tBc = sv_alloc (sizeof (int64_t) * DEG * (NQL + 1));
  /* transcript buffer: the largest of the encodings (ty3 || ty4 || tbeta: 9 polys of log2q = L bits; tg, h: 2;
     final: t || v || w1, 2 polys of L bits + km of log2m bits, as lnp_quad_verify's out[]; z3 || z4: a bit range of
     the proof, so at most proof_len + 1 bytes with the pad byte), log2m <= L at setup. Sized from proof_len, not
     from the norm bounds: it is allocated before the norm checks (P6-FS). */
  const size_t nfin = CEIL (2 * PQZ_LOG2Q * DEG + S->log2m * DEG * km, 8),
               nty = CEIL (256 * 2 * PQZ_LOG2Q + DEG * PQZ_LOG2Q, 8);
  size_t nbuf = nfin > nty ? nfin : nty;
  if (nbuf < proof_len + 1)
    nbuf = proof_len + 1;
  uint8_t *buf = sv_alloc (nbuf + 64);
  if (buf == NULL)
    return 0;

  /* Fiat-Shamir round 1: statement digest, tA1 (abdlop_hashcomm, as pqz_rel.c do_verify) */
  memcpy (hash, hash_stmt, 32);
  abdlop_hashcomm (hash, F.tA1, F.tB, P->tbox);

  /* _lnp_tbox_check_z34: ||z3||^2 <= Bz3sqr, ||z4||_inf <= Bz4, then the round over ty3 || ty4 || tbeta */
  lz_get (z3c, F.z3, JLR / DEG), lz_get (z4c, F.z4, JLR / DEG);
  if (!l2_le (z3c, JLR, S->Bz3sqr))
    return 0;
  for (j = 0; j < JLR; j++)
    if (uabs64 (z4c[j]) > S->Bz4)
      return 0;
  {
    polyvec_t ty3, ty4, tbeta;
    coder_state_t cs;
    shake128_state_t hs;
    polyvec_get_subvec (ty3, F.tB, 0, 4, 1), polyvec_mod (ty3, ty3), polyvec_redp (ty3, ty3);
    polyvec_get_subvec (ty4, F.tB, 4, 4, 1), polyvec_mod (ty4, ty4), polyvec_redp (ty4, ty4);
    polyvec_get_subvec (tbeta, F.tB, 8, 1, 1), polyvec_mod (tbeta, tbeta), polyvec_redp (tbeta, tbeta);
    coder_enc_begin (cs, buf);
    coder_enc_urandom3 (cs, ty3, Rq->q, PQZ_LOG2Q);
    coder_enc_urandom3 (cs, ty4, Rq->q, PQZ_LOG2Q);
    coder_enc_urandom3 (cs, tbeta, Rq->q, PQZ_LOG2Q);
    coder_enc_end (cs);
    shake128_init (hs);
    shake128_absorb (hs, hash, 32);
    shake128_absorb (hs, buf, coder_get_offset (cs) >> 3);
    shake128_squeeze (hs, hashr, 32); /* cseed: the seed of the JL rows R, R' */
    shake128_clear (hs);
  }
  /* PQZ (P6-FS, lazer#28): z3, z4 before V3 / V4, as _lnp_tbox_hash_z34: hash0 = SHAKE128(cseed || grandom3 (z3) ||
     grandom3 (z4)), the proof's own encoding (F.z3, F.z4 are centred above and not read again); the input of the tg
     round, whose hash1 seeds V3 / V4 since B-1 */
  {
    coder_state_t cs;
    shake128_state_t hs;
    coder_enc_begin (cs, buf);
    coder_enc_grandom3 (cs, F.z3, P->log2stdev3);
    coder_enc_grandom3 (cs, F.z4, P->log2stdev4);
    coder_enc_end (cs);
    shake128_init (hs);
    shake128_absorb (hs, hashr, 32);
    shake128_absorb (hs, buf, coder_get_offset (cs) >> 3);
    shake128_squeeze (hs, hash0, 32);
    shake128_clear (hs);
  }
  /* h: coefficients 0 and d/2 are zero */
  lz_get (hc, F.h, LAMBDA / 2);
  for (i = 0; i < LAMBDA / 2; i++)
    if (hc[DEG * i] != 0 || hc[DEG * i + DEG / 2] != 0)
      return 0;
  /* round over tg */
  {
    polyvec_t tg;
    polyvec_get_subvec (tg, F.tB, NQEL, LAMBDA / 2, 1), polyvec_mod (tg, tg), polyvec_redp (tg, tg);
    hash_enc (hash1, hash0, tg, Rq->q, PQZ_LOG2Q, buf);
  }
  /* PQZ (P6-FS, lazer#28): h before mu and the final challenge, as _lnp_tbox_hash_h: hash2 = SHAKE128(hash1 ||
     urandom3 (h mod q in [0, q))); F.h is not read again (its centred coefficients are in hc) */
  polyvec_mod (F.h, F.h), polyvec_redp (F.h, F.h);
  hash_enc (hash2, hash1, F.h, Rq->q, PQZ_LOG2Q, buf);

  /* checks that need only the proof (lnp_quad_verify checks them after the challenge; any order gives the same
     accept / reject): ||z1||^2, ||hint||_inf */
  lz_get (W.zc, F.z1, mq);
  if (!l2_le (W.zc, DEG * mq, S->z1bnd))
    return 0;
  lz_get (hint, F.hint, km);
  for (j = 0; j < DEG * km; j++)
    if (uabs64 (hint[j]) > S->m)
      return 0;

  /* proof values in the NTT domain */
  lz_coeffs (cc, F.c);
  for (j = 0; j < DEG; j++)
    if (cc[j] < -8 || cc[j] > 8)
      return 0; /* the challenge c2 has coefficients in [-8, 8]; c differs from it */
  fwd (&W.c, cc);
  nt_mul (&W.c2, &W.c, &W.c); /* |c^2| <= 64 * 64 */
  for (j = 0; j < DEG; j++)
    a[j] = cc[j] * ((int64_t)1 << S->D);
  fwd (&W.cD, a); /* c 2^D */
  nt_mul (&W.cJ, &W.c, &NJ);
  lz_get (z21, F.z21, m2r);
  for (j = 0; j < m2r; j++)
    fwd (&W.z21[j], z21 + DEG * j);
  lz_get (tBc, F.tB, NQL + 1);
  for (j = 0; j < NQL + 1; j++)
    fwd (&W.tB[j], tBc + DEG * j);
  for (i = 0; i < mq; i++)
    fwd (&W.Z[i], W.zc + DEG * i), nt_auto (&W.SZ[i], &W.Z[i]);
  /* slots mq.. (y3, y4, beta, g): c tB_i - B'_i z21  (|.| < (8 + m2r) 2^98, m2r <= 80: < 2^105) */
  for (i = 0; i < NQL; i++)
    {
      memset (&acc, 0, sizeof acc);
      acc_mul (&acc, &W.c, &W.tB[i]);
      for (j = 0; j < m2r; j++)
        acc_mulsub (&acc, &S->Bp[i * m2r + j], &W.z21[j]);
      red (W.zc + DEG * (mq + i), &acc);
      fwd (&W.Z[mq + i], W.zc + DEG * (mq + i)), nt_auto (&W.SZ[mq + i], &W.Z[mq + i]);
    }
  const int64_t *zb = W.zc + DEG * ibeta;
  nt_add (&W.Bp_, &W.Z[ibeta], &W.SZ[ibeta]); /* beta + o(beta) */
  nt_sub (&W.Bm_, &W.SZ[ibeta], &W.Z[ibeta]); /* o(beta) - beta */
  nt_mul (&W.cBp, &W.c, &W.Bp_);              /* |.| < 2^56 */
  nt_mul (&W.cBm, &W.c, &W.Bm_);

  /* challenges */
  prg_seed (&gr, hashr); /* JL rows R, R' */
  prg_seed (&g1, hash1); /* the Schwartz-Zippel challenges and, since B-1 (review B), V3, V4 */
  prg_seed (&g2, hash2); /* mu */

  /* ---- the evaluation-equation polynomials that do not depend on the challenges ---- */
  int64_t *Eu = sv_alloc (sizeof (int64_t) * DEG), *Eb = sv_alloc (sizeof (int64_t) * DEG);
  int64_t *El = sv_alloc (sizeof (int64_t) * DEG * Z);
  nt_t *PKe = sv_alloc (sizeof (nt_t) * (S->nprod ? S->nprod : 1));
  if (PKe == NULL)
    return 0;
  /* upsilon: sum_j o(u_j) (u_j - c J)   (Z <= 43 terms with X-1: |.| < 43 * 2^99) */
  memset (&acc, 0, sizeof acc);
  for (j = 0; j < Z; j++)
    nt_sub (&t1, &W.Z[m1s + j], &W.cJ), acc_mul (&acc, &W.SZ[m1s + j], &t1);
  red (Eu, &acc);
  /* binary: sum_b o(b) (b - c J) */
  memset (&acc, 0, sizeof acc);
  for (j = 0; j < S->nbin; j++)
    nt_sub (&t1, &W.Z[S->pstart + j], &W.cJ), acc_mul (&acc, &W.SZ[S->pstart + j], &t1);
  red (Eb, &acc);
  /* exact l2, block i: sum o(x) x + c o(powB_i) upsilon_i - B_i^2 c^2   (|.| < 36 2^98 + 2^107 < 2^108) */
  for (i = 0; i < Z; i++)
    {
      memset (&acc, 0, sizeof acc);
      for (j = 0; j < S->blen[i]; j++)
        acc_mul (&acc, &W.SZ[S->bstart[i] + j], &W.Z[S->bstart[i] + j]);
      nt_mul (&t1, &W.c, &S->opow[i]);
      acc_mul (&acc, &t1, &W.Z[m1s + i]);
      acc_scal (&acc, &W.c2, S->B2[i], 1);
      red (El + DEG * i, &acc);
    }
  /* evaluation-equation products: vec^T x (+ e2), e.g. R_TX pk_t^T r + e2_t (t < 3), u_T^T s_f */
  for (k = 0; k < S->nprod; k++)
    {
      /* the window (R0-1): an auditor copy's vec^T x at coefficients [16 w, 16 w + 16), R_DR's u^T s at the kind
         word's w; the e2 part stays at [0, 16): P_k = X^-16w vec^T x + e2 */
      const unsigned w = S->debit ? S->pr[k].win : T->win;
      memset (&acc, 0, sizeof acc);
      for (j = 0; j < NPK; j++)
        fwd (&t1, T->vec[S->pr[k].v][j]), acc_mul (&acc, &t1, &W.Z[S->pr[k].ox + j]);
      if (S->pr[k].e2 >= 0 && w == 0)
        acc_add (&acc, &W.Z[S->pr[k].e2]);
      red (r, &acc);
      if (w != 0)
        {
          int64_t sh[DEG];
          for (j = 0; j < DEG; j++) /* X^-o r, negacyclic, o = 16 w (r in [0, q)) */
            sh[j] = j + 16 * w < DEG ? r[j + 16 * w] : (int64_t)negq ((uint64_t)r[j + 16 * w - DEG]);
          if (S->pr[k].e2 >= 0) /* + e2 (its z coefficients, W.Z's input) */
            for (j = 0; j < DEG; j++)
              sh[j] = (int64_t)addq ((uint64_t)sh[j], modq (W.zc[DEG * (unsigned)S->pr[k].e2 + j]));
          memcpy (r, sh, sizeof sh);
        }
      fwd (&PKe[k], r);
    }

  /* ---- z3 / z4 (JL) rows: V from (hash1, dom) (B-1: after tg), R / R' rows from (cseed, i) / (cseed, 256 + i) ---- */
  uint64_t (*V3)[JLR] = sv_alloc (sizeof (uint64_t) * LAMBDA * JLR);
  uint64_t (*V4)[JLR] = sv_alloc (sizeof (uint64_t) * LAMBDA * JLR);
  nt_t *Gz = sv_alloc (sizeof (nt_t) * LAMBDA); /* z3 + z4 term of accumulator half k (reduced) */
  if (Gz == NULL)
    return 0;
  const uint32_t dom_z4 = M + 2 * (DEG - 1) + 3 + Z, dom_z3 = dom_z4 + 256; /* A-2: one up */
  SV_FST (12, hash1, dom_z4);
  SV_FST (13, hash1, dom_z3);
  if (!urandom_mat (V4, &g1, dom_z4) || !urandom_mat (V3, &g1, dom_z3))
    return 0;
  {
    nt_t Bh, Bm, P4, cy[8];
    acc_t *Ga = sv_alloc (sizeof (acc_t) * LAMBDA);
    if (Ga == NULL)
      return 0;
    /* inv2 (beta + o(beta)), inv2 X^32 (o(beta) - beta) as coefficients mod q */
    cp_auto (a, zb);
    for (j = 0; j < DEG; j++)
      b[j] = (int64_t)mulq (S->inv2, addq ((uint64_t)zb[j], (uint64_t)a[j]));
    fwd (&Bh, b);
    for (j = 0; j < DEG; j++)
      r[j] = (int64_t)subq ((uint64_t)a[j], (uint64_t)zb[j]);
    cp_mulx (b, r, DEG / 2);
    for (j = 0; j < DEG; j++)
      b[j] = (int64_t)mulq (S->inv2, (uint64_t)b[j]);
    fwd (&Bm, b);
    nt_mul (&t1, &W.SZ[S->dsel], &Bm);
    red_nt (r, &t1);
    fwd (&P4, r); /* o(s_D) inv2 X^32 (o(beta) - beta), reduced */
    for (i = 0; i < 8; i++)
      nt_mul (&cy[i], &W.c, &W.SZ[iy3 + i]); /* c o(y3_i), c o(y4_i): |.| < 2^55 */

    /* z4: inv2 X^32 W4_k o(s_D) (o(beta) - beta) + c sum_i V4_k,i o(y4_i) - <z4, V4_k> c^2 */
    jl_fold (W.vR, DEG, V4, &gr, 256, W.rows);
    for (k = 0; k < LAMBDA; k++)
      {
        memset (&Ga[k], 0, sizeof (acc_t));
        for (j = 0; j < DEG; j++)
          a[j] = (int64_t)modq (W.vR[LAMBDA * j + k]);
        fwd (&t1, a);
        acc_mul (&Ga[k], &t1, &P4);
        uint64_t s = 0;
        for (i = 0; i < JLR / DEG; i++)
          {
            for (j = 0; j < DEG; j++)
              a[j] = (int64_t)V4[k][DEG * i + j];
            fwd (&t1, a);
            acc_mul (&Ga[k], &t1, &cy[4 + i]);
          }
        for (j = 0; j < JLR; j++)
          s = addq (s, mulq (modq (z4c[j]), V4[k][j]));
        acc_scal (&Ga[k], &W.c2, s, 1);
      }
    /* z3: inv2 (beta + o(beta)) sum_p o(s_p) W3_k,col(p) + c sum_i V3_k,i o(y3_i) - <z3, V3_k> c^2 */
    jl_fold (W.vR, S->nex * DEG, V3, &gr, 0, W.rows);
    for (k = 0; k < LAMBDA; k++)
      {
        unsigned col = 0;
        memset (&acc, 0, sizeof acc); /* nex terms (R_TXM M = 16 audited: up to 690 at n2048-kmax1024,
                                         pqz_txm16_params.h): |.| < 2^10 2^98 = 2^108 */
#define W3MAC(slot)                                                                                          \
  do                                                                                                         \
    {                                                                                                        \
      for (j = 0; j < DEG; j++)                                                                              \
        a[j] = (int64_t)modq (W.vR[LAMBDA * (DEG * col + j) + k]);                                          \
      fwd (&t1, a);                                                                                          \
      acc_mul (&acc, &W.SZ[slot], &t1);                                                                      \
      col++;                                                                                                 \
    }                                                                                                        \
  while (0)
        for (i = 0; i < S->nbin; i++) /* the columns of vR: Ps rows, then each Es_i's rows, then upsilon */
          W3MAC (S->pstart + i);
        for (h = 0; h < S->nblk; h++)
          for (i = 0; i < S->blen[h]; i++)
            W3MAC (S->bstart[h] + i);
        for (i = 0; i < Z; i++)
          W3MAC (m1s + i);
#undef W3MAC
        red (r, &acc);
        fwd (&t1, r);
        acc_mul (&Ga[k], &Bh, &t1);
        uint64_t s = 0;
        for (i = 0; i < JLR / DEG; i++)
          {
            for (j = 0; j < DEG; j++)
              a[j] = (int64_t)V3[k][DEG * i + j];
            fwd (&t1, a);
            acc_mul (&Ga[k], &t1, &cy[i]);
          }
        for (j = 0; j < JLR; j++)
          s = addq (s, mulq (modq (z3c[j]), V3[k][j]));
        acc_scal (&Ga[k], &W.c2, s, 1);
        acc_nt (&Gz[k], &Ga[k]); /* the k-th z3 + z4 terms, |.| < 2^110, Montgomery form */
      }
  }

  /* ---- the Schwartz-Zippel accumulators: half k' = 2 i + h of pair i ---- */
  const unsigned nsz = 2 * (DEG - 1) + 2 + Z;   /* beta3 (63), beta4 (63), upsilon, binary, l2 (Z) */
  uint64_t *gsz = sv_alloc (sizeof (uint64_t) * LAMBDA * nsz);
  uint64_t *gin = sv_alloc (sizeof (uint64_t) * LAMBDA * (M ? M : 1));
  int64_t *H = sv_alloc (sizeof (int64_t) * DEG * LAMBDA);
  if (H == NULL)
    return 0;
  {
    uint64_t gb[LAMBDA];
    unsigned e = 0;
    if (M > 0 && !sz_eval_challenges (gin, &g1, 0, M))
      return 0;
#define ONE(dom)                                                                                             \
  do                                                                                                         \
    {                                                                                                        \
      if (!sz_eval_challenges (gb, &g1, (dom), 1))                                                           \
        return 0;                                                                                            \
      for (k = 0; k < LAMBDA; k++)                                                                           \
        gsz[k * nsz + e] = gb[k];                                                                            \
      e++;                                                                                                   \
    }                                                                                                        \
  while (0)
    for (i = 1; i < DEG; i++) /* beta3: dom M + i */
      ONE (M + i);
    for (i = 1; i < DEG; i++) /* beta4: dom M + d - 1 + i */
      ONE (M + DEG - 1 + i);
    ONE (M + 2 * (DEG - 1) + 1); /* upsilon (A-2, review A: not the last beta4 row's dom) */
    if (S->nbin > 0)
      ONE (M + 2 * (DEG - 1) + 2); /* binary */
    else
      e++;
    for (i = 0; i < Z; i++) /* l2: one call per equation, dom + i as __schwartz_zippel_accumulate_l2 (P6-L2) */
      ONE (M + 2 * (DEG - 1) + 3 + i);
#undef ONE
  }
  for (k = 0; k < LAMBDA; k++)
    {
      const uint64_t *g = gsz + k * nsz;
      int64_t G[DEG];
      memset (&acc, 0, sizeof acc);
      acc_add (&acc, &Gz[k]);
      /* beta3: c inv2 (beta + o(beta)) sum_i g_i X^i ; beta4: c inv2 X^32 (o(beta) - beta) sum_i g_i X^i */
      a[0] = 0;
      for (i = 1; i < DEG; i++)
        a[i] = (int64_t)mulq (S->inv2, g[i - 1]);
      fwd (&t1, a);
      acc_mul (&acc, &W.cBp, &t1); /* |.| < 2^108 */
      r[0] = 0;
      for (i = 1; i < DEG; i++)
        r[i] = (int64_t)mulq (S->inv2, g[DEG - 1 + i - 1]);
      cp_mulx (a, r, DEG / 2);
      fwd (&t1, a);
      acc_mul (&acc, &W.cBm, &t1);
      if (M > 0) /* c (sum_k Gm_k P_k + sum_b Ab_b bits_b) + rho c^2, e.g. R_TX P = pk_t^T r + e2_t, .., u_T^T s_f */
        {
          int64_t Gm[SVPR][DEG], Ab[SVBIN][DEG];
          uint64_t rho;
          acc_t br;
          eval_fold (S, op, Gm, Ab, &rho, gin + k * M, T);
          memset (&br, 0, sizeof br); /* nprod + nbin <= SVPR + SVBIN < 2^7 terms: |.| < 2^105 */
          for (i = 0; i < S->nprod; i++)
            fwd (&t1, Gm[i]), acc_mul (&br, &t1, &PKe[i]);
          for (i = 0; i < S->nbin; i++)
            fwd (&t1, Ab[i]), acc_mul (&br, &t1, &W.Z[S->pstart + i]);
          acc_nt (&t1, &br);
          acc_mul (&acc, &W.c, &t1); /* |.| < 2^114 (c: 64 coefficients <= 8) */
          acc_scal (&acc, &W.c2, rho, 0);
        }
      red (G, &acc);
      /* + g_ups E_ups + g_bin E_bin + sum_i g_l2 E_l2,i (coefficients mod q) */
      for (j = 0; j < DEG; j++)
        {
          uint64_t x = addq ((uint64_t)G[j], mulq (g[2 * (DEG - 1)], (uint64_t)Eu[j]));
          if (S->nbin > 0)
            x = addq (x, mulq (g[2 * (DEG - 1) + 1], (uint64_t)Eb[j]));
          for (i = 0; i < Z; i++)
            x = addq (x, mulq (g[2 * (DEG - 1) + 2 + i], (uint64_t)El[DEG * i + j]));
          G[j] = (int64_t)x;
        }
      memcpy (H + DEG * k, G, sizeof G);
    }
  /* __schwartz_zippel_auto: pair i -> inv2 (G1 + o(G1) + X^32 (G2 + o(G2))) */
  for (i = 0; i < LAMBDA / 2; i++)
    {
      int64_t *G1 = H + DEG * (2 * i), *G2 = H + DEG * (2 * i + 1);
      cp_auto (a, G2);
      for (j = 0; j < DEG; j++)
        r[j] = (int64_t)addq ((uint64_t)G2[j], (uint64_t)a[j]);
      cp_mulx (b, r, DEG / 2);
      cp_auto (a, G1);
      for (j = 0; j < DEG; j++)
        G2[j] = (int64_t)mulq (S->inv2, addq (addq ((uint64_t)G1[j], (uint64_t)a[j]), (uint64_t)b[j]));
    }

  /* ---- lnp_quad_many_verify / lnp_quad_verify: v = sum_k mu_k E_k(z) - f, grouped by the power of c ---- */
  acc_t *Qa = sv_alloc (sizeof (acc_t)), *La = sv_alloc (sizeof (acc_t)), *Ra = sv_alloc (sizeof (acc_t));
  if (Ra == NULL)
    return 0;
  memset (Qa, 0, sizeof *Qa), memset (La, 0, sizeof *La), memset (Ra, 0, sizeof *Ra);
  SV_FST (15, hash2, 0); /* g2 = PRG(hash2): mu */
  for (k = 0; k < ntot; k++)
    {
      uint64_t mu[DEG];
      nt_t mn;
      if (!urandom_q (mu, DEG, &g2, k + 1)) /* polyvec_urandom (mu, q, log2q, hash, 0) */
        return 0;
      for (j = 0; j < DEG; j++)
        a[j] = (int64_t)mu[j];
      fwd (&mn, a);
      if (k < LAMBDA / 2) /* accumulator pair k: E = H_k + c g_k - c^2 h_k */
        {
          fwd (&t1, H + DEG * (2 * k + 1));
          acc_mul (Qa, &mn, &t1);
          acc_mul (La, &mn, &W.Z[ig + k]);
          for (j = 0; j < DEG; j++)
            a[j] = hc[DEG * k + j];
          fwd (&t1, a);
          acc_mulsub (Ra, &mn, &t1);
        }
      else if (k < LAMBDA / 2 + 2) /* beta3^2 - 1, beta4^2 - 1 */
        {
          const int sg = k == LAMBDA / 2 ? 1 : -1;
          int64_t sq[DEG], x[DEG], osq[DEG];
          nt_mul (&t1, &W.Z[ibeta], &W.Z[ibeta]);
          red_nt (sq, &t1);
          nt_mul (&t1, &W.Z[ibeta], &W.SZ[ibeta]);
          red_nt (x, &t1);
          cp_auto (osq, sq);
          for (j = 0; j < DEG; j++)
            {
              uint64_t y = mulq (S->inv4, addq ((uint64_t)sq[j], (uint64_t)osq[j]));
              a[j] = (int64_t)addq (sg > 0 ? y : negq (y), mulq (S->inv2, (uint64_t)x[j]));
            }
          fwd (&t1, a);
          acc_mul (Qa, &mn, &t1);
          acc_sub (Ra, &mn);
        }
      else /* input row i: c (A' x + y)_i - c^2 rhs_i */
        {
          const unsigned row = k - (LAMBDA / 2 + 2), blk = row / NPK, ii = row % NPK;
          const unsigned tr = S->rb[blk].tr, ox = S->rb[blk].ox, oy = S->rb[blk].oy;
          memset (&acc, 0, sizeof acc); /* |.| < 37 2^98 */
          for (j = 0; j < NPK; j++)
            acc_mul (&acc, tr ? &SA[j * NPK + ii] : &SA[ii * NPK + j], &W.Z[ox + j]);
          acc_add (&acc, &W.Z[oy + ii]);
          red (r, &acc);
          fwd (&t1, r);
          acc_mul (La, &mn, &t1);
          fwd (&t1, T->vec[S->rb[blk].rhs][ii]);
          acc_mulsub (Ra, &mn, &t1);
        }
    }
  /* - f = - c t + B'_ext z21 */
  for (j = 0; j < m2r; j++)
    acc_mul (Qa, &S->Bp[NQL * m2r + j], &W.z21[j]);
  acc_sub (La, &W.tB[NQL]);
  red (r, La), fwd (&t1, r), acc_mul (Qa, &W.c, &t1);
  red (r, Ra), fwd (&t1, r), acc_mul (Qa, &W.c2, &t1);
  int64_t v[DEG];
  red (v, Qa); /* |.| < 2^105 */

  /* ---- w = A1 z1 + A2' z21 - c 2^D tA1 (|.| < (mq + m2r + 1) 2^98 <= 560 2^98), w1 = UseHint (hint, w) ---- */
  int64_t *w1 = sv_alloc (sizeof (int64_t) * DEG * km), *wl = sv_alloc (sizeof (int64_t) * DEG * km);
  if (wl == NULL)
    return 0;
  lz_get (tA1, F.tA1, km);
  for (i = 0; i < km; i++)
    {
      memset (&acc, 0, sizeof acc);
      for (j = 0; j < mq; j++)
        acc_mul (&acc, &S->A1[i * mq + j], &W.Z[j]);
      for (j = 0; j < m2r; j++)
        acc_mul (&acc, &S->A2p[i * m2r + j], &W.z21[j]);
      fwd (&t1, tA1 + DEG * i);
      acc_mulsub (&acc, &W.cD, &t1);
      red (r, &acc);
      for (j = 0; j < DEG; j++) /* dcompress_use_ghint (r in [0, q)) */
        {
          const uint64_t r1 = (uint64_t)r[j];
          int64_t r0 = (int64_t)(r1 % S->gamma), y;
          if ((uint64_t)r0 > S->gammaby2)
            r0 -= (int64_t)S->gamma;
          uint64_t hi = (uint64_t)((int64_t)r1 - r0);
          hi = hi == S->qm1 ? 0 : hi / S->gamma;
          y = ((int64_t)hi + hint[DEG * i + j]) % (int64_t)S->m;
          if (y < 0)
            y += (int64_t)S->m;
          w1[DEG * i + j] = y;
          /* lnp_quad_verify norm term: centre (w - gamma w1) */
          wl[DEG * i + j] = centre (subq (r1, mulq (S->gamma % Q, (uint64_t)y)));
        }
    }

  /* ---- final round: c' = H(hash2 || t || v || w1) must give c ---- */
  {
    coder_state_t cs;
    shake128_state_t hs;
    polyvec_t tt, w1v;
    poly_t vv, c2;
    INT_T (mm, 1);
    polyvec_alloc (w1v, Rq, km), poly_alloc (vv, Rq), poly_alloc (c2, Rq);
    for (j = 0; j < DEG; j++)
      int_set_i64 (poly_get_coeff (vv, j), v[j]); /* [0, q), as poly_mod + poly_redp leave it */
    for (i = 0; i < km; i++)
      for (j = 0; j < DEG; j++)
        int_set_i64 (poly_get_coeff (polyvec_get_elem (w1v, i), j), w1[DEG * i + j]);
    polyvec_get_subvec (tt, F.tB, NQL, 1, 1), polyvec_mod (tt, tt), polyvec_redp (tt, tt);
    int_set_i64 (mm, (int64_t)S->m);
    coder_enc_begin (cs, buf);
    coder_enc_urandom3 (cs, tt, Rq->q, PQZ_LOG2Q);
    coder_enc_urandom2 (cs, vv, Rq->q, PQZ_LOG2Q);
    coder_enc_urandom3 (cs, w1v, mm, S->log2m);
    coder_enc_end (cs);
    shake128_init (hs);
    shake128_absorb (hs, hash2, 32);
    shake128_absorb (hs, buf, coder_get_offset (cs) >> 3);
    shake128_squeeze (hs, cseed, 32);
    shake128_clear (hs);
    const int chal = poly_urandom_challenge (c2, 8, 5, 140, cseed); /* the eta-filtered challenge (R0-C3) */
    const int eq = chal && pqz_err == PQZ_OK && poly_eq (F.c, c2);
    poly_free (c2), poly_free (vv), polyvec_free (w1v);
    if (!eq)
      return 0;
  }
  /* ||(z21, w - gamma w1)||^2 <= B^2: the whole z2, as LNP22 Fig. 18 and the honest prover (P6-Z21, lazer#26;
     lnp_quad_verify does the same). Upstream bounded only the w - gamma w1 (z22) part. */
  const uint64_t s21 = l2_sum (z21, DEG * m2r, S->Bsq);
  if (s21 > S->Bsq || !l2_le (wl, DEG * km, S->Bsq - s21))
    return 0;
  return pqz_err == PQZ_OK;
#undef F
}

#ifdef PQZ_TEST_HOOKS
/* ---------------------------------------------------------------- test hook (P6-SV diff harness only): this
   file's PRG against LaZer's (rng.c via intvec_urandom / intvec_brandom) and the FIPS-197 AES-256 vector.
   Returns the number of mismatches. */
int
pqz_sv_test_prg (unsigned iters)
{
  static const uint8_t k[32] = { 0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15,
                                 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31 };
  static const uint8_t pt[16] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                  0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
  static const uint8_t ct[16] = { 0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
                                  0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89 };
  static const struct
  {
    uint64_t mod;
    unsigned bits;
  } md[3] = { { Q, PQZ_LOG2Q }, { 17, 5 }, { 1000, 10 } };
  uint8_t o[16], seed[32];
  prg_t g;
  int bad = 0;
  uint64_t x = 0x9E3779B97F4A7C15ULL;

  aes_tables (); /* the tables are built lazily; idempotent */
  prg_seed (&g, k);
  aes_enc (g.rk, pt, o);
  bad += memcmp (o, ct, 16) != 0;
  for (unsigned it = 0; it < iters; it++)
    {
      for (int i = 0; i < 32; i++)
        x ^= x << 13, x ^= x >> 7, x ^= x << 17, seed[i] = (uint8_t)x;
      const uint32_t dom = (uint32_t)(x >> 40);
      const unsigned n = 1 + (unsigned)(x % 300), w = 16 + (unsigned)(x >> 20) % 200 * 8;
      prg_seed (&g, seed);
      for (int m = 0; m < 3; m++)
        {
          uint64_t v[URND_MAX];
          INTVEC_T (r, URND_MAX, 1);
          INT_T (mod, 1);
          intvec_t rs;
          int_set_i64 (mod, (int64_t)md[m].mod);
          intvec_get_subvec (rs, r, 0, n, 1);
          intvec_urandom (rs, mod, md[m].bits, seed, dom);
          urandom (v, n, md[m].mod, md[m].bits, &g, dom);
          for (unsigned i = 0; i < n; i++)
            bad += (uint64_t)int_get_i64 (intvec_get_elem (rs, i)) != v[i];
        }
      {
        INTVEC_T (r, 2048, 1);
        intvec_t rs;
        uint8_t rows[2048 / 4];
        ctr_t s;
        intvec_get_subvec (rs, r, 0, w, 1);
        intvec_brandom (rs, 1, seed, dom);
        ctr_init (&s, &g, dom);
        ctr_read (&s, rows, w / 4);
        for (unsigned j = 0; j < w; j++)
          bad += int_get_i64 (intvec_get_elem (rs, j))
                 != (int64_t)((rows[j / 8] >> (j % 8)) & 1) - (int64_t)((rows[(w + j) / 8] >> ((w + j) % 8)) & 1);
      }
    }
  return bad;
}
#endif
