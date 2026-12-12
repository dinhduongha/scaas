/* SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0 */
/* Aggregate-signature spike (research only): run LaBRADOR's AVX-512 code on an AVX2 host.
 * Force-included (-include) into every LaBRADOR source by build.sh. SIMDe v0.8.2 supplies most AVX-512
 * intrinsics on top of native AVX2; the ones it lacks are below, each built from native AVX2 / AES-NI.
 * With GCC's immintrin.h first, SIMDe takes GCC's generic 512-bit vector types, lowered to AVX2 by the compiler.
 * A wrong emulation is caught: LaBRADOR's own verifier and LaZer's statement check must accept. */
#ifndef AGG_AVX512SHIM_H
#define AGG_AVX512SHIM_H

#include <stdint.h>
#include <string.h>

#include <immintrin.h> /* empty stand-in from portable-inc/ in the portable build */
#include <x86intrin.h>

#define SIMDE_ENABLE_NATIVE_ALIASES
#include <simde/x86/aes.h> /* portable AES when built with -DSIMDE_NO_NATIVE */
#include <simde/x86/avx512.h>

typedef union {
    simde__m512i v;
    __m256i h[2];
    __m128i q[4];
    int64_t i64[8];
} shim512i;

typedef union {
    simde__m512 v;
    __m256 h[2];
} shim512;

static inline shim512i shim_u(simde__m512i a) {
    shim512i r;
    memcpy(&r, &a, 64);
    return r;
}
static inline simde__m512i shim_v(shim512i r) {
    simde__m512i a;
    memcpy(&a, &r, 64);
    return a;
}

static inline simde__m512i shim_mm512_srai_epi64(simde__m512i a, unsigned imm) {
    shim512i x = shim_u(a);
    if (imm > 63)
        imm = 63;
    for (int i = 0; i < 8; i++)
        x.i64[i] >>= imm;
    return shim_v(x);
}
#undef _mm512_srai_epi64
#define _mm512_srai_epi64(a, imm) shim_mm512_srai_epi64((a), (imm))

static inline simde__m512i shim_mm512_mulhi_epu16(simde__m512i a, simde__m512i b) {
    shim512i x = shim_u(a), y = shim_u(b);
    for (int i = 0; i < 2; i++)
        x.h[i] = _mm256_mulhi_epu16(x.h[i], y.h[i]);
    return shim_v(x);
}
#undef _mm512_mulhi_epu16
#define _mm512_mulhi_epu16(a, b) shim_mm512_mulhi_epu16((a), (b))

/* VPALIGNR works per 128-bit lane at every width, so two 256-bit halves give the 512-bit result. */
#undef _mm512_alignr_epi8
#define _mm512_alignr_epi8(a, b, imm)                                                                                  \
    __extension__({                                                                                                    \
        shim512i _x = shim_u(a), _y = shim_u(b);                                                                       \
        _x.h[0] = _mm256_alignr_epi8(_x.h[0], _y.h[0], (imm));                                                         \
        _x.h[1] = _mm256_alignr_epi8(_x.h[1], _y.h[1], (imm));                                                         \
        shim_v(_x);                                                                                                    \
    })

static inline simde__m512i shim_mm512_broadcast_i64x2(__m128i a) {
    shim512i x;
    for (int i = 0; i < 4; i++)
        x.q[i] = a;
    return shim_v(x);
}
#undef _mm512_broadcast_i64x2
#define _mm512_broadcast_i64x2(a) shim_mm512_broadcast_i64x2((a))

static inline simde__m512i shim_mm512_cvtepi32_epi64(__m256i a) {
    shim512i x;
    x.h[0] = _mm256_cvtepi32_epi64(_mm256_castsi256_si128(a));
    x.h[1] = _mm256_cvtepi32_epi64(_mm256_extracti128_si256(a, 1));
    return shim_v(x);
}
#undef _mm512_cvtepi32_epi64
#define _mm512_cvtepi32_epi64(a) shim_mm512_cvtepi32_epi64((a))

static inline simde__m512i shim_mm512_cvtepu32_epi64(__m256i a) {
    shim512i x;
    x.h[0] = _mm256_cvtepu32_epi64(_mm256_castsi256_si128(a));
    x.h[1] = _mm256_cvtepu32_epi64(_mm256_extracti128_si256(a, 1));
    return shim_v(x);
}
#undef _mm512_cvtepu32_epi64
#define _mm512_cvtepu32_epi64(a) shim_mm512_cvtepu32_epi64((a))

static inline simde__m512i shim_mm512_cvtepu8_epi32(__m128i a) {
    shim512i x;
    x.h[0] = _mm256_cvtepu8_epi32(a);
    x.h[1] = _mm256_cvtepu8_epi32(_mm_srli_si128(a, 8));
    return shim_v(x);
}
#undef _mm512_cvtepu8_epi32
#define _mm512_cvtepu8_epi32(a) shim_mm512_cvtepu8_epi32((a))

static inline simde__m512i shim_mm512_cvtepu8_epi64(__m128i a) {
    shim512i x;
    x.h[0] = _mm256_cvtepu8_epi64(a);
    x.h[1] = _mm256_cvtepu8_epi64(_mm_srli_si128(a, 4));
    return shim_v(x);
}
#undef _mm512_cvtepu8_epi64
#define _mm512_cvtepu8_epi64(a) shim_mm512_cvtepu8_epi64((a))

#undef _mm512_mask_sub_epi16
#define _mm512_mask_sub_epi16(src, k, a, b) simde_mm512_mask_mov_epi16((src), (k), simde_mm512_sub_epi16((a), (b)))
#undef _mm512_maskz_sub_epi16
#define _mm512_maskz_sub_epi16(k, a, b) simde_mm512_maskz_mov_epi16((k), simde_mm512_sub_epi16((a), (b)))

static inline simde__m512 shim_mm512_moveldup_ps(simde__m512 a) {
    shim512 x;
    memcpy(&x, &a, 64);
    for (int i = 0; i < 2; i++)
        x.h[i] = _mm256_moveldup_ps(x.h[i]);
    memcpy(&a, &x, 64);
    return a;
}
#undef _mm512_moveldup_ps
#define _mm512_moveldup_ps(a) shim_mm512_moveldup_ps((a))

#undef _mm256_extracti64x2_epi64
#define _mm256_extracti64x2_epi64(a, imm) _mm256_extracti128_si256((a), (imm))

static inline simde__m512i shim_mm512_aesenc_epi128(simde__m512i a, simde__m512i k) {
    shim512i x = shim_u(a), y = shim_u(k);
    for (int i = 0; i < 4; i++)
        x.q[i] = _mm_aesenc_si128(x.q[i], y.q[i]);
    return shim_v(x);
}
#undef _mm512_aesenc_epi128
#define _mm512_aesenc_epi128(a, k) shim_mm512_aesenc_epi128((a), (k))

static inline simde__m512i shim_mm512_aesenclast_epi128(simde__m512i a, simde__m512i k) {
    shim512i x = shim_u(a), y = shim_u(k);
    for (int i = 0; i < 4; i++)
        x.q[i] = _mm_aesenclast_si128(x.q[i], y.q[i]);
    return shim_v(x);
}
#undef _mm512_aesenclast_epi128
#define _mm512_aesenclast_epi128(a, k) shim_mm512_aesenclast_epi128((a), (k))

/* SIMDe v0.8.2's portable simde_mm512_mask_storeu_epi16 stores all 64 bytes with zeros in the masked-out lanes
 * (storeu of mask_mov(zero, k, a)); AVX-512 leaves those bytes untouched. LaBRADOR's poly_rotate writes a masked
 * store whose base lies before the destination (the lanes below it masked out), so SIMDe's version zeroed the tail
 * of the preceding polynomial. Lane-exact store: */
static inline void shim_mm512_mask_storeu_epi16(void *mem, uint32_t k, simde__m512i a) {
    uint16_t v[32];
    memcpy(v, &a, 64);
    for (int i = 0; i < 32; i++)
        if ((k >> i) & 1)
            memcpy((char *)mem + 2 * i, &v[i], 2);
}
#undef _mm512_mask_storeu_epi16
#define _mm512_mask_storeu_epi16(m, k, a) shim_mm512_mask_storeu_epi16((m), (k), (a))

/* AESKEYGENASSIST in plain C (SIMDe v0.8.2 has none): words X1 = a[63:32], X3 = a[127:96];
 * result = SubWord(X1), RotWord(SubWord(X1)) ^ rcon, SubWord(X3), RotWord(SubWord(X3)) ^ rcon.
 * Used only by the portable build (LaBRADOR's aesctr.c key schedule); test_shim.c checks it against AES-NI. */
static inline uint32_t shim_subword(uint32_t w) {
    return (uint32_t)simde_x_aes_s_box[w & 0xff] | (uint32_t)simde_x_aes_s_box[(w >> 8) & 0xff] << 8 |
           (uint32_t)simde_x_aes_s_box[(w >> 16) & 0xff] << 16 | (uint32_t)simde_x_aes_s_box[w >> 24] << 24;
}
static inline simde__m128i shim_aeskeygenassist(simde__m128i a, int rcon) {
    uint32_t w[4], r[4];
    memcpy(w, &a, 16);
    r[0] = shim_subword(w[1]);
    r[1] = ((r[0] >> 8) | (r[0] << 24)) ^ (uint32_t)rcon;
    r[2] = shim_subword(w[3]);
    r[3] = ((r[2] >> 8) | (r[2] << 24)) ^ (uint32_t)rcon;
    memcpy(&a, r, 16);
    return a;
}
#if !defined(SIMDE_X86_AES_NATIVE) /* portable x86-64, AArch64, wasm32 */
#undef _mm_aeskeygenassist_si128
#define _mm_aeskeygenassist_si128(a, imm) shim_aeskeygenassist((a), (imm))
#endif
#if !defined(__POPCNT__)
#define _popcnt32(x) __builtin_popcount((unsigned)(x)) /* from x86intrin.h in the native build */
#define _popcnt64(x) __builtin_popcountll((unsigned long long)(x))
#endif

/* clang on a non-x86 target (SIMDe's NEON / SIMD128 back-ends) insists on a constant shift immediate; LaBRADOR's polz.c
 * shifts by a variable. The count-register form has the same semantics (a count above 15 gives zero). */
#if defined(__clang__) && !defined(__x86_64__)
#undef _mm512_srli_epi16
#define _mm512_srli_epi16(a, imm) simde_mm512_srl_epi16((a), simde_mm_set_epi64x(0, (int64_t)(imm)))
#endif

/* mask-register conversions: plain integers here */
#undef _cvtu64_mask64
#define _cvtu64_mask64(a) ((simde__mmask64)(a))
#undef _cvtu32_mask32
#define _cvtu32_mask32(a) ((simde__mmask32)(a))
#undef _cvtmask32_u32
#define _cvtmask32_u32(a) ((uint32_t)(a))
#undef _knot_mask32
#define _knot_mask32(a) ((simde__mmask32) ~(uint32_t)(a))

#endif
