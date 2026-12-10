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

#include <immintrin.h>
#include <x86intrin.h>

#define SIMDE_ENABLE_NATIVE_ALIASES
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
