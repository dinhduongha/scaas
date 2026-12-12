/* SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0 */
/* Check of avx512shim.h: each intrinsic the shim adds against a scalar model of Intel's documented semantics, on
 * random inputs. Build and run (build.sh does): cc -O2 -march=native -I deps/simde test_shim.c && ./a.out */
#include "avx512shim.h"
#include <stdio.h>
#include <stdlib.h>

static uint64_t s = 0x9e3779b97f4a7c15ull;
static uint64_t rnd(void) {
    s ^= s << 13;
    s ^= s >> 7;
    s ^= s << 17;
    return s;
}
static void fill(void *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        ((uint8_t *)p)[i] = (uint8_t)rnd();
}
static int fails = 0;
#define CHECK(name, a, b, n)                                                                                           \
    do {                                                                                                               \
        if (memcmp((a), (b), (n))) {                                                                                   \
            printf("FAIL %s\n", name);                                                                                 \
            fails++;                                                                                                   \
        }                                                                                                              \
    } while (0)

int main(void) {
    for (int it = 0; it < 2000; it++) {
        union {
            __m512i v;
            int64_t q[8];
            uint64_t uq[8];
            int32_t d[16];
            uint32_t ud[16];
            int16_t w[32];
            uint16_t uw[32];
            uint8_t b[64];
            float f[16];
            __m128i x[4];
        } a, b, r, e;
        union {
            __m256i v;
            int32_t d[8];
            uint32_t ud[8];
            uint64_t uq[4];
            __m128i x[2];
        } h;
        union {
            __m128i v;
            uint8_t b[16];
        } m;
        fill(&a, 64);
        fill(&b, 64);
        fill(&h, 32);
        fill(&m, 16);
        unsigned imm = rnd() % 70;

        r.v = _mm512_srai_epi64(a.v, imm);
        for (int i = 0; i < 8; i++)
            e.q[i] = a.q[i] >> (imm > 63 ? 63 : imm);
        CHECK("srai_epi64", &r, &e, 64);

        r.v = _mm512_mulhi_epu16(a.v, b.v);
        for (int i = 0; i < 32; i++)
            e.uw[i] = (uint16_t)(((uint32_t)a.uw[i] * b.uw[i]) >> 16);
        CHECK("mulhi_epu16", &r, &e, 64);

        r.v = _mm512_alignr_epi8(a.v, b.v, 5);
        for (int l = 0; l < 4; l++) {
            uint8_t t[32];
            memcpy(t, &b.b[16 * l], 16);
            memcpy(t + 16, &a.b[16 * l], 16);
            memcpy(&e.b[16 * l], t + 5, 16);
        }
        CHECK("alignr_epi8", &r, &e, 64);

        r.v = _mm512_broadcast_i64x2(a.x[1]);
        for (int l = 0; l < 4; l++)
            e.x[l] = a.x[1];
        CHECK("broadcast_i64x2", &r, &e, 64);

        r.v = _mm512_cvtepi32_epi64(h.v);
        for (int i = 0; i < 8; i++)
            e.q[i] = h.d[i];
        CHECK("cvtepi32_epi64", &r, &e, 64);

        r.v = _mm512_cvtepu32_epi64(h.v);
        for (int i = 0; i < 8; i++)
            e.uq[i] = h.ud[i];
        CHECK("cvtepu32_epi64", &r, &e, 64);

        r.v = _mm512_cvtepu8_epi32(m.v);
        for (int i = 0; i < 16; i++)
            e.ud[i] = m.b[i];
        CHECK("cvtepu8_epi32", &r, &e, 64);

        r.v = _mm512_cvtepu8_epi64(m.v);
        for (int i = 0; i < 8; i++)
            e.uq[i] = m.b[i];
        CHECK("cvtepu8_epi64", &r, &e, 64);

        uint32_t k = (uint32_t)rnd();
        r.v = _mm512_mask_sub_epi16(a.v, k, a.v, b.v);
        for (int i = 0; i < 32; i++)
            e.w[i] = (k >> i & 1) ? (int16_t)(a.w[i] - b.w[i]) : a.w[i];
        CHECK("mask_sub_epi16", &r, &e, 64);
        r.v = _mm512_maskz_sub_epi16(k, a.v, b.v);
        for (int i = 0; i < 32; i++)
            e.w[i] = (k >> i & 1) ? (int16_t)(a.w[i] - b.w[i]) : 0;
        CHECK("maskz_sub_epi16", &r, &e, 64);

        r.v = _mm512_castps_si512(_mm512_moveldup_ps(_mm512_castsi512_ps(a.v)));
        for (int i = 0; i < 16; i++)
            e.d[i] = a.d[i & ~1];
        CHECK("moveldup_ps", &r, &e, 64);

        union {
            __m128i v;
            int64_t q[2];
        } x;
        x.v = _mm256_extracti64x2_epi64(h.v, 1);
        CHECK("extracti64x2", &x, &h.x[1], 16);

        r.v = _mm512_aesenc_epi128(a.v, b.v);
        for (int l = 0; l < 4; l++)
            e.x[l] = _mm_aesenc_si128(a.x[l], b.x[l]);
        CHECK("aesenc_epi128", &r, &e, 64);
        r.v = _mm512_aesenclast_epi128(a.v, b.v);
        for (int l = 0; l < 4; l++)
            e.x[l] = _mm_aesenclast_si128(a.x[l], b.x[l]);
        CHECK("aesenclast_epi128", &r, &e, 64);

        { /* AESKEYGENASSIST, plain C against AES-NI, every rcon of the AES-128 schedule */
            static const int rc[10] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};
            __m128i x = a.x[0], want;
            simde__m128i got;
            for (int j = 0; j < 10; j++) {
                switch (j) {
                case 0:
                    want = _mm_aeskeygenassist_si128(x, 0x01);
                    break;
                case 1:
                    want = _mm_aeskeygenassist_si128(x, 0x02);
                    break;
                case 2:
                    want = _mm_aeskeygenassist_si128(x, 0x04);
                    break;
                case 3:
                    want = _mm_aeskeygenassist_si128(x, 0x08);
                    break;
                case 4:
                    want = _mm_aeskeygenassist_si128(x, 0x10);
                    break;
                case 5:
                    want = _mm_aeskeygenassist_si128(x, 0x20);
                    break;
                case 6:
                    want = _mm_aeskeygenassist_si128(x, 0x40);
                    break;
                case 7:
                    want = _mm_aeskeygenassist_si128(x, 0x80);
                    break;
                case 8:
                    want = _mm_aeskeygenassist_si128(x, 0x1b);
                    break;
                default:
                    want = _mm_aeskeygenassist_si128(x, 0x36);
                    break;
                }
                got = shim_aeskeygenassist(x, rc[j]);
                CHECK("aeskeygenassist", &got, &want, 16);
            }
        }

        { /* masked store: masked-out lanes keep their bytes */
            uint16_t buf[34], ref[34];
            fill(buf, sizeof buf);
            memcpy(ref, buf, sizeof buf);
            _mm512_mask_storeu_epi16(&buf[1], k, a.v);
            for (int i = 0; i < 32; i++)
                if ((k >> i) & 1)
                    ref[1 + i] = a.uw[i];
            CHECK("mask_storeu_epi16", buf, ref, sizeof buf);
        }

        uint64_t k64 = rnd();
        if (_cvtu64_mask64(k64) != k64 || _cvtmask32_u32(_cvtu32_mask32((uint32_t)k64)) != (uint32_t)k64 ||
            _knot_mask32((uint32_t)k64) != (uint32_t)~(uint32_t)k64) {
            printf("FAIL mask conversions\n");
            fails++;
        }
    }
    printf("%s: %d failures\n", fails ? "FAIL" : "ok", fails);
    return fails != 0;
}
