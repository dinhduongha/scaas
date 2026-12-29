// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Statement replay (research only, UNAUDITED): reads a log written by record.py and makes the same LaBRADOR calls
// (LaZer's py_* entry points of labrados_python.c, compiled in here from vendor/labrador-c1ae0e6), then times the
// prover and the verifier with no Python in the process, natively or in wasm32.
//   replay <log> [reps]
// A log recorded at another LaBRADOR modulus replays only with REPLAY_LIFT=1 (arm B): every constraint coefficient is
// centred mod the log's modulus and handed over as a signed integer. That is sound only for statements whose equations
// hold over Z (gadget_ct.py, gadget_p2.py), never for the paper's path, whose hash is mod the recording modulus.
// REPLAY_ZK=0|1 overrides the log's zero-knowledge choice.
// Prints one JSON line: proof size (LaBRADOR's own pibits estimate; the code has no wire encoding), prove / verify ms
// per rep (wall), verify of a cold commitment key (freed, so the verifier expands it again), and a negative control:
// the honest proof against the statement with one right-hand-side coefficient of its first constraint changed must
// be rejected.
#include "comkey.h"
#include "labrados_python.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static FILE *f;
static int64_t qsrc; // the log's modulus when it differs from LOGQ (REPLAY_LIFT=1), else 0
static void centre(int64_t *p, size_t n) {
    if (!qsrc)
        return;
    for (size_t i = 0; i < n; i++) {
        int64_t x = p[i] % qsrc;
        if (x < 0)
            x += qsrc;
        p[i] = x > qsrc / 2 ? x - qsrc : x;
    }
}
static uint64_t u(void) {
    uint64_t x;
    if (fread(&x, 8, 1, f) != 1) {
        fprintf(stderr, "replay: short log\n");
        exit(2);
    }
    return x;
}
static void us(size_t *o, size_t n) {
    for (size_t i = 0; i < n; i++)
        o[i] = u();
}
static int64_t *ar(size_t n) {
    int64_t *p = malloc(n * 8 + 8);
    if (!p || fread(p, 8, n, f) != n) {
        fprintf(stderr, "replay: short log (array)\n");
        exit(2);
    }
    return p;
}
static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}

// build witness (if wt) and statement from the log; bump: add 1 to b[0] of the first constraint
static int build(const char *path, statement st, witness wt, int *zk, int bump) {
    int c, first = 1;
    f = fopen(path, "rb");
    if (!f) {
        perror(path);
        exit(2);
    }
    while ((c = fgetc(f)) != EOF && c != 'E') {
        if (c == 'L') {
            uint64_t lq = u();
            const char *lift = getenv("REPLAY_LIFT");
            if (lq != LOGQ && !(lift && !strcmp(lift, "1") && (lq == 32 || lq == 36 || lq == 38))) {
                fprintf(stderr, "replay: log is for another LOGQ\n");
                exit(2);
            }
            qsrc = lq == LOGQ ? 0 : (int64_t)((1ULL << lq) - (lq == 32 ? 99 : lq == 36 ? 243 : 107));
        } else if (c == 'I') {
            size_t r = u(), n[r];
            us(n, r);
            if (wt)
                py_init_witness(wt, r, n);
        } else if (c == 'W') {
            size_t idx = u(), n = u(), deg = u();
            int64_t *s = ar(n * deg * N);
            if (wt && py_set_witness_vector(wt, idx, n, deg, s))
                exit(3);
            free(s);
        } else if (c == 'S') {
            size_t r = u(), n[r], q[3];
            uint64_t ns[r], rq[r];
            normtype ty[r];
            us(n, r);
            for (size_t i = 0; i < r; i++)
                ns[i] = u();
            for (size_t i = 0; i < r; i++)
                rq[i] = u();
            for (size_t i = 0; i < r; i++)
                ty[i] = (normtype)u();
            us(q, 3);
            py_init_statement(st, r, n, ns, rq, ty, q[0], q[1], q[2]);
        } else if (c == 'C') {
            size_t nvec = u(), deg = u(), full = u(), idx[nvec], n[nvec], tot = 0;
            us(idx, nvec);
            us(n, nvec);
            for (size_t i = 0; i < nvec; i++)
                tot += n[i];
            int64_t *phi = ar(tot * deg * N), *b = ar(deg * N);
            centre(phi, tot * deg * N), centre(b, deg * N);
            if (bump && first)
                b[0] += 1;
            first = 0;
            if (py_append_constraint(st, nvec, idx, n, deg, phi, b, (int)full))
                exit(3);
            free(phi), free(b);
        } else if (c == 'Q') {
            size_t nlin = u(), nprod = u(), deg = u(), il[nlin], i1[nprod], i2[nprod], lp[nlin], tot = 0;
            us(il, nlin);
            us(i1, nprod);
            us(i2, nprod);
            us(lp, nlin);
            for (size_t i = 0; i < nlin; i++)
                tot += lp[i];
            int64_t *a = ar(nprod), *phi = ar(tot * deg * N), *b = ar(deg * N);
            centre(a, nprod), centre(phi, tot * deg * N), centre(b, deg * N);
            if (bump && first)
                b[0] += 1;
            first = 0;
            if (py_append_quadratic(st, nlin, nprod, il, i1, i2, lp, deg, a, phi, b))
                exit(3);
            free(a), free(phi), free(b);
        } else if (c == 'D') {
            size_t idx = u(), deg = u();
            if (py_append_deg0_constraint(st, idx, deg))
                exit(3);
        } else if (c == 'P') {
            *zk = (int)u();
            const char *ov = getenv("REPLAY_ZK"); // REPLAY_ZK=0|1 overrides the recorded choice (arm B)
            if (ov && (ov[0] == '0' || ov[0] == '1') && !ov[1])
                *zk = ov[0] - '0';
        } else {
            fprintf(stderr, "replay: bad tag %d\n", c);
            exit(2);
        }
    }
    fclose(f);
    return 0;
}

static int cmp(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

int main(int argc, char **argv) {
    int zk = 0, reps = argc > 2 ? atoi(argv[2]) : 3, ok = 1;
    statement st, bad;
    witness wt;
    dch_pack_params pp;
    dch_pack_proof pi;
    size_t pibits = 0;
    double tp[64], tv[64], t0, cold;
    if (argc < 2 || reps < 1 || reps > 64) {
        fprintf(stderr, "usage: replay <log> [reps<=64]\n");
        return 2;
    }
    t0 = now_ms();
    build(argv[1], st, wt, &zk, 0);
    fprintf(stderr, "replay: statement built in %.0f ms (r=%zu)\n", now_ms() - t0, st->r);
    if (!py_simple_verify(st, wt)) {
        fprintf(stderr, "replay: witness does not satisfy the statement\n");
        return 4;
    }
    if (dch_pack_params_gen(pp, &pibits, st, zk)) {
        fprintf(stderr, "replay: no parameters\n");
        return 4;
    }
    for (int i = 0; i < reps; i++) {
        if (i)
            dch_pack_proof_free(pi);
        t0 = now_ms();
        dch_pack_prove(pi, st, wt, pp);
        tp[i] = now_ms() - t0;
        t0 = now_ms();
        ok &= dch_pack_verify(st, pp, pi) == 1;
        tv[i] = now_ms() - t0;
        fprintf(stderr, "replay: rep %d prove %.0f ms verify %.1f ms ok %d\n", i, tp[i], tv[i], ok);
    }
    comkey_free();
    comkey_init(1);
    t0 = now_ms();
    ok &= dch_pack_verify(st, pp, pi) == 1;
    cold = now_ms() - t0;
    build(argv[1], bad, NULL, &zk, 1);
    int rejected = dch_pack_verify(bad, pp, pi) != 1;
    qsort(tp, reps, sizeof(double), cmp);
    qsort(tv, reps, sizeof(double), cmp);
    printf("{\"log\":\"%s\",\"logq\":%d,\"zk\":%d,\"r\":%zu,\"proof_bytes_est\":%zu,\"reps\":%d,"
           "\"prove_ms_median\":%.1f,\"prove_ms_min\":%.1f,\"prove_ms_max\":%.1f,"
           "\"verify_ms_median\":%.2f,\"verify_ms_min\":%.2f,\"verify_ms_max\":%.2f,\"verify_cold_key_ms\":%.2f,"
           "\"honest_ok\":%d,\"tampered_rejected\":%d}\n",
           strrchr(argv[1], '/') ? strrchr(argv[1], '/') + 1 : argv[1], LOGQ, zk, st->r, (pibits + 7) / 8, reps,
           tp[reps / 2], tp[0], tp[reps - 1], tv[reps / 2], tv[0], tv[reps - 1], cold, ok, rejected);
    return ok && rejected ? 0 : 1;
}
