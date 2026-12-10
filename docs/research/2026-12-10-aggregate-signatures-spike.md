> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Aggregate signatures after LaZer: a measured spike and the on-chain cost (2026-12-10)

The owner's request (2026-12-10): run a spike on aggregate signatures after LaZer, work out the on-chain cost, and
consider whether SCaaS may have to support a PQZ aggregate-signature operation. This note answers that request with
measurements. Status: **research**. Nothing is decided or planned, and the owner's questions are in §7.

- Code and raw results: [pqz-core/research/agg-sig-spike/](../../pqz-core/research/agg-sig-spike/README.md).
- Status of that code: **UNAUDITED**, research only.
- Background: [2026-12-09-lazer-applications.md](2026-12-09-lazer-applications.md) §3 (why Falcon aggregates natively
  and ML-DSA does not).

## 0. Answer in brief

- **A real Falcon aggregate can be built, and the spike built one.** It covers N distinct keys, N messages and N salts.
  `HashToPoint` runs outside the proof, and the statement is Falcon's own acceptance test: exact norm, no relaxation.
  The verifier rebuilt the statement itself and accepted, and a one-bit change to one message was rejected. LaZer's
  demo does not prove this (§1).
- **The proof is small but slow to verify.** LaBRADOR's proof is about 104–111 KiB here and 74 KB in the published
  run, almost independent of N. Its verifier, though, takes **seconds**: 2.65 s natively for 10,000 Falcon-512
  signatures (published), and 2.3 s here already at N = 1.
- **Under the PQZ precompile pricing rule** (gas = 1000·⌈6000·t / t_ecMul / 1000⌉, t_ecMul = 0.016 ms, so
  375,000 gas per ms), that verify costs about **994 M gas**:
  - 59 times EIP-7825's 2^24 per transaction, and far above any block;
  - 100,134 gas per signature, against 28,336 for a Falcon-512 precompile verify plus its signature's calldata.
- **No break-even exists under that rule.** The aggregate pays only if its verify drops below about 44 ms at the
  transaction cap (§4), about 60 times faster than the best published LaBRADOR verifier.
- **On calldata alone, aggregation does pay** from N ≈ 120–175 Falcon-512 signatures. But only 592 single Falcon-512
  verifies fit in one transaction anyway.
- **An EVM Solidity verifier is out**, by about 1.3·10^11 gas (§5).
- **ML-DSA has no aggregate to price** (§5).

## 1. What LaZer's demo proves, and what a real Falcon aggregate needs (question 1)

**The demo.** `vendor/lazer-3330e48/python/agg_sig/agg_sig.py` (its docstring: "the norm of each half of the
signature is proven separately") uses one key (`SAME_KEY = 1`) and one target `t`. The target is drawn from a fixed
seed (`TARGPP = SHAKE128(0x00)`) and is the same for every signature. The demo samples N Falcon preimages of that one
`t` (`falcon_preimage_sample`) and proves, for each,

```
h·s2 + s1 + q·v = t   over Z_q' (q' = 2^38 − 107),   ‖s1‖² < β²/2,  ‖s2‖² < β²/2,  ‖v‖² ≤ 2^44 (approximate)
```

There is no message, no salt and no `HashToPoint`. It proves N short preimages of one fixed point under one key, so
it is not an aggregate of signatures on messages. The sibling `agg_sig_dec_all.py` decomposes `s` in base 16. Its
proven bound is `16·√265,896 + √24,029 ≈ 8,405 ≈ 1.44·β` (β = √34,034,726 ≈ 5,834), a relaxed relation. (The
background note's description, `stat_left = [pk, 1, q]`, is `agg_sig.py`'s statement, as above.)

**What a real aggregate needs.** Falcon accepts `(salt, s2)` on `msg` under `h` iff
`s1 = c − s2·h mod q` with `c = HashToPoint(salt ‖ msg)` and `‖(s1, s2)‖² ≤ ⌊β²⌋` (34,034,726 / 70,265,242). The
spike's `real` mode builds exactly this:
- **Signers.** N distinct key pairs (`falcon_keygen` / `falcon1024_keygen`), random 32-byte messages, random
  40-byte salts.
- **Hashing.** `c_i = HashToPoint(salt_i ‖ msg_i)` in the round-3 form (SHAKE256, 16-bit words, `t < 61,445`), the
  same as FP-2 and `FnDsa.sol`.
- **Signing.** Falcon's own `sign_dyn` on `c_i`. LaZer's `falcon_preimage_sample` calls it, and its output is a
  genuine Falcon signature for that point.
- **Independent check.** Each signature is checked against the verification equation in numpy, independently of
  LaZer. All passed.
- **Statement per signature.** The witness `(s2_i, s1_i)` is one vector with the **exact** bound `⌊β²⌋`, plus a lift
  `v_i` with an approximate bound. The relation `[h_i, 1]·(s2_i, s1_i) + q·v_i = c_i` holds over Z_q'. The no-wrap
  condition `(q/2)·√n·β + β + q·2^22 + q/2 < q'` is asserted: 5.2·10^10 against 2.7·10^11 for n = 512.
- **Verifier.** It recomputes each `c_i` from `(salt_i, msg_i)` and builds its own statement from `(h_i, c_i)`. It
  derives the LaBRADOR parameters itself; LaZer's `pack_verify` takes the prover's parameter struct, and a deployment
  must not. Then it checks the proof. Result: accepted, and a one-bit change to one message was rejected.
- **What the verifier needs per signature.** Public key `h_i`, salt (40 B), message or its digest, and one
  `HashToPoint`.

**Is it sound as an aggregate of real Falcon signatures?** The relation is Falcon's acceptance set over the decoded
values, so a knowledge-sound proof of it yields N valid Falcon signatures `(salt_i, s2_i)`. One exception: the
`comp_decode` format checks (the 625-byte compressed `s2`) are not part of the relation. Such a signature might fail
to encode yet still be short [inference; not a forgery of the norm or the equation].
- The knowledge soundness of non-interactive LaBRADOR for this use is the subject of ePrint 2024/311 [unverified:
  its PDF refused automated fetch, HTTP 403, as on 2026-12-09].
- The demo's statement is also sound for Falcon, since each half ≤ β²/2 implies the sum ≤ β². But it is incomplete:
  1 of 512 real signatures in the spike had a half above β²/2 and could not be aggregated by it.

**The aggregate does not remove the per-signature data.** Each signature still brings its public key (or a registry
reference the verifier resolves), its message (on chain, the op the digest is computed from), its 40-byte salt and
one `HashToPoint`. Only the `s2` part (about 626 of the 666 bytes) is aggregated away. The second ethresear.ch post
states the same assumption: "we assume that the salts are not aggregated".

## 2. Measurements (question 2)

**Build.** Upstream LaZer `3330e48` (`vendor/`) with its LaBRADOR submodule `18b6814` (fetched by commit), built
natively through `scripts/capped` (3 GB, slot 3).
- **No AVX-512.** The host CPU (AMD Ryzen 5 7235HS) lacks it, and LaBRADOR's README says the code "can only be
  compiled for and run on CPUs that support the AVX-512 instruction set". So every 512-bit operation runs as AVX2
  through SIMDe v0.8.2, plus a 14-intrinsic shim checked against a scalar model, with a mutant control.
- **What the timings are.** The owner's targets (2026-12-10, §7) include ordinary PCs: x86-64 with AVX2 and no
  AVX-512, which consumer CPUs often lack, as this host does. These AVX2 figures are therefore measurements on a
  target platform, not only an upper bound on native AVX-512. They are not those of an optimised AVX2 implementation
  either: they come from LaBRADOR's AVX-512 code run through SIMDe. The native AVX-512 reference is the published
  figure.
- **Proof size** is LaBRADOR's own estimate (`pibits`). The code has no wire encoding.

**Timed runs** (`results/timed.json`; 2026-12-10, 10:53:01–10:57:25, one process at a time on capped slot 3, single
thread; the coordinator paused the other agents). The 1-minute load average was 0.82 at the start and stayed at
0.8–1.2 through Falcon-512 N = 256. From about 10:56 other processes joined (a `docs_check`, `agy`, `opencode`): the
load was 1.5–2.9 for the Falcon-1024 rows and 4.0–4.2 for the demo rows, and 6.08 at the end. The bench is single-threaded
on 8 hardware threads, so this load inflates its times only a little: the N = 64 demo row (load 4.2) matches the N = 64
real row (load 1.0) within 3 %. In "real" mode, verify time includes the verifier's own statement build (Python),
HashToPoint, parameter generation and LaBRADOR.

| statement | Falcon | N | prove s | verify s | proof KiB | max RSS MiB | verify ok | load before |
|---|---|---|---|---|---|---|---|---|
| real | 512 | 1 | 2.51 | 2.30 | 104.02 | 98 | yes | 0.82 |
| real | 512 | 8 | 2.60 | 2.39 | 104.02 | 102 | yes | 0.92 |
| real | 512 | 64 | 6.63 | 5.01 | 110.84 | 167 | yes | 1.0 |
| real | 512 | 256 | 11.35 | 7.27 | 110.9 | 450 | yes | 1.15 |
| real | 512 | 512 | 22.04 | 10.76 | 106.54 | 1,169 | **no** | 1.09 |
| real | 1024 | 1 | 2.51 | 2.30 | 104.02 | 100 | yes | 1.54 |
| real | 1024 | 8 | 2.76 | 2.57 | 104.05 | 108 | yes | 1.66 |
| real | 1024 | 64 | 9.22 | 6.36 | 109.12 | 333 | yes | 2.84 |
| real | 1024 | 256 | 35.34 | 14.92 | 110.21 | 2,312 | yes | 2.85 |
| demo | 512 | 64 | 6.63 | 5.17 | 110.84 | 158 | yes | 4.23 |
| demo | 512 | 512 | 21.09 | 9.53 | 109.12 | 906 | yes | 4.03 |

The real Falcon-512 N = 512 proof failed to verify again (see "Completeness failures" below): 2 of 4 runs at N = 512 so far.

**Functional runs** (load 3.0–4.5, other agents building; `results/func*.json`):

| Falcon | N | prove s | verify s | proof KiB | max RSS MiB | verify ok |
|---|---|---|---|---|---|---|
| 512 | 1 | 2.48 | 2.34 | 104.02 | 98 | yes |
| 512 (demo statement) | 8 | 2.70 | 2.44 | 104.02 | 102 | yes |
| 1024 | 8 | 2.76 | 2.59 | 104.05 | 108 | yes |
| 1024 | 64 | 9.30 | 6.42 | 109.12 | 333 | yes |
| 512 | 768 | 38.58 | 16.19 | 106.58 | 2,237 | **no** |
| 512 (demo statement) | 1,024 | 46.59 | 16.96 | 110.22 | 2,639 | **no** |

**Phase profile.** LaBRADOR's own timer (CPU time) at N = 16 puts 1.32 s of the 2.46 s verify in the first LaBRADOR
recursion round and 0.1 s in the front end (Dachshund / Labradoodle). The verify has a fixed cost of seconds, even
for one signature.

**Completeness failures.** Honest proofs that the verifier rejected (`ldr_tail_reduce(): the system check is not
satisfied`):
- none at N ≤ 64;
- 2 of 4 at N = 512 (seeds 1, 2 passed in functional runs; seed 3 and the timed run failed);
- 0 of 1 at N = 640;
- 1 of 1 at N = 768;
- 1 of 1 for LaZer's own demo statement at its own N = 1,024.

The cause is not isolated. It could be the emulation or an upstream completeness fault; telling them apart needs an
AVX-512 host. A deployment would need a prover that checks its own proof and retries; LaBRADOR's prover draws its
randomness from the system, so such a retry is possible [inference].

**Memory.** About 2.2–2.6 MiB per signature in the prover. Under 3 GB the ceiling is N ≈ 1,100.

**Limit of the statement shape.** Two witness parts per signature (Falcon-512 at N = 1,024, Falcon-1024 at N = 512)
hit `DCH_MAXPARTS = 150` (`too many individual witness parts`). LaZer's three-part demo shape still ran at N = 1,024.
Larger N needs vectors merged across signatures, or the 48-bit modulus fork the ethresear.ch run used [unverified].

**Published native reference** (ethresear.ch 22282, Nevado, Kim, Stopar, 2025-05-07): Falcon-512, single thread,
Intel i5-11400H (AVX-512), LaZer `agg_sig.py` over the privacy-scaling-explorations LaBRADOR fork with the modulus
raised to about 2^48 above 2,000 signatures. Proof 69.8–77.8 KB for 3,000–10,000 signatures; at 10,000: 74.07 KB,
prove 5.95 s, verify 2.65 s (of which `composite_verify_simple` 1.25 s).

## 3. On-chain cost (question 3)

### Model

`pqz-core/research/agg-sig-spike/cost.py` computes every figure here.
- **Verify gas** uses the PQZ precompile rule: 1000·⌈6000·t_ms / 0.016 / 1000⌉.
- **Calldata** counts every byte as non-zero. EIP-2028 charges 16 gas per byte. EIP-7623's floor is 10 gas per
  token at 4 tokens per byte, so 40 gas per byte, and applies only when it exceeds 16 per byte plus execution; with
  a verify this large it never does.
- **The aggregate carries** the proof plus N × 40 B of salts.
- **What both paths pay alike** and the model leaves out: the N keys, read from SSTORE2 `keyPtr` by either path; the
  N ops, from which the 32-byte digests are computed; and the 21,000 base.
- **The single path** is the Falcon precompile (FP-2, `pk ‖ sig ‖ msg`, a 32-byte message = one word) plus its
  signature in calldata:
  - Falcon-512: 17,616 + 64 + 666 × 16 = **28,336** gas per signature.
  - Falcon-1024: 38,616 + 64 + 1,280 × 16 = **59,160**.
  - The bases 17,616 and 38,616 are the calibration's measured maxima, not installed prices; they are not yet in any
    schedule (`pqz-core/nethermind/runs/2026-12-09-t30-calib.md` §7, §11.5).
- **ML-DSA**, for comparison: ML-DSA-44 59,006 + 2,420 × 16 = **97,726**; ML-DSA-65 100,006 + 3,309 × 16 =
  **152,950** (genesis prices).

### Table

Generated by `cost.py results/timed.json` (`results/cost-timed.md`, `results/cost.csv`). The measured rows are the timed
runs; the functional rows give the same picture (`results/cost-func.md`). The load column is the 1-minute load average
before the run. "Verify ms for
break-even" is the verify time at which the aggregate would cost what N single verifies cost; 0 means calldata alone
already exceeds them.

| Falcon | N | source | load | verify ms | verify gas (PQZ rule) | proof + salts B | calldata gas 16/B (floor 40/B) | aggregate total | per sig | N single verifies (per sig) | ratio | fits 2^24 | verify ms for break-even |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 512 | 1 | measured timed, AVX2 (SIMDe) | 0.82 | 2,299 | 861,997,000 | 106,556 | 1,704,896 (4,262,240) | 863,701,896 | 863,701,896 | 28,336 (28,336) | 30480.7 | no | 0.0 |
| 512 | 8 | measured timed, AVX2 (SIMDe) | 0.92 | 2,389 | 895,818,000 | 106,836 | 1,709,376 (4,273,440) | 897,527,376 | 112,190,922 | 226,688 (28,336) | 3959.3 | no | 0.0 |
| 512 | 64 | measured timed, AVX2 (SIMDe) | 1.0 | 4,976 | 1,866,077,000 | 116,060 | 1,856,960 (4,642,400) | 1,867,933,960 | 29,186,468 | 1,813,504 (28,336) | 1030.0 | no | 0.0 |
| 512 | 256 | measured timed, AVX2 (SIMDe) | 1.15 | 7,111 | 2,666,514,000 | 123,802 | 1,980,832 (4,952,080) | 2,668,494,832 | 10,423,808 | 7,254,016 (28,336) | 367.9 | no | 14.06 |
| 512 | 512 | measured timed, AVX2 (SIMDe), verify FAILED | 1.09 | 10,457 | 3,921,221,000 | 129,577 | 2,073,232 (5,183,080) | 3,923,294,232 | 7,662,684 | 14,508,032 (28,336) | 270.4 | no | 33.16 |
| 1024 | 1 | measured timed, AVX2 (SIMDe) | 1.54 | 2,303 | 863,444,000 | 106,556 | 1,704,896 (4,262,240) | 865,148,896 | 865,148,896 | 59,160 (59,160) | 14623.9 | no | 0.0 |
| 1024 | 8 | measured timed, AVX2 (SIMDe) | 1.66 | 2,555 | 958,172,000 | 106,867 | 1,709,872 (4,274,680) | 959,881,872 | 119,985,234 | 473,280 (59,160) | 2028.1 | no | 0.0 |
| 1024 | 64 | measured timed, AVX2 (SIMDe) | 2.84 | 6,277 | 2,353,834,000 | 114,299 | 1,828,784 (4,571,960) | 2,355,662,784 | 36,807,231 | 3,786,240 (59,160) | 622.2 | no | 5.22 |
| 1024 | 256 | measured timed, AVX2 (SIMDe) | 2.85 | 14,515 | 5,443,073,000 | 123,095 | 1,969,520 (4,923,800) | 5,445,042,520 | 21,269,697 | 15,144,960 (59,160) | 359.5 | no | 35.13 |
| 512 | 10,000 | published, native AVX-512 (ethresear.ch 22282) | - | 2,650 | 993,750,000 | 474,070 | 7,585,120 (18,962,800) | 1,001,335,120 | 100,134 | 283,360,000 (28,336) | 3.5 | no | 735.4 |

### What follows from the table

- **Break-even on gas.** None. Even the published native verifier at N = 10,000 costs 3.5 times N single Falcon-512
  verifies, at 100,134 gas per signature against 28,336. To break even at N = 10,000, the aggregate verify would have
  to finish in 735 ms. To fit one transaction (2^24), it would have to finish in about 40 ms after its calldata, at
  any N.
- **Break-even on calldata alone**, if the verify were free: N ≥ ⌈proof / (666 − 40)⌉, so 119 (74 KB proof) to 175
  (109 KB) for Falcon-512, and 60 to 88 for Falcon-1024. This matches the second ethresear.ch post's crossover
  "around N ≈ 200".
- **Fit.** Under the PQZ rule no aggregate fits EIP-7825's 2^24 or a block at any N (EIP-8037: regular + state gas
  ≤ the block limit). Only the calldata part of the aggregate (1.7–7.6 M gas) would fit.
- **The single path's own limit.** One transaction holds at most 592 single Falcon-512 verifies (2^24 / 28,336), or
  283 Falcon-1024 verifies.

## 4. What it would take to pay

Write `t_v` for the aggregate verify time and `P` for its proof size.
- **Within one transaction** the aggregate needs `375,000·t_v + 16·(P + 40·N) ≤ 2^24`. With P = 109 KB that is
  `t_v ≤ 40 ms`, against 2.3 s measured and 2.65 s published: about 60 times faster.
- **Against N single verifies** it needs `t_v < N·(28,336 − 640)/375,000 ms − 16·P/375,000`, for example 2.7 ms at
  N = 100 and 69 ms at N = 1,000 (P = 109 KB).
- **The fixed cost decides it.** At small N it is a fraction of a second at best, before any per-signature work.
- **Candidates to lower `t_v`, all unmeasured here:**
  - Orthus (Bolboceanu, Bootle, Lyubashevsky, Merino-Gallardo, Seiler, Crypto 2026, ePrint 2026/398), whose code is
    the `aggsig.c` in this same LaBRADOR commit. It preprocesses the N public keys into a commitment and reports
    "reduces the verifier running time by a factor of 9X when aggregating 2^17 signatures" [abstract only; the PDF
    refused fetching].
  - A hash-based SNARK with a constant-time verifier (the first ethresear.ch post cites about 300 KB for 10,000).
  - A multi-threaded verifier. That does not change a p99-per-call price unless the rule changes.

  Even 9 times faster leaves about 0.3 s at N = 10,000, about 110 M gas: still over the cap.

## 5. Where it would live, who aggregates, ML-DSA (question 4)

**A new op in the PQZ precompile.**
- **It would not reuse pqzl.** pqzl implements LNP22: ABDLOP commitments with the `tbox` norm proofs, no LaBRADOR
  recursion. An LNP22 proof is linear in the witness: N × 1,024 coefficients of about 13 bits each, about N × 1.7 KB,
  more than the N × 666 B it would replace [inference from the commitment and opening sizes, not measured]. The
  aggregate needs LaBRADOR (here through Dachshund and Labradoodle), which `pqz-core` does not carry.
- **It would be a new proof system:** a new `proofSystemId`, a wire encoding (the code has none), vectors in every
  client, the full gate and an AI audit round.
- **AVX-512 is a hard dependency of the code today.** A node or client without it needs a portable path. The SIMDe
  path here is one such path on AVX2.
- **The decisive obstacle is the price.** Under its own pricing rule, a PQZ op costing seconds per call does not fit
  a transaction (§3).

**A separate precompile.** The same cost under the same rule. It differs only in schedule key and address. A
different rule, such as a per-block verification budget, is the owner's question (§7).

**Software (Solidity) is out.** A Falcon-512 verify costs 2.3 M gas in Solidity against 17,616 natively priced, a
factor of about 130. LaBRADOR's verifier is native seconds of AVX-512 work, so in Solidity it would cost about
130 × 994 M ≈ 1.3·10^11 gas, some 7,700 times 2^24 [order-of-magnitude estimate by the Falcon ratio].

**Use and trust** (if it ever paid; nothing here proposes it):
- **The aggregator is the relayer.** It holds no keys. It collects N ops, each signed normally by its holder with
  Falcon, keeps the `(salt_i, msg_i)` and the signatures, and proves.
- **Proving cost.** 5.95 s for 10,000 natively (published); here 22.8 s for 512 under emulation.
- **On chain,** the contract reads the N keys from the registry (`keyPtr`), computes the N digests from the ops,
  passes `(keys, digests, salts, proof)` to the verifier, and accepts the batch or none of it.
- **What the aggregator can and cannot do.** It can refuse or drop ops, as any relayer can. It cannot forge, given
  knowledge soundness. One bad signature makes it unable to prove; it must drop that op and prove again.
- **An `msig` with many Falcon members** fits the same shape with the members' keys. Such sets are small (tens), far
  below any break-even.
- **Mixed kinds stay single.** ML-DSA, SLH-DSA and Ed25519 members would stay individual verifies.

**ML-DSA, the gap.**
- **No aggregate of ML-DSA signatures was found** in the earlier search (2026-12-09) [unverified: absence of
  evidence], and the second ethresear.ch post excludes Dilithium for size.
- **Why it is hard.** An ML-DSA aggregate must prove SHAKE256 and `UseHint` inside a general proof
  ([2026-12-09-lazer-applications.md](2026-12-09-lazer-applications.md) §3).
- **What it would have to beat.** Per signature, ML-DSA-44 costs 97,726 gas with calldata and ML-DSA-65 152,950.
  That is a larger target than Falcon's, but the prover and verifier would carry hashing circuits Falcon's do not.
- **Not built.**

## 6. Risks (question 5)

- **Soundness of the code.**
  - The four upstream findings against LaZer's LNP22 code (lazer#24, #25, #26, #28; #28 a forgery) were in the code
    pqzl forked. The LaBRADOR submodule (`labrador` at `18b6814`) has had no SCaaS review.
  - Its README warns: "intended for research purposes and has not undergone the security review, testing, or
    validation required for production deployment".
  - LaZer's Python verifier takes the prover's parameter struct; the spike's verifier derives its own.
  - The completeness failures in §2 are open.
  - Status: **UNAUDITED**.
- **Parameters.**
  - The 38-bit modulus bounds the lift: the no-wrap margin above, 5.2·10^10 against 2.7·10^11.
  - The witness-part limit and memory bound N per proof here. The published run used a 48-bit modulus fork above
    2,000 signatures.
  - Orthus's edit note says its 2^17 setting "is no longer supported by the 38-bit modulus" [abstract page].
  - The exact-norm statement (`L2EXACT`) is taken from the code's norm type and the Toolkit paper's claims, not
    re-derived here.
- **Proof system id.** Any adoption is a new relation under a new `proofSystemId` (a hash-to-point convention, a
  Falcon version, a statement layout, a modulus and an encoding), with vectors in every client and the full gate.
  The Falcon version must match the registry's: round-3 Falcon v1.2 as `FnDsa.sol` / EIP-8052. A final FIPS 206
  that hashes differently is a new kind version, and with it a new relation.
- **Audit.** A new proof system needs its own AI audit round ([ARCH-POS-0014](../decisions/ARCH-POS-0014.md)).
  The C verifier would be in consensus.
- **Pricing.** The no-rise rule (FP-4) makes a first price permanent. A verifier whose p99 is seconds and noisy
  under load (this spike saw load averages of 3–21) is a poor fit for a p99 price.

## 7. Open questions and the owner's answers

The owner answered questions 2, 3 and 4 on 2026-12-10, after the first version of this section. Questions 1 and 5
remain open. No decision on adoption is taken.

1. **Close or keep open?** Aggregation does not pay under the PQZ precompile pricing rule; the verify is seconds.
   Should aggregate signatures be closed for now, or kept open waiting for a faster verifier (Orthus-style key
   preprocessing, or a SNARK with a constant-time verifier)?
2. **A different pricing basis?** Would SCaaS accept a basis other than p99 native time × 375,000 gas per ms for
   such an op, for example a per-block verification budget or a separate resource? Only that would make an op costing
   seconds possible. It is the owner's call; it reaches past this op.
   **Owner's answer (2026-12-10):** a pricing basis other than p99 native time is accepted for such an op.
3. **A further measurement?** Is measuring Orthus (`aggsig.c` in the same LaBRADOR commit) on an AVX-512 host worth
   it? It would also settle the completeness failures seen here.
   **Owner's answer (2026-12-10):** there is no AVX-512 host. The targets are proving and verifying on mobile, in the
   browser and on ordinary PCs: ARM with NEON, wasm32 with SIMD128, and x86-64 with AVX2 and no AVX-512 (consumer
   CPUs often lack it, as this host does). None has AVX-512. The AVX2 measurements here are therefore figures of a
   target platform, and the portability reference platforms are wasm32, ARM NEON and AVX2 x86-64.
4. **Calldata relief.** The calldata saving (from N ≈ 120–175) is the only gain measured. Is calldata a binding cost
   on any target chain, so that a calldata-only aggregate would matter if a cheap verifier existed?
   **Owner's answer (2026-12-10):** customer chains may relax the calldata, storage and execution-time limits.
5. **ML-DSA.** Does ML-DSA aggregation stay out of scope? Nothing is published to build on.

## Sources

- **LaZer and LaBRADOR.**
  - LaZer `3330e48` (`vendor/lazer-3330e48/`, unedited): `python/agg_sig/agg_sig.py`, `agg_sig_dec_all.py`,
    `python/labrados.py`, `src/blindsig.c` (`falcon_preimage_sample` → `sign_dyn`).
  - LaBRADOR <https://github.com/lazer-crypto/labrador> at `18b6814` (README, `dachshund.h` `DCH_MAXPARTS`,
    `aggsig.c`).
  - SIMDe <https://github.com/simd-everywhere/simde> v0.8.2.
- **Papers.**
  - V. Lyubashevsky, G. Seiler, P. Steuer, "The LaZer Library", CCS 2024, <https://eprint.iacr.org/2024/1846>
    (abstract; PDF HTTP 403).
  - M. A. Aardal, D. F. Aranha, K. Boudgoust, S. Kolby, A. Takahashi, "Aggregating Falcon Signatures with LaBRADOR",
    CRYPTO 2024, <https://eprint.iacr.org/2024/311> (PDF HTTP 403).
  - Orthus, Crypto 2026, <https://eprint.iacr.org/2026/398> (abstract and edit note only).
  - "A Toolkit for Succinct Lattice-Based Zero Knowledge Proofs", <https://eprint.iacr.org/2026/1289> (abstract
    only).
- **ethresear.ch posts.**
  - "Lattice-based signature aggregation" (2025-05-07),
    <https://ethresear.ch/t/lattice-based-signature-aggregation/22282>: the sizes and times quoted in §2.
  - "Revisiting Falcon signature aggregation for PQ mempools" (2026-03-18),
    <https://ethresear.ch/t/revisiting-falcon-signature-aggregation-for-pq-mempools/24431>: salts not aggregated, the
    crossover about N ≈ 200.
- **SCaaS documents.**
  - [the Falcon precompile spec](../superpowers/specs/2026-12-08-fndsa-precompile.md) (FP-2, 64 gas per word).
  - `pqz-core/nethermind/runs/2026-12-09-t30-calib.md` (the measured Falcon bases 17,616 / 38,616).
  - [accounts.md](../contracts/accounts.md) (SSTORE2 `keyPtr`; Falcon 2.27–2.35 M gas in Solidity).
  - CTR-PQZ-0011 / `pqz-core/nethermind/README.md` (the PQZ pricing rule, t_ecMul = 0.016 ms).
- **EIPs.** EIP-2028 (calldata 16 gas per non-zero byte), EIP-7623 (floor 10 gas per token), EIP-7825 (2^24 per
  transaction), EIP-8037 (regular + state ≤ block limit).
