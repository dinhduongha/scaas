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
- **Follow-up, Orthus (§8).** Orthus proves a real aggregate to N = 10,000 here (proof 111–113 KiB, 2.4 GB), and a
  portable build without AVX2 or AES-NI runs at about 1.7× the AVX2 build's verify time. Its verify is still seconds;
  under the PQZ rule or an op-count rule it pays only in the thousands of signatures with a native-speed verifier
  [hypothetical]. Recommendation: keep it as research, build no op now.
- **Follow-up, 2026-12-12 (§9).** Aerie, a newer lattice aggregator, verifies in milliseconds and breaks even at
  N ≈ 130 under the PQZ rule. That changes the price verdict above, not the decision.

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
- **Candidates to lower `t_v`** (Orthus measured functionally in §8, the others not):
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
remain open. No decision on adoption is taken. §8 follows up on Orthus under answers 2, 3 and 4.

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

## 8. Follow-up (2026-12-10): Orthus, portability, and the price under the owner's answers

Status: research. This section was added after the owner's answers in §7. All of its figures are **functional runs under
load** (1-minute load average 4–15; the host has 8 hardware threads, and the runs are single-threaded). Timing on the
reference platforms is a later step.

### 8.1 What Orthus changes, and where its code is

- **Code.** Orthus (ePrint 2026/398, Crypto 2026) is in the LaBRADOR commit `18b6814` that LaZer pins as its submodule:
  `orthus.c`, `orthus_pack.c` and the Falcon driver `aggsig.c`, with `falcon_poly.c` and `Falcon-impl-20211101/`.
  It is **not** in `vendor/lazer-3330e48`, which carries LaZer without the submodule's files, and LaZer's Python has no
  binding for it. `build.sh` fetches the commit into the spike's git-ignored clone.
- **What it changes against LaBRADOR** (read from the code; the paper's PDF refused fetching):
  - The statement is **N blocks that share one constraint set** (`ort_statement`: `SIGS` blocks, one `ort_cnstset`).
    LaBRADOR, as LaZer drives it, carries one constraint per signature (§1), and its witness-part limit stops it at
    N = 768 (Falcon-512) here.
  - Some witness vectors are **preprocessed**: the keys `(1 | 0 | h_0 | x·h_1)` are committed once
    (`ort_pack_preprocess`), and the verifier takes that commitment (`ort_pack_verify(outcom, …)`) instead of the keys
    themselves. For a fixed key set the commitment can be computed once and reused.
  - Upstream's `aggsig.c` proves N preimages of **one fixed target** `t`, like LaZer's demo (§1). It is not an aggregate
    of real signatures.
  - N must be a multiple of 16, and the code is Falcon-512 only (`FALCON_LOGN 9`).
  - The abstract reports a 9× faster verifier at 2^17 signatures, a proof of 110–115 KB (LaBRADOR's: 100 KB), and that
    its 2^17 setting "is no longer supported by the 38-bit modulus" [abstract only].
- **The spike's real aggregate on Orthus** (`orthus_agg.c`, adapted from `aggsig.c` under its Apache-2.0 licence):
  - Each signature gets its own target `c_i = HashToPoint(salt_i ‖ msg_i)` (round-3 Falcon's `hash_to_point_vartime`,
    40-byte salt, 32-byte message). The target is a fifth, preprocessed vector, so the verifier commits to the N targets
    from public data, and constraints 0 and 1 read `⟨sig, key⟩ + p·m_j − c_i,j = 0`.
  - Every signature passes Falcon's own `verify_raw` before it enters the witness.
  - The verifier's time is its own commitment to the public preprocessed vectors (keys and targets) plus
    `ort_pack_verify`.
  - Negative control: one changed target, recommitted, must be rejected. It was rejected in every run.
  - Limit: the `L2EXACT` norm and the constraint layout are upstream's, not re-derived here, as in §6.

### 8.2 Results (`results/orthus-*.json`)

Falcon-512. "AVX2" is LaBRADOR's AVX-512 code through SIMDe on this AVX2 host (§2); "portable" is the build in §8.3.
Verify = the verifier's commitment to keys and targets + `ort_pack_verify`.

| build | statement | N | load | prove s | verify s (commit + verify) | proof KiB | max RSS MiB |
|---|---|---|---|---|---|---|---|
| AVX2 | real | 64 | 14.07 | 13.38 | 8.02 (0.01 + 8.01) | 110.62 | 304 |
| AVX2 | real | 512 | 14.39 | 18.82 | 9.09 (0.06 + 9.03) | 110.62 | 399 |
| AVX2 | real | 2,048 | 14.34 | 29.21 | 12.87 (0.22 + 12.65) | 110.9 | 768 |
| AVX2 | real | 8,192 | 13.78 | 72.28 | 17.67 (0.84 + 16.83) | 110.9 | 1,688 |
| AVX2 | fixed | 512 | 14.49 | 16.91 | 9.18 (0.03 + 9.14) | 110.62 | 345 |
| AVX2 | real | 10,000 | 14.62 | 85.62 | 21.81 (0.82 + 20.99) | 112.65 | 2,400 |
| AVX2 | real | 16 | 5.8 | 10.09 | 6.92 (0.01 + 6.92) | 110.62 | 290 |
| portable | real | 16 | 5.68 | 18.24 | 11.10 (0.01 + 11.09) | 110.62 | 290 |
| AVX2 | real | 64 | 4.18 | 10.38 | 6.63 (0.01 + 6.62) | 110.62 | 304 |
| portable | real | 64 | 4.78 | 19.08 | 11.33 (0.02 + 11.31) | 110.62 | 304 |

- **Every run verified**, every changed target was rejected, and every signature passed `verify_raw`. No completeness
  failure occurred, against 2 of 4 runs at N = 512 on the LaZer path (§2).
- **The proof stays 110.6–112.7 KiB** from N = 16 to 10,000, matching the abstract's 110–115 KB.
- **Verify grows slowly with N**: about 7–8 s at N ≤ 512, 21.8 s at 10,000 (load 14). The verifier's commitment to
  the N targets is linear but small: 0.84 s at N = 8,192.
- **Memory**: 2.4 GB at N = 10,000, under the 3 GB cap. N = 2^17 needs a larger modulus (abstract) and more memory.
- **Against the LaZer path at small N** Orthus is not faster here: 6.6 s at N = 64 (load 4.2) against LaZer's 5.0 s
  (timed, load 1.0). Its gain is at large N, where the LaZer path stops at N = 768.
- **An emulation defect, found and fixed.** Upstream's own `aggsig.c` first failed its input check here. The cause was
  SIMDe v0.8.2's portable `_mm512_mask_storeu_epi16`, which stores all 64 bytes with zeros in the masked-out lanes;
  AVX-512 leaves them untouched. LaBRADOR's `poly_rotate` relies on that, so the store corrupted the neighbouring
  polynomial. The shim now stores lane by lane; `test_shim.c` checks it, and the old store fails that test in 2,000
  of 2,000 cases. `poly_rotate` is called only by `aggsig.c` and an FFT test, so the LaZer path (§2) did not use it,
  and its completeness failures stay open.

### 8.3 Portability (owner's answer to question 3)

- **The code needs AVX-512 as written.** LaBRADOR and Orthus call `_mm512_*` intrinsics and mask registers directly
  (`poly.c`, `polz.c`, `ntt.c`, `jlproj.c`, …), AES-NI in `aesctr.c` and `_popcnt32`. There is no scalar path
  upstream, and its README says AVX-512 is required.
- **A portable build works.** `build.sh` also builds `orthus_agg_portable`: SIMDe's portable C (`-DSIMDE_NO_NATIVE`),
  the x86-64 baseline (`-march=x86-64`, SSE2 only), empty stand-ins for `immintrin.h` / `x86intrin.h`, and two more
  shims: `AESKEYGENASSIST` in plain C (checked against AES-NI over every AES-128 round constant) and `_popcnt32`.
  `build.sh` refuses the binary if `objdump` finds any AVX, AES-NI or POPCNT instruction; it found none.
- **Its cost** (same host, back to back, load 4–6): verify 1.60× (N = 16) and 1.71× (N = 64), prove 1.81× and 1.84×
  the AVX2 build.
- **NEON and wasm32 SIMD128.** SIMDe maps x86 intrinsics onto NEON and onto wasm SIMD128 natively, and its portable C
  compiles for both. Not built here: the host has no AArch64 or WASI sysroot. Known points to check there:
  `__int128` in `poly.c` (native on AArch64; a compiler-rt call on wasm32 [unverified]), `randombytes.c` (needs
  `getrandom` or a WASI / browser source), and wasm32's 4 GiB address space against 2.4 GB at N = 10,000 (browsers
  often allow less).
- **Reading.** The portable build is a lower bound for wasm32 and NEON: within about 2× of the AVX2 build on the same
  CPU, before any SIMD back-end.

### 8.4 The price under the owner's answers (questions 2 and 4)

**Under the PQZ rule** (375,000 gas per ms), Orthus does not change §3's conclusion
(`results/cost-orthus.md`):

| N | verify (source) | aggregate total gas | per signature | N single Falcon-512 verifies (per sig) | ratio |
|---|---|---|---|---|---|
| 64 | 8,019 ms (Orthus measured orthus-func, AVX2 (SIMDe), load 14.07) | 3,008,978,360 | 47,015,287 | 1,813,504 (28,336) | 1659.2 |
| 512 | 9,090 ms (Orthus measured orthus-func, AVX2 (SIMDe), load 14.39) | 3,410,890,080 | 6,661,895 | 14,508,032 (28,336) | 235.1 |
| 2,048 | 12,873 ms (Orthus measured orthus-func-big, AVX2 (SIMDe), load 14.34) | 4,830,502,712 | 2,358,644 | 58,032,128 (28,336) | 83.2 |
| 8,192 | 17,674 ms (Orthus measured orthus-func-big, AVX2 (SIMDe), load 13.78) | 6,634,809,872 | 809,913 | 232,128,512 (28,336) | 28.6 |
| 10,000 | 21,812 ms (Orthus measured orthus-func-10k, AVX2 (SIMDe), load 14.62) | 8,187,745,664 | 818,775 | 283,360,000 (28,336) | 28.9 |
| 16 | 6,922 ms (Orthus measured orthus-portable, AVX2 (SIMDe), load 5.8) | 2,597,572,640 | 162,348,290 | 453,376 (28,336) | 5729.4 |
| 16 | 11,101 ms (Orthus measured orthus-portable, portable C, load 5.68) | 4,164,697,640 | 260,293,602 | 453,376 (28,336) | 9186.0 |
| 64 | 6,631 ms (Orthus measured orthus-portable, AVX2 (SIMDe), load 4.18) | 2,488,478,360 | 38,882,474 | 1,813,504 (28,336) | 1372.2 |
| 64 | 11,333 ms (Orthus measured orthus-portable, portable C, load 4.78) | 4,251,728,360 | 66,433,256 | 1,813,504 (28,336) | 2344.5 |
| 10,000 | 2,650 ms (published, native AVX-512 (ethresear.ch 22282)) | 1,001,335,120 | 100,134 | 283,360,000 (28,336) | 3.5 |
| 10,000 | 294 ms (hypothetical: published native / 9 (Orthus claim at 2^17, unverified at 10,000)) | 118,662,664 | 11,866 | 283,360,000 (28,336) | 0.4 |

**On a customer chain with relaxed limits** (question 4), the aggregate total above is the transaction cap the chain
would need, and the verify time is the per-op execution time it must allow:
- N = 64: about 2.5–4.3 B gas (150–250 × 2^24) and 6.6–11.3 s per op, at 39–66 M gas per signature, against 28,336
  for a single verify. Calldata alone (1.85 M gas) already exceeds 64 single verifies (1.81 M).
- N = 512: about 3.4 B gas (200 × 2^24) and 9.1 s, at 6.7 M gas per signature.
- N = 10,000: 8.2 B gas (490 × 2^24) and 21.8 s here; 1.0 B gas and 2.65 s with the published native LaBRADOR
  verifier (100,134 per signature); 119 M gas (7 × 2^24) and 0.29 s if Orthus's 9× held at 10,000 natively
  [hypothetical], at 11,866 per signature: the only row that beats single verifies (0.4×).
- Relaxing the cap alone does not make it pay: the price per signature is set by verify time per signature, and
  only N in the thousands with a native-speed Orthus verifier gets below 28,336.

**A price from an op count** (owner's answer to question 2). The verifier's work does not depend on the data: for a given N and parameter set it
runs the same steps. So a price from a count of operations is well defined, and it is independent of load. The spike
counted instructions retired (valgrind callgrind) in the portable build at N = 16 (`results/opcount-orthus-portable-16.txt`):
- the aggregate verify: 63.8·10^9 instructions (commitment to keys and targets 0.08·10^9, `ort_pack_verify`
  63.7·10^9);
- one Falcon-512 verify in the same build: 222,930 instructions (`verify_raw` 123,862 and `HashToPoint` 99,068).

At the Falcon precompile's own rate (17,616 gas for one verify, so 0.079 gas per instruction), the aggregate verify
would cost about **5.0 B gas**, the work of about **286,000 single Falcon-512 verifies**. That is the same order as the
time-based figure (4.2 B gas, portable, N = 16), so an op-count basis changes the units, not the verdict.
Limits of this count:
- instructions depend on the instruction set: SIMDe's portable C spends many scalar instructions per 512-bit
  operation, so native AVX-512, AVX2, NEON or SIMD128 code executes fewer; a real op-count price would count abstract
  operations (ring multiplications, hash blocks, JL rows) per parameter set, calibrated on the reference platforms;
- by the published native figures the ratio is smaller but still far off: 2.65 s at N = 10,000 against 47 µs per
  Falcon verify (17,616 / 375,000 ms) is about 56,000 single verifies, so an op-count price at Falcon's rate breaks
  even near N ≈ 56,000 for LaBRADOR, and near 6,000 if Orthus's 9× held natively [hypothetical].

### 8.5 Updated recommendation and open questions

- **Recommendation: keep aggregate signatures as research; build no PQZ op now.**
  - Orthus fixes the structural limits of the LaZer path: it proves a real aggregate to N = 10,000 here, every run
    complete, with a 111–113 KiB proof and a verifier that grows slowly with N.
  - It does not fix the price at the sizes SCaaS sees. Below N in the thousands, its verify is a fixed
    several-second cost (here) that no per-signature saving repays, under the PQZ rule or an op-count rule.
  - The one regime where it could pay is a relayer batching thousands of Falcon-512 ops into one transaction on a
    chain that allows a cap of about 120 M gas and a 0.3 s op, and only if the 9× claim holds natively at that N.
  - The code is research code (its README), Falcon-512 only, and not portable without the shims written here.
    Adoption would be a new proof system with an AI audit round (§6).
- **Open questions.**
  1. Question 1 (close or keep open) and question 5 (ML-DSA) remain the owner's.
  2. Timing on the reference platforms: the AVX2 and portable builds on a quiet host, and NEON and wasm32 SIMD128
     builds, are the next window (not run).
  3. Does the 9× hold at N = 1,000–10,000 natively? Only a native AVX-512 run or the paper's tables (PDF refused)
     would say [unverified].
  4. The LaZer path's completeness failures (§2) remain unexplained.

## 9. Follow-up (2026-12-12): other candidates and the levers

The owner kept question 1 open and asked for two more branches: other lattice proof systems (Akita, Aerie,
LatticeFold+) and the levers on the LaZer / Orthus path. They are in
[2026-12-12-lattice-aggregation-candidates.md](2026-12-12-lattice-aggregation-candidates.md).

In short: Aerie verifies a Falcon-512 aggregate in milliseconds, not seconds. It breaks even with single
precompile verifies at about N ≈ 130 under the PQZ rule, which supersedes §8.5's verdict on price. Its framing
(FN-DSA, not round-3) and its research status are the blockers.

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
