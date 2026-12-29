> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# The LaZer applications and SCaaS: anonymous credentials, blind signatures, Kyber key proofs, aggregate signatures, Swoosh (2026-12-09)

The owner asked (2026-12-09) whether SCaaS needs the applications IBM demonstrates with the LaZer library. This note
records the answer the owner accepted as its basis, and a follow-up answered the same day: aggregate signatures for
ML-DSA, not only Falcon. Research only; nothing here is planned.

Context. `pqzl` is LNP22 (ABDLOP commitments with the `tbox` exact-norm proofs) derived from LaZer `3330e48`, with six
layers rewritten; four upstream soundness findings were fixed in the fork and reported upstream (lazer#24, #25, #26,
#28; [pqz-core/README.md](../../pqz-core/README.md)). The fork carries the PQZ relations only; it carries none of the
applications below.

## 1. What LaZer demonstrates

The LaZer paper (Lyubashevsky, Seiler, Steuer, IBM Research Europe; ACM CCS 2024, ePrint 2024/1846) presents a C library
with a Python interface that builds LNP22 and LaBRADOR proofs from a lattice relation and norm bounds, and lists as
applications: blind signatures, anonymous credentials, the zero-knowledge proof needed in the Swoosh NIKE (Gajland et
al., USENIX Security 2024), proofs of knowledge of Kyber keys, and an aggregate signature scheme. The vendored tree at
`3330e48` (`vendor/lazer-3330e48/`, unedited) has them as demos: C `demos/blindsig`, `demos/kyber1024`,
`demos/kyber512-secrets`; Python `python/anon_cred` (paper §6.2), `python/blindsig`, `python/kyber1024` (§6.1),
`python/swoosh`, `python/agg_sig` (Falcon aggregation over LaBRADOR, §6.3), and also `python/cbdc` and
`python/falcon`.

## 2. Each application against SCaaS

| Application | Needed by SCaaS? | Why |
|---|---|---|
| Anonymous credentials | Possibly later, no requirement today | The regulated kinds could use "prove KYC without revealing who". The pool's association set (ASP, [2026-11-28-pqz-anonymity.md](2026-11-28-pqz-anonymity.md)) does something close at the level of a Merkle tree of accepted deposits, not as credentials held by a person. |
| Blind signatures | No | The pool and Zether already unlink sender and receiver by proofs; no issuer signs anything blind. |
| Kyber key proof | No | A PQZ key carries a proof of possession at registration (`R_REG`, `register` / `storePqzPop`, [accounts.md](../contracts/accounts.md)). PqChat and PqVault ML-KEM keys are self-registered: a bad key hurts only its owner, so a well-formedness proof protects nobody else. |
| Aggregate signatures | Possibly later | An `msig` with many PQ members, or relayer batches, could replace many verifies with one proof. The proofs are large (tens of KB, §3) and their verify gas is unmeasured; they would have to be measured against per-signature verification. |
| Swoosh (NIKE) | No | PqChat uses ML-KEM and TreeKEM ([2026-11-23-treekem-pqchat.md](2026-11-23-treekem-pqchat.md)); nothing needs a non-interactive key exchange. |

Any adoption is a new relation: a new `proofSystemId`, new vectors in every client, the full gate and an AI audit round
(AGENTS.md, Cryptography). LaZer's demo code is not reused as is: the upstream history above (four soundness findings,
one of them a forgery, lazer#28) means each relation is rebuilt in the fork's form and reviewed.

## 3. Aggregate signatures: why Falcon aggregates and ML-DSA does not (owner question, 2026-12-09)

**Falcon.** Verification (the Falcon specification's `Verify`; FIPS 206, FN-DSA, is the same scheme) computes
`c = HashToPoint(r ‖ m)` from the salt `r` and the message, then accepts iff `s1 = c − s2·h mod q` and
`‖(s1, s2)‖² ≤ ⌊β²⌋`. Equivalently `s1 + s2·h = c (mod q)` with a short `(s1, s2)`. The challenge `c` depends only on
public data, so the verifier computes it outside the proof; what remains is a linear relation over `R_q` with a norm
bound, which is exactly what LNP22 and LaBRADOR prove. To aggregate N signatures one proves knowledge of N short
`(s1_i, s2_i)` with `s1_i + s2_i·h_i = c_i`, lifted to the integers as `s1_i + s2_i·h_i + q·v_i = c_i` with `v_i`
short; the hashes stay outside. Aardal, Aranha, Boudgoust, Kolby and Takahashi, "Aggregating Falcon Signatures with
LaBRADOR" (CRYPTO 2024, ePrint 2024/311), give the knowledge-soundness analysis of non-interactive LaBRADOR, the
adaptation and concrete size estimates, and formalise the folklore construction for hash-then-sign signatures. LaZer's
`python/agg_sig/agg_sig.py` builds exactly this statement (`stat_left = [pk, 1, q]`, witness `[s2, s1, v]`, right-hand
side the target `t`), with one fixed target drawn from a seed in place of a per-message `HashToPoint` and the two halves'
norms bounded separately: a demonstration, not Falcon verification as specified. Reported figures from a later
implementation over LaZer code (ethresear.ch, "Lattice-based signature aggregation", 2025): about 74 KB for 10,000
Falcon-512 signatures, 5.95 s to prove and 2.65 s to verify single-threaded, 70–78 KB from 3,000 to 10,000 signatures;
the same post cites about 300 KB for STARK-based aggregation of 10,000. How the salts `r_i` travel in the aggregate
(each 40 bytes, needed by the verifier to compute `c_i`) [unverified: the paper's PDF could not be read]. A
follow-up (ePrint 2026/2501, "Aerie") reports aggregating 32,768 Falcon-512 signatures with a lattice SNARK over a
different commitment scheme [only the summary was read].

**ML-DSA.** FIPS 204 (August 2024), Algorithm 8 `ML-DSA.Verify_internal`: from the signature `(c̃, z, h)` it computes
`c = SampleInBall(c̃)`, `w'_Approx = A·z − c·t1·2^d`, `w'1 = UseHint(h, w'_Approx)`, then
`c̃' = H(μ ‖ w1Encode(w'1))` with H = SHAKE256, and accepts iff `‖z‖∞ < γ1 − β` and `c̃ = c̃'` (and the hint
decodes, at most ω ones). `c̃` and so `c` are public, and `A·z − c·t1·2^d` is linear in `z`; but the acceptance test
is a hash equality over `w'1`, which depends on the hidden `z` and `h` through the rounding of `UseHint` (HighBits with
the hint's carry). A proof that hides the signatures must therefore prove inside it: the linear map, the `UseHint`
decomposition per coefficient, and a SHAKE256 evaluation over `μ ‖ w1Encode(w'1)` (`w1Encode` is 768 bytes at
ML-DSA-44 and 65, 1,024 at 87) per signature. That is not a short-norm linear relation, so LNP22 / LaBRADOR do not take it
natively; a general proof (for example our PQZH over Ligero, which already proves a hash inside, [2026-11-30-pqz-pool-hash.md](2026-11-30-pqz-pool-hash.md))
could in principle, at a cost dominated by the Keccak-f[1600] permutations in the circuit, which are bit-oriented and so far costlier
there than the pool's field-native permutation [inference, not measured]. No published aggregate of ML-DSA signatures was found [unverified: absence of
evidence from searches]; the Falcon aggregation post (ethresear.ch, "Revisiting Falcon signature aggregation for PQ
mempools") does not consider Dilithium and gives size as its reason.

**Against per-signature verification.** The calibrated ML-DSA precompile prices (2026-11-15) are 59,000 / 100,000 /
135,000 gas per verify (`mldsa44Gas`, `mldsa65Gas`, `mldsa87Gas`) plus 6 gas per message word. An aggregate only pays when its single verify (tens of KB of calldata, a lattice or hash-based verifier in a
precompile or in Solidity) costs less than N such calls, and for ML-DSA also when the prover can run where the
aggregator lives. Whether it does is unknown: nothing has been measured. Falcon's aggregate is the cheaper one to try,
since its relation is native to the proof systems we already run.

## 4. Status

Research only, nothing planned. Two candidates are after-freeze research items, each to be measured before any spec:

1. **Anonymous credentials** for the regulated kinds (KYC without identity), compared with the pool's association set.
2. **Aggregate signatures** for `msig` with many PQ members and relayer batches: Falcon first (native to LNP22 /
   LaBRADOR), ML-DSA only through a general proof; size, prover time and verify gas against per-signature precompile
   verification.

Blind signatures, Kyber key proofs and Swoosh are not needed.

## Sources

- V. Lyubashevsky, G. Seiler, P. Steuer, "The LaZer Library: Lattice-Based Zero Knowledge and Succinct Proofs for
  Quantum-Safe Privacy", ACM CCS 2024, <https://eprint.iacr.org/2024/1846>; repository <https://github.com/lazer-crypto/lazer>
  at `3330e48` (`README.md`, `demos/`, `python/`).
- M. A. Aardal, D. F. Aranha, K. Boudgoust, S. Kolby, A. Takahashi, "Aggregating Falcon Signatures with LaBRADOR",
  CRYPTO 2024, <https://eprint.iacr.org/2024/311> (abstract read; the PDF was not reachable).
- "Lattice-based signature aggregation", <https://ethresear.ch/t/lattice-based-signature-aggregation/22282>;
  "Revisiting Falcon signature aggregation for PQ mempools", <https://ethresear.ch/t/revisiting-falcon-signature-aggregation-for-pq-mempools/24431>.
- "Aerie", <https://eprint.iacr.org/2026/2501> (search summary only).
- NIST FIPS 204, Module-Lattice-Based Digital Signature Standard, August 13, 2024, Algorithm 8,
  <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf>.
- Falcon specification (round 3), <https://falcon-sign.info/>. FIPS 206 (FN-DSA) was submitted for approval in August
  2025; whether its public draft has appeared [unverified]. The verification equation above is the Falcon
  specification's; the ethresear.ch post above states the same relation (`s1 + h·s2 = t mod q`, `t` the message hash).
