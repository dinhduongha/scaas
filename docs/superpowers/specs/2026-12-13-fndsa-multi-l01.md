# Spec: `fndsa512-multi`, L0 (the core) and L1 (verification)

2026-12-13. **Status: SPECIFIED; UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). Every rule keeps
the tag SPECIFIED until the plan's Task 16 moves it to the component document; the plan's Tasks 1 to 14 are built on
the branch `fndsa-multi-build`, and the calibration (Task 17) is not run. The
ruling is [CTR-UA-0076](../../decisions/CTR-UA-0076.md) (owner 2026-12-12 and 2026-12-13). Plan:
[2026-12-13-fndsa-multi-l01](../plans/2026-12-13-fndsa-multi-l01.md). Background, not normative:
[the candidates note](../../research/2026-12-12-lattice-aggregation-candidates.md) (§1.2 Aerie, the rulings) and
[pq-mpc-threshold](../../research/pq-mpc-threshold.md) §3 (the two kinds).

**What is built.** L0: one aggregate proof that N Falcon-512 signatures exist, with its prover and verifier, from
Aerie (ePrint 2026/2501) adapted to the registry's round-3 Falcon. L1: a Nethermind precompile that checks it, its
`pqz-ffi` export and its gas. **Not built here:** L2, the registry kind `fndsa512-multi` (the contract, the member
list, the bitmap and the threshold); `fndsa1024-multi`; every layer above L2; any family but EVM.

**Tags.** [pin] = read in Aerie at `49b6c212c209286c536196f53618823ffdf0e899`, paths relative to that repository;
[repo] = read in this repository; [functional] = measured by the spike under load, an indication and not a
calibration; [estimate]; [inference]. Rule ids are `CTR-PQZ-0045` to `CTR-PQZ-0055`: the plugin's precompiles and
their prices are the rules of [pq-zero-knowledge.md](../../contracts/pq-zero-knowledge.md) §9
([CTR-PQZ-0010](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0010),
[CTR-PQZ-0011](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0011)), the ML-DSA ones included; the prefix does not make
this PQZ. They are defined here until the build moves each to that document; only the ruling has a file in
`docs/decisions/`.

## 0. Is `HashToPoint` inside the proved relation? (fact, from the pin)

**No. It is outside: the verifier computes each target itself from public inputs.**

- The proved relation takes the target `c_i` as a public row: `s1_i + h_i·s2_i − c_i ≡ 0 (mod q)`, the norm equality
  and the encoding bound (`specs/falcon.md:125-136`, equations 2.1 and 2.2). No hash is in it.
- The verifier derives the targets from the statement and the transported salts, never from the prover:
  `crates/aerie-falcon/src/protocol/transport.rs:193-207` builds `PublicTargets::SourceBound` from the hashed keys,
  salts and messages; the module header says "Nothing target-shaped is ever trusted from the prover" (`:9-15`).
  `crates/aerie-falcon/src/protocol/ring/targets.rs:27-29` is that form; `README.md:36-37`: "The verifier computes
  `HashToPoint` itself; hashing is not proved inside the proof"; `specs/falcon.md:979-988`.
- The framing is written at three places of one file, `crates/aerie-falcon-native/src/preprocess.rs`: the verifier's
  streamed form (`:268-277`, `salt, hpk, [0, 0], message`), the batched lanes (`:390-392`) and the scalar reference
  (`:429-434`). Prover and verifier both call these. `hpk = SHAKE256(pk, 64)` (`:30-36`).
- `hpk` has a second use that is not the framing: the transcript binds the ordered records through a digest over
  `LE64(N) ‖ (hpk_i ‖ salt_i ‖ LE64(|m_i|) ‖ m_i)*`
  (`crates/aerie-falcon/src/protocol/public_records_binding.rs:26-30`, `specs/falcon.md:142-153`). There `hpk_i`
  stands for the key: "Under collision resistance, `hpk_i` fixes the canonical key bytes" (`specs/falcon.md:982-983`).

**So the round-3 adaptation does not touch the relation, the witness tables, the commitments, the three-stage PIOP,
the projections, the Akita opening, the parameters or the wire grammar.** What it changes is in §2.

## 1. Rulings this spec follows

- Owner 2026-12-13: build `fndsa512-multi` L0 and L1 now; L2 later.
- Owner 2026-12-12: Aerie is adapted to the registry's round-3 Falcon, `HashToPoint(salt ‖ msg)` as
  `smartcontracts/evm/src/ua/FnDsa.sol`; no FN-DSA kind. One design for both degrees, Falcon-512 first. The kind is
  named after the key algorithm. It needs a precompile.
- Owner 2026-12-13, the exception to [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md) (its Change of that day): on
  a chain without the `FNDSA_MULTI` precompile the contract refuses `fndsa512-multi` with a named error; members
  there use plain `fndsa512`. L2 builds it; L0 and L1 are not changed by it.
- Owner 2026-12-13, the other items of §10: the mainnet bar, the address, the calibration window, no upstream contact.
- Owner 2026-12-14, items 6 to 10 of §10, ruled during the build: exact integers for Akita's min-entropy check, the
  catalog audit's pin check, the third kind of edit to upstream's tests, NEON on CI's arm64 job, AVX-512 not tested.
- [ARCH-POS-0044](../../decisions/ARCH-POS-0044.md) item 5 (owner 2026-12-08, scope 2026-12-09): an activated PQ
  verify precompile stays in every later schedule and its price never rises. `FNDSA_MULTI` follows it as written
  (CTR-PQZ-0052, CTR-PQZ-0053).

## 2. L0: the statement and the adaptation

<a id="CTR-PQZ-0045"></a>**CTR-PQZ-0045 — The statement (SPECIFIED).** Public inputs: one 32-byte message
`m`, an ordered list of N keys `pk_i`, 1 ≤ N ≤ 512, and N salts `r_i` (40 B each) carried with the proof. `pk_i` is
the registry's `fndsa512` key, 897 B, `0x09 ‖ h_i` (512 × 14 bits, each `< q`). Record `i` is `(pk_i, m)`: L0 has the
statement L1 checks and no message per record (in Aerie's record digest every record carries the same `m`). A hashed
target takes 72 B and a hashed key 897 B, so the signature hash and the key hash never take the same input. The proof
shows knowledge, for every `i`, of integer polynomials `(s1_i, s2_i)` with:

1. `s1_i + h_i·s2_i = c_i` in `Z_q[X]/(X^512 + 1)`, `q = 12289`, `c_i = HashToPoint(r_i ‖ m)` by SHAKE256, 16-bit
   big-endian draws, kept below `61445`, reduced mod `q` (as `Falcon._hashToPoint` [repo]);
2. `‖s1_i‖² + ‖s2_i‖² ≤ 34,034,726`;
3. `s2_i` has a canonical compressed encoding of at most 625 B, the body of the 666-byte padded signature.

That is: for each record, a 666-byte signature `0x39 ‖ r_i ‖ comp(s2_i)` exists that `Falcon.verify(9, pk_i, m, ·)`
of `FnDsa.sol` accepts. **This equivalence is a required property, tested in both directions** (§8): every signature
`FnDsa.sol` and `falcon-rs` accept is a witness the prover takes, and every one they refuse the prover refuses. It is
not zero knowledge, and none is claimed [pin]. Signatures never reach the verifier.

**Where each input of the kind is bound.**

| Input | Bound by | How |
|---|---|---|
| The message | the proof | `m` enters every record of the digest and every target `c_i` |
| The signers' keys | the proof | each `pk_i` in full is a verifier input: `h_i` enters the ring equation, `hpk_i` the record digest. A commitment alone is not enough: the verifier needs `h_i` |
| Their order and count | the proof | the digest is over the ordered records and `LE64(N)` |
| The signer bitmap | L2, not the proof | the contract derives the ordered key list from its member list and the bitmap; one bitmap gives one list (ascending member index) |
| The threshold | L2, not the proof | the contract compares the bitmap's weight with it |

L0 and L1 do not require the keys to be distinct; L2's bitmap does that.

<a id="CTR-PQZ-0046"></a>**CTR-PQZ-0046 — The round-3 adaptation (SPECIFIED).** The adaptation is exactly these four
changes, in the Aerie patch files `0004-round3` (items 1 to 3) and `0005-round3-fixtures` (item 4). They are not the
whole difference from the pin: CTR-PQZ-0049 lists all seven patch files, and one of the other five, Akita's
`0001-integer-min-entropy`, replaces arithmetic on the path of every verifier setup.

1. **The target.** At the three framing sites of `crates/aerie-falcon-native/src/preprocess.rs` the absorbed bytes
   become `salt ‖ message`: the segments `hpk` and `0x00 0x00` are removed. Nothing else in the target changes (draw
   width, byte order, the `5q` bound, the reduction are already the registry's).
2. **The record digest keeps `hpk_i`.** It is still computed, now only as the binding of the key. Removing it would
   unbind the keys from the transcript; a mutant does it and must be caught (§8).
3. **Identifiers.** The transcript root becomes `aerie/falcon/r3` (upstream `aerie/falcon/v1`,
   `crates/aerie-falcon/src/lib.rs:65`) and the per-record frame magic `aerie/falcon/r3p` (upstream
   `aerie/falcon/v1p`, `crates/aerie-falcon/src/protocol/wire.rs:43`), so a proof of one framing is never a proof of
   the other. Upstream's own rule asks for it: an incompatible transcript change takes a new identifier
   (`specs/release-policy.md`). The common-salt magic is not renamed: that mode is refused (§3).
4. **Fixtures and the oracle.** Upstream's honest fixtures and its differential oracle sign with `fn-dsa` 0.3.0, which
   frames with `hpk`. Ours come from the repository's round-3 signer, `falcon-rs` 0.4.0 feature `round3` (the one
   `ua-rs` uses), and the oracle is `falcon-rs` plus the `FnDsa.sol` rows. Upstream's tests take three kinds of
   edit, tests only (§10 item 8): the fixtures, the assertions on the framing itself, and the identifiers of item 3
   with the digests they move.

Not changed: the relation, the encoding rule, the norm bound, the commitments, the PIOP, the projections, the Akita
catalog, the wire grammar, the public-record digest's layout and customization strings.

**Security statement** (owner 2026-12-13, §9 item 11). Aerie's unforgeability theorem does not cover the registry's
signer as published. Theorem 5.11 (Definition 5.10, App. C.6, Lemma C.6) assumes FN-DSA's retry policy: every signing
attempt draws a fresh uniform salt, and a failed attempt is thrown away with its salt. The registry's round-3 signer
draws one salt and retries at the same target: `clients/ua-rs/src/falcon/soft.rs:55-71` injects one nonce,
`falcon-rs` 0.3.1 `src/falcon.rs:561-567` restores the same hash state on an encoding retry, and `src/sign.rs:1150-1159`
retries the sampler on that target. This is the fixed-target signer of Falcon v1.2, for which Fouque et al.
(ePrint 2024/1769) give no proof. The single-signature kind `fndsa512` rests on the same signer today; the aggregate
does not add this. The key left out of the hash is not the gap: App. C.6 writes the hash input as an abstract
`Frame(pk, r, m)`, and key-prefixing is a premise only of the common-salt theorem (App. C.7), a mode refused here.

**The claim made:** forging an aggregate is as hard as forging one `fndsa512` signature under the same signer,

`Pr[aggregate forgery] ≤ Pr[EUF-CMA+ of the registry's fndsa512 signer] + ε_ext + δ`,

with `EUF-CMA+` the single-signature game of Theorem 5.11 (expected polynomial time), taken with the fixed-target
signer as Assumption C.8 does (Definition 5.10 is the aggregate game on the left),
`ε_ext` Aerie's extraction error (Theorem 5.9) and `δ ≤ (Q_S² + Q_S·Q_G)·2^-320`. `Q_S` bounds the signing
queries. `Q_G` bounds the distinct signature-hash streams exposed other than by a signing answer: hash queries,
partial ones included, the streams that verify the final list, and the targets assigned before a records digest
returns (Definition 5.10). Unforgeability of that signer is an assumption (Aerie's Assumption C.8, read
without the key prefix; no attack known), not a theorem. **The sketch below is the project's own argument: it is
not in the paper, and it is `UNAUDITED` until a cryptography review checks it** (CTR-PQZ-0055). It re-runs App. C.6
for a signer that draws one uniform salt, unknown to the adversary before the signature is returned, and retries
the sampler at that salt's target. **Scope:** the claim covers signatures made by a signer that draws the salt
uniformly from a trusted random source and keeps it hidden until the signature returns, as the release signer of
`ua-rs` does (`clients/ua-rs/src/wallet/pqsign.rs:100-105`, `OsRng`, refused on failure); a signature that an
external device returns is under that device's own signer assumption, and the fixed-randomness entry points of the
test-only feature `vectors` are outside the claim.

1. **Model.** As Theorem 5.11: the classical random-oracle model, separate oracles for the signature hash and the
   key hash, the records digest an observed random oracle. Distinct hash inputs `r ‖ m` give independent uniform
   targets; a signature's law depends only on the key and the target. Retries are taken as independent (the ideal
   sampler of Lemma C.4); the implementation's retries read on in one seeded stream, which is an assumption here.
2. **Law of a signature.** A fresh salt gives a uniform target `y`; independent retries at `y` return coefficients
   with the conditional law `D_y` (Lemma C.4, eq. 20). The honest signer and the challenger run the same signer, so
   the challenger's presampled pairs have this same law.
3. **Simulation** (Lemma C.6 for this signer). A signing query draws a uniform salt and programs the next presampled
   target at `r ‖ m`; hash queries on other inputs take the presampled targets of the message never signed. A
   rejected attempt uses no new salt and exposes no new hash input, so every signature is one attempt and the
   attempt counts of Lemma C.6 are `N_I = N_E = Q_S`: the factors `1/ā` of eq. 8 and the lemma's third event (a
   rejected attempt's input exposed later) do not arise. Figure 6 draws two salt populations independently, and
   both are charged, as the lemma charges them: two of the `Q_S` external preparation salts collide (`badsig`), at
   most `Q_S²·2^-321`; two of the `Q_S` internal simulation salts collide, at most `Q_S²·2^-321`; an internal salt
   falls on an input exposed earlier other than by a signing answer (`badprog`; a collision with an earlier
   signing salt is the second event), at most `Q_S·Q_G·2^-320`. Their sum is the `δ` above.
4. **Extraction.** Unchanged: Theorem 5.9 with Lemmas C.5 and C.7. Neither needs uniform targets nor the key
   inside the hash; `hpk_i` in the records digest binds the keys (adaptation item 2).
5. **Conversion.** Unchanged: with one honest key and a 40-byte salt, `r ‖ m` fixes the message, so a fresh record
   under that key has a presampled target of the unsigned message, and its extracted preimage is a forgery against
   the challenger. A target shared by two keys helps an adversary only on keys it chose itself.

## 3. L0: proof format, parameters, prover

<a id="CTR-PQZ-0047"></a>**CTR-PQZ-0047 — Proof format and size (SPECIFIED).** The proof is Aerie's per-record frame
[pin: `specs/falcon.md` §10.2–10.4]: the 16-byte magic of CTR-PQZ-0046, `LE16` wire version 1, the degree byte `9`,
the record count, the N salts, then the proof body. One opaque crypto object; its inner grammar is Aerie's and is not
restated here.

- **Refused:** the common-salt frame (it needs a signer that signs at a target the aggregator chose, with no known
  reduction [pin: `README.md` "Signers"]), the degree byte `10`, upstream's magics, a record count that differs from
  the statement's, trailing bytes.
- **Padding.** Aerie pads N to `2^k` rows, `k = max(3, ⌈log2 N⌉)`; here `k` is 3 to 9.
- **Size.** Measured frames [functional], salts included: 63,337 / 66,239 / 73,095 / 83,653 B at N = 64 / 128 / 256 /
  512, so 60,777 to 63,173 B without the salts. **Bound:** `len(proof) ≤ 27 + 40·N + MAX_BODY`, `MAX_BODY = 68,438`
  [derived: `pqz-core/fndsa-multi/tests/max_body.rs`]. The body holds a variable-length Rice section, so the maximum
  comes from the wire grammar: the fixed parts, the Rice section at its cap, every work nonce at its widest and Akita's
  schedule bound for the selected row; the largest is at `k = 9` (65,491 B at `k = 3`). It replaced the estimate
  65,536 before any vector was made.

<a id="CTR-PQZ-0048"></a>**CTR-PQZ-0048 — Parameters and their source (SPECIFIED).** No parameter is ours. The core
runs Aerie's Falcon-512 profile at the pin, unchanged: challenge field `F_{p²}`, `p = 2^64 − 59`; the Akita catalog
of Akita `e023b6a46143f7b23199ccecb2684192baf7b640` under its `dev-protocol` feature; 128-bit knowledge soundness in
the classical random-oracle model for every admitted padded batch (`specs/falcon.md` §2.1 and §6.4,
`specs/falcon-ledger.md`). One check over these parameters is computed another way with the same result on them:
the min-entropy check of the nine challenge families of Aerie's catalog, in exact integers (Akita patch
`0001-integer-min-entropy`, CTR-PQZ-0049, CTR-PQZ-0051). No parameter, sampler or bound moves. What the source itself
says is missing [pin]:

- It is a research release: "Neither parameter set has passed the production acceptance criteria" (`README.md`,
  `specs/release-policy.md`). The open obligations are `specs/falcon.md` §12.2: acceptance evidence, the conditional
  extraction and the concrete MSIS, setup and sampler assumptions, an unpublished formalization, the release decision.
- **No quantum random-oracle claim** (`specs/falcon.md:1357`, `specs/falcon-pcs-extraction.md:247`).
- It keeps Falcon-512's level and not more; a Falcon-1024 proof is argued at 128 bits too.
- Its unforgeability theorem assumes a signer that draws a fresh salt on every retry; the registry's signer does not.
  The claim made here and its argument, the project's own and `UNAUDITED`, are in CTR-PQZ-0046.

So the code is built and gated on test chains under these parameters, and it stays `UNAUDITED`. Using it where value
is at stake needs the owner's acceptance of the list above and an AI audit round (§10, item 2).

<a id="CTR-PQZ-0049"></a>**CTR-PQZ-0049 — Vendoring (SPECIFIED).** By the rules of [vendor/README.md](../../../vendor/README.md),
with the existing `scripts/vendor.sh` and no new tool:

- `vendor/aerie-49b6c21/` (git, MIT or Apache-2.0) and `vendor/akita-e023b6a/` (git, Apache-2.0 or MIT), each with
  its commit, sha256 and tree pin in `scripts/vendor.sh` and a `<name>.VENDORED.md`. Group `core`: `pqz-ffi` names
  the crates by path, and cargo refuses a missing path even behind a feature that is off.
- **Our changes are patch files,** five in `vendor/aerie-49b6c21.local/` and two in `vendor/akita-e023b6a.local/`.
  These seven are every difference from the two pins. `install` applies them in file order as recorded steps, as
  it already does for `falcon-rs-0.4.0`; the tree pin is of the patched tree, and `VENDORED.md` also records the
  pristine tree id. Each patch keeps the upstream licence notice. Nothing is edited in place.

  | Patch | What it changes | Reaches | Rests on |
  |---|---|---|---|
  | Aerie `0001-join-akita` | the workspace's `akita-*` entries point at the vendored Akita; the lock loses their git source lines; no version moves | the build graph | this rule (the join, below) |
  | Aerie `0002-lock-arch-pos-0030` | the lock moves [ARCH-POS-0030](../../decisions/ARCH-POS-0030.md) takes at once, each a row of `aerie-49b6c21.VENDORED.md` | the lock | ARCH-POS-0030; this rule (the lock item, below) |
  | Aerie `0003-audit-vendored-akita` | upstream's catalog audit test also accepts the vendored Akita, by a pin check; any other tree fails by name | one upstream test; no library code | owner 2026-12-14, §10 item 7 |
  | Aerie `0004-round3` | the target framing at three sites, the two identifiers, the metrics clock behind a type that is a zero clock on wasm32 | `prove` and `verify` | CTR-PQZ-0046 items 1 to 3 (owner 2026-12-12); CTR-PQZ-0050 |
  | Aerie `0005-round3-fixtures` | upstream's tests on the round-3 tree: fixtures, framing assertions, identifiers and the digests they move, each old → new in `runs/2026-12-14-fndsa-multi-t5-pins.txt`; `falcon-rs` round-3 as a workspace path dependency of the tests | tests, and the fixture source behind the feature `honest-vectors`; no library code of `prove` or `verify` | CTR-PQZ-0046 item 4; owner 2026-12-14, §10 item 8 |
  | Akita `0001-integer-min-entropy` | the min-entropy check of a fold-challenge family in exact integers instead of `f64` with libm `log2` | **every verifier and prover setup** (the validation of Aerie's compiled-in catalog) | owner 2026-12-14, §10 item 6; CTR-PQZ-0051 |
  | Akita `0002-wasm32` | one constant made 64-bit so the crates compile for a 32-bit target (`crates/akita-params/src/sis/honest_fold_policy.rs`, `1usize << 52`), same value; the prover's metrics clock a zero clock on wasm32. No value and no proof byte changes | the build for wasm32; `prove` | CTR-PQZ-0050; owner 2026-12-13, §10 item 5 |
- **The Aerie patch also joins the two trees.** Aerie's workspace names every Akita crate by git URL and rev
  (`Cargo.toml:63-89`), and a crate taken by path inherits that: without a change the build fetches the unpatched
  Akita and never reads the pinned tree. The patch points those entries at `../akita-e023b6a/crates/<name>` (one
  place, every consumer) and carries the lock lines that the change of source moves; no version moves. No workspace
  that builds the crate resolves an `akita-*` package from git.
- Aerie's other git dependencies (`jolt-field`, `jolt-poly`, `spongefish`) and its crates.io dependencies stay cargo
  packages, held at the versions of Aerie's own `Cargo.lock` at the pin, with one kind of difference: a release that
  [ARCH-POS-0030](../../decisions/ARCH-POS-0030.md) takes at once for a RustSec advisory (today `serde_json` 1.0.154 →
  1.0.157, RUSTSEC-2026-0649 and 0650), each listed in `aerie-49b6c21.VENDORED.md`. The owner's rule wins over the
  upstream lock. What the upstream lock still holds below the 14-day line of ARCH-POS-0030 is an exception written
  there, reason "upstream constraint: the pinned Aerie lock", ending with the next pin. The comparison is over the
  packages of the upstream lock. A package that only our lock holds below an Aerie or Akita crate is a second list
  in the same file, each row with its version and the feature that brings it: today what `getrandom`'s `js` feature
  adds (CTR-PQZ-0050: `wasm-bindgen`, `js-sys` and what they need; the upstream lock has neither). A package on
  neither list fails the comparison.
- A new pin is a new directory and a full rerun of §8 and §9.

<a id="CTR-PQZ-0050"></a>**CTR-PQZ-0050 — The prover, native and wasm32 (SPECIFIED).** One Rust crate,
`pqz-core/fndsa-multi`, over the vendored Aerie: `verify` always, `prove` behind a feature.

- `prove` takes the 32-byte message, the ordered keys and one 666-byte round-3 signature per key, and returns the
  frame of CTR-PQZ-0047. It refuses a message of another length. It first checks every signature as `FnDsa.sol` does
  and refuses with the index of the first bad one; it never emits a proof that the crate's `verify`, on the layout of
  CTR-PQZ-0052, has not accepted.
- It builds for `wasm32-unknown-unknown` (the target of `ua-rs` and `scaas-sdk`) with `simd128`, one thread, and
  gives the same accept and refuse results as native on every vector. The spike ran `wasm32-wasip1` only. Beside the
  32-bit constant of CTR-PQZ-0049, two things stop that target at the pin, so the plan tests it first:
  - Randomness: Akita's `akita-algebra/Cargo.toml:19` turns on `rand_core/getrandom`, and `getrandom` 0.2.17 of
    Aerie's lock refuses the target without its `js` feature. The crate's own `Cargo.toml` turns that feature on for
    wasm32 in one target-specific line, as `clients/ua-rs/Cargo.toml` does [repo]; features unify, so no patch file.
  - The clock, which the target lacks (a read compiles and panics when reached). It is read for metrics on both
    paths and in both trees [pin]: in Aerie the two entry points (`crates/aerie-falcon/src/protocol/transport.rs:151`,
    `crates/aerie-prover/src/protocol/transport.rs:141`), the `staged!` macro
    (`crates/aerie-falcon-statement/src/timing.rs:22`) and the prover's `protocol/pcs.rs:87`,
    `protocol/pcs/prover.rs:53,156` and `protocol/pcs/commit.rs:63`; in Akita, under the prover,
    `crates/akita-pcs/src/scheme/mod.rs:149` and `crates/akita-cpu-backend/src/opaque/compression.rs:186,219,355`.
    This list is what a search found, not the rule: the plan's inventory searches both trees, and every read that
    `prove` or `verify` reaches is patched (CTR-PQZ-0049) so that on wasm32 none is reached and on other targets
    the timing stays a metric. The proof is the run: both entry points complete on `wasm32-unknown-unknown`.
- Functional figures at N = 64 / 512, one thread: native prove 0.23 / 0.47 s; wasm32 prove 1.23 / 2.32 s and verify
  52 / 73 ms. Peak memory per N is measured by the plan and stated in the crate's README.
- No node, SDK or wallet integration here: that is L3 and above.

## 4. L1: the FFI boundary and the precompile

<a id="CTR-PQZ-0051"></a>**CTR-PQZ-0051 — The FFI boundary (SPECIFIED).** `pqz-ffi` gains one exported call for this
precompile, behind a cargo feature that the node's library enables and wallet builds leave off. It takes the
precompile's input bytes and writes 32 bytes. Its properties are those of `pqz_precompile`
([CTR-PQZ-0010](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0010)) and it reuses that call's status codes:

| Status | Meaning |
|---|---|
| 0 | the 32-byte word is written |
| 1 | input longer than the limit below, the 32 bytes zeroed: the call fails (all gas, no output), CTR-PQZ-0052 |
| 2 | bad arguments, checked first, nothing written |
| 3 | a caught panic in decode or verify: input-caused, the word is `…00`, logged |
| 4 | a fault of this node, never a verdict |

- **Deterministic.** One thread (the verifier is built without Aerie's `parallel`); the verdict does not depend on
  the SIMD back-end chosen at run time; no floating point decides a verdict; the clock read is metrics only and
  never reaches the verdict.
  - **Back-ends, what is shown.** Every vector row gives the same word and the same refusal with Aerie's kernels
    scalar and AVX2 on x86-64 and scalar and NEON on AArch64, where every proof also regenerates byte for byte,
    and in wasm32 with and without `simd128`. The NEON run is CI's job `fndsa-multi-arm64` (§10 item 9); until
    that job is green the NEON row is "not run". The override that picks a back-end picks Aerie's kernels only: Akita's own run-time selection
    follows the CPU on a native host, and its scalar path is the wasm32 run without `simd128`.
  - **AVX-512: an accepted risk** (§10 item 10). Upstream's run-time selection of its AVX-512 kernels is kept, with
    no patch and no test. On a host with AVX-512 the verifier runs kernels that no run here covers; a kernel there
    that differs from the scalar one would split such a validator from the others.
  - **Floating point, the inventory's result.** The plan inventories floating point on the verify path before
    anything else is built. It found one use on the path of every verifier and prover setup: the min-entropy check
    of a fold-challenge family (`akita-challenges` `config.rs`, `log2_support_bits` in `f64` with libm `log2`), which
    the validation of Aerie's compiled-in catalog reaches for its nine families. No input byte reaches it, and a
    refusal there refuses every proof. It is replaced by exact integers (Akita patch `0001-integer-min-entropy`,
    §10 item 6): the support `C(D, w)·C(w, p1)·2^w` is below `2^r` exactly when its bit length is at most `r`. The
    result equals the float check's on the nine catalog families and on the tested grid of the dimensions the
    run-time dispatch covers (64 to 2,048); it is not claimed for other dimensions, where the float can accept a
    support the exact test refuses. After the patch the path holds no float instruction.
- **Bounded.** The input limit is exported by the library, `FNDSA_MULTI_MAX_INPUT = 35 + 512·897 + 27 + 512·40 +
  MAX_BODY` (548,244 B); memory is bounded by it, and the peak is measured at N = 512. The decoder
  checks every length before any allocation that depends on it.
- **Set-independent.** The call reads no PQZ set constant; the four sets' libraries carry the same code.
- **Verifier setup.** Aerie's verifier setup has two parts [pin]: the derived Akita setup, and a wrapper that holds
  the live record count and refuses any other count with `SetupSize` before decoding
  (`crates/aerie-falcon/src/protocol/pcs/setup.rs:99-103`, `protocol/transport.rs:163-169`). N = 1 and N = 8 share
  `k = 3`, so the wrapper is never kept: it is built for the call's N on every call, over the Akita setup
  (`FalconVerifierSetup::from_derived_setup`, `setup.rs:147-157`). Only the Akita setup is kept, one per `k`, built at
  its first use. The verdict never depends on the calls that came before, the self-test included; the plan tests
  first that the Akita setup of `2^k` serves every N of that `k`.

The core returns a named refusal for diagnostics and tests; on chain every one of them is the word `…00`:
`BAD_OP`, `BAD_LENGTH`, `BAD_COUNT`, `BAD_KEY` (with the record index), `BAD_FRAME`, `PROOF_TOO_LONG`, `REJECTED`.

<a id="CTR-PQZ-0052"></a>**CTR-PQZ-0052 — The precompile `FNDSA_MULTI` (SPECIFIED).** A precompile of the plugin
`Nethermind.Pqz` at `0x000000000000000000000000000000005caa0f02` (fixed, owner 2026-12-13; §10 item 3), beside `PQZ` and the ML-DSA
ones; the same address on every chain that activates it; active from the first schedule that carries its prices, as
`MLDSA87` is. **Once active it stays:** a later schedule without `fndsaMulti` after one that carries it is refused at
start-up and by the schedule tool, `PQ_KEY_DROPPED fndsaMulti <timestamp>`, as for the other PQ verify keys
([ARCH-POS-0044](../../decisions/ARCH-POS-0044.md) item 5, FP-4 of the Falcon precompile spec). Without the rule
such a schedule turns the address into an empty account: a call succeeds with empty return data, and every
immutable contract that holds the address is dead or, if it does not check the length, wrong.

Input, fixed offsets, every field named:

| Field | Bytes | Value |
|---|---|---|
| `op` | 1 | `1` = `OP_VERIFY_512`; `2` = `OP_SELFTEST`; anything else `…00` |
| `count` | 2, big-endian | N, 1 to 512 |
| `message` | 32 | the one message every record carries |
| `keys` | 897 · N | the signers' `fndsa512` keys in record order |
| `proof` | the rest | the frame of CTR-PQZ-0047 |

- **Output:** 32 bytes, `…01` when the proof verifies for the N records `(keys[i], message)`, `…00` otherwise.
  Never a failed call on a cryptographic or format failure.
- **An input longer than `FNDSA_MULTI_MAX_INPUT` is a failed call:** it consumes the call's gas and returns no
  output, as the `PQZ` precompile's over-limit input does (CTR-PQZ-0010, status 1). This rule comes first, for every
  `op` and `count`, and it is the only failed call; the plugin applies it from the length alone, with no library
  call. Every rule below is about an input within the limit. So at `count = 512`, where
  `hi(512) = FNDSA_MULTI_MAX_INPUT`, an input of `hi(512) + 1` bytes is a failed call and never a miss.
- **Length bounds of the whole input,** for a `count`: `lo(count) = 35 + 897·count + 27 + 40·count + 1` and
  `hi(count) = 35 + 897·count + 27 + 40·count + MAX_BODY`, that is the prefix and the keys, then a proof inside the
  bound of CTR-PQZ-0047. `hi(count) = FNDSA_MULTI_MAX_INPUT − 937·(512 − count)`: the plugin needs the one exported
  limit.
- **Checked by the plugin before the charge:** `op`, `1 ≤ count ≤ 512` and `lo(count) ≤ len(input) ≤ hi(count)`.
  It reads the three header bytes and the length, and no other byte; it parses no key and no frame. An input
  within the limit that fails here is a miss (CTR-PQZ-0053).
- **Checked in `pqz-ffi` after the charge, before any cryptography:** the same three again, each key's header `0x09`
  and every coefficient `< q`, the frame's magic, version, degree byte and record count `= count`.
- **`OP_SELFTEST`:** the input is exactly the byte `0x02`. Output `keccak256("scaas/fndsa-multi/selftest/v1" ‖
  u8(valid) ‖ u8(invalid))`, from one compiled-in N = 1 vector and the same vector with the last message bit
  flipped, computed at the first call in a process and kept. The plugin compares it with its constant at start-up
  (`PQZ-REFUSE` on a mismatch).
- **Statuses, faults and the exit watchdog** are the `PQZ` precompile's, unchanged (CTR-PQZ-0010, D4).
- Reserved: `op = 3` for Falcon-1024 when `fndsa1024-multi` is built; refused until then.

<a id="CTR-PQZ-0053"></a>**CTR-PQZ-0053 — Gas (SPECIFIED; the figures are placeholders).** By
[CTR-PQZ-0011](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0011): a deterministic function of the input,
here of `op`, `count` and `len(input)` only, calibrated by `Calibrate` on the chain host against `ecMul`, on the
p99 over all runs of all inputs of the calibration corpus (CTR-PQZ-0054), frozen in the chainspec. One difference
from CTR-PQZ-0011: no adversarial input is timed (CTR-PQZ-0054, §9 item 12). The length term
`3·⌈len(input)/32⌉` is the pricing rule, a charge per word of input; it is not claimed to cover the work of
decoding a longer body.

```
gas(op 1) = row[k] + 3·⌈len(input)/32⌉        k = max(3, ⌈log2 count⌉)
            when 1 ≤ count ≤ 512 and lo(count) ≤ len(input) ≤ hi(count)
gas(op 2) = fndsaMultiSelftestGas
gas(miss) = min(row) + 3·⌈len(input)/32⌉      every other input within the limit
row[k]    = 1000·⌈6000·t_k / t_ecMul / 1000⌉   t_k measured at N = 2^k
```

- **The price reads `op`, `count` and `len(input)`, and nothing else.** Two inputs equal in those three cost the
  same, valid or not ("gas never depends on validity", CTR-PQZ-0011). A bad key, a bad frame and a false proof pay
  their row and are refused inside `pqz-ffi`, after the charge: no caller makes a node scan up to 512 keys
  (262,144 coefficients) before it has paid for the call.
- A miss returns `…00` and never reaches `pqz-ffi`. An input over `FNDSA_MULTI_MAX_INPUT` is not a miss and has no
  price: the call fails with all its gas (CTR-PQZ-0052).
- The schedule gains `fndsaMulti: [{k, gas}]` and `fndsaMultiSelftestGas`, parsed strictly. A schedule holds all
  seven rows and the self-test price, or none.
- **Later schedules: keep and no rise** ([ARCH-POS-0044](../../decisions/ARCH-POS-0044.md) item 5, as written). Each
  schedule is checked against the one before it, over the whole list in timestamp order, at start-up
  (`PQZ-REFUSE`) and by the schedule tool, the two with the same verdict:
  - keep: the schedule before carries `fndsaMulti` and this one does not: `PQ_KEY_DROPPED fndsaMulti <timestamp>`
    (CTR-PQZ-0052);
  - no rise: a `row[k]` above the same `k`'s row in the schedule before, or a `fndsaMultiSelftestGas` above the one
    before: `PQ_PRICE_RAISED`, naming the key (for a row, its `k`), the timestamp, the old and the new figure. A
    lower figure is allowed.

  The rule binds a key that is active on a running chain, where an immutable contract may hold a cap; it never
  blocks computing a price. The calibrated rows enter with the first schedule that carries the key; a higher
  figure after that enters by a chain reset, as ARCH-POS-0044 item 5 says.
- One price per padded size, measured with every row live, so a batch just above a power of two pays the next size.
- Placeholders until the calibration, from the functional runs at 375,000 gas per ms [estimate]: `k` = 6 / 7 / 8 / 9
  → 2,438,000 / 2,513,000 / 3,263,000 / 3,788,000. `k` = 3 to 5 were not measured.
- **The calibration is L1's exit gate.** The owner schedules it; no agent runs a timing. Its inputs are the
  calibration corpus of CTR-PQZ-0054, not the committed vectors. It also records the cold
  cost of the verifier setup per `k` and the verifier's peak memory. A `t_k` above the 60 ms row limit of CTR-PQZ-0011
  stops the build and goes to the owner with the numbers.

## 5. Vectors and negatives

<a id="CTR-PQZ-0054"></a>**CTR-PQZ-0054 — Vectors (SPECIFIED).** `smartcontracts/vectors/fndsa-multi/`, written by one
generator in `pqz-core/fndsa-multi` with a `--check` mode, read by the crate's tests, the `pqz-ffi` tests, the wasm32
run and the plugin's tests. Editing one reader alone is a defect.

- **Known answers:** N = 1 (padded to 8), 8, 9 (padded to 16), 64. Each row: the keys, the message, the 666-byte
  signatures (made once by `falcon-rs` round-3 and fixed in the file), the proof, the precompile input, the expected word. The
  signatures of each row are also checked by `FnDsa.sol` in a forge test, so the two paths agree on the same bytes.
- **Negatives.** Each row is one change to a valid row, names the refusal it must produce, and sits beside its
  unchanged control. A negative that fails for another reason is a failed test.

| Change | Refusal |
|---|---|
| one message bit | `REJECTED` |
| one salt bit in the frame | `REJECTED` |
| one key replaced by another valid key | `REJECTED` |
| two records swapped | `REJECTED` |
| `count` one less, last key dropped | `BAD_FRAME` |
| a key coefficient `= q`; a key header `0x0A` | `BAD_KEY` |
| upstream's magic `aerie/falcon/v1p` | `BAD_FRAME` |
| the common-salt frame; the degree byte `10` | `BAD_FRAME` |
| one trailing byte; the body cut by one byte | `BAD_FRAME` or `REJECTED`, named per row |
| `count` = 0; `count` = 513 | `BAD_COUNT` |
| **a proof made by the unpatched pin over the same keys and message, with `fn-dsa` signatures** | `BAD_FRAME`; with its magic rewritten to ours, `REJECTED` |
| prover side: one signature valid only under FN-DSA framing | `prove` refuses, naming the index |
| prover side: one signature with a non-canonical body (`−0`, a coefficient of 2,048, a non-zero tail) | `prove` refuses, naming the index |

- **The calibration corpus is generated, not committed, and holds valid inputs only:** for each `k` = 3 to 9, 32
  independent valid inputs at N = 2^k (each with its own keys, messages and salts, drawn by the generator from a
  fixed seed; the known answers stop at N = 64), and one more valid input with a long encoding: its body is at
  least as long as each of the 32. **Calibration prices valid inputs only** (§9 item 12): `t_k` is the p99 over
  all runs of all 33. A refused input runs the steps of a valid input of its `count`, in the same order, and
  returns at the first check that fails. The cost of those steps follows the input (the hash permutations, the
  challenge rejection draws, HashToPoint): the spread of the corpus samples it, and no proof bounds it.
  The return points relied on: Aerie's verify entry and its stages are straight-line and leave on the first error
  [pin: `crates/aerie-falcon/src/protocol/transport.rs:145-222`, `protocol/pcs/verifier.rs:67-109,131-235`,
  `protocol/stage3.rs:130-234`]; Akita's verifier does the same (Akita
  `crates/akita-verifier/src/fold/verify.rs:104-148`, `fold/terminal.rs:107-190`,
  `terminal/direct.rs:196-375,443-444`), and a failed receipt or proof-of-work check marks the channel so that every later read refuses at once (`akita-transcript/src/proof_stream/verifier.rs:29-41`,
  `akita-types/src/transcript_grinding/replay.rs:271-285,516-571`). No path there does work after a failure.
  The negative test that stays is the plugin's: a `REJECTED`, `BAD_KEY` or `BAD_FRAME` row that keeps its
  control's `op`, `count` and `len(input)` is charged the control's gas; a row that changes `count` or the length
  is charged the formula of CTR-PQZ-0053 at its own header and length, asserted against that value. It names no
  stage.

## 6. Gates

<a id="CTR-PQZ-0055"></a>**CTR-PQZ-0055 — Gates (SPECIFIED).**

- **A new step `fndsa-multi` in `pqz-core/gate.sh`,** in five resumable parts: the lock comparison and the
  `akita-*` source check of CTR-PQZ-0049 on every workspace that builds the crate; the crate's tests, the negatives
  among them; the back-end equivalence run with the generator's `--check`; the entropy grid of Akita patch
  `0001-integer-min-entropy`, native against wasm32; the wasm32 run. It is set-independent and runs once per gate
  run. No mutant runs in it: a task's mutants run with the task, and the round's whole-list sweep is CI's own
  dispatch ([ARCH-POS-0043](../../decisions/ARCH-POS-0043.md), [ARCH-POS-0032](../../decisions/ARCH-POS-0032.md)).
- **The four sets.** They do not apply to L0. For L1 they apply only because one `pqz-ffi` library is built per set:
  the existing per-set `ffi` step runs the self-test vector through the new export in each set's library, and the
  plugin's `run-tests.sh` runs at the four sets as for any plugin change. No contract changes; one forge test reads
  the vectors (CTR-PQZ-0054), so its directory runs at the default set.
- **The full gate.** `pqz-ffi/src` changes, so by the repository's rule the CI workflow `pqz-gate.yml` runs once, on
  the final core tree, as a post-check. The new step is pulled into `gate.sh` before that run.
- **CI's `pqz` job** runs the new step; `scripts/vendor.sh check` covers the two new packages.
- **Fuzzing:** one target through the crate's `verify`, over edited valid inputs, beside the existing ones in
  `pqz-core/fuzz/`; its oracle refuses a panic and a node fault. The export's own code (the argument checks, the
  status mapping, the self-test branch, the caught panic) is covered by the `pqz-ffi` tests, not by this target.
- **Review:** a `scaas-review` round per layer with a cryptography area on CTR-PQZ-0046, looped until no P0 to P2 is
  open; then Codex on the cryptography. **Focus of that round:** the security statement of CTR-PQZ-0046, step by
  step against App. C.6: the law of a fixed-salt signature, the simulation and its bound `δ`, that extraction and
  conversion use neither a fresh salt per attempt nor the key inside the hash, and that the premise on the salt
  (uniform, one per signature, unknown before the signature is returned) holds for the release signer of `ua-rs`,
  the scope the statement gives itself.

## 7. What L2 needs from L1, and what L2 must do itself

- **From L1:** the address and the input layout of CTR-PQZ-0052; `OP_SELFTEST` and its constant, so a verifier
  contract can refuse a chain without the precompile; calibrated `row[k]`; the vectors; the cap of 512 signers.
- **L2's own duties:** the member list, the bitmap, the threshold and the order rule of CTR-PQZ-0045; distinct
  members; member keys that passed the registry's proof of possession (a key made up for one target has no secret
  key behind it); which message the members sign, bound to the group as `bls12381-multi` binds `memberDigest`
  ([CTR-UA-0048](../../decisions/CTR-UA-0048.md)); the key reads, about 21,000 gas a member [estimate], which with
  the row and the calldata bring 512 signers to about 16.0 M of the 2^24 cap, so L2 sets its own lower cap; the
  owner's exception to ARCH-POS-0018 (§10 item 1): on a chain without the precompile the contract refuses
  `fndsa512-multi` with a named error, and builds no software path.

## 8. Tests the plan must hold (summary)

Positive control and one change at a time everywhere; mutants through `scripts/mutant_guard.py`
([ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)). The plan lists them per task. The four that carry the design:

1. **Equivalence with `FnDsa.sol`** (CTR-PQZ-0045), both directions, on the vectors and on edge encodings.
2. **The framing is the registry's at all three sites** (CTR-PQZ-0046): a mutant that restores `hpk` at one site only
   must be killed, for each site.
3. **Upstream's own suite still holds:** it passes on the control tree, which is the pin with the join, the lock
   moves, the audit's pin check and Akita's integer patch and no round-3 change (the join alone leaves two failures
   of the catalog audit, §10 item 7), and on the patched tree with only three kinds of edit to its tests: the
   fixture signer, the framing expectations, and the identifiers with the digests they move (§10 item 8). The plan
   counts the tests it had to touch.
4. **Determinism of the verdict** across back-ends and targets (CTR-PQZ-0051).

## 9. Controller calls (the owner may override each)

1. `FNDSA_MULTI` is a precompile of its own in the plugin, with an `op` byte, not an op of `PQZ`. Reasons: `PQZ`'s
   input limit is a set parameter (524,288 B, which holds about 491 signers), its prices are rows per statement
   length, and its dispatch is by `proofSystemId` of a PQZ set; none of the three fits a signature check.
2. The bitmap and the threshold are L2's, not inputs of the proof or of the precompile.
3. One 32-byte message per proof, at L0 as at L1 (CTR-PQZ-0045): no message per record.
4. Per-record salts only.
5. At most 512 signers per proof at L1.
6. New transcript root and frame magic for the round-3 form.
7. One price per padded size.
8. Rule ids under `CTR-PQZ`.
9. Gas from `op`, `count` and the input length only; the keys and the frame are checked after the charge
   (CTR-PQZ-0052, CTR-PQZ-0053).
10. The Akita setup is kept per `k`; the wrapper bound to the live count is built on every call (CTR-PQZ-0051).
11. **Owner ruling 2026-12-13, not a controller call** (review row F-1 / A-2, the signer reduction): round-3 stays
    and no signer, framing or wire changes. The spec states the argument instead of citing upstream's: the claim is
    that an aggregate is as unforgeable as one `fndsa512` signature under the same signer, with App. C.6 re-run for
    the fixed-salt signer in CTR-PQZ-0046, marked as the project's own and `UNAUDITED` until a cryptography review
    checks it. Not taken: FIPS 206 framing as a new kind, and a key-bound message under round-3.
12. Calibration times valid inputs only (CTR-PQZ-0053, CTR-PQZ-0054). The input that fails only at the last check,
    which CTR-PQZ-0011 asks for, is not built: its construction did not converge in three review rounds (R2-3,
    R3-1, R4-1), and under Akita's `dev-protocol` a change to the last message is refused at the block digests
    before the last comparison. A refused input stops inside the steps of a valid input of its `count`; the cost
    of those steps follows the input and is sampled by the corpus (33 valid inputs per `k`), not bounded by proof.
13. **Not a controller call: keep and no rise for `fndsaMulti`** (review rows B-1, C-2 and W-5 of 2026-12-14). The
    build's call of 2026-12-14 not to extend the keep and no-rise rules to `fndsaMulti` contradicts
    [ARCH-POS-0044](../../decisions/ARCH-POS-0044.md) item 5, an owner ruling, and is withdrawn: CTR-PQZ-0052 and
    CTR-PQZ-0053 state both rules, and the code follows them. The owner may narrow the no-rise rule for this key.

## 10. Owner items

**Ruled** (owner 2026-12-13, items 1 to 5; owner 2026-12-14, items 6 to 10, during the build; the numbers are the
items' own). None is open.

1. **The exception to ARCH-POS-0018** (ruled 2026-12-13). `fndsa512-multi` has no software path. On a chain without
   the `FNDSA_MULTI` precompile the contract refuses the kind with a named error; members there use plain
   `fndsa512`. Recorded as a Change on [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md). L2 builds the refusal; L0
   and L1 are not changed by it.
2. **The mainnet bar** (ruled 2026-12-13; CTR-PQZ-0048). Aerie is a research release with open obligations of its
   own, and its soundness argument is classical: it makes no quantum random-oracle claim. Building on test chains
   needs nothing more. For mainnet: the owner's acceptance of the listed obligations (CTR-PQZ-0048), and an AI audit
   round ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)) covering the code at its commit. No production release
   upstream is required.
3. **The address** (ruled 2026-12-13). `0x000000000000000000000000000000005caa0f02` is fixed (CTR-PQZ-0052).
   Controller call 1 stands.
4. **The calibration run** (ruled 2026-12-13; CTR-PQZ-0053). It is scheduled after the L1 build; the controller
   then asks the owner for the window. L2 waits for it.
5. **Upstream** (ruled 2026-12-13). The round-3 mode and the 32-bit constant stay local patches. No contact with
   Aerie or Akita.
6. **Floating point on the setup path** (ruled 2026-12-14; the plan's Task 2 stop). The inventory found Akita's
   min-entropy check in `f64` on the path of every verifier and prover setup (CTR-PQZ-0051). The check is replaced
   by exact integer arithmetic with the same accept and refuse result on the catalog's families, as a patch to the
   vendored Akita (`0001-integer-min-entropy`); upstream's float function stays as the oracle of the tests.
7. **The catalog audit and the vendored Akita** (ruled 2026-12-14; the plan's Task 3). Aerie's catalog audit test
   reads the Akita revision from a git source in the workspace lock and refuses a path source, which the join of
   CTR-PQZ-0049 makes every Akita package: two failures on the joined tree. The audit accepts the vendored Akita by
   a pin check, never by a bypass: every audited `akita-*` package is one package resolved by path, the workspace
   points it at the vendored directory, and `scripts/vendor.sh pin` passes for it (commit, sha256 and tree id of
   its row); the revision is then that commit. Any other tree fails by name. Aerie patch
   `0003-audit-vendored-akita`, with its own test.
8. **A third kind of edit to upstream's tests** (ruled 2026-12-14; the plan's Task 5). Beside the fixtures and the
   assertions on the framing, the tests that hold an identifier are edited: the root and magic literals, the magic
   of the two committed per-record fuzz seeds, and the golden and proof digests those move, each repinned old → new
   in a committed list. Tests only; no adversarial test is weakened or removed. Aerie patch `0005-round3-fixtures`.
   A controller call of the same day, not part of the ruling: the four large-batch proof pins that upstream
   ignores were each run once by hand and repinned the same way.
9. **NEON on CI** (ruled 2026-12-14; the plan's Task 9). The equivalence run on AArch64 (scalar against NEON) is
   CI's job `fndsa-multi-arm64` on an arm64 runner, with the commands of the x86-64 run; it is not run under
   qemu-user on the build machine. The NEON row is "not run" until that job is green.
10. **AVX-512 is not tested** (ruled 2026-12-14; the plan's Task 9). Upstream's run-time selection of its AVX-512
    kernels is kept: no patch disables it, and no test or mutant covers it. The risk is accepted and named in
    CTR-PQZ-0051.
