# Spec: Falcon (`fndsa512`, `fndsa1024`) on the EVM, precompile or Solidity

2026-12-08. Status: **SPECIFIED**, nothing built. Everything cryptographic is **UNAUDITED**. Written by Opus (owner
2026-12-08: Fable is out of credits; this spec is written by Opus and reviewed by Codex, an exception to
[ARCH-POS-0036](../../decisions/ARCH-POS-0036.md) for this spec only). Revision 1 the same day applies the Codex review
round 1 (§7). Rule ids here are local (`FP-n`); the build turns them into Changes of
[CTR-UA-0023](../../contracts/accounts.md#CTR-UA-0023), [CTR-UA-0040](../../contracts/accounts.md#CTR-UA-0040),
[CTR-UA-0069](../../contracts/accounts.md#CTR-UA-0069), [CTR-PQZ-0010](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0010),
[CTR-PQZ-0011](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0011), NET-EVM-0006 and
[NET-EVM-0015](../../networks/evm.md#NET-EVM-0015), and a `docs/decisions/` entry with §0 in full. **Scope: EVM.** The
model is the ML-DSA spec [2026-11-15-mldsa-precompile-cache.md](2026-11-15-mldsa-precompile-cache.md) and the candidate
rules of [CTR-UA-0069](../../contracts/accounts.md#CTR-UA-0069): the same two-path rule, the same probe, the same output
rule, the same start-up checks. Falcon is simpler: its Solidity verify already fits every EVM chain, so there is no cache.

## 0. Owner rulings this spec implements (2026-12-08)

1. The PQZ Nethermind plugin gains a Falcon verify precompile **in this round**, at the Merkle hash plan's Task 9
   ([2026-12-08-pqz-merkle-hash.md](../plans/2026-12-08-pqz-merkle-hash.md)). It does not wait for FIPS 206.
2. The Falcon code is **Rust** (the vendored falcon-rs), in the plugin's pinned native library; the precompile itself is a
   thin C# shell, as `MlDsaPrecompile.cs` is for ML-DSA.
3. This spec is written by Opus and reviewed by Codex.

Not ruled, recorded as the controller's calls (the owner may override each): no SLH-DSA precompile (its Solidity verify is
0.79 M, hash-only, already on the SHA-256 precompile `0x02`); the layout of FP-2, not EIP-8052's (§6 item 1); the
addresses of FP-2 (§6 item 2); the same-class fixes to ML-DSA in FP-13.

## 1. Why

Falcon verifies in pure Solidity today (`smartcontracts/evm/src/ua/FnDsa.sol`, `FndsaVerifier`): `fndsa512` 2.27–2.35 M gas
(cap 2,500,000), `fndsa1024` 4.73–4.93 M (cap 5,250,000, provisional) (`docs/contracts/accounts.md`, the verify-cost
table). Both fit EIP-7825's 2^24 and the 75 % budget rule on every EVM chain whose budget is at least 7,000,000, so this is
a cost change, not a fit: a precompile brings one verify to a calibrated price, expected of the order of the ML-DSA
precompiles (59,000 to 135,000) and not assumed. Neither .NET nor OpenSSL implements Falcon; the falcon-rs tree the signer
already uses does.

## 2. Rules

**FP-1 (two paths, exactly one per verifier).** A Falcon kind (`0x0132` `fndsa512`, `0x0135` `fndsa1024`) verifies through
exactly one of: (a) the chain's Falcon precompile (FP-2), chosen at deploy by FP-9 and fixed in `FndsaVerifier`'s
immutable, or (b) the pure Solidity `Falcon.verify` of `FnDsa.sol`, unchanged. There is no third path and no fallback at
call time: a verifier bound to a precompile calls the precompile only. A chain without the precompile keeps every Falcon
kind ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)).

**FP-2 (the precompile's interface).** Two addresses, one per parameter set, as ML-DSA has one per level:
`FNDSA512` at `0x…5caa0015` and `FNDSA1024` at `0x…5caa0016` (the next free addresses after `MLDSA87` `0x…5caa0014`).
- Input: `pk ‖ sig ‖ msg`, split at fixed lengths: `pk` 897 B (`0x09 ‖ h`) / 1,793 B (`0x0A ‖ h`); `sig` the round-3
  padded signature, 666 B (`0x39 ‖ salt(40) ‖ compressed s2`, zero-padded) / 1,280 B (`0x3A ‖ …`); `msg` every byte after,
  any length, the empty message included.
- Output: always exactly 32 bytes: the word 1 iff the signature verifies, else the word 0. An input shorter than
  `PK + SIG` is the word 0. The call never reverts on any input; a fault of the node is FP-5's, never a word.
- Verdict: the acceptance set of `Falcon.verify(logn, pk, msg, sig)` in `FnDsa.sol`, byte for byte: the headers `pk[0] =
  logn` and `sig[0] = 0x30 + logn`; `h`'s 14-bit big-endian coefficients each `< q`; the reference `comp_decode` (sign bit,
  7 low bits, unary high part, `|v| ≤ 2047`, no "−0", every bit after the last coefficient zero, the padding zero);
  `c = HashToPoint(salt ‖ msg)` by SHAKE256 with the `t < 61445` rejection; accept iff `‖s1‖² + ‖s2‖² ≤ ⌊β²⌋` (34,034,726 /
  70,265,242), with `≤` as the reference `l2bound` and `FnDsa.sol`. Where the precompile and `FnDsa.sol` could differ, the
  Solidity verifier is the reference; FP-7's rows and controls are the check.
- Gas: the schedule's `fndsa512Gas` / `fndsa1024Gas` + 6 · ⌈max(0, L − PK − SIG) / 32⌉ (the ML-DSA formula, `MlDsa.Gas`).
  The per-word term must cover the measured marginal cost of the message (FP-10); if it does not, the figures go to the
  owner before any schedule carries a price.

**FP-3 (the implementation).** The verdict is computed in Rust, in the plugin's native library `libpqz_ffi.so` (the one
library the plugin pins, hashes and loads from a sealed anonymous file, `Native.cs`), through one new C ABI export. The
Rust side:
- uses the vendored falcon-rs 0.4.0 with feature `round3`, i.e. the falcon-rs 0.3.1 tree it re-exports (the code the
  signer `ua-rs` uses; `vendor/falcon-rs-0.4.0.VENDORED.md`), and calls its padded-signature verify `falcon_verify`;
- checks the fixed lengths and the two headers itself, before calling it: such a refusal makes no library call (FP-7's
  seam counts the calls);
- maps the library's return explicitly: `0` ⇒ the word 1; `FALCON_ERR_FORMAT` and `FALCON_ERR_BADSIG` ⇒ the word 0; every
  other code (`FALCON_ERR_SIZE`, `FALCON_ERR_BADARG`, `FALCON_ERR_INTERNAL`, `FALCON_ERR_RANDOM`, any unknown value) ⇒ the
  fault status, never a word. The signer's helper (`clients/ua-rs/src/falcon/soft.rs`), which turns every non-zero code
  into `false`, is not the model here;
- is deterministic and integer-only (falcon-rs `vrfy.rs`, `codec.rs`, `common.rs` and the SHAKE256 code use no floating
  point; a falcon-rs version change re-checks this by reading the verify path and by FP-7's rows);
- never panics on any input (bounded decode; FP-8's fuzz target); the export catches an unwind at the boundary and returns
  the fault status.

The C# shell (`FnDsaPrecompile.cs` or a sibling of `MlDsaPrecompile.cs`): the address, the schedule's price, the 32-byte
output, and the fault boundary of FP-5. It adds no cryptography of its own.

**FP-4 (the schedule and the keep rule).** Two optional keys per `engine.Pqz` schedule, `fndsa512Gas` and `fndsa1024Gas`,
as `mldsa87Gas` is optional: before a key's first schedule its address is out of the precompile set (`PqzReleaseSpec`)
and priced as no schedule prices it (`ulong.MaxValue`). Each value is a positive integer, refused at start-up otherwise.
**Once a schedule carries a key, every later schedule carries it** (its price may change, never disappear): a chain
whose profile commits to keep its own precompiles ([NET-EVM-0015](../../networks/evm.md#NET-EVM-0015); the SCaaS chains
do) cannot drop an address an immutable verifier may be bound to. The plugin refuses a chain spec that drops an activated
key at start-up, by name (`FNDSA_KEY_DROPPED <key> <timestamp>`), as it checks the continuity of the activated pool ops
(`PqzChainSpecEngineParameters.cs`), and `add-schedule.py` refuses to write one. Each key is checked on its own. The keys
belong to every set's schedule alike: Falcon does not depend on the PQZ parameter set. `add-schedule.py` writes them
(`--fndsa512`, `--fndsa1024`) from FP-10's figures, never an estimate.

**FP-5 (start-up and faults).** The start-up order is fixed: the library's SHA-256 pin is checked first
(`SelfTest.CheckLibrary`), and only then is the Falcon export resolved and called. `FnDsaKat` then runs every compiled-in
known-answer row (FP-7's start-up subset, embedded in the plugin build, so start-up reads no repository file) and compares
the SHA-256 of the verdicts with a compiled-in constant; any mismatch or fault refuses (`PQZ-REFUSE`) before the precompile
set is built and before any block executes. `PQZ-START` logs that hash beside the ML-DSA one. A wrong library pin refuses
with zero Falcon calls (a test counts them). The managed ML-DSA known-answer check keeps its place; only the native Falcon
check must follow the pin. The library's pin moves with the new export (the Merkle plan's Task 10 re-pins it). At run
time: a verdict status gives the word; the fault status, or any exception in the shell, is a fault of this node, never a
verdict: `PqzPrecompile.NodeFault`, exit 120, with the whole operation (the output allocation included) inside that
boundary, as ML-DSA's non-cryptographic exceptions.

**FP-6 (the contract side).** `FndsaVerifier` takes the ML-DSA verifier's shape:
- constructor `(kind, candidate, probeValid, probeInvalid)`; `PRECOMPILE` an immutable, `candidate` iff
  `PqUA.probe(candidate, probeValid, probeInvalid)` passes and both probes are exactly `PK + SIG + 32` bytes of this kind,
  else 0 (pure Solidity);
- `verify(keyData, message, sig)`: wrong `keyData` or `sig` length ⇒ false (the fixed split, for both paths); with a
  precompile, `PqUA.callBool(PRECOMPILE, keyData ‖ sig ‖ message)` (exactly 32 bytes equal to 1); without, `Falcon.verify`
  as today; `verifyPop` unchanged (the same `verify`).
- The message is the 32-byte `ua_msg`, as today (Falcon has no context string; `ua_msg` carries `TAG(kind)`).
- Nothing else in the registry changes: no new storage, no new entry, no typehash, no layout pin moves.
- `callBool` folds a failed call into `false`. That is right for the holder's own path (a precompile kept by FP-4 does not
  disappear); it is not enough for a verify-only carry in a later generation, which must tell a failed call from `false`
  to fall back to the holder (FP-14).

**FP-7 (the vectors).** One generated file, `smartcontracts/vectors/fndsa/verify.json` (name by the plan), the single
source the readers use: forge (`Falcon.verify` and `FndsaVerifier`), Rust (the export) and C# (the plugin's tests and
`FnDsaKat`'s embedded subset). The generator writes it; a hand edit is refused as for every vector file. Every row names
the entry point it exercises and its expected result:
- **`wire` rows** (raw `pk ‖ sig ‖ msg`, any message length): read by `Falcon.verify`, the Rust export and the C# shell.
  The NIST KAT rows (messages of 33 to 330 bytes) are `wire` rows; so are the empty and a long message.
- **`ua` rows** (a 32-byte `ua_msg` from `ua-rs`): read by `FndsaVerifier.verify` on both paths (the Solidity path; the
  precompile path against FP-6's test precompile in forge and against the plugin in the e2e). One designated positive and
  its one-byte-flipped twin per kind are **the probe rows** FP-6 and FP-9 use, the same bytes in `script/pq_verifiers.py`
  and in Solidity.
- **`typed` rows**: wrong `keyData` or `sig` lengths through `FndsaVerifier.verify` (the caller's field boundaries, which
  the raw precompile cannot see); the raw framing (`L < PK + SIG`, one byte off at each split) as `wire` rows.
- **Negatives**, each one change from a positive: each header byte; the public-key check by a coefficient congruent to a
  valid one but `≥ q` (it must fail at the decoder, not at the norm); `|v| = 2047` accepted and `2048` refused at the
  decoder; a "−0"; a set bit after the last coefficient; a non-zero padding byte; a flipped salt byte; a flipped message
  byte. A decoder negative is kept only with evidence that removing that check changes its result (the decoder-level
  controls of `FnDsa.t.sol` are the model).
- **The norm bound.** The comparison is checked at the production predicate in each implementation, with crafted
  `(s1, s2)` at exactly `⌊β²⌋` (accept) and `⌊β²⌋ + 1` (refuse), per degree: in Solidity through a test harness of
  `FnDsa.sol`'s norm step, in Rust through falcon-rs's norm check as the export calls it. The `≤` → `<` mutant must fail on
  the equality control. End-to-end signatures at the bound are not required for this spec (a valid signature at exactly
  `⌊β²⌋` is not constructible on demand); they are required for a verify-only carry (FP-14).
- The rows a late refusal reaches (a well-encoded signature over another message, which runs the full hash, NTT and norm)
  are marked: FP-10 times them.

**FP-8 (fuzz).** A target in `pqz-core/fuzz` over the export: any input, no panic, a 0 or 1 verdict, the same verdict twice.
Its maximum input length covers the longest full input (1,280 + 1,793 + a message, at least 4 KiB), and its corpus is
seeded with FP-7's rows, so the runner's default `-max_len=512` (below the 1,563-byte minimum full input) is not used. The
run's evidence shows, per kind, a 1 verdict and a refusal after the header checks.

**FP-9 (deploy).** A deploy flag `FNDSA_PRECOMPILE=on|off` (default `on`; no codegen), the ML-DSA flag's twin:
- `on`: each Falcon kind uses the precompile where FP-9's checks pass, else Solidity; `off`: Solidity everywhere, and an
  `FNDSA512_VERIFIER` / `FNDSA1024_VERIFIER` env is refused by name.
- **Candidates** ([CTR-UA-0069](../../contracts/accounts.md#CTR-UA-0069)): only the chain profile's own precompiles for
  the kind (NET-EVM-0015 gains `0x…5caa0015` for `fndsa512` and `0x…5caa0016` for `fndsa1024` on the SCaaS chains) and a
  Final EIP address with this interface (none exists). EIP-8052's addresses are never candidates: its interface differs
  (§6 item 1). On a chain whose profile lists no Falcon precompile, the kind is Solidity, whatever answers at
  `0x…5caa0015`.
- **Both deploy stages derive the candidate independently** from the chain's profile (`chain-uids.json`) and the kind:
  `script/pq_verifiers.py` probes only it, and `DeployBase` requires a handed-in verifier's `PRECOMPILE()` to equal it and
  the verifier's address to equal this build's CREATE2 of `FndsaVerifier(kind, that candidate, the probe rows)` with
  `DEPLOY_SALT`; a verifier naming any other backend is refused by name (`FNDSA_PRECOMPILE_UNLISTED`), even if it passes
  both probes.
- **Each kind's probe outcome is one of three**, carried from the chain step to `DeployBase` (the deploy JSON or a named
  env per kind): `match` (requires the handed-in, checked verifier), `none` (a completed probe that answered "no":
  Solidity), `error` (an RPC failure, a failed call, a wrong return length: the deploy refuses by name,
  `FNDSA_PROBE_FAILED <kind>`). An absent outcome in `on` mode refuses. Never a silent fall back to Solidity.
- **The cap check.** Before the path is published, the chain step calls the deployed verifier's `verify` on the probe rows
  with exactly the gas the registry forwards to a verifier (the kind's cap, `UAStore`'s forwarding, not `cap + cap/63`),
  and requires the words 1 and 0. A shortfall refuses by name (`FNDSA_CAP_SHORT <kind> <needed>`), with the measured need.
  The check is repeated whenever a cap is lowered.
- forge's EVM has no such precompile, so the precompile-backed verifiers are built on the chain (CREATE2 with
  `DEPLOY_SALT`, as for ML-DSA) only after a mined block has activated the kind's key; the step reads the verifier's
  `PRECOMPILE()` before recording anything.
- The deploy JSON records `fndsa512_verifier`, `fndsa1024_verifier`, each kind's probe outcome and path
  (`precompile <address>` or `solidity`) and `fndsa_precompile`.

**FP-10 (prices and caps).** The two prices come from the calibration (the L0/L1 plan's Task 30, the owner's grant of
2026-12-08 to run it), with the method the ML-DSA prices used (p99 against the `t_ecMul` reference, two passes, the larger),
extended:
- every timed call checks the exact expected word (1 or 0), not only that the call succeeded;
- the rows timed are a valid signature and FP-7's late-refusal rows, at a 32-byte message and at least three longer
  lengths up to 4 KiB; the base price is the worst row at 32 bytes; the per-word marginal cost is fitted over the lengths
  and compared with FP-2's 6 gas per word;
- the two Falcon passes have their own output files (a pass id in the name, never overwritten on the same day), and the
  larger figure per kind is the price, written into every set's schedule.
Until measured, no price exists and no schedule carries the keys. Caps: the Solidity path keeps 2,500,000 / 5,250,000; the
precompile path keeps the same caps until a measurement on the SCaaS testnet (`FndsaVerifier.verify` through the
precompile) sets lower ones with the margin policy of the ML-DSA caps (MD-11), each lowering passing FP-9's cap check. A
cap change moves the PQZ debit bound's figures of MD-13 for a Falcon holder: stated, re-measured, old → new.

**FP-11 (matrix and gas rows).** The matrix resolves each Falcon verifier by its named deploy field (never by position in
the book), asserts its `KIND()` and `PRECOMPILE()` against the deploy JSON, and asks it on the path the deploy chose. An
opposite-mode run flips `FNDSA_PRECOMPILE` itself (the `mldsaalt` group flips only the ML-DSA flag; the plan extends it or
adds a twin) and reports a skip per Falcon kind; a chain spec with one Falcon key only is one of its cases. On anvil the
precompile side is skipped by name. The precompile path's measured gas is published as the SDK's per-chain row keyed by
chain, registry address and signer kind ([CTR-UA-0065](../../contracts/accounts.md#CTR-UA-0065)); the unkeyed row stays
the Solidity figure, so an `off` registry on the same chain is never under-quoted. No gas figure in SDK code.

**FP-12 (what does not change).** The key and signature formats; `ua-rs`, `clientkeys` and every `ua-*`; the node's jobs,
allow-lists and guards; the UA registry's storage, entries and typehashes; the other families (each gets Falcon in its own
round, [ARCH-POS-0040](../../decisions/ARCH-POS-0040.md)).

**FP-13 (the same class in ML-DSA; controller call).** Three gaps found here exist in the built ML-DSA deploy and are fixed
in the same round, by the same rules: (a) `DeployBase`'s handoff derives the CREATE2 address from the handed-in
verifier's own `PRECOMPILE()` and never checks it against the chain's candidates (FP-9's candidate binding); (b)
`pq_verifiers.py`'s capped check forwards `cap + cap/63`, not the gas the registry forwards (FP-9's cap check); (c)
`pq_verifiers.py` maps a probe exception to "no" and `PqUA._answer` folds a failed call into a mismatch (FP-9's three
outcomes). Each fix with its red test and mutant.

**FP-14 (later registry generations).** A Falcon kind is **not** eligible for a verify-only carry
([CTR-UA-0062](../../contracts/accounts.md#CTR-UA-0062), [CTR-UA-0064](../../contracts/accounts.md#CTR-UA-0064)) in this
round: the deploy gate stays ML-DSA-only. PLANNED, with the evidence still missing: Falcon's edge-class list with pinned
end-to-end rows at the norm bound and at bound + 1; the differential probe against the plugin on the SCaaS testnet; a
verify-only wrapper that tells a failed call from `false` and falls back to the holder ([CTR-UA-0068](../../contracts/accounts.md#CTR-UA-0068)).
Until then a later generation over a Falcon holder forwards to the holder, as for any kind without a qualifying precompile.

## 3. Security

- **Soundness.** The precompile must accept exactly the set `FnDsa.sol` accepts. A wider set lets a forged signature
  authorize on a chain with the precompile and not on one without; a narrower set strands keys. FP-7's rows and its
  predicate-level controls, read by every implementation, and FP-3's own length and header checks are the guard; the norm
  bound is `≤` on both. Source reading in review round 1 found no acceptance-set difference between `FnDsa.sol` and
  falcon-rs 0.3.1's padded verify (headers, lengths, coefficient range, decoder, padding, SHAKE order and rejection, norm).
- **Which backend a registry trusts.** A verifier's immutable binds a registry forever, so the backend is chosen from the
  chain profile, never from what a candidate answers (FP-9): two probe rows are a liveness check, not a conformance test.
- **Continuity.** A precompile a verifier is bound to stays (FP-4); a dropped key refuses the node, not the signatures.
- **Consensus.** Every node must return the same word. The library is pinned by SHA-256, checked before its first Falcon
  call, and loaded from the hashed bytes; the verify is integer-only; `FnDsaKat` refuses a node whose library answers
  differently; an internal error code is a fault, not a word (FP-3). A fault exits the node (exit 120) instead of
  returning a word another node might not return.
- **Denial of service.** An invalid input can do the full work (falcon-rs absorbs the message before decoding the
  signature body, and a well-encoded signature over another message reaches the norm check), so the price is the worst
  measured row, valid or not, and the per-word charge is checked against the measured slope (FP-10). No input can panic
  the library (FP-8).
- **No secrets.** Verification reads public data only; no constant-time requirement; [ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)
  does not apply (nothing is decrypted).
- **Code provenance and build.** falcon-rs 0.3.1 was read by Fable on 2026-11-26 (`docs/audit/audited/vendor-falcon-rs.md`;
  0 P0, 0 P1, 3 P2, 9 P3); that read is not an audit round and does not cover 0.4.0's own code or this use. Both packages
  are git-ignored and installed by `scripts/vendor.sh`; every clean build of the library (FP-15) installs and checks them at
  their pins. The export and the shell are **UNAUDITED** until an AI audit round covers them at their commit
  ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)).

**FP-15 (clean builds).** The library's clean builds (`build-image.sh`'s `FFI_REV` archive, `ffi-hashes.sh`, the
Dockerfile's Rust stage and its allow-list, the `pqz-gate.yml` full gate) install and check the `core` vendor group
(`scripts/vendor.sh install core` then `check`) before building, with the lockfile updated in the same commit; the
archived-source build of the export is exercised before the Merkle plan's Task 8, because Task 10 pins the four
libraries built from Task 8's commit.

## 4. Tests and mutants

- Rust (`pqz-ffi`): every `wire` row through the export, its expected word; a length or header refusal makes zero library
  calls (the seam counts them) and a valid control makes one; each falcon-rs return class through a seam (success, FORMAT,
  BADSIG ⇒ words; SIZE, BADARG, INTERNAL, an unknown code ⇒ the fault status); a panic in the seam ⇒ the fault status; the
  norm-predicate controls of FP-7. Mutants: `≤` → `<` (killed by the equality control), a skipped header check and a
  skipped length check (killed by the call count), an error code mapped to a word, the per-set length table swapped.
- C# (`Nethermind.Pqz.Test`): the 32-byte output on every `wire` row; a short input ⇒ 0; the price at 0, 32 and 33
  message bytes; a schedule before a key's activation ⇒ address absent and `ulong.MaxValue`; a non-positive key ⇒ start-up
  refusal; a later schedule dropping an activated key ⇒ `FNDSA_KEY_DROPPED`, each key independently, across a timestamp
  transition; a wrong library pin ⇒ `PQZ-REFUSE` with zero Falcon calls; a `FnDsaKat` mismatch ⇒ `PQZ-REFUSE`; a fault
  status ⇒ `NodeFault`. Mutants: the zero word on fault, the per-word term dropped, the KAT before the pin, the keep check
  skipped.
- forge: `Falcon.verify` on every `wire` row and the norm-predicate controls; `FndsaVerifier` on every `ua` and `typed`
  row with a test precompile at the candidate address (a test contract with FP-2's interface over `Falcon.verify`): the
  probe passes and fails as specified, a wrong probe length ⇒ Solidity, the precompile path returns its word, a reverting
  or wrong-length answer ⇒ false. Mutants: the probe's exactness, the fixed split skipped on the precompile path,
  `callBool`'s length check.
- Deploy: `off` with a verifier env ⇒ refused; a verifier naming an unlisted backend that passes both probes ⇒
  `FNDSA_PRECOMPILE_UNLISTED`; a probe `error` ⇒ `FNDSA_PROBE_FAILED`; an absent outcome in `on` ⇒ refused; a cap too low ⇒
  `FNDSA_CAP_SHORT`; the deploy JSON fields. The same three for ML-DSA (FP-13). e2e on the local Nethermind copy
  (`pqz-core/nethermind/chain/copy.sh`): both kinds register and verify on the precompile path after the activating block
  and, in the opposite-mode run, on the Solidity path.

## 5. Where it is built

In the Merkle hash plan's round, on `pqz-anonymity-build`; the plan's revision names the tasks. The order the gate rule
forces ("gate once, on the final core tree"): the Rust export, FP-7's generator and file, FP-8's target and FP-15's clean
build inputs change `ffi/src` and the files the gate reads, so they land in Part A, before its Task 8; the C# shell, the
schedule keys, the keep check and `FnDsaKat` in Task 9; the calibration's inputs (FP-10's rows and pass outputs) in Task 11;
FP-6, FP-9, FP-11 and FP-13's contract and deploy side after Task 9 (contract suites at the default set and the
set-sensitive tests at the other three, AGENTS.md); the prices in the owner's run (Task 30, two Falcon passes); docs in
Task 14.

Docs the build updates: [core-l1](2026-12-05-core-l1.md) §2 (a Falcon section beside ML-DSA) and §4;
[pq-zero-knowledge](../../contracts/pq-zero-knowledge.md) §9.2 (the plugin's precompiles); accounts CTR-UA-0023,
CTR-UA-0040 and CTR-UA-0069 (Changes); `docs/networks/evm.md` §3 and NET-EVM-0015 (the addresses, the prices, the keep
commitment); this directory's README (the row under L1 verification).

## 6. Open, for the owner

1. **EIP-8052.** Not followed. It is a draft (2025-10-17), Falcon-512 only, split into a hash-to-point call (input
   `m ‖ salt ‖ compressed s2`, output the 896-byte challenge) and a core call (input the signature, a 896-byte key form and
   the challenge, output 1 on success and no data otherwise; malformed input burns the supplied gas), with a strict `<`
   bound. FP-2 keeps the reference semantics of `FnDsa.sol` and the ML-DSA precompiles' one-call, 32-byte-word shape.
   Support for a finalised EIP-8052 would be an adapter in `FndsaVerifier` over its two calls, after a fresh equivalence
   decision against its final text (the equality row included, which a strict `<` refuses).
2. **Addresses** `0x…5caa0015` / `0x…5caa0016`: the next free ones in the plugin's range.
3. **Caps on the precompile path**: kept at the Solidity caps until measured (FP-10). Confirm, or name interim figures.
4. **Own addresses, not an op of the `PQZ` precompile.** Falcon could be a new op (16) of `0x…5caa0f01`; FP-2 gives it
   its own addresses instead: Falcon does not depend on the PQZ parameter set, and the ML-DSA precompiles and the EIPs
   place one verify per address. No EVM opcode is added either way.
5. **FP-13**: the ML-DSA fixes in this round. Confirm, or move them to a round of their own.

## 7. Revision 1, after the Codex review round 1 (2026-12-08)

Reports `codex-KA.md` and `codex-PCX.md` (outside the repository); every P1 and P2 verified by a fresh Codex session
(ARCH-POS-0037). Applied: candidates from the chain profile and their binding at the handoff (A-1, C-1 → FP-9, FP-13); the
keep rule (A-2, P-1 → FP-4); the return-code mapping (A-3, P-3 → FP-3); calibration over late refusals and lengths, exact
words, pass outputs, deploy after activation (A-4, P-2, X-4 → FP-9, FP-10); the cap check at the registry's forwarded gas
(A-5, C-2 → FP-9, FP-13); the start-up order (A-6, P-4 → FP-5); later generations (A-7 → FP-14); clean builds with the
vendored crates (A-8, X-3 → FP-15); the norm-equality control (K-1 → FP-7); entry points per row and the probe rows (K-3,
X-1 → FP-7); the three probe outcomes (C-3 → FP-9, FP-13); gas rows keyed by registry (C-4, wording → FP-11); P3s: decoder
controls (K-2), library call counts (K-4, X-2), EIP-8052's description (K-5 → §6), the fuzz length (P-5 → FP-8), the
matrix per Falcon kind (C-5 → FP-11).
