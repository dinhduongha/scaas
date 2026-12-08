# Spec: Falcon (`fndsa512`, `fndsa1024`) on the EVM, precompile or Solidity

2026-12-08. Status: **SPECIFIED**, nothing built. Everything cryptographic is **UNAUDITED**. Revisions 1 to 6 were
written by Opus (§0 item 3, the owner's exception to [ARCH-POS-0036](../../decisions/ARCH-POS-0036.md) for this spec);
revision 7 is written by Fable, as ARCH-POS-0036 states. The revisions, all of the same day, apply the Codex
review rounds 1 to 5 (round 5 in two parts) and two Fable rounds (§7 names each round's reviewer; the findings are
verified under [ARCH-POS-0037](../../decisions/ARCH-POS-0037.md) by a fresh Codex session or a fresh Fable agent, as §7
records per round); the spec also carries the fixes to the built ML-DSA verify deploy (FP-13) and the refusal of its Draft
and verify-only paths (FP-16). Rule ids here are local (`FP-n`); the build turns them into Changes of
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
4. The gaps the Falcon review found in the built ML-DSA deploy and schedule (FP-13; FP-16 by item 6) are handled **in the
   same round and in this one spec** ("all of it is signing"), not split into a round or a spec of their own.
5. **An activated PQ verify precompile's price never rises** (ML-DSA 44, 65, 87 and Falcon, FP-4): a verifier's cap is
   fixed in an immutable registry, so a higher price could strand its holders. A measurement that finds a price too low
   goes to the owner.
6. The ML-DSA **Draft-candidate probing and the verify-only carry are refused by name in this round** (FP-16); their
   redesign comes later. The reviews of revisions 1 to 4 kept finding gaps in them, and no chain uses them.

Not ruled, recorded as the controller's calls (the owner may override each): no SLH-DSA precompile (its Solidity verify is
0.79 M, hash-only, already on the SHA-256 precompile `0x02`); the layout of FP-2, not EIP-8052's (§6 item 1); the
addresses of FP-2 (§6 item 2); the deploy set of the forge matrix carries `FNDSA_PRECOMPILE=off` beside
`MLDSA_PRECOMPILE=off`, so a set label fixes both flags (FP-11; it extends what the two set labels of the owner's
ruling of 2026-11-16 mean).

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
  The charge must cover every measured row at its own length (FP-10); if it does not, the figures go to the owner before
  any schedule carries a price.

**FP-3 (the implementation).** The verdict is computed in Rust, in the plugin's native library `libpqz_ffi.so` (the one
library the plugin pins, hashes and loads from a sealed anonymous file, `Native.cs`), through one new C ABI export. The
Rust side:
- uses the vendored falcon-rs 0.4.0 with feature `round3`, i.e. the falcon-rs 0.3.1 tree it re-exports (the code the
  signer `ua-rs` uses; `vendor/falcon-rs-0.4.0.VENDORED.md`), and calls its padded-signature verify `falcon_verify`. The
  dependency's features are pinned in `pqz-ffi`'s manifest (`default-features = false` and exactly the features the
  signer `ua-rs` enables, `round3` and `fpemu`, so the verify code is the code the signer's tests exercise) and checked
  by a test that reads the resolved feature set;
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

The C ABI has exactly three legal statuses: verdict 0, verdict 1 and fault (the values by the plan, as `core-l1` §2 fixes
the existing export's). The C# shell (`FnDsaPrecompile.cs` or a sibling of `MlDsaPrecompile.cs`) maps verdict 0 and 1 to
the 32-byte word; **any other value**, the fault status included, is a fault (FP-5), never a word. Beyond that the shell
holds the address, the schedule's price and the fault boundary; it adds no cryptography of its own.

**FP-4 (the schedule, the keep rule, the genesis guard).** Two optional keys per `engine.Pqz` schedule, `fndsa512Gas` and
`fndsa1024Gas`, as `mldsa87Gas` is optional: before a key's first schedule its address is out of the precompile set
(`PqzReleaseSpec`) and priced as no schedule prices it (`ulong.MaxValue`). Each value is a positive integer, refused at
start-up otherwise. The keys belong to every set's schedule alike: Falcon does not depend on the PQZ parameter set.
`add-schedule.py` writes them (`--fndsa512`, `--fndsa1024`) from FP-10's figures, never an estimate.
- **Keep**, on every chain (one rule; the plugin needs no input on the chain's commitment): once a schedule carries a
  key, every later schedule carries it. The plugin refuses at start-up a chain spec that drops an activated key, by name
  (`PQ_KEY_DROPPED <key> <timestamp>`), also on a restart whose head is already past the transition, as it checks the
  continuity of the activated pool ops (`PqzChainSpecEngineParameters.cs`); `add-schedule.py` refuses to write one. Each
  key is checked on its own; `mldsa87Gas` takes the same rule (FP-13). `PQ_KEY_DROPPED` is the diagnostic of the three
  optional keys (`mldsa87Gas`, `fndsa512Gas`, `fndsa1024Gas`). `mldsa44Gas` and `mldsa65Gas` are required fields of
  every schedule: a schedule without one is refused when the chain spec is deserialized, as today, by the
  required-field failure, before the continuity check runs; that refusal is their keep rule.
- **No rise** (§0 item 5), on every chain: a later schedule's price for an activated key is at most the earlier one, for
  `mldsa44Gas`, `mldsa65Gas`, `mldsa87Gas`, `fndsa512Gas` and `fndsa1024Gas` alike. The plugin refuses a rise at start-up
  (`PQ_PRICE_RAISED <key> <timestamp> <old> <new>`); `add-schedule.py` refuses to write one. A lower price is allowed. No
  inventory of registries is needed: an installed cap that fits a price fits every later one.
- **Genesis guard.** Both chain-spec writers (`patch-chainspec.py`, `add-schedule.py`) and the plugin refuse it. A
  genesis allocation at `0x…5caa0015` or `0x…5caa0016` is refused, as one at the ML-DSA addresses:
  account code there would run before the precompile activates. `patch-chainspec.py` refuses to write it, and the
  plugin refuses a chain spec holding it at start-up (`PQ_ALLOC_RESERVED <address>`), so a chain spec written by hand is
  caught too.
- **What "activated" means.** The rules read the chain spec's schedules in timestamp order, the whole list, whatever the
  head: a key is activated from the first schedule that carries it; every later schedule is checked against the one
  before it. A chain spec that breaks a rule anywhere in its list is refused, before and after the transition alike.
- **Existing chains.** The repository's SCaaS testnet chain spec raises `mldsa44Gas` (49,000 → 59,000) and `mldsa65Gas`
  (68,000 → 100,000) at its second schedule, so the plugin that enforces these rules cannot start on it. That plugin
  image is deployed only with a testnet reset the owner approves, whose genesis schedule carries the calibrated ML-DSA
  prices from the start; the reset recipe (`chain/RUNBOOK.md`) and `add-schedule.py --check`, which today expects that
  rise, change with it. The live testnet keeps its current image until then.
- **Where the calibrated prices enter.** The task that lands the no-rise check (the Merkle plan's Task 9, with FP-13
  (e)) edits the genesis schedule (timestamp `0x0`) of `chain/engine-pqz.json` and of its four
  `engine-pqz-provisional-<set>.json` siblings: `mldsa44Gas` 49,000 → 59,000, `mldsa65Gas` 68,000 → 100,000,
  `mldsa87Gas` absent → 135,000 (the calibrated figures of 2026-11-15, `add-schedule.py`), old → new in the commit,
  never in a later schedule. The archived reset-5 record (`runs/2026-11-16-testnet-reset5-engine-pqz.json`) is not
  edited. The test that pins the first schedule to it
  (`Engine_pqz_json_is_reset5_relabelled_to_the_set_ids_at_the_same_prices`, `SpecTests.cs`) moves in the same commit,
  old → new: from "every field but `pqz` equal to the archive" to "the archive with exactly these three ML-DSA
  changes, every other field equal". For these three fields, and only for them, this supersedes "at the same prices"
  of core-l0 owner ruling (4) (that test's summary), under §0 item 5: the no-rise rule leaves the genesis schedule as
  the only place the calibrated prices can enter. The Merkle plan's Task 13 (one new schedule copied from the
  preceding one) then carries them forward, and its pinned figures move to these.
- **The provisional files' generator.** `chain/provisional-rows.py`, which writes the `engine-pqz-provisional-<set>.json`
  files, carries every optional PQ key of its source schedule (`mldsa87Gas`, `fndsa512Gas`, `fndsa1024Gas`) into its
  output, value unchanged, and an absent key stays absent. The provisional check (`chain/check-provisional-ids.py`)
  reads their presence and values against the source schedule beside the row ids, so a regenerated file that lost a
  key is refused before a reset genesis is built from it. Test: the generator and the check with each key present and
  absent.
- **The Falcon keys** exist only after the owner's calibration
  (FP-10): they enter Task 13's new schedule as a first activation after genesis, and a genesis schedule only when a
  reset is built.

**FP-5 (start-up and faults).** The start-up order is fixed: the library's SHA-256 pin is checked first
(`SelfTest.CheckLibrary`), and only then is the Falcon export resolved and called. `FnDsaKat` then runs the start-up rows,
compiled into the plugin build (start-up reads no repository file):
- **Rows**, by id from FP-7's file, in this order, `fndsa512` then `fndsa1024`: one valid `wire` positive, one late
  refusal (a well-encoded signature over another message), the norm-equality row (accept), the norm bound + 1 row
  (refuse), one header refusal and one decoder refusal.
- Each row's 32-byte word must equal its expected word; the SHA-256 of the words concatenated in that order must equal a
  compiled-in constant. Any mismatch, fault or illegal status refuses (`PQZ-REFUSE`) before the precompile set is built
  and before any block executes. A backend answering 0 to everything for either degree fails (its positive and equality
  rows), and a test shows it.
- `PQZ-START` logs that hash beside the ML-DSA one. A wrong library pin refuses with zero Falcon calls (a test counts
  them). The managed ML-DSA known-answer check keeps its place; only the native Falcon check must follow the pin. The
  library's pin moves with the new export (the Merkle plan's Task 10 re-pins it).
- At run time: a verdict status gives the word; the fault status, an illegal status (FP-3) or any exception in the shell
  is a fault of this node, never a verdict: `PqzPrecompile.NodeFault`, with the whole operation (the output
  allocation included) inside that boundary, as ML-DSA's non-cryptographic exceptions. A fault returns no word. The
  node ends by the bounded-termination rule of [CTR-PQZ-0010](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0010)
  ("Termination is bounded"): exit code 120, or the exit watchdog's status (the runtime's abort status, 134 on Linux)
  when a diagnostic or shutdown handler blocks. An operator's monitor reads both.

**FP-6 (the contract side).** `FndsaVerifier` takes the ML-DSA verifier's shape:
- constructor `(kind, candidate, probeValid, probeInvalid)`; `PRECOMPILE` an immutable. `candidate == 0` builds the
  pure Solidity verifier (the probes must then be empty). A non-zero `candidate` **reverts** unless
  `PqUA.probe(candidate, probeValid, probeInvalid)` passes and both probes are exactly `PK + SIG + 32` bytes of this kind;
  it never falls back to Solidity, so the CREATE2 address of a precompile-backed verifier can never hold a software one
  (a creation before activation reverts and leaves the address free). `MldsaVerifier` takes the same rule (FP-13);
- `verify(keyData, message, sig)`: wrong `keyData` or `sig` length ⇒ false (the fixed split, for both paths); with a
  precompile, `PqUA.callBool(PRECOMPILE, keyData ‖ sig ‖ message)` (exactly 32 bytes equal to 1); without, `Falcon.verify`
  as today; `verifyPop` unchanged (the same `verify`).
- The message is the 32-byte `ua_msg`, as today (Falcon has no context string; `ua_msg` carries `TAG(kind)`).
- Nothing else in the registry changes: no new storage, no new entry, no typehash, no layout pin moves.
- `callBool` folds a failed call into `false`. That is right for the holder's own path (FP-4 keeps the precompile and its
  price within the cap); a verify-only carry in a later generation needs more and is refused this round (FP-16).

**FP-7 (the vectors).** One generated file, `smartcontracts/vectors/fndsa/verify.json` (name by the plan), the single
source the readers use: forge (`Falcon.verify` and `FndsaVerifier`), Rust (the export) and C# (the plugin's tests and
`FnDsaKat`'s embedded rows). The generator writes it; a hand edit is refused as for every vector file. Every row has an
id, names the entry point it exercises and its expected result:
- **`wire` rows** (raw `pk ‖ sig ‖ msg`, any message length): read by the Rust export, the C# shell and, in forge, by an
  adapter over `Falcon.verify` that returns 0 for a frame shorter than `PK + SIG` before slicing and passes every complete
  frame's three fields to `Falcon.verify`. The NIST KAT rows (messages of 33 to 330 bytes) are `wire` rows; so are the
  empty and a long message.
- **`ua` rows** (a 32-byte `ua_msg` from `ua-rs`): read by `FndsaVerifier.verify` on both paths (the Solidity path; the
  precompile path against FP-6's test precompile in forge and against the plugin in the e2e). One designated positive and
  its one-byte-flipped twin per kind are **the probe rows** FP-6 and FP-9 use, the same bytes in `script/pq_verifiers.py`
  and in Solidity.
- **`typed` rows**: wrong `keyData` or `sig` lengths through `FndsaVerifier.verify` (the caller's field boundaries, which
  the raw precompile cannot see); the raw framing (`L < PK + SIG`, one byte off at each split) as `wire` rows.
- **Decoder bounds end to end.** Rows built like the norm-bound rows, each on its own synthetic key
  (`h = (c − s1)·s2⁻¹` for the chosen `s2`, since `s1` is fixed by a key): one whose `s2` holds a coefficient of
  `|v| = 2047` (accepted), one encoding `2048` (refused at the decoder), and one encoding "−0" (refused at the decoder;
  this one may reuse the norm key), so that removing either decoder check changes a `wire` row's word.
- **Negatives**, each one change from a positive: each header byte; the public-key check by a coefficient congruent to a
  valid one but `≥ q` (it must fail at the decoder, not at the norm); `|v| = 2047` accepted and `2048` refused at the
  decoder; a "−0"; a set bit after the last coefficient; a non-zero padding byte; a flipped salt byte; a flipped message
  byte. A decoder negative is kept only with evidence that removing that check changes its result (the decoder-level
  controls of `FnDsa.t.sol` are the model).
- **The norm bound, end to end.** Per degree, a `wire` row at exactly `⌊β²⌋` (accept) and one at `⌊β²⌋ + 1` (refuse),
  built on a synthetic public key: fix the salt and message, compute `c = HashToPoint(salt ‖ msg)`, take `s2 = 1` (the
  constant polynomial), choose centred `s1` with `‖s1‖² = T − 1` for the target `T` (sums of squares of coefficients
  within range), and set `h = c − s1 mod q`, so that `s1 = c − s2·h`; `h` encodes canonically and `s2` fits both padded
  formats. The generator records each row's computed norm, checked independently of the verifiers. Every reader replays
  them; the `≤` → `<` mutant must fail on the equality row. The predicate-level controls (the norm step of `FnDsa.sol`
  through a test harness, falcon-rs's norm check as the export calls it, both at the bound and bound + 1) stay as well.
- **Timed rows**, generated with the rest before the Merkle plan's Task 8 and marked: per degree, valid signatures and
  late refusals at the message lengths of FP-10 (the empty message, 32 bytes, lengths on each side of a SHAKE256 rate
  boundary for `40 + msg`, and longer ones up to 4 KiB), with signatures whose hash-to-point draws differ. FP-10 times
  them by id; nothing is added to the file after Task 8.

**FP-8 (fuzz).** A target in `pqz-core/fuzz` over the export: any input, no panic, a 0 or 1 verdict, the same verdict twice.
Its maximum input length covers the longest full input (1,280 + 1,793 + a message, at least 4 KiB), and its corpus is
seeded with FP-7's rows, so the runner's default `-max_len=512` (below the 1,563-byte minimum full input) is not used. The
run's evidence shows, per kind, a 1 verdict and a refusal after the header checks.

**FP-9 (deploy).** A deploy flag `FNDSA_PRECOMPILE=on|off` (default `on`; no codegen), the ML-DSA flag's twin:
- `on`: each Falcon kind uses the precompile where FP-9's checks pass, else Solidity; `off`: Solidity everywhere, and an
  `FNDSA512_VERIFIER` / `FNDSA1024_VERIFIER` env is refused by name.
- **Candidates** ([CTR-UA-0069](../../contracts/accounts.md#CTR-UA-0069)). The chain profile (`chain-uids.json`) lists,
  per own precompile, its address and the timestamp of the schedule that activates it, and whether the chain keeps its
  own precompiles (NET-EVM-0015 gains `0x…5caa0015` for `fndsa512` and `0x…5caa0016` for `fndsa1024` on the SCaaS
  chains). A Falcon candidate is a listed own precompile **on a chain that keeps them**, or a Final EIP address with this
  interface (none exists). EIP-8052's addresses are never candidates: its interface differs (§6 item 1). A chain whose
  profile lists no Falcon precompile, or does not keep its own, gets Solidity for the kind, whatever answers at
  `0x…5caa0015`.
- **Both deploy stages derive the candidate independently** from the profile and the kind: `script/pq_verifiers.py`
  probes only it, and `DeployBase` requires a handed-in verifier's `PRECOMPILE()` to equal it and the verifier's address
  to equal this build's CREATE2 of `FndsaVerifier(kind, that candidate, the probe rows)` with `DEPLOY_SALT`; a verifier
  naming any other backend is refused by name (`FNDSA_PRECOMPILE_UNLISTED`), even if it passes both probes.
- **Each kind's probe outcome is one of three**, carried from the chain step to `DeployBase` (the deploy JSON or a named
  env per kind):
  - `none`: no candidate for the kind, or the probe block's timestamp is before the candidate's listed activation. No
    call is made. Solidity.
  - `match`: the candidate is active and answers both probe rows exactly. The handed-in, checked verifier is required.
  - `error`: anything else, i.e. an RPC failure, a failed call, an empty or wrong-length answer from an address the
    profile lists as active, or a mismatch. The deploy refuses by name, `FNDSA_PROBE_FAILED <kind> <reason>`.
  Never a silent fall back to Solidity. A schedule with one Falcon key active
  gives one `match` and one `none`; a test runs that through the deploy entry point and checks both immutables.
- **Every entry point, and an absent outcome.** The generation-1 registry deploy (`DeployBase._deployUARegistry`) is
  reached by `deploy.sh evm` (`Deploy.s.sol`), which runs the chain step, and without a chain step by `deploy.sh
  hedera` (`DeployHedera.s.sol`), the matrix's throwaway registry (`MldsaAlt.s.sol`), the standalone PQZ e2e
  (`script/pqz/e2e.py`) and forge's deploy harness. In `on` mode, where no outcome is handed in for a kind,
  `DeployBase` derives it itself from the profile and its own fork's block, the computation of the stale-`none` check
  below: no candidate for the kind, or a candidate before its listed activation, is `none` and installs Solidity
  ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)); a candidate active there refuses by name
  (`FNDSA_PROBE_ABSENT <kind>`), since only the chain step can qualify a precompile. Test: an unlisted profile through
  `deploy.sh hedera` at the default flag installs both Solidity verifiers; a listed, active candidate with no outcome
  refuses. ML-DSA's outcomes take the same rule (FP-13 (d)).
- **Reads** ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)): the deploy takes the chain's node list. Each probe reads
  at one pinned block (number and hash), so all its calls see one schedule; a failover restarts the whole read on the
  next node; under the majority option the complete answers are compared at the same block hash.
- **The cap check.** Before the path is published, the chain step calls the deployed verifier on the probe rows, through
  each entry the registry calls on a verifier (`verify` and `verifyPop`),
  with exactly the gas the registry forwards to a verifier (the kind's cap, `UAStore`'s forwarding, not `cap + cap/63`),
  at a block that contains the verifier, and requires the words 1 and 0 from each. A shortfall refuses by name
  (`FNDSA_CAP_SHORT <kind> <needed>`), with the measured need. The cap checked is the one the registry being installed
  carries: before registry broadcast `DeployBase`'s step runs the check again on the real chain at that exact cap, also
  when the wrapper already exists or a saved `match` is reused, so a wrapper qualified under a larger cap never passes a
  smaller one (a price never rises, FP-4, so a cap that passes stays sufficient). ML-DSA takes the same check (FP-13 (c)).
  Test: the same wrapper and saved `match` reused with only the registry cap lowered below the need ⇒ refused.
- **What is refused when.** The chain step checks the profile, every kind's candidate and every kind's probe outcome
  before its first transaction. The wrapper checks (`PRECOMPILE()`, the cap) and `DeployBase`'s repeated checks (the
  stale `none`, the binding, the cap at the installed value) run after wrappers may be mined; every one of them runs
  before the registry broadcast, so a refusal there leaves at most mined wrappers, never an installed registry, a book
  entry or a published path. Test: two kinds, the first wrapper mined, the second kind's `none` stale ⇒ no registry,
  no book.
- forge's EVM has no such precompile, so the precompile-backed verifiers are built on the chain (CREATE2 with
  `DEPLOY_SALT`, as for ML-DSA) only after a mined block has activated the kind's key; the step reads the verifier's
  `PRECOMPILE()` before recording anything.
- **A handed-in `none` is checked.** Before broadcast `DeployBase` recomputes, from the profile and its own fork's
  block, whether the kind has a candidate and whether it is active; a `none` for a candidate active there refuses
  (`FNDSA_STALE_NONE <kind>`). ML-DSA's own candidates take the same check (FP-13 (d)); Draft candidates are refused
  (FP-16). The guarantee holds at the simulation's fork block: a deploy planned before an activation that lands before
  its registry batch keeps Solidity for that kind, which is a valid outcome (FP-1; what `FNDSA_PRECOMPILE=off`
  installs); an operator who wants the precompile deploys after the listed activation.
- **The local e2e** (`pqz-core/nethermind/chain/copy.sh`) has its own genesis, so no checked-in profile matches it. Only
  this e2e may supply a profile; production deploys read `chain-uids.json` by chain id and block-zero hash and nothing
  else. The e2e writes, at run time and outside the repository, a test profile keyed to the copy's block-zero hash and chain id that
  lists the two Falcon addresses with their activation, checks the precompile path with it, and checks the Solidity path
  on the same copy with the listing left out.
- The deploy JSON records `fndsa512_verifier`, `fndsa1024_verifier`, each kind's probe outcome and path
  (`precompile <address>` or `solidity`) and `fndsa_precompile`.

**FP-10 (prices and caps).** The two prices come from the calibration (the L0/L1 plan's Task 30, the owner's grant of
2026-12-08 to run it), with the method the ML-DSA prices used (p99 against the `t_ecMul` reference, two passes), extended:
- the rows timed are FP-7's timed rows, by id; every timed call checks the exact expected word (1 or 0), not only that the
  call succeeded;
- in each pass, every row's p99 (as gas against the reference) is compared with FP-2's charge at that row's exact length,
  `base + 6 · ⌈msg / 32⌉`: the base price is the smallest base that covers every row of both passes;
- separately, the marginal cost: per degree and per row class (valid, late refusal), the least-squares slope of p99 gas
  over message words, on the rows of at least 1 KiB, must not exceed 6 per word (the interface accepts messages longer
  than the corpus). A larger slope is a shortfall, reported to the owner with the rows before any price is written; the
  checker's test feeds it a synthetic timing set that passes the base calculation and must fail the slope check. Each
  fitted class (degree or level, row class, pass) holds rows at two or more distinct qualifying word counts; a missing,
  degenerate or non-finite fit refuses before any price is written (test: repeated lengths only ⇒ refused);
- the two Falcon passes have their own output files (a pass id in the name, never overwritten on the same day); the price
  per kind is written into every set's schedule;
- a calibration pass, with or without arguments, writes only its run directory. `chain/engine-pqz.json` changes only
  through the reset step or the append step (`add-schedule.py`); `calibrate.sh`'s copy of a pass's one-schedule output
  over it goes. Test: a full pass leaves a two-schedule `chain/engine-pqz.json` byte-identical.
Until measured, no price exists and no schedule carries the keys. Caps: the Solidity path keeps 2,500,000 / 5,250,000; the
precompile path keeps the same caps until a measurement on the SCaaS testnet (`FndsaVerifier.verify` through the
precompile) sets lower ones with the margin policy of the ML-DSA caps (MD-11), each lowering passing FP-9's cap check. A
cap change moves the PQZ debit bound's figures of MD-13 for a Falcon holder: stated, re-measured, old → new. A registry
deployed before the measurement keeps the interim cap for good (its cap is immutable): it pays more gas headroom, never
fails for it. Inside the registry a verifier call never starves (the registry holds the cap before the call). An outside
caller that forwards too little gas gets an inconclusive result: `false` from the precompile path when the wrapper still
has gas to return, a revert when the outer call runs out (the Solidity path reverts); neither is a verdict on the
signature.

**FP-11 (matrix and gas rows).** The matrix resolves each Falcon verifier by its named deploy field (never by position in
the book), asserts its `KIND()` and `PRECOMPILE()` against the deploy JSON, and asks it on the path the deploy chose. An
opposite-mode run flips `FNDSA_PRECOMPILE` itself (the `mldsaalt` group flips only the ML-DSA flag; the plan extends it or
adds a twin) and reports a skip per Falcon kind; a chain spec with one Falcon key only is one of its cases. On anvil the
precompile side is skipped by name. The precompile path's measured gas is published as the SDK's per-chain row keyed by
chain, registry address and signer kind ([CTR-UA-0065](../../contracts/accounts.md#CTR-UA-0065)); the unkeyed row stays
the Solidity figure, so an `off` registry on the same chain is never under-quoted. A keyed row is published only when
the named registry's `verifierOf(kind)`, read on chain, equals the measured wrapper; a difference refuses the row by
name. Test: two registries on one chain and a book entry that crosses them ⇒ no row. No gas figure in SDK code.

**The forge groups and the deploy sets** (the controller's call, §0). forge's EVM cannot execute a precompile-backed
verifier, and the forge matrix registers the Falcon vector UAs in its own EVM (`script/onchain/Misc.s.sol`). So the set
the forge matrix runs against (`mldsa-off`) is deployed with `FNDSA_PRECOMPILE=off` as well: a set label fixes both
flags (`mldsa-off`: both `off`; `mldsa-on`: both `on`), and the set check (`deploybook.py set-check`, `deploy.sh`)
binds both, refusing a deploy whose `FNDSA_PRECOMPILE` differs from its label's. The precompile path's Falcon
registrations run by real transactions on the other set (`mldsa-on`), as its ML-DSA ones do. One fresh-registry
positive per degree stays in each: in the forge group on the Solidity set, by a real transaction on the precompile
set. `docs/networks/evm.md`'s deploy-set text says the same.

**FP-12 (what does not change).** The key and signature formats; `ua-rs`, `clientkeys` and every `ua-*`; the node's jobs,
allow-lists and guards; the UA registry's storage, entries and typehashes; the other families (each gets Falcon in its own
round, [ARCH-POS-0040](../../decisions/ARCH-POS-0040.md)).

**FP-13 (ML-DSA, the generation-1 path; owner 2026-12-08, §0 item 4).** The gaps below exist in the built ML-DSA deploy
and schedule and are fixed in this round, by the Falcon rules named, each with its red test and mutant:
- (a) the handoff: `DeployBase` derives the CREATE2 address from the handed-in verifier's own `PRECOMPILE()` and never
  checks it against the chain's candidates (FP-9's binding);
- (b) the candidates everywhere: `pq_verifiers.py`, `DeployBase`'s selector, the real-chain probe
  (`PqPrecompileProbe.sol`) and the standalone PQZ e2e
  (`script/pqz/e2e.py`, which builds a generation-1 registry against fixed addresses) each build the ML-DSA candidates
  themselves. One ordered eligible list per kind, derived from the profile by CTR-UA-0069 for both
  deploy stages, is the only source; the selected address is carried through the handoff and checked against the
  independently derived list. The standalone e2e uses the same selection with an explicit run-time test profile, and a
  missing listing selects nothing; its run without a listing uses the production cache path and its caps (4,250,000 /
  5,950,000, MD-11, not a fixed 200,000), caches every key part, and passes only when registration and an authorization
  complete through the resulting registry at both levels. Tests: an unlisted SCaaS address refused; the e2e without a listing on the cache path;
- (c) the cap check: `pq_verifiers.py` forwards `cap + cap/63`, not the gas the registry forwards, and the consuming
  stage never rechecks at the cap it installs (FP-9's cap check, both stages, on `verify` and `verifyPop`);
- (d) the probe outcomes, per candidate and folded per kind over the ordered list (a candidate before its activation is
  skipped, an active mismatch or a failed call stops the deploy, the first match wins; Draft candidates are refused,
  FP-16):
  `pq_verifiers.py` maps a probe exception to "no" and `PqUA._answer` folds a failed call into a mismatch. Once the
  outcomes are carried, an entry point without a chain step takes FP-9's rule ("Every entry point, and an absent
  outcome"): `DeployBase` derives `none` itself, and an active candidate with no outcome refuses;
- (e) the keep and no-rise rules for every ML-DSA key (FP-4), including a restart past the transition;
- (f) the reads: the ordinary verifier deploy passes one endpoint and reads `latest` repeatedly, and `DeployBase`'s
  real-chain reads (the repeated cap check, the stale-`none` check, `PRECOMPILE()`) read `latest` on one endpoint; all
  of them take FP-9's reads (a node list, one pinned block, the whole read restarted on failover);
- (g) the constructor: `MldsaVerifier` with a non-zero candidate reverts when its probe fails (FP-6);
- (h) the calibration: the ML-DSA timed rows are wire rows with their exact expected words **for the empty context the
  precompile uses** (the external vectors' validity flags hold for their own non-empty contexts and are not reused); per
  level a genuine positive and a late refusal; every timed call checks the word; an all-zero backend fails the
  calibration before any schedule is produced; FP-10's per-row and slope checks apply.

**FP-16 (ML-DSA, the Draft candidates and the verify-only carry: refused this round; owner 2026-12-08, §0 item 6).** Two
built paths of CTR-UA-0069 and CTR-UA-0064 that no chain uses today (no profile sets `probe_draft_precompiles`, no
verify-only generation is deployed) have gaps the reviews found and did not converge on: a pinned edge-class corpus
that an ordinary FIPS 204 signer cannot produce (the `‖z‖∞` boundary), size-bounded probes and constructors (a form-1
ML-DSA-87 probe row exceeds some chains' init-code limit), a candidate fold per key form, a form-1 differential through
`verifyCached` that needs the holder's authenticated cache, and per-node complete reads under a strict majority. In
this round both paths only **refuse by name**, before any transaction:
- A profile with `probe_draft_precompiles` gets `DRAFT_PROBE_UNAVAILABLE` from both deploy stages and the real-chain
  probe; Draft addresses are never probed. This check runs first, so it replaces the existing
  `DRAFT_PROBE_UNCONFIRMED` path. The operator's remedy: remove the flag from the profile.
- The carry is asked for only by a non-empty `gen_verify_only` in the deploy book, by `pq_verifiers.py verify-only`
  and by `pq_verifiers.py differential`; each gets `VERIFY_ONLY_UNAVAILABLE` with zero sends. The remedy: remove the
  entries. A later-generation deploy without them proceeds and forwards every Falcon and ML-DSA kind a predecessor
  holds to its holder, as any such kind without a qualifying precompile, also where the chain has an eligible own
  backend. The kinds a later generation carries in full by their own rules (`msig`, `0x0142`) are not touched by this.
- **The outer command checks first.** `deploy.sh evm` runs the ordinary `pq_verifiers.py` step, which can send a
  wrapper by CREATE2, before the script that reads the book. So `deploy.sh evm` itself checks both refusals before
  that step, in this order: the profile's flag (`DRAFT_PROBE_UNAVAILABLE`), then the book named by `UA_GEN_BOOK`
  (`VERIFY_ONLY_UNAVAILABLE`). The checks inside `pq_verifiers.py` and `DeployBase` stay.
- **No kind is carried verify-only this round, Falcon included**: a later generation over a Falcon holder forwards to
  it. Falcon has no Draft candidates at all (FP-9).

The code stays (backup, not deleted). The redesign, in a later round (a Final ML-DSA EIP or the owner's word), owes: the
gaps above; the `MldsaVerifyOnly` constructor that never reverts on a failed probe; and for Falcon, its edge-class list
with pinned rows (FP-7's norm-bound rows are a start), the qualification differential on a local client with the
precompile, the target chain's deploy-time differential probe, and the existing split of work of
[CTR-UA-0068](../../contracts/accounts.md#CTR-UA-0068) (the wrapper's gas-limited alive check signalling
`PqNoAnswer()`, the registry's call of the holder's path with its authorization context). The documented rules
(CTR-UA-0064, CTR-UA-0069) gain a Change saying the paths are refused until then, and `docs/networks/evm.md`'s runbook
steps for them and the audit prompt that names them say the same.

Tests: each refusal through each entry point, with zero transactions sent; each refusal through `deploy.sh evm` on a
chain where a wrapper is missing and would otherwise be sent (a fresh `DEPLOY_SALT`), counting zero sends, and with
both conditions present the Draft refusal is the one named; a book with `gen_verify_only` refused, the
same deploy without it proceeding and forwarding, on a chain with an eligible own backend; a later generation over an
ML-DSA holder and over a Falcon holder forwards to it. The existing tests that pin the refused behaviour
(`test/ua/UADeploy.t.sol`, `test/helpers/DeployHarness.sol`, `script/test_pq_verifiers.py`) become refusal tests; the
code they exercised keeps its unit tests behind a test-only seam, so the backup stays tested.

**FP-15 (clean builds and the release).** Every clean build that resolves the new dependency installs and checks the
`core` vendor group (`scripts/vendor.sh install core` then `check`) first: `build-image.sh`'s `FFI_REV` archive,
`ffi-hashes.sh`, the Dockerfile's Rust stage and its allow-list, the `pqz-gate.yml` full gate and the merge-blocking `pqz`
job of `ci.yml`. Every lockfile that resolves it (`pqz-ffi`'s and any consumer's, `fresh-proofs` included, built with
`--locked`) is updated in the same commit. Clean builds are exercised before the Merkle plan's Task 8,
because Task 10 pins the four libraries built from Task 8's commit (which builds, below). The Falcon licence notice
(the vendored `LICENSE`) ships with the native library and in the plugin image, beside the existing notices; a check
reads the final image's files. Before Task 8 the evidence is the archived `ffi-export` stage and the locked
dependency-consuming stages (`fresh-proofs` included): the release image cannot pass then, since `build-image.sh`
checks the library against the committed per-set hash that Task 10 renews. After Task 10, with that pin check active,
the final node and calibration images are built and checked: library pins, embedded vector rows and licence files.
`FnDsaKat`'s rows are compiled into the plugin, so the plugin's build stage, the Docker
context's allow-list and the `FFI_REV` archive list carry `smartcontracts/vectors/fndsa/verify.json`.

**FP-17 (where the mutants of vendored code run).** The `≤` → `<` mutant and the decoder mutants live in the vendored
falcon-rs, which is git-ignored and may be a link shared by several work trees, so `mutant_guard.py`'s check against
`HEAD` cannot see them. They run on a private, disposable copy of the pinned sources: the copy is checked against the
pin before the mutation, the build points at the copy, and after the run the canonical `vendor/` tree is checked
against its pin again. The canonical tree is never edited.

**FP-18 (pins that move).** Each commit states old → new for every pin it moves: the CREATE2 addresses of the Falcon and
ML-DSA verifiers (their constructors change, FP-6, FP-13 (g)), the registry and deploy-book addresses that follow
them, the size baseline, the gas pins of the verify paths, the library pins (Task 10), `SELFTEST`-style digests of the
start-up checks, the first-schedule pin of `SpecTests.cs` and the genesis schedule's three ML-DSA fields it follows
(FP-4, Task 9), and `chain-uids.json`'s new profile fields (FP-9), which the client tests that read that file follow
in the same commit.

## 3. Security

- **Soundness.** The precompile must accept exactly the set `FnDsa.sol` accepts. A wider set lets a forged signature
  authorize on a chain with the precompile and not on one without; a narrower set strands keys. FP-7's rows (the
  end-to-end norm-bound rows included), read by every implementation, and FP-3's own length and header checks are the
  guard; the norm bound is `≤` on both. Source reading in review rounds 1 and 2 found no acceptance-set difference
  between `FnDsa.sol` and falcon-rs 0.3.1's padded verify (headers, lengths, coefficient range, decoder, padding, SHAKE
  order and rejection, norm).
- **Which backend a registry trusts.** A verifier's immutable binds a registry forever, so the backend is chosen from the
  chain profile, never from what a candidate answers (FP-9): two probe rows are a liveness check, not a conformance test.
  The binding is in contract state, so a wrong choice holds on every node of the chain; the deploy refuses it before
  the wrapper is installed in a registry or published (FP-9, "what is refused when").
- **Continuity.** A precompile a verifier is bound to stays, and its price stays within the installed caps (FP-4); a
  dropped key or a raised price refuses the node at start-up, not the signatures.
- **Consensus.** Every node must return the same word. The library is pinned by SHA-256, checked before its first Falcon
  call, and loaded from the hashed bytes; the verify is integer-only; `FnDsaKat` refuses a node whose library answers
  differently on either degree; an internal error code or an illegal status is a fault, not a word (FP-3). A fault ends
  the node (exit 120 or the watchdog's status, FP-5) instead of returning a word another node might not return.
- **Denial of service.** An invalid input can do the full work (falcon-rs absorbs the message before decoding the
  signature body, and a well-encoded signature over another message reaches the norm check), so the charge must cover
  every measured row, valid or not, at its own length (FP-10). No input can panic the library (FP-8).
- **No secrets.** Verification reads public data only; no constant-time requirement; [ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)
  does not apply (nothing is decrypted).
- **Code provenance and build.** falcon-rs 0.3.1 was read by Fable on 2026-11-26 (`docs/audit/audited/vendor-falcon-rs.md`;
  0 P0, 0 P1, 3 P2, 9 P3); that read is not an audit round and does not cover 0.4.0's own code or this use. Both packages
  are git-ignored and installed by `scripts/vendor.sh`; every clean build installs and checks them at their pins
  (FP-15). The export and the shell are **UNAUDITED** until an AI audit round covers them at their commit
  ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)).

## 4. Tests and mutants

- Rust (`pqz-ffi`): every `wire` row through the export, its expected word; a length or header refusal makes zero library
  calls (the seam counts them) and a valid control makes one; each falcon-rs return class through a seam (success, FORMAT,
  BADSIG ⇒ verdicts; SIZE, BADARG, INTERNAL, an unknown code ⇒ the fault status); a panic in the seam ⇒ the fault status;
  the norm-bound rows and the predicate controls of FP-7. Mutants: `≤` → `<` (killed by the equality row), a skipped
  header check and a skipped length check (killed by the call count), an error code mapped to a verdict, the per-set
  length table swapped.
- C# (`Nethermind.Pqz.Test`): the 32-byte output on every `wire` row; a short input ⇒ 0; the price at 0, 32 and 33
  message bytes; a schedule before a key's activation ⇒ address absent and `ulong.MaxValue`; a non-positive key ⇒ start-up
  refusal; a later schedule dropping an activated optional key (`mldsa87Gas`, `fndsa512Gas`, `fndsa1024Gas`) ⇒
  `PQ_KEY_DROPPED`, one without `mldsa44Gas` or `mldsa65Gas` ⇒ the required-field failure at deserialization, and one
  raising an activated price ⇒ `PQ_PRICE_RAISED` for each of the five keys, each key independently, across a timestamp
  transition and on a restart past it; a lower price accepted; the first schedule equal to the archive with exactly
  the three ML-DSA changes (FP-4); a wrong library pin ⇒ `PQZ-REFUSE` with zero Falcon calls; an always-zero backend
  for either degree ⇒ `PQZ-REFUSE`; an illegal export status injected at the managed seam ⇒ `PQZ-REFUSE` at start-up and
  `NodeFault` with no word at run time; the fault status ⇒ `NodeFault`. Mutants: the zero word on fault, the zero word on
  an illegal status, the per-word term dropped, the KAT before the pin, the keep check skipped.
- forge: the `wire` adapter on every `wire` row (short frames ⇒ 0 without slicing) and the predicate controls;
  `FndsaVerifier` on every `ua` and `typed` row with a test precompile at the candidate address (a test contract with
  FP-2's interface over `Falcon.verify`): the probe passes and fails as specified, a wrong probe length ⇒ the constructor reverts, the
  precompile path returns its word, a reverting or wrong-length answer ⇒ false. A non-zero candidate whose probe fails
  reverts (`FndsaVerifier` and `MldsaVerifier`) and the same CREATE2 address deploys after activation. Mutants: the
  probe's exactness, the fallback to Solidity on a failed probe, the fixed split skipped on the precompile path,
  `callBool`'s length check.
- Chain tools: `patch-chainspec.py` and `add-schedule.py` (on a chain spec that already has the engine) each refuse an
  allocation at each Falcon address, each independently, with a first Falcon activation after genesis; the plugin
  refuses such a chain spec at start-up; `add-schedule.py` refuses a dropped key and a raised price; the provisional
  generator and its check with each optional key present and absent (FP-4); a calibration pass leaves a two-schedule
  `chain/engine-pqz.json` byte-identical (FP-10). A check compares
  the SCaaS testnet profile's listed addresses and first activation timestamps with its chain spec's schedules (an
  absent key included), so both deploy stages cannot agree on a stale timestamp.
- Deploy: `off` with a verifier env ⇒ refused; a verifier naming an unlisted backend that passes both probes ⇒
  `FNDSA_PRECOMPILE_UNLISTED`; a profile that does not keep its own precompiles ⇒ Solidity; a candidate before its
  activation ⇒ `none`; an empty answer from an active candidate, a failed call, an RPC failure ⇒ `FNDSA_PROBE_FAILED`; an
  absent outcome in `on` ⇒ `none` and Solidity where the profile gives no active candidate (through `deploy.sh
  hedera`), `FNDSA_PROBE_ABSENT` where one is active; a one-key schedule ⇒ one precompile-backed and one Solidity
  verifier; a cap too low ⇒ `FNDSA_CAP_SHORT`, on `verify` and on `verifyPop`; a failover mid-probe restarts the read;
  the deploy JSON fields; a set label with the other `FNDSA_PRECOMPILE` ⇒ refused by the set check; a crossed registry
  entry ⇒ no gas row (FP-11). FP-13's ML-DSA cases as listed there; FP-16's refusals through `deploy.sh evm`.
  e2e on the local Nethermind copy with its run-time test profile (FP-9): both kinds register and verify on the
  precompile path after the activating block, and on the Solidity path with the listing left out and in the
  opposite-mode run.

## 5. Where it is built

In the Merkle hash plan's round, on `pqz-anonymity-build`; the plan's revision names the tasks. The order the gate rule
forces ("gate once, on the final core tree"): the Rust export, FP-7's generator and **its whole file (the timed rows
included)**, FP-8's target and FP-15's clean-build inputs change `ffi/src` and the files the gate reads, so they land in
Part A, before its Task 8; the C# shell, the schedule keys, the keep, no-rise and genesis checks and `FnDsaKat` in
Task 9; Task 11 prepares the calibration's Falcon inputs from FP-7's timed row ids and the two pass outputs, adding no
row, and FP-13 (h)'s ML-DSA timed rows and all-zero check (the calibration's inputs, outside the gated core paths);
FP-6, FP-9, FP-11, FP-13 and FP-16's refusals on the contract and deploy side after Task 9, with contract suites at the default set and
the set-sensitive tests at the other three (AGENTS.md); the prices in the owner's run (Task 30, two Falcon passes); docs in
Task 14.

Docs the build updates: [core-l1](2026-12-05-core-l1.md) §2 (a Falcon section beside ML-DSA) and §4;
[pq-zero-knowledge](../../contracts/pq-zero-knowledge.md) §9.2 (the plugin's precompiles); accounts CTR-UA-0023,
CTR-UA-0040 and CTR-UA-0069 (Changes); `docs/networks/evm.md` §3 and NET-EVM-0015 (the addresses, the prices, the keep
commitment, the profile's fields); CTR-UA-0064 (the refusal of FP-16); `FnDsa.sol`'s NatSpec (its 666-byte headered form is not EIP-8052's signature, §6);
the Merkle plan, before its Task 8, gains the Falcon and FP-13 tasks of this section; its Task 9 edits the genesis
schedule's ML-DSA prices and its Task 13's new schedule gains the Falcon keys, both as FP-4 "Where the calibrated
prices enter" says; this directory's README (the row under L1 verification).

## 6. Open, for the owner

1. **EIP-8052.** Not followed. It is a draft (2025-10-17), Falcon-512 only, split into a hash-to-point call (input
   `m ‖ salt ‖ compressed s2`, output the 896-byte challenge) and a core call (input the signature, a 896-byte key form and
   the challenge, output 1 on success and no data otherwise; malformed input burns the supplied gas), with a strict `<`
   bound; it also carries no header byte on the key or the signature and takes the public key in the NTT domain, so
   neither FP-2's input nor its key bytes are its input. FP-2 keeps the reference semantics of `FnDsa.sol` and the ML-DSA precompiles' one-call, 32-byte-word shape.
   Support for a finalised EIP-8052 would be an adapter in `FndsaVerifier` over its two calls, after a fresh equivalence
   decision against its final text (the equality row included, which a strict `<` refuses).
2. **Addresses** `0x…5caa0015` / `0x…5caa0016`: the next free ones in the plugin's range.
3. **Caps on the precompile path**: kept at the Solidity caps until measured (FP-10). Confirm, or name interim figures.
4. **Own addresses, not an op of the `PQZ` precompile.** Falcon could be a new op (16) of `0x…5caa0f01`; FP-2 gives it
   its own addresses instead: Falcon does not depend on the PQZ parameter set, and the ML-DSA precompiles and the EIPs
   place one verify per address. No EVM opcode is added either way.

## 7. Revisions after the Codex reviews (2026-12-08)

Reports and verifications are outside the repository (the review directory of 2026-12-08 12:52); every P1 and P2 was
verified before its fix (ARCH-POS-0037), by the verifier each round's entry below records: a fresh Codex session for
rounds 1 to 4, a fresh Fable agent for round 5 (both parts).

**Revision 1, round 1.** Applied: candidates from the chain profile and their binding at the handoff (A-1, C-1 → FP-9,
FP-13); the keep rule (A-2, P-1 → FP-4); the return-code mapping (A-3, P-3 → FP-3); calibration over late refusals and
lengths, exact words, pass outputs, deploy after activation (A-4, P-2, X-4 → FP-9, FP-10); the cap check at the
registry's forwarded gas (A-5, C-2 → FP-9, FP-13); the start-up order (A-6, P-4 → FP-5); later generations (A-7 →
FP-14); clean builds with the vendored crates (A-8, X-3 → FP-15); the norm-equality control (K-1 → FP-7); entry points
per row and the probe rows (K-3, X-1 → FP-7); the three probe outcomes (C-3 → FP-9, FP-13); gas rows keyed by registry
(C-4, wording → FP-11); P3s: decoder controls (K-2), library call counts (K-4, X-2), EIP-8052's description (K-5 → §6),
the fuzz length (P-5 → FP-8), the matrix per Falcon kind (C-5 → FP-11).

**Revision 2, round 2.** Applied: `none` before a listed activation, `error` only from an active candidate (C-6 → FP-9);
the owner's ruling to keep FP-13 in this round (§0 item 4) and its extension to every ML-DSA candidate source, both
generations and Draft candidates (C-7 → FP-13 (b)), `mldsa87Gas` continuity (P-6 → FP-13 (e)) and the deploy's reads
(X-8 → FP-9, FP-13 (f)); the keep commitment as a candidate condition and the repricing check (A-9 → FP-4, FP-9); the
start-up rows, order and digest (P-7 → FP-5); the three legal ABI statuses (P-8 → FP-3, FP-5); the per-row price check
(A-10 → FP-10, FP-13 (h)); end-to-end norm-bound rows on a synthetic key (K-6 → FP-7); verify-only work assigned to its
owners (C-8, wording → FP-14); the `pqz` CI job and the locked consumers (X-5 → FP-15); all timed rows before Task 8 (X-6,
wording → FP-7, §5); the local e2e's test profile (X-7 → FP-9); the genesis guard (P-9 → FP-4); P3s: the licence notice
(P-10 → FP-15), the forge `wire` adapter on short frames (X-9 → FP-7).

**Revision 3, round 3.** Owner rulings of 2026-12-08: an activated price never rises (§0 item 5), and every signing gap
stays in this one spec (§0 item 4). Applied: a non-zero candidate reverts instead of falling back, for both verifiers
(A-11 → FP-6, FP-13 (g)); the no-rise rule replaces the repricing inventory (A-12, P-12 → FP-4); the keep rule on every
chain without an input on the commitment (P-11 → FP-4); the slope check beside the per-row check (A-13 → FP-10); the
ML-DSA calibration rows for the empty context (P-13 → FP-13 (h)); the standalone e2e's candidates (X-10 → FP-13 (b));
the Draft corpus per edge class, size-bounded probes, the fold over ordered candidates, the verify-only differential
per key form and its per-node complete reads, each path refused until fixed (C-9, C-12, C-11, C-10, X-11 → FP-16);
P3: what is refused before a transaction and what before installation (X-12 → FP-9, §3).

**Revision 4, the Fable round.** One Fable round over revision 3 (owner 2026-12-08), its P1 and P2 verified by Codex.
Rejected by the verifier: P-2 (CTR-PQZ-0010's panic rule covers the `pqz_precompile` export, not this separate one;
FP-3's three statuses stay) and P-3 (no measurement settles the per-word cost; FP-10's slope check and its referral to
the owner stay). Applied: the existing testnet chain spec and the reset that brings the enforcing image (P-1 → FP-4);
a handed-in `none` rechecked (C-2 → FP-9); only the local e2e supplies a profile (C-3, wording → FP-9); the verify-only
wrapper's constructor reverts on a failed probe and binds the single selection (C-4 → FP-16 (d)); vendored mutants on a
private copy (X-1 → FP-17); P3s: the genesis guard in the plugin (P-4), the pinned feature set (P-5), "activated" and
the whole schedule list (P-6), §4's probe-length line (C-1), the pins that move (C-5 → FP-18), interim caps (C-6), the
profile fields and their readers (C-7 → FP-18), the verify-only constructor rows (C-8 → FP-16 (d)), §5's placement of
FP-13 (h) and FP-16 (a) (X-2), the vector file in the plugin build (X-3 → FP-15), §7's cross-reference (X-4), gas
starvation on the two paths (A-1 → FP-10), the verification note (A-2), decoder bounds end to end (K-1 → FP-7), EIP-8052's
layout (K-2 → §6).

**Revision 5, Codex round 4.** Codex review round 4 over revision 4, its findings verified by a fresh Codex session
(all confirmed). The owner ruled (2026-12-08, §0 item 6) that the ML-DSA Draft-candidate probing and the verify-only
carry are refused by name this round, their redesign later: FP-16 now holds only those refusals, which closes C-9, C-10
(Draft and form-1 parts), K-7, C-13, C-14, X-13 and C-8. Applied: the cap checked at the installed registry's cap,
reused wrappers included (A-14 → FP-9, FP-13 (c)); the standalone e2e on the production cache path, caps and
registration (X-14, X-10 → FP-13 (b)); pre-freeze build evidence and the release images after Task 10 (X-15 → FP-15);
the fold over the ordered list in FP-13 (d) (C-11 kept); P3s: `add-schedule.py`'s allocation refusal (P-4), the
feature set with `fpemu` (P-5), the profile checked against the chain spec (C-7), the Merkle plan and Task 13's genesis
(X-2 → §5), starvation inconclusive (A-1 → FP-10), `FnDsa.sol`'s NatSpec (K-2 → §5), degenerate slope fits (P-14 →
FP-10), refusal timing across kinds (X-16 → FP-9).

**Revision 6, Fable round 5 and Codex round 5 part A.** Owner 2026-12-08: with Codex short of credits, Fable reviews
round 5 in full and Codex's round 5 runs in two parts (A, narrow: round 4's P1/P2 and the revision-5 change; B, the
rest, when credits return). Both found the round-4 P1/P2 fixed or closed by §0 item 6, and the refusal complete. The
P2s were verified by a fresh Fable agent: X-17 (Fable's form) confirmed: the Merkle plan's Task 13 is no reset and
pins the old ML-DSA prices, so the calibrated prices enter the genesis schedule in Task 9 (FP-4); X-17 (Codex's form,
Task 13 before the calibration) rejected, Task 13 already follows it; C-15 and C-16 wording (P3). Applied: FP-14's
content folded into FP-16 (no kind carried verify-only, Falcon included, with what the redesign owes) and FP-6 points
there (C-15); FP-16's two invocations, the order against `DRAFT_PROBE_UNCONFIRMED`, the remedies, `pq_verifiers.py
differential`, FP-13 (b) scoped to generation 1 (C-16); the tests that become refusal tests and the docs that move
(C-17); `DeployBase`'s reads under FP-9 (C-18 → FP-13 (f)); one synthetic key per decoder row (K-3 → FP-7); the header,
FP-4's genesis guard and §5 (X-18). References in revisions 1 to 4 to FP-14 and to FP-16 (a) to (e) name sections that
revision 5 replaced.

**Revision 7, Codex round 5 part B.** Written by Fable. Two independent Codex reports (A and B) over revision 6, their
findings verified by a fresh Fable agent: none rejected; five P2 confirmed (C-19, X-19, P-15, C-20 of report B, C-21);
the rest P3, some lowered from P2. Applied: both refusals checked by `deploy.sh evm` before its `pq-verifiers` step,
Draft first, with a zero-send test through that command (C-19 → FP-16); the first-schedule test moved to "the archive
with exactly the three ML-DSA changes", superseding "at the same prices" of core-l0 ruling (4) for those fields under
§0 item 5 (X-19 → FP-4, FP-18, §4); the provisional generator carries every optional PQ key and the provisional check
reads them (P-15 → FP-4); every entry point that reaches the generation-1 registry deploy named, `DeployBase`
deriving `none` where no outcome is handed in and refusing an active candidate, tested through `deploy.sh hedera`
(C-20 of B → FP-9, FP-13 (d)); the forge matrix's set deployed with `FNDSA_PRECOMPILE=off`, the set check binding both
flags, the precompile path's Falcon registrations by real transactions on the other set, one fresh-registry positive
per degree kept, recorded as the controller's call (C-21 → FP-11, §0). P3s: the cap check on `verify` and `verifyPop`
(X-20 of A → FP-9, FP-13 (c)); the stale-`none` guarantee at the simulation's fork block, a deploy planned before an
activation keeping Solidity (A-15 → FP-9); a calibration pass writes only its run directory (P-17 → FP-10); a gas row
only when the registry's `verifierOf(kind)` equals the measured wrapper (X-20 of B → FP-11); "forwards every kind"
scoped to the Falcon and ML-DSA kinds a predecessor holds, and "for both generations" removed from FP-13 (b) (C-20 of
A → FP-16, FP-13 (b)); the verifier per round as recorded (X-21 → this section's opening, the header); the
bounded-termination rule, no word on a fault, exit 120 or the watchdog's status (P-16 → FP-5, §3); a missing
`mldsa44Gas` or `mldsa65Gas` is the required-field failure at deserialization, `PQ_KEY_DROPPED` the optional keys'
diagnostic, no-rise for all five keys (P-18 → FP-4, §4). The header states who wrote which revision.
