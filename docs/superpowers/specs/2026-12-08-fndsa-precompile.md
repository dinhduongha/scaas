# Spec: Falcon (`fndsa512`, `fndsa1024`) on the EVM, precompile or Solidity

2026-12-08, revision 10 of 2026-12-09. Status (2026-12-14): **BUILT in part**. On `dev` (from branch
`pqz-anonymity-build`, PR #87), with the code and tests [core-l1 §2.3](2026-12-05-core-l1.md#23-falcon-the-precompiles-plugin) names: FP-2, FP-3, FP-4,
FP-5, FP-7, FP-8, FP-10's inputs and checker, FP-13 (e) and (h), FP-15 and FP-17, and the calibrated prices of the
owner's run of 2026-12-13 (`fndsa512Gas` 18,000, `fndsa1024Gas` 21,904; ML-DSA 111,712 / 151,712 / 203,712 at
genesis), installed in `pqz-core/nethermind/chain/engine-pqz.json`
(`pqz-core/nethermind/runs/2026-12-13-t13-pool-schedule.md`). **SPECIFIED on `dev`, BUILT on branch `pqz-pool-l2-u`
(not merged):** the contract and deploy side (FP-6, FP-9, FP-11's matrix and keyed gas-row writer, FP-13's standalone e2e,
FP-16 and FP-18; the [L2 plan](../plans/2026-12-05-pqz-anonymity-l2.md)'s Part U, which took over the Merkle hash
plan's Part C, Tasks 9c to 9g, by the owner's rulings of 2026-12-09 and 2026-12-12; commits `5126b3e4f`, `0a3491fc0`,
`2f6699397`, `7c59037cc`, `e24dc2ba4`, `8d338a6ad`). Its rule texts, files and tests are in
[accounts.md](../../contracts/accounts.md#fndsa-precompile-path) and the runbook of
[networks/evm.md](../../networks/evm.md#registry-line-deploy). It has run on a local copy of the chain only
(`runs/2026-12-05-pqz-pool-l2-U5-copy.txt`); since 2026-12-26 the SCaaS testnet's
row of `chain-uids.json` lists both Falcon addresses, for the chain of its next reset, and no other row does. **SPECIFIED, not built:** lower
caps on the precompile path (kept at the Solidity caps, FP-10) and the published gas rows (FP-11: no keyed row is
published); neither is measured. **Known limits** (owner 2026-12-14): on the ML-DSA cache path two `mldsa65`
combinations do not fit one transaction, and FP-13's standalone e2e does not complete there
([accounts.md](../../contracts/accounts.md#mldsa-cache-known-limits)). §0 items 1 to 7 are recorded in
[ARCH-POS-0044](../../decisions/ARCH-POS-0044.md). Everything cryptographic is **UNAUDITED**. Revisions
1 to 6 were written by Opus (§0 item 3, the owner's exception to [ARCH-POS-0036](../../decisions/ARCH-POS-0036.md) for this spec);
revisions 7 to 10 are written by Fable, as ARCH-POS-0036 states. The revisions, all of the same day, apply the Codex
review rounds 1 to 7 (round 5 in two parts), two Fable rounds and, from revision 8, the owner's ruling on the deploy
direction (§0 item 7). Revision 9 is final: the owner closed the review after round 7 (2026-12-08); it is not
reviewed again. §7 names each round's reviewer; the findings are verified under
[ARCH-POS-0037](../../decisions/ARCH-POS-0037.md) by a fresh Codex session or a fresh Fable agent, as §7 records per
round. The spec also carries the fixes to the built ML-DSA verify deploy (FP-13) and the refusal of its Draft and
verify-only paths (FP-16). Rule ids here are local (`FP-n`); the build turns them into Changes of
[CTR-UA-0023](../../contracts/accounts.md#CTR-UA-0023), [CTR-UA-0040](../../contracts/accounts.md#CTR-UA-0040),
[CTR-UA-0069](../../contracts/accounts.md#CTR-UA-0069), [CTR-PQZ-0010](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0010),
[CTR-PQZ-0011](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0011), NET-EVM-0006 and
[NET-EVM-0015](../../networks/evm.md#NET-EVM-0015), and a `docs/decisions/` entry with §0 in full. **Scope: EVM.** The
model is the ML-DSA spec [2026-11-15-mldsa-precompile-cache.md](2026-11-15-mldsa-precompile-cache.md) and the candidate
rules of [CTR-UA-0069](../../contracts/accounts.md#CTR-UA-0069): the same two-path rule, the same probe, the same output
rule, the same start-up checks. Falcon is simpler: its Solidity verify already fits every EVM chain, so there is no cache.

**Revision 10 (2026-12-09, owner rulings, §0 items 8 and 9).** The Falcon precompile's charge per message word is its
own measured constant, 64, in place of the ML-DSA formula's 6 (FP-2). FP-10's price is one rule, the largest
`gas − w · words` over every row of every pass; the slope check of the earlier revisions is removed. The timed rows
gain one 65,536-byte message per kind and class for the five kinds, and the price checker withholds the price of a
kind that lacks that row or has a non-finite figure and still prices the others (FP-7, FP-10). The five PQ verify
kinds follow one rule, with their differences in one table at the head of §2 (§0 item 10); FP-13 keeps only what
is ML-DSA's alone. Changed: §0 items 8 to 10, §2's table, FP-2, FP-4, FP-6, FP-7, FP-8, FP-10, FP-13, §3, §4, §5,
§6 item 5 and §7. Not changed:
the on/off of the precompile (on a chain the optional schedule keys with the keep rule, FP-4; at deploy the
`FNDSA_PRECOMPILE` flag, FP-9) and every ML-DSA price and formula. The change is SPECIFIED: the round's code is built
against revision 9, and its plugin shell and price checker still carry 6 per word (§5). Revision 10 had one Codex
review round (§7).

## 0. Owner rulings this spec implements (2026-12-08; items 8 to 10 2026-12-09)

1. The PQZ Nethermind plugin gains a Falcon verify precompile **in this round**, at the Merkle hash plan's Task 9
   ([2026-12-08-pqz-merkle-hash.md](../plans/2026-12-08-pqz-merkle-hash.md)). It does not wait for FIPS 206.
2. The Falcon code is **Rust** (the vendored falcon-rs), in the plugin's pinned native library; the precompile itself is a
   thin C# shell, as `MlDsaPrecompile.cs` is for ML-DSA.
3. This spec is written by Opus and reviewed by Codex.
4. The gaps the Falcon review found in the built ML-DSA deploy and schedule (FP-13; FP-16 by item 6) are handled **in the
   same round and in this one spec** ("all of it is signing"), not split into a round or a spec of their own.
5. **An activated PQ verify precompile's price never rises** (ML-DSA 44, 65, 87 and Falcon, FP-4): a verifier's cap is
   fixed in an immutable registry, so a higher price could strand its holders. A measurement that finds a price too low
   raises the calibrated price, the owner informed (owner 2026-12-13,
   [CTR-PQZ-0011](../../decisions/CTR-PQZ-0011.md#calibration-raise); before it, such a figure went to the owner).
   Scope (owner 2026-12-09): the rule binds a key that is already active on a running chain. A later schedule of
   that chain never raises it, because the immutable registries deployed there hold the cap. It never blocks
   computing a price: the calibration and its checker produce figures above an active price like any other, and
   those raise the calibrated price ([CTR-PQZ-0011](../../decisions/CTR-PQZ-0011.md#calibration-raise)). On a chain reset the genesis schedule carries the calibrated price (FP-4, "Where the
   calibrated prices enter"); every chain is test-only today, so a reset is how a higher figure enters.
6. The ML-DSA **Draft-candidate probing and the verify-only carry are refused by name in this round** (FP-16); their
   redesign comes later. The reviews of revisions 1 to 4 kept finding gaps in them, and no chain uses them.
7. **One decider for the deploy of the five PQ kinds** (ML-DSA-44, 65 and 87, Falcon-512 and 1024; FP-6, FP-9, FP-13,
   FP-16). It replaces the two deploy stages and their handoff of revisions 1 to 7:
   - (a) `DeployBase` alone decides each kind's path, and the chain is the handoff: code at the wrapper's CREATE2
     address, whose constructor reverts on a failed probe, is the proof that the candidate answers on that chain.
     Nothing is handed in: no `*_VERIFIER` env, no per-kind outcome, no saved `match`. Per kind: its flag off, or no
     listed candidate, or the fork block before the listed activation gives the Solidity verifier
     ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)); listed and active gives the address `DeployBase` computes from
     the kind, the candidate, the probe rows and the cap-derived gas with `DEPLOY_SALT`; no code there is refused by
     name (`PQ_WRAPPER_MISSING <kind>`). This restates the generation-1 kind rule (owner 2026-10-31 (a), 2026-11-15) and
     MD-15 of the ML-DSA spec.
   - (b) The chain step only sends. For each listed, active candidate with no code at that address it simulates the
     CREATE2 by `eth_call` at one pinned block through the node list
     ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)); a revert refuses by name with nothing sent (`PQ_PROBE_FAILED
     <kind>`, never a fall back to Solidity); else it sends. It runs no probe rows of its own and prints nothing
     `DeployBase` reads. With `UA_GEN_BOOK` the step is skipped: a later generation forwards to the holder's verifier.
   - (c) The cap is bound into the wrapper: the constructor probes under a gas limit that is a constructor argument
     derived from the registry cap of that kind, so the cap is part of the CREATE2 address. No script checks a cap.
   - (d) Draft probing and the verify-only carry leave the build: their script code moves to `legacy/`
     (`MldsaVerifyOnly.sol` stays in `src/`). Two one-line named refusals stay where the input is read, both before any
     registry transaction: the profile flag (`DRAFT_PROBE_UNAVAILABLE`) and a non-empty `gen_verify_only`
     (`VERIFY_ONLY_UNAVAILABLE`). Item 6's content is unchanged; only where the refused code lives changes.
   - (e) Two flags (owner 2026-12-08, replacing the one flag of revision 8): `MLDSA_PRECOMPILE`, as built, for the
     three ML-DSA kinds and `FNDSA_PRECOMPILE` for the two Falcon kinds, each read once in `DeployBase`, each `on|off`,
     default `on`. A deploy-set label maps to a value of both, and the set check reads both. Reason: the split costs
     nothing and keeps the built flag: no rename of `MLDSA_PRECOMPILE` and its readers, no old name silently ignored.
8. **Falcon's charge per message word is 64 gas, a measured figure, not the ML-DSA formula's 6** (owner 2026-12-09;
   FP-2, FP-10). It is a constant of the precompile, the same for both degrees, and not a schedule key.
   - Evidence: the 16 PQ verify passes of 2026-12-09 (`pqz-core/nethermind/runs/2026-12-09-t30-calib.md` §7 and §11,
     and the `-pq.json` pass files beside it). The least-squares slope of gas over message words on the rows of at
     least 1 KiB (1,024, 2,048 and 4,096 B), all passes in one fit (n = 48 per kind and class), on the unrounded
     figure `6000 · p99 / t_ecMul`: `fndsa512` 50.2 (valid) and 40.2 (late refusal), `fndsa1024` 56.1 and 38.6; on
     each length's median 41.8, 43.5, 46.0 and 39.8; on the rows' gas rounded to 1,000, as the checker reads it, 51.2,
     41.3, 56.4 and 37.7. The rounding is not the cause of the earlier refusals. A single pass does not measure it:
     the 64 single-pass slopes run from −9 to 92, with two outliers of 172 and 216.
   - Cause: HashToPoint absorbs `salt ‖ msg` with SHAKE256, about 40 to 56 gas per 32-byte word at the calibration's
     scale (6,000 gas per `t_ecMul` of about 0.016 ms).
   - Effect: at 6 per word a long message is underpriced, which is a denial-of-service lever (4,096 words add 24,576
     gas to the charge, against about 200,000 by the measured slope); at 64 a 32-byte message pays 58 gas more.
   - Why now: no chain has activated a Falcon key (the keys enter after the calibration, FP-4, FP-10). After an
     activation a higher charge per word would be a price rise (item 5).
   - Not changed: the on/off of the precompile, which stays the optional schedule keys with the keep rule on a chain
     (FP-4) and the `FNDSA_PRECOMPILE` flag at deploy (FP-9); and ML-DSA, whose formula keeps 6 per word (§6 item 5).
9. **The price rule, its checks and the long row** (owner 2026-12-09; FP-7, FP-10).
   - (a) **The price is a maximum.** Per kind, the base is the largest `gas − w · words` over every row of every
     pass, rounded up, with `w` = 64 for a Falcon degree and 6 for an ML-DSA level. There is no least-squares fit and
     no limit on a slope: the slope check of revisions 3 to 9, and of this revision's first form, is removed (§7).
   - (b) **One long row.** The timed rows gain one message of 65,536 bytes per kind and timed class, for both Falcon
     degrees and the three ML-DSA levels, formed as the existing timed rows are, so a per-word cost above `w` shows
     in the maximum.
   - (c) **The checks, and no others.** The whole input is refused for fewer than two passes, passes that hold
     different kinds, a file that cannot be read, two passes with the same `pass` id or a pass without one. Per
     kind: a kind without its 65,536-byte row in each class in every pass, or with a non-finite figure, gets no
     price and goes to the owner; every other kind is priced.
   - (d) ML-DSA keeps 6 per word; its long rows' figures enter its base as any row's (§6 item 5;
     [CTR-PQZ-0011](../../decisions/CTR-PQZ-0011.md#calibration-raise)).
10. **One rule for the five PQ verify precompile kinds** (owner 2026-12-09): `mldsa44`, `mldsa65`, `mldsa87`,
    `fndsa512` and `fndsa1024` are all signatures, deployed alike, of the same shape. The spec states each rule once
    for the five: the schedule key with keep and no rise (FP-4), the gas formula (FP-2), the timed rows and the price
    rule (FP-7, FP-10), the deploy flag, candidate and `DeployBase`'s per-kind rule (FP-9), the constructor and its
    cap (FP-6). What differs per kind is one table (§2). This restructures the text; it adds no check and changes
    none.

Not ruled, recorded as the controller's calls (the owner may override each): no SLH-DSA precompile (its Solidity verify
is 0.79 M, hash-only, already on the SHA-256 precompile `0x02`); the addresses of FP-2 (§6 item 2). The layout of FP-2,
not EIP-8052's, is the owner's (2026-12-10, §6 item 1).

## 1. Why

Falcon verifies in pure Solidity today (`smartcontracts/evm/src/ua/FnDsa.sol`, `FndsaVerifier`): `fndsa512` 2.27–2.35 M gas
(cap 2,500,000), `fndsa1024` 4.73–4.93 M (cap 5,250,000, provisional) (`docs/contracts/accounts.md`, the verify-cost
table). Both fit EIP-7825's 2^24 and the 75 % budget rule on every EVM chain whose budget is at least 7,000,000, so this is
a cost change, not a fit: a precompile brings one verify to a calibrated price, expected of the order of the ML-DSA
precompiles (59,000 to 135,000) and not assumed. Neither .NET nor OpenSSL implements Falcon; the falcon-rs tree the signer
already uses does.

## 2. Rules

**The five kinds: one rule, one table** (§0 item 10). FP-2's gas formula, FP-4, FP-6, FP-7's timed rows, FP-9 and
FP-10 hold for the five PQ verify precompile kinds alike. Where their text names Falcon only, it is because the
ML-DSA side is built and Falcon's is added. A kind differs from another in this table and nowhere else:

| kind | precompile, address | `PK` B | `SIG` B | `w`, gas per message word | schedule key | deploy flag | verifier, software path (book name) | timed rows' file |
|---|---|---|---|---|---|---|---|---|
| `mldsa44` `0x0130` | `MLDSA44` `0x…5caa0012` | 1,312 | 2,420 | 6 | `mldsa44Gas`, required | `MLDSA_PRECOMPILE` | `MldsaVerifier`, the expanded-key cache (`cache`) | `mldsa-rows.json` |
| `mldsa65` `0x0131` | `MLDSA65` `0x…5caa0013` | 1,952 | 3,309 | 6 | `mldsa65Gas`, required | `MLDSA_PRECOMPILE` | as `mldsa44` | `mldsa-rows.json` |
| `mldsa87` `0x0134` | `MLDSA87` `0x…5caa0014` | 2,592 | 4,627 | 6 | `mldsa87Gas`, optional | `MLDSA_PRECOMPILE` | as `mldsa44` | `mldsa-rows.json` |
| `fndsa512` `0x0132` | `FNDSA512` `0x…5caa0015` | 897 | 666 | 64 | `fndsa512Gas`, optional | `FNDSA_PRECOMPILE` | `FndsaVerifier`, `Falcon.verify` (`solidity`) | `verify.json` (FP-7) |
| `fndsa1024` `0x0135` | `FNDSA1024` `0x…5caa0016` | 1,793 | 1,280 | 64 | `fndsa1024Gas`, optional | `FNDSA_PRECOMPILE` | as `fndsa512` | `verify.json` (FP-7) |

The gas of a call of `L` input bytes is the kind's schedule key + `w` · ⌈max(0, `L` − `PK` − `SIG`) / 32⌉. A required
key is a field of every schedule, an optional one activates with the first schedule that carries it (FP-4). The
built EIP-8355 floors of the ML-DSA keys (`MlDsa.Base44` / `65` / `87`, CTR-PQZ's component rule) stay as built (§0
item 10 changes no check).

**FP-1 (two paths, exactly one per verifier).** A Falcon kind (`0x0132` `fndsa512`, `0x0135` `fndsa1024`) verifies through
exactly one of: (a) the chain's Falcon precompile (FP-2), chosen at deploy by FP-9 and fixed in `FndsaVerifier`'s
immutable, or (b) the pure Solidity `Falcon.verify` of `FnDsa.sol`, unchanged. There is no third path and no fallback at
call time: a verifier bound to a precompile calls the precompile only. A chain without the precompile keeps every Falcon
kind ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)).

**FP-2 (the precompile's interface).** Two addresses, one per parameter set, as ML-DSA has one per level:
`FNDSA512` at `0x…5caa0015` and `FNDSA1024` at `0x…5caa0016` (the next free addresses after `MLDSA87` `0x…5caa0014`).
- Input: `pk ‖ sig ‖ msg`, split at fixed lengths: `pk` 897 B (`0x09 ‖ h`) / 1,793 B (`0x0A ‖ h`); `sig` the round-3
  padded signature, 666 B (`0x39 ‖ salt(40) ‖ compressed s2`, zero-padded) / 1,280 B (`0x3A ‖ …`); `msg` every byte after,
  any length, the empty message included. One call, not EIP-8052's two (owner 2026-12-10, §6 item 1).
- Output: always exactly 32 bytes: the word 1 iff the signature verifies, else the word 0. An input shorter than
  `PK + SIG` is the word 0. The call never reverts on any input; a fault of the node is FP-5's, never a word.
- Verdict: the acceptance set of `Falcon.verify(logn, pk, msg, sig)` in `FnDsa.sol`, byte for byte: the headers `pk[0] =
  logn` and `sig[0] = 0x30 + logn`; `h`'s 14-bit big-endian coefficients each `< q`; the reference `comp_decode` (sign bit,
  7 low bits, unary high part, `|v| ≤ 2047`, no "−0", every bit after the last coefficient zero, the padding zero);
  `c = HashToPoint(salt ‖ msg)` by SHAKE256 with the `t < 61445` rejection; accept iff `‖s1‖² + ‖s2‖² ≤ ⌊β²⌋` (34,034,726 /
  70,265,242), with `≤` as the reference `l2bound` and `FnDsa.sol`. Where the precompile and `FnDsa.sol` could differ, the
  Solidity verifier is the reference; FP-7's rows and controls are the check.
- Gas: the table's formula, for Falcon the schedule's `fndsa512Gas` / `fndsa1024Gas` + 64 · ⌈max(0, L − PK − SIG) /
  32⌉ (§0 item 8). The 64 per message word is a measured constant of the precompile, the same for both degrees,
  never a schedule key, and for an activated key it never rises (§0 item 5). ML-DSA's `MlDsa.Gas` keeps its 6. A
  registry call carries the 32-byte `ua_msg`, one word. The key's value is set so that the charge covers every
  measured row at its own length (FP-10).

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
start-up otherwise. `add-schedule.py` puts no upper bound on a price: the node refuses to start on one beyond a 64-bit
signed integer, so it fails closed (owner 2026-12-10). The keys belong to every set's schedule alike: Falcon does not
depend on the PQZ parameter set.
`add-schedule.py` writes them (`--fndsa512`, `--fndsa1024`) from FP-10's figures, never an estimate.
- **Keep**, on every chain (one rule; the plugin needs no input on the chain's commitment): once a schedule carries a
  key, every later schedule carries it. The plugin refuses at start-up a chain spec that drops an activated key, by name
  (`PQ_KEY_DROPPED <key> <timestamp>`), also on a restart whose head is already past the transition, as it checks the
  continuity of the activated pool ops (`PqzChainSpecEngineParameters.cs`); `add-schedule.py` refuses to write one. Each
  key is checked on its own; `mldsa87Gas` takes the same rule. `PQ_KEY_DROPPED` is the diagnostic of the three
  optional keys (`mldsa87Gas`, `fndsa512Gas`, `fndsa1024Gas`). `mldsa44Gas` and `mldsa65Gas` are required fields of
  every schedule: a schedule without one is refused when the chain spec is deserialized, as today, by the
  required-field failure, before the continuity check runs; that refusal is their keep rule.
- **No rise** (§0 item 5), on every chain: a later schedule's price for an activated key is at most the earlier one, for
  `mldsa44Gas`, `mldsa65Gas`, `mldsa87Gas`, `fndsa512Gas` and `fndsa1024Gas` alike. The plugin refuses a rise at start-up
  (`PQ_PRICE_RAISED <key> <timestamp> <old> <new>`); `add-schedule.py` refuses to write one (the rule's scope: §0
  item 5). A lower price is allowed. No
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
- **Where the calibrated prices enter.** The task that lands the no-rise check (the Merkle plan's Task 9, for the five
  keys) edits the genesis schedule (timestamp `0x0`) of `chain/engine-pqz.json` and of its four
  `engine-pqz-provisional-<set>.json` siblings: `mldsa44Gas` 49,000 → 59,000, `mldsa65Gas` 68,000 → 100,000,
  `mldsa87Gas` absent → 135,000 (the calibrated figures of 2026-11-15, `add-schedule.py`), old → new in the commit,
  never in a later schedule. The archived reset-5 record (`runs/2026-11-16-testnet-reset5-engine-pqz.json`) is not
  edited. The test that pins the first schedule to it
  (`Engine_pqz_json_is_reset5_relabelled_to_the_set_ids_at_the_same_prices`, `SpecTests.cs`) moves in the same commit,
  old → new: its comparison of `pqz` stays as it is (the row ids are relabelled, deliberately), and its comparison of
  every other field moves from "equal to the archive" to "the archive with exactly these three ML-DSA changes, every
  other field equal". For these three fields, and only for them, this supersedes "at the same prices" of core-l0 owner
  ruling (4) (that test's summary), under §0 item 5: the no-rise rule leaves the genesis schedule as the only place the
  calibrated prices can enter. The Merkle plan's Task 13 (one new schedule copied from the preceding one) then carries
  them forward, and its pinned figures move to these.
- **The provisional files' generator.** `chain/provisional-rows.py`, which writes the `engine-pqz-provisional-<set>.json`
  files, carries every optional PQ key of the schedule it reads, the last one of its input (`mldsa87Gas`,
  `fndsa512Gas`, `fndsa1024Gas`), into its output, value unchanged, and an absent key stays absent. The provisional
  check (`chain/check-provisional-ids.py`) compares each stored file's optional keys, presence and value, with the
  `0x0` schedule of `chain/engine-pqz.json`, beside the row ids, so a regenerated file that lost a key is refused
  before a reset genesis is built from it (at a reset the file is one schedule, so the generator's source and the
  check's are the same). Test: the generator and the check with each key present and absent.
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
- constructor `(kind, candidate, probeValid, probeInvalid, probeGas)`; `PRECOMPILE` an immutable. `candidate == 0`
  builds the pure Solidity verifier (the probes must then be empty and `probeGas` 0). A non-zero `candidate` **reverts**
  unless `PqUA.probe(candidate, probeValid, probeInvalid)` passes with each of its calls limited to `probeGas`, and both
  probes are exactly `PK + SIG + 32` bytes of this kind (the length of every registry call, so a probe costs what a
  registry call costs); it never falls back to Solidity, so the CREATE2 address of a precompile-backed verifier can
  never hold a software one (a creation before activation reverts and leaves the address free). `MldsaVerifier` takes
  the same rule and the cap rule of the next bullet (§0 item 10: the constructor and its cap); its `verify`, its
  signed message (`pq_msg`, the empty context, CTR-UA-0023) and its cache path stay as built;
- **the cap is in the address** (§0 item 7 (c)): `probeGas` is one function of the registry cap of the kind (the cap
  less the wrapper's own overhead, a constant per kind), so a wrapper's CREATE2 address names the cap it was probed
  under and another cap gives another address. Required property, a forge test per kind at each cap `DeployBase`
  installs: a backend that answers the constructor's probe within `probeGas` also answers `verify` and `verifyPop`
  called with exactly the gas the registry forwards to a verifier (the cap, `UAStore`'s forwarding), with the words 1
  and 0; a backend that needs one gas more makes the constructor revert. This test's backend is one whose answer
  costs a set amount of gas, placed at the boundary; the test precompile over `Falcon.verify` (§4) serves the vector
  rows only, its cost being the Solidity path's. No script checks a cap;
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
  boundary for `40 + msg`, 1 KiB, 2 KiB and 4 KiB, and 65,536 bytes), with signatures whose hash-to-point draws
  differ. FP-10 times them by id. The 65,536-byte rows are revision 10's (§0 item 9 (b)): per degree and timed class
  one row, formed as the other timed rows are, `wire` rows that every reader replays. They are
  the one addition to the file after Task 8, and the gate rule applies to it (§5). The ML-DSA levels' timed rows
  are the same shape in their own file (the table of §2): wire rows with their exact expected words **for the empty
  context the precompile uses** (the external vectors' validity flags hold for their own non-empty contexts and are
  not reused), per level a genuine positive and a late refusal at the lengths of their generator, and one row of
  65,536 B per level and class.

**FP-8 (fuzz).** A target in `pqz-core/fuzz` over the export: any input, no panic, a 0 or 1 verdict, the same verdict twice.
Its maximum input length covers the longest full input of FP-7's rows (the target's selector byte + 1,280 + 1,793 +
65,536 = 68,610 bytes at least), the runner refuses a seed longer than that maximum, and its corpus is seeded with
FP-7's rows, so the runner's default `-max_len=512` (below the 1,563-byte minimum full input) is not used. The
run's evidence shows, per kind, a 1 verdict and a refusal after the header checks.

**FP-9 (deploy; §0 item 7).** Two deploy flags, each `on|off`, default `on`, each read once in `DeployBase` (no
codegen): `MLDSA_PRECOMPILE`, as built, for the three ML-DSA kinds and `FNDSA_PRECOMPILE` for the two Falcon kinds.
`DeployBase` is the only decider for the five kinds, and the chain is the handoff.
- **Candidates** ([CTR-UA-0069](../../contracts/accounts.md#CTR-UA-0069)). The chain profile (`chain-uids.json`) lists,
  per own precompile, its address and the timestamp of the schedule that activates it, and whether the chain keeps its
  own precompiles (NET-EVM-0015 gains `0x…5caa0015` for `fndsa512` and `0x…5caa0016` for `fndsa1024` on the SCaaS
  chains). A kind's candidate is its listed own precompile **on a chain that keeps them**, or a Final EIP address with
  the verifier's interface (none exists for either algorithm), so a kind has at most one candidate. EIP-8052's addresses
  are never candidates: its interface differs (§6 item 1). Draft addresses are never candidates (FP-16). A chain whose
  profile lists no precompile for a kind, or does not keep its own, gets Solidity for the kind, whatever answers at the
  address.
- **The rule, per kind**, in `DeployBase._deployUARegistry`, which every generation-1 entry point passes (`deploy.sh
  evm`, `deploy.sh hedera`, the matrix's throwaway registry `MldsaAlt.s.sol`, forge's deploy harness):
  - the kind's flag `off`, or no candidate, or the fork block's timestamp before the candidate's listed activation: the
    Solidity verifier ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md); for ML-DSA on the registry's expanded-key
    cache at the cached caps, as today). No precompile address is called.
  - a candidate listed and active: the verifier is the address `DeployBase` computes itself, the CREATE2 with
    `DEPLOY_SALT` of the wrapper built from the kind, the candidate, the probe rows and FP-6's `probeGas` of the cap
    this registry installs. No code there refuses by name (`PQ_WRAPPER_MISSING <kind>`), never Solidity.

  This rule picks the backend only: whether the kind is installed stays the existing budget and cache-part checks,
  unchanged. Nothing is handed in: no `*_VERIFIER` env, no probe outcome, no saved result. An entry point without a chain step
  needs no wiring: on an unlisted chain it installs Solidity, on a listed and active one it finds the wrapper or
  refuses.
- **Why code at that address is enough.** FP-6's constructor reverts on a failed probe, so code there means this
  candidate answered both probe rows on this chain within the gas of this cap. That stays true: the precompile is kept
  and its price never rises (FP-4). So nothing is re-read at the end of the simulation or at broadcast, and the
  registry's constructor already refuses a verifier without code, so a fork node that lags or lies cannot yield an
  installed registry over a missing wrapper. A deploy simulated before an activation keeps Solidity for that kind, which
  is a valid outcome (FP-1; what `off` installs); an operator who wants the precompile deploys after the listed
  activation.
- **The chain step is a sender** (`script/pq_verifiers.py`; `deploy.sh evm` runs it before the simulation, `mldsaalt.sh`
  with its own salt). At one pinned block, for each of the five kinds whose flag is `on`, whose candidate is listed and
  active and whose wrapper address holds no code, it simulates the creation by `eth_call` with the transaction it would
  send. A revert refuses by name (`PQ_PROBE_FAILED <kind>`), never a fall back to Solidity. Every simulation runs before
  the first send, so a refusal sends nothing; then the creations are sent. It runs no probe rows of its own, checks no cap
  and prints nothing `DeployBase` reads. It computes the address as `DeployBase` does (a test compares them per kind);
  where the two differ, the only effects are `PQ_WRAPPER_MISSING` or an unused wrapper. It sends nothing for a kind
  whose flag is `off`.
- **A later generation sends no wrapper.** With `UA_GEN_BOOK`, `deploy.sh evm` skips the chain step: a later generation
  forwards every Falcon and ML-DSA kind a predecessor holds to its holder, and takes its `0x0142` verifier from the
  home.
- The `0x0142` verifier (`PqzKeyVerifier`) keeps its existing step, selection and env in a generation-1 deploy; it is
  outside this rule, but for the order: the five simulations run before every send of the chain step, the `0x0142`
  creation included.
- **Reads** ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)): the sender takes the chain's node list. Its code reads
  and simulations use one pinned block (number and hash); a failover restarts the whole read on the next node; under the
  majority option the complete answers are compared at the same block hash; a creation goes out as the same signed
  bytes. A read no node completes, or one the majority option does not agree on, is that rule's read failure, with
  nothing sent; `PQ_PROBE_FAILED` names only a revert the read returned. `DeployBase` reads its own fork, as every other deploy check does.
- **Test profiles.** The local e2e (`pqz-core/nethermind/chain/copy.sh`) has its own genesis, so no checked-in profile
  matches it. Production entry points read `chain-uids.json` by chain id and block-zero hash and nothing else. The local
  e2e writes, at run time and outside the repository, a test profile keyed to the copy's block-zero hash and chain id
  that lists the five addresses with their activation, checks the precompile path with it, and checks the Solidity path
  on the same copy with the listing left out. forge's deploy harness supplies its profile from test code. **What keeps
  a test profile out of production** (the pool L2 re-review of 2026-12-13, R-4, after L-2): the entry points are one
  code path (`deploy.sh evm`: the sender, then `DeployBase`), so the line is the chain, not the script. `DeployBase`
  and the sender each read a run-time profile only when all three hold: the chain id is on the fixed list of test and
  dev chains (`DeployBase._isTestChain`, owner 2026-10-20: every other chain is a mainnet; the sender holds the same
  list, a test compares the two); `chain-uids.json` has no row for the chain's `(chain id, block-zero hash)`; and the
  profile's key equals that pair. Otherwise each reads `chain-uids.json` alone, so on a production chain
  `chain-uids.json` does not list the sender simulates and sends nothing and every kind gets Solidity (the rule above),
  whatever a profile keyed to its public identifiers says (re-review R2-1: the sender runs first). Tests, for each
  reader: a profile with the right key on a chain id outside the list, unlisted, is not used (the five kinds install
  Solidity with no precompile address called; the sender makes no simulation and no send); the control, the same
  profile content keyed to the local copy, is used.
- The deploy JSON records, per kind, the verifier's address and its path (`precompile <address>`, else `cache` for
  ML-DSA, MD-15 unchanged, and `solidity` for Falcon), and the two flags (`mldsa_precompile`, as built, and
  `fndsa_precompile`).

**FP-10 (prices and caps).** The prices of the five kinds come from the calibration (the L0/L1 plan's Task 30, the owner's grant of
2026-12-08 to run it), with the method the ML-DSA prices used (p99 against the `t_ecMul` reference), extended, over
two or more passes. The checker is given every pass of the calibration, never a selection (§0 item 9):
- the rows timed are FP-7's timed rows, by id; every timed call checks the exact expected word (1 or 0), not only
  that the call succeeded, so an all-zero backend fails the calibration before any schedule is produced;
- the price: per kind, the base is the maximum over every row of every pass of `gas − w · words`, rounded up, where
  `gas` is the row's p99 as gas against the reference, `words` is `⌈msgLen / 32⌉` (a fractional `msgLen` rounded up
  too) and `w` is the kind's charge per
  word (the table of §2: 64 for a Falcon degree, 6 for an ML-DSA level). It is the smallest base whose charge covers every
  row at its own length. Nothing else enters a price: no fit, no limit on a slope;
- the whole input is refused, with nothing written, for fewer than two passes, passes that hold different kinds, a
  file that cannot be read (a row whose `msgLen` is not a finite number included), two passes with the same `pass` id
  or a pass without one, and an output path that exists; a directory or a path ending in `/` is refused by name, and a
  new file name must be given (owner 2026-12-10);
- per kind: a kind without a row of 65,536 B in each class in every pass, or with a non-finite figure, gets no price
  and goes to the owner with its rows; every other kind is priced. The table the checker writes holds the priced
  kinds only, and `add-schedule.py` refuses a kind the table lacks. An ML-DSA level's figure above its
  price raises that price, the owner informed ([CTR-PQZ-0011](../../decisions/CTR-PQZ-0011.md#calibration-raise),
  owner 2026-12-13): its price is active from genesis (FP-4), so the genesis schedule carries it;
- each Falcon pass has its own output file (a pass id in the name, never overwritten on the same day); a Falcon
  kind's price is written into every set's schedule (FP-4); an ML-DSA level's figure enters no schedule: a new
  schedule copies the installed ML-DSA keys forward, whether or not the level was priced;
- a calibration pass, with or without arguments, writes only its run directory. `chain/engine-pqz.json` changes only
  through the reset step or the append step (`add-schedule.py`); `calibrate.sh`'s copy of a pass's one-schedule output
  over it goes. Test: a full pass leaves a two-schedule `chain/engine-pqz.json` byte-identical.
Until measured, no Falcon price exists and no schedule carries the Falcon keys. Falcon caps (the ML-DSA caps are
`DeployBase`'s, unchanged): the Solidity path keeps 2,500,000 / 5,250,000;
the precompile path keeps the same caps until a measurement on the SCaaS testnet (`FndsaVerifier.verify` through the
precompile) sets lower ones with the margin policy of the ML-DSA caps (MD-11); a lowered cap is another wrapper, whose
constructor probes under it (FP-6). A cap change moves the PQZ debit bound's figures of MD-13 for a Falcon holder:
stated, re-measured, old → new. A registry
deployed before the measurement keeps the interim cap for good (its cap is immutable): it pays more gas headroom, never
fails for it. Inside the registry a verifier call never starves (the registry holds the cap before the call). An outside
caller that forwards too little gas gets an inconclusive result: `false` from the precompile path when the wrapper still
has gas to return, a revert when the outer call runs out (the Solidity path reverts); neither is a verdict on the
signature.

**FP-11 (matrix and gas rows).** The matrix resolves each Falcon verifier by its named deploy field (never by position
in the book), asserts its `KIND()` and `PRECOMPILE()` against the deploy JSON, and asks it on the path the deploy chose.
The opposite-mode run (`mldsaalt`) flips both flags, so it covers the five kinds, and reports a skip per kind; a
chain spec with one Falcon key only is one of its cases: there the kind without a key verifies on Solidity, its positive
counts as a software positive, and its precompile path is a named skip. On anvil the precompile side is skipped by name.
The precompile path's measured gas is published as the SDK's per-chain row keyed by chain, registry address and signer
kind ([CTR-UA-0065](../../contracts/accounts.md#CTR-UA-0065)); the unkeyed row stays the Solidity figure, so an `off`
registry on the same chain is never under-quoted. A keyed row is published only when the named registry's
`verifierOf(kind)`, read on chain through the node list ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md); a failover
restarts the read), equals the measured wrapper; a difference refuses the row by name. Test: two
registries on one chain and a book entry that crosses them ⇒ no row. No gas figure in SDK code.

**The deploy sets** (§0 item 7 (e)). A set label fixes both flags (`mldsa-off`: both `off`; `mldsa-on`: both `on`), and
the set check (`deploybook.py set-check`, `deploy.sh`) reads both and refuses a deploy where either differs from its
label's value. forge's EVM cannot execute a precompile-backed verifier, so the forge matrix runs against `mldsa-off`; the
precompile path's registrations run by real transactions on `mldsa-on`. One fresh-registry positive per Falcon degree
stays in each. `docs/networks/evm.md`'s deploy-set text says the same.

**FP-12 (what does not change).** The key and signature formats; `ua-rs`, `clientkeys` and every `ua-*`; the node's jobs,
allow-lists and guards; the UA registry's storage, entries and typehashes; the other families (each gets Falcon in its own
round, [ARCH-POS-0040](../../decisions/ARCH-POS-0040.md)).

**FP-13 (what is ML-DSA's alone; owner 2026-12-08, §0 items 4 and 7).** ML-DSA follows the one rule of the five kinds
(the table of §2): FP-4, FP-6, FP-7's timed rows, FP-9 and FP-10, each with its red test and mutant. That replaces
this rule's lettered parts: (a), (b), (c), (d) and (f) of revisions 1 to 7 went with revision 8, and the built code
they patched (the Python probe and candidates, `DeployBase`'s own probes and its binding of a handed-in verifier,
the script cap check) leaves the build (§5); (e) is FP-4, (g) is FP-6 and (h) is FP-7 with FP-10, where §7 cites
them. Two built paths are ML-DSA's alone: the one below and FP-16's two refusals.
- **The standalone PQZ e2e** (`script/pqz/e2e.py`) does not pass `DeployBase`: it builds its own generation-1 registry
  in Python. It calls the same sender, then applies FP-9's per-kind rule through the sender's address function: a
  candidate listed and active with the flag `on` gives the computed address, code required there (the sender ran
  first), else refused by name (`PQ_WRAPPER_MISSING <kind>`); no candidate, a candidate before its activation or the
  flag `off` gives the production cache path and its caps (4,250,000 / 5,950,000, MD-11, not a fixed 200,000) with
  every key part cached. It passes only when registration and an authorization complete through the resulting registry
  at both levels. **As built (branch `pqz-pool-l2-u`, 2026-12-14):** it passes with the ML-DSA wrappers and does not
  complete on the cache path. Registration and `requireAuthorized` pass there at both levels; its 2-of-2 `mldsa65`
  `msig` and its relayed transfer with an `mldsa65` fee UA meet the two
  [known limits](../../contracts/accounts.md#mldsa-cache-known-limits) of that path, which the owner keeps
  (2026-12-14: no cap changes, no kind is disabled). Its profile is `chain-uids.json` alone; it takes a run-time test profile (FP-9) only when that
  profile's key equals the chain id and block-zero hash read from the node. Tests: an unlisted SCaaS address is not
  used; the e2e without a listing on the cache path; the wrapper already present ⇒ the precompile path; the test
  profile supplied on a chain with another block-zero hash is not used.

**FP-16 (ML-DSA, the Draft candidates and the verify-only carry: refused this round; owner 2026-12-08, §0 items 6 and 7
(d)).** Two built paths of CTR-UA-0069 and CTR-UA-0064 that no chain uses today (no profile sets
`probe_draft_precompiles`, no verify-only generation is deployed) have gaps the reviews found and did not converge on: a
pinned edge-class corpus that an ordinary FIPS 204 signer cannot produce (the `‖z‖∞` boundary), size-bounded probes and
constructors (a form-1 ML-DSA-87 probe row exceeds some chains' init-code limit), a candidate fold per key form, a
form-1 differential through `verifyCached` that needs the holder's authenticated cache, and per-node complete reads
under a strict majority. Their script code leaves the build, and what is left is one named refusal each, where
`DeployBase` reads the input, before any registry transaction:
- A profile with `probe_draft_precompiles` gets `DRAFT_PROBE_UNAVAILABLE` where `DeployBase` reads the chain's profile,
  on every entry point; it replaces `DRAFT_PROBE_UNCONFIRMED`. Draft addresses are never probed and never candidates.
  The remedy: remove the flag from the profile. On `deploy.sh evm` the sender may by then have sent a wrapper for a
  listed own candidate; that wrapper is a valid one, and no registry transaction follows.
- A non-empty `gen_verify_only` in the deploy book gets `VERIFY_ONLY_UNAVAILABLE` where the later-generation deploy
  reads the book; nothing was sent before it (FP-9: no chain step with `UA_GEN_BOOK`). The remedy: remove the entries.
  The `pq_verifiers.py` subcommands `verify-only` and `differential` leave with the code.
- A later-generation deploy forwards every Falcon and ML-DSA kind a predecessor holds to its holder, as any such kind
  without a qualifying precompile, also where the chain has an eligible own backend. **No kind is carried verify-only
  this round, Falcon included.** The kinds a later generation carries in full by their own rules (`msig`, `0x0142`) are
  not touched by this.

The code of both paths moves to `legacy/` (§5: backup, never deleted; not built, not tested).
`src/ua/MldsaVerifyOnly.sol` stays in `src/` with its own contract tests: an API is not dropped.

The redesign, in a later round (a Final ML-DSA EIP or the owner's word), owes: the gaps above; the `MldsaVerifyOnly`
constructor that never reverts on a failed probe; and for Falcon, its edge-class list with pinned rows (FP-7's
norm-bound rows are a start), the qualification differential on a local client with the precompile, the target chain's
deploy-time differential probe, and the existing split of work of [CTR-UA-0068](../../contracts/accounts.md#CTR-UA-0068)
(the wrapper's gas-limited alive check signalling `PqNoAnswer()`, the registry's call of the holder's path with its
authorization context). The documented rules (CTR-UA-0064, CTR-UA-0069) gain a Change saying the paths are refused until
then, and `docs/networks/evm.md`'s runbook steps for them and the audit prompt that names them say the same.

Tests: each refusal through each entry point that reads its input, with no registry transaction; a book with
`gen_verify_only` refused through `deploy.sh evm` with zero sends, the same deploy without it proceeding and forwarding,
on a chain with an eligible own backend; a later generation over an ML-DSA holder and over a Falcon holder forwards to
it.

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
ML-DSA verifiers (their constructors change and gain the gas argument, FP-6), the registry and deploy-book
addresses that follow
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
- **Which backend a registry trusts.** A verifier's immutable binds a registry forever, so the backend is chosen from
  the chain profile, by `DeployBase` alone, never from what a candidate answers or from a handed-in address (FP-9): two
  probe rows are a liveness check, not a conformance test. The binding is in contract state, so a wrong choice holds on
  every node of the chain; a listed candidate that does not answer has no wrapper, and the deploy refuses by name before
  any registry exists.
- **Continuity.** A precompile a verifier is bound to stays, and its price stays within the installed caps (FP-4); a
  dropped key or a raised price refuses the node at start-up, not the signatures.
- **Consensus.** Every node must return the same word. The library is pinned by SHA-256, checked before its first Falcon
  call, and loaded from the hashed bytes; the verify is integer-only; `FnDsaKat` refuses a node whose library answers
  differently on either degree; an internal error code or an illegal status is a fault, not a word (FP-3). A fault ends
  the node (exit 120 or the watchdog's status, FP-5) instead of returning a word another node might not return.
- **Denial of service.** An invalid input can do the full work (falcon-rs absorbs the message before decoding the
  signature body, and a well-encoded signature over another message reaches the norm check), so the charge must cover
  every measured row, valid or not, at its own length (FP-10). The cost per message word measured 38.6 to 56.1 gas
  (the whole verify, rows of 1 to 4 KiB, §0 item 8; its cause is HashToPoint's SHAKE256 absorb), which FP-2's 64
  covers at those lengths; a 64 KiB row that costs more than 64 per word raises the base (FP-10), so the charge
  covers every measured row up to 64 KiB. A charge of 6 left a long message
  underpriced. No input can panic the
  library (FP-8).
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
  message bytes, for each degree the key's value, that + 64 and that + 128 (FP-2), with the ML-DSA prices at the same
  lengths unchanged (+ 0, 6 and 12); a schedule before a key's activation ⇒ address absent and `ulong.MaxValue`; a non-positive key ⇒ start-up
  refusal; a later schedule dropping an activated optional key (`mldsa87Gas`, `fndsa512Gas`, `fndsa1024Gas`) ⇒
  `PQ_KEY_DROPPED`, one without `mldsa44Gas` or `mldsa65Gas` ⇒ the required-field failure at deserialization, and one
  raising an activated price ⇒ `PQ_PRICE_RAISED` for each of the five keys, each key independently, across a timestamp
  transition and on a restart past it; a lower price accepted; the first schedule equal to the archive with exactly
  the three ML-DSA changes (FP-4); a wrong library pin ⇒ `PQZ-REFUSE` with zero Falcon calls; an always-zero backend
  for either degree ⇒ `PQZ-REFUSE`; an illegal export status injected at the managed seam ⇒ `PQZ-REFUSE` at start-up and
  `NodeFault` with no word at run time; the fault status ⇒ `NodeFault`. Mutants: the zero word on fault, the zero word on
  an illegal status, the per-word term dropped, Falcon's 64 per word replaced by ML-DSA's 6, the KAT before the pin,
  the keep check skipped.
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
  `chain/engine-pqz.json` byte-identical (FP-10). The price checker (FP-10), one test per rule or check: the base over every pass, with the costliest row in a third
  pass; a 64 KiB row with the largest `gas − w · words` sets the base (the base equals that row's value and changes
  when the row is removed); the same rows give a Falcon base at 64 per word and an
  ML-DSA base at 6; one pass ⇒ everything refused; passes holding different kinds ⇒ everything refused; an
  unreadable file ⇒ everything refused; the same pass under two file names, and a pass without an id ⇒ everything
  refused, with two passes of distinct ids as the positive control (the tests' fixture gives each pass its own id);
  a 64 KiB row missing in one class of one pass ⇒ that kind withheld, the others priced; a non-finite figure ⇒ that
  kind withheld, the others priced; a `msgLen` that is not a finite number ⇒ everything refused; a fractional `msgLen`
  ⇒ its words rounded up; an existing output path, a directory and a path ending in `/` ⇒ refused by name, nothing
  written; `add-schedule.py` asked for a withheld kind ⇒ refused. Mutants, one per check:
  the base over the first two passes only, the long rows left out of the maximum, 6 for a Falcon kind, the pass
  count check skipped, the kind-set check skipped, the pass-id check skipped, the long-row check skipped, a
  non-finite figure priced, one kind's failure refusing the whole table. The timed rows (FP-7): each
  generator's file holds, per kind and timed class, one row of 65,536 B with its expected word and none longer, and
  the file's check and every reader replay it. A check compares the SCaaS testnet profile's listed addresses and
  first activation timestamps with its chain spec's schedules (an absent key included), so the sender and `DeployBase`
  cannot agree on a stale timestamp.
- Deploy, `DeployBase` (the five kinds; the harness with a test precompile and its test profile): the wrapper present
  ⇒ the registry's `verifierOf(kind)` is the computed address and its `PRECOMPILE()` the candidate; the wrapper
  missing ⇒ `PQ_WRAPPER_MISSING <kind>` and no registry; the fork block before the activation ⇒ Solidity; one flag
  `off` with the wrappers present ⇒ Solidity for its kinds, the other flag's kinds unchanged; a profile that lists
  none or does not keep its own ⇒ Solidity (`DeployBase` is the only decider, so this covers every entry point); the
  book's path per kind (`precompile <address>`, `cache`, `solidity`; FP-9); a one-key schedule ⇒ one precompile-backed
  and one Solidity verifier; a lowered cap ⇒ another address, and the wrapper of the larger cap is
  `PQ_WRAPPER_MISSING`. Mutants: the missing-wrapper refusal turned into Solidity, the activation comparison, the cap
  left out of the address, a Draft address as a candidate.
- Deploy, the sender: a reverting simulation ⇒ `PQ_PROBE_FAILED <kind>` with zero sends, counted over every send of
  `deploy.sh evm` with the `0x0142` verifier still to create, also when another kind's simulation passed; code already
  there, a candidate before its activation, an unlisted kind, its flag `off` ⇒ no send for it;
  `deploy.sh evm` with `UA_GEN_BOOK` sends no wrapper, with a valid book and with a stale one (`GEN_NOT_LATEST`); a
  failover mid-read restarts the read; the sender's address equals `DeployBase`'s for each kind.
- FP-6's cap property per kind; FP-16's two refusals; a set label with either flag at the other value ⇒ refused by the
  set check; a crossed registry entry ⇒ no gas row (FP-11); FP-13's e2e cases. e2e on the local Nethermind copy with its
  run-time test profile (FP-9): the five kinds register and verify on the precompile path after the activating block,
  and on the Solidity path with the listing left out and in the opposite-mode run.

## 5. Where it is built

In the Merkle hash plan's round, on `pqz-anonymity-build`; the plan's revision names the tasks. The order the gate rule
forces ("gate once, on the final core tree"): the Rust export, FP-7's generator and **its whole file (the timed rows
included)**, FP-8's target and FP-15's clean-build inputs change `ffi/src` and the files the gate reads, so they land in
Part A, before its Task 8; the C# shell, the schedule keys, the keep, no-rise and genesis checks and `FnDsaKat` in
Task 9; Task 11 prepares the calibration's Falcon inputs from FP-7's timed row ids and the pass outputs, adding no
row, and the ML-DSA timed rows and the all-zero check (FP-7, FP-10) (the calibration's inputs, outside the gated core paths);
FP-6, FP-9, FP-11, FP-13 and FP-16 on the contract and deploy side after Task 9, with contract suites at the default set
and the set-sensitive tests at the other three (AGENTS.md), their runs on a real node on the node image built with Task
10's library pin, whose identity the results record; the prices in the owner's run (Task 30, two or more Falcon passes); docs in
Task 14.

Deploy files (§0 item 7): `src/ua/{FnDsa,MlDsa}.sol` (the constructors); `script/DeployBase.sol` (one per-kind function
replaces `_mldsaVerifier`, its probes and its binding of a handed-in verifier); `script/pq_verifiers.py` (reduced to the
sender; `0x0142`'s step as it is); `smartcontracts/scripts/deploy.sh` (no step with `UA_GEN_BOOK`, no verifier env for
the five kinds); `script/onchain/{mldsaalt.sh,MldsaAlt.s.sol,mldsa_on.py}`, `script/deploybook.py`
and `script/pqz/e2e.py` (the two flags, the shared sender); `pqz-core/nethermind/chain/e2e.py` (a caller of the
`MldsaVerifier` constructor); `chain-uids.json`; `test/ua/UADeploy.t.sol`,
`test/governance/GovDeploy.t.sol`, `test/helpers/{DeployHarness,MldsaKit}.sol`. To `smartcontracts/evm/legacy/` (FP-16,
and the superseded handoff with it): the ML-DSA part of `script/PqPrecompileProbe.sol`, the probe, candidate, Draft,
cap-check and verify-only code of `script/pq_verifiers.py` with `script/test_pq_verifiers.py`, the `DeployBase`
functions FP-13 and FP-16 name, and the tests that pin them.

Docs the build updates: [core-l1](2026-12-05-core-l1.md) §2 (a Falcon section beside ML-DSA) and §4;
[pq-zero-knowledge](../../contracts/pq-zero-knowledge.md) §9.2 (the plugin's precompiles); accounts CTR-UA-0023,
CTR-UA-0040 and CTR-UA-0069 (Changes); `docs/networks/evm.md` §3, its deploy runbook and NET-EVM-0015 (the addresses,
the prices, the keep commitment, the profile's fields, the two flags); CTR-UA-0064 (the refusal of FP-16, and the deploy
rule of §0 item 7); `FnDsa.sol`'s NatSpec (its 666-byte headered form is not EIP-8052's signature, §6);
the Merkle plan, before its Task 8, gains the Falcon and FP-13 tasks of this section; its Task 9 edits the genesis
schedule's ML-DSA prices and its Task 13's new schedule gains the Falcon keys, both as FP-4 "Where the calibrated
prices enter" says; this directory's README (the row under L1 verification).

**Revision 10's code changes** (§0 item 8), as required properties; §4 names their tests and mutants:
- `pqz-core/nethermind/Nethermind.Pqz/FnDsaPrecompile.cs`: both degrees' data gas is FP-2's formula with Falcon's own
  constant. Today both call `MlDsa.Gas`, whose 6 stays ML-DSA's. Tests in `Nethermind.Pqz.Test/FnDsaTests.cs`.
- `pqz-core/nethermind/pq_price.py`: FP-10's price rule and its checks, and nothing else: the base per kind over
  every pass with the kind's own per-word figure (64 for a Falcon degree, 6 for an ML-DSA level); any number of
  passes from two; the whole-input refusals; the two per-kind checks, the table holding the priced kinds only and
  the output naming each withheld kind with its reason and rows. Its slope fit and the refusals that served it
  (the slope limit, the distinct word counts, the missing class) leave. Tests in `test_pq_price.py`. Its usage text
  follows (`calibrate.sh`, the plugin README); `chain/add-schedule.py` refuses a kind the table lacks.
- The long row (§0 item 9 (b)), for the five kinds. Falcon: the generator `pqz-core/ffi/src/bin/fndsa-vectors.rs`, whose list of timed
  lengths ends at 4,096 today, gains 65,536; `smartcontracts/vectors/fndsa/verify.json` is regenerated, never
  edited; its check (`check.py`) and its readers (Rust, C#, forge) take the new rows: the Rust reader's test
  `fndsa_timed_rows_cover_fit` (`pqz-core/ffi/tests/fndsa_vectors.rs`) asserts no timed row above 4,096 B today, and
  its ceiling becomes "65,536 present per degree and class, nothing above", its frame-length, word and draw checks
  staying. FP-8's maximum input length follows (`pqz-core/fuzz/run.sh`, 8,192 today). ML-DSA:
  `pqz-core/nethermind/mldsa_rows.mjs`, whose length list also ends at 4,096, gains 65,536, and `mldsa-rows.json`
  is regenerated. The calibration (`Calibrate/PqVerify.cs`) takes the rows by their mark and carries no length
  list. The start-up KAT's embedded rows (`FnDsaKat`) do not change.
- The gate. The Falcon generator is under `ffi/src` and its file is read by the gate's steps, so this one addition
  follows the gate rule (AGENTS.md, "Gate once, on the final core tree"): the affected steps before the merge, the
  full gate as its post-check on the final tree. The export, the native library and its pin do not change.
- Text: the plugin README's two Falcon rows; the Merkle hash plan's Task 7a (the timed lengths and the one addition
  after Task 8, FP-7), Task 9 formula, Task 11a checker steps, Task 13 and its question 1. Task 13 asks
  `add-schedule.py` for exactly the Falcon kinds the table holds, over the owner's passes. Its test requires those
  keys present and a withheld kind's key absent with its address outside the precompile set; that kind stays on the
  Solidity path ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)). Activating one priced degree while the other is
  withheld is not a new rule: it follows from the per-kind refusal (§0 item 9 (c)) and FP-4's keys, each checked on
  its own.
- No contract or deploy change: no Solidity file carries the per-word charge, and FP-6's `probeGas` and the caps
  come from the registry cap, not from the price. The native library and its pin do not change; the plugin assembly
  does, so the runs on a real node use an image built after it.

## 6. Open, for the owner

1. **EIP-8052.** Resolved (owner 2026-12-10): not followed; FP-2 stays as built, one call, `pk ‖ sig ‖ msg` with a
   message of any length, 64 gas per message word. EIP-8052's two-call form, which takes a 32-byte message hash, is
   not followed. On the UA path the registry already passes the 32-byte `ua_msg`, so the hashing work on that path
   matches EIP-8052's. No comment goes to the EIP-8052 authors. EIP-8052 as described: a draft (2025-10-17), Falcon-512 only,
   split into a hash-to-point call (input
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
5. **ML-DSA's 6 per message word** (not changed by revision 10). The ML-DSA precompiles also absorb the message with
   SHAKE256 and charge `MlDsa.Gas`'s 6 per word, and their keys are active from genesis, so on a running chain a
   higher charge would be a price rise (§0 item 5, with the rule's scope). The passes of 2026-12-09 do not settle
   their cost per word: up to 4 KiB it is inside the noise of the p99. The least-squares slopes over all 16 passes
   (rows of at least 1 KiB, unrounded) are, valid and late refusal: `mldsa44` 2.2 and −15.7, `mldsa65` −47.9 and
   104.2, `mldsa87` 88.0 and 124.3 gas per word. Revision 10 adds a 65,536-byte row per level and class (§0 item 9
   (b)); its figures enter the level's base, which is raised to them
   ([CTR-PQZ-0011](../../decisions/CTR-PQZ-0011.md#calibration-raise), owner 2026-12-13). Open: whether ML-DSA keeps 6. An ML-DSA level never holds back a Falcon price
   (§0 item 9 (c)).

## 7. Revisions (2026-12-08; revision 10 2026-12-09)

Reports and verifications are outside the repository (the review directory of 2026-12-08 12:52); every P1 and P2 was
verified before its fix (ARCH-POS-0037), by the verifier each round's entry below records: a fresh Codex session for
rounds 1 to 4, a fresh Fable agent for rounds 5 (both parts), 6 and 7. Revisions 1 to 7 are the record of their rounds:
the deploy rules they name (the probe outcomes, the handoff binding, the script cap check and the `FNDSA_*` refusals)
are replaced by revision 8; the flags are as revision 9 states.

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

**Revision 8, the deploy direction (owner 2026-12-08, §0 item 7).** Written by Fable. Every round had found new deploy
rows on two causes: the path was decided twice, in the Python chain step and in `DeployBase`, and joined by a handoff;
and two unused paths were refused in place at every entry point. Rewritten: FP-6 (the gas argument, the cap in the
address); FP-9 whole (one flag, two again in revision 9; `DeployBase`'s per-kind rule, the sender; no outcome, no
handed-in verifier, no script cap check, no re-check at broadcast); FP-13 (a), (b), (c), (d), (f) into "ML-DSA takes
the same rule", the standalone e2e kept; FP-16 (the code to `legacy/`, one refusal each where `DeployBase` reads the
input, no test-only seam; `DRAFT_PROBE_UNAVAILABLE` now precedes every registry transaction, not every send); FP-11's
deploy-set paragraph (a label fixes the flag value, which replaces revision 7's controller's call); §3, §4, §5. Names
that leave: the `*_VERIFIER` env of the five kinds, the outcomes `none` / `match` / `error`,
`FNDSA_PRECOMPILE_UNLISTED`, `FNDSA_PROBE_FAILED`, `FNDSA_PROBE_ABSENT`, `FNDSA_STALE_NONE`, `FNDSA_CAP_SHORT`,
`DRAFT_PROBE_UNCONFIRMED`. Every other rule is as in revision 7.

Codex round 6 (over revision 7). It found round 5B's rows fixed, X-19 in part: the first-schedule test's `pqz`
comparison stays as it is (FP-4, plain text). Its new rows:
- C-22 (P2, a later-generation deploy mines a generation-1 wrapper before `GEN_NOT_LATEST`): impossible, no chain step
  runs with `UA_GEN_BOOK` (FP-9); its test is in §4. Round 7 found it closed.
- C-23 (P2): its first part (FP-9 listed the standalone e2e as reaching `DeployBase`) was fixed in revision 8. Its
  second part (how the run-time test profile is confined to the local copy) was ruled wording (P3) and is fixed in
  revision 9.
- X-22 (P2, the real-node runs need the image of Task 10's pin) and C-24 (P3, the expected result per degree on a
  one-key chain): fixed by text in revision 8 (§5, FP-11); round 7 found both fixed.
- P-19 (P2, the source schedule of the provisional check after Task 13): confirmed, fixed in revision 9.
- X-23 (P3, the reads behind a gas row's publication): ruled wording, fixed in revision 9.

**Revision 9, Codex round 7 and the two flags (owner 2026-12-08, §0 item 7 (e)).** Written by Fable. Codex round 7 over
revision 8: rework, with eight new rows (C-25, A-16, C-26, X-24, X-25, X-26 as P2; C-27, P-20 as P3). A fresh Fable
agent verified them with round 6's three open rows: P-19 confirmed (P2); A-16 and X-25 confirmed (P3); C-23, X-23,
C-25, C-26, X-24, C-27 and P-20 wording (P3); X-26 rejected, since the owner's change keeps `MLDSA_PRECOMPILE` as
built, with a P3 residue. The flag change: `MLDSA_PRECOMPILE` and `FNDSA_PRECOMPILE` replace revision 8's
`PQ_PRECOMPILE` in §0 item 7 (e), FP-9, FP-11, FP-13, §4 and §5; the book keeps `mldsa_precompile` and gains
`fndsa_precompile`. Applied: the provisional check compares with the `0x0` schedule of `chain/engine-pqz.json` (P-19 →
FP-4); the standalone e2e takes a run-time profile only when its key equals the node's chain id and block-zero hash
(C-23 → FP-13); the gas row's registry read through the node list (X-23 → FP-11); the standalone e2e applies FP-9's
per-kind rule through the sender's address function, an existing wrapper included (C-25 → FP-13); the five simulations
before every send of the chain step, the `0x0142` creation included (A-16 → FP-9, §4); FP-9 picks the backend only,
the budget and cache-part checks decide whether a kind is installed, one general sentence, and §4's `deploy.sh
hedera` case leaves, the unlisted-chain test through `DeployBase` covering every entry point (C-26, owner 2026-12-08 →
FP-9, §4); the book's software path is
`cache` for ML-DSA and `solidity` for Falcon (X-24 → FP-9, §4); the second Python caller of the constructor in §5's
list (X-25); a label fixes both flags and the set check reads both (X-26's residue → FP-11); the cap property's
metered test backend (C-27 → FP-6); a read failure is not `PQ_PROBE_FAILED` (P-20 → FP-9). No rule id is added.

**Revision 10, the charge per message word (owner 2026-12-09, §0 item 8).** Written by Fable, after the calibration
of 2026-12-09, whose checker refused on the slope each time it ran. Revision 9 closed the review
rounds; this revision's one review is the entry below. Changed: FP-2 charges 64 per message word, Falcon's own constant, where
revisions 1 to 9 took the ML-DSA formula's 6; FP-10's base is over every pass with 64 per word, and its slope check
is one fit per degree and class over all passes with the limit 64, where revision 9 fitted each pass against 6;
FP-13 (h) keeps 6 for ML-DSA; §3's denial-of-service entry, §4's price and checker tests and mutants and §5's files
follow; §6 item 5 records ML-DSA's per-word charge as open. This overrides round 4's rejection of P-3 for Falcon: the
measurement settled its per-word cost. Then, by the owner's rulings of the same day on the two points this revision
first left open (§0 item 9): the checker's refusals are per kind, so one kind's shortfall withholds that kind's
price only (FP-10, FP-13 (h)); and the timed rows gain 16 KiB and 64 KiB messages for the five kinds, in place of a
higher minimum of passes (FP-7, FP-8, FP-10, FP-13 (h), §4, §5). No rule id is added.

**Revision 10, Codex review (2026-12-09).** One Codex round over revision 10 (area C), six rows, each ruled by a
fresh Fable agent before its fix (ARCH-POS-0037): C-1, C-2 and C-3 confirmed (P2), C-5 confirmed (P3), C-4 and C-6
wording (P3). None reopens an owner ruling. Applied: the checker's row-set check per kind, the long rows required
in every pass (C-1 → FP-10, §4); a pass given twice or without an id refuses the run (C-2 → FP-10, §4); the plan's
Task 13 asks for the kinds the table holds, a withheld degree staying on Solidity (C-3 → §5); the fuzz maximum
counts the target's selector byte (C-4 → FP-8); the Rust reader's timed-row test and the plan's Task 7a named
(C-5 → §5); the measured figure is the whole verify's slope, its cause the absorb (C-6 → §3). Also the scope of the
no-rise rule (owner 2026-12-09 → §0 item 5).

**Revision 10, the slope fit removed (owner 2026-12-09, §0 item 9).** The review of the slope check did not
converge, and the owner replaced it with the maximum rule: FP-10's price is the largest `gas − w · words` over every
row of every pass, and the only checks are the whole-input refusals and, per kind, the 65,536-byte row in each class
in every pass and finite figures. Removed with it: the least-squares fit and its limit, its preconditions, the
row-set check of C-1 (what stays of it is the long-row check), the 16,384-byte rows, and their tests and mutants.
The two entries above record the earlier form. Kept: FP-2's 64 per word, the per-kind refusal, C-2 to C-6 and the
no-rise rule's scope.

**Revision 10, one rule for the five kinds (owner 2026-12-09, §0 item 10).** A restructure with no new check: the
table at the head of §2 holds what differs per kind; FP-13's (e), (g) and (h) are read in FP-4, FP-6, FP-7 and
FP-10, and FP-13 keeps the standalone e2e; FP-16 is as it was. Where the entries above cite a lettered part of
FP-13, that is its place at the time.

**Revision 10, Codex round 2 (2026-12-09).** Five rows over the rewritten revision, each ruled by a fresh Fable
agent before its fix (ARCH-POS-0037), all P3: C2-1 and C2-2 confirmed, C2-3, C2-4 and C2-5 wording. Applied, as
scoping of text and no new check: what `MldsaVerifier` shares of FP-6 (C2-1); FP-10's closing text is Falcon's, an
ML-DSA figure enters no schedule (C2-2); the built ML-DSA floors stay (C2-3 → §2); the long-row test's wording
(C2-4 → §4); a long row raises the base (C2-5 → §3).

**Revision 10, owner rulings of 2026-12-10.** Recorded, no rule changed in code: FP-2's one-call layout stays,
EIP-8052 not followed (§6 item 1 resolved, §0, FP-2); `pq_price.py`'s refusal of an existing output path, a
directory or a path ending in `/`, and of a non-finite `msgLen`, and words rounded up for a fractional one (FP-10,
§4); no upper bound on a price in `add-schedule.py`, the node failing closed beyond a 64-bit signed integer (B-6
rejected → FP-4).
