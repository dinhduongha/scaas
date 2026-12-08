# Spec: Falcon (`fndsa512`, `fndsa1024`) on the EVM, precompile or Solidity

2026-12-08. Status: **SPECIFIED**, nothing built. Everything cryptographic is **UNAUDITED**. Written by Opus (owner
2026-12-08: Fable is out of credits; this spec is written by Opus and reviewed by Codex, an exception to
[ARCH-POS-0036](../../decisions/ARCH-POS-0036.md) for this spec only). Rule ids here are local (`FP-n`); the build turns
them into Changes of [CTR-UA-0023](../../contracts/accounts.md#CTR-UA-0023),
[CTR-UA-0040](../../contracts/accounts.md#CTR-UA-0040), [CTR-PQZ-0010](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0010),
[CTR-PQZ-0011](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0011) and NET-EVM-0006, and a `docs/decisions/` entry with
§0 in full. **Scope: EVM.** The model is the ML-DSA spec
[2026-11-15-mldsa-precompile-cache.md](2026-11-15-mldsa-precompile-cache.md): the same two-path rule, the same probe, the
same output rule, the same start-up checks. Falcon is simpler: its Solidity verify already fits every EVM chain, so there
is no cache.

## 0. Owner rulings this spec implements (2026-12-08)

1. The PQZ Nethermind plugin gains a Falcon verify precompile **in this round**, at the Merkle hash plan's Task 9
   ([2026-12-08-pqz-merkle-hash.md](../plans/2026-12-08-pqz-merkle-hash.md)). It does not wait for FIPS 206.
2. The Falcon code is **Rust** (the vendored falcon-rs), in the plugin's pinned native library; the precompile itself is a
   thin C# shell, as `MlDsaPrecompile.cs` is for ML-DSA.
3. This spec is written by Opus and reviewed by Codex.

Not ruled, recorded as the controller's calls (the owner may override each): no SLH-DSA precompile (its Solidity verify is
0.79 M, hash-only, already on the SHA-256 precompile `0x02`); the layout of FP-2, not EIP-8052's (§6 item 1); the
addresses of FP-2 (§6 item 2).

## 1. Why

Falcon verifies in pure Solidity today (`smartcontracts/evm/src/ua/FnDsa.sol`, `FndsaVerifier`): `fndsa512` 2.27–2.35 M gas
(cap 2,500,000), `fndsa1024` 4.73–4.93 M (cap 5,250,000, provisional) (`docs/contracts/accounts.md`, the verify-cost
table). Both fit EIP-7825's 2^24 and the 75 % budget rule on every EVM chain whose budget is at least 7,000,000, so this is
a cost change, not a fit: a precompile brings one verify to a calibrated price of the order of the ML-DSA precompiles
(59,000 to 135,000). Neither .NET nor OpenSSL implements Falcon; the falcon-rs tree the signer already uses does.

## 2. Rules

**FP-1 (two paths, exactly one per verifier).** A Falcon kind (`0x0132` `fndsa512`, `0x0135` `fndsa1024`) verifies through
exactly one of: (a) the chain's Falcon precompile (FP-2), chosen by `FndsaVerifier`'s constructor probe, or (b) the pure
Solidity `Falcon.verify` of `FnDsa.sol`, unchanged. There is no third path and no fallback at call time: a verifier whose
probe passed calls the precompile only. A chain without the precompile keeps every Falcon kind ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)).

**FP-2 (the precompile's interface).** Two addresses, one per parameter set, as ML-DSA has one per level:
`FNDSA512` at `0x…5caa0015` and `FNDSA1024` at `0x…5caa0016` (the next free addresses after `MLDSA87` `0x…5caa0014`).
- Input: `pk ‖ sig ‖ msg`, split at fixed lengths: `pk` 897 B (`0x09 ‖ h`) / 1,793 B (`0x0A ‖ h`); `sig` the round-3
  padded signature, 666 B (`0x39 ‖ salt(40) ‖ compressed s2`, zero-padded) / 1,280 B (`0x3A ‖ …`); `msg` every byte after,
  any length, the empty message included.
- Output: always exactly 32 bytes: the word 1 iff the signature verifies, else the word 0. An input shorter than
  `PK + SIG` is the word 0. The call never reverts on any input.
- Verdict: the acceptance set of `Falcon.verify(logn, pk, msg, sig)` in `FnDsa.sol`, byte for byte: the headers `pk[0] =
  logn` and `sig[0] = 0x30 + logn`; `h`'s 14-bit big-endian coefficients each `< q`; the reference `comp_decode` (sign bit,
  7 low bits, unary high part, `|v| ≤ 2047`, no "−0", every bit after the last coefficient zero, the padding zero);
  `c = HashToPoint(salt ‖ msg)` by SHAKE256 with the `t < 61445` rejection; accept iff `‖s1‖² + ‖s2‖² ≤ ⌊β²⌋` (34,034,726 /
  70,265,242), with `≤` as the reference `l2bound` and `FnDsa.sol` (EIP-8052's text says `<`; FP-2 follows the reference).
  Where the precompile and `FnDsa.sol` could differ, the Solidity verifier is the reference; FP-7's differential rows are
  the check.
- Gas: the schedule's `fndsa512Gas` / `fndsa1024Gas` + 6 · ⌈max(0, L − PK − SIG) / 32⌉ (the ML-DSA formula, `MlDsa.Gas`);
  the per-word term covers the message's SHAKE256 absorb.

**FP-3 (the implementation).** The verdict is computed in Rust, in the plugin's native library `libpqz_ffi.so` (the one
library the plugin pins, hashes and loads from a sealed anonymous file, `Native.cs`), through one new C ABI export. The
Rust side:
- uses the vendored falcon-rs 0.4.0 with feature `round3`, i.e. the falcon-rs 0.3.1 tree it re-exports (the code the
  signer `ua-rs` uses; `vendor/falcon-rs-0.4.0.VENDORED.md`), and calls its padded-signature verify;
- checks the fixed lengths and the two headers itself before calling it, so the split of FP-2 never depends on the
  library's parsing;
- is deterministic and integer-only (falcon-rs `vrfy.rs` and `codec.rs` use no floating point; a falcon-rs version change
  re-checks this by reading the verify path and by FP-7's rows);
- never panics on any input (bounded decode; FP-8's fuzz target); the export catches an unwind at the boundary and returns
  a fault status, never a verdict.
The C# shell (`FnDsaPrecompile.cs` or a sibling of `MlDsaPrecompile.cs`): the address, the schedule's price, the 32-byte
output, and the fault boundary of FP-5. It adds no cryptography of its own.

**FP-4 (the schedule).** Two optional keys per `engine.Pqz` schedule, `fndsa512Gas` and `fndsa1024Gas`, as `mldsa87Gas` is
optional: a schedule without a key leaves that address out of the precompile set (`PqzReleaseSpec`) and prices it as no
schedule does (`ulong.MaxValue`). Each value is a positive integer, refused at start-up otherwise. `add-schedule.py` writes
them (flags `--fndsa512`, `--fndsa1024` or one `--fndsa`); the values are the calibration's (FP-10), never an estimate.
The keys belong to every set's schedule alike: Falcon does not depend on the PQZ parameter set.

**FP-5 (start-up and faults).** Start-up refuses (`PQZ-REFUSE`) unless the library returns the compiled-in known answers:
the SHA-256 of the verdicts over the FP-7 rows equals a constant in the plugin (`FnDsaKat`, as `MlDsaKat`), checked at
start-up before the precompile set is built; `PQZ-START` logs that hash beside the ML-DSA one. The library's SHA-256 pin
moves with the new export (the Merkle plan's Task 10 re-pins it). At run time: a verdict status gives the word; any other
status, or any exception in the shell, is a fault of this node, never a verdict: `PqzPrecompile.NodeFault`, exit 120, with
the whole operation (the output allocation included) inside that boundary, as ML-DSA's non-cryptographic exceptions.

**FP-6 (the contract side).** `FndsaVerifier` takes the ML-DSA verifier's shape:
- constructor `(kind, candidate, probeValid, probeInvalid)`; `PRECOMPILE` an immutable, `candidate` iff
  `PqUA.probe(candidate, probeValid, probeInvalid)` passes and both probes are exactly `PK + SIG + 32` bytes of this kind,
  else 0 (pure Solidity);
- `verify(keyData, message, sig)`: wrong `keyData` or `sig` length ⇒ false (the fixed split, for both paths); with a
  precompile, `PqUA.callBool(PRECOMPILE, keyData ‖ sig ‖ message)` (exactly 32 bytes equal to 1); without, `Falcon.verify`
  as today; `verifyPop` unchanged (the same `verify`).
- The message is the 32-byte `ua_msg`, as today (Falcon has no context string; `ua_msg` carries `TAG(kind)`).
- Nothing else in the registry changes: no new storage, no new entry, no typehash, no layout pin moves.

**FP-7 (the vectors).** One generated file, `smartcontracts/vectors/fndsa/verify.json` (name by the plan), the single
source the three implementations read: forge (`Falcon.verify` and `FndsaVerifier`), Rust (the export) and C# (the plugin's
tests and `FnDsaKat`). Rows per set: the NIST KAT rows `FnDsa.t.sol` already reads; signatures from `ua-rs` over a 32-byte
`ua_msg`; and the negatives, each one change from a positive: each header byte, `h` coefficient `= q`, a "−0", `|v| =
2048`, a set bit after the last coefficient, a non-zero padding byte, a flipped salt byte, a flipped message byte, a
signature whose norm is exactly `⌊β²⌋` (accept) and `⌊β²⌋ + 1` (refuse) where one can be built (else stated as not built),
every length off by one, the empty and a long message. Each row records its expected verdict; every reader asserts it. The
generator writes the file; a hand edit is refused as for every vector file.

**FP-8 (fuzz).** A target in `pqz-core/fuzz` over the export: any input, no panic, a 0 or 1 verdict, and the same verdict
twice. Run time as the other targets' (the gate's fuzz step).

**FP-9 (deploy).** A deploy flag `FNDSA_PRECOMPILE=on|off` (default `on`; no codegen), the ML-DSA flag's twin:
- `on`: each Falcon kind uses the precompile where the chain's probe passes, else Solidity; `off`: Solidity everywhere,
  and an `FNDSA512_VERIFIER` / `FNDSA1024_VERIFIER` env is refused by name.
- Candidates by probe, never by assumption: the SCaaS testnet's `0x…5caa0015` / `0x…5caa0016`. The probe inputs are an
  FP-7 positive row and the same row with one signature byte flipped.
- forge's EVM has no such precompile, so the precompile-backed verifiers are built on the chain by the deploy's first step
  (`script/pq_verifiers.py`, CREATE2 with `DEPLOY_SALT`, as for ML-DSA) and handed to `DeployBase` by env; `DeployBase`
  checks `KIND()`, `PRECOMPILE() != 0` and the CREATE2 address.
- A probe whose RPC or call fails (as distinct from a probe that answers "no") refuses the deploy by name; never a silent
  fall back to Solidity. The deploy JSON records `fndsa512_verifier`, `fndsa1024_verifier`, the path each took
  (`precompile <address>` or `solidity`) and `fndsa_precompile`.

**FP-10 (prices and caps).** The two prices come from the calibration (the L0/L1 plan's Task 30, the owner's grant of
2026-12-08 to run it): the plugin's `Calibrate` measures both precompiles at the 32-byte message, on the worst case (a
valid signature: the full verify), with the method the ML-DSA prices used (p99 against the `t_ecMul` reference, two
passes, the larger). Until measured, no price exists and no schedule carries the keys. Caps: the Solidity path keeps
2,500,000 / 5,250,000; the precompile path keeps the same caps until a measurement on the SCaaS testnet
(`FndsaVerifier.verify` through the precompile) sets lower ones with the margin policy of the ML-DSA caps (MD-11); a larger
cap only reserves more gas, so the interim value is safe. A cap change moves the PQZ debit bound's figures of MD-13 for a
Falcon holder: stated, re-measured, old → new.

**FP-11 (matrix and gas rows).** The matrix's `verifiers` group asks both Falcon kinds through the deployed path; the
existing opposite-mode group (`mldsaalt`, MD-8) extends to Falcon (or a twin group; the plan names it) so one run on the
SCaaS testnet measures precompile against Solidity under Nethermind's real cap. On anvil the precompile side is skipped by
name. The SDK's per-chain gas rows gain the precompile path's measured rows ([sdk-gas-table rule](../../clients/scaas-sdk.md));
no gas figure in SDK code.

**FP-12 (what does not change).** The key and signature formats; `ua-rs`, `clientkeys` and every `ua-*`; the node's jobs,
allow-lists and guards; the UA registry's storage, entries and typehashes; the other families (each gets Falcon in its own
round, [ARCH-POS-0040](../../decisions/ARCH-POS-0040.md)).

## 3. Security

- **Soundness.** The precompile must accept exactly the set `FnDsa.sol` accepts. A wider set lets a forged signature
  authorize on a chain with the precompile and not on one without; a narrower set strands keys. FP-7's differential rows,
  read by all three implementations, and FP-3's own length and header checks are the guard; the norm bound is `≤` on both.
- **Consensus.** Every node must return the same word. The library is pinned by SHA-256 and loaded from the hashed bytes;
  the verify is integer-only; `FnDsaKat` refuses a node whose library answers differently. A fault exits the node (exit
  120) instead of returning a word another node might not return.
- **Denial of service.** The price is the calibrated worst case (a valid signature, the full verify); an invalid input
  exits earlier and costs less. The message's absorb is charged per word. No input can panic the library (FP-8).
- **No secrets.** Verification reads public data only; no constant-time requirement; [ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)
  does not apply (nothing is decrypted).
- **Code provenance.** falcon-rs 0.3.1 was read by Fable on 2026-11-26 (`docs/audit/audited/vendor-falcon-rs.md`; 0 P0,
  0 P1, 3 P2, 9 P3); that read is not an audit round and does not cover 0.4.0's own code or this use. The export and the
  shell are **UNAUDITED** until an AI audit round covers them at their commit ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)).
- **The probe.** A candidate that answers 1 on the valid probe and 0 on the invalid one could still differ elsewhere; on
  the SCaaS testnet the candidate is this plugin, checked by FP-7 at start-up; on another chain, a Falcon precompile at
  those addresses is used only if it passes the probe, and the release notes say the probe is not a conformance test.

## 4. Tests and mutants

- Rust (`pqz-ffi`): every FP-7 row through the export, its expected verdict; the length and header checks before the
  library; a panic inside the library seam returns the fault status, never a verdict. Mutants: the bound `≤` → `<`, a
  skipped header check, a skipped length check, a verdict from a fault status, the per-set length table swapped.
- C# (`Nethermind.Pqz.Test`): the 32-byte output on every row; a short input ⇒ 0; the price formula at 0, 32 and 33
  message bytes; a schedule without the keys ⇒ address absent and `ulong.MaxValue`; a non-positive key ⇒ start-up refusal;
  `FnDsaKat` mismatch ⇒ `PQZ-REFUSE`; a fault status ⇒ `NodeFault`. Mutants: the shell's zero word on fault, the per-word
  term dropped, the KAT check skipped.
- forge: `Falcon.verify` on every FP-7 row (the reference side); `FndsaVerifier` with a test precompile at the candidate
  address (a test contract with FP-2's interface over `Falcon.verify`): the probe passes and fails as specified, a wrong
  probe length ⇒ Solidity, the precompile path returns its word, a reverting or wrong-length answer ⇒ false. Mutants: the
  probe's exactness, the fixed split skipped on the precompile path, `callBool`'s length check.
- Deploy: `FNDSA_PRECOMPILE=off` with a verifier env ⇒ refused by name; a failing probe call ⇒ refused by name; the deploy
  JSON fields. e2e on the local Nethermind copy (`pqz-core/nethermind/chain/copy.sh`): both kinds register and verify on
  the precompile path and, in the opposite-mode group, on the Solidity path.

## 5. Where it is built

In the Merkle hash plan's round, on `pqz-anonymity-build`; the plan's revision names the tasks. The order the gate rule
forces ("gate once, on the final core tree"): the Rust export, FP-7's generator and file and FP-8's target change
`ffi/src` and the files the gate reads, so they land in Part A, before its Task 8; the C# shell, the schedule keys and
`FnDsaKat` in Task 9; the calibration's inputs in Task 11; FP-6, FP-9 and FP-11's contract and deploy side after Task 9
(contract suites at the default set and the set-sensitive tests at the other three, AGENTS.md); the prices in the owner's
run (Task 30); docs in Task 14.

Docs the build updates: [core-l1](2026-12-05-core-l1.md) §2 (a Falcon section beside ML-DSA) and §4;
[pq-zero-knowledge](../../contracts/pq-zero-knowledge.md) §9.2 (the plugin's precompiles); accounts CTR-UA-0023 and
CTR-UA-0040 (Changes: two paths for Falcon); `docs/networks/evm.md` §3 (the precompile addresses and prices); this
directory's README (a row under L1 verification).

## 6. Open, for the owner

1. **EIP-8052.** Not followed. It is a draft (2025-10-17), Falcon-512 only, split into a hash-to-point call and a core
   call that takes the challenge, with a strict `<` bound and an unclear failure output (no data or all gas burnt). FP-2
   keeps the reference semantics of `FnDsa.sol` and the ML-DSA precompiles' one-call, 32-byte-word shape. If EIP-8052 is
   finalised, its precompiles can be added at their own addresses beside these; `FndsaVerifier` would then probe them as
   a second candidate, after a differential check against FP-7.
2. **Addresses** `0x…5caa0015` / `0x…5caa0016`: the next free ones in the plugin's range.
3. **Caps on the precompile path**: kept at the Solidity caps until measured (FP-10). Confirm, or name interim figures.
4. **Own addresses, not an op of the `PQZ` precompile.** Falcon could be a new op (16) of `0x…5caa0f01`; FP-2 gives it
   its own addresses instead: Falcon does not depend on the PQZ parameter set, and the ML-DSA precompiles and the EIPs
   place one verify per address. No EVM opcode is added either way.
