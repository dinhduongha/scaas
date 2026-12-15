> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# `FNDSA_MULTI` above 512 signers: figures and the way to build it (2026-12-15)

**Superseded the same day (owner 2026-12-15):** the cap rises to 1,024 in the branch `fndsa-multi-build`, by this
note's §4 L1 steps, and lever B became a key blob per member, not a blob per group: the
[spec](../superpowers/specs/2026-12-13-fndsa-multi-l01.md) §7 and §11, [CTR-UA-0077](../decisions/CTR-UA-0077.md). The
text below is the note as written before that.

**Owner 2026-12-15:** N above 512 is not built now. This note keeps the figures and the method, so the work can
start from here if it is ever needed. The cap of 512 signers per proof stays as the spec states it
([spec](../superpowers/specs/2026-12-13-fndsa-multi-l01.md) §8 item 5; CTR-PQZ-0052 `count` 1 to 512).

## 1. Where the 512 comes from

- It is the spec's own choice (Fable), not an owner ruling. The reason is in the spec's §7: the precompile's row,
  the calldata, and L2's key reads (about 21,000 gas a member [estimate]) bring 512 signers to about 16.0 M of the
  2^24 transaction cap.
- `FNDSA_MULTI_MAX_INPUT` (548,244 B) and `MAX_BODY` (68,438 B) are derived from the wire grammar for `k ≤ 9`.
- The precompile's input carries every signer's key: `op` 1 B, `count` 2 B, `message` 32 B, `keys` 897 B · N,
  then the proof frame (CTR-PQZ-0052). Aerie's verifier builds its statement from the keys, and a precompile reads
  no state, so the keys cannot stay out of the input.

## 2. Measured figures

**The precompile, k = 3 to 9** (Task 17 calibration, three passes, one core, load about 2; the files are
`pqz-core/nethermind/runs/2026-12-15-calib-fndsa-multi-17-pass{1,2,3}-fndsa-multi.txt`):

| k | N | p50 ms | largest p99 ms of the three passes | price (largest of the three, call 17-A) |
|---|---|---|---|---|
| 3 | 8 | 5.26–5.38 | 7.66 | 2,854,000 |
| 4 | 16 | 5.30–5.31 | 6.30 | 2,347,000 |
| 5 | 32 | 5.46–5.59 | 6.84 | 2,545,000 |
| 6 | 64 | 5.84–5.89 | 9.52 | 3,548,000 |
| 7 | 128 | 6.28 | 8.13 | 3,032,000 |
| 8 | 256 | 7.66–7.71 | 9.68 | 3,603,000 |
| 9 | 512 | 9.14–9.17 | 12.22 | 4,553,000 |

Cold first call in a fresh process: p99 71.5–85.9 ms. Peak RSS: 175–185 MiB.

**Aerie above 512** (the 2026-12-12 note, [lattice-aggregation-candidates](2026-12-12-lattice-aggregation-candidates.md)
§0 and §3.2, x86-64-v3 AVX2 laptop core, verify time): 12.3 ms at N = 1,024, 41.3 ms at N = 10,000. Per
signature with calldata, against 28,336 gas for a single Falcon-512 precompile verify: 0.22× at 1,024, 0.081× at
10,000. Published: 5.5 ms at 1K and 29.0 ms at 10K on an M4 Max.

## 3. One transaction at N = 512, 1,024, 2,048, 4,096 [estimates]

Method. Each row is an estimate, not a measurement.
- **Verify:** the price formula `1000·⌈6000·t / 0.016 / 1000⌉` with `t` the p99. Above 512, `t` is the 2026-12-12
  median, linearly interpolated between 1,024 and 10,000, times 1.33, the p99/p50 ratio at k = 9. Aerie pads N to
  a power of two.
- **Key reads:** the spec's 21,000 gas a member [estimate]. L2 is not designed yet.
- **Memory:** the EVM memory cost `3w + w²/512` of the keys alone, w = ⌈897·N / 32⌉.
- **Calldata:** a 40 B salt per record plus a proof of about 64 KiB, at 16 gas a byte. The EIP-7623 floor of 40 a
  byte is in brackets.

| N | verify | key reads | memory (keys) | calldata | total | against 2^24 (16.78 M) |
|---|---|---|---|---|---|---|
| 512 | 4.55 M (the price) | 10.75 M | 0.45 M | 1.38 M (3.44 M) | ≈ 17.1 M | at the cap (the spec says ≈ 16.0 M) |
| 1,024 | 4.6–6.2 M | 21.5 M | 1.70 M | 1.70 M (4.26 M) | ≈ 31 M | 1.8× |
| 2,048 | 5.9–7.8 M | 43.0 M | 6.61 M | 2.36 M (5.90 M) | ≈ 60 M | 3.6× |
| 4,096 | 8.3–11.1 M | 86.0 M | 26.1 M | 3.67 M (9.18 M) | ≈ 127 M | 7.6× |

The verify is never the obstacle. The keys are: their reads at L2, and above about 2,048 their memory.

**With the group's keys kept as SSTORE2 blobs** (§4 lever B). One use then copies them with `EXTCODECOPY`: a
cold 2,600 gas per blob plus 3 gas a word, at most 131,072 B a blob, so about 0.05 / 0.1 / 0.2 / 0.4 M.

| N | total | against 2^24 |
|---|---|---|
| 512 | ≈ 6.4 M | fits |
| 1,024 | ≈ 9.7 M | **fits** |
| 2,048 | ≈ 17.0 M | just over |
| 4,096 | ≈ 41 M | 2.5× |

## 4. How to build it if needed

**L1, the precompile (raise the cap to k = 10, N = 1,024):**
1. CTR-PQZ-0052: `count` 1 to 1,024.
2. Derive `MAX_BODY` and `FNDSA_MULTI_MAX_INPUT` for `k ≤ 10` from the wire grammar, as for `k ≤ 9`, with their
   tests. The input is about 0.92 MB of keys plus the frame, so about 1.0 MB.
3. Build Akita's setup for k = 10 (CTR-PQZ-0051 keeps one per `k`; measure its start-up time and memory).
4. Calibrate the k = 10 row on the reference machine, with the owner's word for the timing window. Use three passes
   and keep the largest, as call 17-A did.
5. Add the row in a new schedule. The rows k = 3 to 9 stay as they are: under ARCH-POS-0044 item 5 an active price
   never rises. Check that the schedule tool accepts a new `k` in a later schedule.
6. Add vectors at k = 10, run the gate at the four sets, and review: spec by Fable, review by Codex.

**L2, the kind `fndsa512-multi` (not built):**
- **Lever B, keys as blobs:** at group creation the contract checks each member key against the registry (its
  proof of possession) and writes the concatenated keys as SSTORE2 blobs. The group record holds their addresses
  and a hash. A use copies the blobs into the precompile's input. That brings 1,024 signers to about 9.7 M (§3).
- Without lever B, L2 holds its own cap below 512, as the spec's §7 already says.

**Above 1,024:**
- **Split:** proofs of 512 or 1,024 in separate transactions. Nothing changes, but the approval is no longer atomic.
- **A customer chain with a larger transaction cap:** about 60 M (2,048) or 127 M (4,096) gas without lever B, or
  17 M / 41 M with it. The precompile needs only its rows and limits (L1 steps 1–6 per `k`).
- **Keys out of the input:** the verifier takes a commitment to a registered key set instead of the keys. That
  changes the relation and the precompile's interface, so it needs a new `proofSystemId`, a new spec and a review.
  It also has to be checked against what Aerie's statement allows. The 2026-12-12 note's lever table (row 3, verifier
  precomputation per key set) records that `SHAKE256(pk, 64)` per key could move to registration.
