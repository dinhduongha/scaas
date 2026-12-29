# Spec: `fndsa512-multi`, L0 (the core) and L1 (verification)

2026-12-13. **Status: BUILT on branch `fndsa-multi-build` (not merged); UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). The plan's Tasks 1 to 15 are built and reviewed, and Task 16
(2026-12-14) moved the rules to [pq-zero-knowledge.md §9.8](../../contracts/pq-zero-knowledge.md#fndsa-multi), where
each has its status. The calibration is done (Task 17, the owner's run of 2026-12-15: the seven rows `k` = 3 to 9
and the self-test price are installed). Not done: the full gate on the final core tree, CI's arm64 job.
**Revision 2026-12-15 (SPECIFIED, not built): at most 1,024 signers a proof, and the list of member keys L2 reads
them from** (owner 2026-12-15; §7, §8 items 5 to 7, §9 items 5 and 16 to 21, §10 items 13 to 16, §11; the plan's
Part C; **two fix rounds of the same day** after its review: §11, its last two paragraphs). The ruling is [CTR-UA-0076](../../decisions/CTR-UA-0076.md) (owner 2026-12-12 and 2026-12-13). Plan:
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
this PQZ. They were defined here until the build; since 2026-12-14 each is defined in that document (§2 to §6
below point to it) and has its entry in `docs/decisions/`.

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
- Owner 2026-12-14, items 11 and 12 of §10, ruled after the review: `pqz-ffi`'s lock at Aerie's lower versions is
  confirmed for the test chains, on conditions; the no-rise rule holds for `fndsaMulti` as written.
- Owner 2026-12-15, items 13 and 14 of §10: the cap rises from 512 to 1,024 signers a proof (`k` ≤ 10) in this
  branch, before it merges; each member's key is read from a blob of its own, never from a blob per group, and the
  group's member list holds the blob addresses in a fixed order ([CTR-UA-0077](../../decisions/CTR-UA-0077.md)).
- [ARCH-POS-0044](../../decisions/ARCH-POS-0044.md) item 5 (owner 2026-12-08, scope 2026-12-09): an activated PQ
  verify precompile stays in every later schedule and its price never rises. `FNDSA_MULTI` follows it as written
  (CTR-PQZ-0052, CTR-PQZ-0053).

## 2. L0: the statement and the adaptation

**The rules of §2 to §6 moved on 2026-12-14** (the plan's Task 16) to
[pq-zero-knowledge.md §9.8](../../contracts/pq-zero-knowledge.md#fndsa-multi), which is now their one place: each keeps its id, and its text there
is this spec's at the move, with its status tag and the measured figures. The tables below only point to them. A
reference "§n" inside a moved rule is written "spec §n" there and points to §0 and §7 to §10 of this page.

| Rule | Subject | Status there |
|---|---|---|
| [CTR-PQZ-0045](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0045) | The statement; where each input of the kind is bound | BUILT |
| [CTR-PQZ-0046](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0046) | The round-3 adaptation (four changes); the security statement and its argument | BUILT |

## 3. L0: proof format, parameters, prover

| Rule | Subject | Status there |
|---|---|---|
| [CTR-PQZ-0047](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0047) | Proof format and size; `MAX_BODY` | BUILT |
| [CTR-PQZ-0048](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0048) | Parameters and their source; what the source says is missing | BUILT |
| [CTR-PQZ-0049](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0049) | Vendoring: the two pins, the seven patch files, the join, the lock | BUILT |
| [CTR-PQZ-0050](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0050) | The prover, native and wasm32 | BUILT |

## 4. L1: the FFI boundary and the precompile

| Rule | Subject | Status there |
|---|---|---|
| [CTR-PQZ-0051](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0051) | The FFI boundary: statuses, determinism, bounds, the verifier setup | BUILT; the NEON row pending on CI |
| [CTR-PQZ-0052](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0052) | The precompile `FNDSA_MULTI`: address, input, the failed call, `OP_SELFTEST`, keep | BUILT |
| [CTR-PQZ-0053](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0053) | Gas: the formula, the schedule keys, keep and no rise, the calibration | BUILT; the eight prices calibrated 2026-12-16 (Task 23; the owner's ruling of that day, §9 item 16's Change) and installed in schedule 2 |

## 5. Vectors and negatives

| Rule | Subject | Status there |
|---|---|---|
| [CTR-PQZ-0054](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0054) | Vectors, negatives, the calibration corpus | BUILT |

## 6. Gates

| Rule | Subject | Status there |
|---|---|---|
| [CTR-PQZ-0055](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0055) | The gate step, the four sets, the full gate, fuzzing, the review; the pending runs | BUILT; the calibration done 2026-12-15 (Task 17) and, for the revision, 2026-12-16 (Task 23, all eight rows); the full gate and the arm64 job pending |

## 7. What L2 needs from L1, and what L2 must do itself

Revised 2026-12-15 (owner: 1,024 signers; a key blob per member). The figures marked [estimate] are computed from
the gas schedule, not measured; the plan's Task 21 measures the list's part and Task 23 the row.

**The prices used** are those of the fork the SCaaS chains run, Amsterdam [repo:
`pqz-core/nethermind/chain/scaas-testnet/genesis.json`, EIP-7976, EIP-8037 and EIP-8038 on]: a cold account access
3,000 (EIP-8038; [the measured note](../../research/2026-11-30-gas8037-gasleft.md)); the calldata floor 15,000 + 64
gas a byte (EIP-7976; [evm.md](../../networks/evm.md)); 1,530 state gas a byte, 120 B a new account and 64 B
(97,920) a storage slot written for the first time (EIP-8037). Taken from the EIPs and not confirmed in this
repository: 100 for the read of `EXTCODECOPY` after the cold charge, and a cold `SLOAD` unchanged at 2,100. The 150
a signer for the loop and the 50,000 for the base and the call are this spec's guesses. **What Task 21 measures** is
the list's part of a use: the rows of the key blobs, of the list and of the memory. It does not measure the
precompile call or a whole transaction, because forge has no `FNDSA_MULTI`: the row is Task 23's, the length term
and the calldata are their formulas, and the 50,000 stays a guess until L2 measures one use as a transaction on a
chain that has the precompile. (Before the first fix round the table held 2,600 and the EIP-7623 floor, which are
not Amsterdam's.)

- **From L1:** the address and the input layout of CTR-PQZ-0052; `OP_SELFTEST` and its constant, so a verifier
  contract can refuse a chain without the precompile; calibrated `row[k]`; the vectors; the cap of 1,024 signers
  ([§9.8, the cap of 1,024](../../contracts/pq-zero-knowledge.md#fndsa-multi-1024); its figures stand in the rules).
- **L2's own duties:** the bitmap, the threshold and the order rule of CTR-PQZ-0045; who may change the member
  list; which message the members sign, bound to the group and to the state of its list as `bls12381-multi` binds
  `memberDigest` ([CTR-UA-0048](../../decisions/CTR-UA-0048.md)); the owner's exception to ARCH-POS-0018 (§10
  item 1): on a chain without the precompile the contract refuses `fndsa512-multi` with a named error. These are
  not specified here: they come with L2's spec.
- **The list of member keys** ([CTR-UA-0077](../../decisions/CTR-UA-0077.md), the one place of the rule;
  SPECIFIED). A member's key is the blob the registry wrote when the member registered its `fndsa512` UA; nothing
  is copied. The group's list holds the blob addresses by member index, in pages of 128. A join names a UA and the
  contract takes the address from the registry's record, read at the generation that holds it
  ([CTR-UA-0070](../../contracts/accounts.md#CTR-UA-0070)), so a list cannot name a key its UA did not register. A
  key is in a list once, after every call: a join, a replacement, and two entries of one call are all refused when
  they would put a blob in twice. The signer bitmap gives distinct indexes and this rule gives distinct keys; L2
  needs both, because the proof accepts a repeated record (CTR-PQZ-0045). A use copies the selected keys from their
  blobs straight into the precompile's `keys`, in the frame that calls the precompile. The library that does this
  is built in this branch (the plan's Task 21) and is linked into the registry by L2.

**One use, all N members signing, a body of `MAX_BODY`** [estimate, but the rows, calibrated by Task 23, and the list's
part, measured by Task 21]:

| Part | N = 512 | N = 1,024 |
|---|---|---|
| the precompile's row | 5,312,000 (calibrated, Task 23; was 4,553,000, Task 17) | 6,344,000 (calibrated, Task 23; was the estimate 4.6 to 6.2 M) |
| its length term, `3·⌈len/32⌉` (17,138 / 32,130 words) | 51,414 | 96,390 |
| memory, one region for the input (548,410 / 1,028,154 B), the harness's span (the figure the total takes; the formula `3·w + ⌊w²/512⌋` gives 625,068 and 2,112,673) | 625,756 | 2,113,887 |
| the key blobs and the list, **measured** (Task 21, `UAMemberKeysLib.copyKeys` in the harness's frame, the input's memory expanded before the span): per signer the key's cold `EXTCODECOPY` and the loop; per page its slot, its account and its 2,560 B copied above the input. Estimate: 3,337 a signer and 5,440 a page | 1,773,207 (estimate 1,708,544 + 21,760 = 1,730,304) | 3,542,775 (estimate 3,417,088 + 43,520 = 3,460,608) |
| calldata, the salts and the proof (89,111 / 109,591 B at 16 gas a byte) | 1,425,776 | 1,753,456 |
| the transaction's base and the call | 50,000 | 50,000 |
| **total** | **9,238,153 (≈ 9.24 M)** (8,479,153 with Task 17's row, at the copy figure of the review fix of 2026-12-16; 8,479,065 before it; estimate 8,435,562) | **13,900,508 (≈ 13.90 M)**: 7,556,508 and the row (12.16 to 13.76 M by the row's estimate; 15,556,508 with the row at 8,000,000; estimate 7,473,127, 12.07 to 13.67 M, 15,473,127) |
| left under 2^24 = 16,777,216 | 7,539,063 (≈ 7.54 M) (8.30 M with Task 17's row; estimate 8.34 M) | 2,876,708 (≈ 2.88 M) (3.02 to 4.62 M by the row's estimate; 1,220,708 with the row at 8,000,000; estimate 3.10 to 4.70 M, 1,304,089) |

- **1,024 signers fit one transaction: 13,900,508, with 2,876,708 left.** Task 21 measured the list's part (the
  copy of the keys, the pages and the memory) and Task 23 calibrated the row (6,344,000); the base and the call stay
  the guess. What is left pays L2's own work (the meta-transaction, the digest, the threshold, the events), which L2
  measures: 2.88 M at 1,024 signers and 7.54 M at 512. (With the row at the ceiling 8,000,000 it would have been
  1.22 M.) If L2's work does not fit beside the calibrated row, the numbers go to the owner.
- **The calldata floor does not set the charge.** EIP-7976's floor for these bytes is 15,000 + 64 · 109,591 =
  7,028,824 at 1,024 signers (15,000 + 64 · 89,111 = 5,718,104 at 512), below the total at both sizes. L2's own
  calldata raises it by 64 a byte; L2 checks its whole transaction against it.
- **No key crosses a call.** The copy runs in the frame that calls the precompile (CTR-UA-0077 items 5 and 7), so
  the memory row is paid once. Keys returned from another frame would pay a second region of 918,528 B, 1,695,330
  gas, more than the 1.22 M left at the ceiling; the rule excludes that form.
- **As it was before this revision:** each key read through the registry, about 21,000 gas a member: 10.75 M at
  512 (17.1 M in all, over the cap) and 21.5 M at 1,024. That estimate was the reason for the cap of 512.
- **A membership change: its state gas** [estimate, EIP-8037]. It writes one page blob per 128 entries it touches,
  `(120 + 1 + 20·n) · 1,530` for a page of `n` entries: 4,101,930 for a full page, 429,930 for a list of 8. A
  storage slot written for the first time is 97,920 more: a page's pointer slot at the page's first write, and the
  length if it has a slot of its own. A pointer rewritten or cleared later is no new state. The blob a change
  replaces stays (a blob is never deleted), so every later change of a full page adds its 4,101,930 again.
  **A full list of 1,024 built in eight calls** of one page each is 8 · (4,101,930 + 97,920) = 33,598,800 state gas
  (the blobs 32,815,440, the eight pointer slots 783,360), and 97,920 more if the length has its own slot; one call
  is 4,199,850 (4,297,770 with a fresh length slot).
  **The pages a call touches bound its state gas; its count of entries does not.** A call pays
  `Σ (121 + 20·n_p) · 1,530` over the distinct pages `p` it touches, `n_p` the entries of the page after the call,
  and 97,920 for each slot it writes for the first time: at most `P · 4,101,930 + F · 97,920` for `P` pages and `F`
  fresh slots. 128 joins into one page are one blob, 4,101,930, and need its 128 entries vacant (an occupied index
  refuses a join). In a full list three replacements inside one page are one blob, 4,101,930; three at the indexes
  0, 128 and 256 are three blobs, 12,305,790; eight, one in each page, are 32,815,440.
- **A membership change: its regular gas** [estimate; the measured figures follow below]. Per joined or replacing member the
  read of its registry record, and the scan for a key already in the list: 523,776 comparisons over the eight
  calls of a full build and 122,816 in the last one, about 24.1 M and 5.65 M at the 46 gas a comparison the
  earlier estimates imply.
  - *The record is held in the group's generation:* one cold slot a member, 2,100; 268,800 for a page of 128.
  - *The record is held in an earlier generation.* A line registers `fndsa512` in one generation only [repo:
    `UARegistry._kindRule`], so for a group in a later generation this is the case of every member. The join uses
    the registry's one walk and reads the record at its holder, as every forwarding reader does (CTR-UA-0070): one
    call a generation, at most 15 below the group's (`MAX_GENERATION` = 16). Each generation on the way reads its
    own record slot cold: at the deepest line 16 · 2,100 = 33,600 a member and 128 · 16 · 2,100 = 4,300,800 for a
    page of 128, before the cost of the calls themselves, which is not estimated.
  - A use reads no record: it takes the blob addresses from the pages. Its budget above does not depend on the
    generation.
- **A membership change: what must fit** (EIP-8037). Per call, the regular gas is at most 2^24 and regular plus
  state gas is at most the block gas limit of the chain. **The bound of a call is its layout:** the state gas by
  the pages touched and the fresh slots (above); the regular gas by the members joined or replacing, each a record
  read (2,100 local; 33,600 at the deepest line, before the walk's calls) and a scan of the whole list (about 46
  gas a comparison, unmeasured). A leave reads no record. The layout decides, not the count:
  - *the last call of a full build,* 128 joins into the one page still vacant: about 5.65 M + 0.27 M regular and
    4.20 M state, 10.1 M in all, when the records are local, and about 5.65 M + 4.30 M + 4.20 M = 14.15 M before
    the walk's calls at the deepest line;
  - *three replacements in a full list, the same count twice:* inside one page they are one blob, 4,101,930 of
    state gas; at the indexes 0, 128 and 256 they are three blobs, 12,305,790 of state gas alone, above a 12 M
    block.
  So neither a count of entries nor a block gas limit is promised, and **the library holds no gas figure and no
  limit of its own**: the block gas limit is the chain's. A call that does not fit runs out of gas and writes
  nothing (no page, no pointer, no length). The caller splits it by the stated function of the layout: fewer pages
  a call, down to one. **A split helps only while a call of one page fits.** One page is the floor: a call that
  sets one entry of a full page still writes that page's whole blob, 4,101,930 of state gas, and a page written in
  two calls pays its blob twice. On a chain whose block gas limit is below the cost of a one-page call no split
  fits, and that page cannot be changed there; the library holds no limit and does not hide it. Who computes the
  split is L2's. Task 21 reports the one-page floor and checks the formula against measured calls, contiguous and
  scattered, with the records local and at the deepest line, and reports for each layout the largest call that
  fits 2^24 of regular gas and, as an example, 12 M of regular plus state.
  The calls are independent: no creation protocol is needed; when a group may be used is L2's.
- **A membership change, measured** (Task 21, `smartcontracts/evm/test/ua/UAMemberKeysGas.t.sol`, pinned there;
  Foundry 1.9.0, Amsterdam, each call its own transaction). Regular gas includes the transaction's 21,000 and its
  calldata. The state gas equals the formula above in every layout. *Need* is the least gas limit with which the
  call succeeds, found by bisection; it is not regular + state, because the 63/64 rule and the state gas held
  before a write move it either way. The test also checks that a limit one below *need* writes nothing.

  | Layout | State | Regular, local | Need, local | Regular, deepest line (16) | Need, deepest line |
  |---|---|---|---|---|---|
  | join 1 into a list of 8 | 429,930 | 73,782 | 494,528 | 216,152 | 639,158 |
  | join 128, the page's pointer and the length fresh | 4,297,770 | 694,229 | 4,969,850 | 12,930,831 | 17,400,684 |
  | join 128, the pointer fresh | 4,199,850 | 765,154 | 4,942,402 | 13,002,243 | 17,373,731 |
  | join 128, no slot fresh | 4,101,930 | 661,579 | 4,789,511 | 12,898,181 | 17,220,345 |
  | a full build, calls 1 to 8 (each 128 joins) | 4,297,770, then 4,199,850 | 694,229 to 1,189,024 | 4,969,850 to 5,371,464 | 12,930,831 to 13,426,113 | 17,400,684 to 17,802,793 |
  | leave 2 in one page | 4,101,930 | 57,790 | 4,261,015 | 57,790 | 4,261,015 |
  | replace 1 (the one-page floor) | 4,101,930 | 618,873 | 4,830,334 | 761,250 | 4,974,971 |
  | replace 3 in one page | 4,101,930 | 627,279 | 4,837,544 | 960,007 | 5,175,553 |
  | replace 3 at 0, 128 and 256 | 12,305,790 | 678,776 | 13,224,166 | 1,011,551 | 13,562,223 |
  | replace 8, one a page | 32,815,440 | 829,789 | 34,209,941 | 1,638,810 | 35,031,804 |
  | replace 2 across a page boundary | 8,203,860 | 648,774 | 9,027,193 | 886,342 | 9,268,532 |

  The scan costs far less than the estimate: the last call of a full build is 1,189,024 regular in all with the
  records local (estimated 5.65 M + 0.27 M). The walk costs more than its slots: 142,370 a member cold and 95,166
  warm from generation 16 to 1, so a page of 128 joins at the deepest line is 12.90 to 13.43 M regular (estimated
  4.30 M before the walk's calls). No call of one page reaches 2^24 of regular gas; at the deepest line a full page
  of joins does not fit a 12 M block. The largest call that fits, by bisection over the count (the opt-in
  `test_fit_local` / `test_fit_deepest`, `MEMBER_KEYS_FIT=1`); a call fits the block when its regular plus state gas
  is at most 12 M and it settles with 12 M as its gas limit (the sum alone is the accounting: 88 joins at the deepest
  line sum to 11,995,788 and do not settle; `test_fit_deepestJoins_atTheBlock` holds that boundary):

  | Layout | Depth | Regular ≤ 2^24 | Regular + state ≤ 12 M |
  |---|---|---|---|
  | contiguous joins into an empty list | local | 1,024, 8 pages (regular 5,370,219) | 307, 3 pages (11,976,293) |
  | contiguous joins into an empty list | 16 | 166, 2 pages (regular 16,767,644) | 87, 1 page (11,864,980) |
  | joins one a page into an empty list | local | 8 (3,120,812 in all) | 8 |
  | joins one a page into an empty list | 16 | 8 (3,929,593 in all) | 8 |
  | contiguous replacements in a full list | local | 1,024, 8 pages (regular 5,165,537) | 256, 2 pages (9,923,013) |
  | contiguous replacements in a full list | 16 | 161, 2 pages (regular 16,701,722) | 71, 1 page (11,821,965) |
  | replacements one a page in a full list | local | 8 | 2 (8,852,610) |
  | replacements one a page in a full list | 16 | 8 | 2 (9,090,178) |
  | contiguous leaves in a full list | local | 1,024 (regular 2,118,552) | 256, 2 pages (8,749,548) |
  | leaves one a page in a full list | local | 8 | 2 (8,292,823) |

  A leave reads no record, so its figures do not depend on the depth. The counts are those of these layouts at
  these test keys; they are no promise, and the library still holds no limit.
- **The transaction's size** at 1,024 signers is about 110 KB of calldata. L2 checks it against the size a node's
  transaction pool accepts.
- **The list does not depend on the precompile.** Any verifier reads the same blobs and pages. Whether a software
  path is built is §10 items 1 and 15.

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

**For the revision of 2026-12-15** (§11; the plan's Part C), four more:

5. **The cap is 1,024 at every layer, and one figure decides it at each.** `count` = 1,024 with `hi(1,024)` bytes is
   priced at `row[10]` and reaches the library; `count` = 1,025 is refused; `hi(1,024) + 1` bytes is the failed call.
   The mutant "the cap left at 512" is killed at each layer by a test of that layer: the crate, `pqz-ffi`, the plugin,
   the schedule tool, `Calibrate`.
6. **Nothing at `k` ≤ 9 moves but the two bounds on the length.** Every committed vector row, every regenerated
   proof and the `OP_SELFTEST` word are byte-identical before and after, but the one negative that names the old cap
   (`count` = 513, which moves to 1,025 with the cap: the plan's Task 18); the rows `k` = 3 to 9 and the self-test
   price are the calibrated figures of Task 17. An old input can see two changes, both by its length.
   `hi(count)` is 166 B higher: a length in that band was the failed call at `count` = 512 and a miss below it, and
   is now priced at its row and refused with the zero word. And the limit is 1,028,154 B (was 548,244): every
   length from 548,245 to 1,028,154 B was the failed call whatever `op` and `count` said, and is now judged like
   any other length. With `op` = 1 and `count` = 512 that is the band up to 548,410 B and a miss from 548,411 to
   1,028,154 B; with another `op` every one of these lengths is a miss. The tests hold both ends of each interval,
   548,244 and 548,245 B among them, and an `op` that is not 1 at the same length (the plan's Task 20;
   [CTR-PQZ-0052](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0052)).
7. **The list of member keys builds the precompile's `keys`** (CTR-UA-0077): for the N = 64 and N = 513 vector rows,
   the bytes the library copies for a list of those rows' keys are the row's `keys`, byte for byte, for the full
   bitmap and for a bitmap with gaps; a blob the registry did not write for that UA cannot enter a list, whether
   the record is held in the group's generation or in an earlier one; no call leaves a key in a list twice.
8. **The placeholder is on no chain, and the installed rows are the calibration's** (§9 item 21):
   `fndsaMulti[k=10]` at 8,000,000 is refused by name by every tool that writes a chainspec, whatever the chain id
   or the reset mode, and by the node's start-up; `chain/engine-pqz.json` holds no `fndsaMulti` key from Task 20
   until Task 23 installs the eight calibrated rows; the plugin's test of the installed schedule compares every row
   with the committed calibration files.

**Code under the feature `test-hooks`** (the injected proof fault of `prove`, the fault-hook library of `pqz-ffi`)
does not change in the revision. If the build has to touch it, that part runs its affected steps only.

## 9. Controller calls (the owner may override each)

1. `FNDSA_MULTI` is a precompile of its own in the plugin, with an `op` byte, not an op of `PQZ`. Reasons: `PQZ`'s
   input limit is a set parameter (524,288 B, which holds about 491 signers), its prices are rows per statement
   length, and its dispatch is by `proofSystemId` of a PQZ set; none of the three fits a signature check.
2. The bitmap and the threshold are L2's, not inputs of the proof or of the precompile.
3. One 32-byte message per proof, at L0 as at L1 (CTR-PQZ-0045): no message per record.
4. Per-record salts only.
5. At most 512 signers per proof at L1. **Replaced by the owner's ruling of 2026-12-15** (§10 item 13): at most
   1,024. The 512 was this spec's own figure, from the key reads of §7 as they were then estimated.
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
    CTR-PQZ-0053 state both rules, and the code follows them. The owner confirmed the no-rise rule for this key as
    written on 2026-12-14 (§10 item 12).
14. **The scope of the audit condition** (call 15-A of the review, 2026-12-14; on §10 item 11). The condition that
    `cargo audit` reports no vulnerability on `pqz-core/ffi/Cargo.lock` covers the packages that the Aerie downgrade
    or the Aerie and Akita dependencies brought. RUSTSEC-2026-0620 on `curve25519-dalek` 4.1.3, which the run
    reports there, is outside it: the package predates the branch, and the advisory's code is not reachable in any
    build on the pinned stable 1.100.1 toolchain (every shipped build and every CI default), because the AVX-512 IFMA
    backend compiles only under `cfg(nightly)`, which the package's build script sets only on a nightly `rustc`; a
    manual CI run with a nightly toolchain is not a shipped build (call 15-B, 2026-12-15, on a review finding that
    `ci.yml`'s `rust_toolchain` input can select a nightly). The calls and their reasons are a Change of
    [ARCH-POS-0030](../../decisions/ARCH-POS-0030.md) (controller, `owner: no`, 2026-12-14 and 2026-12-15).
15. **The highest gas of the three calibration passes, per row** (call 17-A, 2026-12-15, owner: no). The
    schedule that activates `FNDSA_MULTI` takes, for each `k`, the highest gas over the owner's three passes of
    2026-12-15, and `fndsaMultiSelftestGas` is the smallest of those rows. The reason is no-rise
    ([ARCH-POS-0044](../../decisions/ARCH-POS-0044.md) item 5): a later schedule cannot raise a row, so a noisy
    low pass would fix an under-price for good. The combined file is
    `pqz-core/nethermind/runs/2026-12-15-calib-fndsa-multi-17-max-of-passes-1-3-engine-pqz.json`.
    **Changed by the owner on 2026-12-16** (item 16's Change): the rule of the highest pass per row stands, but the
    passes are Task 23's three of 2026-12-16 for all eight rows; Task 17's combined file is the record of its run
    and installs nothing.

16. **Schedule 2 is rebuilt with eight rows; there is no schedule 3** (2026-12-15, owner: no). Facts: schedule 2 of
    `pqz-core/nethermind/chain/engine-pqz.json` has the timestamp `0x6b202ea0`, 2026-12-14T18:00Z, which passed
    before this revision was written. It is on no chain that is kept: the file exists on this branch only (PR 106,
    not merged); the SCaaS testnet's chainspec holds no `fndsaMulti` key (read on 2026-12-15, read-only); the
    chains that ran it are throwaway copies of tests. Every chain is test-only. Reasons: a second schedule would
    make the cap, the input limit, the miss rule and "all rows or none" depend on the schedule in force, a
    mechanism with no user; with one schedule each stays one figure. No-rise ([ARCH-POS-0044](../../decisions/ARCH-POS-0044.md)
    item 5) is kept as written: the rows `k` = 3 to 9 and the self-test price do not move. The rebuild is the tool
    path of Task 17 Step 2, so the schedule gets a new timestamp by the tool's wall-clock rule; the roll-out on a
    chain is the owner's (§10 item 16). **Fix round 2:** the rebuild is Task 23's, with the calibrated row. From
    Task 20 until then schedule 2 is out of the file (item 21): once the code holds `k` = 10 a seven-row schedule
    is refused, and no `k` = 10 row enters the file without its calibration.

    **Change (owner: yes, 2026-12-16): all eight rows from Task 23's passes.** Schedule 2 holds the eight rows
    `k` = 3 to 10 of Task 23's three passes of 2026-12-16, each the highest gas of the three (item 15's rule), and
    `fndsaMultiSelftestGas` is the smallest of those rows: `k` = 3 / 4 / 5 / 6 / 7 / 8 / 9 / 10 → 3,060,000 /
    3,148,000 / 3,384,000 / 3,499,000 / 3,651,000 / 4,434,000 / 5,312,000 / 6,344,000, self-test 3,060,000. This
    replaces "the rows `k` = 3 to 9 and the self-test price do not move" above and in item 21. Reason: Task 17's
    rows are not monotone in `k` (`k` = 4 at 2,347,000 is below `k` = 3 at 2,854,000; `k` = 6 at 3,548,000 is above
    `k` = 7 at 3,032,000), and six of its seven rows are below Task 23's measurement of the same `k`, which is 7 to
    34 % higher (`k` = 3 to 5 and 7 to 9; `k` = 6 is 1.4 % above it). An
    under-priced precompile row lets a caller buy verify time below its cost, and no rise
    ([ARCH-POS-0044](../../decisions/ARCH-POS-0044.md) item 5) would fix that row for good once a kept chain
    activates it. No-rise is not touched: schedule 2 is on no chain that is kept (this item's facts), so its rows
    enter as a first activation. The stops of item 21 stay: a pass without its file and a `row[10]` at or above
    8,000,000 install nothing; the lower stop compares `row[10]` with the smallest of the other seven new rows
    (`k` = 3 to 9; equal passes), since the self-test price is the smallest row.
17. **The member list is pages of 128 blob addresses** (2026-12-15, owner: no; CTR-UA-0077 item 4 and its table).
    A slot per entry adds 1,024 · 2,100 − 43,520 = 2,106,880 to one use at 1,024 signers: 14.18 to 15.78 M, which
    leaves about 1.0 M under the cap with the row at its upper estimate, and 17.58 M with the row at 8,000,000,
    above the cap. One blob of all addresses costs 31.5 M state gas for every change of a large group.
18. **No hash check at a use, and no hash of the keys in the group record** (2026-12-15, owner: no; CTR-UA-0077
    item 6). The address of a key blob comes from the registry's record and its code cannot change, so a hash would
    check nothing a caller can influence. What the members sign is bound to the list by L2.
19. **Nothing is copied** (2026-12-15, owner: no; CTR-UA-0077 item 1). The owner's preferred form, one blob per
    registered key written at registration and shared by every group, is what the registry already does for
    `fndsa512` [repo: `Record.keyPtr`]. No blob is written at a join.
20. **One `MAX_BODY` for every `k`** (2026-12-15, owner: no). The figure rises from 68,438 to 68,604 B for every
    `count`, so `hi(count)` is 166 B higher at `k` ≤ 9 too. A bound per `k` would need a table in the plugin, which
    today needs the one exported limit.
21. **Until its calibration the `k` = 10 row is in no schedule a chain reads; 8,000,000 at `k` = 10 is a
    placeholder that only test fixtures hold** (2026-12-15, owner: no; rewritten in fix round 2, review row C-3).
    A chainspec that holds a row charges it: once the schedule's timestamp passes, a call with `count` 513 to
    1,024 pays the row and the length term (8,096,390 at the largest input for this figure), and no rise then keeps
    a row that was too low. Nothing shows 8,000,000 is high enough: it is an estimate's ceiling and not a
    measurement. The first fix round let the two chainspec tools write it when the call stated a throwaway test
    file. That statement and every flag built on it are withdrawn: nothing can show how long a file is kept, and
    the review of the mechanism did not converge. So:
    - **The mark.** `fndsaMulti[k=10]` at exactly 8,000,000 is the placeholder, in any schedule of any file. A
      real pass can give that figure: the formula rounds up to the thousand, so a `t_10` of 21.332 ms at a
      `t_ecMul` of 0.016 ms is exactly 8,000,000. **So the stop comes before any schedule is written.** A pass
      whose `row[10]` is at or above 8,000,000 ends in the calibration tool's own stop, the one that holds a `t_k`
      above 60 ms [repo: `Calibrate`, `FnDsaMultiCal.Write`]: no schedule file, the measured table in its text
      output, the numbers to the owner (Task 23). No calibration file holds the figure, so no calibrated row
      equals it. If the owner then rules a row at that figure, the mark moves with that ruling.
    - **Only test fixtures hold it.** The plugin's tests build their eight-row schedules in the test project and
      load them directly. No tool writes a fixture into a chainspec, and `chain/engine-pqz.json` never holds the
      mark.
    - **Every tool that writes a chainspec refuses it:** `chain/add-schedule.py`, `chain/patch-chainspec.py` and
      `smartcontracts/evm/script/onchain/copygen.py`. Each refuses the chainspec it reads and the result it would
      write when any schedule holds the mark, by name
      (`PQ_PLACEHOLDER_ROW fndsaMulti[k=10]`) and before anything is written. No flag lifts the refusal; the chain
      id and `--testnet-reset` do not change it. The three give one verdict on one list. Each tool's self-check
      holds the refusal with its control one below the figure, and CI runs them (the job step of `ci.yml` that
      runs the chain scripts' self-checks; the change selector names each tool and each `runs/` file a check
      reads, Tasks 20 and 23).
    - **Two shell runners write a genesis themselves** [repo: `chain/copy.sh`,
      `smartcontracts/evm/script/onchain/mldsa_on_copy.sh`, each in its `init`]. `copy.sh init` writes a copy's two
      starting genesis files from the committed fixture, which holds no `engine.Pqz` today. It is under the rule
      like the three tools: it gives its source their verdict and refuses, by the same name, before either file
      is written. The on-chain runner sets the block period and the chain id on the file copygen has just
      written. That edit moves into copygen's one checked write, and the runner writes no genesis of its own. The
      dated scripts under `runs/` that edited a chainspec (the reset of 2026-10-21 among them) are records of
      past runs and are not run again; what such a script or a hand wrote meets the start-up refusal below.
    - **The node refuses it at start-up.** The start-up check that holds keep and no rise refuses a list with the
      mark in any schedule, by the same name, before a block is processed. So a chainspec edited by hand, or
      written by a tool outside the repository, does not run either. A test loads a fixture without that check; no
      path of a running node does.
    - **The installed file.** "Eight rows or none": once the code holds `k` = 10 (Task 20) a schedule with seven
      rows is refused at start-up. So Task 20 takes schedule 2 out of `chain/engine-pqz.json`: the file is again
      the two schedules it held before Task 17's install, byte for byte, with no `fndsaMulti` key. The seven
      calibrated rows and the self-test price stay in Task 17's committed combined file (item 15). Task 23 installs
      schedule 2 with the eight rows by the tool path of Task 17 Step 2, every row from its own three passes and
      the self-test price the smallest of them (item 16's Change, owner 2026-12-16; this text said `k` = 3 to 9
      and the self-test price from Task 17's file). Between the two tasks `FNDSA_MULTI` is active on no chain
      started from the repository's file, and nothing needs it there: the plugin's tests run on fixtures and the
      calibration on its own schedule.
    - **The final rows are the calibration's.** The plugin test of the installed schedule
      (`Installed_schedule_activates_fndsa_multi` in `SpecTests.cs`, which today compares the seven rows with Task
      17's combined file) asserts, after Task 20, that the installed file holds no `fndsaMulti` key, and checks the
      activation on a fixture: the installed list and a schedule with Task 17's seven rows and a `row[10]` one
      below the mark. After Task 23 it reads the installed file again: every row `k` = 3 to 10 equals the highest
      gas of Task 23's three committed pass files and the self-test price the smallest of those rows (item 16's
      Change).
      No row of `chain/engine-pqz.json` passes it without a committed calibration file that holds it.
    The same figure is the ceiling of the row: with it one use at 1,024 signers leaves 1,220,708 under 2^24 (§7; 1,304,089 by the
    estimate before Task 21 measured the list's part)
    for L2's own work.

## 10. Owner items

**Ruled** (owner 2026-12-13, items 1 to 5; owner 2026-12-14, items 6 to 10, during the build, and items 11 and 12,
after the review; owner 2026-12-15, items 13 and 14; the numbers are the items' own). Items 15 and 16 are open.

1. **The exception to ARCH-POS-0018** (ruled 2026-12-13). `fndsa512-multi` has no software path. On a chain without
   the `FNDSA_MULTI` precompile the contract refuses the kind with a named error; members there use plain
   `fndsa512`. Recorded as a Change on [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md). L2 builds the refusal; L0
   and L1 are not changed by it.
2. **The mainnet bar** (ruled 2026-12-13; CTR-PQZ-0048). Aerie is a research release with open obligations of its
   own, and its soundness argument is classical: it makes no quantum random-oracle claim. Building on test chains
   needs nothing more. For mainnet: the owner's acceptance of the listed obligations (CTR-PQZ-0048), and an AI audit
   round ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)) covering the code at its commit. No production release
   upstream is required. Added 2026-12-14 (item 11): `sha2`, `zeroize` and `cc` of `pqz-core/ffi/Cargo.lock` are
   named in the bar; the bar's text is [CTR-UA-0076](../../decisions/CTR-UA-0076.md)'s.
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
11. **`pqz-ffi`'s lock at Aerie's lower versions** (ruled 2026-12-14; review row B-5). `pqz-ffi` takes the crate
    behind a feature, so its lock holds `sha2`, `zeroize`, `cc` and eight more packages at the versions of the pinned
    Aerie lock, under code the feature does not touch. Confirmed for the test chains. It ends at the next Aerie pin.
    Conditions: `cargo audit` reports no vulnerability in a package that the Aerie downgrade or the Aerie and Akita
    dependencies brought; and `sha2`, `zeroize` and `cc` are named in the mainnet bar (item 2). The rule is a Change
    of [ARCH-POS-0030](../../decisions/ARCH-POS-0030.md) (`owner: yes`); the scope of the audit condition is
    controller call 14 of §9.
12. **No rise for `fndsaMulti`** (ruled 2026-12-14). [ARCH-POS-0044](../../decisions/ARCH-POS-0044.md) item 5 holds
    for the key as written: per row `k` and for `fndsaMultiSelftestGas`, with the keep rule. It is not narrowed,
    although no L2 contract holds a cap for the key yet (CTR-PQZ-0052, CTR-PQZ-0053).
13. **At most 1,024 signers a proof** (ruled 2026-12-15). The cap rises from 512 to 1,024 (`k` ≤ 10) in this
    branch, before it merges, and not in a later round. The figures stand in the rules CTR-PQZ-0045 to 0055
    ([§9.8, the cap of 1,024](../../contracts/pq-zero-knowledge.md#fndsa-multi-1024)).
14. **A key blob per member, and a member list in a fixed order** (ruled 2026-12-15). Each member's key is read
    from an SSTORE2 blob of its own, never from a blob per group, because a group adds and removes members. A
    change of membership touches that member's entry and the group's list only. A blob is never edited or deleted.
    The rule is [CTR-UA-0077](../../decisions/CTR-UA-0077.md).

**Open for the owner.**

15. **A software path.** The request relayed with item 14 asks that a chain without the precompile still verifies
    in software from the same blobs. Item 1 (ruled 2026-12-13) says the opposite: no software path, the kind is
    refused there by name. This revision does not change item 1. The list of CTR-UA-0077 serves either answer. A
    verifier of the aggregate proof in Solidity is not sized; if it is wanted, its gas goes to the owner first
    ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)).
16. **The roll-out of schedule 2** on the SCaaS testnet (a reset, or a later timestamp on the running chain) is
    the owner's, as every roll-out is. It is not before Task 23: until then the repository's schedule file holds no
    `fndsaMulti` key, and a chainspec with the placeholder row is refused by every tool and at start-up (§9 item
    21).

## 11. Revision 2026-12-15: 1,024 signers

**What changes, and where it is written.**

| Subject | Where |
|---|---|
| `count`, `k`, `MAX_BODY`, `FNDSA_MULTI_MAX_INPUT`, `hi(count)`, the eight rows, the `k` = 10 price, the schedule, the vectors, the corpus | the rules CTR-PQZ-0045 to 0055 ([§9.8, the cap of 1,024](../../contracts/pq-zero-knowledge.md#fndsa-multi-1024)), each figure old → new (the revision table went at Task 25) |
| The budget of one use at 512 and at 1,024; what L2 gets | §7 |
| The list of member keys | [CTR-UA-0077](../../decisions/CTR-UA-0077.md) |
| The tests that carry the revision; `test-hooks` | §8 items 5 to 8 |
| The calls made in it | §9 items 5 and 16 to 21 |
| The rulings and what is open | §10 items 13 to 16 |
| The build | the plan's Part C, Tasks 18 to 25 |

**What does not change.** The statement, the round-3 adaptation, the security statement, the frame, the transcript
root, the magic, the parameters, the vendored pins and their seven patches, the statuses of the FFI call, the
address, `OP_SELFTEST` and its word, the formula of the price, keep and no rise, the rows `k` = 3 to 9 (changed
by the owner on 2026-12-16: all eight rows from Task 23's passes, §9 item 16's Change). No
`proofSystemId` is involved: this is not a PQZ statement. A proof made at `k` ≤ 9 before the revision verifies
after it.

**Every figure that held 512 or `k` ≤ 9, checked.** In this page: §7 (the cap given to L2, the key reads and the
16.0 M), §9 item 5. In `pq-zero-knowledge.md` §9.8: CTR-PQZ-0045 (N), 0047 (`k`, `MAX_BODY`), 0051 (the input
limit, the peak memory, the setups per `k`), 0052 (`count`, `hi`, the failed call at `hi(512) + 1`), 0053 (the
range, the scan of 512 keys, the seven rows, the prices, schedule 2), 0054 (the `count` = 513 row, the corpus),
0055 (the open point on the setups) and the build record (`MAX_BODY`, `hi(512)`, the corpus of 231). In the plan:
Tasks 6, 8, 9, 11, 13 and 14, which Part C reruns at the new figures. In `docs/decisions/`: the summaries of
CTR-PQZ-0045, 0047, 0051, 0052, 0053 and 0054, each with a Change line. In the code and its README: the builder's
(Task 18 to 20). The other mentions of 512 are the key algorithm's name, Falcon's degree and AVX-512.

**Akita's setup at `k` = 10.** One more setup, kept like the others and built at the first call that needs it
(CTR-PQZ-0051). Its cost is not known: the cold first call and the process's peak memory at `k` = 10 are properties
the calibration records (at `k` ≤ 9: 71.5 to 85.9 ms and 175 to 185 MiB). They are not priced. If the cold call at
`k` = 10 is far above the others, the open point of CTR-PQZ-0055 (building the setups at start-up) is decided with
it.

**Fix round 2026-12-15** (the review of this revision by Codex, areas A to F). Of its 27 rows, 15 were verified by
Codex before their fix ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)); the other 12, all P3, were fixed
without a verification, which that rule does not ask of a P3. §7: the budget at Amsterdam prices and with the
calldata floor of EIP-7976 (was 11.6 to 13.2 M, 15.0 M and 1.8 M left at the placeholder; now 12.07 to 13.67 M, 15.47 M and
1.30 M); the state gas of a membership change with its pointer slots; a member whose record an earlier generation
holds; no fixed block limit promised for a batch. §8 items 6 to 8. §9 items 17 and 21 (the placeholder is charged
where a chainspec holds it; the two checks; "at or above" for the stop). §10 item 16. CTR-UA-0077 items 2, 4, 5
and 7 and its table. The revision table: the `hi(count)` row, the prices rows, the challenge families. The plan's
Tasks 18 to 21 and 23. The owner's rulings are untouched: 1,024 in this branch, a blob per member, no software
path, per-record salts, no rise.

**Fix round 2, 2026-12-15** (the re-review of the first fix round by Codex: 24 of the 27 rows closed, three partly,
eight new). Its two P2 rows, C-3 and R1-1, were verified by Codex before their fix; its P3 rows were fixed without
a verification. §9 item 21, rewritten (controller, `owner: no`): the "throwaway test file" statement and its flags
are withdrawn; the placeholder is in test fixtures only; every tool that writes a chainspec and the node's start-up
refuse it, whatever the chain id or the reset mode; schedule 2 leaves `chain/engine-pqz.json` at Task 20 and is
installed with the eight calibrated rows at Task 23 (§8 item 8, §9 item 16, §10 item 16). §7: the state gas of a
membership change is bounded by the pages a call touches and its fresh slots, not by its count of entries (three
replacements in three full pages are 12,305,790); the library holds no limit and the caller splits; what Task 21
measures and what it does not. §8 item 6: the second interval of lengths that changes. The revision table: the
`hi(count)` row, the prices rows, 12 challenge families with three on the ladder; CTR-PQZ-0045's line on distinct
keys. CTR-UA-0077's paragraph on the gas of a membership change. The plan's Tasks 19 to 23. The paragraph above:
which rows were verified. The owner's rulings are untouched.

**Fix round 3, 2026-12-15** (the second re-review by Codex: every earlier row closed, no open P0, P1 or P2, eight
new P3 rows, fixed without a verification; no further round). §9 item 21: the stop at or above 8,000,000 is the
calibration tool's own and comes before any schedule file, because a real pass can round to that figure; the two
shell runners that write a genesis themselves (`copy.sh init` under the refusal, the on-chain runner's edit inside
copygen's write). §7: joins need vacant entries; three replacements in one page beside three across pages; a split
helps only while a call of one page fits. §8 item 6: `op` = 1, and 548,245 B. The revision table's `hi(count)` and
build-stop rows and CTR-PQZ-0053: the stop below 2,347,000. CTR-UA-0077's gas paragraph. The plan's Tasks 20, 21
and 23 (the reds that can be shown, the CI change selector). The owner's and the controller's rulings are untouched.

**Task 23, 2026-12-16** (the calibration of the eight rows; the owner's ruling of the day, §9 item 16's Change).
§7: the rows calibrated, 5,312,000 at 512 (was 4,553,000) and 6,344,000 at 1,024 (was the estimate 4.6 to 6.2 M), so
the totals are 9,238,065 at 512 (was 8,479,065) and 13,900,332 at 1,024 (was 12.16 to 13.76 M), with 7,539,151 and
2,876,884 left under 2^24. §4 and §6: the statuses. §9 items 15, 16 and 21: the ruling.

**Task 21, 2026-12-15** (the library `UAMemberKeysLib` and its tests built; measured figures, no rule changed). §7:
the list's part of a use measured (1,773,119 at 512 and 3,542,599 at 1,024, was the estimates 1,730,304 and
3,460,608; the memory row in the harness's span 625,756 and 2,113,887), so the totals are 8,479,065 at 512 (was
8,435,562) and 12.16 to 13.76 M at 1,024 (was 12.07 to 13.67 M), with 1,220,884 left at the row's ceiling (was
1,304,089); the measured gas of a membership change by layout and the largest call that fits. §9 item 21's figure
follows.

**Task 25 review, 2026-12-16** (the Part C code review, `fable-{A..F}` and Codex; verified and fixed by one fresh
agent). Review CX-1: an absent page holds no entry in `_once` and `copyKeys` whatever code the chain has at address 0
(a selected index of a page never written refuses `MemberVacant`), so §7's measured figures move: the list's part of a
use 1,773,207 at 512 and 3,542,775 at 1,024 (was 1,773,119 and 3,542,599), the totals 9,238,153 and 13,900,508 (was
9,238,065 and 13,900,332), 7,539,063 and 2,876,708 left (was 7,539,151 and 2,876,884), 1,220,708 at the row's
ceiling (was 1,220,884); the regular gas of a change that reads an untouched page 300 to 400 lower.
Review CX-6: a call fits a 12 M block when its sum is at most 12 M and it settles with 12 M as its gas limit, so the largest contiguous join at the deepest line is 87
(was 88 by the sum alone) and the largest contiguous replacement there 71 (was 72); a test holds the 87 / 88 boundary.
Review D-2: §7's memory row leads with the harness's span, the figure the totals take (625,756 and 2,113,887; the
formula's 625,068 and 2,112,673 in its label).
