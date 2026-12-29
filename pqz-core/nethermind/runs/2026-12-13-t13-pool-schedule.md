# The pool schedule installed from the run of 2026-12-13 (Merkle hash plan Task 13; L0/L1 plan Task 30 Step 2)

**UNAUDITED.** No timing ran for this step: every figure comes from the passes recorded in
[`2026-12-13-t30-calib.md`](2026-12-13-t30-calib.md) and the rule over passes of
[CTR-PQZ-0011](../../../docs/decisions/CTR-PQZ-0011.md#calibration-passes).

**Since 2026-12-26** the script also reads op 11's rows of the two quiet passes of that day, and op 11 `0217a990` 55,856
is 6,390,000 (5,541,000 in the run below), by [op11-raise](../../../docs/decisions/CTR-PQZ-0011.md#op11-raise). No other
figure of this note moves.

## 1. Inputs

| input | file |
|---|---|
| pool passes 1, 2 per pool set (ops 8 to 15) | `2026-12-13-calib-l1final-<set>-pass{1,2}-ops89101112131415-engine-pqz.json` |
| n2304-kmax4096 passes 3, 4, 7, 8 (`--pool-rows`, ops 9, 10, 13); passes 5 and 6 discarded by the owner (host not quiet) | `2026-12-13-calib-l1p95-n2304-kmax4096-pass<N>-…-engine-pqz.json` |
| n2304-kmax4096, op 11 only: the two quiet passes of 2026-12-26 | `2026-12-26-calib-taxcal-n2304-kmax4096-pass{1,2}-{mds,p2}-engine-pqz.json` |
| the noisy-pass figures of the two rows over a ceiling | `2026-12-13-t30-noisy.json` (`2026-12-13-t30-noisy.py --check` matches) |
| the PQ verify price table (`pq_price.py`, rc 0, nothing withheld) | `2026-12-13-t30-pq-prices.json`: fndsa512 18,000, fndsa1024 21,904 |
| Task 12's EVM-side bounds | `../pool-evm-bounds/bounds.json` |
| the depositor authorization of a ragequit, per depositor kind (owner 2026-12-13) | `../pool_ceilings.py` `DEPOSITOR_KINDS`: each kind's verifier cap from `smartcontracts/evm/script/DeployBase.sol` (`test_depositor_authorization_per_kind` checks each against it); the overhead (the typed digest of `PqzPoolRagequitAuth`, the key read, the registry's call around the verifier) not measured, counted 0; an `msig` at its registered worst case `w` |

## 2. The rule over passes, by script

`2026-12-13-t13-pool.py` (stdlib; `--check` recomputes and compares) writes, per pool set:
- `2026-12-13-t13-pool-<set>-engine-pqz.json`: one schedule. Each pool proof row is its largest gas over the set's
  passes. The two n2304 rows of `2026-12-13-t30-noisy.json` take that file's figure, after their passes' gas is
  checked against the outputs. Each op 13 price is its largest over the passes. `poolSelftestGas` is the smallest
  merged row (controller call 39).
- `../pool-prices.json`: op 13's four prices per set, the input of `pool_ceilings.py`.

The script refuses figures that are not the record's: op 9 `0217a990` 648 must be 10,654,000 and op 10 `0217a990`
55,992 must be 10,327,000, as in CTR-PQZ-0011. The op 13 prices and n2304's `poolSelftestGas` must also match the
table below.

| set | passes | poolAppendMdsGas | poolAppendP2Gas | poolPathMdsGas | poolPathP2Gas | poolSelftestGas |
|---|---|---|---|---|---|---|
| n2304-kmax4096 | 1, 2, 3, 4, 7, 8 | 78,000 | 90,000 | 71,000 | 87,000 | 2,439,000 |
| n2048-kmax1024 | 1, 2 | 63,000 | 64,000 | 50,000 | 64,000 | (2,328,000, not installed) |
| n2560-kmax16384 | 1, 2 | 74,000 | 85,000 | 56,000 | 63,000 | (2,206,000, not installed) |

## 3. `pool-ceilings.json` regenerated, and the per-shape check (PQP-0053)

`pool_ceilings.py` reads `pool-prices.json`. `--check` reports it up to date. `test_pool_ceilings.py` passes 18 of 18.
Each key's installed price is checked against every eligible shape of the regenerated file:

| set | resolved | ragequit per depositor kind | over a figure | smallest margin |
|---|---|---|---|---|
| n2304-kmax4096 | 66 `7825-margin`, 8 `floor-bound` | 4 public, 8 hidden | 0 | 777,314 (op 9 `0217a990` 576, WITHDRAW-COMMIT A1C0L0U0 p2 basic, `7825-margin`) |
| n2048-kmax1024 | 74 `7825-margin` | 4 public, 8 hidden | 0 | 891,272 (op 9 `3d3bed26` 584, WITHDRAW A1C0L1U0 p2 basic, `7825-margin`) |
| n2560-kmax16384 | customer set: bytes and kind only | | | |

- **Dispositions.** No price is above a `7825-margin` ceiling, so no ceiling is raised and no Change is due. No price is
  above a `floor-bound` figure, so `PqzSet.POOL_MERGED_WITHDRAW` keeps its value (true at n2304-kmax4096). Every
  resolved shape fits 2^24 with its margin.
- **Superseded for op 12 on 2026-12-19** (L2 re-review R2-7): the ragequit's own work and the overhead around the verifier
  are measured, 385,000 to 967,000 more than below. The current figures are in
  [PQP-0053](../../../docs/superpowers/specs/2026-11-30-pqz-anonymity-verify.md#PQP-0053) and in `2026-12-13-t13-pool.py`'s output,
  which counted the four public `msig` shapes outside `MSIG_PUB_BAND` until the owner moved the band's start to
  9,621,129 (2026-12-19).
- **Superseded for ops 8 to 11 and 14 on 2026-12-19** (L2 re-review R2-10): the other entries' own work is measured on the
  forge pins, 420,000 to 975,000 more than below; no shape moves from fit to over its figure. The current figures are in
  [PQP-0053](../../../docs/superpowers/specs/2026-11-30-pqz-anonymity-verify.md#PQP-0053).
- **Ragequit (op 12), per depositor kind (owner ruling 2026-12-13; no contract rule changes).** The depositor's
  authorization enters each ragequit shape per CTR-PQZ-0012 holder kind: single-key `mldsa44`, `mldsa65`, `mldsa87` on
  the precompile (caps 200,000, 200,000, 250,000) and on the expanded-key cache (4,250,000, 5,950,000, 8,850,000),
  `fndsa512` and `fndsa1024` on Solidity (2,500,000, 5,250,000; the Falcon precompile path is not built on the
  contract side), each at its own signature bytes; an `msig` at its registered worst case `w`. The registry's capped
  call bounds the verifier's frame by the cap. The overhead around it is not measured and is counted 0, so each margin
  below is an upper bound of the true margin. Margin = figure − price; under 2^24 it is 1,000,000 more.
  - **Public ragequit:** fits for every single-key kind; smallest margin 1,727,500 at n2048-kmax1024 (`3d3bed26` 480
    A0C0L0U0, `mldsa87` cache) and 1,248,908 at n2304-kmax4096 (`0217a990` 480 A0C0L0U0, `mldsa87` cache). An `msig`
    fits under 2^24 for every `w` register admits (9,091,586 at n2048-kmax1024, 10,195,070 at n2304-kmax4096, at the
    ABI's one ML-DSA-65 signature slot; each further byte of the `msig`'s signature lowers both figure limits by 16).
    At n2304-kmax4096 (`0217a990` 480, A0C0L0U0 and A0C1L0U0) `w` from 10,119,901 (10,154,921 for C1) to 10,195,070 is
    over its figure and under 2^24: **accepted by the owner** as a recorded disposition (`MSIG_PUB_BAND`).
  - **Hidden ragequit:** a kind over its figure is refused by the SDK fit check (`AnonExitUnfit`, contract spec §10)
    and exits by the public ragequit (owner ruling). Fits for the three ML-DSA kinds on the precompile (smallest margin
    4,518,706 at n2048-kmax1024, 4,549,326 at n2304-kmax4096), `mldsa44` on the cache (554,034 / 584,654) and
    `fndsa512` (2,332,194 / 2,362,814). Refused: `mldsa87` on the cache in every hidden shape (over 2^24, margins
    −2,659,617 to −4,081,294); `mldsa65` on the cache in 6 of 8 at n2048-kmax1024 and 8 of 8 at n2304-kmax4096
    (−23,399 to −1,160,302; 4 of them over 2^24); `fndsa1024` in 2 of 8 at n2048-kmax1024 (−427,534, −392,514) and 4
    of 8 at n2304-kmax4096 (−396,914, −361,894, −120,627 twice), each under 2^24, the others fitting by 71,449 to
    994,143; an `msig` above 4,789,698 (n2048-kmax1024) and 4,820,318 (n2304-kmax4096) in the dearest shapes, up to
    6,211,375 / 5,349,262 in the cheapest.
  - `2026-12-13-t13-pool.py` prints each shape per kind (fits, refused by the SDK fit check, the `msig` limits) and
    counts a public ragequit over a single key's figure, an `msig` over 2^24, or a band outside `MSIG_PUB_BAND` as over
    a figure: 0.
- The `poolAppendMdsGas` rise, 74,000 → 78,000 (passes 3, 4), lowers each Cauchy APPEND figure by 4,000 against the
  first check in §4 of the run record. No shape crosses.

**Merged hidden withdraw (op 10), headroom under 2^24 at the installed price (§18 Q7, for the owner).**
Headroom = 2^24 − max(floor, regular).

| set | shape | kind | price | figure | floor | regular | headroom |
|---|---|---|---|---|---|---|---|
| n2304 | `0217a990` 37,432 A0C0L0U0 p2 basic | floor-bound | 10,420,000 | 11,267,578 | 16,135,064 | 15,287,486 | 642,152 |
| n2304 | `0217a990` 37,464 A0C1L0U0 p2 basic | floor-bound | 9,744,000 | 11,370,286 | 16,272,280 | 14,645,994 | 504,936 |
| n2304 | `0217a990` 37,464 A0C1L0U0 p2 pass | floor-bound | 9,744,000 | 11,459,374 | 16,391,064 | 14,675,690 | 386,152 |
| n2304 | `0217a990` 55,992 A0C0L0U1 p2 basic | floor-bound | 10,327,000 | 11,301,372 | 16,186,264 | 15,211,892 | 590,952 |
| n2304 | `0217a990` 56,024 A0C1L0U1 p2 basic | floor-bound | 9,932,000 | 11,405,613 | 16,325,528 | 14,851,915 | 451,688 |
| n2304 | `0217a990` 56,024 A0C1L0U1 p2 pass | floor-bound | 9,932,000 | 11,494,701 | 16,444,312 | 14,881,611 | 332,904 |
| n2304 | `1ac4d8e7` 37,432 A0C0L0U0 mds basic | 7825-margin | 8,772,000 | 11,026,275 | 15,719,320 | 13,522,941 | 1,057,896 |
| n2304 | `1ac4d8e7` 37,464 A0C1L0U0 mds basic | 7825-margin | 9,112,000 | 11,026,272 | 15,719,320 | 13,862,944 | 1,057,896 |
| n2304 | `1ac4d8e7` 37,464 A0C1L0U0 mds pass | floor-bound | 9,112,000 | 11,057,464 | 15,838,104 | 13,892,640 | 939,112 |
| n2304 | `1ac4d8e7` 55,992 A0C0L0U1 mds basic | 7825-margin | 8,893,000 | 11,008,354 | 15,772,568 | 13,661,862 | 1,004,648 |
| n2304 | `1ac4d8e7` 56,024 A0C1L0U1 mds basic | 7825-margin | 8,961,000 | 11,008,351 | 15,772,568 | 13,729,865 | 1,004,648 |
| n2304 | `1ac4d8e7` 56,024 A0C1L0U1 mds pass | floor-bound | 8,961,000 | 11,092,791 | 15,891,352 | 13,759,561 | 885,864 |

At n2048-kmax1024 (`7825-margin`, not installed) the headroom runs from 1,207,400 to 1,889,384. n2560-kmax16384 is
two-step (over-cap, PQP-0003). The script prints every row.

## 4. The installed schedule (`chain/engine-pqz.json`, schedule 1)

The append step ran as the RUNBOOK gives it (`<tmp>` is a `mktemp -d` directory):

```sh
python3 -I chain/patch-chainspec.py chain/scaas-testnet/genesis.json chain/engine-pqz.json 0 <tmp>/p0.json --testnet-reset
python3 -I chain/add-schedule.py <tmp>/p0.json runs/2026-12-13-t13-pool-n2304-kmax4096-engine-pqz.json 1797164400 <tmp>/new.json \
    --ops 8,9,10,11,12,14 --pool --fndsa512 runs/2026-12-13-t30-pq-prices.json --fndsa1024 runs/2026-12-13-t30-pq-prices.json
# engine.Pqz of <tmp>/new.json written back to chain/engine-pqz.json (indent 2); schedule 0 byte-identical
```

`<tmp>/new.json: schedule 1 added at 1797164400 = 0x6b1e8d70: 72 rows (46 new of ops [8, 9, 10, 11, 12, 14]), selftest
2232000, mldsa44 111712, mldsa65 151712, mldsa87 203712, fndsa512 18000, fndsa1024 21904, poolSelftestGas 2439000,
poolAppendMdsGas 78000, poolAppendP2Gas 90000, poolPathMdsGas 71000, poolPathP2Gas 87000`

- **Activation.** `0x6b1e8d70` is about 15 minutes after the install (the wall-clock rule of `add-schedule.py`). A
  reset whose genesis comes later than that needs the schedule appended again: `patch-chainspec.py` refuses a later
  schedule at or before the genesis.
- **Copied forward from schedule 0, unchanged:** the 26 rows of ops 1 to 7, `selftestGas` 2,232,000, and the ML-DSA
  keys 111,712, 151,712 and 203,712.
- **Falcon, first activation:** `fndsa512Gas` 18,000 and `fndsa1024Gas` 21,904, both kinds from the price table.

| op | id | stmtLen: gas |
|---|---|---|
| 8 | 0217a990 | 37424: 6,981,000 |
| 8 | 1ac4d8e7 | 37424: 6,421,000 |
| 9 | 0217a990 | 448: 10,055,000, 480: 10,545,000, 512: 10,374,000, 520: 11,004,000, 544: 10,086,000, 552: 10,392,000, 576: 10,978,000, 584: 10,578,000, 608: 10,196,000, 616: 10,556,000, 648: 10,654,000, 680: 10,358,000 |
| 9 | 1ac4d8e7 | 448: 5,297,000, 480: 6,348,000, 512: 8,144,000, 520: 5,935,000, 544: 8,276,000, 552: 5,432,000, 576: 8,599,000, 584: 7,768,000, 608: 8,460,000, 616: 7,804,000, 648: 8,399,000, 680: 8,292,000 |
| 10 | 0217a990 | 37432: 10,420,000, 37464: 9,744,000, 55992: 10,327,000, 56024: 9,932,000 |
| 10 | 1ac4d8e7 | 37432: 8,772,000, 37464: 9,112,000, 55992: 8,893,000, 56024: 8,961,000 |
| 11 | 0217a990 | 37296: 5,368,000, 55856: 6,390,000 (5,541,000 before 2026-12-26) |
| 11 | 1ac4d8e7 | 37296: 5,436,000, 55856: 5,900,000 |
| 12 | 0217a990 | 480: 2,627,000, 37464: 6,605,000, 56024: 6,105,000 |
| 12 | 1ac4d8e7 | 480: 2,439,000, 37464: 6,123,000, 56024: 6,309,000 |
| 14 | 0217a990 | 37296: 5,617,000 |
| 14 | 1ac4d8e7 | 37296: 5,039,000 |

The four `engine-pqz-provisional-<set>.json` are not touched. The provisional checks still compare against the `0x0`
schedule.
