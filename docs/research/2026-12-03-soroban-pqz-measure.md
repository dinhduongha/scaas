> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# The PQZL verifier in software on Soroban (Protocol 30), and its wasm cost elsewhere (measurement, 2026-12-03)

Owner 2026-12-03: measure whether the PQZ verifier runs on Soroban in software ([ARCH-POS-0018](../decisions.md#ARCH-POS-0018),
maximal support) within the Protocol 30 limits; and report family-independent figures of the verifier's wasm so NEAR, ICP
and CosmWasm can be estimated without a port. Today [NET-SOR-0026](../networks/soroban.md#NET-SOR-0026) says there is no PQZ
on Soroban (build state, not a ruling); this note changes no rule. Everything here is instruction counting under a
deterministic cost model or an instrumented run, not timing. The verifier code measured is `pqz-core/pqzl/rust` at this
branch's base (UNAUDITED as measured here: this note checks cost, not soundness).

**Result.** No case fits. The production verifier (`Ctx::verify_fast`, what pqz-ffi's precompile runs) costs
**31.4 billion** CPU instructions for one `TRANSFER` at `n2304-kmax4096` under the Protocol 30 cost model, **78.5×**
`tx_max_instructions` (400,000,000); `BURN` 76.7×, the register PoP 46.4×, the negative row 63.9×. Memory (24.0 MB of
40 MiB), contract size (114,241 B of 131,072 B) and transaction bytes fit. 81 % of a call is building the verifier's
caches (the matrix A, the relation keys, the specialised verifier's tables), which every Soroban call pays because nothing
persists in linear memory between calls; a second verify on warm caches still costs 5.96 billion, **14.9×** the limit.
40 % of the cold run is software AES-256-CTR (the expansion stream), 16 % sampling, 13 % NTT, 9 % u128 multiply; no
Protocol 30 host function covers any of them. The other three sets were not measured on the Soroban host (the first is
over 10×); their raw counts below scale to 66× to 89×.

## 1. Limits and their sources

| Limit | Value | Source |
|---|---|---|
| `tx_max_instructions` | 400,000,000 | quickstart `--limits testnet` at Protocol 30, `smartcontracts/soroban/runs/2026-10-31-ua8-soroban-b0-settings.json` (`contract_compute_v0`); = soroban-sdk 30.0.0 `InvocationResourceLimits::mainnet()` (snapshot 2026-07-10) |
| `tx_memory_limit` | 41,943,040 B | same two sources |
| `contract_max_size_bytes` | 131,072 B | same settings file; SDK `max_contract_code_entry_size_bytes` |
| `contract_data_entry_size_bytes` | 65,536 B | same settings file; SDK `max_contract_data_entry_size_bytes` |
| `tx_max_size_bytes` | 132,096 B | same settings file (`contract_bandwidth_v0`) |
| `tx_max_write_bytes` / `tx_max_disk_read_bytes` | 132,096 B / 200,000 B | same settings file (`contract_ledger_cost_v0`) |
| CPU per wasmi fuel unit (`WasmInsnExec`) | 4 | settings file cost param 0 (`const_term` 4) = soroban-env-host 30.0.1 default |
| wasmi fuel weights | base 1, entity 3, load 2, store 1, call 67 | soroban-env-host 30.0.1 `load_calibrated_fuel_costs` |

The settings file is the earlier quickstart run of the same pinned image (`smartcontracts/soroban/scripts/quickstart.sh`,
core / rpc 30.0.0). This round did not start the quickstart: the host figures come from soroban-env-host 30.0.1 (the
version `stellar contract build` and the contracts' lock use) through soroban-sdk testutils, with the same cost model;
a `simulateTransaction` of a call 78× over the instruction limit only returns the refusal (§8).

## 2. Soroban: the host's figures per case (`n2304-kmax4096`)

Harness `smartcontracts/soroban/research/pqz-measure` (contract `PqzMeasure`): the committed vectors
(`smartcontracts/vectors/pqz/n2304-kmax4096`, statement under the set's PQZL id, the proof of `proof_pqzl.json`), the
built wasm registered in a testutils `Env`, budget unlimited and resource limits off so a call over a limit still gives
its figure. pqzl native checks each verdict first. "copy" = the same call without the verify (the arguments copied into
linear memory), the baseline.

| Case | stmt / proof B | CPU instructions | × 400 M | Memory B | × 40 MiB | Verdict |
|---|---|---|---|---|---|---|
| TRANSFER copy only | 93,312 / 46,660 | 1,989,926 | 0.005 | 1,997,987 | 0.05 | |
| **TRANSFER verify_fast** (o3) | 93,312 / 46,660 | **31,396,965,072** | **78.49** | 24,020,915 | 0.57 | valid |
| TRANSFER verify_fast (opt-level z) | 93,312 / 46,660 | 62,047,673,566 | 155.12 | 24,032,291 | 0.57 | valid |
| TRANSFER verify_fast ×2 on one Ctx (o3) | | 37,357,675,844 | 93.39 | 25,462,867 | 0.61 | valid |
| ⇒ warm verify (×2 − ×1) | | 5,960,710,772 | 14.90 | | | |
| **BURN verify_fast** (o3) | 56,192 / 45,814 | **30,693,410,992** | **76.73** | 23,562,115 | 0.56 | valid |
| **REGISTER (PoP) verify_fast** (o3) | 18,528 / 30,379 | **18,558,879,887** | **46.40** | 15,631,235 | 0.37 | valid |
| **negative.json** "TRANSFER: proof middle byte bit 3 flipped" (o3) | 93,312 / 46,660 | **25,546,882,764** | **63.87** | 22,841,139 | 0.54 | **refused** |
| BURN copy only / REGISTER copy only | | 1,555,352 / 950,657 | | 1,932,451 / 1,866,899 | | |

Budget breakdown of the TRANSFER verify (opt-level z run): `WasmInsnExec` 62,044,410,868 of 62,047,673,566 (99.99 %);
`MemAlloc` 2,999,039 CPU and 23,335,675 B; instantiation of the module about 0.24 M CPU. Everything is wasm execution.

Contract size (`stellar contract build`, its optimiser on):

| Build | Size | vs 131,072 B |
|---|---|---|
| verify_fast only, release profile of the contracts (opt-level z) | 82,733 B | fits |
| verify_fast only, pqzl at opt-level 3 (`release-o3`, the build measured above) | 114,241 B | fits |
| verify_fast and the generic `Ctx::verify`, opt-level z (feature `generic`) | 133,492 B | over by 2,420 B |

Opt-level 3 halves the CPU (opt-level z leaves small helpers as calls, and a call is 67 fuel); the generic verifier is
not needed on chain (the precompile runs verify_fast) and does not fit beside it, so it was not run here.

The raw counts of §4 cross-check this model: Soroban CPU / executed wasm operator = 31,396,965,072 / 5,530,604,563 =
**5.68** for TRANSFER; that ratio predicts BURN at 76.7× (measured 76.73×) and REGISTER at 47.0× (measured 46.40×).

### Transaction and state bytes

A token would keep keys and balance ciphertexts in state and take the new outputs and the proof in the transaction
(statement layout from `statement_*.json`: header 640 B, a key `K · 512` = 18,432 B, a ciphertext 18,560 B, `out` = one
`u` and a `v` per output).

| Case | In the transaction (proof + outputs + header) | From state | vs 132,096 B tx | largest entry vs 65,536 B |
|---|---|---|---|---|
| TRANSFER | 46,660 + 18,816 + ≤ 640 ≈ 66.1 KB | pk_f, pk_t, pk_a, T: 73,856 B | fits | 18,560 B, fits |
| BURN | 45,814 + 18,560 + ≤ 640 ≈ 65.0 KB | pk_f, T: 36,992 B | fits | fits |
| REGISTER | 30,379 + key 18,432 + 96 ≈ 48.9 KB | none | fits | fits |

The whole TRANSFER statement as one argument (139,972 B with the proof) is over the transaction limit; the harness's
`put` / `verify_st` hold the statement in state for a network run (not run in this round, §8). Bytes are not the
constraint; CPU is.

### Verdict per case (Soroban, Protocol 30, `n2304-kmax4096`)

| Case | Verdict | Numbers for the owner |
|---|---|---|
| TRANSFER | **does not fit** | 31.4 G instructions = 78.5× the per-tx limit; 54× the per-ledger 580 M; warm part alone 14.9× |
| BURN | **does not fit** | 30.7 G = 76.7× |
| REGISTER PoP | **does not fit** | 18.6 G = 46.4× |
| negative row | refused, at 25.5 G = 63.9× (a refusal costs as much as an accept) | |
| split over N tx | **no**: a split needs a verifier that stops and resumes with its working state saved; pqzl has none, the state is ~10.4 MB of caches plus ~1.4 MB per verify (§4), against 65,536 B per entry and 132,096 B written per transaction; even with the caches free, the warm verify needs ≥ 15 transactions of 400 M each | |

## 3. Where the instructions go, and the Protocol 30 host functions

Self counts per function of the instrumented run (§4), TRANSFER cold at `n2304-kmax4096`, 5,530,604,563 operators
(inlined code counts in its caller):

| Group (functions) | Share | Operators |
|---|---|---|
| AES-256-CTR in software (`rand::aes_ctr::AesCtr::stream`, `aes` fixslice) | 40.45 % | 2,237,248,458 |
| sampling / expansion (`rand::urandom::urandom_i64`, `keys::expand_a`, `Poly::urandom`, `tocrt`) | 16.05 % | 887,412,646 |
| NTT (`sv::ntt_fwd`, `sv::ntt_inv`, `arith::ntt::inv`) | 13.07 % | 722,902,884 |
| u128 multiply (`__multi3`, wasm32 has no 64×64→128) | 8.55 % | 472,636,052 |
| memcpy / memset / allocator | 8.79 % | 486,143,646 |
| other specialised verifier (`sv::Ar::fwd`, `acc_mul`, `jl_fold`, …) | 8.37 % | 463,160,619 |
| Keccak-f[1600] (SHAKE128 / SHAKE256) | 2.73 % | 150,863,597 |
| other arith, proof decode, rest | 1.99 % | 110,236,661 |

PQZL has no Ligero part: Ligero is the other proof system (PQZH, `pqzh`), not measured here. Cold − warm = 4.47 G of the
5.53 G (81 %) is cache building (A expanded from its seed by AES-256-CTR and rejection sampling, NTT form, the relation's
keys, the specialised verifier's tables); the warm verify is 1.06 G.

**Host functions** (soroban-env-common 30.0.1 `env.json`): `compute_hash_keccak256` and `compute_hash_sha256` give one
fixed-length digest; neither is SHAKE128 / SHAKE256 (an XOF) nor the Keccak-f permutation, so the 2.7 % Keccak part
cannot move to the host, and it is too small to matter. No host function computes AES, an NTT or arithmetic mod the set's
q (BN254 and BLS12-381 are other fields; `poseidon_permutation` / `poseidon2_permutation` are permutations over those two
fields). Removing every hashing, AES and sampling instruction (≈ 59 %) would still leave the cold verify at ≈ 32× the limit.

**Poseidon2 (3c).** soroban-env-host 30.0.1 `crypto/poseidon`: fields `BLS12_381` and `BN254` only, S-box degree 5 only
(`SUPPORTED_SBOX_DEGREES = [5]`), Poseidon2's fixed external matrices (`circ(2, 1)`, `circ(2, 1, 1)`, `M_4`-based for
`t` ∈ {4, 8, …, 24}). The PQZ pool hash ([2026-11-30-pqz-pool-hash.md](2026-11-30-pqz-pool-hash.md) §1, §2) is over the
set's `F_q` (`q = 2^42 − 215` at `n2048-kmax1024`, a 46-bit q at `n2304-kmax4096`), S-box `x^3`, `t = 16`, a Cauchy MDS
external layer by default (Poseidon2's `circ(2M_4, M_4, M_4, M_4)` only in the token-creation variant). Field, S-box and
default matrix all differ: the host permutation cannot compute it. (The PQZL verifier itself uses no Poseidon.)

## 4. Family-independent figures of the verifier wasm

Guest `smartcontracts/soroban/research/pqz-measure/guest`: `pqzl` (`sv`, one set) for `wasm32v1-none` (wasm MVP, no
bulk memory, no float), raw exports `alloc` / `verify(op, stmt, proof, fresh)`, no imports, no chain SDK; opt-level 3,
LTO, overflow checks on (the contracts' profile with pqzl at o3); a bump allocator that also counts the live heap.

**Instruction counter** `.../pqz-measure/count` (wasmparser / wasm-encoder 0.245.1) rewrites the module so every executed
operator of the input counts 1, structural ones included (block, loop, if, else, end); a segment of straight-line code
adds its operator count when entered, exact for a run without a trap; a second counter takes the operators Wasmer's
metering charges more (loop, end, if, else, br*, call*, return). `count.mjs` runs it in node, each case on a fresh
instance (cold, as a chain call); TRANSFER also a second time on the same `Ctx` (warm). Positive control: a loop of 6
operators run 10 times inside a `loop`, a function `end` and a loop `end` counts 1 + 60 + 1 + 1 = 63 (counted 63) and
13 metered operators (counted 13).

Size: the verifier alone (guest) is 203,051 B as built (names kept), **125,152 B** after `wasm-opt -Oz --strip-debug
--strip-producers` (binaryen 133) at `n2304-kmax4096` (125,856 / 129,033 / 129,527 B at n2048 / n2560 / n2816); the
Soroban contract builds of §2 are 82,733 B (z) and 114,241 B (o3).

Executed operators per verify (raw count), heap and memory:

| Set | Case | Operators | of which metered (loop/end/if/else/br/call/return) | Heap live peak | Heap allocated in the call | Linear memory after |
|---|---|---|---|---|---|---|
| n2048-kmax1024 | TRANSFER cold | 4,661,095,448 | 203,087,104 | 10,868,990 | 20,394,831 | 21,692,416 |
| | TRANSFER warm | 952,096,195 | 34,995,081 | | 1,323,311 | |
| | BURN cold | 4,543,112,824 | 197,980,637 | 10,624,135 | 19,966,738 | 21,233,664 |
| | REGISTER cold | 2,782,734,541 | 123,653,943 | 7,035,127 | 12,656,773 | 13,828,096 |
| **n2304-kmax4096** | **TRANSFER cold** | **5,530,604,563** | 233,282,073 | 11,840,343 | 22,056,353 | 23,330,816 |
| | TRANSFER warm | 1,057,452,439 | 38,629,141 | | 1,440,449 | |
| | BURN cold | 5,404,107,209 | 227,950,876 | 11,599,129 | 21,641,801 | 22,872,064 |
| | REGISTER cold | 3,314,126,741 | 142,499,223 | 7,759,662 | 13,776,594 | 14,942,208 |
| | negative row, cold (refused) | 4,509,924,978 | 196,676,692 | 10,788,132 | 20,876,448 | 22,151,168 |
| n2560-kmax16384 | TRANSFER cold | 5,951,341,628 | 261,539,042 | 14,374,467 | 24,799,288 | 26,083,328 |
| | TRANSFER warm | 1,248,834,856 | 48,120,722 | | 1,679,032 | |
| | BURN cold | 5,824,090,161 | 255,912,898 | 14,115,466 | 24,386,838 | 25,624,576 |
| | REGISTER cold | 3,593,534,738 | 161,178,667 | 9,568,889 | 15,691,279 | 16,908,288 |
| n2816-kmax65536 | TRANSFER cold | 6,286,100,330 | 273,502,421 | 14,960,138 | 25,395,075 | 26,738,688 |
| | TRANSFER warm | 1,354,415,510 | 51,951,815 | | 1,804,419 | |
| | BURN cold | 6,161,532,945 | 268,031,164 | 14,715,176 | 25,017,120 | 26,279,936 |
| | REGISTER cold | 3,948,511,889 | 175,613,363 | 10,427,345 | 16,852,324 | 18,087,936 |

Every honest row verifies (1), every negative row is refused (0). Heap live after a TRANSFER verify (the `Ctx` caches
plus the inputs): 10,527,588 B at n2304 (9.66 / 12.84 / 13.31 MB at n2048 / n2560 / n2816). With an allocator that frees,
the linear memory a verify needs is about the live peak plus the 1 MiB stack (~12.9 MB at n2304); with a bump allocator
(Soroban SDK) it is the allocated total (~23 MB). At n2048 the negative row runs the whole verify (same count as the
honest one); at n2304 it is refused earlier.

## 5. Extrapolated to NEAR, ICP and CosmWasm (ESTIMATE)

All ESTIMATE: raw operator counts of §4 times each runtime's per-operator price; each runtime adds its own costs
(contract load, host calls, memory growth, its own operator weights) not modelled here. Cold = a call that builds the
caches; warm = the caches already in memory.

| Runtime | Price and limit (source) | TRANSFER cold, n2304 | warm | BURN / REGISTER cold | Across sets (TRANSFER cold) |
|---|---|---|---|---|---|
| **NEAR** (protocol 88 = near-sandbox 2.14.0, `docs/networks/near.md`) | `wasm_regular_op_cost` 822,756 gas per operator; `max_gas_burnt` 1 PGas per call since protocol 83 (300 Tgas before) (near-parameters 0.38.1 `parameters.snap`, `83.yaml`) | **4.55 PGas** = 4.55× of 1 PGas (15.2× of 300 Tgas) | 0.87 PGas (fits 1 PGas) | 4.45 / 2.73 PGas | 3.83 / 4.55 / 4.90 / 5.17 PGas |
| **ICP** | 40 billion instructions per update call, 5 billion per query; heap 4 GiB (wasm32); module 100 MiB (docs.internetcomputer.org, "Resource limits") | **0.138** of the update limit (fits) | 0.026 | 0.135 / 0.083 | 0.117 / 0.138 / 0.149 / 0.157 |
| **CosmWasm** (wasmd 0.61, wasmvm 3) | 115 wasmvm gas per operator, 14× for the metered ones (cosmwasm-vm v3.0.2 `wasm_backend/engine.rs` `GAS_PER_OPERATION`, Wasmer `is_accounting`); 140,000 wasmvm gas = 1 SDK gas (wasmd `DefaultGasMultiplier`) | **7.03 M SDK gas** | 1.28 M | 6.87 / 4.24 M | 6.00 / 7.03 / 7.68 / 8.08 M |

- **NEAR.** One call does not hold a cold verify (4.55× of 1 PGas). A split across receipts needs the verifier to save
  and resume its state, which pqzl cannot. What could fit: the caches computed once and kept in contract state, then each
  verify warm. That needs an API to export / import pqzl's caches (none today); ~10.4 MB of state is ~104 NEAR of storage
  stake (`storage_amount_per_byte` 10^19 yocto) in 3 values (`max_length_storage_value` 4 MiB), and reading it costs
  ≈ 87 Tgas (`wasm_storage_read_value_byte` 5,611,004 + `wasm_write_memory_byte` 2,723,772 gas per byte), so a warm
  TRANSFER ≈ 0.87 + 0.09 ≈ 0.96 PGas: at the edge of 1 PGas, and the higher sets (1.03 / 1.11 PGas warm) are over.
  Contract size (4 MiB), memory (`max_memory_pages` 2,048 = 128 MiB) and transaction size (1.5 MiB) are not the limit.
- **ICP.** Fits in one update call at every set (≤ 0.16 of 40 B), and a canister's heap persists between calls, so the
  caches would be built once and later verifies run warm (~1.06 G). ICP weighs some instructions above 1; a factor of
  several still fits. A query (5 B) is just over for a cold TRANSFER at n2304 (5.53 G), under when warm.
- **CosmWasm.** 7.03 M SDK gas cold per TRANSFER at n2304 (each call is cold: no heap persists); whether it fits is the
  chain's own block `max_gas` (a consensus parameter, chain-specific; CometBFT's default −1 is unlimited). The instance
  memory limit is a node setting (wasmvm `instance_memory_limit_bytes`); the ~12.9 MB (freeing allocator) to ~23 MB
  (bump) of §4 is the figure to compare. wasmvm 3 refuses bulk memory; the `wasm32v1-none` build has none.

### ICP fees and data durability (ESTIMATE, added 2026-12-03)

Rates from docs.internetcomputer.org "Cycle costs" (rate of 2026-05-22), 13-node application subnet; a 34-node subnet costs
about 2.6× (the page's table): update message execution 5,000,000 cycles per call; 1 cycle per wasm32 instruction (wasm64
2 cycles); ingress message reception 1,200,000 cycles plus 2,000 per byte; storage 317,500 cycles per GiB per second;
1 trillion cycles = 1 XDR ≈ US$1.37. On ICP the canister pays (reverse gas), not the sender.

| Operation | Cycles | US$ (13-node) |
|---|---|---|
| PQZ TRANSFER, warm (1.06 G instructions + ~66 KB ingress) | ~1.2 G | ~0.0016 (34-node ~0.0043) |
| PQZ TRANSFER, cold (5.53 G instructions) | ~5.7 G | ~0.0077 (34-node ~0.020) |
| An op with a UA signature check in wasm (~6 KB key + signature; verify instructions assumed ~10 M, not measured) | ~30 M | ~0.00004 |
| PqChat message, 1 KB | ~20 M | ~0.00003, then ~0.000014 per year stored |
| PqVault note, 4 KB | ~25 M | ~0.00004, then ~0.00005 per year stored |
| Image, 1 MB (one ingress message holds at most ~2 MiB) | ~2 G | ~0.003, then ~0.014 per year stored |
| The verifier's caches kept in the heap (~10.4 MB) | ~97 G per year | ~0.13 per year |

Storage is the recurring cost: about US$13.7 per GiB per year on a 13-node subnet, paid for as long as the data is kept
(an EVM chain charges a state write once).

**A canister that is not topped up** (docs.internetcomputer.org, "Cycles", "Topping up a canister", "Cycles management"):
below its freezing threshold (default: 30 days of idle cost) it is frozen and update calls fail; sources differ on whether
queries still answer. Storage keeps being charged; at zero cycles the canister is **uninstalled: its code, heap and
stable memory are deleted, irreversibly**; only its id, controllers and settings remain. Anyone may top up a canister,
and a top-up before deletion unfreezes it. On ICP this conflicts with the rule that ciphertexts are never lost unless a
deployment keeps the canister funded, for example: a long freezing threshold, monitoring with automatic top-up, public
top-up, and a copy of stored ciphertexts elsewhere. A canister with no controller cannot be upgraded (matching "nothing
deployed is upgraded") but still needs cycles. These are inputs for the ICP round's spec, not decisions.

## 6. ML-DSA host verifies (3a, 3b)

Measured in the same harness (in-test keys from a fixed seed, FIPS 204 pure, empty context; a flipped signature byte
panics, checked):

| Call | CPU total | Host decode key | Host decode sig | Host verify | Memory B |
|---|---|---|---|---|---|
| `ml_dsa_44_verify` | 1,968,626 | 849,110 | 37,888 | 686,690 | 1,841,643 |
| `ml_dsa_65_verify` | 2,933,044 | 1,505,271 | 47,691 | 985,144 | 1,861,099 |
| `ml_dsa_87_verify` | 4,525,779 | 2,625,760 | 66,346 | 1,438,735 | 1,893,867 |

(The total includes ~0.4 M of module instantiation and argument handling.) The Soroban `ua-registry` verifies `mldsa44`
(0x0130) and `mldsa65` (0x0131) **by the host only** (`contracts/ua-registry/src/verify.rs`: `ml_dsa_44_verify`,
`ml_dsa_65_verify`; [NET-SOR-0017](../networks/soroban.md#NET-SOR-0017): no pure-Rust fallback), so there is no software
path to compare. `mldsa87` (0x0134) is refused there until its round although Protocol 30 has `ml_dsa_87_verify`
(4.5 M, 1.1 % of the limit). FN-DSA (0x0132) and SLH-DSA (0x0133) have no host function and stay relayer-checked
([NET-SOR-0027](../networks/soroban.md#NET-SOR-0027)).

## 7. Reproduce

From `smartcontracts/soroban/research/pqz-measure` (each build and test through `scripts/capped`, foreground, `-j 2`;
each command here runs in under a minute):

```sh
# the contract, both profiles (stellar-cli 30.0.0: soroban-sdk 30 builds wasm only through it)
CARGO_BUILD_JOBS=2 ../../../../scripts/capped stellar contract build --out-dir target/out/n2304-kmax4096
CARGO_BUILD_JOBS=2 ../../../../scripts/capped stellar contract build --profile release-o3 --out-dir target/out/n2304-kmax4096-o3
CARGO_BUILD_JOBS=2 ../../../../scripts/capped stellar contract build --features generic --out-dir target/out/n2304-kmax4096-generic
# the host figures: one or two cases per run (wasmi takes ~45 s per cold verify); PQZ_MEASURE_BUDGET=<case text> prints the budget
export PQZ_MEASURE_WASM=$PWD/target/out/n2304-kmax4096-o3/pqz_measure.wasm
../../../../scripts/capped cargo test --profile measure -j 2 -- --exact test::transfer --nocapture
../../../../scripts/capped cargo test --profile measure -j 2 -- --exact test::burn test::register --nocapture
../../../../scripts/capped cargo test --profile measure -j 2 -- --exact test::negative test::transfer_x2 --nocapture
../../../../scripts/capped cargo test --profile measure -j 2 -- --exact test::mldsa_host --nocapture
# the raw counts, per set S (n2048-kmax1024 reads ../../../vectors/pqz itself)
(cd guest && ../../../../../scripts/capped cargo build --release --target wasm32v1-none -j 2 --no-default-features --features set-$S)
../../../../scripts/capped cargo build --release -j 2 --manifest-path count/Cargo.toml
count/target/release/pqz-measure-count guest/target/wasm32v1-none/release/pqz_measure_guest.wasm <tmp>/g.wasm
node count.mjs <tmp>/g.wasm ../../../vectors/pqz/$S
wasm-opt -Oz --strip-debug --strip-producers guest/target/wasm32v1-none/release/pqz_measure_guest.wasm -o <tmp>/oz.wasm
```

Rebuilding the contract after formatting gave byte-identical wasm (sha256 `20e92915…` z, `01315c70…` o3), and the guest
the same code section, so the figures belong to the committed sources.

## 8. Not measured, and why

- **The local quickstart (`simulateTransaction`).** Not run: a call 78× over `tx_max_instructions` returns only the
  refusal, the limits are already recorded from the same pinned image (§1), and the host version and cost model are the
  ones measured. `put` / `verify_st` are in the contract for such a run.
- **The other three sets on the Soroban host.** The brief's condition (first set fits or is within 10×) is not met; their
  raw counts (§4) and the 5.68 CPU per operator of §2 put them at 66× (n2048), 84.5× (n2560), 89× (n2816).
- **A software ML-DSA on Soroban.** The registry has none (host only), so there is no difference to report.
- **PQZH (Ligero) and the other relations** (DISCLOSE, REFRESH, TRANSFER-MULTI): not in the brief; PQZH is a different
  verifier with larger proofs.
- **The extrapolations of §5** are ESTIMATE: no NEAR, ICP or CosmWasm runtime ran the verifier.
