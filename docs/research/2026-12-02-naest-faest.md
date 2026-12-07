> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# NAEST (Nested FAEST) and FAEST: a UA signer kind and lessons for the anonymity designs (2026-12-02)

Research of 2026-12-02 for the owner. Scope (owner 2026-12-02): **SCaaS only**, the UA signer kinds and the anonymity
designs (reusable stealth addresses, watch-only wallets). The Bitcoin family stays on rust-bitcoin and nothing here
proposes a change there; NAEST was written for Bitcoin and is read here only for what it teaches SCaaS. Nothing here is
built, specified or ruled; the recommendation is a proposal. Every figure names its source (§7) or is marked
**[estimate]**; an estimate is computed here from the published parameters, not measured. No build and no timing run
was made for this note.

## Summary

- **FAEST** (Baum et al.; specification v3.0 of 2026-09-01; a NIST round-3 candidate of the additional signatures process
  since 2026-05-14) proves knowledge of an AES key `k` with `AES_k(x) = y` by a VOLE-in-the-head zero-knowledge proof
  (QuickSilver check, Fiat–Shamir). Assumptions are symmetric only: AES (and Rijndael for FAEST-EM) as a one-way function,
  the AES-CTR PRG, SHAKE modelled as a random oracle. A ROM proof and a new QROM proof are in the specification.
  FAEST-128f: **pk 32 B, signature 5,170 B, sign 0.352 ms, verify 0.239 ms** (spec v3.0 Tables 3.2, 9.1).
- **NAEST** (Localhost Research, Delving Bitcoin, 2026-11-30) nests AES evaluations inside one FAEST statement so that a
  watch-only device derives fresh receiving keys without the spending key (≈ 7,210 B signatures, two AES), and, in a
  second relation with a KEM ciphertext per output, reusable stealth addresses (≈ 8,570 B, three AES). The sizes are
  the authors' estimates from FAEST's size formula; **nothing is benchmarked and no security proof exists yet** ("A
  security proof of the modified construction remains future work").
- **FAEST as a UA kind does not fit the EVM today.** The verifier re-expands a GGM tree of 2,304 leaves (128f): about
  **34,300 AES-128 blocks, 6,900 AES key schedules and 660 Keccak-f permutations** per verify [estimate, from spec v3.0's
  algorithms]. In Solidity that is **≈ 105–200 M gas [estimate]**, 6–12× EIP-7825's 2^24 and 12–22× the 9.0 M per-kind
  cap of [CTR-UA-0023](../contracts/accounts.md#CTR-UA-0023); the SHAKE part alone, priced at the repository's measured
  ~70 k gas per Keccak permutation, is ≈ 46 M. There is no expanded-key cache to move the cost (the work is per
  signature), and multi-transaction verification is rejected ([CTR-UA-0040](../contracts/accounts.md#CTR-UA-0040)'s closing
  paragraph). A precompile would work on chains that ship one, but under
  [ARCH-POS-0018](../decisions.md#ARCH-POS-0018) a kind whose software path cannot fit the hard limit goes to the owner with
  numbers and is disabled elsewhere only on the owner's explicit confirmation. `slhdsa128s` already gives SCaaS a
  symmetric-assumption backup at 0.79–1.32 M gas.
- **For the anonymity designs**, NAEST's stealth mode is the same shape as our payment request + family-2 KEM delivery
  (controller call 64, [ZAP-0054](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0054),
  [PQP-0081](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0081)): a reusable address, a KEM ciphertext per
  output, the recipient's trial decapsulation. Three lessons carry over without FAEST: (1) a **watch-only split** — our
  pool has none: a device that can see spends must hold `nk`, and `nk` is withdraw authority; (2) **cover
  ciphertexts** — a self-deposit carries no delivery record today, so its absence marks it; (3) **public keys commit to
  their relation** — the forum reply's point, which our kind tags already give.
- **Recommendation (research only):** no FAEST or NAEST kind now. §5 lists what would have to hold before an owner
  decision; the watch-only split is the one item worth a separate research note, and it does not need FAEST.

## 1. FAEST

### 1.1 Construction

A key pair is `sk = k`, `pk = (x, y)` with `y = E_k(x)`, `E` AES-128 (or, for λ = 192 / 256, two AES blocks
`AES_k(x) ‖ AES_k(x ⊕ 1)`); FAEST-EM uses `E_x(k) = Rijndael_x(k) ⊕ k`, so the key schedule is public and the witness
shorter (spec §3.1). A signature is a non-interactive zero-knowledge proof of knowledge of `k`:

1. **Vector commitment.** The signer builds one GGM tree of `L` leaves with an AES-CTR PRG
   (`PRG(sd, iv, twk; m)`: one AES key expansion from the seed, then `⌈m/128⌉` AES blocks, spec Fig. 3.6) and commits
   to every leaf (`LeafCommit`: a PRG of 4λ bits and a hash `x0·u + x1` in `F_{2^{3λ}}`; FAEST-EM: a PRG of 2λ bits).
   The leaves are split into `τ` small vectors (`τ1` of `2^k`, `τ0` of `2^{k−1}` leaves, `τ1·k + τ0·(k−1) = λ − w_grind`).
2. **VOLE in the head.** Each leaf seed expands to `ℓ̂ = ℓ + n_mask·d0` bits (`ConvertToVOLE`, spec Fig. 5.6); the
   XOR tree over a vector gives a small VOLE correlation; the `τ` are combined by a CRT lift into one VOLE over
   `F_{2^λ}`. A universal hash checks the VOLE consistency.
3. **QuickSilver.** The signer commits to the AES witness (`ℓ` bits: the key schedule's and the round states' S-box
   values) and proves the AES constraints (degree up to `d_zk = 7`; `C` constraints) over the VOLE.
4. **Fiat–Shamir and opening.** A challenge picks one hidden leaf per vector (with `w_grind` bits of grinding); the
   signer opens all other leaves by `T_open` tree nodes. The verifier re-expands the tree, recomputes every leaf
   except the `τ` hidden ones, rebuilds the VOLE with the challenge `Δ` and checks the QuickSilver equation.

Signing is **stateless** (no counters, no one-time keys). The work of both sides is dominated by the AES calls of
steps 1–2, roughly `L × (leaf PRG + ⌈ℓ̂/128⌉ blocks)`.

### 1.2 Parameters, sizes and timings (spec v3.0)

| Set | ℓ | τ | `w_grind` | `L` leaves [derived] | pk | sk | Signature | Sign (ms) | Verify (ms) |
|---|---|---|---|---|---|---|---|---|---|
| FAEST-128s | 960 | 11 | 7 | 22,528 | 32 | 32 | 4,066 | 2.172 | 1.679 |
| FAEST-128f | 960 | 17 | 8 | 2,304 | 32 | 32 | 5,170 | 0.352 | 0.239 |
| FAEST-192s | 1,728 | 16 | 12 | — | 48 | 40 | 9,410 | 10.824 | 8.428 |
| FAEST-192f | 1,728 | 24 | 8 | — | 48 | 40 | 11,738 | 1.817 | 1.422 |
| FAEST-256s | 2,208 | 22 | 6 | — | 48 | 48 | 16,626 | 12.860 | 12.417 |
| FAEST-256f | 2,208 | 33 | 8 | — | 48 | 48 | 20,856 | 1.981 | 1.603 |
| FAEST-EM-128s | 640 | 11 | 7 | 22,528 | 32 | 32 | 3,466 | 1.532 | 1.176 |
| FAEST-EM-128f | 640 | 17 | 8 | 2,304 | 32 | 32 | 4,170 | 0.307 | 0.190 |

Sizes in bytes from spec Table 3.2 (pk, signature) and Table 9.1 / faest.info (sk); times from spec Table 9.1, the
AVX2 implementation on an Intel Arrow Lake notebook. On an Apple M1, 128f signs in 0.727 ms and verifies in 0.480 ms; on
a Pixel 6a phone 1.177 / 0.810 ms (Table 9.1). The portable reference code verifies 128f in 11.148 ms (Table 9.2).
`L` is derived here from the spec's rule `τ1·k + τ0·(k−1) = λ − w_grind` and `L = τ1·2^k + τ0·2^{k−1}` (Table 5.1):
128f `k = 8, τ1 = 1, τ0 = 16`; 128s `k = 11, τ1 = 11, τ0 = 0`.

**v2 → v3** (spec Table 9.3): signatures 10–23 % smaller (128f 5,924 → 5,170 B, 128s 4,506 → 4,066 B), verification
2–15 % faster, 128f signing 16.6 % slower. Older figures (5.9 KB / 4.5 KB) still appear in prose and in libraries
written for v2 (the `faest` Rust crate states v2 compatibility; Bouncy Castle 1.85 lists v2 sizes), so a figure must
name its version.

### 1.3 Security and status

- **Assumptions** (spec §10.1): the AES / EM-AES one-way function (key recovery from one or two blocks costs
  `2^{λ−2}`–`2^{λ−1}` AES evaluations), the AES-CTR PRG (SP 800-90A), SHAKE128 / SHAKE256 as random oracles (H3 as a
  PRF). No lattice, code or number-theoretic assumption.
- **Proofs:** EUF-CMA in the ROM (modular, close to the bit-security target) and, new in v3, in the QROM (via a
  lossy-key argument and round-by-round soundness; "gives up on faithfully modeling one detail of FAEST"; spec §1, §10.11).
- **NIST:** one of nine round-3 candidates of the additional digital signatures process, announced 2026-05-14 (NIST
  IR 8610); the round is expected to take about two years. No FIPS draft exists.
- **Implementations:** the team's reference and AVX2 code (faest.info), Bouncy Castle (Java), a Rust crate `faest`
  (v2). None is audited for SCaaS; any SCaaS use would be **UNAUDITED** ([ARCH-POS-0014](../decisions.md#ARCH-POS-0014)).

## 2. NAEST

Posted by Localhost Research on Delving Bitcoin on 2026-11-30 with a companion blog post of the same day (some press
dates it 2026-12-01). No paper, no code and no test vectors are linked; the blog post lists a BIP, test vectors and a
constant-time reference implementation as future work.

### 2.1 Variant 1: watch-only wallets (two nested AES)

- Master secret `sk`; `y0 = AES(sk, x0)` with `x0` a scheme-wide constant. The **viewing descriptor** `(y0, s)` (`s` a
  PRF seed) goes to the watch-only device and is kept confidential.
- Child `i`: `x_i = PRF(s, i)` (skipping `x0` and repeats), `y1(i) = AES(y0, x_i)`, child public key `(x_i, y1(i))`
  (32 B). The watch-only device derives and monitors children without `sk`.
- Spending: one FAEST-style proof of `{y0 = AES(sk, x0), y1(i) = AES(y0, x_i)}` with `sk` the witness and `y0` a
  **hidden** witness (whoever learns `y0` can link the wallet's children).
- Size: ≈ **7,210 B**, "about 2.0 KB, or 39 %" above FAEST-128f [the authors' estimate]. Cross-check [estimate]: one
  more AES-128 adds 960 witness bits; 960 × τ (17) / 8 = 2,040 B.
- One derivation level; a third AES layer would give sub-branches at a further size cost. No separate child spending
  keys: every spend needs the root `sk`.

### 2.2 Variant 2: one relation for watch-only and stealth

- `y0 = AES(sk, x0)` is the reusable receiving value; `Δ ≠ 0` a scheme-wide block. Per output a fresh 128-bit `K`;
  the output key is `pk = (y1, y2)` with `y1 = AES(K, y0)`, `y2 = AES(K, y0 ⊕ Δ)` (32 B).
- **Watch-only mode:** `K_i = PRF(s, i)`; the device holding `(y0, s)` derives and monitors outputs.
- **Stealth mode:** the reusable address is `(y0, ek)` with `(ek, dk)` a post-quantum KEM key pair. The payer
  encapsulates to `ek` (secret `z`, ciphertext `c`), derives `K` from `z` with a domain-separated KDF, computes `pk`, and
  puts `c` in the funding transaction. The recipient decapsulates every candidate `c` and checks for a match; a
  watch-only device scans with `(y0, dk)`; spending needs `K` at the signing device. Plain payments may carry a
  throwaway **cover ciphertext** so the two modes look alike.
- Relation: `{(y1, y2); (sk, K, y0) : y0 = AES(sk, x0), y1 = AES(K, y0), y2 = AES(K, y0 ⊕ Δ)}`, one QuickSilver proof,
  witness 2,560 bits.
- Size: ≈ **8,570 B** ("approximately 3.4 KB above ordinary FAEST-128f") plus `C_KEM` bytes of ciphertext per new
  output; the KEM, the notification format and the encoding are left open. The authors state it is not
  notification-free like BIP 352 silent payments.

### 2.3 Status and caveats (from the post)

- **No formal proof** for either variant; "A formal analysis remains open" for variant 2.
- **No benchmarks** ("We haven't benchmarked the nested construction yet"); cost expected to grow about linearly with
  the number of AES evaluations.
- **Multi-user loss:** the fixed `x0` lets one key guess be tested against every published `y0`; bounds are future work.
- **Relation confusion:** a reply in the thread notes that whoever holds `y0` could sign as a plain FAEST key for
  `(x_i, y1(i))`; harmless if a public key commits to its nesting degree.
- Open in the post: recursion to make nesting logarithmic, SHA-256 instead of AES (costly under QuickSilver), FAEST-EM
  nesting, threshold signing (expected larger than FAEST, smaller than T signatures). Related FAEST work cited there:
  adaptor signatures (ePrint 2026/2155) and blind signatures (ePrint 2026/109).

## 3. FAEST as a UA signer kind

### 3.1 Beside the PQ kinds SCaaS has

| Kind | Assumption | pk (B) | Signature (B) | EVM verify (no precompile) | Source |
|---|---|---|---|---|---|
| `mldsa44` / `mldsa65` / `mldsa87` | MLWE / MSIS | 1,312 / 1,952 / 2,592 | 2,420 / 3,309 / 4,627 | caps 4.25 / 5.95 / 8.85 M on the expanded-key cache | [CTR-UA-0023](../contracts/accounts.md#CTR-UA-0023), [CTR-UA-0039](../contracts/accounts.md#CTR-UA-0039) |
| `fndsa512` / `fndsa1024` | NTRU | 897 / 1,793 | 666 / 1,280 | 2.3 M / 4.73 M measured | CTR-UA-0023, [CTR-UA-0040](../contracts/accounts.md#CTR-UA-0040) |
| `slhdsa128s` | hash (SHA-256) | 32 | 7,856 | 0.79 M valid, 1.32 M worst | CTR-UA-0023 |
| FAEST-128f (not a kind) | AES + SHAKE (ROM / QROM) | 32 | 5,170 | ≈ 105–200 M **[estimate, §3.2]** | spec v3.0 |
| FAEST-128s (not a kind) | same | 32 | 4,066 | ≈ 1 G **[estimate]** | spec v3.0 |
| NAEST, 3 AES (not a kind) | same, no proof | 32 | ≈ 8,570 | ≈ 1.5–2 × FAEST-128f **[estimate]** | Delving post |

What FAEST would add: a 32-byte key (as small as `slhdsa128s`'s, so a tiny UA key record and no cache), fast stateless
signing (0.35 ms against SLH-DSA-128s's slow signing), and room for circuit extensions (watch-only, stealth,
adaptor, blind). What it would not add: a new assumption class SCaaS lacks — `slhdsa128s` is already the
symmetric-only backup if lattices fall, and it verifies on the EVM's SHA-256 precompile `0x02`.

### 3.2 EVM gas of a FAEST verify, from its operation counts [estimate]

Counts for one FAEST-128f verify, from spec v3.0's `BAVC.Reconstruct` (Fig. 5.5) and `ConvertToVOLE` (Fig. 5.6), with
`L = 2,304`, `τ = 17`, `ℓ̂ = 960 + 10 × 8 = 1,040` bits:

| Step | AES-128 blocks | Key schedules | Other |
|---|---|---|---|
| Tree re-expansion (≤ `L − 1` nodes, 2λ bits each) | ≈ 4,600 | ≈ 2,300 | — |
| Leaf commitments (`L − τ` leaves, 4λ bits each) | ≈ 9,150 | ≈ 2,290 | ≈ 2,290 multiplications in `F_{2^384}` |
| Seed expansion to VOLE (`L − τ` leaves × ⌈1,040/128⌉ = 9 blocks) | ≈ 20,600 | ≈ 2,290 | ≈ 2 × 2,304 XORs of 1,040-bit rows |
| `H1` over the leaf commitments (2,304 × 48 B through SHAKE128, rate 168 B) | — | — | ≈ 660 Keccak-f permutations |
| CRT lift (`ℓ × (λ − w_grind)` bits), VOLE hash, QuickSilver (`C` = 1,121 constraints, degree ≤ 7) | — | — | ≈ 10^4 `F_{2^128}` multiplications and ≈ 10^5 conditional 128-bit XORs |
| **Total** | **≈ 34,300** | **≈ 6,900** | |

Cross-check: 34,300 blocks ≈ 0.55 MB of AES output, consistent with the spec's 1.2 M cycles per verify with AES-NI.

EVM prices per primitive **[estimate]** (no AES, no carry-less multiply, no SHAKE opcode; the `KECCAK256` opcode is
Keccak-256 with rate 136 and padding `0x01`, not SHAKE128):

- AES-128 block with T-tables in memory: 10 rounds × 16 lookups (≈ 15 gas each with byte extraction and indexing) plus
  XORs ≈ 3–4 k gas; a bitsliced form over 256-bit words might reach ≈ 1.5 k gas per block. Range used: **1.5–4 k**.
- AES-128 key schedule (40 S-box lookups, 40 word XORs): **1–2 k**.
- Keccak-f[1600]: **~70 k**, the repository's Solidity SHAKE256 in the Falcon verifier
  ([fndsa1024-evm-gas.md](fndsa1024-evm-gas.md)); a tuned permutation may be cheaper (not measured).
- `F_{2^128}` multiplication in software: **2–5 k**.

Totals for FAEST-128f: AES blocks 51–137 M, key schedules 7–14 M, SHAKE ≈ 46 M, field and CRT work ≈ 20–50 M:
**≈ 105–200 M gas** (rounded; the low end assumes bitslicing everywhere). Even with a hypothetical Keccak-256 instance
of FAEST (an EVM-friendly variant, not in the specification), the AES work alone (≈ 58–150 M) stays far above 2^24.
FAEST-EM-128f is about a third cheaper in AES (≈ 22,900 blocks, `ℓ̂` = 720, 2-block leaf commitments, no `F_{2^384}`
products) and still 4–8× over. The `s` sets are worse, not better: 128s has ten times the leaves (≈ 338,000 blocks).
NAEST's 3-AES relation keeps the tree and grows `ℓ̂` to ≈ 2,640 bits (21 blocks per leaf, ≈ 61,800 blocks), about
1.8× FAEST-128f.

Calldata of the signature at 16 gas per byte (execution dominates) to 64 gas per byte (EIP-7976's floor, binding when
execution is small, e.g. behind a precompile): FAEST-128f 83–331 k, FAEST-128s 65–260 k, FAEST-EM-128s 55–222 k, NAEST
2 AES 115–461 k, NAEST 3 AES 137–548 k.

### 3.3 Against the caps

- [CTR-UA-0023](../contracts/accounts.md#CTR-UA-0023): `UA_VERIFY_BUDGET = min(12,000,000, ⌊0.7 × cap⌋)` and an enabled PQ
  kind's measured cap ≤ 75 % of it, i.e. 9.0 M on EIP-7825 chains and 7,875,000 on Hedera. FAEST-128f is 12–22× over
  9.0 M and 6–12× over 2^24 = 16,777,216 [estimate], so no Solidity verifier fits one transaction.
- The ML-DSA route around a large verify — a derived, write-once cache per key (MD-3, MD-4) — does not apply: FAEST's
  cost is per signature (the tree and VOLE depend on the signature's `iv` and seeds), not per key.
- Splitting a verify across transactions is rejected (CTR-UA-0040's closing paragraph: resumable state is a replay and
  griefing surface).

### 3.4 A precompile, under ARCH-POS-0018

The SCaaS testnet runs ML-DSA precompiles from its own node image (59,000 / 100,000 gas, calibrated 2026-11-15,
CTR-UA-0023); a FAEST precompile could be added the same way. Its price would follow native time (0.239 ms for 128f on
AVX2), likely of the order of 10^4–10^5 gas [estimate, to be calibrated on the node as the ML-DSA ones were], with
calldata (83–331 k) then dominating. But [ARCH-POS-0018](../decisions.md#ARCH-POS-0018) makes the software path the
baseline: a missing precompile never disables a kind, and where the software path cannot fit a hard limit (here
EIP-7825's 2^24) the round brings the numbers to the owner, and disabling the kind on a chain needs the owner's explicit
confirmation per kind and chain. With a FAEST precompile only on SCaaS's own chains, every other EVM chain (and
Hedera) would need such a confirmation, and "one rule on every chain" would read as "FAEST on two chains". No EIP for a
FAEST or AES precompile was found in this research (not searched exhaustively). Other families (Soroban, Solana, NEAR,
Algorand, Move, TON, Cosmos) were not estimated: each would need its own count against its compute limit, as
[CTR-UA-0054](../contracts/accounts.md#CTR-UA-0054) asks of every kind.

### 3.5 The signer side

`ua-rs` is the one signer ([ua-libraries.md](../clients/ua-libraries.md)); FAEST signing is cheap (0.35 ms on a
notebook, 1.2 ms on a phone) and stateless, so the signer side would be easy. The byte format would change everywhere
at once (contracts, `ua-rs`, `clientkeys`, every `ua-*`, vectors). The message form would be CTR-UA-0023's `pq_msg` (a
32-byte digest), which FAEST signs as any message. A Rust dependency would fall under the dependency rule
([ARCH-POS-0030](../decisions.md#ARCH-POS-0030)), and the available crate targets v2.

## 4. The anonymity designs: what NAEST's derivations teach

### 4.1 The two shapes side by side

| | NAEST variant 2 (stealth mode) | PQZ / Zether pools |
|---|---|---|
| Long-term receiving value | `y0 = AES(sk, x0)` | `a_k = H_3(nk_k)` ([PQZ pool hash](../superpowers/specs/2026-11-30-pqz-anonymity-core.md), tag 3), `nk_k` from `poolSeed` ([PQP-0090](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0090), [ZAP-0053](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0053)) |
| Reusable address handed to payers | `(y0, ek)` | the payment request: recipient UA, family, version, `kemPkHash`, `kemPk` (1,601 B), `chainUid`, token, `k`, `a_k` (PQP-0092, call 64) |
| Per-output randomness | `K` from the KEM secret | `ρ` (and the amount, `depositNo`, `k`) sealed in the delivery |
| On-chain per output | `pk = (AES(K, y0), AES(K, y0 ⊕ Δ))` + KEM ciphertext | leaf `cm = H_1(v, β, label, p)`, `p = C_7(a, ρ)` + delivery record (`kemCt` 1,600 B, `sealedNote` 133 B, `creatorMemo` 81 B; PQP-0081) kept in state |
| Scanning | decapsulate every candidate `c` | one hybrid decapsulation per record and version, no view tag (PQP-0081, PQP-0092) |
| Spending | FAEST proof of `(sk, K, y0)`, `y0` and `K` hidden; the spent output is public | proof of `nk` alone, the leaf hidden in the tree, a nullifier `nf = C_10(ρ, nk)` (`LINEAGE`) |
| Watch-only | `(y0, s)` or `(y0, dk)` scan and derive without `sk` | none: see §4.2 |
| Proof status | none yet | UNAUDITED designs, SPECIFIED |

The shapes agree on the delivery side: both send a KEM ciphertext per output and let the recipient trial-decapsulate,
and our request already carries the payee's key so the payer reads nothing keyed by the payee (call 64), as NAEST's
address carries `ek`. Our pools reach unlinkability by commitment hiding (`a` sits inside `p`), so a request can be
paid by many payers without an on-chain link; NAEST reaches it by a one-way function of a per-output key, which is
what a transparent chain needs. NAEST hides only the recipient; the spent output is public. Our pools also hide which
note is spent. Nothing in NAEST's stealth derivation is stronger than what the pools already do on that axis.

### 4.2 Lesson 1: a watch-only split (the gap NAEST points at)

NAEST's point is a three-way split: the root secret spends, a viewing value derives fresh receiving keys and
recognises outputs, and the viewing value stays hidden in every spend. Our pools have no such split:

- A device holding only the family-2 payment KEM `dk` (its own seed path, ZAP-0054) can open deliveries and see incoming
  notes, but it cannot **issue a new request** (`a_k = H_3(nk_k)` needs `nk_k`, derived from `poolSeed`) and cannot
  **see spends**: under `LINEAGE` the nullifier `C_10(ρ, nk)` needs `nk`, and withdraw authority is the proof of `nk`
  alone (both pool designs: the PQZ anonymity spec's overview and the Zether design's ruling 5). So its balance view
  goes stale at the first spend.
- On a transparent chain a watch-only wallet sees spends for free; in a pool it needs the nullifier key, which is why
  Zcash separates spend authority from the nullifier key in its viewing keys.

A NAEST-shaped split for the pools, as a sketch only **[estimate, not designed]**: a root spending secret `ask`, a
viewing value `vk = H(ask)` (hidden in every proof, like `y0`), addresses `a_k = C(vk, t_k)` with `t_k = PRF(s, k)`,
and nullifiers keyed by `vk`; the watch-only set `(vk, s, dk)` then issues requests, opens deliveries and sees spends,
while a withdraw proves knowledge of `ask` with `vk = H(ask)`, one or two more pool-hash permutations inside the
withdraw relation. That is a new relation: a new `proofSystemId`, new vectors in every client, the full gate, and
changes to PQP-0090 / ZAP-0053 and both pools' hash tags. It needs no FAEST, and a viewing key that sees spends is also a
privacy-sensitive object (it links every note of the UA), which is a product choice for the owner.

### 4.3 Lesson 2: cover ciphertexts

NAEST lets plain payments carry a throwaway ciphertext so stealth outputs do not stand out. In the PQZ pool,
"Self-deposits and kept change notes need none" (PQP-0081): a deposit with a delivery record is a deposit for another
owner, one without is a self-deposit, and the depositor UA is public in the deposit record. A cover record (random
`kemCt`, `sealedNote`, `creatorMemo` of the fixed lengths) on every self-deposit would hide that bit at the price of the
delivery record's own state (≈ 1,930 B by SSTORE2 per deposit, PQP-0081). Whether that bit matters, and whether the
same holds for withdraw passes and the Zether pool, is an open question (§6).

### 4.4 Lesson 3: a key commits to its relation

The forum reply's relation-confusion point (a holder of `y0` signing as plain FAEST for a child key) is the reason
SCaaS ids are kind-tagged ([CTR-UA-0003](../contracts/accounts.md#CTR-UA-0003), [CTR-UA-0005](../contracts/accounts.md#CTR-UA-0005))
and every pool hash use carries its own tag and domain. A FAEST and a NAEST kind would need distinct kind numbers per
relation and nesting depth, never one kind accepting several relations.

### 4.5 Lesson 4: multi-target loss is small for us

NAEST's fixed `x0` loses about `log2(#users)` bits against a 128-bit key. Our address `a = H_3(nk)` uses one domain for
every pool ("one static address serves every pool"), but `nk` is 8 field words (≈ 336 bits at `q ≈ 2^42`), so a
multi-target search over every published `a_k` stays far above 128 bits [estimate]. No change suggested.

### 4.6 What not to take

- **One-time stealth UAs** (a payer derives a fresh UA id the recipient alone can spend): a derived kind must be
  registered with its holder's proof of possession before it can receive ([CTR-UA-0006](../contracts/accounts.md#CTR-UA-0006)),
  which a payer cannot produce, and each spend would pay a FAEST verify (§3). The pools already give recipient privacy.
- **FAEST inside the pool proofs**: the pool relations are over `F_q` hashes in `pqzh` / `pqzl`; AES circuits are
  expensive there, and VOLE-in-the-head proofs grow linearly with the circuit
  ([pqz-proof-alternatives.md](pqz-proof-alternatives.md)).

## 5. Recommendation (research only)

No FAEST or NAEST kind, and no change to the anonymity specs from this note. Before an owner decision on a FAEST kind,
all of the following would have to hold:

1. **A standard.** FAEST selected at the end of NIST round 3 (expected about 2028) and a FIPS draft; a final standard
   that differs from v3.0 would be a new kind version, as CTR-UA-0040 says for FN-DSA.
2. **A fitting software path** on every chain, or an owner ruling under ARCH-POS-0018: a measured Solidity verifier
   under 75 % of `UA_VERIFY_BUDGET` (9.0 M), which §3.2's estimate says is out of reach by an order of magnitude; or a
   widely deployed AES or FAEST precompile (an EIP) so the probe finds it; or the owner's explicit per-chain
   disablement with the numbers in hand.
3. **A use the existing kinds cannot serve.** `slhdsa128s` covers the symmetric-only backup; FAEST's gains are signing
   speed and extensions, and the extensions SCaaS would want (watch-only, stealth) live in the pools, not in UA
   signatures.
4. **For NAEST in particular:** published security proofs for the nested relations, reviewed; benchmarks; a bound on
   the multi-user loss; test vectors and a constant-time implementation.

Separately, and without FAEST: if the owner wants watch-only pool wallets, §4.2's viewing/spending split is the one
item worth its own research note (cost inside the withdraw relation, effect on PQP-0090 / ZAP-0053, recovery, `msig`
custody, what a viewing key leaks). §4.3's cover records are a smaller question for the pool specs' next review.

## 6. Open questions

1. Is a FAEST or AES precompile proposed anywhere on the Ethereum side, or on any chain SCaaS targets? (Not found here.)
2. What does a tuned Solidity AES-128 (bitsliced over 256-bit words) and SHAKE128 really cost? A measurement would turn
   §3.2's range into a figure; it is a timing-class run and needs the owner's go-ahead.
3. Would an EVM-friendly FAEST instance (Keccak-256 for the hashes, fixed-key AES or EM for the leaves) be acceptable
   as a kind, given it is not the NIST candidate? It still does not fit 2^24 by §3.2.
4. Each non-EVM family's compute limit against ≈ 34,000 AES blocks and ≈ 660 Keccak permutations: is any family able to
   verify FAEST in its contract language?
5. Do the pools want a watch-only split (§4.2), and if so, should the viewing key see spends (a full viewing key) or
   only incoming notes (today's `dk`)?
6. Does the presence or absence of a delivery record on a deposit leak enough to justify cover records (§4.3), and does
   the Zether pool have the same bit?
7. NAEST's open items as they affect any future use: the proofs, the multi-user bound, the KEM choice and notification
   format, threshold signing.

## 7. Sources (read 2026-12-02)

- Localhost Research, "Introducing NAEST: Watch-Only Wallets and Stealth Addresses for Post-Quantum Bitcoin", Delving
  Bitcoin, 2026-11-30, with replies: https://delvingbitcoin.org/t/introducing-naest-watch-only-wallets-and-stealth-addresses-for-post-quantum-bitcoin/3139
- Localhost Research blog, NAEST, 2026-11-30: https://lclhost.org/blog/naest (FAEST-128f 5,170 B; FAEST signing ≈ 0.3 ms
  against 27–122 ms for SHRINCS's stateless path; FAEST verification 1.2–3.27× slower than SHRINCS's SLH-DSA path;
  benchmark gist linked there: https://gist.github.com/lclhostresearch/58cf202588d16280bf22577386ad11a1, not read).
- C. Baum et al., "FAEST v3: Algorithm Specifications", version 3.0, 2026-09-01: https://faest.info/faest-spec-v3.0.pdf
  (Tables 3.2, 3.3, 5.1, 9.1–9.3; Figs. 3.6, 5.5, 5.6; §1, §10). Project page: https://faest.info/
- NIST, "Nine Candidates Advance to the Third Round of the Additional Digital Signatures for the PQC Standardization
  Process", 2026-05-14 (NIST IR 8610): https://www.nist.gov/news-events/news/2026/05/nine-candidates-advance-third-round-additional-digital-signatures-pqc
- Bouncy Castle `FaestParameters` (v2 sizes): https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/org/bouncycastle/pqc/crypto/faest/FaestParameters.html;
  Rust crate `faest` (v2): https://docs.rs/faest
- Press coverage used only to date the post: PANews, Crowdfund Insider, Cryptonews (2026-11-30 / 12-01).
- In this repository: [CTR-UA-0023](../contracts/accounts.md#CTR-UA-0023), CTR-UA-0039, CTR-UA-0040, CTR-UA-0054,
  [ARCH-POS-0018](../decisions.md#ARCH-POS-0018), the PQZ and Zether anonymity specs (PQP-0081, PQP-0090, PQP-0092, PQP-0115,
  ZAP-0053, ZAP-0054, controller call 64), [fndsa1024-evm-gas.md](fndsa1024-evm-gas.md) (Keccak permutation cost),
  [pq-eips-vs-scaas.md](pq-eips-vs-scaas.md) (calldata convention), [pqz-proof-alternatives.md](pqz-proof-alternatives.md).
