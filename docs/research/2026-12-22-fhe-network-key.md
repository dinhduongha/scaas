> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Full FHE in PQZ's L0 / L1, Mind Network, and the decryption-oracle question for network-key FHE

Research of 2026-12-22 for the owner. Nothing here is built, specified or ruled. All SCaaS cryptographic code named here
is **UNAUDITED** ([ARCH-POS-0014](../decisions/ARCH-POS-0014.md)). Background that is not repeated: FHE families and why
PQZ is additive only in [pq-fhe.md](pq-fhe.md); Zama's protocol against SCaaS in
[2026-11-24-zama-lessons.md](2026-11-24-zama-lessons.md); PQZ threshold decryption and its oracle in
[pqz-threshold-decrypt-prove.md](pqz-threshold-decrypt-prove.md) §3.3, §12.1, §12.5.

Tags: **[F]** a fact with its source; **[V]** a vendor's statement about its own system, not checked by us; **[I]** our
inference; **[E]** an estimate. Web sources were read on 2026-12-22.

## 1. Questions

1. What would it mean for PQZ's L0 (core math, `pqz-core`) and L1 (on-chain verification, the `PQZ` precompile) to gain
   the operations of full FHE (ciphertext × ciphertext, comparisons, bootstrapping)?
2. How does Mind Network do FHE?
3. Are Mind Network and Zama exposed to the key-recovery attack that recovers a PQZ secret with 8·K = 288
   decryption-oracle queries at `n2304-kmax4096` ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md))?

**Short answers.** (1) Nothing useful is gained while every holder has its own key: two holders' ciphertexts cannot be
combined, and a holder already knows its own values. Full FHE needs one network key held by a threshold quorum, which is a
different trust model, not an extension of PQZ. (2) Mind runs TFHE-rs (Zama's library) under one FHE key per key set;
validators encrypt votes, permissionless nodes compute, a 2/3 match picks the result, and decryption is done by the hub,
a trusted party or Mind's decryption nodes. How the key is split or rotated is not published. (3) The attack class
applies to every LWE-based homomorphic scheme. Zama blocks it with proven inputs, an ACL, noise flooding and a failure
probability of at most 2^-128, but its input proofs are pairing-based. For Mind no defence is documented.

## 2. How PQZ is built now

- **Scheme.** Additive-only module-LWE with BFV-style encoding: `Enc`, `Add`, `Dec`, and a decryption relation a prover
  shows in zero knowledge; no multiplication, no relinearisation, no bootstrapping
  ([CTR-PQZ-0002](../decisions/CTR-PQZ-0002.md); table "Homomorphic encryption candidates" in
  [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md)) [F].
- **One key per holder.** Each holder (and a token's auditor) has its own key. The holder builds new ciphertexts and a
  proof on its device; the chain only verifies (PQZL or PQZH through the `PQZ` precompile in `PRECOMPILE` mode, or a
  verifier's signed verdict in `OFFCHAIN` mode) ([architecture.md](../architecture.md) layer table) [F].
- **No failure oracle.** Parameters follow worst-case noise bounds over proven witness norms, so an accepted state cannot
  fail to decrypt ([CTR-PQZ-0003](../decisions/CTR-PQZ-0003.md)) [F]. With perfect correctness, IND-CPA-D equals IND-CPA
  (Li–Micciancio's equivalence, which assumes negligible decryption failure,
  [ePrint 2024/127](https://eprint.iacr.org/2024/127) abstract) [F].
- **Every state ciphertext is proven.** A ciphertext enters state only with a proof of its well-formedness and noise
  bound [F, pq-zero-knowledge.md]. So a holder that decrypts only chain state never decrypts a crafted ciphertext [I].
- **The 288 figure.** PQZ is IND-CPA, not CCA. With a decryption oracle that returns the plaintext of a crafted
  ciphertext, a query with `u` a unit polynomial and `v` near `Δ/2` reveals one comparison per coefficient. With a
  ternary secret, 8·K queries recover `s` exactly (K = n/64 = 36 at `n2304-kmax4096`, so 288). This was measured in the
  harness, through the MPC too ([pqz-threshold-decrypt-prove.md](pqz-threshold-decrypt-prove.md) §12.1, row N3b). A
  second route is crafted credits plus an opened noise term: 16 exact linear equations per credit, the same 288 (§3.3)
  [F]. [ARCH-POS-0013](../decisions/ARCH-POS-0013.md) forbids every such path; the in-quorum case stays open (§12.5).

## 3. What full FHE in L0 / L1 would add, and cost

| Item | Effect [I unless tagged] |
|---|---|
| Use | Ciphertexts under different holders' keys cannot be multiplied or compared into anything one party can decrypt. Multi-key FHE exists in research, but its decryption needs every key holder. A holder's own values need no FHE: the holder computes in the clear and proves. Full FHE pays off only with **one network key**. |
| Trust | A network key means a threshold quorum that decrypts on request. That is the in-quorum oracle of §12.5, generalised to every account, and a quorum that colludes reads every balance, past and future, with no oracle at all. |
| Correctness | Multiplication and bootstrapping make noise growth probabilistic, so decryption may fail with some probability p-fail. CTR-PQZ-0003's "cannot fail" is lost; p-fail must be driven to about 2^-128 (§4), or IND-CPA-D attacks apply ([2024/127](https://eprint.iacr.org/2024/127), [2024/116](https://eprint.iacr.org/2024/116)) [F]. |
| L1 consensus | Every validator would run bootstrapping. TFHE uses floating-point FFTs whose "accuracy is hardware dependent … ciphertexts results are not comparable" across hardware (Zama, [NIST MPTS 2026 slides](https://csrc.nist.gov/csrc/media/presentations/2026/mpts2026-2b3/images-media/mpts2026-2b3-slides-zama-fhe-smart.pdf), slide 50) [V]. A precompile whose output differs by machine splits the chain. |
| Gas | The calibration's 0.373 M gas per ms of native work gives about 45 ms per 2^24 transaction ([2026-12-22-labrador-spike.md](2026-12-22-labrador-spike.md) tags). A 64-bit TFHE integer is about 32 LWE ciphertexts (slide 12) [V], and one 64-bit operation chains many bootstraps: tens to hundreds of ms on CPU ([pq-fhe.md](pq-fhe.md) §6) [E]. One operation is at or above a whole transaction. |
| Software path | [ARCH-POS-0018](../decisions/ARCH-POS-0018.md) wants the same check in Solidity where the precompile is missing. Bootstrapping in the EVM has no path within any block. The kind would need the owner's explicit disablement on every chain without the precompile. |
| State | A TFHE `euint64` is tens of KB ([pq-fhe.md](pq-fhe.md) §10.2) [E], kept in state by "never lose ciphertext", plus evaluation keys of tens to hundreds of MB that every validator holds. |
| Process | A new relation set means a new `proofSystemId`, new vectors in every client, the full gate at four sets and an AI audit round. A threshold DKG and decryption network is a new component with its own spec. |

**What does fit PQZ's model: a ciphertext × a public integer.** `c · Enc(m)` is `Enc(c·m)` with the noise and the digit
sums multiplied by `c`. No relinearisation and no key are needed, so a contract could apply it to a holder's ciphertext
without the holder [I]. Limits [I]:

- only integers: a percentage or a pro-rata share needs a division with rounding, which additive encryption cannot do;
- the worst-case noise and digit budget shrinks by `c`, so `K_MAX` headroom must be re-derived before such a state can be
  accepted (CTR-PQZ-0003);
- the holder already applies fees and amounts inside its own proof (the fee is a public scalar in the transfer relation,
  [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md)), so a contract-side scalar is needed only for an operation
  that runs without the holder.

Anything computed across several holders needs a network-key kind, specified apart from PQZ.

## 4. Zama (fhEVM, the Zama Protocol)

- **Key model.** The KMS "securely generates a global public/private key pair used across all host chains"; "13 MPC
  nodes, operated by different reputable organizations"; a quorum "e.g., 9 out of 13", robust with at most 1/3 malicious;
  each node in an AWS Nitro Enclave; rotation by key switching between keys, a "Suspended" key still decrypts
  ([KMS overview](https://docs.zama.org/protocol/protocol/overview/kms)) [V]. Key generation ran on "13 AWS large
  instances, each run by a separate company", for "over two days" (slide 50) [V].
- **Compute.** Off-chain coprocessors evaluate TFHE; contracts hold handles; the Gateway checks the ACL before a
  decryption ([2026-11-24-zama-lessons.md](2026-11-24-zama-lessons.md) §1) [V].
- **Inputs.** A zero-knowledge proof of knowledge for each encrypted input, now "ZHEnith": KZG commitments on BLS12-446,
  proofs about 1 KB, prove 536 ms, verify 45 ms (slides slides 31–32) [V]. **Pairing-based, so not post-quantum** [I].
- **Failure probability.** TFHE-rs defaults: p-fail ≤ 2^-128 on CPU, GPU and HPU, "resilient against attacks in the
  IND-CPA-D model". The CPU sets use the drift-mitigation modulus switch; 2^-64 would serve if only IND-CPA were wanted
  ([TFHE-rs security page](https://docs.zama.org/tfhe-rs/get-started/security-and-cryptography);
  [Bernard–Joye–Smart–Walter, ePrint 2024/1718](https://eprint.iacr.org/2024/1718)) [V, F]. The KMS README: "a failure
  probability of 2^-128 and symmetric equivalent security of 128 bits" [V, copy below].
- **Threshold decryption.** Noise flooding: for TFHE, a "Switch-n-Squash" bootstrap first moves the ciphertext from
  `q = 2^64` to `q′ = 2^128`, which makes room for flooding noise. The slides: "Now compliant with Noise Flooding for
  threshold decryption!" (slide 15). A naive threshold decryption "reveals e … After a few decryptions the secret key will
  be revealed" (slide 40). A second method rounds inside MPC (slide 42) [V]. The papers: Noah's Ark
  ([ePrint 2023/815](https://eprint.iacr.org/2023/815)) and the NIST preview
  ([ePrint 2025/699](https://eprint.iacr.org/2025/699): flooding is sufficient for BGV / BFV, while "for TFHE a more
  subtle technique is needed"; t < n/3, or t < n/4 for large profiles) [F]. In the public NIST snapshot
  [zama-ai/threshold-fhe](https://github.com/zama-ai/threshold-fhe) (commit `c668fdd32a33`), `DecryptionMode` defaults to
  `NoiseFloodSmall` (`src/execution/endpoints/decryption.rs`) [F].
- **Side channels and well-formedness.** The KMS README: "Mitigation for side-channel attacks has not been implemented
  directly in the Zama KMS. The smart contract … is responsible to ensure the validity of calls. In particular that new
  ciphertexts are correctly constructed (through a proof of knowledge)." The text was read in a public fork
  ([hashcloak/kms](https://github.com/hashcloak/kms), last push 2026-03-26). `github.com/zama-ai/kms` returned 404 on
  2026-12-22, although the threshold-fhe README still links to it [F].
- **Licence.** BSD-3-Clause-Clear; "for any commercial use … companies must purchase Zama's commercial patent licence";
  "all of Zama's technologies are patented" (threshold-fhe README) [V].

## 5. Mind Network

- **Library.** "the first project to implement TFHE-rs v1.0.0"; its open SDKs (`mind-sdk-fhe-rust`,
  `mind-sdk-fcn-rust`, `mind-sdk-randgen-rust`, MIT) wrap TFHE-rs v1.0.0
  ([docs dump](https://docs.mindnetwork.xyz/minddocs/llms-full.txt),
  [GitHub](https://github.com/mind-network/mind-sdk-fhe-rust)) [F].
- **FHE consensus (POSIV).** Hub validators ("SIVs") "encrypt their votes using a specified FHE Public Key".
  `POSIV_Input` collects them; permissionless FHE Consensus Nodes (FCN) run the hub's `fheActivationFunction`;
  `POSIV_Output` "conducts majority votes by checking if 2/3 FCNs respond to the same encrypted value". Decryption:
  "Some Hubs … conduct `fheDecrypt` by themselves or a trusted party"; otherwise FHE Decryption Nodes (FDN), where "each
  FDN decrypts a portion and aggregates to the final true result". The research paper is "under peer review"
  ([FHE consensus](https://docs.mindnetwork.xyz/minddocs/research/fhe-research/fhe-consensus)) [V].
- **Keys in the open code.** An FCN downloads the compute (server) key from a `keyURL` with a `keyHash`, both read from
  an on-chain `FheKeyRegistry` by `keyId` (`mind-sdk-fcn-rust` `src/fcn_key.rs`, commit `1eaab831db53`;
  `fetchFheKeySet(keyId)` in the TS SDK) [F]. Key sets are numbered, so versions are possible [I]. No code for key
  generation, secret sharing or FDN decryption is published [F, repository list of 2026-12-22].
- **Payments.** x402z, "developed … in deep collaboration with Zama", uses "a ZAMA-encrypted payment instruction" and
  ERC-7984 ([docs dump](https://docs.mindnetwork.xyz/minddocs/llms-full.txt), section x402z). Mind's `confidential-token`
  repository is Zama's FHEVM Hardhat template ([GitHub](https://github.com/mind-network/confidential-token)) [F]. So
  for confidential tokens Mind relies on Zama's KMS and inherits §4 [I].
- **Not found.** The threshold, the sharing scheme, the DKG, rotation or resharing, flooding, input proofs for votes, and
  p-fail as used. A search snippet of a retired MindLayer page said that a key was "split into pieces … distributed among
  reward nodes for later threshold decryption"; the page now returns "Page Not Found", so this is unverified. The arXiv
  paper "Monadring" (2408.16094), which a search returns beside Mind, is by Verisense Network, not Mind.

## 6. The oracle and IND-CPA-D question, answered for each

**The general fact.** Every homomorphic scheme is malleable, so none is IND-CCA2. Practical somewhat- and fully
homomorphic schemes also fall to key recovery under a decryption oracle on chosen ciphertexts, an IND-CCA1 setting
(Chenal–Tang, [ePrint 2014/535](https://eprint.iacr.org/2014/535); for lattice KEMs, the key-mismatch line,
[ePrint 2021/123](https://eprint.iacr.org/2021/123)) [F]. The number of queries grows with `n` and the secret's range and
shrinks with what one query reveals; PQZ's 8·K is one instance [I]. Malleability alone does not rule out IND-CCA1 [I].
So 288 is not a defect of PQZ's MLWE: BFV, BGV and TFHE keys fall the same way under such an oracle [I]. The weaker
**IND-CPA-D** adversary submits no crafted ciphertexts, only honest encryptions and circuits of its choice, and still
recovers keys when p-fail is noticeable:

- [2024/127](https://eprint.iacr.org/2024/127) gives non-adaptive attacks on all major exact schemes, implemented for
  BFV in OpenFHE and simulated for TFHE-rs's default set of that time; threshold variants are also covered;
- [2024/116](https://eprint.iacr.org/2024/116) gives a key recovery in "less than an hour on an average laptop", with "a
  few thousand ciphertexts" and "up to around a million evaluations/decryptions"; threshold BFV / BGV / CKKS are
  "CPAD-insecure without smudging noise" [F].

| System | Crafted-ciphertext oracle (the 288 class) | IND-CPA-D (failure-driven) | Residual exposure |
|---|---|---|---|
| **PQZ** | Closed by rule: nothing decrypts a ciphertext someone else chose ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)), and every state ciphertext carries a PQ proof [F] | Closed: decryption of an accepted state cannot fail ([CTR-PQZ-0003](../decisions/CTR-PQZ-0003.md)) [F] | In-quorum oracle if an MPC quorum is ever built (§12.5, open); own-key `OFFCHAIN` tokens without the opening, owner-accepted ([CTR-PQZ-0037](../contracts/pq-zero-knowledge.md#CTR-PQZ-0037)) [F] |
| **Zama** | The KMS decrypts on request by design, but only ACL-allowed handles that coprocessors derived from inputs carrying a proof of knowledge, so a client cannot inject a chosen ciphertext [V]. The proof is pairing-based: a quantum adversary who forges it could inject crafted ciphertexts and use user decryption as a plaintext oracle on the one network key [I]. The KMS itself relies on the contract for this check (README) [V] | Addressed: p-fail ≤ 2^-128 with drift mitigation; flooding after Switch-n-Squash in threshold decryption [V] | Collusion of a quorum (more than t of 13) gives the whole key without any oracle [I]; enclave trust; ECDSA-authorised user decryption ([2026-11-24-zama-lessons.md](2026-11-24-zama-lessons.md) §1, ETHBEAT) |
| **Mind** (POSIV) | Not documented. No input proof for votes is described; if an FCN bootstraps a crafted vote and the output is decrypted, the decrypted result depends on the crafted ciphertext's phase, a possible plaintext oracle [I, open] | Unknown: TFHE-rs v1 defaults give 2^-128 if Mind uses them [I]; flooding in FDN decryption not stated | One key per key set held by a hub, a trusted party or FDNs; quorum collusion gives the key; payments inherit Zama's KMS [I] |

**Harvest now, decrypt later.** TFHE ciphertexts are lattice-based, so a quantum computer does not decrypt them directly
[I]. The exposure of a single network key is different: whoever ever obtains it (a colluding quorum, a broken enclave,
or a forged input proof feeding an oracle) reads every stored ciphertext of every account, back to the start. With PQZ,
one leaked key exposes one holder [I].

## 7. Comparison

| | PQZ (SCaaS) | Zama fhEVM | Mind Network |
|---|---|---|---|
| Homomorphism | additive MLWE, BFV-style | full (TFHE, programmable bootstrapping) | full (TFHE-rs v1) |
| Key | one per holder, on the holder's device | one global network key, 13-node threshold KMS | one per key set (`keyId`); split not published |
| Who computes | the holder (proof); the chain verifies | off-chain coprocessors | permissionless FCNs, 2/3 match |
| Who decrypts | the holder, or a viewer the holder names | the KMS quorum, for ACL-allowed handles | the hub, a trusted party, or FDNs |
| Ciphertexts | in contract state | coprocessor storage, handles on chain | not documented for POSIV |
| Input validity | lattice / hash proofs (PQ) | ZHEnith ZKPoK, pairing-based (not PQ) | not documented |
| p-fail | 0 by worst-case bounds | ≤ 2^-128 | TFHE-rs default if used |
| Threshold flooding | not used (no quorum built) | yes (Switch-n-Squash) | not documented |
| 288-class oracle | forbidden (ARCH-POS-0013) | blocked by proofs + ACL, classically | open |
| Collusion | none possible | more than t of 13 operators | unknown threshold |

## 8. Options and recommendation

| Option | What | Cost | Verdict |
|---|---|---|---|
| A | Keep L0 / L1 additive-only | none | **Recommended** |
| B | Add ciphertext × public integer, if a contract-side operation without the holder appears (e.g. a redenomination) | a relation or contract change, a re-derived noise and digit budget, a new `proofSystemId` if a relation changes | only with a concrete use case and a spec |
| C | Full FHE in L0 / L1 | §3: a network key, p-fail, non-deterministic FFT in consensus, gas far above 2^24, no software path, a full gate and audit | **Not recommended** |
| D | A separate network-key kind (own contract, own key network, never called PQZ), or the optional fhEVM kind of [2026-11-24-zama-lessons.md](2026-11-24-zama-lessons.md) §7 | months; needs an owner ruling on how ARCH-POS-0013 applies to a quorum that decrypts on request; per-chain disablement under ARCH-POS-0018; Zama's patent licence if TFHE-rs is used | a research item, only when a use case needs shared hidden state (dark-pool matching is the strongest) |

**Recommendation:** A. Record B as available inside PQZ's model and D as the only route to full FHE, kept beside PQZ and
not inside L0 / L1.

## 9. Open items

- **Zama KMS as deployed.** p-fail 2^-128 and noise flooding are confirmed in the README text (read in a fork), the
  TFHE-rs docs, the NIST snapshot's default `NoiseFloodSmall` and the slides. Which decryption method the mainnet KMS runs
  could not be checked in source: `zama-ai/kms` returned 404 on 2026-12-22. Slide 43 says the protocols are deployed in
  fhEVM without naming the method.
- **Zama ZHEnith after a quantum break.** Whether the coprocessors or the KMS check anything beyond the pairing proof,
  for example re-encryption, that would stop a forged input. Not found.
- **Mind's key split, threshold, DKG, rotation and flooding.** Not published in the docs or the open repositories as of
  2026-12-22. The POSIV paper is "under peer review" and not public.
- **Mind's vote inputs.** Whether votes carry a proof of well-formedness, and whether FDN outputs can depend on a crafted
  vote. Not documented.
- **Determinism.** How Mind's 2/3 match on "the same encrypted value" holds given TFHE's hardware-dependent FFT (slides
  slide 50). Not documented.
- The full texts of 2024/127 and 2024/116 were not read; their abstracts are quoted.

## 10. Sources

- Repository: [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md), [CTR-PQZ-0002](../decisions/CTR-PQZ-0002.md),
  [CTR-PQZ-0003](../decisions/CTR-PQZ-0003.md), [ARCH-POS-0013](../decisions/ARCH-POS-0013.md),
  [ARCH-POS-0018](../decisions/ARCH-POS-0018.md), [pqz-threshold-decrypt-prove.md](pqz-threshold-decrypt-prove.md),
  [pq-fhe.md](pq-fhe.md), [2026-11-24-zama-lessons.md](2026-11-24-zama-lessons.md).
- Papers: Li–Micciancio [ePrint 2020/1533](https://eprint.iacr.org/2020/1533); Cheon–Choe–Passelègue–Stehlé–Suvanto
  [ePrint 2024/127](https://eprint.iacr.org/2024/127); Checri–Sirdey–Boudguiga–Bultel
  [ePrint 2024/116](https://eprint.iacr.org/2024/116); Chenal–Tang [ePrint 2014/535](https://eprint.iacr.org/2014/535);
  Qin et al. [ePrint 2021/123](https://eprint.iacr.org/2021/123); Dahl et al., Noah's Ark
  [ePrint 2023/815](https://eprint.iacr.org/2023/815); Bootland et al., Threshold (Fully) Homomorphic Encryption
  [ePrint 2025/699](https://eprint.iacr.org/2025/699); Bernard–Joye–Smart–Walter
  [ePrint 2024/1718](https://eprint.iacr.org/2024/1718).
- Zama: [KMS overview](https://docs.zama.org/protocol/protocol/overview/kms);
  [TFHE-rs security and cryptography](https://docs.zama.org/tfhe-rs/get-started/security-and-cryptography);
  [NIST MPTS 2026 slides](https://csrc.nist.gov/csrc/media/presentations/2026/mpts2026-2b3/images-media/mpts2026-2b3-slides-zama-fhe-smart.pdf)
  (N. Smart, 2026-01-27); [threshold-fhe](https://github.com/zama-ai/threshold-fhe); KMS README as copied in
  [hashcloak/kms](https://github.com/hashcloak/kms).
- Mind Network: [docs dump](https://docs.mindnetwork.xyz/minddocs/llms-full.txt);
  [FHE consensus](https://docs.mindnetwork.xyz/minddocs/research/fhe-research/fhe-consensus);
  [mind-sdk-fhe-rust](https://github.com/mind-network/mind-sdk-fhe-rust),
  [mind-sdk-fcn-rust](https://github.com/mind-network/mind-sdk-fcn-rust),
  [mind-sdk-chain-rust](https://github.com/mind-network/mind-sdk-chain-rust),
  [confidential-token](https://github.com/mind-network/confidential-token).
