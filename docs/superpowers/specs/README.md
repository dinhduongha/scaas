# Specs

Dated design specs. A spec is the design record of one round; the rules it settles live in `docs/decisions.md` and the
component docs, which win over a spec (AGENTS.md "Which source wins").

## Anonymity pools: the eight layers

Each pool has one umbrella spec (layers, build order, the diagram) and one file per layer. Every layer file opens with
its interface to the layer below and what it offers the layer above. **Zether ≠ PQZ:** two pools, two sets of files.

| Layer | PQZ pool | Zether pool |
|---|---|---|
| Umbrella: layers, build order | [pqz-anonymity](2026-11-30-pqz-anonymity.md) | [zether-anonymity](2026-11-30-zether-anonymity.md) |
| L0 core mathematics | [-core](2026-11-30-pqz-anonymity-core.md) | [-core](2026-11-30-zether-anonymity-core.md) |
| L1 verification | [-verify](2026-11-30-pqz-anonymity-verify.md) (the precompile, `pqz-core/nethermind`); `OFFCHAIN`: [pqz-verifier-service](2026-11-30-pqz-verifier-service.md) | no file: EIP-2537 and `0x0f` on the chain; the Solidity verifiers and key libraries are L2's |
| L2 contract | [-contract](2026-11-30-pqz-anonymity-contract.md) (PQP) | [-contract](2026-11-30-zether-anonymity-contract.md) (ZAP) |
| L3 `ua-rs` and the other signers | [-ua-rs](2026-11-30-pqz-anonymity-ua-rs.md) | [-ua-rs](2026-11-30-zether-anonymity-ua-rs.md) |
| L4 SDK | [-sdk](2026-11-30-pqz-anonymity-sdk.md) | [-sdk](2026-11-30-zether-anonymity-sdk.md) |
| L5 app cores | [-app](2026-11-30-pqz-anonymity-app.md) | [-app](2026-11-30-zether-anonymity-app.md) |
| L6 CLI and bindings | [-cli-bindings](2026-11-30-pqz-anonymity-cli-bindings.md) | [-cli-bindings](2026-11-30-zether-anonymity-cli-bindings.md) |
| L7 clients | [-clients](2026-11-30-pqz-anonymity-clients.md) | [-clients](2026-11-30-zether-anonymity-clients.md) |
| The node | a side service, its own round ([ARCH-POS-35](../../decisions.md#ARCH-POS-35)) | the same |

**Build order** (each umbrella spec states it): a layer is built once the layer below is merged and reviewed clean.
PQZ: L0, L1 (its exit gate the price calibration, PQP-53), L2, then upward. Zether: L0, then L2 with its
verifying-key libraries, then upward.

**Plans:** the spikes, [pqz-anonymity-spike](../plans/2026-11-30-pqz-anonymity-spike.md) and
[zether-anonymity-spike](../plans/2026-11-30-zether-anonymity-spike.md); the PQZ L0 + L1 plan and the Zether L0 plan are on
the build branches `pqz-anonymity-build` and `zether-anonymity-build` until they merge.

**Public wraps** ([public-wraps](2026-12-04-public-wraps.md), PWR-1 to PWR-19) edit both `-contract` files and wait for
the pool release (PWR-11).

## Every other spec, by subject

One row per spec, oldest first; the plan column links the implementation plan(s) built from it. Status (BUILT,
SPECIFIED) lives in the component docs and `docs/decisions.md`, not here.

### UA kinds and the registry

| Spec | Subject | Plan |
|---|---|---|
| [ua6-encryption-key-attributes](2026-10-20-ua6-encryption-key-attributes.md) | UA-6: encryption keys as attributes, `authRef` removed | [ua6-encryption-key-attributes](../plans/2026-10-20-ua6-encryption-key-attributes.md) |
| [ua8-portable-registrations](2026-10-25-ua8-portable-registrations.md) | UA-8: portable UA registrations — a UA registered on one chain can be registered on any other chain by anyone | [ua8-portable-registrations](../plans/2026-10-30-ua8-portable-registrations.md), [ua8-soroban](../plans/2026-10-31-ua8-soroban.md) |
| [msig-nested](2026-11-02-msig-nested.md) | Nested `msig`: an `msig` member of an `msig`, verified two levels only | — |
| [fndsa1024](2026-11-04-fndsa1024.md) | `fndsa1024` (0x0135): Falcon-1024, round-3 specification v1.2, as a UA kind | [fndsa1024](../plans/2026-11-04-fndsa1024.md) |
| [mldsa87](2026-11-04-mldsa87.md) | `mldsa87` (0x0134): ML-DSA-87, FIPS 204 NIST level V, as a UA kind | [mldsa87](../plans/2026-11-04-mldsa87.md) |
| [mldsa-precompile-cache](2026-11-15-mldsa-precompile-cache.md) | ML-DSA on the EVM, precompile or expanded-key cache | — |
| [bls12381-multi](2026-11-19-bls12381-multi.md) | `bls12381-multi` (0x0121): BLS12-381 same-message weighted multi-signature as a UA kind | [bls12381-multi](../plans/2026-11-19-bls12381-multi.md) |
| [registry-verify-only-kinds](2026-11-19-registry-verify-only-kinds.md) | A registry generation 2 that verifies generation-1 kinds ("verify-only kinds") | [registry-verify-only-kinds](../plans/2026-11-19-registry-verify-only-kinds.md) |
| [chain-uid-derived](2026-12-02-chain-uid-derived.md) | `chain_uid` derived from the genesis hash and the chain id | [chain-uid-derived](../plans/2026-12-02-chain-uid-derived.md) |

### Tokens, meta-transactions and the factory

| Spec | Subject | Plan |
|---|---|---|
| [metatx-split-design](2026-10-27-metatx-split-design.md) | Metatx split (variant A), with `mtxPayMeta` / `uaPayMeta` and `MtxRelayFee` | [metatx-split](../plans/2026-10-27-metatx-split.md) |
| [ua-mtx-merge](2026-11-04-ua-mtx-merge.md) | `ua*` / `mtx*` merge: one signed entry per operation, and the base token size for public chains | [ua-mtx-merge](../plans/2026-11-04-ua-mtx-merge.md) |
| [pay-meta-tax](2026-11-05-pay-meta-tax.md) | Payment metadata, free pay lanes and tax on the regulated kinds (group 3e) | — |
| [regulated-kinds](2026-11-05-regulated-kinds.md) | Regulated token kinds 8–13: one regulated implementation per kind | — |
| [chain-neutral-releases](2026-11-07-chain-neutral-releases.md) | Chain-neutral releases: the same factory, release and instance addresses on every chain | — |
| [factory-contract-index](2026-11-07-factory-contract-index.md) | `OpenFactory`: an on-chain index of every contract it creates | — |
| [service-pull](2026-11-09-service-pull.md) | Service pull: the signed, contract-bound pull that replaces `approve` | — |
| [t66b-library-organisation](2026-11-09-t66b-library-organisation.md) | T66b: the library organisation and the 60 M fit (registry pair, body modules) | — |
| [admin-not-owner](2026-11-10-admin-not-owner.md) | Admin, not owner: the factory's record, UA admins, one name on every contract (round 3r) | — |
| [token-lists](2026-11-10-token-lists.md) | KYC, allow list, deny list: the registry check becomes bit 28, bits 8 and 9 become lists in the token (round 3s) | — |
| [wrap-limits](2026-11-10-wrap-limits.md) | Wrap and unwrap limits on the wrapped kinds | — |
| [rescue-vault](2026-11-12-rescue-vault.md) | RescueVault: the dev rescue destination becomes a two-role contract wallet | — |
| [set-auditor](2026-11-17-set-auditor.md) | `setAuditor`: replacing the auditor of a confidential token on bit 32 `AUDITOR` | [set-auditor](../plans/2026-11-17-set-auditor.md) |
| [burner-wrap-caps](2026-11-13-burner-wrap-caps.md) | Role `BURNER` (3zb) and wrapped supply caps (3zc) | — |
| [public-wraps](2026-12-04-public-wraps.md) | Public wraps and the pool on by default | — |

### DEX

| Spec | Subject | Plan |
|---|---|---|
| [dex-round-design](2026-10-30-dex-round-design.md) | DEX round (EVM): no minimum-fill floor, four matching modes, `mtxHybrid`, `mtxExchangeBatch` | [dex-round](../plans/2026-10-30-dex-round.md) |
| [dex-liquidity](2026-11-10-dex-liquidity.md) | DEX liquidity: signed `LiquidityOrder`s against AMM pools through `SCaaSDex` | — |

### Governance

| Spec | Subject | Plan |
|---|---|---|
| [governance](2026-11-02-governance.md) | Governance: `GovernanceBase`, the grant record, the router, the enum, hybrid underlying, the receiver check | [governance](../plans/2026-11-03-governance.md) |
| [governance-ua-identity](2026-11-04-governance-ua-identity.md) | Governance: identity by UA — Change to the governance spec (draft for the owner) | — |

### PQZ tokens (Zether ≠ PQZ)

| Spec | Subject | Plan |
|---|---|---|
| [pqz-state-redesign](2026-10-20-pqz-state-redesign.md) | PQZ state and credit-cap redesign (plan Task 5h) | [pqz-state-redesign](../plans/2026-10-20-pqz-state-redesign.md) |
| [attested-verify](2026-11-06-attested-verify.md) | PQZ verifier mode (3f) | — |
| [pqz-key-versions](2026-11-06-pqz-key-versions.md) | Versioned PQZ keys (group 3g) | — |
| [pqz-proof-path](2026-11-06-pqz-proof-path.md) | PQZ proof path, contract side (group 3h) | — |
| [verifier-fee](2026-11-11-verifier-fee.md) | The verifier fee: an `OFFCHAIN` PQZ token pays its verifier UA from each debit's fee word (round 3t) | — |
| [pqz-three-keys](2026-11-13-pqz-three-keys.md) | The PQZ three-key model | — |
| [pqz3k-handle-store](2026-11-16-pqz3k-handle-store.md) | The three-key PQZ handle in the wallet's store (T21 O5 (b)) | — |
| [pqz-verifier-service](2026-11-30-pqz-verifier-service.md) | The PQZ verifier as a service (lean) | — |

### Chain families

| Spec | Subject | Plan |
|---|---|---|
| [near-algorand-design](2026-10-28-near-algorand-design.md) | NEAR and Algorand family bring-up | [near-algorand](../plans/2026-10-28-near-algorand.md) |
| [ua-soroban-design](2026-10-30-ua-soroban-design.md) | Soroban UA base (UA-Soroban) and the Soroban registry of UA-8 step 2 | [ua-soroban](../plans/2026-10-30-ua-soroban.md) |
| [avax-polkadot-arweave](2026-11-21-avax-polkadot-arweave.md) | Avalanche and Polkadot EVMs, an Avalanche message store, and Arweave for encrypted files | [avax-polkadot-arweave](../plans/2026-11-21-avax-polkadot-arweave.md) |
| [ua-icp-design](2026-12-03-ua-icp-design.md) | Internet Computer (ICP): the UA base and the token family (`ua-icp`) | — |

### Signers, SDK and clients

| Spec | Subject | Plan |
|---|---|---|
| [ua-rs-sign](2026-11-05-ua-rs-sign.md) | `ua-rs-sign`: `ua-rs` as the one signer and crypto core of every client | [ua-rs-sign](../plans/2026-11-05-ua-rs-sign.md) |
| [no-decryption-oracle](2026-11-06-no-decryption-oracle.md) | No decryption oracle: bringing the client libraries in line with ARCH-POS-13 | — |
| [scaas-rpc](2026-11-17-scaas-rpc.md) | `scaas-rpc`: the shared network crate | [scaas-rpc](../plans/2026-11-17-scaas-rpc.md) |
| [scaas-sdk](2026-11-17-scaas-sdk.md) | `scaas-sdk`: the one API apps call | [scaas-sdk](../plans/2026-11-17-scaas-sdk.md) |
| [scaas-tui](2026-11-17-scaas-tui.md) | `scaas-tui`: the terminal front-end over `scaas-sdk` | [scaas-tui](../plans/2026-11-17-scaas-tui.md) |
| [ua-rs-native](2026-11-17-ua-rs-native.md) | `ua-rs-native`: Bitcoin, NEAR and Polkadot keys and raw native signing in `ua-rs` | [ua-rs-native](../plans/2026-11-17-ua-rs-native.md) |
| [scaas-cli](2026-11-27-scaas-cli.md) | The CLI `scaas`: a command line over `scaas-sdk` | — |
| [scaas-matrix](2026-11-27-scaas-matrix.md) | `scaas-matrix`: the Matrix client crate, one client per open user profile | [scaas-matrix](../plans/2026-11-27-scaas-matrix.md) |
| [user-profiles](2026-11-27-user-profiles.md) | User profiles: many protected local profiles in the SDK layer | [user-profiles](../plans/2026-11-27-user-profiles.md) |
| [qr-payloads](2026-11-28-qr-payloads.md) | QR payloads in SCaaS clients | — |

### PqChat and PqVault

| Spec | Subject | Plan |
|---|---|---|
| [ua7-pq-e2e-sessions](2026-10-25-ua7-pq-e2e-sessions.md) | UA-7: PqChat — post-quantum chat sessions (version 2) | [ua7-pqchat](../plans/2026-11-04-ua7-pqchat.md) |
| [pqchat-public-topics](2026-11-07-pqchat-public-topics.md) | PqChat public topics: communities, posts, threaded replies and votes in contract state | — |
| [pqchat-core](2026-11-17-pqchat-core.md) | `pqchat-core`: the PqChat client core above `scaas-sdk` | [pqchat-core](../plans/2026-11-17-pqchat-core.md) |
| [pqvault](2026-11-17-pqvault.md) | PqVault: post-quantum notes and passwords in contract state | [pqvault](../plans/2026-11-17-pqvault.md) |
| [pqchat-treekem](2026-11-23-pqchat-treekem.md) | PqChat TreeKEM mode (`groupMode = 1`), minimal scope | [pqchat-treekem](../plans/2026-11-23-pqchat-treekem.md), [pqchat-signatures](../plans/2026-11-23-pqchat-signatures.md) |
| [treekem-pathless-add](2026-11-25-treekem-pathless-add.md) | PqChat TreeKEM mode 1: path-less Add commits (delta spec) | — |
