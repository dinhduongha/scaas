> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Governance bit table

Updated 2026-12-02; this table supersedes the table of 2026-11-02.

One table on every SCaaS contract (CTR-GOV-10): a bit in 0–127 is allocated once, never reused, never renumbered, and a contract
without the power leaves the bit off. The code is `smartcontracts/evm/src/governance/GovernanceBits.sol`; wallets read
`smartcontracts/vectors/governance/governance_bits.json` (name, type, kinds, holder and disclosure sentences per bit). The rules
are in [decisions.md](../../decisions.md) (CTR-GOV-*) and the component docs.

**Status words.** *built*: in `GovernanceBits`, in the masks of the contracts named, with a body and forge tests, on EVM only,
UNAUDITED; no other family carries a bit yet (CTR-GOV-07, and each family's own round). *specified*: a meaning in a spec, no
contract takes the bit. *reserved*: a name only, no spec. **Kinds** are the factory's `TokenKind` ids: 0 `NORMAL`, 1 `WRAPPED`,
2 `NORMAL_ZETHER`, 3 `WRAPPED_ZETHER`, 4 `NORMAL_PQZ`, 5 `WRAPPED_PQZ`, 8–13 their regulated forms in the same order (6 and 7
retired). Normal kinds are 0, 2, 4, 8, 10, 12; wrapped kinds 1, 3, 5, 9, 11, 13; confidential kinds 2–5, 10–13.

| Bit | Mask | Name | Meaning | Type | Taken by | Status | Rules |
|---|---|---|---|---|---|---|---|
| 0 | `0x1` | `PAYABLE` | anyone may pay through the pay entries | capability, always locked | every token kind | built | CTR-TOK-22 |
| 1 | `0x2` | `MINTABLE` | a holder creates units, within its grant (scalar: the amount) | power | Normal kinds; wrapped kinds as a hybrid only (set at creation iff `maxSupply != 0`) | built | CTR-TOK-22, CTR-GOV-12 |
| 2 | `0x4` | `BURNABLE` | any holder of units destroys its own; exclusive with 30 at creation | capability, always locked | Normal kinds | built | CTR-TOK-22, CTR-GOV-29 |
| 3 | `0x8` | `RATE_ADJUSTABLE` | a holder changes a conversion rate under the rate timelock | power, contract-only | wrapped kinds | built | CTR-TOK-06, CTR-TOK-13 |
| 4 | `0x10` | `WRAP_DISABLEABLE` | a holder closes an inflow (`disableWrap`), one-way | power | wrapped kinds | built | CTR-TOK-22 |
| 5 | `0x20` | `FREEZE` | a holder stops one account, bounded in time; public kinds: the account in any role; confidential kinds: the account as a proof's sender | power, contract-only (an `msig` UA counts) | 8–13 | built | CTR-AS-05, CTR-AS-17, CTR-AS-20, CTR-GOV-09 |
| 6 | `0x40` | `FORCE` | a holder moves units out of a frozen account to a recorded beneficiary, against a `RECORD` order; public balances only (scalar) | power, contract-only (`msig` counts) | 8–13 | built | CTR-AS-04, CTR-GOV-17, CTR-GOV-05 |
| 7 | `0x80` | `PAUSE` | a holder stops the whole token, 7 days on / 7 days cooldown; the pause-open set stays open | power, contract-only (`msig` counts) | 8–13 | built | CTR-AS-06, CTR-AS-26 |
| 8 | `0x100` | `ALLOWLIST` | the token's own allow list: holders write it with `setAllowed`; while on, both parties must be listed | power, any holder | 8, 9 (never 10–13) | built | CTR-GOV-24, CTR-AS-31, CTR-GOV-17 |
| 9 | `0x200` | `DENYLIST` | the token's own deny list: holders write it with `setDenied`; while on, a denied account is stopped (on 10–13 also the proof's sender, the shield payers and the beneficiary, never a shielded receiver) | power, any holder | 8–13 | built | CTR-GOV-24, CTR-AS-31, CTR-GOV-17 |
| 10 | `0x400` | `RECORD` | a holder writes the compliance record (order) `FORCE` and a record-backed freeze rely on; one holder is refused both 10 and 6 | power, contract-only (`msig` counts) | 8–13 | built | CTR-GOV-09, CTR-AS-04, CTR-AS-24 |
| 11 | `0x800` | `LISTING` | a holder decides what the DEX trades: `setMarket`, `setExchangeTarget`, `setListedOnly` | power | `SCaaSDex` | built | CTR-GOV-01, CTR-DEX-03 |
| 12 | `0x1000` | `FEE_ROUTING` | a holder decides who receives the DEX's fees, never how much: `setFeeSplit` | power | `SCaaSDex` | built | CTR-GOV-01, CTR-DEX-03 |
| 13 | `0x2000` | unused | never allocated, never reused | | none | settled | CTR-GOV-14 |
| 14 | `0x4000` | unused | never allocated, never reused | | none | settled | CTR-GOV-14 |
| 15 | `0x8000` | `ARBITRATE` | a name, no meaning | | none | reserved | CTR-GOV-14 (spec G27) |
| 16 | `0x10000` | `CORRECT` | a name, no meaning | | none | reserved | CTR-GOV-14 (spec G27) |
| 17 | `0x20000` | `RESCUABLE` | anyone moves what the instance does not owe to `rescueTo` (0 stores the constant dev address) | capability, always locked | every token kind (the DEX's and the singletons' `rescue` takes no bit) | built | CTR-GOV-06, CTR-GOV-25, CTR-GOV-26 |
| 18 | `0x40000` | `PUBLISH` | a holder adds a release or an environment to a catalogue | power | none: `OpenFactory`'s catalogue entries stay `onlyAdmin` | specified | governance spec §1.2 (C5) |
| 19 | `0x80000` | `DEPRECATE` | a holder marks a release unusable for new instances, never undone | power | none (as 18) | specified | governance spec §1.2 |
| 20 | `0x100000` | `ENABLE_KIND` | a holder turns a catalogue kind on or off | power | none (as 18) | specified | governance spec §1.2 |
| 21 | `0x200000` | `MODERATE` | re-scoped by the owner to other hierarchical moderation; meaning to be stated; no body | power, contract-only (`msig` counts), scalar | 8–13 (mask, `termsHash`, the leg refusal) | number and masks built, no body | CTR-GOV-08 (Change 2026-11-05), CTR-GOV-13, CTR-GOV-05 |
| 22 | `0x400000` | `OPERATOR_TRANSFER` | a holder moves units out of an account to another, no record, public balances only (`operatorTransfer`; scalar) | power, any holder | 8–13 | built | CTR-GOV-20, CTR-GOV-13 |
| 23 | `0x800000` | `TAX` | the tax recipient and the one token-wide PERCENT rate (`setTaxRecipient`, `setTaxRate`) | power, any holder, issuer seat, not delay-relaxed | 8–13 | built | CTR-GOV-21, CTR-AS-19 |
| 24 | `0x1000000` | `PQZ_PROOF` | the proof storage mode (`setProofStore`: `NONE` or `LOG`), from the next debit; disabling freezes it | power, any holder, issuer seat, not delay-relaxed | 4, 5, 12, 13 | built | CTR-GOV-22, CTR-PQZ-35 |
| 25 | `0x2000000` | `WRAP_LIMIT` | the admin sets per-leg wrap and unwrap windows, token-wide caps, the net rule and its decay | capability | wrapped kinds, hybrids only (`WrapControlNeedsHybrid`) | built | CTR-TOK-31 |
| 26 | `0x4000000` | `WRAP_LIST` | wrapper and unwrapper lists: the admin turns them on and off, a holder writes members | power, any holder | wrapped kinds, hybrids only | built | CTR-TOK-31 |
| 27 | `0x8000000` | `REDEEMER` | a holder unwraps beyond its net entitlement; the excess is a use of its grant (scalar) | power, any holder | wrapped kinds, hybrids only | built | CTR-TOK-31 |
| 28 | `0x10000000` | `KYC` | the compliance-registry check: `requiredFlags` / `deniedFlags` in the pinned `ComplianceRegistry`, receivers only (`requiredFlags` 0 on 10–13) | capability; enableable at once, disabled after `grantDelay` | 8–13 | built | CTR-GOV-24, CTR-AS-07, CTR-AS-28 |
| 29 | `0x20000000` | `CLOSED_MARKETS` | on: listed pairs and known tokens only; off (default): any pair, any token | capability, creation only | `SCaaSDex` | built | CTR-DEX-32 |
| 30 | `0x40000000` | `BURNER` | only a holder burns, only its own balance, within its grant (scalar: the amount); exclusive with 2 | power, any holder | Normal kinds | built | CTR-GOV-29 |
| 31 | `0x80000000` | `SUPPLY_CAP_ADJUSTABLE` | the admin changes a hybrid's `maxSupply` and `maxWrapSupply` after `grantDelay`; off or disabled, both caps are fixed | capability, creation only | wrapped kinds | built | CTR-GOV-30 |
| 32 | `0x100000000` | `AUDITOR` | a holder replaces the token's auditor with the new auditor's consent, after `max(noticePeriod, grantDelay)` | power, any holder, creation only, not delegable, not delay-relaxed | confidential kinds 2–5, 10–13 | built | CTR-GOV-31, CTR-ZTH-95, CTR-PQZ-43 |
| 33–127 | | free | allocated once, by a spec, when one names a power | | | free | CTR-GOV-10 |
| 128–255 | | per application | the contract's own, labelled by `bitLabel(bit)`; no band is refused, `_validBits()` is the only check | | application contracts | built (the band; `GovExamples.t.sol`) | CTR-GOV-10 (Change 2026-11-04) |

**Types.** A capability is a behaviour of the instance with no holder (`grantRole` reverts `NoSuchRole`). A power has holders,
each under a `Grant` (CTR-GOV-02). The type is a contract's `_roleBits()`, never a second declaration.

## Per-kind masks

From `GovernanceBits.sol` and each kind's overrides (`_validBits`, `_roleBits`, `_contractOnlyBits`, `_scalarBits`,
`_scopeBits`, `_delayedRelaxBits`).

| Mask | Bits | Where |
|---|---|---|
| `NORMAL_BITS` | 0, 1, 2, 17, 30 | valid on the Normal kinds; roles `NORMAL_ROLES` 1, 30; no contract-only bit |
| `WRAPPED_BITS` | 0, 1, 3, 4, 17, 25, 26, 27, 31 | valid on the wrapped kinds; roles `WRAPPED_ROLES` 1, 3, 4, 26, 27; contract-only `WRAPPED_CONTRACT_ONLY` 3 |
| `PQZ_KIND_BITS` | 24 | added to valid and roles on 4, 5, 12, 13 |
| `AUDITOR_BITS` | 32 | added to valid and roles on 2–5, 10–13 |
| `REGULATED` | 5, 6, 7, 8, 9, 28 | no plain kind holds them (`FeatureInvalidForKind`); with 10, 21, 22, 23 they form `RegulatedBase.REG_BITS`, valid on 8, 9; 10–13 take it without 8 |
| `REGULATED_ROLES` | 5, 6, 7, 10, 21 | the regulated contract-only bits (an `msig` UA counts, CTR-AS-20); roles on 8–13 add 8 (8, 9 only), 9, 22, 23 |
| `ISSUER_BITS` | 5, 6, 7, 8, 9, 23, 24 | granted to `roles.issuer` at `init`: each set bit, and 8, 9 whenever valid and not locked off, set or not |
| `ALWAYS_LOCKED` | 0, 2, 17 | locked when set |
| `ENABLEABLE` | 8, 9, 28 | the only bits `enableFeature` switches on after creation (valid, not set, not locked, an admin, and for 28 a registry) |
| `NOT_DISABLEABLE` | 8, 9 | `FeatureNotDisableable` |
| delayed relax | 5, 6, 7, 28 | `_delayedRelaxBits()` on 8–13, none elsewhere (CTR-GOV-09, CTR-AS-21) |
| scalar | 1, 30 on every token kind (`TOKEN_SCALAR`); 27 on wrapped; 6, 21, 22 on 8–13 | `use` passes the amount; bit 30 is inert on wrapped kinds (not a role there) |
| scope | none | `_scopeBits()` is 0 on every kind and the DEX |
| `DEX_BITS` / `DEX_VALID` | 11, 12 / 11, 12, 29 | `SCaaSDex` roles / valid bits |
| creation only | 29, 30, 31, 32 | never enabled later; 29, 30, 31 disabled one-way at once unless locked |

The research proposal for a public default wrap (branch `public-wrap-research`, not in `dev`) uses bits 0 and 17 only
(`features = lockedFeatures = 0x20001`); it is not built.

## Open points

- Bit 21 `MODERATE`: in the masks of 8–13 with no body; its meaning is the owner's to state (CTR-GOV-08 Change of 2026-11-05).
- Bits 18–20: meanings in the governance spec, no contract takes them; `OpenFactory`'s catalogue powers (`publishEnv`,
  deployments, `deprecateToken`, kind enable) stay with its admin. Whether the factory moves to bits is open.
- Bits 15 and 16: names with no meaning.
- Every non-EVM family: no family contract carries any bit yet (CTR-GOV-07; CTR-GOV-10's Change of 2026-11-13).

Settled since 2026-11-02: `MINTABLE` on a wrapped kind (hybrids, CTR-GOV-12, built); flags 5–9 on the confidential kinds
(their regulated forms 10–13 built, bit 8 outside their mask, `FORCE` and bit 22 on public balances only: CTR-GOV-17, CTR-GOV-13);
`publishEnv` with no bit (bit 18's meaning covers an environment, governance spec C5; the factory keeps it admin-only).

## History

The table of 2026-11-02 (CTR-GOV-10 to CTR-GOV-18) had bits 0–4 built, 5–9 refused by code, 10–21 proposed or reserved and
22–127 free. Since then: the bands moved to 0–127 SCaaS and 128–255 per application (CTR-GOV-10, 2026-11-04); bit 22
`OPERATOR_TRANSFER` took the transfer power and bit 21 was re-scoped (CTR-GOV-20, CTR-GOV-08, 2026-11-05); bit 23 `TAX`
(CTR-GOV-21, 2026-11-06); bit 24 `PQZ_PROOF` (CTR-GOV-22, 2026-11-07); the regulated kinds 8–13 built with bits 5–10, 21, 22
(CTR-GOV-03, CTR-GOV-09, CTR-GOV-16, CTR-GOV-17, CTR-GOV-18 Changes of 2026-11-10); `owner` renamed `admin` (CTR-GOV-23,
2026-11-10); bits 25–27 wrap limits (CTR-TOK-31, 2026-11-10); bit 28 `KYC` took the registry check and bits 8, 9 became
the token's lists, enableable after creation (CTR-GOV-24, 2026-11-10); bit 29 `CLOSED_MARKETS` (CTR-DEX-32, 2026-11-12);
`rescueTo` 0 means the constant dev address (CTR-GOV-25, 2026-11-12); bit 30 `BURNER` and bit 31 `SUPPLY_CAP_ADJUSTABLE`
(CTR-GOV-29, CTR-GOV-30, 2026-11-13); bit 32 `AUDITOR` (CTR-GOV-31, 2026-11-17).
