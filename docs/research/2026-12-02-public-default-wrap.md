> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# A public default wrap: one ownerless confidential wrap per underlying, kind and decimals (research, 2026-12-02)

Written 2026-12-02 on the owner's idea of the same day. **This is research, not a spec and not a rule; nothing here is
decided** except the owner's corrections of 2026-12-02, marked "owner". A Vietnamese copy sits beside it
([2026-12-02-public-default-wrap.vi.md](2026-12-02-public-default-wrap.vi.md)); this English file is the reference.

**Status (2026-12-04): specified.** The owner's answers below and the rulings of 2026-12-04 are written up as
[superpowers/specs/2026-12-04-public-wraps.md](../superpowers/specs/2026-12-04-public-wraps.md) (decisions
[CTR-TOK-0032](../decisions.md#CTR-TOK-0032) and [ARCH-POS-0038](../decisions.md#ARCH-POS-0038)). Where this note and the spec
differ, the spec stands: the entry is `createPublicWraps(underlying, kind)` in `OpenFactory` (one call, the three
decimals), the read `publicWraps(underlying)`, the config is built by the token release, the pool field has three
states and is on by default, and the factory has 574 B left, not 312 B (§6 was measured before the lever of 2026-12-02).

**The idea.** Anyone may create, for an outside ERC-20 `U`, a **public default wrap**: a confidential wrapped token of
kind 5 `WRAPPED_PQZ` or kind 3 `WRAPPED_ZETHER`, with the anonymity pool, with no administration at all (admin 0, no
role, nothing changeable), in three variants by decimals `d ∈ {0, 2, 6}`; so six per underlying. Every caller goes
through one shared public creator, so each of the six has one address (CREATE3) and, once created, nobody can create it
again. SCaaS creates none; the community does.

**In short.** Today's factory and token code can already express such a token, with one gap (the wrap remainder, §3.4).
The lean placement is not a new `OpenFactory` entry but a small ownerless creator contract that calls the existing
`createToken` (§5): the factory has 312 B left under its size line (§6), and an entry inside the immutable factory would
freeze one `TokenConfig` encoding, while the pool changes that encoding. Timing is decided: after the pool is built
(§6, owner).

## 1. Today's code

### 1.1 The factory

| What | Where | What it does |
|---|---|---|
| `TokenKind` | `IOpenFactory.sol:23-38` | 0 `NORMAL`, 1 `WRAPPED`, 2 `NORMAL_ZETHER`, 3 `WRAPPED_ZETHER`, 4 `NORMAL_PQZ`, 5 `WRAPPED_PQZ`, 6 `RETIRED_6` (the dropped `NORMAL_ZETHER_PQZ`, never reused), 7 `RETIRED_7` (the dropped `WRAPPED_ZETHER_PQZ`, never reused), 8 `NORMAL_REGULATED`, 9 `WRAPPED_REGULATED`, 10 `NORMAL_ZETHER_REGULATED`, 11 `WRAPPED_ZETHER_REGULATED`, 12 `NORMAL_PQZ_REGULATED`, 13 `WRAPPED_PQZ_REGULATED`. The public wrap uses **3 and 5 only**. |
| Class ids | `OpenFactory.sol:48-49` | `CLASS_TOKEN = 1` (the public wrap's class), `CLASS_DEX = 2`. |
| `createToken(kind, version, initArgs, salt)` | `OpenFactory.sol:559-570` | anyone; the release must exist, not be deprecated, be usable (`usableFrom`); then `_create`. |
| `_create` | `OpenFactory.sol:1223-1245` | kind enabled (`KindDisabled`); `creatorId = _creatorId()`; `_instance`; `_index` before any token code runs; `initialize(creatorId, version, initArgs)`; the `chainUid()` post-check; `underlyings()` pushed to `_wrappers[creatorId][u]` and `_byUnderlying[u]`; `TokenCreated`. |
| `_creatorId()` | `OpenFactory.sol:1087-1092` | `pad(msg.sender)`; through the chain's `govRouter`, the router's `subject()`. A contract that calls `createToken` is the creator itself. |
| `_s` / `_instance` | `OpenFactory.sol:1094-1117` | CREATE3 salt `keccak256(abi.encode(creatorId, class, kind, salt))`; `SaltAlreadyUsed(predicted)` when the proxy exists or the address has a record or code. **The address depends on the creator, the class, the kind and the salt only**, never on the version, implementation or env. |
| `predictAddress(creatorId, class, kind, salt)` | `OpenFactory.sol:588-594` | the same address, as a view. |
| `_wrappers`, `getWrapper*`, `deployedFor` | `OpenFactory.sol:89-90`, `619-638` | per creator and underlying, in creation order; `getWrapper` returns the first. |
| `creatorOf(token)` | `OpenFactory.sol:608-612` | the creator as an address when its id is native, else 0. |
| `_chainEnv` | `OpenFactory.sol:994-998` | the `ChainEnv` appended to the clone's code: `chainUid`, `registry`, `govRouter`, `smartKeyAccountImpl`, `hedera`, `deps`, `params`, from the release's published `Env` (`IFactoryToken.sol:32-54`). For kind 5 `deps[0]` is the release's `PqzKeyVerifier`; for kind 3 the four Zether dependencies (transfer, burn, inner-product verifier, disclosure). The creator chooses none of it, only the version. |

The token keeps `creator()` as an address when the id is native, 0 otherwise (`MetaTokenBase.sol:86-95`, line 92).

### 1.2 `TokenConfig` and the confidential config

`initArgs = abi.encode(TokenConfig)` (`IFactoryToken.sol:132-151`): `name`, `symbol`, `decimals`, `features`,
`lockedFeatures`, `admin`, `roles`, `initialSupply`, `initialHolder`, `legs`, `rate`, `conf`, `grantDelay`, `rescueTo`,
`maxSupply`, `maxWrapSupply`, `reg`. `Leg` is `(underlying, num, den)` (`:62-66`), `RateConfig` `(rateDelay,
maxRateStepBps)` (`:69-72`), `ConfidentialConfig` (`:82-116`) `auditorKey`, `shieldScale`, `maxShielded`,
`confidentialFee`, `disclosureMode`, `auditorMode`, `minDecoyFee`, `pqzVerifyMode`, `pqzVerifierUA`, `pqzVerifierFixed`,
`proofStore`, `verifierFee`, `verifierFeeMax`, `pqzOwnKey`, `pqzOpening`.

The init paths:

- **Kind 5:** `PqzWrappedLib.init` (`PqzWrappedLib.sol:26-41`): `initialSupply` / `initialHolder` empty, `reg` empty
  (`requireRegOfKind`), then `WrappedLib.initToken` and `PqzStateLib.init` (`PqzStateLib.sol:56-136`): `shieldScale ≠ 0`,
  `0 < maxShielded ≤ 2^62`, `confidentialFee < 2^64` and `< maxShielded`, `confidentialFee + verifierFeeMax + 8 ·
  minDecoyFee` `< 2^64` and `< maxShielded`, auditor key empty or 32 bytes, `disclosureMode ≤ COMPACT`, `auditorMode`
  `NONE` iff no key, bit 32 needs an auditor and an admin, `PRECOMPILE` with every verifier field empty, `proofStore` 0
  `NONE` or 1 `LOG` (`PqzCore.sol:275-279`, `292-293`). Under `PRECOMPILE` the token reads the precompile and the
  proof-system id from the release's `PqzKeyVerifier`, so **the PQZ parameter set is the release's** (`:120-127`).
- **Kind 3:** `ZetherWrappedLib.init` (`ZetherWrappedLib.sol:35-47`): the same two empties, `WrappedLib.initToken`, then
  `ZetherLib.init` (`ZetherLib.sol:287-339`): every PQZ field zero (`ConfigFieldForOtherKind(4)`), the release's verifier
  must run here (`VerifierUnsupportedOnThisChain`: EIP-2537), `0 < maxShielded ≤ 2^54` (`:225`), `confidentialFee + 16 ·
  minDecoyFee` `< 2^64` and `< maxShielded`, the same mode rules.
- **Both:** `WrappedLib.initToken` (`WrappedLib.sol:181-244`): 1-8 legs; `MINTABLE` iff `maxSupply ≠ 0`; bits 25-27 only
  on a hybrid; `GovernanceLib.init`; without bit 3 the `RateConfig` must be `(0, 0)`; `maxWrapSupply ≤ maxSupply` when
  both are set. `_addLeg` (`:246-287`): the underlying has code and is not the token; a registered token of this factory
  with bit 6 `FORCE` or bit 21 `MODERATE` is refused; `decimals()` must answer one word `≤ 255` (`DecimalsUnreadable`);
  `1 ≤ num, den ≤ 2^96 − 1` (`MAX_RATE`, `:95`).
- **Governance:** `GovernanceLib.init` (`GovernanceLib.sol:99-159`): each bit valid for the kind; `lockedFeatures` holds
  set bits only (8, 9, 28 aside); `RESCUABLE` iff `rescueTo` may be set, `rescueTo` never the token or a pool; `admin =
  0` means no administration ever and then no live holder is allowed (`_noLiveHolder`, `:157`); bits 0, 2, 17 always
  locked (`:126`).

### 1.3 The existing rule

[CTR-TOK-0016](../contracts/token-wrappers.md#CTR-TOK-0016): "one wrapper per creator, looked up by `(creator,
underlying)`"; there is no "official" wrapper, and a function answering "which is *the* xDAI wrapper" would lie.
[CTR-TOK-0017](../contracts/token-wrappers.md#CTR-TOK-0017): provenance instead of gatekeeping. [CTR-TOK-0015](../contracts/token-wrappers.md#CTR-TOK-0015):
SCaaS deploys the factory, not tokens. A public default wrap needs a **Change to CTR-TOK-0016**: `publicWrapOf(U, kind, d)`
answers "the wrap the public creator made", a fact of provenance, not an endorsement; CTR-TOK-0017 and CTR-TOK-0015 stand as
they are (the community creates the wraps).

## 2. Kinds, feature bits, roles, admin

**Kinds.** The entry creates kind 3 `WRAPPED_ZETHER` and kind 5 `WRAPPED_PQZ` only; every other value of `TokenKind`
(0, 1, 2, 4, 6, 7, 8-13) is refused (`KindNotPublic`). **Class** `CLASS_TOKEN = 1`.

**Bands** ([CTR-GOV-0010](../decisions.md#ctr-gov-0010--bit-bands-0-127-one-meaning-128-255-per-application-none-refused)):
bits 0-127 are SCaaS's, one meaning everywhere (`GovernanceBits.sol`); bits 128-255 belong to each application. The
public wrap uses **two bits, both in band 0-127: bit 0 `PAYABLE` and bit 17 `RESCUABLE`**; none of band 128-255. Valid
masks: kind 5 `WRAPPED_BITS | PQZ_KIND_BITS | AUDITOR_BITS` = bits 0, 1, 3, 4, 17, 24, 25, 26, 27, 31, 32
(`WrappedPqzTokenCore.sol:64-67`); kind 3 the same without 24 (`WrappedZetherTokenCore.sol:62-64`). A bit outside the
mask is refused `FeatureInvalidForKind`.

**Proposed words:** `features = lockedFeatures = (1 << 0) | (1 << 17) = 0x20001`.

| Bit | Name | Meaning | Valid on 3 / 5 | Public wrap | Reason |
|---|---|---|---|---|---|
| 0 | `PAYABLE` | `IERC20Payment` entries (`mtxPay`, `payWithFee`, …) on public balances; no holder | yes / yes | **set, locked** (always locked) | a capability with nobody behind it; a public default should not lack what any creator's own wrap may have |
| 1 | `MINTABLE` | `minter` mints; on wrapped kinds makes a hybrid (`maxSupply ≠ 0`) | yes / yes | clear | a mint would break full backing |
| 2 | `BURNABLE` | holder burn, Normal kinds | no / no | clear | invalid for the kind |
| 3 | `RATE_ADJUSTABLE` | `rateAdmin` changes a rate | yes / yes | clear | the rate is fixed by the decimals (§3.2) |
| 4 | `WRAP_DISABLEABLE` | `guardian` disables wrap per leg | yes / yes | clear | needs a holder |
| 5 | `FREEZE` | regulated | no / no | clear | invalid for the kind |
| 6 | `FORCE` | regulated | no / no | clear | invalid |
| 7 | `PAUSE` | regulated | no / no | clear | invalid |
| 8 | `ALLOWLIST` | regulated list | no / no | clear | invalid |
| 9 | `DENYLIST` | regulated list | no / no | clear | invalid |
| 10 | `RECORD` | regulated, `compliance` | no / no | clear | invalid |
| 11 | `LISTING` | DEX power | no / no | clear | the DEX's |
| 12 | `FEE_ROUTING` | DEX power | no / no | clear | the DEX's |
| 13-16 | — | unallocated | no | clear | — |
| 17 | `RESCUABLE` | anyone's `rescue(asset)` to the immutable `rescueTo` | yes / yes | **set, locked** (always locked) | **owner 2026-12-02**; see below |
| 18-20 | — | unallocated | no | clear | — |
| 21 | `MODERATE` | regulated, re-scoped | no / no | clear | invalid |
| 22 | `OPERATOR_TRANSFER` | regulated | no / no | clear | invalid |
| 23 | `TAX` | regulated | no / no | clear | invalid |
| 24 | `PQZ_PROOF` | a holder changes `proofStore` | no / yes | clear | without it `proofStore` is fixed for ever |
| 25 | `WRAP_LIMIT` | wrap limits, hybrids only | yes / yes | clear | not a hybrid (`WrapControlNeedsHybrid`) |
| 26 | `WRAP_LIST` | wrapper lists, hybrids only | yes / yes | clear | same |
| 27 | `REDEEMER` | unwrap beyond entitlement, hybrids only | yes / yes | clear | same |
| 28 | `KYC` | regulated | no / no | clear | invalid |
| 29 | `CLOSED_MARKETS` | DEX | no / no | clear | the DEX's |
| 30 | `BURNER` | Normal kinds | no / no | clear | invalid |
| 31 | `SUPPLY_CAP_ADJUSTABLE` | admin changes `maxSupply` / `maxWrapSupply` | yes / yes | clear | needs an admin; caps fixed |
| 32 | `AUDITOR` | a holder replaces the auditor | yes / yes | clear | needs an auditor and an admin (`FeatureNeedsAdmin`) |
| 33-127 | — | unallocated in band 0-127 | no | clear | — |
| 128-255 | application band | per application | no | clear | not in the kinds' masks |

**Bit 17 with admin 0 (owner 2026-12-02: set).** `rescue(asset)` is a direct entry for **anyone**, unsigned and not
allow-listed (`WrappedPqzToken.sol:1167`, `WrappedZetherToken.sol:1049`, both to `WrappedLib.rescue`). `GovernanceLib.rescueOpen`
(`GovernanceLib.sol:548-555`) refuses the token's own units (`asset == address(this)`, `RescueAssetInvalid`), so the
shielded value (units held by `SHIELD_POOL` inside the token's ledger) and the pool's value (in the token's own state) are
never reachable. `WrappedLib.rescue` (`WrappedLib.sol:593-621`): for the leg's underlying it pays only `balance −
reserve` (a stray transfer, a positive rebase, a donation), checked before and after (`ReserveShortfall`); the backing,
the reserve, never moves; for any other asset (a stray token sent by mistake, the native coin) its whole balance; every
other leg's balance must be unchanged (`RescueTouchedLeg`). The destination is `rescueTo`, written once at init, no
writer after; `rescueTo = 0` with bit 17 stores `RescueLib.SCAAS_DEV_RESCUE` (`GovernanceLib.sol:128`,
`RescueLib.sol:20-25`), the `RescueVault` at a fixed CREATE2 address
([CTR-GOV-0025](../decisions.md#CTR-GOV-0025), [CTR-GOV-0006](../decisions.md#ctr-gov-0006--rescue-to-an-immutable-rescueto)).
Proposed `rescueTo = 0`.

**Roles** (`GovernanceLib.Roles`, `GovernanceLib.sol:38-45`), all `0`: `minter` (bit 1), `rateAdmin` (bit 3), `guardian`
(bit 4), `issuer` (bits 5-9, 23, 24), `compliance` (bit 10), `burner` (bit 30). No holder can be added later: only an
admin grants. **Admin `0`**: no administration ever (`IFactoryToken.sol:138`); `grantDelay = 0`.

## 3. Configuration parameters

### 3.1 Common fields (`TokenConfig`, both kinds)

| Field | Type | Meaning | Code range | Public wrap | Reason |
|---|---|---|---|---|---|
| `name` | string | display | any | `"Public PQZ wrap of " + S + " (" + d + " decimals)"`, Zether: `"Public Zether wrap of …"` | display only |
| `symbol` | string | display | any | PQZ `"pq" + S + "." + d`, Zether `"zt" + S + "." + d` | display only |
| `decimals` | uint8 | the wrap's decimals, display ([CTR-TOK-0008](../contracts/token-wrappers.md#CTR-TOK-0008)) | any | **`d`** ∈ {0, 2, 6} | owner: the variant is the decimals |
| `features` | uint256 | §2 | the kind's mask | `0x20001` | §2 |
| `lockedFeatures` | uint256 | §2 | subset of `features` | `0x20001` | §2 |
| `admin` | bytes32 | administration | any id, 0 = none | `0` | no administration |
| `roles` | `Roles` | initial holders | only for set bits | all `0` | §2 |
| `initialSupply`, `initialHolder` | uint256, address | Normal kinds | must be 0 | `0`, `0` | wrapped kind |
| `legs` | `Leg[]` | 1-8 legs | `1 ≤ num, den ≤ 2^96 − 1` | one leg `(U, 1, 10^(D − d))` | §3.2 |
| `rate` | `RateConfig` | with bit 3 only | `(0, 0)` without bit 3 | `(0, 0)` | fixed rate |
| `grantDelay` | uint64 | two-call grants | `≤ 30 days` | `0` | no admin |
| `rescueTo` | address | rescue destination | 0 or an address, never the token or a pool | `0` (= `SCAAS_DEV_RESCUE`) | owner, §2 |
| `maxSupply` | uint256 | the hybrid's cap | 0 = no hybrid | `0` | no mint |
| `maxWrapSupply` | uint256 | wrap cap | 0 = none | `0` | no cap; the shielded cap is `maxShielded` |
| `reg` | `RegulatedParams` | kinds 8-13 | must be empty | empty | plain kind |

**`S`, the underlying's symbol:** read on chain by the creator (`symbol()` as an ABI string), untrusted, display only:
kept only if 1-11 bytes of `[A-Za-z0-9]`, else `"TOKEN"`. A wallet shows the underlying's address beside it; nothing
reads the name or symbol for any decision.

### 3.2 The rate and the decimals (owner 2026-12-02: not 1:1)

With an underlying of `D` decimals and a variant of `d` decimals, **one wrap unit is `10^(D − d)` underlying units**:
`Leg(U, num = 1, den = 10^(D − d))`, bit 3 clear, `RateConfig (0, 0)`. Examples, `D = 18`: `d = 0` → `10^18`, `d = 2` →
`10^16`, `d = 6` → `10^12`; `D = 6` (a dollar stablecoin): `10^6`, `10^4`, `1`; `D = 8`: `10^8`, `10^6`, `10^2`.

- **Supported today:** a fixed non-1 rate is the ordinary leg path for kinds 3 and 5 (`_addLeg` stores `num / den`; wrap
  mints `⌊received · num / den⌋`, `WrappedLib.sol:309`; unwrap pays `⌊wrapped · den / num⌋`, `:499`). Nothing in the PQZ or
  Zether paths assumes 1:1: wrap-shield needs the minted amount to be a multiple of `shieldScale`
  (`WrappedPqzTokenCore.sol:97-106`), unshield-unwrap pays `⌊amount · shieldScale · den / num⌋`.
- **Decimals and `shieldScale`:** proposed wrap `decimals = d` and **`shieldScale = 1`**, so a public unit and a shielded
  unit are the same `10^(D − d)` underlying units ([CTR-ZTH-0004](../contracts/zether.md#CTR-ZTH-0004): `shieldScale =
  10^(decimals − keep)` with `keep = decimals = d`). The code allows any `shieldScale ≥ 1` and any `decimals`; this choice
  leaves no public dust between the two sides and makes `d` visible as the token's own `decimals()`.
- **Refusals:** `D < d` (`UnderlyingDecimalsBelow(D, d)`); `D − d > 28`, since `10^29 > 2^96 − 1` (the leg would revert
  `RateInvalid`; the creator refuses first with a named error); `D` unreadable (`DecimalsUnreadable`, from `_addLeg`). The
  creator reads `decimals()` itself, by the same rule as `_addLeg`, to compute `den`.
- **Unwrap:** `out = wrapped · 10^(D − d)` exactly (`num = 1`), no remainder.

### 3.3 Kind 5, `WRAPPED_PQZ` (`ConfidentialConfig`)

| Field | Type | Meaning | Code range | Public wrap | Reason |
|---|---|---|---|---|---|
| `shieldScale` | uint256 | public units per shielded unit | `≥ 1`, `maxShielded · shieldScale` no overflow | `1` | §3.2 |
| `maxShielded` | uint256 | total shielded cap | `1 … 2^62` | `2^62` | the largest; no admin to raise it |
| `confidentialFee` | uint256 | inner fee per confidential transfer, to the beneficiary UA ([CTR-ZTH-0005](../contracts/zether.md#CTR-ZTH-0005)) | `< 2^64`, `< maxShielded` | `0` | a price fixed for ever with nobody to change it; relayers are paid by the envelope's fee |
| `minDecoyFee` | uint256 | least per-leg decoy fee | `< 2^64` | `0` | the default; a sender may pay more |
| `disclosureMode` | uint8 | 0 `BUNDLE`, 1 `COMPACT` | `≤ 1` | `0 BUNDLE` | the default |
| `auditorMode`, `auditorKey` | uint8, bytes | auditor | `NONE` iff empty key | `0 NONE`, empty | an auditor is a party; none on a public wrap |
| `pqzVerifyMode` | uint8 | 0 `PRECOMPILE`, 1 `OFFCHAIN` | `≤ 1` | `0 PRECOMPILE` | the registry key class ([CTR-PQZ-0037](../contracts/pq-zero-knowledge.md#CTR-PQZ-0037)); `OFFCHAIN` needs a verifier operator |
| `pqzVerifierUA`, `pqzVerifierFixed` | bytes32, bool | `OFFCHAIN` only | 0 / false under `PRECOMPILE` | `0`, `false` | required by the mode |
| `verifierFee`, `verifierFeeMax` | uint64 | `OFFCHAIN` only | 0 under `PRECOMPILE` | `0`, `0` | required by the mode |
| `pqzOwnKey`, `pqzOpening` | bool | key class | both false under `PRECOMPILE` | `false`, `false` | class `registry`, no per-token key |
| `proofStore` | uint8 | 0 `NONE`, 1 `LOG` ([CTR-PQZ-0035](../contracts/pq-zero-knowledge.md#CTR-PQZ-0035)) | `≤ 1` | `0 NONE` | bit 24 clear fixes it for ever; the proof stays in the transaction's calldata; `LOG` costs every debit gas |
| `pqzPool` (pool release) | `PqzPoolConfig` | [PQP-0001](../superpowers/specs/2026-11-30-pqz-anonymity-pool.md#PQP-0001) | PQP-0002 | `enabled = true`, the spec's defaults: `hashMatrix 0` Cauchy MDS, `hashKind 0` algebraic, `ragequitMode 0 LINEAGE`, `associationMode 0 ALL` (`CHAIN_DERIVED` is refused on kind 5), `aspUA 0`, `auditorLink false` (no auditor), `denominations` empty (no public deposits), `maxFee 0` | no operator anywhere; on our set `n2304-kmax4096` with `PRECOMPILE` these give the one-transaction hidden withdraw (PQP-0003) |

**Parameter set:** the release's (§1.2); the SCaaS chains run `n2304-kmax4096`. A pool token is refused at
`n2816-kmax65536` (`PoolUnsupportedSet`, PQP-0002). **Cap in whole units:** `2^62 ≈ 4.6 × 10^18` shielded units, so about
`4.6 × 10^18` whole units at `d = 0`, `4.6 × 10^16` at `d = 2`, `4.6 × 10^12` at `d = 6`.

### 3.4 Kind 3, `WRAPPED_ZETHER` (`ConfidentialConfig`)

| Field | Type | Meaning | Code range | Public wrap | Reason |
|---|---|---|---|---|---|
| `shieldScale` | uint256 | as kind 5 | `≥ 1` | `1` | §3.2 |
| `maxShielded` | uint256 | total cap, = `maxDecryptableShielded()` ([CTR-ZTH-0026](../contracts/zether.md#CTR-ZTH-0026)) | `1 … 2^54` | `2^54` | the largest; every balance stays BSGS-decryptable |
| `confidentialFee` | uint256 | inner fee | `< 2^64`, `< maxShielded` | `0` | as kind 5 |
| `minDecoyFee` | uint256 | least decoy fee, 16 legs at most | `confidentialFee + 16 · minDecoyFee < 2^64`, `< maxShielded` | `0` | as kind 5 |
| `disclosureMode` | uint8 | `BUNDLE` / `COMPACT` | `≤ 1` | `0 BUNDLE` | the default |
| `auditorMode`, `auditorKey` | uint8, bytes | auditor | `NONE` iff empty | `0 NONE`, empty | as kind 5 |
| every PQZ field | — | another kind's | must be zero (`ConfigFieldForOtherKind(4)`) | zero | required |
| `zetherPool` (pool release) | `ZetherPoolConfig` | ZAP-0001 of the [Zether pool spec](../superpowers/specs/2026-11-30-zether-anonymity-pool.md) | ZAP-0002 | `enabled = true`, `denominations` empty, `ragequitMode 0 LINEAGE`, `auditorLink false`, `associationMode 0 ALL`, `aspUA 0`, `depositProofSystem 0` CP-PLONK / KZG | the spec's defaults, no operator |

**Chain:** the release's Zether verifier must run (EIP-2537; `VerifierUnsupportedOnThisChain`). **Cap in whole units:**
`2^54 ≈ 1.8 × 10^16`: about `1.8 × 10^16` whole units at `d = 0`, `1.8 × 10^14` at `d = 2`, `1.8 × 10^10` (18 billion) at
`d = 6`. Only the shielded total is capped; public wrapped balances are not (`maxWrapSupply 0`).

### 3.5 The wrap remainder (a gap in today's code)

A wrap of an amount that is not a multiple of `10^(D − d)` mints `⌊received / 10^(D − d)⌋` and adds **all** of `received`
to the reserve (`WrappedLib.sol:309`, `:370`). The remainder is then locked for ever: an unwrap pays exact multiples, and
`rescue` pays only `balance − reserve`. With `D = 18, d = 0`, wrapping 1.5 tokens mints 1 and locks 0.5. Two ways out,
each a change to `WrappedLib` (every wrapped kind):

- **(a) refuse** an `amount` that is not a multiple (`WrapNotMultiple`);
- **(b) pull only the multiple**, `used = amount − amount mod 10^(D − d)` (in general the `used` of `previewWrap`, a
  multiple of `den / gcd(num, den)`), the rest staying with the sender; `used = 0` is `WrapTooSmall`.

Recommended **(b)**: a relayed "wrap my whole balance" works for any balance and the client computes nothing. A
fee-on-transfer underlying can still leave less than one wrap unit in the reserve (the measured delta is not a
multiple); that remainder stays locked, as today, stated.

## 4. Which underlyings

| Check | Today's code | Proposal |
|---|---|---|
| A contract with code, not the token | `_addLeg` (`UnderlyingInvalid`) | as is |
| The native coin (`address(0)`), `D = 18` | accepted by `_addLeg` (`NATIVE`) | accept; a relayed wrap takes no coin (as today) |
| `decimals()` readable, `≤ 255` | `_addLeg` (`DecimalsUnreadable`) | as is; plus `D ≥ d`, `D − d ≤ 28` (§3.2) |
| A registered SCaaS token with bit 6 or 21 | refused by `_addLeg` | as is |
| A SCaaS confidential token (kinds 2, 3, 4, 5, 10, 11, 12, 13 of this factory) | accepted | **refuse** (`UnderlyingConfidential`): the creator reads `isToken(U)` and `versionOf(U)`; a public wrap of a confidential token is a second cap and a nesting with no use |
| SCaaS plain and regulated public kinds 0, 1, 8, 9 | accepted (EOAs wrap by signature, [CTR-TOK-0020](../contracts/token-wrappers.md#CTR-TOK-0020)) | accept; a regulated issuer can freeze the wrap's reserve: disclosure, as for an outside stablecoin |
| Fee on transfer, charged from the amount | supported: the wrap credits the measured delta (`WrappedLib.sol:365-368`) | supported, disclosed ([CTR-TOK-0011](../contracts/token-wrappers.md#CTR-TOK-0011)) |
| Fee charged to the sender on top; rebasing | unsupported, undetectable at creation; a negative rebase stops wraps (`ReserveShortfall`) | as CTR-TOK-0011; no guardian exists to disable a broken leg, so the client warns before every wrap |

## 5. The entry

**Placement.** Two ways:

- **(A) An entry in `OpenFactory`**, creator id `pad(address(this))` (the factory never calls itself and holds no key,
  so no caller can reach that id). It does not fit the factory's size line (§6) without a linked library, needs a
  factory rebuild (a new factory address, so a chain reset), and must build `initArgs` for one `TokenConfig` encoding in
  immutable code: the pool changes that encoding (PQP-0001, ZAP-0001), and the factory cannot know which release takes which
  encoding without an admin list.
- **(B) A separate ownerless creator, `PublicWrapCreator`**, that calls the existing `createToken`. Its creator id is
  `pad(PublicWrapCreator)`; only it can produce that id (`_creatorId`, `OpenFactory.sol:1089`), so its addresses cannot be
  squatted through `createToken`. No factory change, no size question. Its constructor pins the factory and the two
  release versions (`immutable`), so it builds exactly the encoding of those releases; a later release generation is a
  new `PublicWrapCreator` (a new creator id, a new set of addresses), the old one and its wraps untouched. It holds
  nothing, has no admin, and is deployed through the deterministic CREATE2 deployer like the `RescueVault`, so its
  address is the same on every chain. If a pinned release is deprecated, it creates nothing more for that kind; the
  wraps it made keep working.

Recommended **(B)**. Its shape:

```solidity
contract PublicWrapCreator {
    IOpenFactory public immutable FACTORY;
    uint64 public immutable PQZ_VERSION;    // a WRAPPED_PQZ release with the pool
    uint64 public immutable ZETHER_VERSION; // a WRAPPED_ZETHER release with the pool

    /// Anyone, unsigned. Returns the existing wrap (created = false) instead of reverting.
    function createPublicWrap(address underlying, IOpenFactory.TokenKind kind, uint8 shieldDecimals)
        external returns (address token, bool created);

    /// The address on every chain, and whether it exists here.
    function publicWrapOf(address underlying, IOpenFactory.TokenKind kind, uint8 shieldDecimals)
        external view returns (address token, bool exists);

    event PublicWrapCreated(address indexed token, address indexed underlying, IOpenFactory.TokenKind kind,
        uint8 shieldDecimals, uint8 underlyingDecimals);
}
```

- **Salt:** `keccak256(abi.encode(underlying, shieldDecimals))`; the kind, class and creator are already in the factory's
  `_s`; the release generation is the creator contract itself. `token = FACTORY.predictAddress(pad(this), 1, kind, salt)`;
  it exists iff `FACTORY.isToken(token)`.
- **Return the existing address, not revert:** two people racing for the same wrap both succeed; the event is emitted
  only on creation (and the factory's `TokenCreated`).
- **Errors, in order:** `KindNotPublic(kind)` (not 3 or 5); `ShieldDecimalsInvalid(d)` (not 0, 2, 6);
  `UnderlyingConfidential(U)`; `UnderlyingDecimalsBelow(D, d)`; `RateTooWide(D, d)`; then the factory's and the token's
  own refusals bubble (`VersionDeprecated`, `KindDisabled`, `UnderlyingInvalid`, `DecimalsUnreadable`, `BadInit`, the
  pool's `PoolUnsupportedOnThisChain`, …).
- **Relayability:** no subject signature, no subject state: anyone calls it, a relayer or a sponsor too, directly. It is
  not an `mtx*` entry and needs no node allow-list row.
- **Provenance:** `token.creator()` and `FACTORY.creatorOf(token)` give the `PublicWrapCreator` address; `infoOf(token)`
  gives `pad(PublicWrapCreator)`; `contractsOfCreator(pad(PublicWrapCreator), 1, …)` lists every public wrap of that
  generation; `getWrapperCount(pad(PublicWrapCreator), U)` is at most 6; `admin()` is 0, `features()` `0x20001`.

## 6. Timing, dependencies, size

**Timing (owner 2026-12-02, decided):** the public wrap waits until the anonymity pool is built; this note comes first.
The reason in the code: the pool is a `ConfidentialConfig` field read once at `initialize` and immutable (PQP-0001, ZAP-0001),
so a wrap created before the pool release never gets a pool, and the pool release changes `TokenConfig`'s encoding.

**Dependencies:** the pool releases of kinds 3 and 5 (PQZ pool spec, Zether pool spec, both SPECIFIED, not built); the
`WrappedLib` remainder change (§3.5) in the same releases; the CTR-TOK-0016 Change (§1.3); for kind 5 the PQZ precompile on
the chain (`PRECOMPILE`), for kind 3 EIP-2537.

**Size:** `size-baseline.json` pins `OpenFactory` at **34,974 B**, form `plain`. The 131,072 B runtime ceiling
(`scripts/size_gate.py:31`) is not the binding limit: the `plain` form's T-1 line, the 60 M deploy line, is **35,286 B**
(`size_gate.py:32-37`), an error above it, so the factory has **312 B** left (and is already above the T-2 notice line,
33,516 B). An entry that reads the underlying, builds and encodes a nested `TokenConfig` and calls `_create` would need
more than that (an estimate, not measured): under (A) it needs a linked library like `OpenFactoryLib`, a size lever that
is the owner's to approve. Under (B) the factory does not change; `PublicWrapCreator` is a new small `plain` contract.

## 7. Open questions for the owner

1. **Placement: (A) an `OpenFactory` entry or (B) a separate ownerless `PublicWrapCreator`?** Recommended (B): no factory
   change or size lever, and each release generation gets its own creator instead of an immutable factory frozen on one
   `TokenConfig` encoding (§5, §6).
2. **The wrap remainder: refuse a non-multiple, or pull only the multiple and leave the rest with the sender?**
   Recommended pull only the multiple (§3.5); it is a `WrappedLib` change for every wrapped kind.
3. **A chain without the PQZ precompile:** no public PQZ wrap there (only Zether, where EIP-2537 runs), or a public PQZ
   wrap in `OFFCHAIN` mode with a verifier UA fixed for ever? Recommended none: a fixed verifier is an operator the wrap
   can never leave; anyone may still create an `OFFCHAIN` wrap of its own through `createToken`, so the kind stays
   available on that chain ([ARCH-POS-0018](../decisions.md#ARCH-POS-0018)).
4. **The CTR-TOK-0016 Change:** accept a lookup that names the public creator's wrap of `(U, kind, d)`? Recommended yes,
   worded as provenance ("the wrap the public creator made"), never as "official".

**Owner answers (2026-12-02).**
1. Placement: **(A)**, an `OpenFactory` entry (not the separate creator). The factory has 312 B below the `plain` line;
   the size lever the entry needs is the owner's call, asked with measured sizes when the spec is written.
2. Remainder: **pull only the multiple**; the rest stays with the sender (`WrappedLib`, every wrapped kind).
3. A chain without the PQZ precompile: **no public PQZ wrap**; the public wraps there are Zether only.
4. CTR-TOK-0016: **accepted** as a provenance lookup ("the wrap the public creator made"), never "official". Bit 0
   `PAYABLE` and bit 17 `RESCUABLE` set and locked (`features = lockedFeatures = 0x20001`) confirmed.
