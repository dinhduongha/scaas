# Token kinds, wrappers and the open factory

SCaaS tokens are created by anyone through an open factory as immutable EIP-1167 clones of versioned
implementations. There are two axes: the **kind** is code (a standalone token, or a wrapper of 1–8 ERC-20s or the native coin ([CTR-TOK-0026](#CTR-TOK-0026)) at
conversion rates, each with or without the Zether layer) and the **features** are flags chosen at creation. Every
token carries the meta-transaction layer of [metatx.md](metatx.md). Status: the tree, kinds, features, libraries and
the `createToken` factory **SPECIFIED** (accepted 2026-10-08, implemented in phase P1; what is built today is under
[Transitional (BUILT)](#transitional-built-tokens)); node and client support **SPECIFIED**; the regulated controls
as flags ([asset-suite.md](asset-suite.md)) **SPECIFIED**.

**Contents**

1. [Overview](#1-overview)
2. [Kinds](#2-kinds)
   - 2.1 [NORMAL — `NormalToken`](#21-normal--normaltoken)
   - 2.2 [WRAPPED — `WrappedToken` (1–8 legs)](#22-wrapped--wrappedtoken-18-legs)
3. [Rates](#rates)
4. [Features](#4-features)
5. [Allowance lockdown](#5-allowance-lockdown)
6. [Factory](#factory)
   - 6.1 [`OpenFactory`](#61-openfactory)
   - 6.2 [Transitional (BUILT)](#62-transitional-built)
7. [Interfaces](#interfaces)
8. [Storage layout (clones)](#8-storage-layout-clones)
9. [Gas](#9-gas)
10. [Hedera](#10-hedera)
11. [No migration](#11-no-migration)
12. [Conformance](#conformance)
13. [Limitations](#13-limitations)

## 1. Overview

```mermaid
classDiagram
    MetaTxBase <|-- ERC20MetaTx
    ERC20MetaTx <|-- MetaTokenBase
    MetaTokenBase <|-- NormalToken
    MetaTokenBase <|-- WrappedToken
    MetaTokenBase <|-- NormalZetherToken
    MetaTokenBase <|-- WrappedZetherToken
    class MetaTxBase {
        <<abstract>>
        MetaTransaction, nonce lanes, SigCheck
        transient sender + ticket, selector allowlist
        mtxExecute, mtxBatch, cancelNonce
    }
    class ERC20MetaTx {
        <<abstract>>
        ERC-20, MetaTransfer (entryRef), fee
        payee fee, approve only by contracts, UA ledger
    }
    class MetaTokenBase {
        <<abstract>>
        trade (TradeLib), pay behind PAYABLE (inline, no external PayLib built)
        governance: features, owner, roles (GovernanceBase, GovernanceLib)
        init, provenance (factory, implementation, kind, version, IS_HEDERA)
    }
    class NormalToken { kind NORMAL }
    class WrappedToken { kind WRAPPED, 1-8 legs (WrappedLib) }
    class NormalZetherToken { kind NORMAL_ZETHER, ZetherLayer + ZetherLib }
    class WrappedZetherToken { kind WRAPPED_ZETHER, ZetherLayer, wrap-shield and unshield-unwrap }
```

<a id="CTR-TOK-0021"></a>**CTR-TOK-0021** — **One implementation per kind; features are flags
([CTR-TOK-0022](#CTR-TOK-0022)).** The tree is `MetaTxBase` → `ERC20MetaTx` → `MetaTokenBase` → the kinds below. Two axes:
the **kind** is code (one implementation per large combination, so each implementation's audit surface is only what it
holds); the **features** are flags chosen at creation. Heavy logic lives in external libraries linked at deploy
([CTR-TOK-0024](#CTR-TOK-0024)). Every EVM token can trade (`TradeOrder`, in the base); pay is the flag `PAYABLE`. Hedera
is a per-chain variant, not a creator's choice ([CTR-TOK-0023](#CTR-TOK-0023)).

| Kind | Contract | Meaning |
|---|---|---|
| `NORMAL` | `NormalToken` | standalone: loyalty, internal units, access tokens |
| `WRAPPED` | `WrappedToken` | wrapper of 1–8 ERC-20s or the native coin ([CTR-TOK-0026](#CTR-TOK-0026)) at per-leg rates |
| `NORMAL_ZETHER` | `NormalZetherToken` | standalone + Zether layer ([zether.md](zether.md)) |
| `WRAPPED_ZETHER` | `WrappedZetherToken` | wrapper + Zether layer, wrap-shield and unshield-unwrap |
| `NORMAL_PQZ` | `NormalPqzToken` | standalone + post-quantum layer ([pq-zero-knowledge.md](pq-zero-knowledge.md)) |
| `WRAPPED_PQZ` | `WrappedPqzToken` | wrapper + post-quantum layer |

There are four confidential-layer kinds and no combined kind: `NORMAL_ZETHER_PQZ` and `WRAPPED_ZETHER_PQZ` (ids 6 and 7)
were dropped (owner 2026-10-20, plan 5h D21; the ids are not reused: they are the enum members `RETIRED_6` and `RETIRED_7`, which `deployTokenImplementation` refuses with `KindRetired`). Ids 8–13 are the regulated kinds, real enum members, off until a release is published and the kind enabled ([CTR-GOV-0016](../decisions/CTR-GOV-0016.md); BUILT on branch `governance`, T4, `60406d42`). Both
layers expose one `mtx*` interface (`IConfidentialToken`, [CTR-ZTH-0045](zether.md#CTR-ZTH-0045)), so a combined token needs
no layer argument. Both layers keep shielded value in the `SHIELD_POOL` sentinel instead of burning it
([CTR-PQZ-0015](pq-zero-knowledge.md#CTR-PQZ-0015), [CTR-ZTH-0051](zether.md#CTR-ZTH-0051)); `SHIELD_POOL` is a token-level
address like `UA_POOL`, not payable and unable to spend.

| Node | Role |
|---|---|
| `MetaTxBase` | any SCaaS contract (`MandateWallet`, `SmartKeyAccount`, third parties): [CTR-MTX-0022](metatx.md#CTR-MTX-0022) |
| `ERC20MetaTx` | every token is gasless ([CTR-MTX-0007](metatx.md#CTR-MTX-0007)); UA ledger, `UAMetaTransaction` ([CTR-UA-0018](accounts.md#CTR-UA-0018)) |
| `MetaTokenBase` | `TradeLib`, pay behind `PAYABLE` (no external `PayLib` built: pay is inline, controller ruling pending the owner), `GovernanceBase` (owner, features, roles, grants: `GovernanceLib`, [CTR-GOV-0001](../decisions/CTR-GOV-0001.md)), init, provenance |
| Zether verifiers (one per curve), the UA registry `UARegistry`, `ZetherDisclosure`, `ZetherStatements`, `OpenFactory` | outside the tokens; roles unchanged |

Confidential tokens are kinds of the same tree, not a parallel branch: every one is relayable through the same
envelope ([CTR-PQZ-0015](pq-zero-knowledge.md#CTR-PQZ-0015)). Non-EVM families implement the same roles natively.

The `MetaTransaction` struct, its typehash and the digest rule are one for every kind; only the domain's
`verifyingContract` differs per clone. Not covered: baskets (proportional, weighted multi-asset redemption), oracle
rates, rebasing/share wrappers (ERC-4626 style).

## 2. Kinds

The kinds are in [CTR-TOK-0021](#CTR-TOK-0021). The two public kinds without a Zether layer:

| Kind | Contract | `underlyings` | Supply rule | Invariant |
|---|---|---|---|---|
| `NORMAL` | `NormalToken` | none | `initialSupply` minted to `initialHolder` at init; `mint` by `minter` only with `MINTABLE`; holder `burn` with `BURNABLE`, or only a `BURNER` holder's burn of its own balance ([CTR-TOK-0022](#CTR-TOK-0022), [CTR-GOV-0029](../decisions/CTR-GOV-0029.md)) | `Σ balances == totalSupply` |
| `WRAPPED` | `WrappedToken` | 1–8 ERC-20s or the native coin ([CTR-TOK-0026](#CTR-TOK-0026)), fixed at creation | Only via `wrap` (mints `⌊received·num/den⌋` of the **measured** delta) / `unwrap` (pays `⌊w·den/num⌋`, burns `⌈out·num/den⌉`) on a chosen leg at that leg's rate; `num = den = 1` is the 1:1 case. A **hybrid** (`maxSupply ≠ 0`, set at creation, with `MINTABLE`; changeable under bit 31, [supply caps](#supply-caps)) also mints by its `minter`, under `maxSupply` ([CTR-GOV-0012](../decisions/CTR-GOV-0012.md)); every wrap also under a non-zero `maxWrapSupply` | `Σ_i⌊reserve_i·num_i/den_i⌋ ≥ totalSupply` with internal per-leg `reserve` (pooled; no per-leg invariant), on a non-hybrid; a hybrid: `totalSupply ≤ maxSupply` ([CTR-TOK-0005](#CTR-TOK-0005)) |

Example (owner requirement): a wrapper over USDT and DAI at 1 → 25,000, i.e. one stablecoin mints 25,000 units of a
low-value currency token — an `WrappedToken` with two legs and one rate per leg (`num/den` adjusted for each leg's decimals); one leg at a rate is the one-leg case.

`initData` per kind below. Fee-on-transfer underlyings are measured on the way in and must
transfer exactly on the way out; rebasing underlyings are unsupported (a negative rebase stops wrap, exits stay
first-come); the confidential kinds use the same `WrappedLib` (built, P3; the old `ZetherToken` refused fee-on-transfer
with `UnsupportedUnderlying`, [CTR-ZTH-0014](zether.md#CTR-ZTH-0014), [CTR-TOK-0011](#CTR-TOK-0011)). Weighted baskets are not planned.

### 2.1 NORMAL — `NormalToken`

<a id="CTR-TOK-0009"></a>**CTR-TOK-0009** — `NormalToken` (kind `NORMAL`) mints `initialSupply` to `initialHolder` at
init (`NORMAL*` kinds only; with `initialSupply == 0` nothing is minted and `initialHolder` is ignored). Further supply and burning are features, not class: `mint` by the `minter` with `MINTABLE`
(`minter == 0` and no flag ⇒ fixed supply), `burn` in one of three creation-time modes (off; `BURNABLE`; `BURNER`,
[CTR-GOV-0029](../decisions/CTR-GOV-0029.md)), and the roles and their lifecycle are in
[CTR-TOK-0022](#CTR-TOK-0022). (Built: the holder's `renounceRole(MINTABLE)`.)

`underlyings.length == 0`. The creation parameters are the `TokenConfig` fields of [CTR-TOK-0025](#CTR-TOK-0025)
(`name`, `symbol`, `decimals`, `features`, `lockedFeatures`, `owner`, `roles`, `initialSupply`, `initialHolder`).

| Function | Rule |
|---|---|
| `initialize` | mints `initialSupply` to `initialHolder`; validates the flags ([CTR-TOK-0022](#CTR-TOK-0022)) |
| `mint(to, amount, chainUid_)` | `FeatureNotSet(MINTABLE)` when the flag is clear, `MissingRole(MINTABLE, caller)` when the caller (read through `_govSubject()`) lacks the role, then `ChainUidMismatch` unless `chainUid_` is the token's word ([CTR-GOV-0028](../decisions/CTR-GOV-0028.md)'s Change; BUILT, build 3zb + 3zc) (not allowlisted: the minter acts through its own contract or the router's `mtxMint`); to a public balance only |
| `burn(amount)` | mode `BURNABLE` (bit 2): any holder, own public balance (`_msgSender()`; gasless through `mtxBurn` / `mtxExecute`); `Transfer(from, 0, amount)`. Mode off: `FeatureNotSet(2)` |
| `burn(amount)`, mode `BURNER` (bit 30) | BUILT (build 3zb + 3zc, branch `burner-wrap-caps`). One body for `burn`, `mtxBurn` and the generic `mtxExecute` burn (`NormalTokenCore._burnBody`): `GovernanceUse.use(BURNER, _subject(), amount)`, then the burn of the caller's own balance. `_subject()` is the id whose balance is debited (a signed call's subject, a derived UA's UA-ledger balance), never `_govSubject()`, so a holder burns only its own units. Refusals: `MissingRole(30, id)`, `GrantExpired`, `GrantExhausted(field)` (a `LIMITED` grant, debited by `amount` in raw units, `GrantUsed(30, holder, amount)`); after `disableFeature(30, chainUid_)` every burn is `FeatureNotSet(2)`. No chain word (an own-balance entry, owner OQ3). Rule: [CTR-GOV-0029](../decisions/CTR-GOV-0029.md) |

Invariant: `Σ balances == totalSupply`. A supply cap or mint-rate limit, if an issuer wants one, belongs in the
minter contract it controls, not in this kind.

### 2.2 WRAPPED — `WrappedToken` (1–8 legs)

`WrappedToken` (kind `WRAPPED`) takes 1–8 legs at creation; a one-leg token is what the earlier design called a
single-underlying wrapper and a multi-leg token a multi-underlying wrapper, so there are no separate single/multi
kind labels: the leg count says it. The single-asset convenience ABI (`wrap(amount)`, `unwrap(amount, recipient[,
minOut])`) works **only** with exactly one leg (`UnderlyingRequired()` otherwise); the per-leg ABI works for every
count. Everything below until the multi-leg subsection holds per leg, and for a one-leg token as it stands.

A one-leg token: `underlyings.length == 1`. Creation parameters are the `TokenConfig` fields `legs` and `rate` of
[CTR-TOK-0025](#CTR-TOK-0025); the rate role and the flags are in [CTR-TOK-0022](#CTR-TOK-0022).

Checks (all revert at init, so a bad token is never born):

| Check | Error |
|---|---|
| underlying `≠ address(this)`, and is a contract (code, not an EIP-7702 designator: `SigCheck.isContract`, owner ruling D5, 2026-10-30), or is `address(0)` = the native coin ([CTR-TOK-0026](#CTR-TOK-0026)) | `UnderlyingInvalid(u)` |
| `decimals()` returns a `uint8` (staticcall); not checked for the native leg (18) | `DecimalsUnreadable(u)` |
| `1 ≤ num, den < 2^96` | `RateInvalid(num, den)` |
| rates fixed ⇒ no rate role | `RoleWithoutFeature(3)` (from `GovernanceLib.init`) |
| rates fixed ⇒ `rateDelay == 0 && maxRateStepBps == 0`; adjustable ⇒ `2 days ≤ rateDelay ≤ 30 days`, `1 ≤ maxRateStepBps ≤ 1000` | `RateConfigInvalid()` |
| rates adjustable ⇒ the rate role is a contract (the `_isContract` of the allowance lockdown) (SPECIFIED, [CTR-GOV-0038](../decisions/CTR-GOV-0038.md): only at holder level 2; level 1 accepts an `msig` too; level 0, the default, any holder) | `RoleNotContract(3, a)` |

Client defaults (UI and ERP wizard): `decimals = d_u`, `num = den = 1` (a plain 1:1 wrapper), rates fixed; when the
issuer makes them adjustable: `rateDelay = 7 days`, `maxRateStepBps = 100`. Role and its lifecycle:
[CTR-TOK-0022](#CTR-TOK-0022).

**Transitional (BUILT, P1e; 5g-Z2).** Built: `initialize(creator, version, abi.encode(TokenConfig))` ([CTR-TOK-0025](#CTR-TOK-0025)); the token checks its legs (`UnderlyingCountInvalid(n)`) and the factory indexes the token's `underlyings()`; `rate` is zero without `RATE_ADJUSTABLE`, in bounds with it.

```
wrap(uint256 amount) returns (uint256 minted)                  // sender = _msgSender() (the signer under mtxExecute)
    require leg.wrapEnabled                                    // always true for one leg
    require leg.adjustable ⇒ no pending rate change            // WrapPausedForRateChange (leg slot a)
    used = ⌈⌊amount·num/den⌋·den/num⌉; require used > 0       // WrapTooSmall; only the multiple (CTR-TOK-0004 Change)
    before = U.balanceOf(this)
    require before ≥ reserve                                   // ReserveShortfall (one balanceOf serves both)
    U.safeTransferFrom(sender, this, used); received = U.balanceOf(this) − before
    minted = mulDiv(received, num, den)                        // floor
    require minted > 0                                         // WrapTooSmall
    reserve += received; _mint(sender, minted); emit Wrapped(sender, U, received, minted)

unwrap(uint256 wrapped, address recipient) returns (uint256 out)                    // minOut = 0; direct calls only
unwrap(uint256 wrapped, address recipient, uint256 minOut) returns (uint256 out)
    require recipient ∉ {0, address(this), UA_POOL, SHIELD_POOL}  // UnwrapRecipientInvalid (SHIELD_POOL: review C5-4)
    require U ≠ NATIVE or recipient is not an EIP-7702 designator  // UnwrapRecipientInvalid (owner ruling D4, 2026-10-30:
                                                               //   no native coin into a delegate's code; also the
                                                               //   Zether / PQZ unshield-unwrap; an ERC-20 leg may pay
                                                               //   a designator: a plain ERC-20 runs no recipient code,
                                                               //   an outside token with ERC-777 / ERC-1363 hooks may,
                                                               //   but the unwrapper chose the recipient)
    out    = mulDiv(wrapped, den, num)                         // floor
    require out > 0                                            // UnwrapTooSmall
    require out ≥ minOut                                       // UnwrapBelowMin(out, minOut)
    require out ≤ reserve                                      // InsufficientReserve(U, out, reserve) (Multi only;
                                                               //   a one-leg token cannot hit it: w ≤ S ≤ ⌊R·q⌋)
    burned = mulDiv(out, num, den, Ceil)                       // ≤ wrapped
    _burn(sender, burned); reserve −= out
    before = U.balanceOf(this); U.safeTransfer(recipient, out)
    require before − U.balanceOf(this) == out                  // UnderlyingTransferMismatch
    emit Unwrapped(sender, U, recipient, burned, out)

addReserve(address u, uint256 amount)                          // anyone; no mint
    same measured pull as wrap, require leg.wrapEnabled and no shortfall; reserve += received; emit ReserveAdded
```

`mulDiv` is OpenZeppelin `Math.mulDiv` (512-bit intermediate). `addReserve` exists so an issuer can
over-collateralise before a rate change that needs it; otherwise it is a donation that raises every holder's backing.
The gasless forms are `mtxExecute` with this calldata ([CTR-MTX-0012](metatx.md#CTR-MTX-0012),
[CTR-MTX-0019](metatx.md#CTR-MTX-0019)); a holder of a SCaaS underlying wraps by signature ([CTR-TOK-0020](#CTR-TOK-0020)).

Why the invariant holds, per operation, with `C = Σ⌊reserve·num/den⌋`:

- wrap: `⌊(R+r)·q⌋ ≥ ⌊R·q⌋ + ⌊r·q⌋ = ⌊R·q⌋ + minted` (floor is superadditive), supply rises by `minted`.
- unwrap: `out·q ≤ burned` (ceil), so `(R−out)·q ≥ R·q − burned` and `⌊(R−out)·q⌋ ≥ ⌊R·q⌋ − burned` (`burned` is an
  integer); supply falls by `burned`.
- `addReserve`: `C` rises, supply unchanged. Transfers, meta-tx and fees: supply unchanged.
- rate change: see [rates](#rates).

The plain `underlying.balanceOf(this)` is **not** used for pricing anything; donations sent with a plain transfer are
outside `reserve` and stay locked (no sweep: no owner).

Views: `underlying()` (a one-leg token: the single underlying), `underlyings() returns (address[])`, `legOf(address u) returns
(uint96 num, uint96 den, uint256 reserve, uint8 decimals, bool wrapEnabled, bytes32 disableReason)` (the last: `disableWrap`'s
reason, 0 for none, [PFS-0023](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0023)), `collateralValue()` (saturates at
`type(uint256).max` instead of overflowing), `previewWrap(u, amount) returns (minted, used)`,
`previewUnwrap(u, wrapped) returns (out, burned)`, `rateAdjustable()`, `rateDelay()`,
`maxRateStepBps()`, `pendingRate() returns (address u, uint96 num, uint96 den, uint64 eta)` (all zero when nothing is
pending or the pending change has expired). Previews ignore fee-on-transfer (they assume `received == amount`).

<a id="CTR-TOK-0026"></a>**CTR-TOK-0026** — **A leg of every `WRAPPED*` kind may be the chain's native coin** (owner), wrapped like WETH or WXDAI, because some chains have
no standard wrapped native token. `underlying = address(0)` in a `Leg` is the native coin; the per-leg rules above and
[CTR-TOK-0005](#CTR-TOK-0005) hold, with these differences:

- **Wrap** for the native leg is `payable` and takes `msg.value`, which must equal `previewWrap(amount)`'s `used`
  ([CTR-TOK-0004](#CTR-TOK-0004)'s Change: `used`, not `amount`, unless `amount` is already `used`); a non-native leg refuses
  `msg.value != 0`. A native wrap cannot be gasless (the caller sends the value); gasless unwrap and every other path
  are unchanged.
- **Unwrap** pays the native coin with checks-effects-interactions (burn and `reserve -= out` before the send) under
  the token's reentrancy guard, to a recipient that may be a contract (no gas-stipend limit); a recipient that fails to
  receive reverts the unwrap.
- **Balance mechanics of [CTR-TOK-0005](#CTR-TOK-0005)** read `address(this).balance` for the native leg: `ReserveShortfall`
  (`balance ≥ reserve`), `UnderlyingTransferMismatch`, the `balance_i ≥ reserve_i` check in `executeRate` and the
  invariant. This is safe because forced coin only raises the balance, and minting stays bounded by the internal
  `reserve`. The measured delta of a native wrap is `msg.value`; `addReserve` for the native leg is `payable` with
  `msg.value == amount`.
- **`mtxWrap(address underlying, …)` with `address(0)` reverts** (`NativeNotGasless()`): a signature cannot carry value.
- **At most one native leg** per token; its rate math uses 18 decimals (Hedera: 8, the tinybar).
- **Reserve** is internal ([CTR-TOK-0005](#CTR-TOK-0005)): `collateralValue()` counts the internal `reserve_i` for the native leg, never
  the raw balance; coins forced in by `selfdestruct` or as a block reward are not reserve.
- **Provenance:** the factory's index ([CTR-TOK-0025](#CTR-TOK-0025), [CTR-TOK-0017](#CTR-TOK-0017)) records `address(0)` as the
  native underlying; `underlying()` of a one-leg native token therefore returns `address(0)` too, and clients read
  `underlyings()`. Libraries and size budget: [CTR-TOK-0024](#CTR-TOK-0024).

**Transitional (BUILT, P1d).** The native leg is built, with `NativeValueMismatch(value, expected)` for `msg.value ≠ amount` (and `≠ 0` on an ERC-20 leg), 8 decimals on Hedera; `mtxWrap` and `NativeNotGasless` followed in P2a (CTR-TOK-0020); `mtxExecute(wrap(…))` on a native leg still reverts `NativeValueMismatch(0, amount)` (tested in `NativeLeg.t`).

#### 2.2.1 More than one leg

<a id="multi"></a>

<a id="CTR-TOK-0007"></a>**CTR-TOK-0007** — A token with more than one leg is **any-of**: the underlying set (≤ 8, no duplicates) and
each leg's initial rate are set at creation and never added to or removed (rates themselves may be adjustable,
[CTR-TOK-0013](#CTR-TOK-0013)); a user wraps one chosen underlying and unwraps into one chosen underlying, bounded by that
leg's reserve (`InsufficientReserve`). The `guardian` (role of the `WRAP_DISABLEABLE` flag, [CTR-TOK-0022](#CTR-TOK-0022); granted by the owner, may be an EOA) has exactly one power:
`disableWrap(underlying, reason, chainUid_)` — one-way; unwrap from a disabled leg stays open. A disabled leg refuses
`addReserve`, and no rate change that lowers `collateralValue()` executes while any leg is disabled. A re-enable power
would let a compromised guardian reopen a depegged inflow and drain the good legs.

Init: `1 ≤ underlyings.length ≤ 8` (`UnderlyingCountInvalid(n)`), each checked as for one leg, no duplicates
(`DuplicateUnderlying(u)`). The guardian may be any address — its only power stops inflow, so an on-call key is acceptable and speed
matters in a depeg; role and lifecycle: [CTR-TOK-0022](#CTR-TOK-0022). The leg order is the factory's `underlyings` order and never changes.

| Function | Rule |
|---|---|
| `wrap(address u, uint256 amount) returns (uint256 minted)` | one-leg wrap on leg `u`; `UnknownUnderlying(u)`, `WrapDisabledFor(u)`, `WrapPausedForRateChange(u)` while any change is pending |
| `unwrap(address u, uint256 wrapped, address recipient, uint256 minOut) returns (uint256 out, uint256 burned)` | one-leg unwrap on leg `u`, bounded by `reserve_u` and `minOut`; works on disabled legs and during a pending change |
| `addReserve(address u, uint256 amount)` | as for one leg; refused on disabled legs |
| `disableWrap(address u, bytes32 reason, bytes32 chainUid_)` | guardian; then the guardian's chain word ([CTR-GOV-0028](../decisions/CTR-GOV-0028.md)'s Change, BUILT, build 3zb + 3zc); one-way; `WrapDisabled(u, guardian, reason)`; second call reverts `WrapDisabledFor(u)` |
| `wrap(uint256)`, `unwrap(uint256,address)`, `unwrap(uint256,address,uint256)` (single-asset ABI) | revert `UnderlyingRequired()` unless exactly one leg |
| `underlying()` | returns `address(0)` with more than one leg; clients use `underlyings()` |
| rate functions | as for one leg with the leg named in `proposeRate` (default fixed; adjustable per [CTR-TOK-0013](#CTR-TOK-0013)); one pending change per token; admin-only execution; `RateDecreaseWithDisabledLeg()` if a change lowers `C` while any leg is disabled |
| gasless unwrap (`mtxExecute`) | with the leg chosen by the signer; works on disabled legs |

**Transitional (BUILT, P1d).** One `WrappedToken` takes 1–8 legs with the encoding of §2.2; the guardian is optional at init.
`renounceRole(bit)` replaces `renounceGuardian()`/`renounceRateAdmin()` (`RoleNotContract(3, a)` for a non-contract rate role; SPECIFIED, [CTR-GOV-0038](../decisions/CTR-GOV-0038.md): only at holder level 2; level 1 accepts an `msig` too; level 0, the default, any holder); `rateAdmin()` and `guardian()` are gone (several holders: `hasRole`, `RoleGranted`/`RoleRevoked`).

Invariant and solvency: `C = Σ_i ⌊reserve_i·num_i/den_i⌋ ≥ totalSupply()` is the aggregate invariant; the one-leg
per-operation argument holds leg by leg. There is **no** per-leg invariant: the backing is pooled and redemption is
any-of.

**Depeg risk (disclosure text for issuers and holders).** At fixed nominal rates the token treats its underlyings as
equal. When one depegs (say USDT trades at 0.95 while the rate says 1:1), anyone can wrap the cheap asset and unwrap
a good one: the good reserves drain first and the remaining holders end up backed by the weakest asset. This is the
expected behaviour of an any-of wrapper, not a bug.

- The guardian's `disableWrap` stops new inflow of the depegged asset; it does **not** stop the exit into good legs
  (that would trap holders) and cannot restore drained legs.
- Holders carry the risk of the worst underlying in the set. More than that: **each leg's admin key can take the
  whole basket.** An upgradeable or compromised underlying that fakes a `transferFrom`/`balanceOf` delta mints
  without limit and drains every good leg in one transaction, before any guardian can react. Plus each underlying
  issuer's freeze power. The reserve composition is public (`legOf`) and the node/ERP should alert on composition
  drift.
- Issuers should list only assets they would accept at par, keep a guardian on call, and expect the composition to
  move toward the cheapest leg during stress. `disableWrap` can be front-run like any transaction, so the guardian
  should submit it privately (a private relay or a builder bundle).
- No re-enable: a mistaken disable is permanent for that leg. Holders lose nothing by it; the issuer creates a new
  token if the leg must come back.
- <a id="CTR-TOK-0019"></a>**CTR-TOK-0019** — **A shortfall on one leg does not stop wrapping into the others** (owner
  decision 2026-10-06; the reserve rule of [CTR-TOK-0005](#CTR-TOK-0005) is per leg).
  `wrap(A)` checks only leg A's `balanceOf ≥ reserve`. If leg B loses backing (a blacklist burn, a negative rebase, a
  confiscation), new deposits into A still mint at par into a pool that is now under-backed, and early exiters
  through A take the good assets those deposits brought. `disableWrap(B)` does not prevent this. The node/ERP should
  alert when any leg's `balanceOf < reserve` and the issuer should pause intake by communication; a wallet that shows
  a multi-underlying token should show the per-leg backing before a wrap. (Checking every leg on a multi `wrap` and
  `addReserve` — at most 8 `balanceOf`, as `executeRate` already does — was considered and not adopted.)

#### <a id="supply-caps"></a>2.2.2 Supply caps: `maxSupply`, `maxWrapSupply`, `totalWrapped`

BUILT (build 3zb + 3zc, branch `burner-wrap-caps`); UNAUDITED. The rule is
[CTR-GOV-0030](../decisions/CTR-GOV-0030.md); the design is
[`superpowers/specs/2026-11-13-burner-wrap-caps.md`](../superpowers/specs/2026-11-13-burner-wrap-caps.md) §3. On every
wrapped kind (1, 3, 5, 9, 11, 13), pure wraps and hybrids:

- **Two caps, one counter.** `maxSupply` stays the **total** cap of a hybrid (wraps and the minter's mints both count;
  0 = not a hybrid). `maxWrapSupply` bounds the units outstanding through wraps (0 = no wrap cap; a hybrid's wraps stay
  bound by `maxSupply`); `TokenConfig.maxWrapSupply` sets it at creation, `MaxWrapSupplyInvalid()` above a non-zero
  `maxSupply` (a Normal kind refuses a non-zero value, `ConfigFieldForOtherKind(5)`). `totalWrapped()` is the counter: every
  wrap adds the units it mints (a signature wrap's submitter fee part included), every unwrap subtracts the units it burns,
  saturating at 0 (a hybrid may unwrap minter-minted units). It lives in `WrappedLib` (`WrappedStorage`, appended): the
  wrap side in `wrap` / `wrapBySigUA`, the burn side in `payOut` / `payOutToUA` / `payOutTo`, each core call site passing
  the units it burnt. Paths that do not move it: `mint`, `mintToUA`, `mtxShield` / `mtxUnshield` (moves between the public
  balance and the pool), `addReserve`, transfers, fees, `rescue`, a rate change.
- **The wrap check.** After `minted` is known: `WrapDisabledFor` → `WrapPausedForRateChange` → the wrapper list → the pull →
  `WrapTooSmall` → `MaxSupplyExceeded` (hybrid) → `MaxWrapSupplyExceeded(totalWrapped + minted, maxWrapSupply)` → the
  wrap-limit windows ([CTR-TOK-0031](#CTR-TOK-0031)); both caps and the windows bind. A signature wrap checks in its quote and
  writes the counter after the leg's call, so no reader inside the leg sees `totalWrapped()` ahead of `totalSupply()`. The
  minter's `mint` is bound by `maxSupply` only.
- **The setters**, in the wrap module, admin-only, each with the chain word (owner O3):
  `setMaxSupply(uint256 newMaxSupply, bytes32 chainUid_)` (hybrids only) and
  `setMaxWrapSupply(uint256 newMaxWrapSupply, bytes32 chainUid_)` (every wrapped kind; 0 removes the wrap cap). Order:
  `NotAdmin`, then `ChainUidMismatch`, before any write ([CTR-GOV-0028](../decisions/CTR-GOV-0028.md)); then `FeatureNotSet(31)`
  unless bit 31 `SUPPLY_CAP_ADJUSTABLE` is set (unset at creation, or disabled one-way: both caps fixed for good); then the
  shape, at both calls: `setMaxSupply` needs the current and the new value non-zero (`MaxSupplyInvalid()`: a hybrid stays a
  hybrid, a pure wrap has no `maxSupply`).
- **Propose / apply** under the token's `grantDelay` (no new parameter), one pending per cap, both directions alike:
  `grantDelay == 0` applies at once; else the first call with a value **proposes** (`MaxSupplyProposed` /
  `MaxWrapSupplyProposed(by, value, eta)`, `lastProposedAt` written) and the same call again in `[eta, eta + grantDelay]`
  under the same admin generation **applies** (`MaxSupplySet` / `MaxWrapSupplySet(by, old, new)`); before `eta`
  `GrantNotReady(31, 0, eta)`. Another value replaces the pending and restarts the clock; past the window or after an admin
  change the pending is dead and the call proposes again (a landed setter transaction is a proposal or an apply: the event
  tells which). No cancel entry: propose the current value to replace an unwanted pending. To lower `maxSupply` under the
  current `maxWrapSupply`, lower `maxWrapSupply` first (both may be pending together).
- **Floors at the apply**, against the state then: `setMaxSupply` `newMaxSupply ≥ totalSupply()`
  (`MaxSupplyBelowSupply(maxSupply, totalSupply)`) and `≥ maxWrapSupply` when that is non-zero
  (`MaxSupplyBelowWrapCap(maxSupply, maxWrapSupply)`); `setMaxWrapSupply`, a non-zero value, `≥ totalWrapped()`
  (`MaxWrapSupplyBelowWrapped(maxWrapSupply, totalWrapped)`) and `≤ maxSupply` when that is non-zero
  (`MaxWrapSupplyAboveMaxSupply(maxWrapSupply, maxSupply)`).
- **A pending lower cap binds nothing before its apply** (owner O4). Consequence: a lower cap applies only if supply is still
  under it at the apply; anyone who wraps above the pending value before `eta` and holds through the window makes the apply
  revert, at the cost of locked capital only, and the minter's mint does the same to `maxSupply`. The admin's remedies with
  existing tools ([ops note](../node/ops.md#supply-caps)): on a hybrid with bit 25 a token-wide wrap limit (tightening the
  wrap side applies at once); with bit 26 the wrapper list (turning it on applies at once); revoking or narrowing the
  minter (at once), or `disableFeature(MINTABLE)`; on any wrapped kind with `WRAP_DISABLEABLE`, the guardian's one-way
  `disableWrap` of a leg. A pure wrap has no bits 25 / 26, so there only `disableWrap` answers.
- **Convention:** an uncapped hybrid uses `maxSupply = 2^256 − 1`.
- **Views:** `maxSupply()`, `maxWrapSupply()`, `totalWrapped()`, `reserveValue()` ([CTR-TOK-0005](#CTR-TOK-0005)),
  `pendingSupplyCaps() returns (pendingMaxSupply, maxSupplyEta, maxSupplyLive, pendingMaxWrapSupply, maxWrapSupplyEta,
  maxWrapSupplyLive)`; a `…Live` flag is false past the window, after an admin change, and whenever bit 31 is not set.
- **Router:** `mtxSetMaxSupply`, `mtxSetMaxWrapSupply` on `GovernanceRouter` (fee mode `NONE`, relayable at fee 0;
  `UASetMaxSupply(bytes32 from,address target,uint256 maxSupply,bytes32 chainUid,…)` and its twin); the propose and the
  apply are the same signed op sent twice (two nonces). Disabling bit 31: `mtxDisableFeature`.
- **Gas (measured, `test/wrap/WrapLimitsGas.t.sol`, regular gas under Amsterdam prices, EIP-8037 state gas apart):** every
  wrap of every wrapped kind +14.5 k (a cold read-modify-write of `totalWrapped` and a cold read of `maxWrapSupply`), every
  unwrap +12.5 k (the read-modify-write of `totalWrapped`); a token's first wrap adds the new slot's state gas. Both caps
  stay `uint256` in their own slots (the `2^256 − 1` convention), so the two reads are not packed.

## <a id="rates"></a>3. Rates

<a id="CTR-TOK-0004"></a>**CTR-TOK-0004** — A conversion rate is `(num, den)`, `uint96` each, `1 ≤ num, den < 2^96`,
meaning **wrapped raw units per underlying raw unit**. Every output rounds **down** (in the contract's favour):
`minted = ⌊in·num/den⌋`, `out = ⌊w·den/num⌋`, and unwrap burns only `⌈out·num/den⌉ ≤ w` (the holder keeps the dust).
Zero output reverts (`WrapTooSmall`, `UnwrapTooSmall`). Wrap dust (the part of `in` that mints less than one wrapped
unit, i.e. less than `⌈den/num⌉` raw underlying) stays in the reserve; `previewWrap` returns `(minted, used =
⌈minted·den/num⌉)` and clients round `in` down to `used`. Dust is lost to the reserve instead of to the holder, never
to a third party.

**Change (owner 2026-12-04; BUILT on branch `core-l0-t2`, UNAUDITED):** a wrap pulls only the multiple. Every wrap
through `WrappedLib` (`wrap`, `wrapToUA`, `mtxWrap`, the wrap-shield entries of `WRAPPED_ZETHER` and `WRAPPED_PQZ`, and
the signature wrap of [CTR-TOK-0020](#CTR-TOK-0020)) computes `used = ⌈⌊amount·num/den⌋·den/num⌉` (the `used` of
`previewWrap`: the least amount that mints `⌊amount·num/den⌋`; a multiple of `den` when `num = 1`, so with `num = 1`,
`den = 10^(D − d)`: `amount − amount mod 10^(D − d)`; for `num > 1` not a multiple of anything in general, e.g. rate
3/7, `amount = 1000`: `minted = 428`, `used = 999`) before any transfer and pulls `used`, never `amount`; the rest stays
with the sender. `used = 0` reverts `WrapTooSmall`
before any transfer. On the native leg `msg.value` must equal `used` (`NativeValueMismatch(value, used)`): a native wrap
of a non-multiple is refused, nothing is kept. The signature wrap fills the order for `used` (the order stays open for
the rest, which is below one wrap unit; a fill-or-kill order of a non-multiple is refused by the underlying,
`BelowMinFill`). Minted is unchanged, `⌊received·num/den⌋` of the measured delta. A fee-on-transfer underlying can still
leave less than one wrap unit in the reserve (the measured delta need not be a multiple): that remainder stays locked,
as before. When `num` does not divide `minted·den`, unwrapping all `minted` pays `⌊minted·den/num⌋ < used`: less than
one raw unit per such wrap stays in the reserve (rate 3/7: `used` 999, the full unwrap pays 998). Replaces "wrap dust
stays in the reserve" above, up to that sub-unit part, for every underlying that delivers what it is asked
(corrected 2026-12-05, Fable C-3: the earlier text said `used` is a multiple of `den/gcd(num, den)`, false for `num > 1`).
**Bound** (cx C-7, a stated limit, no code change): `used` is computed before the transfer from the nominal mint
`⌊amount·num/den⌋`, so an `amount` whose nominal mint does not fit 256 bits is refused before any transfer (`mulDiv`'s
overflow) even where a fee-on-transfer underlying would deliver little enough to fit; only at `num > den` with `amount`
near `2^256·den/num`.

`q = num/den` = wrapped raw units per underlying raw unit. Raising `q` means each wrapped unit redeems for **less**
underlying; lowering `q` means each wrapped unit redeems for **more**.

<a id="CTR-TOK-0005"></a>**CTR-TOK-0005** — Reserve accounting is internal: `reserve_i` changes only through `wrap`,
`unwrap`, `addReserve` (on `WRAPPED_ZETHER` also `mtxWrapShield` / `mtxUnshieldUnwrap`, no `Wrapped` /
`Unwrapped`). The solvency invariant is **`collateralValue() := Σ_i ⌊reserve_i·num_i/den_i⌋ ≥ totalSupply()`** (`+
totalShielded·shieldScale`, [CTR-ZTH-0044](zether.md#CTR-ZTH-0044)), plus `underlying_i.balanceOf(this) ≥ reserve_i` while
the underlying behaves. Wrap mints the **measured** balance delta; unwrap requires the balance to drop by exactly `out`
(`UnderlyingTransferMismatch`); wrap and `addReserve` refuse while `balanceOf < reserve_i` (`ReserveShortfall`); unwrap
never checks that, so exits stay open. Internal accounting keeps donations and rebases from moving the price.
On a hybrid, a wrapped token with `maxSupply ≠ 0` ([CTR-GOV-0012](../decisions/CTR-GOV-0012.md)), the solvency invariant is not claimed: `totalSupply() ≤ maxSupply` holds instead, `balanceOf_i ≥ reserve_i` stays, a mint adds no reserve, and `executeRate` runs every check but the supply comparison, so a rate may fall with no `addReserve`. Any unit redeems at the rate while the reserve lasts, first come. One cap binds every path that raises `totalSupply()` (`MaxSupplyExceeded`); a `RateDecreaseWithDisabledLeg` refusal stays. BUILT on branch `governance` (T9, `20620a1e`), on every `WRAPPED*` kind.
**The reserve view and the wrap counter** (BUILT, build 3zb + 3zc, branch `burner-wrap-caps`;
[CTR-GOV-0030](../decisions/CTR-GOV-0030.md)): `reserveValue()` is the owner's name for the sum `collateralValue()` already
returns (`Σ_i ⌊reserve_i·num_i/den_i⌋`, saturating; the same library function, `collateralValue()` kept), on every wrapped
kind; compare it with `totalSupply()` (on a hybrid it may be lower by design). The invariants gain three rows, on every
wrapped kind: `totalWrapped() ≤ totalSupply()` always; `totalWrapped() ≤ maxWrapSupply()` at every wrap when the cap is
non-zero; on a pure wrap `totalWrapped() == totalSupply()` exactly (every unit is born by a wrap and dies by an unwrap: the
positive control of every path of [supply caps](#supply-caps)).

<a id="CTR-TOK-0006"></a>**CTR-TOK-0006** — **Rate mode is the issuer's choice at creation:** `fixed` (default; no setter
exists) or `adjustable`. Adjustable: a `rateAdmin` that **has code** (the same `_isContract` as the allowance
lockdown; meant to be a multisig or timelock, which the contract cannot prove); propose → wait `rateDelay` (default
7 days, bounds [2 days, 30 days]) → **only the `rateAdmin` executes**, within a 7-day window (no third party can bundle
the execution with its own wraps); **one pending change per token**, and while it is pending **wrap is paused on
every leg** (unwrap stays open); each step ≤ `maxRateStepBps` (default 100 = 1 %, bounds [1, 1 000]); every execution
requires `balanceOf_i ≥ reserve_i` on every leg and `collateralValue() ≥ totalSupply()` afterwards, except on a hybrid ([CTR-TOK-0005](#CTR-TOK-0005)); balances never
change (no rebase). The rate role is granted and revoked by the owner and may be renounced by its holder; revoking or renouncing it leaves
the rate as it is, and only `disableFeature(RATE_ADJUSTABLE)` fixes the rate and cancels a pending change
([CTR-TOK-0022](#CTR-TOK-0022)). Delay and step are set once; the rate role is granted by the owner ([CTR-TOK-0022](#CTR-TOK-0022)). A holder who disagrees has at least `rateDelay` to unwrap at the old
rate, bound by `minOut`, and loses at most one step per delay.

One pending change per token (`PendingRate` in one slot). A change is **pending** from `proposeRate` until it is
executed, cancelled (also by `disableFeature(RATE_ADJUSTABLE)`; `renounceRole` leaves it), or its window (`eta + 7 days`) has passed; an expired change
counts as no change everywhere (`proposeRate`, `pendingRate()`, the wrap pause).

```
proposeRate(address u, uint96 num, uint96 den, bytes32 chainUid_)
                                                  // rateAdmin, then its chain word (CTR-GOV-0028's Change, SPECIFIED,
                                                  //   build 3zb + 3zc); nothing pending (RateChangePending); RateInvalid;
                                                  //   step bound against the current rate (RateStepTooLarge)
    eta = now + rateDelay; emit RateChangeProposed(u, oldNum, oldDen, num, den, eta)
cancelRate(bytes32 chainUid_)                     // rateAdmin, then its word; emit RateChangeCancelled(u)
executeRate(bytes32 chainUid_)                    // rateAdmin only, then its word; eta ≤ now ≤ eta + 7 days
                                                  //   (RateChangeNotReady / RateChangeExpired)
    every leg: U_i.balanceOf(this) ≥ reserve_i    // ReserveShortfall(u_i, balance, reserve) — no phantom reserve
    C' with the new rate, summed with early exit once ≥ totalSupply
    require C' ≥ totalSupply                       // RateChangeUndercollateralized(C', supply)
    Multi: a change that lowers C' while any leg is disabled ⇒ RateDecreaseWithDisabledLeg
    apply; delete pending; emit RateChanged(u, oldNum, oldDen, num, den)
renounceRole(3, chainUid_)                        // a holder gives up the role; the rate and a pending change stay
```

While a change is pending, `wrap` reverts `WrapPausedForRateChange(u)` **on every leg** of the token; unwrap (direct
and gasless, both with `minOut`) and `addReserve` stay open. The step bound is checked once, at proposal: the
current rate cannot change while a change is pending. Step bound, exact in integers (`uint96` inputs keep every
product below 2^207):

```
|num'·den − num·den'| · 10_000 ≤ num·den' · maxRateStepBps          // RateStepTooLarge
```

Fixed-rate tokens have no pending storage in use and every function above reverts `RateFixed()`.

| Direction | Effect on holders | Solvency | Control |
|---|---|---|---|
| Raise `q` | Redemption value of every outstanding unit falls by ≤ one step (dilution). New wrappers get more units per underlying. | `C` rises: always solvent. The extra backing stays in the reserve; nobody can withdraw it. | Timelock: every holder sees `RateChangeProposed` and can unwrap at the old rate for `rateDelay`, bound by `minOut`. |
| Lower `q` | Redemption value rises. | `C` falls: could go below `totalSupply` (insolvency = a run where the last holders get nothing). | `executeRate` refuses phantom reserve and reverts `RateChangeUndercollateralized(C', supply)` unless `C' ≥ totalSupply`. The issuer funds it first with `addReserve`. |

Consequences, stated for issuers and holders:

1. A fixed-rate token has no admin and its redemption price never moves. This is the default and the only form the
   catalogue templates offer without an explicit opt-in.
2. An adjustable token's worst case for a holder who never reacts: one step of dilution per `rateDelay`, so after a
   year the redemption value can be `(1 + maxRateStepBps/10⁴)^−(365 days / rateDelay)` of the start: ≈ 59 % at the
   defaults (1 % per 7 days), ≈ 0 at the bounds (10 % per 2 days). Wallets compute it from the token's actual
   parameters and show `rateAdjustable()` as a warning; issuers who promise a stable value should not choose
   `adjustable`.
3. Insolvency through a rate change is impossible (real balances and `C' ≥ totalSupply` checked at execution);
   insolvency through a failing underlying is not preventable by any rate rule.
4. `rateAdmin` must have code; that proves only that it is not an EOA. A forwarder owned by one key passes, so
   wallets must not call it a multisig or a timelock unless they verified it.
5. Only the admin executes. A third party cannot bundle `executeRate` with its own wraps and unwraps in one
   transaction; the admin itself could (it controls the execution), which is one more reason to use a multisig.
6. Rounding never favours the caller ([CTR-TOK-0004](#CTR-TOK-0004)), so repeated wrap/unwrap cycles cannot extract
   value at any rate.
7. Nobody can wrap at a rate that is about to change: wrap is paused on every leg for the whole window, while holders
   keep the unwrap exit at the current rate (`minOut` protects intents that land late).

<a id="CTR-TOK-0013"></a>**CTR-TOK-0013** — **Multi-underlying rates may be adjustable per leg**: issuer option at
creation, default **off**, the same timelock as [CTR-TOK-0006](#CTR-TOK-0006) (admin-only execution, one pending change per
token, wrap paused on **all** legs while it is pending, `minOut` on every unwrap). Changing one leg's `q_i` changes
the price of that leg against every other leg, in either direction: a raise makes wrapping `i` and redeeming another
leg profitable; a decrease makes wrapping another leg and redeeming `i` profitable. The guards remove the front-run
at the old rate (no leg can be wrapped while a change is pending) and the third-party flash bundle around the
execution (only the admin executes). They do **not** remove the value shift itself: once a change has landed, a leg
priced off its market value is an arbitrage from the next transaction on, and holders who exit through different legs
end up with different value. A per-leg share cap (`maxLegShareBps`) was rejected: anyone could switch it off or trip
it atomically with a flash loan. Recommendation: fixed rates, or a multisig/timelocked `rateAdmin` that only moves
legs toward their market value.

Residual risk, stated plainly (this text goes into the wizard and wallet disclosure):

1. **A per-leg rate change moves value between holders.** After a change to `q_i`, a unit redeemed through leg `i` is
   worth a different amount of market value than a unit redeemed through another leg. If the new rate is off the
   market price, arbitrageurs wrap the leg that is now cheap and redeem the leg that is now dear, starting in the
   transaction after the execution, until that leg's reserve is gone or the guardian disables wrap. Holders who exit
   through the dear leg first gain; holders left with the cheap leg lose. A decrease that the issuer funded with
   `addReserve` can be captured the same way (wrap another leg, redeem `i`).
2. **What the guards remove:** nobody can wrap at the old rate while a change is pending (all legs paused), nobody but
   the admin can execute (no third-party flash bundle of wrap → execute → unwrap), and every unwrap carries `minOut`.
   So there is no front-run of a pending change and no same-transaction drain around the execution by a third party.
3. **What they do not remove:** the shift in item 1, and the admin's own ability to order its execution with its own
   trades. A change moved **toward** a leg's market value removes an existing arbitrage instead of creating one; only
   such changes are safe.
4. A rate admin can keep wrap paused on the whole token for long periods by proposing changes back to back. That
   denies new wraps (never exits) and is visible on chain.
5. **Recommendation:** keep multi rates fixed (the default). If an issuer needs adjustable legs, the `rateAdmin`
   should be a multisig behind a timelock that only re-pegs legs toward their market value; wallets show the rate
   admin and every pending change. The depeg disclosure above still applies.

<a id="CTR-TOK-0008"></a>**CTR-TOK-0008** — **Decimals are display only.** `decimals()` of every token is the issuer's
choice at creation; rates are in raw units, so `1 human unit of U_i = num_i/den_i × 10^(D − d_i)` wrapped human
units (human rate = `num/den × 10^(D − d_i)`) (`D` = wrapper decimals, `d_i` = underlying decimals, snapshot at init). Underlyings without a readable
`decimals()` are refused (`DecimalsUnreadable`), because a UI could not show the human rate.

Examples (wrapper `D = 18`):

| Underlying | `d_i` | Intended human rate | `num` / `den` |
|---|---|---|---|
| xDAI / WXDAI | 18 | 1 : 1 | 1 / 1 |
| USDC, USDT | 6 | 1 : 1 | 10^12 / 1 |
| loyalty: 1 USDC → 100 points (`D = 0`) | 6 | 1 : 100 | 1 / 10^4 |

With integer rates (`den = 1`) wrap has no rounding; unwrap pays `⌊w/10^12⌋` and burns a multiple of `10^12`, the
holder keeps the rest. The wizard computes `num/den` from the human rate and the two decimals and shows the result
back; it refuses a rate whose `num` or `den` reaches 2^96. For wraps it rounds the amount down to `used` from
`previewWrap` (the least amount that mints the same; since CTR-TOK-0004's Change the contract pulls only `used`), so
no wrap leaves a whole wrap unit of dust in the reserve: in the loyalty row,
wrapping 15 000 raw would mint 1 point and leave 5 000 raw behind. Minimum amounts: only the zero-output rule;
anything else (minimum ticket sizes) is the issuer's front-end policy — on chain it would only block small exits.

<a id="CTR-TOK-0011"></a>**CTR-TOK-0011** — **Unsupported underlyings.** Fee-on-transfer underlyings: inbound is handled
(measured delta), outbound must be exact; sender-pays fee designs revert on unwrap and are therefore **unsupported**
(the UI refuses them). Rebasing underlyings are **unsupported**: a positive rebase is a locked donation; a negative
rebase stops wrap ([CTR-TOK-0005](#CTR-TOK-0005)) and leaves a first-come exit. The contract cannot detect an unsupported
underlying at creation; an unsupported underlying can lock or socialise a loss.

| Underlying behaviour | Effect | Handling |
|---|---|---|
| Fee on transfer, charged from the amount | wrap credits what arrived; unwrap recipient gets `out − fee` | supported; UI discloses |
| Fee charged to the sender on top (incl. HTS fractional fee with `netOfTransfers`) | unwrap reverts `UnderlyingTransferMismatch` ⇒ that reserve is stuck | **unsupported**; UI refuses (the SDK's refusal of every deposit under the client's record: [PWR-0015](../superpowers/specs/2026-12-04-public-wraps.md#public-wraps-fee-on-top), SPECIFIED); Hedera init refuses ([NET-HED-0014](../networks/hedera.md#NET-HED-0014)) |
| Positive rebase / donation | `balance > reserve` | excess locked; harmless. On a token with bit 17 `RESCUABLE` it is not locked: `rescue` pays it to `rescueTo` (on a public wrap anyone calls it and it goes to the `RescueVault`, so a rebasing underlying's yield leaves the holders; [PWR-0010](../superpowers/specs/2026-12-04-public-wraps.md#PWR-0010)) |
| Negative rebase, confiscation, blacklist burn | `balance < reserve` | wrap and `addReserve` refuse (`ReserveShortfall`); unwrap stays first-come until the balance runs out |
| Underlying blacklists the wrapper | unwrap of that leg reverts in the underlying | multi: holders exit through other legs; single: stuck until lifted — disclosure |
| Upgradeable underlying (USDC, USDT) | behaviour can change after creation | disclosure; node alert on an implementation `EXTCODEHASH` change |
| Hooks (ERC-777) | reentrancy | contract-wide transient guard |

**Gasless wrap.** A holder of an **outside** underlying (USDT, DAI) approves the wrapper once on that underlying (an
EOA may approve a contract on a token SCaaS does not control) and wraps gaslessly with `mtxExecute(wrap(…))`; the
`ABSOLUTE` fee is paid from the minted units ([CTR-MTX-0020](metatx.md#CTR-MTX-0020)). A holder of a **SCaaS** underlying
cannot approve anything ([CTR-TOK-0001](#CTR-TOK-0001)) and wraps by signature:

<a id="CTR-TOK-0020"></a>**CTR-TOK-0020** — **Signature wrap of a SCaaS underlying** (owner). The holder signs a
`WrapOrder` (typed-signing C6, TS-D19: the 12 fields of the `TradeOrder` of [CTR-DEX-0013](dex.md#CTR-DEX-0013) with `receiveToken → wrappedToken`, `receiveAmount → minMinted` and `dex` dropped, since the wrapper pulls for itself) in the **underlying's** domain with `wrappedToken` = the wrapper, `minMinted` = the minimum it accepts to receive (its `minOut`), `minFill = amount`, `fee` = the
relayer's rate. Until C6 the same order was a `TradeOrder` with `dex == receiveToken` = the wrapper; the underlying's order digest now hashes exactly such an order as `WrapOrder`, every other as `TradeOrder` (`TradeLib.orderHash`), and the `pulled` key stays that digest. **BUILT on `WrappedToken` (P2a; named `mtxWrapOrder` since C6)**, inherited by `WrappedZetherToken` (P3) and `WrappedPqzToken`. They expose

```solidity
function mtxWrapOrder(address underlying, WrapOrder calldata o, bytes calldata sig) external nonReentrant returns (uint256 minted);
function uaWrapOrder(address underlying, UAWrapOrder calldata o, UASig calldata auth) external nonReentrant returns (uint256 minted);
```

1. `address(0)` ⇒ `NativeNotGasless()` (checked first); resolve the leg: `_legOf(underlying)` (both `WRAPPED*` kinds), which refuses an
   unknown "underlying" whose `mtxTrade` could be a no-op (built: `UnknownUnderlying(u)`, controller ruling, pending the owner); require `wrapEnabled`, no pending
   rate change and no reserve shortfall;
2. require `o.wrappedToken == address(this)` (`WrapOrderInvalid`); the relayer binding is the underlying's (`submitter` = `msg.sender`, `WrongRelayer`; controller ruling, pending the owner: the wrapper does not repeat it); `o.receiveAmount` is gross, the holder receives `minted − wrapFee`;
3. quote `minted = ⌊o.amount · num / den⌋` and `wrapFee = ⌈minted · o.fee / 10⁶⌉`
   ([CTR-DEX-0011](dex.md#CTR-DEX-0011) rounding; `fee = 0` ⇒ 0);
4. call `underlying.mtxTrade(o, sig, TradeFill(used, minted, wrapFee, msg.sender))` with `used = ⌈minted·den/num⌉ ≤
   o.amount` ([CTR-TOK-0004](#CTR-TOK-0004)'s Change: the order is filled for `used`, and stays open for the rest) — the underlying checks the
   signature, that the wrapper is `o.dex`, the price `amount·receiveAmount ≤ minted·amount` and the fee bound, and moves
   the funds **only into the wrapper** ([CTR-DEX-0015](dex.md#CTR-DEX-0015));
5. require `received == used` (balance delta, as the direct wrap; else `WrapReceivedMismatch(expected, received)`), record the reserve, mint `minted − wrapFee` to `destination` (or `from`) and `wrapFee` to `msg.sender`,
   the submitting relayer — the order's `fee` is how a gasless wrap pays its relayer; emit
   `Wrapped(destination or from, u, received, minted − wrapFee)`: the credited party and what it got (review W-Q,
   2026-10-19; before, `from` and the gross `minted`).

No allowance; only the named wrapper can pull, and only at the signed minimum. The call to the underlying is a wrap
talking to its underlying, as the direct wrap's pull is, not the meta-tx pipeline calling out. `mtxWrapOrder` is not
allowlisted, so never a self-call; the submitter may be any address, an EOA relayer included; the node runs it as a metatx-job entry point.
Clients refuse by default to build or sign such an order when `dex` is not a registered wrapper of that underlying
([CTR-DEX-0019](dex.md#CTR-DEX-0019)).

**`uaWrapOrder`** (owner 2026-10-13, as `uaWrap`; BUILT, UA-5b; renamed and typed in C6): `uaWrapOrder(address u, UAWrapOrder o, UASig auth)` is `mtxWrapOrder` with
the holder's `UAWrapOrder` (the `UATradeOrder` of [CTR-DEX-0025](dex.md#CTR-DEX-0025) in the same wrap form) pulled by the underlying's `uaTrade`; the underlying must
be a SCaaS ledger token (`UALegNotLedger(u)`); `minted − wrapFee` goes to `o.destination` (0 ⇒ `o.from`), a derived id
by `_uaMint`, a native one by `_mint`; event `UAWrapped(bytes32 indexed to, address indexed u, uint256 received,
uint256 minted)` only (no `Wrapped`), with the credited id (`destination` or `from`) and `minted − wrapFee` (review
W-Q, 2026-10-19); the leg check is ERC-165 on `IUALedger`, before the pull; the fee goes to
`msg.sender`; not allowlisted (`test/ua/UAWrap.t.sol`). A wrap order is cancelled by `CancelWrapOrder(WrapOrder order)` / `CancelUAWrapOrder`, nested ([CTR-DEX-0002](dex.md#CTR-DEX-0002)); the client sends it through `mtxCancelOrder` / `uaCancelOrder` in the order's `TradeOrder` form. A native holder uses it to wrap straight into its UA. A holder of an outside underlying wraps into a
UA with `wrapToUA`, and unwraps a SCaaS ledger leg straight into a UA with `unwrapToUA` (both BUILT, UA-5a;
([CTR-UA-0028](accounts.md#CTR-UA-0028)).

**Named entries of the wrap, unwrap, burn and reserve operations** (typed-signing C2; [CTR-MTX-0028](metatx.md#CTR-MTX-0028)). Each gets its own struct and entry, signed in the token's domain: `CancelNonce`, `Burn` / `UABurn` (`mtxBurn(Envelope, amount, sig)`, `uaBurn`), `Wrap` (`mtxWrap`, the one-leg `wrap(uint256)`), `WrapLeg`, `WrapToUA`, `AddReserve`, `Unwrap` / `UAUnwrap` (`mtxUnwrap(Envelope, wrapped, recipient, minOut, sig)`), `UnwrapLeg` / `UAUnwrapLeg` (with `underlying`), `UnwrapToUA` / `UAUnwrapToUA`. Fee classes are the allowlist's: an amount class over `wrapped` on the unwrap entries, absolute on wrap and `addReserve`. A wrap or unwrap runs exactly as the direct call by `from`; `mtxWrapShield` with the native coin stays unrelayable ([CTR-MTX-0019](metatx.md#CTR-MTX-0019)). The flat `uaUnwrap(bytes32 from, …)` overload went to `legacy/typed-signing/` (owner 2026-11-01); the named `uaUnwrap(UAEnvelope, …, UASig)` replaces it.

## 4. Features

<a id="CTR-TOK-0010"></a>**CTR-TOK-0010** — "No one alters a deployed token" holds with only visible exceptions: the feature flags are
fixed at creation ([CTR-TOK-0022](#CTR-TOK-0022)) and the roles are held by the accounts the owner granted them to; an owner
can give everything up. The factory and its admin have no power over any token, and no role can mint into a shielded
balance, move balances (except under `FORCE` or `MODERATE`, on public balances, chosen at creation), touch reserves, pause unwrap or add or remove an
underlying. A role can mint only under `MINTABLE`; a hybrid's issuer mints unbacked units under `maxSupply` ([CTR-GOV-0012](../decisions/CTR-GOV-0012.md)).

<a id="CTR-TOK-0022"></a>**CTR-TOK-0022** — **Features are flags chosen at creation.** `features` and `lockedFeatures` are
two immutable words written by `initialize`, with `lockedFeatures ⊆ features`. Per flag the creator chooses **locked**
(exists forever) or **disableable** (the owner may clear it once, never set it again). Roles and the owner are not
immutable: see the administration bullet below.

| Bit | Flag | Holder | Valid kinds | Meaning |
|---|---|---|---|---|
| 0 | `PAYABLE` | — | all | `IERC20Payment` works (`mtxPay`, `payWithFee`, `payLane`, `PaymentSettled`); **default off**; immutable (no role). `MetaTransfer` is never gated (`PaymentSettled` is also emitted by any `MetaTransfer` with `entryRef ≠ 0`, whatever the flag; the flag gates `mtxPay`, `payWithFee`, `mtxPayWithPayeeFee` and `supportsInterface(IERC20Payment)`) |
| 1 | `MINTABLE` | `minter` | `NORMAL*`, `WRAPPED*` as a hybrid (under `maxSupply`, [CTR-GOV-0012](../decisions/CTR-GOV-0012.md)) | `mint` to a public balance (a minter never mints into a shielded balance) |
| 2 | `BURNABLE` | — (holder) | `NORMAL*` | holder `burn` of its public balance; exclusive with bit 30 |
| 3 | `RATE_ADJUSTABLE` | `rateAdmin` (contract; SPECIFIED, [CTR-GOV-0038](../decisions/CTR-GOV-0038.md): any holder, narrowed by the contract's holder level) | `WRAPPED*` | rate change with timelock; off ⇒ rates fixed at creation |
| 4 | `WRAP_DISABLEABLE` | `guardian` | `WRAPPED*` | disable wrap per leg, one-way |
| 5 | `FREEZE` | contract | regulated implementations ([CTR-AS-0017](asset-suite.md#CTR-AS-0017)) | as [CTR-AS-0005](asset-suite.md#CTR-AS-0005) |
| 6 | `FORCE` | contract | regulated implementations | forced transfer on a recorded order ([CTR-AS-0004](asset-suite.md#CTR-AS-0004)); public balances only |
| 7 | `PAUSE` | contract | regulated implementations | as [CTR-AS-0006](asset-suite.md#CTR-AS-0006) |
| 8 | `ALLOWLIST` | none, parameters | regulated implementations, not the confidential kinds | a receiver must hold `requiredFlags` in a `ComplianceRegistry` ([CTR-AS-0007](asset-suite.md#CTR-AS-0007)) |
| 9 | `DENYLIST` | none, parameters | regulated implementations | a receiver must hold none of `deniedFlags` in that registry ([CTR-AS-0007](asset-suite.md#CTR-AS-0007)) |
| 17 | `RESCUABLE` | none, `rescueTo` | all token kinds | anyone's `rescue(asset)` moves what the token does not owe to the immutable `rescueTo` ([CTR-GOV-0006](../decisions/CTR-GOV-0006.md)); set at creation, always locked; `rescueTo` only with it, 0 there the constant dev address, a `RescueVault` ([CTR-GOV-0025](../decisions/CTR-GOV-0025.md)) |
| 21 | `MODERATE` | contract | regulated implementations; re-scoped by the owner 2026-11-05 to other hierarchical moderation, TBD, no body | — |
| 22 | `OPERATOR_TRANSFER` | any (an EOA, a single-key UA, an `msig`, a contract); each holder's grant `WHOLE` or `LIMITED` | regulated kinds 8–13 only; a plain kind refuses it (`FeatureInvalidForKind`); BUILT: `RegulatedLib.operatorTransfer`, `test/as/OperatorTransfer.t.sol`, `test/as/confidential/{Pqz,Zether}Operator.t.sol` | `operatorTransfer(from, to, amount, ref, chainUid_)`: moves public units with no record, the CTR-GOV-0008 refusals ([CTR-GOV-0020](../decisions/CTR-GOV-0020.md), [CTR-GOV-0013](../decisions/CTR-GOV-0013.md)) |
| 24 | `PQZ_PROOF` | any holder (`roles.issuer` on a plain PQZ kind takes this bit alone) | the PQZ kinds 4, 5, 12, 13 | `setProofStore(uint8 next, bytes32 chainUid_)`: the token's proof storage mode NONE / LOG, from the next debit; disabling the bit freezes the mode ([CTR-PQZ-0035](pq-zero-knowledge.md#CTR-PQZ-0035), [CTR-GOV-0022](../decisions/CTR-GOV-0022.md); BUILT, group 3h T61; the chain word: BUILT, build 3zb + 3zc) |
| 30 | `BURNER` | any (an EOA, a single-key UA, an `msig`, a contract); `roles.burner` the seat at creation; each grant `WHOLE` or `LIMITED`, scalar = the amount burnt | the Normal kinds 0, 2, 4, 8, 10, 12; a wrapped kind refuses it (`FeatureInvalidForKind`, `roles.burner` `NoSuchRole(30)`) | only a holder `burn`s, its own balance, within its grant; exclusive with bit 2 at creation (`FeatureConflict(30, 2)`), never enabled later, disableable one-way (every burn stops). BUILT, build 3zb + 3zc ([CTR-GOV-0029](../decisions/CTR-GOV-0029.md)) |
| 31 | `SUPPLY_CAP_ADJUSTABLE` | none (a capability) | the wrapped kinds 1, 3, 5, 9, 11, 13 | the admin may change `maxSupply` (a hybrid) and `maxWrapSupply` after `grantDelay` ([supply caps](#supply-caps)); unset or disabled (one-way): both caps fixed for good; never enabled later. BUILT, build 3zb + 3zc ([CTR-GOV-0030](../decisions/CTR-GOV-0030.md)) |

The bits are the one table of [CTR-GOV-0010](../decisions/CTR-GOV-0010.md): bits 0–127 belong to SCaaS, with the same meaning on every SCaaS contract (bits 11 `LISTING` and 12 `FEE_ROUTING` are the DEX's, [CTR-DEX-0003](dex.md#CTR-DEX-0003)); bits 128–255 belong to an application, labelled by its `bitLabel(bit)`; no band is refused, and a contract's `_validBits()` is the only check. `smartcontracts/vectors/governance/governance_bits.json` holds each SCaaS bit's name, type and disclosure sentence, read by every client (BUILT on branch `governance`, T14, `7887a712`).

- **Administration: one `admin`, in `GovernanceBase`** ([CTR-GOV-0001](../decisions/CTR-GOV-0001.md)). Each token has one `admin` (the former `owner`, [CTR-GOV-0023](../decisions/CTR-GOV-0023.md)), a UA id (`bytes32`: a native account's padded address, or a derived UA's registered id); 0 at creation means no administration ever, and `initialize` refuses a holder on an unlocked bit in that case. The admin can (each entry with a trailing `chainUid_`, the token's own chain word, [CTR-GOV-0028](../decisions/CTR-GOV-0028.md)): `grantRole(bit, account, chainUid_)` and `setGrant(bit, holder, terms, chainUid_)`, in two calls within `[eta, eta + grantDelay]` when they add a holder or widen anything (the pending binds a `termsHash` the confirm must match), at once when `grantDelay` is 0 or they narrow ([CTR-GOV-0004](../decisions/CTR-GOV-0004.md)); `cancelGrant(bit, account, chainUid_)`, which deletes a pending; `revokeRole(bit, account, chainUid_)`, at once, which deletes one too; `disableFeature(bit, chainUid_)`, one-way, only for a flag not in `lockedFeatures` (reverts `FeatureLocked(bit)`; `FeatureNotSet(bit)` when already clear); two-step `transferAdmin(newAdmin, chainUid_)`, not delayed ([CTR-GOV-0027](../decisions/CTR-GOV-0027.md)); `renounceAdmin(chainUid_)`, after which the admin is 0 for ever (the admin first, `NotAdmin`, then `chainUid_` the token's own chain word, `ChainUidMismatch(expected, got)`: a native admin's direct renounce made for a sibling with the same chain id is void; owner 2026-11-12, Fable recheck-2 P3-1; its router op `mtxRenounceAdmin` signs and forwards the word). **`renounceAdmin` reverts while a bit that is not locked has a live root** (`OwnerHasHolders(bit)`): revoke them first, an expired root included ([CTR-GOV-0002](../decisions/CTR-GOV-0002.md)). A locked bit's holders survive it, and can add nobody. **The chain word on every admin entry** ([CTR-GOV-0028](../decisions/CTR-GOV-0028.md), owner 2026-11-13; BUILT on branch `ua-mtx-fix3-chainuid`, UNAUDITED): an admin-only entry (`grantRole`, `disableFeature`, `enableFeature` of 8-13, `pqzCancelVerifier`, `pqzRevokeVerifier`) refuses a stranger `NotAdmin`, then a word that is not the token's `ChainUidMismatch(expected, got)`, before any write; an entry a holder, a grantor or a proposer may call too (`setGrant`, `revokeRole`, `cancelGrant`, and `pqzSetVerifier` / `setVerifierFee` whose confirm checks the proposer) checks the admin's word before any write and another caller's after its own checks, the call reverting whole; so a native admin's direct admin call made for a sibling with the same chain id is void. A holder's own `renounceRole(bit, chainUid_)` checks the word too, before any write (a caller without the bit `MissingRole` first; owner 2026-11-13, renounceRole carries the chain word too). `acceptAdmin` takes no word (the pending is set only by a word-checked `transferAdmin`). The router's ops sign the word as their last field and forward it. **Every direct entry a role holder calls carries the word too** ([CTR-GOV-0028](../decisions/CTR-GOV-0028.md)'s Change, owner 2026-11-13; BUILT, build 3zb + 3zc): `mint`, `mintToUA`, `disableWrap`, `proposeRate`, `cancelRate`, `executeRate`, `setWrapMember`, the regulated powers, `setProofStore` and the DEX's four powers take a trailing `chainUid_`; a stranger keeps today's refusal by name, a holder with another word gets `ChainUidMismatch` before any write and before its grant is debited (`GovernanceBaseCore._holderOnChain`). `burn` in `BURNER` mode and the `REDEEMER` unwraps stay without (own-balance entries). A holder performs the flag's actions, within its `Grant` if limited, and may `renounceRole(bit, chainUid_)`. The admin only administers: it acts on a flag only if it holds the role. `PAYABLE`, `BURNABLE` and `RESCUABLE` have no holder and are always locked. `hasRole` means listed, not able to act. Events: `RoleGranted` / `RoleRevoked`, `GrantProposed`, `GrantCancelled`, `GrantSet`, `GrantUsed`, `FeatureDisabled(bit, by)`, the admin events, every identity a `bytes32`. **Who is calling:** the token reads `_govSubject()`: the native id of `msg.sender`, or, when `msg.sender` is the chain's `GovernanceRouter` (the release's `GOV_ROUTER` immutable), the UA the router authenticated for that call. No governance operation has an `mtx*` or `ua*` entry on the token; a derived UA, a PQ key or an `msig`, or a gas-less admin, signs it at the router, relayed at fee 0 ([CTR-GOV-0015](../decisions/CTR-GOV-0015.md)). In production the admin or a holder is a Safe, a multisig, or a UA through the router. BUILT on branch `governance` (T3 `7825361b`, T5 `7d0c6a86`, T6 `ead16677`, T7 `c2525e28`, T10b `ac29de05`, T11 `ea9f4e9d`).
- **Validation in the token**, in `initialize` through `GovernanceLib` (the factory only forwards; `createTokenUnregistered`
  lets anyone bring an implementation, so the token is the one authority): each flag valid for the kind
  (`FeatureInvalidForKind(bit)`); `lockedFeatures ⊆ features` (`LockedNotSubset()`); a role holder in `roles` only for a
  set flag (`RoleWithoutFeature(bit)`); contract-only roles are native ids with code (`RoleNotContract`; SPECIFIED, [CTR-GOV-0038](../decisions/CTR-GOV-0038.md): no role is contract-only, any holder, narrowed by the contract's holder level); `UA_POOL`, `SHIELD_POOL` and 0 refused as admin and holder (`AdminAccountPool`, `RoleAccountPool`, `RoleAccountZero`); `grantDelay ≤ 30 days` (`GrantDelayTooLong`); `RESCUABLE` iff `rescueTo ≠ 0`, never the token or a pool (`RescueConfigInvalid`); on `WRAPPED*` `MINTABLE` iff `maxSupply ≠ 0`; `BURNABLE` and `BURNER` not both (`FeatureConflict(30, 2)`, BUILT, build 3zb + 3zc); `roles.burner` only with bit 30; `roles.issuer` and `roles.compliance` refused (`RoleWithoutFeature(5)`, `RoleWithoutFeature(10)`). Roles may also be granted later by the owner.
- **Views:** `features()`, `lockedFeatures()`, `validBits()`, `admin()`, `pendingAdmin()` (each a `bytes32`), `hasRole(bit, account)`, `holderCount(bit)`, `grantOf(bit, holder)`, `grantDelay()`, `pendingGrant(bit, account)`, `lastProposedAt()`, `bitLabel(bit)`, `rescueTo()`, `maxSupply()` (`WRAPPED*`), and on `WRAPPED*` `maxWrapSupply()`, `totalWrapped()`, `reserveValue()`, `pendingSupplyCaps()` ([supply caps](#supply-caps), SPECIFIED), `kind()`, `version()`.
  `supportsInterface(IERC20Payment)` is true iff `PAYABLE` is set. `rateAdjustable()` and the role holders stay public so
  wallets and indexers flag them. (The wrap pause during a pending rate change is a consequence of that change, not a
  separate power.)
- **The regulated controls are flags 5–9** ([CTR-AS-0017](asset-suite.md#CTR-AS-0017)); their rules (caps, cooldowns, orders, the receiver check, the shape-step plus `_update` check) are
  unchanged and will live in `GovernanceLib` and the regulated release's libraries. A token with none of the flags is fully permissionless. No kind of this release takes one: `NORMAL` and `WRAPPED` refuse
  flags 5–9 with `FeatureNotBuilt`, the confidential kinds with `FeatureInvalidForKind`; that is the built state, not a permanent rule ([CTR-GOV-0003](../decisions/CTR-GOV-0003.md), [CTR-GOV-0017](../decisions/CTR-GOV-0017.md)). The regulated implementations are BUILT (kinds 8–13, `src/regulated/`; `test/as/`, `test/as/confidential/`).
- Flags valid on confidential kinds: `PAYABLE`, `RESCUABLE`; `MINTABLE`/`BURNABLE` or `BURNER` (`NORMAL_ZETHER`, `NORMAL_PQZ`); `MINTABLE` as a hybrid, `RATE_ADJUSTABLE`/
  `WRAP_DISABLEABLE`, `SUPPLY_CAP_ADJUSTABLE` (`WRAPPED_ZETHER`, `WRAPPED_PQZ`) (each kind's `_validBits()`; bits 30, 31 BUILT, build 3zb + 3zc).
  On these kinds the `R_BURN` / `ZetherBurn` unshield is not a burn and is not gated by `BURNER` ([CTR-GOV-0029](../decisions/CTR-GOV-0029.md)).

<a id="permissionless-vs-controlled"></a>

| | No regulated flag | Any of flags 5–9 (a regulated implementation, kinds 8–13, BUILT) |
|---|---|---|
| Admin powers | None beyond the creation-time flags 1, 3, 4 (and `RESCUABLE`, which moves only what the token does not owe): no pause, blacklist, freeze, confiscation | The flags chosen at creation; a flag can only be disabled later (where not locked), never set; no regulated flag mints, changes a rate or touches the reserve |
| Use | Loyalty, internal units, B2B settlement tokens, wrapped stablecoins | Central-bank digital currency, licensed stablecoins, digital securities and bonds, real-world-asset claims |
| Guarantee | "Your key, your funds": neither the issuer nor the factory can touch balances | Due-process intervention against a recorded order, permanently evidenced on chain; mandatory disclosure (`termsHash`) |

**Transitional (BUILT, P1c; `GovernanceBase` on branch `governance`).** Every token kind has the flags, the owner and the roles in `GovernanceBase` (`GovernanceLib`, namespace `scaas.governance`; functions, events and errors in `IGovernance`, which replaced `ITokenAdmin` with every name kept, including `RoleAccountZero(uint8)`); flags 5–9 are refused
as above until the regulated implementations are built. `WRAPPED*` uses the same roles for `MINTABLE` (a hybrid's minter),
`RATE_ADJUSTABLE` (rate role, contract only; SPECIFIED, [CTR-GOV-0038](../decisions/CTR-GOV-0038.md): the holder by the contract's holder level) and `WRAP_DISABLEABLE` (guardian); `disableFeature(RATE_ADJUSTABLE)` also cancels a pending change. Every governed contract's non-view selector is classified in `test/vectors/selector_audit/` (T13, `d8f2e492`). The `AdminLib` / `ITokenAdmin` from before the governance build are in `smartcontracts/evm/legacy/governance/`.

## 5. Allowance lockdown

<a id="CTR-TOK-0001"></a>**CTR-TOK-0001** — **Only a contract may call `approve`, an `approve`/allowance spender must be a
contract, and only a contract may call `transferFrom`. An EOA never holds or grants an allowance on a SCaaS token** —
directly, through `mtxExecute` (`approve` is in no allowlist, [CTR-MTX-0019](metatx.md#CTR-MTX-0019)), or by any permit.
Nor does a Universal Account, on any `ua*` path ([CTR-UA-0027](accounts.md#CTR-UA-0027): no `uaApprove`; its pulls are
signed `UATradeOrder`s). A user provides AMM liquidity by a signed `LiquidityOrder` ([CTR-DEX-0030](dex.md#CTR-DEX-0030)),
never an allowance.
Enforced in the token code of every family (owner). The caller is `_msgSender()`, equal to `msg.sender` because
`approve` is never a self-call. Allowance-like grants obey the same rule: a `TradeOrder` names its executor `dex`,
which must be a contract (`mtxTrade` checks `msg.sender == o.dex` and `_isContract(o.dex)`), so signing `dex` = an EOA
grants nothing; that `dex` is a contract and nothing more is an owner-accepted residual risk
([CTR-DEX-0019](dex.md#CTR-DEX-0019)). `extcodesize` alone decides wrongly in three cases (which is why a simple `isEOA`
check was dropped); the rule handles each one explicitly:

| Case | `code.length` | Treated as | Why |
|---|---|---|---|
| Plain EOA | 0 | EOA | — |
| EOA with an EIP-7702 delegation (`0xef0100 ‖ addr`, 23 bytes, starting `0xef0100`; Prague; off on the SCaaS testnet since its 2026-10-31 reset, live on most customer chains) | 23 | **EOA** (refused) | the code is only a designator; the EOA's private key still signs anything. As a caller it is refused even before this check: `_msgSender()` reverts `CallerDelegated(caller)` ([CTR-UA-0024](accounts.md#CTR-UA-0024), owner ruling D2, 2026-10-30); as a spender it gets `SpenderNotContract` |
| Contract during its constructor | 0 | **EOA** (refused) | indistinguishable from an EOA at that moment; consequence: a contract **cannot** be approved or spend an allowance from its own constructor |
| Deployed contract | > 0, not a designator | contract | — |

- EVM `ERC20MetaTx` (the root of every token): `approve` reverts `CallerNotContract(caller)` for an EOA caller and
  `SpenderNotContract(spender)` for an EOA spender; `transferFrom` reverts `CallerNotContract(caller)` **before** the
  allowance check. No `permit`, no `increaseAllowance`, no meta-tx `approve`. Errors: `SpenderNotContract(address)`,
  `CallerNotContract(address)`. Built on every kind (P1b); the v1 line with its EOA `approve` is in `legacy/p5/` (P5).
- Contract accounts approve through **their own call path**: `SmartKeyAccount.mtxExecuteAsOwner → execute(token,
  approve)`, a Safe `execTransaction`, or a Safe MultiSend that approves and uses the allowance in one transaction. The
  token sees `msg.sender` = the account. A signature check (`isValidSignature`) is not the account's execution policy
  (Safe guards, modules and thresholds run only on execution), which is why a gasless `approve` by ERC-1271 is refused.
- A contract that must take a payer's SCaaS tokens into its custody does it by a service pull, the payer's one signed
  transfer bound to the service and one operation, never an allowance ([CTR-MTX-0032](metatx.md#CTR-MTX-0032); group 3i,
  owner 2026-11-09).
- Payments never need allowances (`pay`, `payWithFee`), the DEX needs none for SCaaS tokens
  ([CTR-DEX-0015](dex.md#CTR-DEX-0015)), and a mandate is not an allowance: a `MandateWallet` delegate (possibly an EOA)
  pays from the wallet under caps, and the wallet, a contract, is the token's `msg.sender` ([CTR-ACC-0006](mandates.md#CTR-ACC-0006)).
- Outside tokens are not ours to enforce: wrapping USDT still needs the holder to approve the wrapper on USDT. Hedera
  HIP-632 signers are non-contracts, so they cannot `approve`.
- Soroban `approve` → `require_contract(spender)`; Cosmos `IncreaseAllowance` only for contract spenders and
  `TransferFrom` only from contracts; Move/TON/Solana have no allowance on the hot path (balances live in the
  subject's account object/wallet/PDA, moved only by subject-signed ops).
- Hedera HTS allowances at protocol level cannot be restricted; HTS tokens are used only through a wrapper (`WrappedToken`)
  ([NET-HED-0004](../networks/hedera.md#NET-HED-0004)).
- **Agents never sign allowances.** Spending authority is expressed as exact-amount, expiring meta-tx signatures or
  as an on-chain mandate ([CTR-ACC-0006](mandates.md#CTR-ACC-0006)).

An earlier "EOA caller" form (`msg.sender == tx.origin && extcodesize == 0`) was dropped because `tx.origin` misjudges
contracts in their constructor and 7702-delegated EOAs; the caller check uses the classifier above (a 7702-delegated
caller is refused earlier, by `_msgSender()`, [CTR-UA-0024](accounts.md#CTR-UA-0024)).

## <a id="factory"></a>6. Factory

<a id="CTR-TOK-0015"></a>**CTR-TOK-0015** — **The factory is open to everyone.** Anyone creates tokens; anyone wraps any
ERC-20 into a meta token (or a confidential token where enabled); the market decides which one is used. SCaaS deploys
the factory (the protocol), not tokens: ten people wrapping xDAI get ten different contracts, and that is normal. The
factory stays open for token creation; what a creator cannot choose is the code behind a confidential token: its
verifiers are fixed by the implementation release (owner 2026-10-19, [CTR-ZTH-0020](zether.md#CTR-ZTH-0020)), and the creator
picks them only by picking the version (plan 5g-Z2: they are the dependencies of the env version the registrar names
when it deploys the release, [CTR-TOK-0003](#CTR-TOK-0003)).

<a id="CTR-TOK-0018"></a>**CTR-TOK-0018** — **The factory is the most critical immutable artifact.** A wrong line in the
factory is wrong forever for every token anyone ever created through it, so the audit budget concentrates there.
Nobody controls who uses it for what (that is what permissionless means); what SCaaS can do is clear documentation,
high-quality reference verifiers, and never claiming a role it does not hold. Verifier support per chain is checked at
creation, by the implementation's `initialize` (plan 5g-Z2; `isSupportedOnThisChain()` is mandatory): a BLS12-381 verifier deploys **successfully** on a chain without
EIP-2537 and then reverts on every proof forever — an absent precompile does not revert, it returns success with
empty output — with no symptom until someone has deposited funds.

- **No proxy upgrades anywhere** ([CTR-GEN-0002](README.md#CTR-GEN-0002)). Each implementation version is deployed once;
  every token is a 45-byte EIP-1167 clone (`363d3d373d3d3d363d73<impl>5af43d82803e903d91602b57fd5bf3`) that
  `DELEGATECALL`s it with its own storage. A clone costs ~45 000 gas instead of ~2.5 M.
- **Versions live in the factory, which deploys them** (owner 2026-10-20, plan 5g-Z2): the registrar publishes
  versioned environments (`publishTokenEnv(kind, envVersion, chainUid_, Env)`, never changed) and releases code with
  `deployTokenImplementation(kind, version, envVersion, initcode, implArgs)` (registrar only, append-only, version 0
  forbidden; the factory's own `CREATE2` with the named env appended, [CTR-TOK-0003](#CTR-TOK-0003)); a release is usable
  `noticePeriod` seconds after its deployment; `deprecateToken` is immediate and refuses new tokens of that version (owner 2026-10-20; tokens already
  made are untouched), `createTokenUnregistered` deploys an off-catalogue implementation with `version() == 0` (visibly),
  plain kinds only (owner 2026-10-19). A bug in a version is permanent for that version's tokens; the remedy is
  voluntary migration (unwrap the old token, wrap the new one).
- **Atomic init**: CREATE3 with `s = keccak256(abi.encode(creatorId, class, kind, salt))` (nobody can take another
  creator's address; [CTR-TOK-0029](#CTR-TOK-0029); the CREATE2 salt `keccak256(abi.encode(msg.sender, salt))` before T72);
  `initialize` runs in the same call and requires `msg.sender == FACTORY`;
  implementations lock themselves in the constructor.
- **Kind gate**: `setTokenKindEnabled(kind, on, chainUid_)` (registrar; the word [chain-bound](#factory)); the plain kinds start on, the confidential kinds off (owner
  2026-10-20, plan 5g-Z2; it replaces `setZetherEnabled` / `setPqzEnabled`). The chain gates are the implementations':
  a Zether `initialize` reverts when the release's transfer verifier does not run on the chain (no chain-id
  allowlist, [CTR-ZTH-0052](zether.md#CTR-ZTH-0052)); a PQZ `initialize` runs `PqzSafety` (the
  precompile self-test; no chain allowlist). `OpenFactoryV1` (with its own gate) is in `legacy/p5/` (P5).
- **Registrar** is an EOA by default (deployer); it must become a multisig before mainnet. Its only powers are
  `configureChain` (once), `publishTokenEnv`, `publishDexEnv`, `deployTokenImplementation`, `deployDexImplementation`,
  `deprecateToken`, `deprecateDex`, `setTokenKindEnabled` and the generic catalogue's `publishClassEnv`, `deployImplementation`,
  `deprecateRelease`, `setClassKindEnabled` ([CTR-TOK-0028](#CTR-TOK-0028)).
- **Same rule on every family**: a fix to an Aptos package, Sui package, Solana program, Cosmos contract, GRAM or
  Soroban contract is a new deployment at a new address plus voluntary migration by the owners of the balances;
  accounts on the old deployment keep working with the old code ([CTR-GEN-0002](README.md#CTR-GEN-0002)).

<a id="CTR-TOK-0016"></a>**CTR-TOK-0016** — **One wrapper per creator, looked up by `(creator, underlying)`.** There is no
"official" wrapper of an asset: `getWrapper(creator, underlying)` answers "which xDAI wrapper is A's" (exactly one:
the first), while a function answering "which is *the* xDAI wrapper" would lie. A creator may still have several
(one per curve, or per fee schedule): `getWrapperCount(creator, underlying)` / `getWrapperAt(creator, underlying, i)`;
"which wrappers of xDAI exist, by whom" is `deployCountFor(underlying)` / `deployedFor(underlying, i)`. There is no
uniqueness on the underlying alone, no name or symbol vetting. The ranking signal needs no new function:
`IERC20(xDAI).balanceOf(wrapper)` is the real asset locked behind each wrapper, readable on chain for free.
Change (factory half BUILT on branch `public-wraps-build`, public wraps plan Task A3 (commit 899cef518), UNAUDITED: `createPublicWraps`,
`publicWraps` and the public notice; a release without the hook answers `PublicWrapUnsupported`; the token half (the
hook, the public default config) BUILT on the same branch for kind 3 (Task B3) and kind 5 (Task B4), UNAUDITED; commits,
tests, chain records and what stays PLANNED in [CTR-TOK-0032](../decisions/CTR-TOK-0032.md)'s status; owner 2026-12-02 and
2026-12-04, [CTR-TOK-0032](../decisions/CTR-TOK-0032.md),
[spec](../superpowers/specs/2026-12-04-public-wraps.md)): one more lookup, `publicWraps(underlying)`, answers "the
wraps the public creator made" of an underlying (six addresses in a fixed order, created by anyone through
`createPublicWraps`). It is provenance with the creator fixed to the factory's public creator id, not an "official"
wrapper: everything above stands.

<a id="CTR-TOK-0017"></a>**CTR-TOK-0017** — **Provenance instead of gatekeeping.** Every token answers, immutably,
`factory()`, `creator()`, `underlying()`, `verifier()`, `implementation()`, `version()`, and the factory keeps
`isToken(token)` for the reverse check — a contract that claims a `factory()` the factory does not confirm is
only a self-declared string. This answers "is this contract really a wrap of xDAI with verifier X created by Y"; it
does **not** answer "is this the token I should use" — that has no on-chain answer (reputation and liquidity decide).
`isRegisteredToken(token)` says the token was made from a registered version (`version ≠ 0`); a version-0 token
(`createTokenUnregistered`, plain kinds only) is unvetted code and clients and the gateway treat it so. For confidential
tokens the factory is the published source of the verifiers: the release's env (`releaseOf(kind, version)` gives
`envVersion` and `envHash`, `tokenEnvOf(kind, envVersion).deps` the addresses, [CTR-ZTH-0020](zether.md#CTR-ZTH-0020)). Provenance metadata published for
every asset: `creator`, `underlying`, `version`, `implementation`, creation block (issuance timestamp), and for
wrappers the live reserve `underlying.balanceOf(token)` — readable by anyone for free.

### 6.1 `OpenFactory`

<a id="factory-v1"></a>
<a id="factory-v2"></a>

<a id="CTR-TOK-0003"></a>**CTR-TOK-0003** — **One factory, `OpenFactory`** (owner), the only factory of a chain. The
constructor takes the registrar only (the same bytes, so the same address, on every chain); the chain's values are set once
by the registrar's `configureChain(chainUid, noticePeriod, govRouter, refBlock, refHash)` ([CTR-TOK-0029](#CTR-TOK-0029)), and
every publish, deploy and creation entry refuses before it (`ChainNotConfigured`). A clone's domain `salt` has exactly one
source, the `chain_uid` the factory appends to its code ([CTR-GEN-0005](README.md#CTR-GEN-0005)). The kinds are in [CTR-TOK-0021](#CTR-TOK-0021), the creation API in
[CTR-TOK-0025](#CTR-TOK-0025), the index in [CTR-TOK-0027](#CTR-TOK-0027), the generic catalogue in [CTR-TOK-0028](#CTR-TOK-0028). The
factory is deployed through the deterministic CREATE2 deployer ([CTR-GEN-0006](README.md#CTR-GEN-0006)).

<a id="release-env"></a>**Releases and their environment** (owner 2026-10-20, plan 5g-Z2). The factory deploys every
implementation itself, so what a release depends on is fixed in its code by construction:

- **Split.** Since the chain-neutral releases ([CTR-TOK-0029](#CTR-TOK-0029)) the implementation's code holds no chain value:
  each instance's `ChainEnv` (the factory's `chainUid` and `govRouter`, and the release env's values below) is appended to
  its clone's code. The env carries the UA `registry`, the `SmartKeyAccount` implementation, `hedera`, `params`, the kind's dependencies
  `deps` by position (`*_ZETHER`: transfer, burn and inner-product verifier and `ZetherDisclosure` of one curve;
  `*_PQZ`: the `PqzKeyVerifier`; plain kinds and the DEX: none) and the linked libraries `libs` with their
  `libCodeHashes`. Each instance carries its own configuration in `initArgs` (rates, features, roles, the confidential
  settings…), decoded by the implementation's generic `initialize(creator, version, initArgs)`; the factory never reads it
  (owner 2026-10-20).
- **Envs** are published per kind (and one domain for the DEX) by `publishTokenEnv(kind, envVersion, chainUid_, Env)` /
  `publishDexEnv(envVersion, Env)`: versions from 1, append-only, never changed (`EnvAlreadyPublished`), no factory, `chainUid`
  or router in it (the factory adds its own), and no library code hash `0` or `keccak256("")`, a pin that checks nothing
  (`EnvInvalid`); `EnvPublished(domain, envVersion, envHash)` with
  `envHash = keccak256(abi.encode(env))`; views `tokenEnvOf`, `dexEnvOf`, `latestTokenEnvVersion`, `latestDexEnvVersion`.
- **Deployment.** `deployTokenImplementation(kind, version, envVersion, initcode, implArgs, chainUid_)` /
  `deployDexImplementation(version, envVersion, initcode, implArgs, chainUid_)` (the word [chain-bound](#factory)) name the env explicitly: it must be published for
  that kind or the DEX (`EnvUnknown(domain, envVersion)`). Interim rule, controller proposal 2026-10-20 (owner may
  override; the owner declined binding the kind's latest env): the final binding rule belongs to a later
  governance-matrix spec. The factory checks each `libs[i].codehash` against `libCodeHashes[i]`
  (`LibraryCodeHashMismatch`; the list is the registrar's, checked by code hash, not compared with the init code's link
  references — owner 2026-10-20), `CREATE2`s the init code with its chain-neutral arguments (no env in them, so the
  release has the same address on every chain; salt `keccak256(abi.encode(kind, version))`, DEX
  `keccak256(abi.encode("dex", version))`), bubbles a constructor's revert
  (`DeployFailed` without revert data, e.g. a runtime over the chain's code-size limit; init code over the chain's
  EIP-3860 limit halts the factory's frame instead, so the registrar's call consumes all its gas without `DeployFailed`), checks `kind()`, `factory()`, `validateEnv` and the
  body modules ([CTR-TOK-0030](#CTR-TOK-0030)), and records
  `Release {implementation, envVersion, envHash, usableFrom, deprecated}`. The event carries the env version and hash,
  `keccak256(initcode)` (without the appended arguments: a reproducible-build check) and the deployed code hash.
  **Names (owner 2026-11-10):** the token-kind path is `deployTokenImplementation` (was `deployImplementation`), the
  generic class path `deployImplementation(ReleaseId, envVersion, initSelector, interfaceId, initcode, implArgs)` (was
  `deployRelease`); `deployDexImplementation` keeps its name. The factory already deployed on the SCaaS testnet keeps the
  old names.
- **Notice period.** `usableFrom = block.timestamp + noticePeriod`; `createToken` / `createDex` refuse a release before
  it (`VersionNotYetUsable`, `DexVersionNotYetUsable`). The deploy script reads `NOTICE_PERIOD`: every mainnet (any
  chain outside `DeployBase._isTestChain`'s fixed test / dev list — 22777, Hedera 295, Ethereum, BSC, an unknown chain)
  defaults to and may not go below 3 days; the SCaaS testnet defaults to 10 minutes, the other test / dev chains to 0 (owner
  ruling 2026-10-20). The constructor caps it at 30 days (`MAX_NOTICE_PERIOD`, `NoticePeriodTooLong`: near `2^64` every deployment would overflow).
- **Limit.** The registrar's key is the trust root for code: it chooses the init code and the env. The factory proves
  which env was appended to the init code and that each library listed in the env had its pinned code hash at
  deployment; the init code may link libraries the env does not list (owner 2026-10-20), and nothing proves the code
  honest.

<a id="CTR-TOK-0025"></a>**CTR-TOK-0025** — **Creation API: `createToken`, `createTokenUnregistered`, `TokenConfig`,
`TokenCreated`.**

```solidity
function createToken(TokenKind kind, uint64 version, bytes calldata initArgs, bytes32 salt) external returns (address);
function createTokenUnregistered(TokenKind kind, address implementation, bytes calldata initArgs, bytes32 salt) external returns (address);
function createDex(uint64 version, bytes calldata initArgs, bytes32 salt) external returns (address);
// every implementation: initialize(address creator, uint64 version, bytes initArgs) — the kinds of this repository
// decode initArgs = abi.encode(TokenConfig), SCaaSDex abi.encode(DexConfig) (owner 2026-10-20, plan 5g-Z2)

struct TokenConfig {
    string name; string symbol; uint8 decimals;
    uint256 features; uint256 lockedFeatures;
    bytes32 owner;                             // a UA id (a native account: its address padded to 32 bytes; CTR-GOV-0001 Change, owner 2026-11-04); 0 = no administration ever
    Roles roles;                               // initial holders, UA ids (optional, each only for a set flag): minter, rateAdmin (a native id with code; any holder once CTR-GOV-0038 is built), guardian, issuer, compliance, burner (bit 30, CTR-GOV-0029; BUILT, build 3zb + 3zc)
    uint256 initialSupply; address initialHolder;   // NORMAL* only; initialHolder is ignored when initialSupply == 0
    Leg[] legs;                                // underlying (address(0) = native coin, CTR-TOK-0026), num, den — WRAPPED* only, 1..8
    RateConfig rate;                           // with RATE_ADJUSTABLE
    uint64 grantDelay;                         // the owner's two calls (CTR-GOV-0004), at most 30 days; 0 = one call; immutable
    address rescueTo;                          // with RESCUABLE only (CTR-GOV-0006; 0: SCAAS_DEV_RESCUE, CTR-GOV-0025), immutable; never the token or a pool
    uint256 maxSupply;                         // WRAPPED* only (ConfigFieldForOtherKind(5) elsewhere): the hybrid's cap, with MINTABLE only; 0 = no hybrid (CTR-GOV-0012); changeable under bit 31 (CTR-GOV-0030)
    uint256 maxWrapSupply;                     // WRAPPED* only (ConfigFieldForOtherKind(5) elsewhere): the wrap cap, 0 = none; <= a non-zero maxSupply (MaxWrapSupplyInvalid); CTR-GOV-0030, BUILT, build 3zb + 3zc
    ConfidentialConfig conf;                   // auditorKey (empty = none), shieldScale, maxShielded, confidentialFee, disclosureMode {BUNDLE, COMPACT}, auditorMode {NONE, FULL, OPTIONAL}, minDecoyFee (both confidential layers; the least per-leg `decoyFee`, renamed from `multiLegFee`, owner 2026-10-20) — confidential kinds only (modes: CTR-ZTH-0048/0049, built in P3b; the token refuses a key that does not match auditorMode); no verifier field since plan 5g-Z2: the verifiers are the release's env deps, CTR-ZTH-0020; the two anonymity pool fields `pqzPool` then `zetherPool` (PQP-0001, ZAP-0001; each read by its own design's kinds, the other's empty, `ConfigFieldForOtherKind(4)`): `zetherPool` (`ZetherPoolConfig {mode, denominations, ragequitMode, auditorLink, associationMode, aspUA, depositProofSystem}`) on kinds 2, 3, 10, 11, BUILT on branch `zether-pool-l2` (zether.md §23), UNAUDITED
    RegulatedParams reg;                       // *_REGULATED (8-13) only (ConfigFieldForOtherKind(6) elsewhere): complianceRegistry, requiredFlags, deniedFlags, termsHash ([asset-suite §2.2](asset-suite.md#22-configuration-and-init))
}
struct DexConfig { bytes32 owner; uint32 relayerSharePpm; address treasury; bool listedOnly; uint64 grantDelay; address rescueTo;
    uint256 features; uint256 lockedFeatures; } // owner a UA id; features: bit 29 CLOSED_MARKETS or 0 (dex.md CTR-DEX-0032)
```

- **Creation** (order since T71–T72): `CREATE3` of an EIP-1167 clone with its `ChainEnv` appended to its code
  ([CTR-TOK-0029](#CTR-TOK-0029)), then `initialize(creatorId, version, initArgs)` **in the same call** (no front-run of
  `initialize`, no deployed-but-uninitialized state), then the post-init `chainUid()` check, the index record
  ([CTR-TOK-0027](#CTR-TOK-0027)) and the one event; the implementation locks its own `initialize` in its constructor. The
  address is `predictAddress(creatorId, class, kind, salt)`, independent of the implementation.
- **Kinds** (fresh enum, nothing deployed): `NORMAL`, `WRAPPED`, `NORMAL_ZETHER`, `WRAPPED_ZETHER`, `NORMAL_PQZ`,
  `WRAPPED_PQZ`; 6 and 7 are `RETIRED_6`, `RETIRED_7` (were `NORMAL_ZETHER_PQZ` / `WRAPPED_ZETHER_PQZ`, dropped 2026-10-20, ids not reused), decoded and refused by `deployTokenImplementation` (`KindRetired`); 8–13 are `NORMAL_REGULATED`, `WRAPPED_REGULATED`, `NORMAL_ZETHER_REGULATED`, `WRAPPED_ZETHER_REGULATED`, `NORMAL_PQZ_REGULATED`, `WRAPPED_PQZ_REGULATED` (BUILT, ua-mtx-merge T24–T36: one regulated implementation each,
  [asset-suite §2.1](asset-suite.md#21-shape)), off until a release is published and the kind enabled ([CTR-GOV-0016](../decisions/CTR-GOV-0016.md); T4, `60406d42`). The catalogue keeps versions per kind
  (deploy, deprecate; [CTR-TOK-0003](#CTR-TOK-0003)); it is append-only.
- **One event per creation:** `TokenCreated(token, creatorId, kind, version, implementation, features, lockedFeatures,
  owner, underlyings)` (`creatorId` a `bytes32` UA id, indexed: a native creator's padded address; through the router the
  signing UA), where `lockedFeatures` is the value the token stored (`locked | (features & ALWAYS_LOCKED)`, read
  back from `lockedFeatures()` after `initialize`), not the requested one; `DexCreated(dex, creatorId, version, implementation, owner)` for a DEX clone; `owner` is a `bytes32` UA id in both events
  ([CTR-DEX-0024](dex.md#CTR-DEX-0024)).
- **Registry views:** `isToken`, `versionOf`; for a DEX `isDex`, `dexVersionOf` (advisory, tokens never consult them,
  [CTR-DEX-0024](dex.md#CTR-DEX-0024)); catalogue `deployDexImplementation`, `dexReleaseOf`, `dexImplementationOf`,
  `latestDexVersion`. All of them read the index record ([CTR-TOK-0027](#CTR-TOK-0027)), which replaced the per-token info.

<a id="CTR-TOK-0027"></a>**CTR-TOK-0027** — **The factory indexes every contract it creates, in its own state** (owner
2026-11-07: "no event filtering, because events are lost"; factory index spec Q1–Q6 as recommended). **BUILT** (T67;
creator ids T71; `test/v2/FactoryIndex.t.sol`). One record per created contract, never changed or deleted:
`Created {addr, creatorId, contractClass, kind, version, createdBlock, createdAt}` (two slots), and per class
two lists: all, by creator. Views `infoOf(c)`, `contractsPage(class, from, n)`,
`contractsOfCreator(creatorId, class, from, n)`, each `(page, total)`, oldest
first, `n ≤ MAX_PAGE = 100` (`PageTooLarge`), `n = 0` the count, `from ≥ total` an empty page; an unknown class is
`ClassUnknown`. Class ids are `uint16` (Q12): 0 not made here, 1 `TOKEN`, 2 `DEX`, 3 `PQCHAT`
([pqchat.md](pqchat.md#CTR-CHAT-0002)), 4–65535 the factory admin's, next free. Change (
[CTR-GOV-0023](../decisions/CTR-GOV-0023.md)): the factory keeps no
owner information: no `ownerUA` in the record or in `FactoryInfo`, no `contractsOfOwner`; a contract's admin is its own
`admin()`, read from it; the creator beside the version is what wallets show (Q1); releases are not indexed (Q3). Measured (`GovGas`): `createToken` 1,446,879 → 1,805,428, `createDex` 3,416,944 → 4,006,661 gas with the
index (T67), 2,183,102 / 4,383,367 with CREATE3 and the env (T72); `createInstance` 1,826,732 (T70); CTR-GOV-0023 (one record
slot and one list element fewer, no `admin()` read): 2,183,975 / 4,148,399 / 1,592,228 (`createInstance` of `NoteKind`).

<a id="CTR-TOK-0028"></a>**CTR-TOK-0028** — **The generic catalogue: a new class or kind without a factory change** (owner
2026-11-07: "`OpenFactory` must be built so that later the admin can easily add another kind / implementation"; Q7–Q12 as
recommended). **BUILT** (T70; `test/v2/FactoryGenericKind.t.sol`). A release is `ReleaseId {contractClass, kind,
version}` for a class ≥ 3 (0–2 `ClassReserved`: tokens and the DEX keep their typed paths, Q10). Registrar only:
`publishClassEnv(class, kind, envVersion, Env)`; `deployImplementation(id, envVersion, initSelector, interfaceId, initcode,
implArgs, chainUid_)` (was `deployRelease`, renamed by the owner 2026-11-10), which checks code, `factoryInfo()` (224 B naming this
factory and the release's own id, owner 0, initialized: `ReleaseInfoMismatch`), ERC-165 (`0x01ffc9a7`, `interfaceId`, not
`0xffffffff`: `InterfaceNotSupported`), `validateEnv` and the modules ([CTR-TOK-0030](#CTR-TOK-0030)); `deprecateRelease(id,
chainUid_, reason)` (immediate, `ReleaseIsDeprecated` on creation: an error cannot share the event's name); `setClassKindEnabled`
(a new `(class, kind)` starts off, Q7; `ClassKindDisabled`). Anyone: `createInstance(id, salt, initCall)` — a usable,
non-deprecated release of an enabled pair, `initCall` the catalogued initializer only (`InitSelectorMismatch`), value 0,
to the fresh clone only, then its `factoryInfo()` and `chainUid()` checked (`InstanceInfoMismatch`), the record and the
lists, `InstanceCreated`. `creating()` returns the creator of the creation in progress (EIP-1153, Q8). No unregistered
generic path (Q9); not a node job (Q11). The factory enforces the release's code, env, initializer, interface and
`chain_uid`; it cannot know whether the release's own logic is sound: that is the registrar's trust root, as for tokens.

<a id="CTR-TOK-0029"></a>**CTR-TOK-0029** — **Chain-neutral releases: one address per release on every chain, the chain's
values in each clone's code** (owner 2026-11-07, option I; S3 the signing UA). **BUILT** (T71, T72, T76; deploy T73; two
chains T74; `test/v2/ChainNeutral.t.sol`, `ChainNeutralFactory.t.sol`, `test/governance/GovRouterCreate.t.sol`).
- `OpenFactory(bytes32 admin)`; `configureChain(chainUid, noticePeriod, govRouter, govRouterCodeHash, refBlock, refHash)` once
  (`ChainAlreadyConfigured`): `chainUid` the genesis hash whenever the EVM can prove it (`BLOCKHASH(0)`, EIP-2935;
  `ChainUidNotGenesis`; from 2026-12-02, BUILT: the word derived from that hash and `block.chainid`,
  [CTR-GEN-0005](README.md#CTR-GEN-0005), the error's second argument the expected word), a reference block's hash checked when given (`RefBlockMismatch`, against a sibling chain with the
  same chain id), the router's `chainUid()` equal; `noticePeriod` at most 30 days (`NoticePeriodTooLong`).
- The published `Env` holds no factory, `chainUid` or router; the factory appends each instance's `ChainEnv {chainUid,
  registry, govRouter, smartKeyAccountImpl, hedera, deps, params}` to its clone's runtime code (`ChainEnvCode`), read by
  `EXTCODECOPY` (one copy of the 138-byte head per signed call, no cache), never an immutable and never an entry's
  parameter. `initialize` on code that is not such a clone reverts `EnvMissing`; the implementation reads an all-zero env
  and signs nothing (`ChainUidZero`).
- **The bounds of an env:** at most `MAX_DEPS` dependencies and `MAX_PARAMS` = 2 parameters (`EnvInvalid` at
  `publishTokenEnv`, `EnvMissing` at `initialize`). `MAX_DEPS` is 7 (was 5; owner: no, the controller's call of 2026-12-22, which
  the owner may override), BUILT with the Zether taxed payment
  ([ZTX-0025](../superpowers/specs/2026-12-22-zether-taxed-payment.md#ZTX-0025), UNAUDITED). The fifth dependency is the Zether pool's verifier set,
  `deps[ENV_ZETHER_POOL]`, index 4, carried by a Zether release with the pool
  ([ZAP-0009](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0009)). A release of kinds 10 and 11 names two
  more at fixed positions: `ENV_ZETHER_TAX`, index 5, the taxed transfer's verifier, and `ENV_ZETHER_POOL_TAX`, index 6,
  the pool's taxed verifier; it carries six (index 4 zero, no pool) or seven. Every other kind's env is unchanged.
  The cap's copies move in the same commit as `ChainEnvCode`: `clients/ua-rs/src/factory.rs` (`MAX_DEPS`),
  `clients/clientkeys/src/factory.js`, `scaas-node/src/typed.rs` (`ENV_MAX_DEPS`), and the ChainEnv KAT rows of
  `smartcontracts/vectors/factory/create3_kat.json` gain a six- and a seven-dependency row (the existing rows keep their bytes).
- Every creation is CREATE3 with `s = keccak256(abi.encode(creatorId, class, kind, salt))`; `predictAddress(creatorId,
  class, kind, salt)`; `InstanceNotCreated`, `SaltAlreadyUsed`; the clone's `chainUid()` checked after `initialize`.
- Through the chain's `GovernanceRouter` the creator is the signing UA (S3): `mtxCreateToken`, `mtxCreateDex`,
  `mtxCreateInstance` ([CTR-GOV-0015](../decisions/CTR-GOV-0015.md)); the factory reads the router's
  `subject()` once at entry and refuses 0 (`RouterSubjectZero`).
- Cost (T72, the env read): `mtxTransfer` +636 to +646 gas, `transferToUA` +1,311 to +1,400, the router's `mtxMint` +682;
  every kind's runtime +0.8 to +1.2 KB.
- One `IOpenFactory` and one `IFactoryToken` (the v1 and v2 interfaces are in `legacy/`).

<a id="CTR-GOV-0032"></a>**CTR-GOV-0032** — **Router versions: registrar-approved catalogue rows by default; user routers only in a
marked opt-in class** (owner 2026-11-24, option R-b with opt-in user routers). **SPECIFIED** (nothing in `src/` but the two
`virtual` `_govRouter` hooks below; the path is shown on
today's factory by `test/governance/RouterPerRelease.t.sol`, UNAUDITED).
- **The router of a governed contract** is the one its `_govRouter()` returns: the chain's router (`ChainEnv.govRouter`, set
  once by `configureChain`, [CTR-TOK-0029](#CTR-TOK-0029)) for today's kinds, or a router version that a release reads from its own
  env (`deps`, or a `params` word where its deps are full). `GOV_ROUTER()` names it. An instance never changes routers.
- **Default: a catalogued router version.** A router version is a release of a router class in the generic catalogue
  ([CTR-TOK-0028](#CTR-TOK-0028)): `deployImplementation` under the registrar's approval, used at its catalogue address, never
  cloned (its kind stays disabled). It is a child of `GovernanceRouterBase` and inherits every admin and holder op. A release
  that names a router version checks in `validateEnv` that the env's router is `classReleaseOf(class, kind,
  version).implementation` and not deprecated; a twin of the same code at another address is refused. The router class
  number is assigned when the first router version is specified.
- **Opt-in: a user router.** A router that a creator supplies (in `initArgs` or `initCall`) is allowed only in releases of a
  class marked for it; no other SCaaS release takes one. Its reach is that creator's instances. Wallets, SDKs and indexers
  flag such an instance's router as **"not the chain's router"**: a `GOV_ROUTER()` that is neither `directory().govRouter`
  nor a catalogued router row is a user router.
- **Separation.** Each router has its own EIP-712 domain (`verifyingContract`, chain id, chain word), so routers never take
  each other's signatures; each speaks only to contracts that name it (`_govSubject()`).
- **Node and SDK.** A node relays a router's ops only when the router is in its `governance_routers` list ([NODE-JOB-0019](../node/job-api.md#NODE-JOB-0019)); a
  client signs for the instance's `GOV_ROUTER()`.
- **Later ERC-20 and DEX versions.** `MetaTokenBase._govRouter` and `SCaaSDexAdmin._govRouter` are `virtual` (owner
  2026-11-24; BUILT, no bytecode change), so their next release versions can read a router from their env.
- **Registry generations** (owner 2026-11-24: each generation goes with a router, not necessarily a new one): the chain's
  router follows each target's env registry, [CTR-GOV-0033](#CTR-GOV-0033) (G1).

<a id="CTR-GOV-0033"></a>**CTR-GOV-0033** — **G1: one router for every registry generation; a derived signer is checked on the
registry of the op's target, its nonce keyed by that registry** (owner 2026-11-24, G1 built before the freeze; the check covers
every governed contract, not only tokens). **BUILT** (`GovernanceRouterBase`; `test/governance/RouterPerRelease.t.sol`
`RouterRegistryLineTest`, `RouterG1Test`), UNAUDITED.
- **Which registry.** For an op `mtx<Op>(e, target, …)` of a derived signer (not in the native space) the router uses
  `registryFor(target)`: when `target`'s code has the EIP-1167 clone form, its env registry (code offset 77,
  `ChainEnvCode.OFF_REGISTRY`) is not 0 and not the router's own, and the factory's index names it
  (`IOpenFactory(factory()).infoOf(target).addr == target`), that env registry; otherwise the router's own `registry()`.
  The router never asks the target. A native signer uses no registry (its own key) and is unchanged. So the router follows
  [CTR-UA-0073](accounts.md#CTR-UA-0073): a target serves its env's generation and the older ones; factory operations stay on
  the router's own generation.
- **One reader for every factory-made form.** The factory writes every instance it makes through one path (`_instance`:
  `ChainEnvCode.encode` behind the 45-byte proxy, CTR-TOK-0029) and indexes it through one (`_index`), for tokens
  (`createToken`, `createTokenUnregistered`), the DEX (`createDex`) and generic catalogue instances (`createInstance`). No
  factory view returns an instance's registry (`infoOf`'s `Created` holds no env version), so the router reads the env
  the factory wrote once the index names the address. **Indexed before it runs (Change 2026-11-24, the code review's
  G-1; SPECIFIED, the code follows on branch `review-fix-contract`):** in every creation path the factory indexes the
  instance (`_index`) **before** it calls the instance's initializer, so `registryFor(target)` gives one answer from the
  first moment the instance's code exists, for the whole creation transaction; a revert of the initializer unwinds the
  index with it. Before, the initializer ran unindexed, a router op it relayed was checked on the router's own registry
  and map, and the same signature ran again on the env registry's map after creation.

  | Contract | The router targets it | Factory-made, path | Env registry | G1 uses |
  |---|---|---|---|---|
  | Token kinds 0-13 | yes (`ChainEnv.govRouter`) | yes: `createToken`, `createTokenUnregistered` | clone code, offset 77 | the env registry |
  | `SCaaSDex` (its body modules run by `DELEGATECALL` in the clone) | yes | yes: `createDex` | clone code, offset 77 | the env registry |
  | A generic class instance (class ≥ 3) governed by `ChainEnv.govRouter` | yes | yes: `createInstance` | clone code, offset 77 | the env registry |
  | A generic instance naming its own router in `deps` (P3, R-b) | no: its router is another | yes: `createInstance` | clone code, offset 77 | that router's choice |
  | PqChat, PqVault | no: not governed (no `_govSubject`) | yes: `createInstance` | clone code, offset 77 | the env registry, never asked |
  | Releases: token, DEX and generic implementations, body modules (PqChat's `PqChatTopics`, `PqChatTree`, `PqChatTreeViews`, `PqChatTreeMembers` among them), catalogued router versions | no (an all-zero env; modules `onlyDelegated`) | `deploy*Implementation` (`CREATE2`), not indexed | none | the router's own |
  | `OpenFactory` (registrar ops, `mtxCreate*`) | yes (`UAAdmin`) | no | none | the router's own |
  | `ComplianceRegistry` (its admin, KYC providers) | yes (`UAAdmin`) | no | none | the router's own |
  | `SmartKeyAccount` | no: not governed | an EIP-1167 clone of `SmartKeyAccountFactory`, no env, not indexed | none | the router's own |
  | `RelayFeeRouter`, `RelayFeeExecutor`, `RescueVault`, `MandateWallet` | no: no router admin | no | none | the router's own |

- **The gap, shared with G3.** A contract the factory did not make keeps the router's own generation: a UA only a later
  generation knows cannot hold the factory's admin or registrar role, a compliance registry's admin or KYC seat, or create
  an instance through the router (`mtxCreate*` targets the factory); a native or router-generation account does that.
- **Nonces keyed by `(registry, id)`.** A derived signer's nonce on a registry other than the router's own lives in the
  router's ERC-7201 namespace `scaas.govrouter.nonce` (`mapping(registry => mapping(id => mapping(lane => nonce)))`); the
  router's own registry and every native id keep the one map of `scaas.metatx` (`mtxNonce`). So a bad env registry an admin
  published (one that passes any id) can spend only its own map's nonces, never an id's nonce at the router's registry.
  `mtxNonceFor(target, from, lane)` returns the nonce the router checks for an op on `target`; a client signs it and the node
  reads it ([NODE-JOB-0019](../node/job-api.md#NODE-JOB-0019)). The checks on that map run in `preNamedUA`'s order with its
  errors (`_preAt`). It answers for `target` as it is when read: for an address not created yet it is the router's own map,
  so a client reads it for an op on a new instance only once the instance exists (an op signed ahead at the wrong map's
  nonce is refused `MetaTxBadNonce`, fail closed; review G-6, controller call 2026-11-24).
- **`UACancelNonce` is unchanged**: `mtxCancelNonce(e, lane, auth)` authenticates on the router's own registry and bumps
  the one map, so it cancels a native id's lanes everywhere and a derived id's at the router's registry; it does not reach
  an env registry's map.
- **The keyed cancel** (owner 2026-11-24; BUILT on branch `router-cancel`, UNAUDITED): `mtxCancelNonceFor(e, target, lane,
  auth)` over `UACancelNonceFor(bytes32 from,address target,uint256 lane,<envelope>)` (typehash `0xf95871f9…f41f0c4e`, the
  router's domain, no chain word: it calls nothing) cancels `lane` in the map the router checks for an op on `target`. The
  registry is `registryFor(target)`, as for the op, never one the caller names. Its checks are the op's (`_pre`): the
  relayer binding, expiry, mode, its own envelope nonce spent in that map (so it is replay-safe, and its signature names
  `target`, so the registry), the signature on that registry, fee mode `NONE` (relayable at fee 0, a paid mode refused as on
  every router op). Then `lane` is bumped by one: in the keyed map `(registry, from, lane)` (`UANonceCancelledAt(ua,
  registry, batch, newNonce)`), or, for a native id or a target on the router's own registry, exactly as `mtxCancelNonce`
  (the one map, `UANonceCancelled`; controller call 2026-11-24: identical, not a refusal, so a client may use
  `mtxNonceFor` and `mtxCancelNonceFor` for every target). A bad env registry can bump only its own map's lanes. Tests:
  `RouterG1Test` `test_cancelFor_*`; the node row `UACancelNonceFor` ([NODE-JOB-0019](../node/job-api.md#NODE-JOB-0019)); the
  SDK `admin_ua_cancel_nonce_for` ([CLI-SDK-0018](../clients/scaas-sdk.md#CLI-SDK-0018)).
- **Replay.** One router, one EIP-712 domain. The signature names `target`, and `target` fixes the registry for the
  target's whole life, its creation transaction included (above), so a signature spent in one map is valid in no other.
  The keyed cancel `mtxCancelNonceFor` names a target that has code, as every op (`TargetHasNoCode`; Change 2026-11-25,
  G-7 of the Fable re-review, controller call, BUILT on branch `review-fix2-contract`): a cancel signed for an address
  the factory has not created yet would otherwise run in the router's own map now and in the keyed map once the target
  exists (`test_g7_cancelForACodeLessTargetRefused`).
- **Deploy order.** The factory, then the router naming it (`GovernanceRouter(chainUid, registry, smartKeyAccountImpl,
  hedera, factory)`; `factory()` reads it back), then `configureChain`, whose code-hash pin covers the immutable. A router
  with factory 0 gives every target its own registry. **`configureChain` refuses a router whose `factory()` is not this
  factory** (`RouterFactoryMismatch(named)`; a router that answers no word fails closed), so G1 cannot be switched off by
  configuring a router built with factory 0 or another factory (Change 2026-11-24, the code review's G-3; BUILT on
  `review-fix-contract`: the router checks of `configureChain` moved to the external library `OpenFactoryLib.checkRouter`,
  the factory's size split pre-approved by the owner; `FactoryDirectoryTest.test_configureChain_routerNamesThisFactory`;
  UNAUDITED); the deploy script's check stays as a second line. Every test fixture builds its router naming its factory.
- **Cost** (`test_g1_gas`, `mtxMint`): a derived signer on a factory-made target of another generation pays the code copy and
  one `infoOf` call, +809 gas against the same op on a router of that generation; on a target of the router's own generation
  the code copy only, +482; a native signer +0 against a router of the same build with no factory (`test_g1_gas`). The
  SDK table's derived (`ua_extra`) rows are measured on targets of the router's own generation (+482), so a target of
  another generation adds 327 more (G-12 of the re-review of 2026-11-25; `inputs.json`'s `gov_router` assumption).
  Against the router before G1 every op pays for the larger router: a native `mtxMint` +377 (`plus_zero_gas.json`
  105,145 → 105,522, commit `e421dde78`), `mtxCancelNonce` +12. The keyed cancel (`test_cancelFor_gas`): 94,326 gas on a gen-2 target,
  92,439 on the router's own map (a gen-1 holder), 75,585 by a native signer, against 88,894 for `mtxCancelNonce`; a
  target with no code is `TargetHasNoCode` (Change 2026-11-25, G-7 of the re-review: was 94,086 / 92,199 / 72,445 before
  the check).

Flag validation is the token's ([CTR-TOK-0022](#CTR-TOK-0022)): the factory only forwards `initArgs`.

### 6.2 Transitional (BUILT)

<a id="transitional-built-tokens"></a>

**Transitional (BUILT, P1e).** `OpenFactory` (`src/factory/OpenFactory.sol`, `IOpenFactory.sol`, `IFactoryToken.sol`) is
built as [CTR-TOK-0003](#CTR-TOK-0003) and [CTR-TOK-0025](#CTR-TOK-0025) specify, the Zether gate and kinds 2–3 included (P3);
`createDex` and the DEX catalogue are built (P2b-1, [CTR-DEX-0024](dex.md#CTR-DEX-0024)); the releases, envs and the
generic creation API are built in plan 5g-Z2. Every kind has the constructor `(uint16 envVersion, Env env, bytes
implArgs)` (the factory's append), `initialize(creator, version, bytes initArgs)` with
`initArgs = abi.encode(TokenConfig)`, `underlyings()` and a constant `kind()`. The v1 line (`ERC20MetaTxV1`, `MetaToken`,
`HederaMetaToken`, `MetaTxDex`, `OpenFactoryV1` with `createMetaToken`) went to `smartcontracts/evm/legacy/p5/` once the
node and clientkeys moved (P5), not deleted.
Factory v2 is backed up in `smartcontracts/evm/legacy/p1e/` (not built).

- `constructor(bytes32 admin)` (a native id: `AdminNotNative`), then `configureChain` once, the admin's direct call
  ([CTR-TOK-0029](#CTR-TOK-0029); `chainUid` non-zero, `ChainUidZero`). The admin is a UA id
  ([CTR-GOV-0023](../decisions/CTR-GOV-0023.md)): `admin()`,
  `pendingAdmin()`, `adminGeneration()`, the two-step `transferAdmin` / `acceptAdmin` and `renounceAdmin(chainUid_)`, both
  only after `configureChain` (`ChainNotConfigured`; the renounce chain-bound, below); a derived admin acts only through the configured router's `subject()`.
  `publishTokenEnv`, `publishDexEnv`, `publishClassEnv`, `deprecateToken`, `deprecateDex`, `deprecateRelease`,
  `setTokenKindEnabled`, `setClassKindEnabled`, `setChainEntries` and the approvals are admin-only (`NotAdmin(caller)`; an
  admin that is an EIP-7702 designator gets `CallerDelegated` on the direct path, owner ruling D2, 2026-10-30), each a router
  op too (`mtx<Op>`, fee 0 allowed, spec 2026-11-10-admin-not-owner.md §5.4).
  **Chain-bound deprecations and switches** (fix2 2026-11-12, Fable review D P3-2; was a documented limit).
  `deprecateToken(kind, version, chainUid_, reason)`, `deprecateDex(version, chainUid_, reason)`,
  `deprecateRelease(id, chainUid_, reason)`, `setTokenKindEnabled(kind, on, chainUid_)` and
  `setClassKindEnabled(class, kind, on, chainUid_)` take the factory's `chainUid` word, checked as the approvals check
  theirs: only after `configureChain` (`ChainNotConfigured`) and equal to this factory's (`ChainUidMismatch(expected,
  got)`), before anything is written. On two chains with one chain id a native admin's direct transaction made for one
  is void on the sibling, whatever the nonces. Their router ops sign the same word after the op's static fields
  (`UADeprecateToken(…,uint64 version,bytes32 chainUid,string reason,…)`, `UASetTokenKindEnabled(…,bool on,bytes32
  chainUid,…)`), as the approvals sign theirs. Test `test_siblingReplay_chainBound` (`test/v2/Factory.t.sol`); the
  router's binding matrix covers the word (`GovRouterAdmin.t.sol`). Status **BUILT** (branch `ua-mtx-fix2-contracts`).
  **Chain-bound deploys and renounce** ([CTR-GOV-0027](../decisions/CTR-GOV-0027.md), owner 2026-11-12). The three deploys take a
  last `chainUid_` (`deployTokenImplementation(kind, version, envVersion, initcode, implArgs, chainUid_)`,
  `deployDexImplementation(version, envVersion, initcode, implArgs, chainUid_)`, `deployImplementation(id, envVersion,
  initSelector, interfaceId, initcode, implArgs, chainUid_)`), checked first, before the approval: the native admin's own
  deploy carries no approval key, so its direct transaction made for a sibling is void here. `renounceAdmin(chainUid_)`:
  the admin (`NotAdmin`), then the word, before anything is written; its router op `mtxRenounceAdmin` signs the target's
  word (`UARenounceAdmin(bytes32 from,address target,bytes32 chainUid,…)`) and forwards it. The same errors as above.
  Tests `test_siblingReplay_deploysAndRenounce` (`test/v2/Factory.t.sol`), `test_renounceAdmin_siblingWordRefused`
  (`GovRouter.t.sol`). Status **BUILT** (branch `ua-mtx-fix2-contracts`).
  **Chain-bound transfer, directory, publishes and revoke** ([CTR-GOV-0027](../decisions/CTR-GOV-0027.md)'s Change, owner
  2026-11-12). `transferAdmin(newAdmin, chainUid_)` on every `IAdmin` contract (the factory, every token kind, the DEX, a
  `ComplianceRegistry`: [asset-suite.md](asset-suite.md#CTR-AS-0007)), `setChainEntries(ChainEntries entries, chainUid_)` (the
  nine words one named struct), `publishTokenEnv(kind, envVersion, chainUid_, env)`, `publishDexEnv(envVersion, chainUid_,
  env)`, `publishClassEnv(class, kind, envVersion, chainUid_, env)` and `revokeApproval(key, chainUid_)`: the admin
  (`NotAdmin`), then the word (`ChainNotConfigured`, `ChainUidMismatch`), before anything is written. Their router ops sign
  the word after the op's static fields, before `env` (`UATransferAdmin(…,bytes32 newAdmin,bytes32 chainUid,…)`,
  `UARevokeApproval(…,bytes32 key,bytes32 chainUid,…)`, `UAPublishTokenEnv(…,uint16 envVersion,bytes32 chainUid,Env env,…)`),
  and `UASetChainEntries(bytes32 from,address target,ChainEntries entries,bytes32 chainUid,…)` nests the EIP-712 struct
  `ChainEntries(address relayFeeRouter,bytes32 relayFeeRouterCodeHash,…,bytes32 zetherStatementsCodeHash)`. Tests
  `test_siblingReplay_adminEntries` (`test/v2/Factory.t.sol`), `test_setChainEntries_siblingWordRefused`
  (`FactoryDirectory.t.sol`), `test_transferAdmin_siblingWordRefused` (`GovRouter.t.sol`, `RegistryAdmin.t.sol`), the 12 kinds
  and the DEX in `AdminNames.t.sol`, the router's binding matrix (`GovRouterAdmin.t.sol`). Status **BUILT** (branch
  `ua-mtx-fix2-contracts`). No direct admin entry of the factory is left without the word but `configureChain`, which
  writes it.
- **Release deploys: approve, then an open deploy** (owner, final, spec §5.6). The admin approves one release by hash
  (`approveTokenRelease`, `approveDexRelease`, `approveRelease`; the factory's own `chainUid`, address and `adminGeneration`
  bound, `until` at most 30 days ahead: `ApprovalFieldMismatch`, `ApprovalTooLong`, `ApprovalLive`), revokes an unused one
  (`revokeApproval`, `ApprovalNotRevocable`); `approvalOf(key)` answers it, the key `keccak256(abi.encode(tag, chainUid,
  factory, <the deploy's stored fields>, initcodeHash, implArgsHash))`, one tag per domain. `deployTokenImplementation`,
  `deployDexImplementation` and `deployImplementation` carry no signature and are open to anyone against a live approval,
  consumed once (`ReleaseNotApproved(key)`, checked before the version); the native admin's own deploy is its own approval
  (and consumes a live one of the same key). A deploy's result does not depend on the sender's gas (`_supports` requires its
  probe's stipend: `ProbeGasLow`). No node row (release management is not a node job, owner 2026-11-10). BUILT (T5, T7).
- **The chain's directory** (owner, option (a), spec §13): `setChainEntries(ChainEntries(relayFeeRouter, …, zetherStatements,
  …), chainUid_)` writes
  each non-zero entry once (`EntryAlreadySet`), each against its code hash and its bindings (the relay router's
  `EXECUTOR()`, the registry's `govRouter()`, the account factory's `chainUid()` and implementation); `directory()` and one
  view per entry (`uaRegistry()` is the router's `registry()`); every env publish takes only the router's registry and
  `SmartKeyAccount` implementation, or 0. BUILT (T15).
-  envs and the catalogue are append-only (`EnvAlreadyPublished`,
  `VersionAlreadyRegistered`, `DexVersionAlreadyRegistered`); env version 0 and release version 0 are refused.
- **Deployment** ([CTR-TOK-0003](#CTR-TOK-0003)): `EnvUnknown`, `LibraryCodeHashMismatch`, the constructor's own error or
  `DeployFailed`, then `kind()` and `factory()` read by staticcall: `ImplementationNotAContract` (also for an
EIP-7702 designator: `SigCheck.isContract`, owner ruling D5, 2026-10-30; a designator implementation would be a mutable
backdoor, since clones `DELEGATECALL` through it),
  `VersionKindMismatch(expected, got)` (`got = type(uint256).max` when there is no answer),
  `ImplementationFactoryMismatch`. `configureChain` refuses a notice period over 30 days (`NoticePeriodTooLong`). Kinds 6–7 do not exist (`NORMAL_ZETHER_PQZ` / `WRAPPED_ZETHER_PQZ` dropped, plan 5h D21: `KindReserved` removed, the ABI decoder rejects them); kinds 2–5 are built (Zether P3, PQZ P6g; review W-Q, 2026-10-19: this text had kinds 4–7 reserved).
  The constructors check their env: a confidential kind needs its `deps` (`*_ZETHER`: four with code, a registry, the
  two verifiers of one `proofSystemId`, both fixed to `deps[2]`, two addresses, the transfer verifier answering
  `ringSize()` and the burn verifier not; `*_PQZ`: the verifier) and refuses a Hedera env
  (`BadInit`); "with code" means a contract, never an EIP-7702 designator (`SigCheck.isContract`, owner ruling D5,
  2026-10-30; also the Zether inner-product verifier).
- **Creation:** `createToken` (a deployed release: `VersionUnknown`; not deprecated: `VersionDeprecated`; past
  `usableFrom`: `VersionNotYetUsable`) and `createTokenUnregistered` (plain kinds only, `UnregisteredConfidentialKind`
  for 2–7; the implementation checks of a deployment, recorded with `version == 0`) refuse a disabled kind
  (`KindDisabled`), clone by CREATE3 ([CTR-TOK-0029](#CTR-TOK-0029); `SaltAlreadyUsed` when the predicted address is already in the
  index or has code: an unregistered implementation may self-destruct its clone in `initialize`), call `initialize` in the same call,
  then read the token's `underlyings()` (at most 8, else `UnderlyingCountInvalid`; the token checks the count per kind:
  `NORMAL*` 0, `WRAPPED*` 1–8), `features()` and `lockedFeatures()` for the index (no admin read, CTR-GOV-0023) and the one
  `TokenCreated`. A field of another kind reverts
  `ConfigFieldForOtherKind(field)`: 1 `initialSupply`/`initialHolder` (not `NORMAL*`), 2 `legs`, 3 `rate` (not
  `WRAPPED*`), 4 `conf` (not a confidential kind).
- `latestVersion` / `latestDexVersion` may name a deprecated version: clients pick the newest non-deprecated one
  (`isTokenDeprecated`, `isDexDeprecated`).
- **Views:** `admin`, `pendingAdmin`, `adminGeneration`, `approvalOf`, `directory`, `chainUid`, `implementationOf`, `isTokenDeprecated`, `latestVersion`, `predictAddress`, `isToken`,
  `creatorOf`, `versionOf`, `getWrapper(creator, underlying)` (the first; it may be a multi-leg token: read
  `underlyings()`), `getWrapperCount/At`, `deployCountFor/deployedFor`. Every leg is indexed, `address(0)` for the
  native coin.
- **Confidential creation (BUILT, P3; 5g-Z2).** The chain and verifier gates are the implementation's `initialize`
  (moved from the factory, owner 2026-10-20): a Zether token (`ZetherLib.init`) reverts with
  `IZetherToken.VerifierUnsupportedOnThisChain(verifier, curveName)` when the release's transfer verifier's
  `isSupportedOnThisChain()` is false or unanswered, so a BLS12-381 verifier cannot serve a chain without EIP-2537; a
  PQZ token (`PqzStateLib.init`) requires the precompile and its self-test (`PqzSafety`), on any chain id.
  `ConfidentialConfig` has no verifier field.
- **Trust the index only for registered versions** (`isRegisteredToken(token)`, `versionOf(token).version != 0`): the
  factory indexes what the config says, and an unregistered implementation (version 0) may do anything else with it.
  The factory admin's key is the trust root for registered code (moved to a UA `msig` or a PQ UA before mainnet, by
  `transferAdmin`).

<a id="factory-interface"></a>

The built interface is `IOpenFactory.sol` and the `TokenConfig` block of [CTR-TOK-0025](#CTR-TOK-0025); the event is
`TokenCreated(token, creatorId, kind, version, implementation, features, lockedFeatures, owner, underlyings)`, the
enum `TokenKind { NORMAL, WRAPPED, NORMAL_ZETHER, WRAPPED_ZETHER, NORMAL_PQZ, WRAPPED_PQZ }`. The deploy scripts publish env 1 of `NORMAL` and of the DEX and deploy `NormalToken` as
version 1 of `NORMAL` and `SCaaSDex` as DEX version 1 through the factory (with `DEPLOY_ZETHER=1` also both `*_ZETHER` kinds on
the BLS12-381 env, the kinds enabled); `WrappedToken` is not deployed ([CTR-GEN-0006](README.md#CTR-GEN-0006), [CTR-TOK-0024](#CTR-TOK-0024)). Separate `AssetFactory` for action
contracts: [asset-suite.md](asset-suite.md#templates).

## <a id="interfaces"></a>7. Interfaces

The block is the **built** function set, grouped by the built contracts; the role holder's `renounceRole(bit)` replaces
`renounceRateAdmin`/`renounceGuardian` (P1d) and the factory is [CTR-TOK-0025](#CTR-TOK-0025) (built in P1e).

```solidity
// built v2 line also has executeMetaTransactionWithFee, mtxUnwrap(…, validUntil, …), mtxUnwrapWithFee(…, feeRecipient, …)
//   and OP_UNWRAP; mtxTransferWithFee is unchanged
// ERC20MetaTx / MetaTokenBase (all kinds), domain ("SCaaS MetaToken", "1", chainId, clone, chain_uid):
//   mtxExecute, the named functions and the trade entry points — metatx.md#interfaces, dex.md#CTR-DEX-0015
function mtxSelectors() external view returns (bytes4[] memory, uint8[] memory, uint8[] memory);   // per kind, CTR-MTX-0019
// MetaTokenBase: kind(), creator(), version(), supportsInterface(bytes4), IS_HEDERA; IGovernance (GovernanceBase, CTR-GOV-0001): features(), lockedFeatures(), validBits(),
//   admin(), pendingAdmin() (both bytes32 UA ids), hasRole(uint8,bytes32), holderCount, grantOf, grantDelay(), pendingGrant, lastProposedAt(), bitLabel,
//   grantRole, setGrant, cancelGrant, revokeRole, renounceRole, disableFeature, transferAdmin(bytes32,bytes32), acceptAdmin, renounceAdmin(bytes32);
//   IRescuable: rescue(address asset) (anyone, with RESCUABLE), rescueTo()
// NormalToken
function mint(address to, uint256 amount, bytes32 chainUid_) external;  function burn(uint256 amount) external;   // the word: CTR-GOV-0028's Change; burn: off / BURNABLE / BURNER (CTR-GOV-0029)
// WrappedToken (CTR-TOK-0021), 1–8 legs: the single-asset ABI reverts UnderlyingRequired unless exactly one leg
function wrap(uint256 amount) external payable returns (uint256 minted);
function unwrap(uint256 wrapped, address recipient) external returns (uint256 out);                   // minOut = 0; not allowlisted
function unwrap(uint256 wrapped, address recipient, uint256 minOut) external returns (uint256 out);
function addReserve(address underlying, uint256 amount) external payable;
function proposeRate(address underlying, uint96 num, uint96 den, bytes32 chainUid_) external;   // rateAdmin; one pending per token; RateFixed if fixed
function cancelRate(bytes32 chainUid_) external;                             // rateAdmin
function executeRate(bytes32 chainUid_) external;                            // rateAdmin only, eta ≤ now ≤ eta + 7 days
function underlyings() external view returns (address[] memory);
function legOf(address u) external view returns (uint96 num, uint96 den, uint256 reserve, uint8 decimals, bool wrapEnabled, bytes32 disableReason);
function collateralValue() external view returns (uint256);                  // Σ⌊reserve_i·num_i/den_i⌋ ≥ totalSupply on a non-hybrid
function reserveValue() external view returns (uint256);                     // the same sum (CTR-GOV-0030)
function wrap(address underlying, uint256 amount) external payable returns (uint256 minted);
function unwrap(address underlying, uint256 wrapped, address recipient, uint256 minOut)
    external returns (uint256 out, uint256 burned);
function mtxWrap(address underlying, TradeOrder calldata o, bytes calldata sig) external returns (uint256 minted);  // CTR-TOK-0020
function disableWrap(address underlying, bytes32 reason, bytes32 chainUid_) external;   // guardian, one-way
function maxSupply() external view returns (uint256);                        // the hybrid's cap, 0 = not a hybrid (CTR-GOV-0012)
// build 3zb + 3zc (CTR-GOV-0030; BUILT): the supply caps (#supply-caps)
function setMaxSupply(uint256 newMaxSupply, bytes32 chainUid_) external;     // admin; hybrids only; bit 31; grantDelay
function setMaxWrapSupply(uint256 newMaxWrapSupply, bytes32 chainUid_) external;   // admin; every wrapped kind; 0 = no wrap cap
function maxWrapSupply() external view returns (uint256);
function totalWrapped() external view returns (uint256);
function pendingSupplyCaps() external view returns (uint256 pendingMaxSupply, uint64 maxSupplyEta, bool maxSupplyLive,
    uint256 pendingMaxWrapSupply, uint64 maxWrapSupplyEta, bool maxWrapSupplyLive);
// errors: WrapPausedForRateChange(address), UnwrapBelowMin(uint256 out, uint256 minOut), UnwrapRecipientInvalid(address), NativeNotGasless(), WrapOrderInvalid(address), WrapReceivedMismatch(uint256,uint256)
```

| Contract | Events | Errors |
|---|---|---|
| `ERC20MetaTx` | `MetaTransactionExecuted`, `MetaNonceCancelled(address indexed from, uint256 indexed batch, uint256 newNonce)`, `TradeFilled`, `OrderCancelled`, `NoncesInvalidated` | `MetaTx*`, `Mtx*` gateway errors, `SpenderNotContract`, `CallerNotContract`, `FeeRecipientIsPayee()`, the `mtxTrade` errors ([dex.md](dex.md#CTR-DEX-0015)) |
| `MetaTokenBase` | `PaymentSettled` | `PayToZero()`, `MtxModeShape(uint32 mode)`, `MtxBatchEmpty()`, `MtxBatchLengthMismatch()`, `NotFactory()`, `AlreadyInitialized()`, `UnderlyingCountInvalid(uint256)` |
| `IGovernance` (on `MetaTokenBase`, through `GovernanceBase`; every name of the former `ITokenAdmin` kept; identities `bytes32`) | `RoleGranted`, `RoleRevoked`, `FeatureDisabled`, `GrantSet`, `GrantUsed`, `GrantProposed`, `GrantCancelled`, `AdminTransferStarted`, `AdminTransferred` | `FeatureInvalidForKind`, `FeatureNotBuilt`, `LockedNotSubset`, `RoleWithoutFeature`, `RoleNotContract`, `NoSuchRole`, `FeatureLocked`, `FeatureNotSet`, `NotAdmin`, `NotPendingAdmin`, `MissingRole`, `RoleAccountZero(uint8)`, `RoleAccountPool`, `AdminAccountPool`, `AdminHasHolders`, `GrantDelayTooLong`, `GrantNotReady`, `GrantTermsMismatch`, `GrantNotNarrower`, `GrantWordRefused`, `GrantBudgetRequired`, `GrantExhausted`, `GrantExpired`, `GrantBarred`, `GrantWindowInUse`, `FeatureConflict(uint8 bit, uint8 other)` (BUILT, build 3zb + 3zc) (`FeatureReserved` stays declared, with no reachable case since CTR-GOV-0010's Change); `IRescuable`: `Rescued`, `RescueConfigInvalid`, `RescueAssetInvalid`, `RescueTouchedLeg` |
| `NormalToken` | — (no `MinterRenounced`) | — (no `NotMinter`) |
| `WrappedToken` (events and errors declared in `IWrappedToken`) | `Wrapped(address indexed account, address indexed underlying, uint256 underlyingIn, uint256 minted)`, `Unwrapped(address indexed account, address indexed underlying, address recipient, uint256 burned, uint256 underlyingOut)`, `ReserveAdded(address indexed from, address indexed underlying, uint256 amount)`, `RateChangeProposed(address indexed underlying, uint96 oldNum, uint96 oldDen, uint96 newNum, uint96 newDen, uint64 eta)`, `RateChangeCancelled(address indexed underlying)`, `RateChanged(address indexed underlying, uint96 oldNum, uint96 oldDen, uint96 newNum, uint96 newDen)`, `WrapDisabled(address indexed underlying, bytes32 indexed guardian, bytes32 reason)` (the guardian a UA id, CTR-GOV-0001 Change); BUILT, build 3zb + 3zc: `MaxSupplyProposed(bytes32 indexed by, uint256 maxSupply, uint64 eta)`, `MaxSupplySet(bytes32 indexed by, uint256 oldMaxSupply, uint256 newMaxSupply)`, `MaxWrapSupplyProposed`, `MaxWrapSupplySet` (the same shapes) | `UnderlyingInvalid(address)`, `DecimalsUnreadable(address)`, `RateInvalid(uint256,uint256)`, `RateConfigInvalid()`, `WrapTooSmall()`, `UnwrapTooSmall()`, `UnwrapBelowMin(uint256 out, uint256 minOut)`, `UnwrapRecipientInvalid(address)`, `InsufficientReserve(address,uint256,uint256)`, `ReserveShortfall(address,uint256,uint256)`, `UnderlyingTransferMismatch(address,uint256,uint256)`, `UnknownUnderlying(address)`, `RateFixed()`, `NotRateAdmin()`, `RateChangePending()`, `NoRateChangePending()`, `RateChangeNotReady(uint64)`, `RateChangeExpired(uint64)`, `RateStepTooLarge()`, `RateChangeUndercollateralized(uint256,uint256)`, `WrapPausedForRateChange(address)`, `WrapDisabledFor(address)`, `DuplicateUnderlying(address)`, `RateDecreaseWithDisabledLeg()`, `UnderlyingRequired()`, `NotGuardian()`, `NativeValueMismatch(uint256 value, uint256 expected)`, `NativeNotGasless()`, `WrapOrderInvalid(address)`, `WrapReceivedMismatch(uint256,uint256)`, BUILT, build 3zb + 3zc: `MaxWrapSupplyExceeded(uint256 totalWrapped, uint256 maxWrapSupply)`, `MaxWrapSupplyInvalid()`, `MaxSupplyBelowSupply(uint256,uint256)`, `MaxSupplyBelowWrapCap(uint256,uint256)`, `MaxWrapSupplyBelowWrapped(uint256,uint256)`, `MaxWrapSupplyAboveMaxSupply(uint256,uint256)`, `FailedCall()`, `SafeERC20FailedOperation(address)`, `InsufficientBalance(uint256,uint256)`, `HtsQueryFailed(address u, int64 responseCode)`, `AssociateFailed(int64)` |
| `OpenFactory` | `TokenCreated(…)` ([CTR-TOK-0025](#CTR-TOK-0025)); built; the v1 factory keeps `TokenDeployed(…)` (Zether) | as [above](#factory-interface) |

The node's event normaliser adds `Wrapped`, `Unwrapped`, `ReserveAdded`, `RateChange*`, `WrapDisabled`,
`MetaNonceCancelled`, `TokenCreated`, `TradeFilled`; `PaymentSettled` and `MetaTransactionExecuted` keep their
fields. A gasless unwrap emits the same `Unwrapped` as a direct unwrap, plus `MetaTransactionExecuted`.

## 8. Storage layout (clones)

<a id="CTR-TOK-0024"></a>**CTR-TOK-0024** — **Libraries, namespaces and size budget.** Heavy logic lives in **external**
libraries, linked at deploy and called by `DELEGATECALL` (≈ 2.6 k gas on the first call of a transaction, 100 after);
each library ≤ 24,576 B.

| Library | Content | Kinds |
|---|---|---|
| `TradeLib` (built, 3,104 B) | `TradeOrder` checks, `mtxTrade`, `mtxCancelOrder`, `mtxInvalidateNonces`, `restorePulled` (CTR-DEX-0027), the token side of fills; `scaas.trade` | all |
| `GovernanceLib` | flag validation, owner, roles, grants, the two-call delay, `disableFeature`, the limited path of `use`, a `NORMAL*` kind's rescue; `scaas.governance` (BUILT on branch `governance`, 13,181 B; [CTR-GOV-0001](../decisions/CTR-GOV-0001.md)); later, in a regulated release, freeze / force / pause / the receiver check | all, and `SCaaSDex` |
| `WrappedLib` (built, 11,658 B) | legs; the core of wrap and unwrap **without a destination** (pull, rate, reserve; pay out); rate changes with timelock; `disableWrap`; the reserve invariant | `WRAPPED*` |
| `ZetherLib` (built, 15,662 B) | statements, verifier calls, account updates, roll-over, shield / unshield, disclosure entries | `*_ZETHER` |
| `HederaLib` | HIP-632 signature path (`requireValid`, public view, linked; 753 B), HTS associate | all (branch on `IS_HEDERA`, [CTR-TOK-0023](#CTR-TOK-0023)) |

- **Pay stays inline** (controller ruling, pending the owner): `mtxPay`, `payWithFee` and `mtxPayWithPayeeFee` are thin builders over the inline `MetaTransfer` core, which a library cannot call; each checks the `PAYABLE` flag.
- **Inline in the token**, never behind a library: ERC-20 `transfer`/`transferFrom`, the core of a `MetaTransfer`, and
  the per-transfer administration check of a regulated implementation (a bit test plus a mapping read, cheaper than a `DELEGATECALL`); a plain implementation has none: a plain `transfer` and `mtxTransfer` add no storage read ([CTR-GOV-0011](../decisions/CTR-GOV-0011.md)).
- **Signature check:** one internal `SigCheck` for every contract ([CTR-MTX-0025](metatx.md#CTR-MTX-0025)).
- **Storage:** every module keeps its state in its own ERC-7201 namespace: `scaas.metatx`, `scaas.token` (identity:
  creator, version, kind, decimals, name, symbol), `scaas.governance` (features, owner, roles, grants, the delay state, `rescueTo`), `scaas.trade`, `scaas.pay`, `scaas.regulated` (the regulated release, BUILT: `src/regulated/RegulatedLib.sol`, checked in `test/v2/Layout.t.sol`), `scaas.underlying` (with `maxSupply`), `scaas.zether`. A library gets
  its storage pointer from the fixed slot, so libraries never overlap; a test proves that a write through one library
  never changes another namespace.
- **Size budget:** each token implementation ≤ 20,480 B (≈ 4 KB left for later streams); CI fails the build when a
  contract exceeds its budget. **Transitional (BUILT, P1e):** `scripts/size_gate.py` runs in CI over
  `forge build src --sizes --json` as a ratchet (controller ruling, pending the owner): token implementations ≤ 20,480 B,
  other contracts ≤ 24,576 B, init code ≤ 49,152 B, and a contract named in `smartcontracts/evm/size-baseline/`
  may exceed its limit but never its recorded size (UA-4, with the UA ledger: `NormalToken` 31,770 B, `WrappedToken` 39,189 B, `NormalZetherToken` 40,067 B, `WrappedZetherToken` 49,778 B, and its init code 51,473 B as the entry `WrappedZetherToken.init` over EIP-3860; owner decision 2026-10-11: optimise
  later, wait for the Glamsterdam fork, code size is not a concern; `UARegistry.init` 53,736 B, `typed-signing`: over EIP-3860, under Amsterdam's 131,072 B); the baseline does not tighten itself, so a smaller contract's entry is lowered by hand.
  Every token implementation now needs a chain with 64 KiB code (anvil `--code-size-limit 65536`, SCaaS testnet), and
  `deploy.sh` and the node e2e pass `--code-size-limit 65536` to `forge script` (`deploy.sh` also `--slow`: one tx per block; parallel broadcast can strand a deploy tx that doesn't fit the block's remaining gas).
  **Flag:** with P2a `NormalToken` is over its 20,480 B budget (still under EIP-170).
  **Ceiling (BUILT on branch `governance`, T2, `7edcad34`; [CTR-GOV-0019](../decisions/CTR-GOV-0019.md)):** `size_gate.py` refuses a runtime above 131,072 B and an init code above 262,144 B, and the baseline's sorted `_above64KiB` list names every contract above 65,536 B; a computed list that differs from it in either direction fails, so a kind that crosses is named in a commit. Today the list is `WrappedPqzToken` (72,160 B). Baseline runtimes: `NormalToken` 40,853 B, `WrappedToken` 52,297 B, `NormalZetherToken` 50,547 B, `WrappedZetherToken` 62,472 B, `NormalPqzToken` 56,191 B, `WrappedPqzToken` 72,160 B, `SCaaSDex` 33,574 B, `GovernanceLib` 13,181 B. A kind above 64 KiB deploys only where the chain's code limit allows it (`CHAIN_CODE_LIMIT`, [networks/evm.md](../networks/evm.md#NET-EVM-0006)); size reduction is decided later. **Change (owner 2026-11-07, T66b, `816f226d`):** the window is closed: no contract is above 65,536 B ([CTR-TOK-0030](#CTR-TOK-0030)), `_above64KiB` and the `.init` rows are gone, and the stop line is the 60 M line of each row's form (an error; the 57 M line a notice): release 35,386 / 33,594 B, body module 35,570 / 33,780 B, library 35,694 / 33,903 B, plain 35,286 / 33,516 B, each form pinned in `_forms`; the ceiling stays. The figures above are the old baseline.

<a id="CTR-TOK-0030"></a>**CTR-TOK-0030** — **Body modules: every body but the ERC-20 core runs in a `DELEGATECALL` module of its kind** (owner
2026-11-07, lever L in its forward form, [CTR-GOV-0019](../decisions/CTR-GOV-0019.md)'s
Change; the owner's rulings of 2026-11-09 below; **BUILT** on branch `ua-mtx-merge`, T66b; UNAUDITED). Every deployed contract
fits one transaction of 60 M (`asked = (regular + state) × 1.05`, regular × 1.05 < 2^24), so no release needs a chain's
own code limit above 65,536 B.

- **The token keeps every entry point** (signature, mutability, ABI, events and errors as before; each face also declares
  the events and errors of its kind's interfaces, so a client decodes a module's or a library's log and revert) and these
  bodies: the ERC-20 core (`transfer`, `transferFrom`, `approve`, `balanceOf`, `allowance`, `totalSupply`, `name`,
  `symbol`, `decimals`, `balanceOfUA`, `transferToUA`), the identity views (`kind`, `factory`, `FACTORY`, `implementation`,
  `modules`), the env words read on chain (`registry`, `chainUid`, `IS_HEDERA`, `SMART_KEY_ACCOUNT_IMPL`, and
  `REGISTRY_CODEHASH`, `RATE_WINDOW` where the kind has them), `_update` with its hooks, `_msgSender` and the one guard.
  Every other entry is a stub that forwards the unchanged calldata by `DELEGATECALL` to one module of its kind.
- **Stubs.** A stub carries no modifier. A guarded entry (`nonReentrant` or `governed` before) calls `_forward(module)`:
  enter the guard, `DELEGATECALL` of `msg.data`, on failure revert with the module's revert data verbatim (the revert undoes
  the enter), exit the guard, return the module's return data verbatim. An unguarded entry calls `_forwardRaw(module)`, the
  same without the guard; a `view` or `pure` entry forwards through a cast and keeps its mutability. A stub never re-encodes.
- **A module** is compiled from its kind's own core (bases and hooks) and holds one group of bodies. Its constructor takes
  the kind's constructor arguments without a module list (`(factory_)` on 0–5, `(factory_, abi.encode(bytes32
  registryCodehash))` on 8–13), so every immutable a moved body reads holds the implementation's value. Every entry of a
  module face is `onlyDelegated` (`NotDelegated()` on a direct call); the identity views (`kind`, `moduleGroup`, `factory`,
  `FACTORY`, `REGISTRY_CODEHASH`, `pqzSet`) read no value-bearing state and answer a direct call. A module entry has no
  `nonReentrant` and no `governed` (the stub holds the guard for the frame) and the token entry's mutability exactly
  (`payable` where the token's is). No `SELFDESTRUCT`, no `CALLCODE`, `DELEGATECALL` only to the release's libraries; no
  state variable of its own (its storage layout equals its kind's, pinned per module); one hop: a module never calls
  another module, and reaches another group's body only by the self-call the body made before. `implementation()` stays a
  view of the token.
- **Wiring.** The module addresses are immutables of the implementation, from its `implArgs`, one named struct decoded once:
  `abi.encode(ImplArgs{address[] modules})` on 0–5 and the DEX, `abi.encode(RegulatedImplArgs{bytes32 registryCodehash;
  address[] modules})` on 8–13. The implementation's constructor checks each module: code present and the count
  (`ModuleMissing(i)`), then `kind()`, `moduleGroup()` for its slot, `factory()`, `REGISTRY_CODEHASH()` on 8–13 and
  `pqzSet()` (the set's identity: the self-test hash, `SET_DIGEST` once [CTR-PQZ-0042](pq-zero-knowledge.md#CTR-PQZ-0042) is built) on 4, 5, 12, 13 (`ModuleMismatch(i)`); `modules()` lists them. The release's env pins
  each module's code hash beside the libraries (`LibraryCodeHashMismatch`), and `OpenFactory` refuses a release whose
  `modules()` names an address outside its env (`ModuleNotPinned`; `ModulesUnreadable` when the view fails) on
  `deployTokenImplementation`, `deployDexImplementation`, `createTokenUnregistered` and `deployImplementation`. A module holds no chain
  value: it is deployed by CREATE2 through the deterministic deployer with `DEPLOY_SALT`, at the same address on every chain.
- **Every class's release is module-checked** (owner 2026-11-10). The token kinds, the DEX and every generic class
  (`deployImplementation`: `PqChat`, class 3) are checked by the same `_checkModules`. Every release of every class answers
  `modules()`; an empty list is allowed (a class with no body module answers `[]`). The answer is fixed by the release's
  code (immutables or constants, never storage): the factory reads it once, at the release (on `createTokenUnregistered` at
  each creation), so an answer that could change after the check is not allowed. In the repository every `modules()` reads
  immutables only: the twelve token kinds, the DEX (its D) and `PqChat` (`PqChatTopics`). Only the factory makes a
  release: `deployTokenImplementation`, `deployDexImplementation` and `deployImplementation` are registrar-only and `CREATE2` the given
  init code inside the factory; no path registers an implementation by address (`createTokenUnregistered` clones a
  caller-named implementation of kind 0 or 1 without registering it, version 0, and checks it, its modules included, at
  each creation). The factory already deployed on the SCaaS testnet is immutable and keeps the old behaviour (no module
  check on `deployImplementation`); the check applies to the releases registered on a factory built from this code.
- **Modules by function (owner 2026-11-10; BUILT on branch `ua-mtx-3p`, group 3p; UNAUDITED).** On every kind a module
  holds one function: A admin, P pipeline / pay, T trade, **W wrap only**, **R regulated only**, Z Zether, Q PQZ, **S** the PQZ
  state (was Q2), **O** the anonymity pool (owner 2026-12-06, group id 13; on the Zether kinds 2, 3, 10, 11 BUILT on branch
  `zether-pool-l2`, UNAUDITED; on the PQZ kinds SPECIFIED, the PQZ pool's L2 plan). Kinds 8, 10, 12 rename their W to R; kinds 9, 11, 13 split their W into W (wrap) and R (the regulated layer's
  entries: the same 14 on every regulated kind), one more module per release; kinds 5 and 13 rename Q2 to S. The compliance
  hooks that wrap and unwrap call are internal and stay compiled into W; only the regulated entries move. The token ABI, the
  storage (a module has its core's layout), the call count (one hop) and every rule are unchanged; the group ids keep their
  values (W 4, S 8 as Q2's) and R takes 12. `script/modules/gen_faces.py` assigns the entries (`R_ENTRIES`, `S_SETTERS`), and
  `test/modules/Groups.t.sol` pins which module holds which entry and that every stub reaches its module.
- **Rule 4, one cold account where there was one.** Module P compiles `MtxPipelineLib`'s code in (the library's entries are
  thin wrappers of internal twins; P overrides the 15 pipeline hooks), T compiles `TradeLib`'s core and the trade
  authorisation in, A the two payment views. W, R, Z, Q, S, `GovernanceRouter` and the wallets keep the library call.
  `MtxPipelineLib` and `TradeLib` stay libraries: the router, the wallets and the DEX call them.

| Group | id | Bodies | Links |
|---|---|---|---|
| **P** | 1 | the signed pipeline, named transfers, pay and the relay fee; the tax entries on 8–13 | `HederaLib`; `RegulatedLib` on 8–13 |
| **T** | 2 | trade; `mtxLiquidityPull` (the DEX's liquidity pull, [CTR-DEX-0030](dex.md#CTR-DEX-0030)) | — |
| **A** | 3 | governance, `initialize`, `validateEnv`, the tables and token meta (`supportsInterface` answers `ILiquidityPullToken`); `mint`, `mintToUA`, `burn` on the normal kinds | `GovernanceLib`; the kind's init / env libraries |
| **W** | 4 | wrap only (1, 3, 5, 9, 11, 13): wrap, unwrap, rates, reserve, legs, the wrap limits, `mint` / `mintToUA` of the wrapped kinds, the wrapped layer's `rescue` and `underlyings`; the compliance hooks wrap and unwrap call stay compiled in from the kind's core | `WrappedLib` (`ZetherWrappedLib` / `PqzWrappedLib` where the kind has them) |
| **R** | 12 | regulated only (8–13): the regulated layer's 14 entries (freeze, pause, force and operator transfers, orders, `canReceive`, `regulatedConfig`, the kind's `disableFeature`) | `RegulatedLib`, `GovernanceLib`; `WrappedLib` on 9, 11, 13 |
| **Z** | 5 | Zether (2, 3, 10, 11) | `ZetherLib`, `ZetherWrappedLib` |
| **Q** | 6 | PQZ (4, 5, 12, 13): the ops and their verdict entries | `PqzTransferLib`, `PqzBurnLib`, `PqzStateLib`, `PqzViewLib`, `PqzWrappedLib` |
| **S** | 8 | on 5, 12 and 13: the PQZ state, setters and views (Q split by the rule below; named Q2 until 2026-11-10; on 12 since owner 2026-11-13) | the PQZ libraries |
| **D** | 10 | the DEX's 22 governance entries (`SCaaSDexGovernanceModule`); from build 3zb + 3zc (SPECIFIED, owner O8, [CTR-TOK-0030](../decisions/CTR-TOK-0030.md)'s Change) 26: also the four powers `setMarket`, `setExchangeTarget`, `setListedOnly`, `setFeeSplit` ([dex.md](dex.md#dex-governance-module)) | `GovernanceLib` |
| **O** | 13 | the anonymity pool's entries and views on the Zether kinds 2, 3, 10, 11 ([ZAP-0066](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0066), [zether.md §23](zether.md#23-anonymity-pool-zetherpool)); last in `modules()`, after R; BUILT on branch `zether-pool-l2`, UNAUDITED. On the PQZ kinds 4, 5, 12, 13: the PQZ anonymity pool's entries and views ([PQP-0004](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0004), [pq-zero-knowledge.md, the pool](pq-zero-knowledge.md#pqz-pool)); last in `modules()`; BUILT on branch `pqz-pool-l2`, UNAUDITED (release pin `test/v2/LinkClosure.t.sol` `test_closure_poolRelease_kinds_4_5_12_13`) | Zether: `ZetherPoolLib`, `ZetherPoolSpendLib`, `PoseidonBls`; PQZ: `PqzPoolInitLib`, `PqzPoolDepositLib`, `PqzPoolStmtLib`, `PqzPoolWithdrawLib`, `PqzPoolExitLib`, `PqzPoolViewLib` and the set's two hash libraries `PqzPoolHashMds`, `PqzPoolHashP2` (one deployment per set, shared by the four kinds) |
| **L** | 11 | the DEX's liquidity entries `mtxLiquidity` and `liquidityOrderDigest` (`SCaaSDexLiquidityModule`, [CTR-DEX-0030](dex.md#CTR-DEX-0030)); `mtxLiquidity`'s stub is an S1 variant (the DEX's `nonReentrant` around a DELEGATECALL with a normal return) | — |

Ids 7 (P2, pay) and 9 (G, governance) are reserved for the splits below. **Modules per kind and runtime (B)**, release
first (`forge build src --sizes` on branch `ua-mtx-3p`, the modules by function of 2026-11-10; the T66b 4.4 figures before it
are in [decisions.md](../decisions/CTR-TOK-0030.md)):

| Kind | Release | P | T | A | W | R | Z | Q | S |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 `NormalToken` | 13,888 | 24,300 | 17,424 | 24,021 | | | | | |
| 1 `WrappedToken` | 19,532 | 24,728 | 18,799 | 19,673 | 26,138 | | | | |
| 2 `NormalZetherToken` | 17,242 | 25,288 | 17,418 | 23,490 | | | 21,948 | | |
| 3 `WrappedZetherToken` | 23,238 | 25,835 | 18,799 | 16,804 | 25,961 | | 28,287 | | |
| 4 `NormalPqzToken` | 19,199 | 25,495 | 17,474 | 26,438 | | | | 30,641 | |
| 5 `WrappedPqzToken` | 26,026 | 26,086 | 18,848 | 16,919 | 26,152 | | | 28,405 | 18,216 |
| 8 `NormalRegulatedToken` | 17,653 | 28,943 | 18,701 | 25,729 | | 11,778 | | | |
| 9 `WrappedRegulatedToken` | 23,250 | 29,378 | 20,170 | 21,369 | 27,239 | 11,999 | | | |
| 10 `NormalZetherRegulatedToken` | 20,773 | 29,960 | 18,701 | 25,217 | | 11,778 | 23,880 | | |
| 11 `WrappedZetherRegulatedToken` | 26,992 | 30,507 | 20,170 | 18,502 | 28,229 | 11,999 | 28,912 | | |
| 12 `NormalPqzRegulatedToken` (branch `pqz-three-keys`, 2026-11-13) | 23,543 | 30,458 | 18,971 | 28,824 | | 13,557 | | 24,018 | 19,388 |
| 13 `WrappedPqzRegulatedToken` | 29,795 | 30,783 | 20,219 | 18,608 | 28,420 | 12,048 | | 29,490 | 19,038 |

59 token modules (58 before 2026-11-13: kind 12 splits Q into Q and S, owner 2026-11-13, Q 33,633 -> 24,018 B, S 19,388 B, the face 23,368 -> 23,543 B; 55 before 2026-11-10: 9, 11, 13 split W into W and R) and the DEX's D (6,459 B; `SCaaSDex` 32,991 B at T66b 4.4). Liquidity (ua-mtx-liquidity, measured,
[CTR-DEX-0030](dex.md#CTR-DEX-0030)): T 17,418-20,219 B per kind (+3.1-3.2 KB: `mtxLiquidityPull`), A +27 B, the faces +154-181 B,
`SCaaSDexLiquidityModule` 19,055 B (it also holds the DEX-domain cancels, the owner's size ruling), `SCaaSDex` 32,809 B (fix2 2026-11-12: 19,487 B and 33,238 B). **Which entry runs where** (`script/modules/entries.json`, the
generator's input; a kind has the subset it declares):

| Group | Entries |
|---|---|
| kept in the token | `allowance`, `approve`, `balanceOf`, `balanceOfUA`, `chainUid`, `decimals`, `FACTORY`, `factory`, `implementation`, `IS_HEDERA`, `kind`, `modules`, `name`, `RATE_WINDOW`, `registry`, `REGISTRY_CODEHASH`, `SMART_KEY_ACCOUNT_IMPL`, `symbol`, `totalSupply`, `transfer`, `transferFrom`, `transferToUA` |
| P | `cancelNonce`, `executeMetaTransaction`, `metaPayId`, `mtxBatch`, `mtxBatchTransfer`, `mtxCancelNonce`, `mtxDigest`, `mtxExecute`, `mtxExecuteTransfer`, `mtxNonce`, `mtxPay`, `mtxPayWithPayeeFee`, `mtxPayWithTax`, `mtxRelayFee`, `mtxTransfer`, `mtxTransferDigest`, `mtxTransferWithFee`, `payLane`, `payWithFee`, `payWithFeeToUA`, `payWithTax`, `payeeFeeDigest`, `setTaxRate`, `setTaxRecipient`, `supportedModes`, `taxConfig`, `taxRateAt` |
| T | `cancelOrderDigest`, `invalidateNoncesDigest`, `minNonce`, `mtxCancelOrder`, `mtxInvalidateNonces`, `mtxTrade`, `mtxWrapOrder`, `pulled`, `restorePulled`, `tradeOrderDigest` |
| A | `acceptAdmin`, `bitLabel`, `burn`, `cancelGrant`, `chainEnv`, `creator`, `disableFeature`, `eip712Domain`, `features`, `GOV_ROUTER`, `grantDelay`, `grantOf`, `grantRole`, `hasRole`, `holderCount`, `initialize`, `lastProposedAt`, `lockedFeatures`, `mint`, `mintToUA`, `mtxBurn`, `mtxSelectors`, `admin`, `paymentCount`, `paymentsOf`, `pendingGrant`, `pendingAdmin`, `renounceAdmin`, `renounceRole`, `rescue`, `rescueTo`, `revokeRole`, `setGrant`, `supportsInterface`, `transferAdmin`, `underlyings`, `validateEnv`, `validBits`, `version` |
| W | `addReserve`, `cancelRate`, `collateralValue`, `disableFeature`, `disableWrap`, `executeRate`, `legOf`, `maxRateStepBps`, `maxSupply`, `mint`, `mintToUA`, `mtxAddReserve`, `mtxUnwrap`, `mtxUnwrapLeg`, `mtxUnwrapToUA`, `mtxWrap`, `mtxWrapLeg`, `mtxWrapToUA`, `pendingRate`, `previewUnwrap`, `previewWrap`, `proposeRate`, `rateAdjustable`, `rateDelay`, `rescue`, `setWrapLimits`, `setWrapMember`, `underlying`, `underlyings`, `unwrap`, `unwrapToUA`, `wrap`, `wrapLimits`, `wrapQuotaOf`, `wrapQuotaTotal`, `wrapToUA`; build 3zb + 3zc (SPECIFIED): `maxWrapSupply`, `pendingSupplyCaps`, `reserveValue`, `setMaxSupply`, `setMaxWrapSupply`, `totalWrapped` |
| R (8–13) | `canReceive`, `disableFeature`, `forceTransfer`, `freeze`, `freezeOf`, `isFrozen`, `operatorTransfer`, `order`, `pause`, `recordOrder`, `regulatedConfig`, `revokeOrder`, `unfreeze`, `unpause` |
| Z | `accountState`, `auditorKey`, `auditorMode`, `burnVerifier`, `confidentialFee`, `curve`, `disableFeature`, `disclosure`, `disclosureMode`, `envelopeBinding`, `executeRate`, `maxDecryptableShielded`, `minDecoyFee`, `mtxConfidentialTransfer`, `mtxConfidentialTransferCompact`, `mtxConfidentialTransferSingle`, `mtxRollOver`, `mtxRollOverBatch`, `mtxRollOverSigned`, `mtxSetRollOverMode`, `mtxShield`, `mtxUnshield`, `mtxUnshieldUnwrap`, `mtxWrapShield`, `registered`, `rescue`, `sendCounter`, `shieldScale`, `totalShielded`, `transferEntry`, `transferMemo`, `underlyings`, `verifier` |
| Q | `auditorMode`, `auditorUA`, `confidentialFee`, `disableFeature`, `disclosureMode`, `envelopeBinding`, `executeRate`, `maxShielded`, `minDecoyFee`, `mtxConfidentialTransfer`, `mtxConfidentialTransferCompact`, `mtxConfidentialTransferSingle`, `mtxConfidentialTransferSingleCompact`, `mtxPrepareAcc`, `mtxRollOver`, `mtxShield`, `mtxUnshield`, `mtxUnshieldUnwrap`, `mtxWrapShield`, `pqzAcc`, `pqzAccount`, `pqzCancelVerifier`, `pqzDebitRecord`, `pqzEntryBlob`, `pqzPending`, `pqzPendingCt`, `pqzRevokeVerifier`, `pqzSetVerifier`, `pqzVerifyConfig`, `precompile`, `proofStore`, `proofSystemId`, `rescue`, `setProofStore`, `setVerifierFee`, `shieldScale`, `totalShielded`, `transferCiphertextHash`, `transferEntry`, `verifier` |
| O (2, 3, 10, 11; BUILT on branch `zether-pool-l2`) | `mtxPoolDepositHidden`, `mtxPoolDepositPublic`, `mtxPoolRagequit`, `mtxPoolSetAspRoot`, `mtxPoolWithdraw`, `mtxPoolWithdrawHidden`, `poolAspRoots`, `poolAuditorLink`, `poolConfig`, `poolCredit`, `poolDeliveries`, `poolDeliveryCount`, `poolDeposit`, `poolDepositCount`, `poolDeposits`, `poolId`, `poolLeaves`, `poolNextIndex`, `poolNonce`, `poolNullifier`, `poolOn`, `poolRoots`, `poolSink`, `poolSpends`; on 10 and 11 also `poolAssocRoots`, `poolExclude` |
| S (5, 12, 13) | `auditorMode`, `auditorUA`, `confidentialFee`, `disclosureMode`, `envelopeBinding`, `maxShielded`, `minDecoyFee`, `pqzAcc`, `pqzAccount`, `pqzCancelVerifier`, `pqzDebitRecord`, `pqzEntryBlob`, `pqzPending`, `pqzPendingCt`, `pqzRevokeVerifier`, `pqzSetVerifier`, `pqzVerifyConfig`, `precompile`, `proofStore`, `proofSystemId`, `setProofStore`, `setVerifierFee`, `shieldScale`, `totalShielded`, `transferCiphertextHash`, `transferEntry`, `underlyings`, `unwrapBinding`, `verifier` |

An entry in two rows runs in the module of the kind's own override: `setVerifierFee` (group 3t, [CTR-PQZ-0036](pq-zero-knowledge.md#CTR-PQZ-0036)) in Q on 4, in S on 5, 12, 13; `disableFeature` in A on 0, 2, 4, in W on 1, in R on
8–13, in Z on 3, in Q on 5; `mint`, `mintToUA` in A on the normal kinds, in W on the wrapped ones; `rescue`, `underlyings` in A on
0, 2, 4, 8, 10, 12, in W on 1, 9, 11, 13, in Z on 3, in Q on 5; `executeRate` in W on 1, 9, in Z on 3, 11, in Q on 5, 13; the
confidential entries in Z on the Zether kinds and in Q on the PQZ kinds. On 5, 12 and 13 every PQZ `view` / `pure` entry but
`verifyTransferAmount`, and the four setters, run in S (5's `underlyings` too; 13's runs in W; 12 has no wrap entries).
**Since the second-auditor round** ([SAU-0037](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0037); BUILT, UNAUDITED) the statement
views of the PQZ kinds run in neither Q nor S: `burnStatement`, `disclosureStatement`, `transferStatement`,
`transferSingleStatement`, `verifyTransferAmount` and, on the wrapped kinds, `unshieldUnwrapStatement` are declared on the
face and forwarded to the linked `PqzViewLib`; the rows above no longer list them.

- **Splitting rule and growth (owner 2026-11-09, T66b spec §11 (b), (e), (g)).** A module that passes 33,780 B of runtime
  (≈ 57 M asked; hard line 35,570 B ≈ 60 M) splits along its domains and never forwards to its sibling: Q into the ops and
  their verdicts (Q) and the state, setters and views (S, Q2 until 2026-11-10), built on 5, 12 and 13 (12 by the owner's ruling of 2026-11-13, ahead of its line); P into the pipeline and named transfers (P)
  and pay with the relay fee (P2), on no kind today (the largest P 30,783 B); A into A and G, the governance entries, when
  A passes the line; the DEX's D the same. A later governance version grows `GovernanceLib` first (14,513 B; lines 33,903 B
  and 35,694 B). The byte lines are fitted estimates; the asked gas decides. **Ask first** (owner 2026-11-11,
  [CTR-TOK-0030's Change](../decisions/CTR-TOK-0030.md)): no module is split and no size lever applied without asking the owner; a
  module or library past its notice line stops the work, its measured sizes are reported, and the owner chooses the split above
  or another way.
- **Pay stays in P, one per kind (§11 (g), kept as specified).** The T66b 4.4 comparison on the final tree (every kind's P split, a comparison build only): the twelve pay modules would be 15,336–15,407 B on 0–5 and 19,883–19,962 B on 8–13, and they all differ with immutables, link references and metadata zeroed (first difference at byte 22–23, the dispatcher's jump targets; the nearest pairs, kinds 0 / 2 and 8 / 10, at bytes 72 and 515): each kind's hooks (`_mtxRule`, `_uaAllowed`, `_update`, the regulated hooks) are compiled into its pay bodies. A shared pay module (one regulated module for 10–13,
  or one per family) is recorded for a later switch: it needs those hooks as data, a cross-kind check, one storage layout for
  the pay namespaces and its own review; a switch is a new release of the kinds.
- **Costs, measured old → new.** A named transfer runs in P with the pipeline compiled in (`mtxTransfer` 86,118 → 83,668 on
  `NormalToken`); a governed op pays the forward hop (`mtxMint` through the router 100,152 → 103,532). A relayed PQZ op crosses
  two more frames (the stub to P, the self-call's stub to Q), each copying the envelope: the split-overhead bounds are PQZL
  99,000 and PQZH 335,000 gas (owner 2026-11-09, §11 (i); inside the PQZ calldata cost accepted 2026-11-07) and
  `PQZ_DEBIT_MIN_GAS` moved with it ([pq-zero-knowledge.md](pq-zero-knowledge.md), §11 (j)). The named path is held to
  `named < generic + 7,000` (owner 2026-11-09, §11 (h): `mtxUnwrap` 160,749, the generic `mtxExecute` 154,866).

**Transitional (BUILT, P1d).** `MetaTokenBase` state is in `scaas.token`, the legs in `scaas.underlying`
(`0x38d6f7ed…cd1000`); the rest is OpenZeppelin ERC-20 slots 0–4 only.

Each clone has its own storage, `DELEGATECALL`ing a never-upgraded implementation, so there is no cross-version layout
constraint. The layout is still pinned (indexers and storage proofs read `reserve`) by `test_storageLayoutIsPinned`,
which compares the solc `storageLayout` in the build artifact (`extra_output`) with `test/v2/layout/*.json` per
implementation (the same data as `forge inspect <Contract> storageLayout`, without enabling `ffi` in tests). Order
(OpenZeppelin 5.2, non-namespaced):

| Slot | Owner | Variable |
|---|---|---|
| 0–4 | `ERC20` | `_balances`, `_allowances`, `_totalSupply`, `_name`, `_symbol` (last two unused; getters overridden); nonces live in ERC-7201 `scaas.metatx` |
| NS+0 | `WrappedLib` (`scaas.underlying`) | `legs` `mapping(uint256 ⇒ Leg)` at `keccak256(abi.encode(i, NS))`: slot a `token ‖ decimals ‖ wrapEnabled ‖ adjustable`, +1 `num ‖ den`, +2 `reserve` |
| NS+1, NS+2 | 〃 | `legIndex` `mapping(address ⇒ uint256)` (index + 1); `pending` `PendingRate` (one per token) |
| NS+3 | 〃 | `legCount ‖ rateDelay ‖ maxRateStepBps` (roles and flags are in `scaas.token`) |

```solidity
struct Leg { address token; uint8 decimals; bool wrapEnabled; bool adjustable;   // slot a (adjustable copied here so a
                                                                                  //   fixed-rate wrap reads no config)
             uint96 num; uint96 den;                                              // slot b
             uint256 reserve; }                                                   // slot c
struct PendingRate { uint8 leg; uint96 num; uint96 den; uint56 eta; }           // one slot; eta == 0 ⇒ none
```

Immutables (implementation): `FACTORY`, `_SELF`, `SMART_KEY_ACCOUNT_IMPL`, `_SMART_KEY_CLONE_CODEHASH`, `CHAIN_UID`, `IS_HEDERA`;
constant `KIND`. The ticket and sender live in transient storage, never in a slot.
The constructor sets `scaas.token.initialized` on the implementation's own storage (it cannot be initialized). Renouncing
the rate admin sets `rateAdjustable = false`, `rateAdmin = 0` and drops the pending change; the per-leg `adjustable`
copy stays set (wrap then reads an empty `_pending`, one extra SLOAD), so fixed-at-creation tokens keep the cheap path.
The controls of flags 5–9 live in the `scaas.regulated` namespace ([asset-suite.md](asset-suite.md#storage), [CTR-TOK-0024](#CTR-TOK-0024)).

<a id="CTR-TOK-0031"></a>**CTR-TOK-0031** — **Wrap and unwrap limits on the hybrids of the wrapped kinds** (owner 2026-11-10, the rulings of
[`superpowers/specs/2026-11-10-wrap-limits.md`](../superpowers/specs/2026-11-10-wrap-limits.md); [decisions.md](../decisions/CTR-TOK-0031.md);
**BUILT** on branch `ua-mtx-wraplimit`, group 3l; UNAUDITED). Three SCaaS bits, valid only on a **hybrid** (`maxSupply ≠ 0`) of
kinds 1, 3, 5, 9, 11, 13: 25 `WRAP_LIMIT` (a capability), 26 `WRAP_LIST` (a power), 27 `REDEEMER` (a scalar power); a pure-wrap
token's creation with any of them is refused (`WrapControlNeedsHybrid`), the normal kinds refuse them (`FeatureInvalidForKind`).

- **Limits.** Per leg, per direction, a short and a long fixed window `(perUser, tokenWide, period)`, each part off at 0, counted
  in the underlying moved (a wrap's measured `received`, an unwrap's `out`) in quanta of `10^unitExp` raw units (`unitExp`
  fixed by the first configuration); `perUser ≤ 2^19 − 1`, `period` whole minutes up to `2^20 − 1`. The subject is the payer
  of a wrap (the caller, the signer, the order's `o.from`) and the holder of an unwrap (the signer's id, never `UA_POOL`; the
  proof's sender of an unshield-unwrap); the net credit goes to the id credited (`to`, `toUA`, the order's destination).
- **The net rule and the decay.** Once bit 25 holds and the first configuration is written, every wrap credits and every
  unwrap debits the id's base `b` (quanta, rounded against the id) and its weighted-average start (an absolute minute,
  `uint64`); with `netUnwrap` on or `decayDays ≠ 0` an unwrap needs `q ≤ E`, `E` the base decayed linearly to 0 over
  `decayDays` from the start. A holder of bit 27 unwraps past `E`; the excess (raw units) is a use of its grant.
- **Lists.** A wrapper list and an unwrapper list; bit 26's holder writes members at once
  (`setWrapMember(bytes32 account, bool canWrap, bool canUnwrap, bytes32 chainUid_)`).
- **Governance.** `setWrapLimits(WrapLegLimits[] legs, bool netUnwrap, bool wrapList, bool unwrapList, bytes32 chainUid_)`
  (the owner, directly or through `GovernanceRouter`'s `mtxSetWrapLimits`): a wrap-side relaxation or an unwrap-side
  tightening waits the factory's `noticePeriod()` (two calls, the same commitment, the same owner generation, in
  `[eta, eta + delay]`); the rest applies at once. `disableFeature` of 25, 26, 27 is refused while a control under it is on.
  **The chain word** (owner O5 / O6; BUILT, build 3zb + 3zc, branch `burner-wrap-caps`): both
  direct entries take a trailing `chainUid_`, checked after the caller (`setWrapLimits`: `NotAdmin`, then
  `ChainUidMismatch`, before any write and before the library's own checks; `setWrapMember`: a stranger keeps its refusal,
  a holder's word before any write); the word is not part of the pending's commitment; the router ops `mtxSetWrapLimits`,
  `mtxSetWrapMember` sign `bytes32 chainUid` as the last op field ([CTR-GOV-0028](../decisions/CTR-GOV-0028.md)'s Change). The
  wrap-limit windows and the supply caps both bind a wrap ([supply caps](#supply-caps)).
- **Storage.** `scaas.wraplimit` (pinned in `test/v2/layout/namespaces.json`): two config words and two token-wide window words
  per leg, one quota word per id and leg, a member byte per id, the pending; `Leg.ctl` at byte 24 of leg slot a, so a token
  without the bits, or never configured, reads nothing new on a wrap or an unwrap.
- **Disclosed** (`governance_bits.json` bits 25–27): the fixed-window burst, Sybil splitting, a first-come token-wide cap, the
  notice that may be 0, pre-configuration ids with `b = 0`, minted units never count, a rate rise not redeemable under the rule,
  entitlement for hire, the round trip that makes the start younger, the shielded id apart from the public id (Q17,
  ruled (a) by the owner 2026-11-10: disclosed, no new rule), the redeemer's reach and the instant stops that remain (a member removed, a redeemer revoked).

## 9. Gas

- Hot path (transfer, `pay`, fees, named functions) touches no kind-specific storage: the same SLOAD/SSTORE set as the measured
  built path, plus the payee comparison (< 100 gas); the `PAYABLE` gate adds one cold SLOAD of `scaas.token.features`
  to every pay entry (`mtxPay` on a fresh lane 56,182 vs 53,568, +2.6 k). Budget: every row of the gas table
  ([metatx.md](metatx.md#gas)) within **+300 gas** on the generic path; named `mtxTransfer` is +9 execution gas over
  `mtxExecuteTransfer` (33,681 vs 33,672): logged, not asserted.
- `mtxPay` adds one `keccak256` of 46 bytes (~40 gas) and saves the dynamic `data` and two words of calldata.
- `mtxBatch` saves the 21 000 intrinsic gas per item after the first, plus warm re-reads of shared slots (the fee
  recipient's balance, the relayer's own lane state), minus the ABI overhead of `MetaTransaction[]`/`bytes[]`. The
  token address itself is pre-warmed in a single transaction too (EIP-2929 `tx.to`), so there is no cold-account
  saving. The first use of a lane (+17 k) is unchanged.
- Wrap/unwrap: leg slots a–c (6 300 cold) + reserve SSTORE + one `balanceOf` before and one after the transfer + the
  transfer itself. No length SLOAD (legs are a mapping), and fixed-rate tokens read no rate-config slot (the
  `adjustable` flag lives in leg slot a); adjustable tokens add one `_pending` SLOAD (2 100). Multi adds one
  `_legIndex` SLOAD. Rate functions are rare: a multi `executeRate` reads every leg (≤ 8 × 3 cold slots) plus one
  `balanceOf` per leg.
- Gasless unwrap (estimate): envelope (≈ 35 k warm lane, plus the self-call and ticket ≈ 3 k) + fee if any (≈ 8 k) + leg reads, burn and reserve write
  (≈ 15 k) + the underlying's `transfer` and two `balanceOf` (≈ 30–40 k for a plain ERC-20). For a proxied stablecoin
  and a fresh recipient add its 0 → non-zero balance SSTORE (+20 k), the cold implementation hop (+2.6 k) and blacklist
  reads (+4.2 k): expect **≈ 110–130 k** for USDC to a new address, ≈ 85–100 k for a plain token to an existing
  holder.
- Size: the ratchet and the 131,072 B ceiling of [CTR-TOK-0024](#CTR-TOK-0024), enforced in CI; the rate
  timelock lives in `WrappedLib` (clone → implementation → library delegatecall keeps the clone's storage).

## 10. Hedera

<a id="CTR-TOK-0023"></a>**CTR-TOK-0023** — **Hedera is a per-chain variant, not a creator's choice, and has no child
contracts.** Each implementation is deployed with an immutable `IS_HEDERA`. When set, the signature check takes the
HIP-632 path and `WrappedLib` associates HTS underlyings fail-closed (`HederaLib`); the rules are
[NET-HED-0014](../networks/hedera.md#NET-HED-0014). The four copies of the HIP-632 override become one `IS_HEDERA` branch in `MetaTokenBase`
calling `HederaLib.requireValid`; every implementation carries the ≈ 0.5–1 KB of Hedera branches.

**Transitional (BUILT, P1c).** `IS_HEDERA` is built (kind `NORMAL` on Hedera is `NormalToken`; its Hedera child is
deleted). P1d deletes the wrapper children too: the fail-closed HTS check and association run in `WrappedLib` init under `IS_HEDERA`.
The signature rule is one `IS_HEDERA` branch in `MetaTokenBase` calling `HederaLib.requireValid` (`src/hedera/HederaLib.sol`),
not a per-child override or an abstract mixin on the base (a diamond with the tier); it serves `mtxTrade` too. Domain (with `salt` = the relay's block-0
hash, confirmed stable across mirror-node and relay restarts before it is fixed), ABI, events and tests are the EVM
ones. A plain transfer to `address(0)` fails at the shape step with OpenZeppelin's `ERC20InvalidReceiver` (as built: at
step 6 instead of step 8, "step 8 must not fail"; `mtxUnwrapWithFee` is decoded in `MetaTokenBase.fallback`, `dataEnd` too deep).

## 11. No migration

Nothing is deployed, so the one base and the one factory replace the built lines in place: there is no version
coexistence and no migration path. Clients still read the domain (`eip712Domain()`) and the pay lane (`payLane(payId)`)
per token, never from a constant ([CTR-MTX-0002](metatx.md#CTR-MTX-0002)). Client token records carry `kind`
(`NORMAL`, `WRAPPED`, `NORMAL_ZETHER`, `WRAPPED_ZETHER`), `features` and `lockedFeatures`, the underlying list, the per-leg rates (a read-only mirror of
`legOf`) and the pay-lane tag (`pay_lane_tag`); the node token table adds `kind` and reads `payLane`. A later bug fix
is a new implementation version in the factory and a voluntary move of value by its holders
([CTR-GEN-0002](README.md#CTR-GEN-0002)).

## <a id="conformance"></a>12. Conformance

Unit (forge, `test/v2/`):

| Area | Tests |
|---|---|
| Base | both typehashes pinned (`test_metaTxTypehashIsPinned`, `test_metaTransferTypehashIsPinned`, [CTR-MTX-0015](metatx.md#CTR-MTX-0015)); salted-domain KATs `test/vectors/metatx_kat.json` (v3 `MetaTransaction`, `MetaTxBase`; with the relayed calldata, P5; the v1 vector is in `legacy/p5/`) and `metatransfer_kat.json` plus an `mtxpay` vector with `batch = payLane(payId)`, `nonce = 0` and `mtxExecute` calldata vectors per allowlisted selector, all checked by Solidity, node and the client library (its lane derivation already equals `payLane`); `MetaNonceCancelled`; the allowance rule on every kind (EOA caller and EOA spender of `approve` refused); ERC-1271 400 k only for `SmartKeyAccount` clones; `chainUid()` equals the implementation's; the factory refuses an implementation with another `chainUid()` |
| Fees | percent on the basis, fee on top, 1 % cap on transfer, payment and `AMOUNT` selectors; `ABSOLUTE` selectors uncapped and `PERCENT` refused; `FeeRecipientIsPayee` for transfer, `pay`, `payWithFee`, bound and relayer-default |
| Gasless unwrap and wrap | `mtxExecute(unwrap(…))`: fee in wrapped units after the call; `UnwrapRecipientInvalid` for 0 and `address(this)`; `UnwrapBelowMin`; underlying revert (blacklist mock) reverts fee and nonce; sender-pays fee-on-transfer ⇒ `UnderlyingTransferMismatch`; ERC-777 mock whose hook re-enters (`cancelNonce`, `transfer`) mid-unwrap ⇒ `Reentrancy`; not allowlisted on tier 1; works on a disabled leg and during a pending rate change. `mtxExecute(wrap(…))` pays its fee from minted units. `mtxWrap` on `WrappedToken` (built, P2a; `WRAPPED_ZETHER` P3): price, minimum, fee to the relayer, `WrapReceivedMismatch`, unknown underlying refused |
| Named | `testFuzz_namedDigestEqualsGeneric` over random struct fields for every named function; a signature consumed by a named call fails on the generic path and vice versa; every `MtxModeShape` case; a no-fee struct signed with a leftover `fee ≠ 0` fails through `mtxTransfer`; `mtxPay` lane equals `payLane`; second `mtxPay` of a `payId` reverts `MetaTxBadNonce`; `payWithFee` with the same `entryRef` still emits `PaymentSettled` (documents the per-path limit); `mtxBatch` atomic (one bad item reverts all), length mismatch, empty |
| `NORMAL` | init mint to `initialHolder`; `mint` with `MINTABLE` and `MissingRole`; `burn` with `BURNABLE`; fixed supply without `MINTABLE`; `disableFeature(MINTABLE)` |
| `WRAPPED`, one leg | rate 1:1 equals the removed v1 wrapper's behaviour; rounding down on wrap/unwrap; `burned = ⌈out·q⌉`; `previewWrap` `used`; `WrapTooSmall`/`UnwrapTooSmall`/`UnwrapBelowMin`; two-argument `unwrap` = `minOut 0`; fee-on-transfer inbound measured; sender-pays fee-on-transfer reverts `UnderlyingTransferMismatch`; donation not counted; `ReserveShortfall` after a negative-rebase mock stops wrap and not unwrap; `addReserve`; decimals snapshot; init refusals |
| Rates | fixed ⇒ `RateFixed`; propose/cancel/execute; only the admin executes (`NotRateAdmin` for anyone else); delay and window bounds; an expired change counts as none for `proposeRate`, `pendingRate()` and the pause; step bound both directions at the exact edge; decrease refused without collateral, accepted after `addReserve`; execute refused with `ReserveShortfall` when any leg's balance is below its reserve (shock, then decrease); `collateralValue` saturates and `executeRate` exits early on a huge leg; revoking or renouncing the rate role leaves the rate, `disableFeature(RATE_ADJUSTABLE)` cancels a pending change; EOA admin refused at init; wrap paused on **every** leg while anything is pending, reopens on execute/cancel/expiry, unwrap and `addReserve` open |
| `WRAPPED`, several legs | 2–8 legs, duplicates, zero; per-leg reserves; unwrap bounded by `reserve_i`; guardian disable one-way and idempotence error; unwrap open on a disabled leg; `addReserve` refused on it; `RateDecreaseWithDisabledLeg`; the cross-leg scenario (pending decrease on leg `i`, flash-wrap of leg `j`) reverts `WrapPausedForRateChange` and a third-party `executeRate` reverts `NotRateAdmin`; single-asset ABI reverts `UnderlyingRequired` with more than one leg |
| Factory (`Factory.t.sol`) | zero `chain_uid` refused; envs (registrar, versioned, never changed, the factory's own; a release names a published one, an older env stays usable); library code hashes; deployment checks `kind()`, `factory()` and `chainUid()`, bubbles a constructor's revert, refuses reserved kinds, emits the release hashes; notice period; kind gate; `deprecateToken` refuses new tokens of that version; one `TokenCreated` with provenance; every leg indexed, native included; leg count by kind (`NORMAL` 0, `WRAPPED` 1–8); unknown version; salt scoped by creator and not reusable; `createTokenUnregistered` checked and recorded as version 0; the factory only forwards, the token validates flags and fields (`ConfigFieldForOtherKind`); only the factory initialises, once; `kind()` constant; sizes |
| Features | every invalid combination of [CTR-TOK-0022](#CTR-TOK-0022) reverts with its error (`FeatureInvalidForKind`, `LockedNotSubset`, `RoleWithoutFeature`); owner grant/revoke (two calls under `grantDelay`, `termsHash`, `cancelGrant`), `setGrant` and its refusals, leaves and their parent, holder `renounceRole`, `renounceAdmin` (refused while an unlocked bit has a live root; locked holders keep roles), `disableFeature` on a locked, a disableable and an already-clear bit; `PAYABLE` off ⇒ `supportsInterface(IERC20Payment)` false and pay reverts; rate fixed vs adjustable; guardian; the hybrid's cap on every path; rescue; flags 5–9 refused (`FeatureNotBuilt` on `NORMAL`, `WRAPPED`, `FeatureInvalidForKind` on the confidential kinds); a plain `transfer` and `mtxTransfer` add no storage read on every kind (CTR-GOV-0011, `test/vectors/plus_zero_slots.json`); every non-view selector classified (`test/vectors/selector_audit/`). Suites: `test/governance/` (BUILT on branch `governance`) |
| `BURNER` (BUILT, build 3zb + 3zc; [CTR-GOV-0029](../decisions/CTR-GOV-0029.md)) | `test/governance/GovBurner.t.sol`, `GovBurnerKinds.t.sol`, over the six Normal kinds: init refusals (`FeatureConflict(30, 2)`, bits 30 / 31 on the wrong kinds, `roles.burner` without the bit or on a wrapped kind, the seat with `admin == 0` and bit 30 unlocked); never enabled after creation; `maxWrapSupply ≠ 0` refused at both Normal refusal sites; the seat burns by `burn`, `mtxBurn` (native and derived UA) and generic `mtxExecute` (the positive control); a non-holder `MissingRole(30, id)` on each path; a `LIMITED` holder past each grant word; a leaf debits its parent; nobody burns after `revokeRole` or `disableFeature(30)`; own balance only; the confidential kinds' unshield not gated; a frozen or denied burner refused; mutants |
| Supply caps (BUILT, build 3zb + 3zc; [supply caps](#supply-caps)) | `test/wrap/SupplyCaps.t.sol`, `SupplyCapsKinds.t.sol`, over the six wrapped kinds, pure and hybrid: the counter's exact delta on every wrap and unwrap path (a leg with `num ≠ den`), no move on `mint`, `mtxShield`, `mtxUnshield`, `addReserve`; saturation at 0; `totalWrapped ≤ totalSupply` always and `==` on a pure wrap; the cap exactly reached and one unit over (`MaxWrapSupplyExceeded`) on each wrap path, `mtxWrapShield` included; the cap and the wrap-limit windows each refuse alone; the minter ignores `maxWrapSupply`; the setters' order (`NotAdmin`, `ChainUidMismatch`), `FeatureNotSet(31)`, propose / `GrantNotReady` / apply / dead after the window or an admin change / replaced; each floor at the apply with the state moved during the delay; `reserveValue() == collateralValue()`; `pendingSupplyCaps()` flags; the router ops; mutants |
| The chain word on holder entries (BUILT, build 3zb + 3zc; [CTR-GOV-0028](../decisions/CTR-GOV-0028.md)'s Change) | `test/governance/HolderChainWord.t.sol`: per entry a stranger's refusal of today (right and wrong word), a holder's sibling word `ChainUidMismatch` with nothing written and a `LIMITED` grant not debited, the right word acts; each router op over a sibling's word refused; typehash and selector pins |
| Layout | `test_storageLayoutIsPinned` per implementation; library storage isolation (a write through one library never changes another namespace); the size gate ([CTR-TOK-0024](#CTR-TOK-0024)) |
| Hedera | HIP-632 path under `IS_HEDERA` (mocked precompile, as in `test/hedera/`); association at init; fail-closed custom-fee check: `isToken` rc ≠ SUCCESS, `getTokenCustomFees` rc ≠ SUCCESS, and a non-empty fee list each refuse the underlying |

Invariant / fuzz (`test/v2/WrapperInvariant*.t.sol`, `[invariant] runs = 64, depth = 32, fail_on_revert = true`, with
handlers that bound inputs so expected reverts do not count as failures). One invariant contract per rate setup:
`1:1`, `10¹²:1`, `1:10⁴`, `(2⁹⁶−1):1`, `1:(2⁹⁶−1)`, `3:7`.

- Handlers: wrap / unwrap (direct and gasless) / `addReserve` on random legs with random actors; plain
  donations; fee-on-transfer and plain underlyings; meta-tx transfers with fees; propose / cancel / execute rate
  changes; `warpToEta`, which jumps exactly to `eta` or to `eta + 7 days`; guardian disables; negative-rebase shocks
  on a mock leg; a ghost attacker that trades only through wrap/unwrap.
- Invariants:
  - on a non-hybrid, `collateralValue() ≥ totalSupply()`; `Σ balances == totalSupply()`;
  - on a non-hybrid, **slack never decreases**: `C − S` (ghost of the previous value) is non-decreasing across every handler call
    except a rate execution;
  - per-leg conservation: `Σ received_i + Σ addReserve_i − Σ out_i == reserve_i`; `balanceOf_i ≥ reserve_i` for
    well-behaved legs;
  - **profit oracle**: the ghost attacker's holdings valued at nominal par never increase over a sequence that
    contains no rate execution (catches the cross-leg class);
  - every executed rate change satisfied the step bound, waited `rateDelay` and was sent by the admin; no wrap
    succeeds while a change is pending; a disabled leg is never re-enabled.
- Fuzz: `testFuzz_wrapUnwrapNeverProfits(amount, num, den)`; cross-leg `testFuzz_wrapIUnwrapJNeverProfitsAtPar`;
  `testFuzz_stepBoundExact(num, den, num', den', bps)` against a reference in 512-bit arithmetic;
  `testFuzz_feeConservesSupply`.

Cross-family vectors: `test/vectors/wrap_rate_vectors.json` — `(num, den, in) → (minted, used)` and
`(num, den, w) → (out, burned)` incl. edge cases (`2^96 − 1`, `den = 1`, zero outputs), written by
`test_writeRateVectors` and later replayed by the Cosmos, Soroban and GRAM wrappers. `metatx_kat.json` (v3, `MetaTxBase`) and `metatx_v1_kat.json` (built v1) are EVM/Hedera
only.

## 13. Limitations

- Non-EVM wrappers: Cosmos, Soroban and GRAM keep their standalone (`NORMAL`) tokens; wrappers there (a bank denom or CW20 on Cosmos,
  a Stellar Asset Contract on Soroban, third-party jettons through a wrapper minter on GRAM) are **PLANNED** with the
  same rate/reserve rules and the shared rate vectors; Move and Solana need no wrapper for gaslessness
  ([NET-ALL-0019](../networks/README.md#NET-ALL-0019)).
- Gasless wrap: **SPECIFIED** (`mtxExecute(wrap)`, [CTR-TOK-0020](#CTR-TOK-0020)).
- Non-fungible in-app assets (ERC-721/1155 with meta-tx): new kinds, **PLANNED**.
