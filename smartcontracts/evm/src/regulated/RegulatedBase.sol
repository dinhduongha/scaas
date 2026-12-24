// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTokenBase} from "../metatx/MetaTokenBase.sol";
import {GovernanceLib} from "../governance/GovernanceLib.sol";
import {GovernanceBits} from "../governance/GovernanceBits.sol";
import {IRegulatedToken, IConfidentialTax} from "./IRegulatedToken.sol";
import {RegulatedLib} from "./RegulatedLib.sol";
import {ConfTaxLib} from "./ConfTaxLib.sol";
import {IComplianceRegistry} from "./IComplianceRegistry.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {MtxPipelineLib} from "../metatx/MtxPipelineLib.sol";
import {IOpenFactory} from "../factory/IOpenFactory.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";

/// @title The regulated layer of kinds 8-13 (CTR-GOV-0003, regulated-kinds spec §2.1, §2.2, §3): abstract over `MetaTokenBase`,
///        it overrides the ledger and fee hooks, the masks it shares, `disableFeature`, `supportsInterface`, the init path,
///        and holds the checks `F`, `P`, `R` as internal functions; each control is a thin stub that `DELEGATECALL`s
///        `RegulatedLib` with `_govSubject()` as a word. Each kind lists its base kind first and this second.
/// @notice **UNAUDITED.** Plan T28: `F`, `P`, the pause-open set, the mirror sync, the views and FREEZE, RECORD, FORCE,
///         PAUSE in `RegulatedLib`. Plan T29: `R` through the bounded `hasFlags` call, `canReceive`, `COMPLIANCE_REGISTRY_CODEHASH`.
///         Plan T32: `operatorTransfer` (bit 22, CTR-GOV-0020). Bit 21 `MODERATE` has no body (owner 2026-11-05). Round 3s
///         (spec 2026-11-10-token-lists.md, CTR-GOV-0024): `R` under bit 28 `KYC`; bits 8, 9 the token's own lists, checked
///         by `L` (`_listed`) on both parties of every hooked path; `setAllowed`, `setDenied`, `listFlagsOf`, `enableFeature`.
abstract contract RegulatedBase is MetaTokenBase {
    /// @dev The bits the regulated kinds add to their base kind's `_validBits()` (spec §2.1, bit 22 CTR-GOV-0020): 5-10, 21,
    ///      22, 23, 28 on 8 and 9; without `ALLOWLIST` (8) on the confidential kinds 10-13 (CTR-GOV-0017).
    uint256 internal constant REG_BITS = GovernanceBits.REGULATED | (1 << GovernanceBits.RECORD)
        | (1 << GovernanceBits.MODERATE) | (1 << GovernanceBits.OPERATOR_TRANSFER) | (1 << GovernanceBits.TAX);
    uint256 internal constant REG_BITS_CONFIDENTIAL = REG_BITS & ~(uint256(1) << GovernanceBits.ALLOWLIST);
    /// @dev Added to `_roleBits()`: 5, 6, 7, 10, 21 (contract-only, an `msig` UA counts, RK-1) and 8, 9, 22, 23 (any holder;
    ///      8 and 9 the lists, round 3s); without 8 on the confidential kinds 10-13 (their mask has no bit 8).
    uint256 internal constant REG_ROLES = GovernanceBits.REGULATED_ROLES | (1 << GovernanceBits.ALLOWLIST)
        | (1 << GovernanceBits.DENYLIST) | (1 << GovernanceBits.OPERATOR_TRANSFER) | (1 << GovernanceBits.TAX);
    uint256 internal constant REG_ROLES_CONFIDENTIAL = REG_ROLES & ~(uint256(1) << GovernanceBits.ALLOWLIST);
    /// @dev Added to `_contractOnlyBits()`: 5, 6, 7, 10, 21; never 22 or 23.
    uint256 internal constant REG_CONTRACT_ONLY = GovernanceBits.REGULATED_ROLES;
    /// @dev The pause-open set (spec §3.2, RK-7), by the inner selector: `unwrap(uint256,address,uint256)`,
    ///      `unwrap(address,uint256,address,uint256)`, `unwrapToUA(address,uint256,bytes32,uint256)`, `burn(uint256)`. A kind
    ///      that does not list one refuses it in `pre*` anyway.
    bytes4 private constant SEL_UNWRAP_MIN = 0x3f069a43;
    bytes4 private constant SEL_UNWRAP_LEG = 0xb5819a02;
    bytes4 private constant SEL_UNWRAP_TO_UA = 0xe4a9f766;
    bytes4 private constant SEL_BURN = 0x42966c68;
    /// @dev The registry flag that satisfies any `requiredFlags`, never `deniedFlags` (CTR-AS-0016).
    uint256 private constant ELIGIBLE_CONTRACT = 8;

    /// @dev The compliance registry call's gas cap (spec §5, Codex 4): at least twice the canonical `hasFlags` measured
    ///      cold, pinned (`RegistryFailure.t.sol`). The margin covers the call's own cost (a cold account) before the 63/64
    ///      forward.
    uint256 internal constant COMPLIANCE_REGISTRY_GAS = 50_000;
    uint256 internal constant COMPLIANCE_REGISTRY_GAS_MARGIN = 5_000;

    /// @notice The canonical `ComplianceRegistry` runtime's `extcodehash` (F-11), from the release's `implArgs`
    ///         (`abi.encode(bytes32)`, not 0): `initialize` refuses a registry of any other code
    ///         (`ComplianceRegistryCodeMismatch`).
    bytes32 public immutable COMPLIANCE_REGISTRY_CODEHASH;

    constructor(bytes memory implArgs) {
        bytes32 h = abi.decode(implArgs, (bytes32));
        if (h == 0) revert IRegulatedToken.RegulatedConfigInvalid();
        COMPLIANCE_REGISTRY_CODEHASH = h;
    }

    /// @dev Base | 6, 21, 22: each power passes the amount it acts on (B-09).
    function _scalarBits() internal pure virtual override returns (uint256) {
        return GovernanceBits.TOKEN_SCALAR | (1 << GovernanceBits.FORCE) | (1 << GovernanceBits.MODERATE)
            | (1 << GovernanceBits.OPERATOR_TRANSFER);
    }

    /// @dev 5, 6, 7, 28: losing them relaxes only after `grantDelay` (spec §3.6; 28, round 3s spec §5.3: its disable); never
    ///      23 (pay-meta-tax Q5: the owner's revoke of a compromised single-key holder is immediate), 24 (PQZ proof path spec
    ///      §5: disabling it freezes), 8 or 9 (a list holder's revoke is at once, R4; their disable is refused).
    function _delayedRelaxBits() internal pure virtual override returns (uint256) {
        return GovernanceBits.ISSUER_BITS
            & ~((uint256(1) << GovernanceBits.TAX)
                | (uint256(1) << GovernanceBits.PQZ_PROOF)
                | GovernanceBits.NOT_DISABLEABLE) | (uint256(1) << GovernanceBits.KYC);
    }

    /// @dev `RegulatedLib.init` (spec §2.4) before the kind's own init, so before any mint; with this clone's router, which
    ///      the compliance registry's `govRouter()` must be 0 or equal to (round 3r, spec §5.3).
    function _initRaw(bytes calldata initArgs) internal virtual override {
        RegulatedLib.init(initArgs, _validBits(), COMPLIANCE_REGISTRY_CODEHASH, _registry(), _govRouter());
        bytes32 r = RegulatedLib.$().taxRecipient;
        if (r != 0) _eligible(r); // `R` at creation too (pay-meta-tax spec §6.2, B-5)
        super._initRaw(initArgs);
    }

    /// @notice Kinds 0-5's answer, and `IRegulatedToken` (M-10).
    function _supportsInterfaceBody(bytes4 id) internal view virtual override returns (bool) {
        return id == type(IRegulatedToken).interfaceId || super._supportsInterfaceBody(id);
    }

    /// @notice The mirror (`controls`) follows `features` only when the disable applied (Codex 3): a proposal changes nothing.
    function _disableFeatureBody(uint8 bit) internal virtual override {
        if (GovernanceLib.disableFeature(bit, _govSubject(), _delayedRelaxBits())) _regDisabled(bit);
    }

    /// @notice Round 3s (spec §5.3): `GovernanceLib.enableFeature`, then the preconditions, the whole call reverting: 28 needs
    ///         the registry (`ComplianceRegistryNotSet`), 8 and 9 a holder root (`ListHolderMissing`, Fable P1-1: an enabled
    ///         list nobody can write stops every unlisted party for at least `grantDelay`); then the mirror.
    function _enableFeatureBody(uint8 bit, bytes32 chainUid_) internal {
        GovernanceLib.enableFeature(bit, _adminOnChain(chainUid_), _validBits());
        if (bit == GovernanceBits.KYC) {
            if (RegulatedLib.$().complianceRegistry == address(0)) revert IRegulatedToken.ComplianceRegistryNotSet();
        } else if (GovernanceLib.$().counts[bit].roots == 0) {
            revert IRegulatedToken.ListHolderMissing(bit);
        }
        _regEnabled(bit);
    }

    // ------------------------------------------------------------------ the lists (round 3s, spec §6)

    function _setAllowedBody(bytes32[] calldata accounts, bool on, bytes32 chainUid_) internal {
        RegulatedLib.setList(
            GovernanceBits.ALLOWLIST,
            RegulatedLib.ALLOWED,
            accounts,
            on,
            _holderOnChain(GovernanceBits.ALLOWLIST, chainUid_)
        );
    }

    function _setDeniedBody(bytes32[] calldata accounts, bool on, bytes32 chainUid_) internal {
        RegulatedLib.setList(
            GovernanceBits.DENYLIST,
            RegulatedLib.DENIED,
            accounts,
            on,
            _holderOnChain(GovernanceBits.DENYLIST, chainUid_)
        );
    }

    function _listFlagsOfBody(bytes32 account) internal view returns (uint8) {
        return RegulatedLib.$().listFlags[account];
    }

    // ------------------------------------------------------------------ the controls (spec §3.1): thin stubs
    // CTR-GOV-0028 Change (round 3zb + 3zc): every holder's entry names the chain word, checked (`_holderOnChain`) before the
    // library's role check and any write; a caller without the bit keeps the library's refusal.

    function _freezeBody(bytes32 account, bytes32 ref, bytes32 recordId, bytes32 chainUid_) internal {
        RegulatedLib.freeze(account, ref, recordId, _holderOnChain(GovernanceBits.FREEZE, chainUid_));
    }

    function _unfreezeBody(bytes32 account, bytes32 ref, bytes32 chainUid_) internal {
        RegulatedLib.unfreeze(account, ref, _holderOnChain(GovernanceBits.FREEZE, chainUid_));
    }

    /// @notice The library checks the record and counts it; the token checks the beneficiary as a receiver (`R`, a derived
    ///         one registered SIGNING) and moves the public balance on `_poolMove` (no hook: the subject is frozen,
    ///         CTR-GOV-0008 Change).
    function _forceTransferBody(bytes32 recordId, uint256 amount, bytes32 chainUid_) internal {
        (bytes32 from, bytes32 to) =
            RegulatedLib.forceTransfer(recordId, amount, _holderOnChain(GovernanceBits.FORCE, chainUid_));
        _listed(to); // never `L(from)`: the remedy reaches a blocked subject (round 3s, spec §4.3)
        _eligible(to);
        MtxPipelineLib._checkTo(_registry(), to);
        _poolMove(from, to, amount);
    }

    function _pauseBody(bytes32 ref, uint64 until, bytes32 chainUid_) internal {
        RegulatedLib.pause(ref, until, _holderOnChain(GovernanceBits.PAUSE, chainUid_));
    }

    function _unpauseBody(bytes32 ref, bytes32 chainUid_) internal {
        RegulatedLib.unpause(ref, _holderOnChain(GovernanceBits.PAUSE, chainUid_));
    }

    function _recordOrderBody(
        bytes32 orderId,
        bytes32 documentHash,
        bytes32 subject,
        bytes32 beneficiary,
        uint256 maxAmount,
        uint64 freezeUntil,
        bytes32 chainUid_
    ) internal {
        RegulatedLib.recordOrder(
            orderId,
            documentHash,
            subject,
            beneficiary,
            maxAmount,
            freezeUntil,
            _holderOnChain(GovernanceBits.RECORD, chainUid_)
        );
    }

    function _revokeOrderBody(bytes32 recordId, bytes32 reasonRef, bytes32 chainUid_) internal {
        RegulatedLib.revokeOrder(recordId, reasonRef, _holderOnChain(GovernanceBits.RECORD, chainUid_));
    }

    /// @notice Bit 23 (pay-meta-tax spec §6.2): the one PERCENT rate; the factory's `noticePeriod()` read by the library
    ///         from the `FACTORY` passed here, after the holder check (F-20).
    function _setTaxRateBody(uint32 ratePpm, bytes32 chainUid_) internal {
        RegulatedLib.setTaxRate(ratePpm, FACTORY, _holderOnChain(GovernanceBits.TAX, chainUid_));
    }

    /// @notice Bit 23: the tax recipient, at once (Q4); the library's checks, then `R` here (F-15).
    function _setTaxRecipientBody(bytes32 taxRecipient, bytes32 chainUid_) internal {
        RegulatedLib.setTaxRecipient(taxRecipient, _holderOnChain(GovernanceBits.TAX, chainUid_), _registry());
        _eligible(taxRecipient);
    }

    /// @notice The payment `t` with its tax (pay-meta-tax spec §5.3, CTR-AS-0018 proposed): the payer signs `UAPayWithTax`
    ///         (`t`, `taxMode`, `tax`); `PAYABLE` and `TAX`; `PayMeta`; the tax checked (PERCENT against the effective rate,
    ///         AMOUNT as signed) and its recipient read here (`R`, `F` at the fee-leg seat, RK-6); then one execution:
    ///         payer -> payee `value - tax`, payer -> recipient `tax` (O13); `UAPaymentSettled` gross; `PaymentTaxed`.
    function _mtxPayWithTaxBody(
        MetaTxLib.UAMetaTransfer calldata t,
        uint8 taxMode,
        uint256 tax,
        IUARegistry.UASig calldata auth,
        MetaTxLib.PayMeta calldata meta
    ) internal returns (bool) {
        _taxGates(t.entryRef, meta);
        bytes32 r = _taxTo(t.to, t.value, taxMode, tax);
        bytes32 d = _uaExecuteTransfer(t, _pipePayWithTaxHash(t, taxMode, tax), auth, tax, r); // lever 6
        RegulatedLib.taxed(t.entryRef, t.to, r, t.from, taxMode, tax, d);
        _payRecord(meta, t.to, t.value - tax); // net of the tax withheld (plan T83)
        return true;
    }

    /// @notice The direct twin for a contract payer (spec §5.6, O13): the caller pays, no signature, nonce or fee; not on
    ///         the generic self-call's allow-list (`mtxPayWithTax` is the relayed form).
    function _payWithTaxBody(
        bytes32 to,
        uint256 amount,
        uint8 taxMode,
        uint256 tax,
        bytes32 entryRef,
        MetaTxLib.PayMeta calldata meta
    ) internal returns (bool) {
        _taxGates(entryRef, meta);
        MtxPipelineLib._checkTo(_registry(), to);
        bytes32 r = _taxTo(to, amount, taxMode, tax);
        bytes32 payer = MetaTxLib.pad(_msgSender());
        _uaSplit(payer, to, amount, tax, r);
        RegulatedLib.directTaxed(entryRef, to, r, payer, amount, taxMode, tax); // lever 8: the two events
        _payRecord(meta, to, amount - tax); // net of the tax withheld (plan T83)
        return true;
    }

    function _taxGates(bytes32 entryRef, MetaTxLib.PayMeta calldata meta) private {
        GovernanceLib.requireFeature(GovernanceBits.PAYABLE);
        GovernanceLib.requireFeature(GovernanceBits.TAX);
        _payMeta(entryRef, meta);
    }

    /// @dev Spec §5.3 steps 3-4: the library's checks return the recipient; `F(r)`, `R(r)` at the fee-leg seat (RK-6).
    function _taxTo(bytes32 to, uint256 value, uint8 taxMode, uint256 tax) private view returns (bytes32 r) {
        r = RegulatedLib.checkTax(to, value, taxMode, tax);
        _regFeeTo(r, tax);
    }

    /// @notice The library refuses and `use`s; the move is `_uaMove`, hooked, so `P`, `F(from)` and `R(to)` apply (§3.4).
    function _operatorTransferBody(bytes32 from, bytes32 to, uint256 amount, bytes32 ref, bytes32 chainUid_) internal {
        RegulatedLib.operatorTransfer(
            from, to, amount, ref, _holderOnChain(GovernanceBits.OPERATOR_TRANSFER, chainUid_), _registry()
        );
        _uaMove(from, to, amount);
    }

    // ------------------------------------------------------------------ the taxed confidential payment's configuration (kinds
    // 12 and 13 declare the entries, PTX-0005 to PTX-0008; no other kind compiles these bodies in)

    /// @dev The kind's `maxShielded`, the bound of `minAmt` and of a fixed floor; 0 on a kind without shielded units.
    function _confMaxShielded() internal view virtual returns (uint256) {
        return 0;
    }

    function _setConfTaxClassBody(
        uint8 taxClass,
        uint8 taxMode,
        uint32 rateMinPpm,
        uint32 rateMaxPpm,
        bool capped,
        uint64 floor,
        bytes32 chainUid_
    ) internal {
        bytes32 c = _holderOnChain(GovernanceBits.TAX, chainUid_);
        ConfTaxLib.setClass(
            taxClass,
            ConfTaxLib.ClassParams(taxMode, rateMinPpm, rateMaxPpm, capped, floor),
            _confMaxShielded(),
            FACTORY,
            c
        );
    }

    function _retireConfTaxClassBody(uint8 taxClass, bytes32 chainUid_) internal {
        ConfTaxLib.retireClass(taxClass, FACTORY, _holderOnChain(GovernanceBits.TAX, chainUid_));
    }

    function _confTaxClassesBody() internal view returns (IConfidentialTax.ConfTaxClass[] memory) {
        return ConfTaxLib.classes();
    }

    function _confTaxClassBody(uint8 taxClass) internal view returns (IConfidentialTax.ConfTaxClass memory) {
        return ConfTaxLib.class_(taxClass);
    }

    function _liveTaxClassCountBody() internal view returns (uint256) {
        return ConfTaxLib.liveCount();
    }

    function _setConfMinAmtBody(uint64 minAmt, bytes32 chainUid_) internal {
        ConfTaxLib.setMinAmt(minAmt, _confMaxShielded(), FACTORY, _holderOnChain(GovernanceBits.TAX, chainUid_));
    }

    function _confMinAmtBody() internal view returns (uint64, uint64, uint64) {
        return ConfTaxLib.minAmt();
    }

    function _setConfFeeFloorsBody(uint32 feeRatePpm, uint64 feeFloor, bytes32 chainUid_) internal {
        ConfTaxLib.setFeeFloors(
            feeRatePpm, feeFloor, _confMaxShielded(), FACTORY, _holderOnChain(GovernanceBits.RELAY_FEE_MIN, chainUid_)
        );
    }

    function _confFeeFloorsBody() internal view returns (uint32, uint64, uint32, uint64, uint64) {
        return ConfTaxLib.feeFloors();
    }

    /// @dev The kind's own part of "a valid tax account" (PTX-0008): `a` holds a current key of the token's class and scope and
    ///      is neither its auditor nor its sink. False on a kind that does not offer the payment.
    function _confTaxAccountOk(bytes32) internal view virtual returns (bool) {
        return false;
    }

    /// @notice Bit 23, at once; the library's checks, then the kind's key and `R` here, as `setTaxRecipient`'s.
    function _setConfTaxAccountBody(bytes32 account, bytes32 chainUid_) internal {
        ConfTaxLib.setDefaultAccount(account, _holderOnChain(GovernanceBits.TAX, chainUid_));
        _confTaxAccountChecks(account);
    }

    /// @notice Bit 34, at once.
    function _setTaxAccountOfBody(bytes32 seller, bytes32 account, bytes32 chainUid_) internal {
        ConfTaxLib.setAccountOf(seller, account, _holderOnChain(GovernanceBits.TAX_ACCOUNT, chainUid_));
        _confTaxAccountChecks(account);
    }

    function _confTaxAccountChecks(bytes32 a) private view {
        if (a == 0) return;
        if (!_confTaxAccountOk(a)) revert IConfidentialTax.TaxAccountInvalid(a);
        _eligible(a);
    }

    function _confTaxAccountBody() internal view returns (bytes32) {
        return RegulatedLib.$().defaultTaxAccount;
    }

    function _taxAccountOfBody(bytes32 seller) internal view returns (bytes32) {
        return ConfTaxLib.accountOf(seller);
    }

    // ------------------------------------------------------------------ views

    function _regulatedConfigBody() internal view returns (IRegulatedToken.RegulatedConfig memory) {
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        return IRegulatedToken.RegulatedConfig(
            r.complianceRegistry,
            r.controls,
            r.requiredFlags,
            r.deniedFlags,
            r.termsHash,
            r.pausedUntil,
            r.pauseCooldownUntil
        );
    }

    function _freezeOfBody(bytes32 account) internal view returns (IRegulatedToken.FreezeState memory) {
        return RegulatedLib.$().freezes[account];
    }

    /// @notice What a wallet and the node read to build and check a taxed payment (pay-meta-tax spec §6.2).
    function _taxConfigBody() internal view returns (IRegulatedToken.TaxConfig memory c) {
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        IRegulatedToken.TaxRate memory t = r.taxRate;
        c = IRegulatedToken.TaxConfig(
            r.taxRecipient,
            GovernanceLib.hasFeature(GovernanceBits.TAX),
            t.ratePpm,
            t.pendingPpm,
            t.eta,
            RegulatedLib.effectiveRate(),
            IOpenFactory(FACTORY).noticePeriod()
        );
    }

    function _isFrozenBody(bytes32 account) internal view returns (bool) {
        return RegulatedLib.frozen(account);
    }

    /// @notice A receiver's `L(account)`, then `R(account)`, with its reason (spec §3.1; round 3s §4.3): 5 not on the allow
    ///         list, 6 on the deny list; 1 not attested or flags missing, 2 expired, 3 KYC provider disabled, 4 denied by the
    ///         registry; (true, 0) when it may receive, and with `KYC` off without a call. Two bounded calls
    ///         (`complianceOf`, `kycProviderEnabled`); `ok` equals `hasFlags` on the same masks.
    function _canReceiveBody(bytes32 account) internal view returns (bool ok, uint8 reason) {
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        uint8 c = r.controls;
        if (c & RegulatedLib.C_LISTS != 0) {
            uint8 fl = r.listFlags[account];
            if (c & RegulatedLib.C_ALLOW != 0 && fl & RegulatedLib.ALLOWED == 0) return (false, 5);
            if (c & RegulatedLib.C_DENY != 0 && fl & RegulatedLib.DENIED != 0) return (false, 6);
        }
        if (c & RegulatedLib.C_KYC == 0) return (true, 0);
        address reg = r.complianceRegistry;
        uint256[3] memory a = _regCall(reg, abi.encodeCall(IComplianceRegistry.complianceOf, (account)), 96);
        uint256 on = _regCall(reg, abi.encodeCall(IComplianceRegistry.kycProviderEnabled, (uint32(a[2]))), 32)[0];
        if (on > 1) revert IRegulatedToken.ComplianceRegistryUnavailable(reg);
        bool active = on == 1 && a[1] >= block.timestamp;
        uint256 req = r.requiredFlags;
        if (req != 0 && !(active && (a[0] & req == req || a[0] & ELIGIBLE_CONTRACT != 0))) {
            return (false, a[1] == 0 ? 1 : on == 0 ? 3 : !active ? 2 : 1);
        }
        if (active && a[0] & r.deniedFlags != 0) return (false, 4);
        return (true, 0);
    }

    function _orderBody(bytes32 recordId) internal view returns (IRegulatedToken.OrderRecord memory) {
        return RegulatedLib.$().orders[recordId];
    }

    // ------------------------------------------------------------------ the hooks (spec §2.2, the rows of §3.2)

    /// @dev The pre row of the public kinds 8, 9, before `pre*` and any signature check (F-09, RK-8): `P` unless the inner
    ///      selector is in the pause-open set and the envelope is not fee-bearing (RK-7); `F(from)`, `L(from)` (round 3s: a
    ///      list refusal costs no verify). The confidential kinds override it (fee-bearing only, no open set).
    function _regPre(bytes32 from, bytes4 sel, uint32 mode) internal view virtual override {
        if (
            mode & MetaTxLib.MODE_FEE_MASK != MetaTxLib.MODE_FEE_NONE
                || (sel != SEL_UNWRAP_MIN && sel != SEL_UNWRAP_LEG && sel != SEL_UNWRAP_TO_UA && sel != SEL_BURN)
        ) _notPaused();
        _notFrozen(from);
        _listed(from);
    }

    /// @dev The fee leg of an envelope and of the pay entries: `fee != 0` ⇒ `F(feeTo)` refused `FeeRecipientFrozen`,
    ///      `L(feeTo)`, `R(feeTo)`.
    function _regFeeTo(bytes32 feeTo, uint256 fee) internal view virtual override {
        if (fee != 0) _feeRecipient(feeTo);
    }

    /// @dev The ledger rows: a mint (`from` 0) `P`, `L(to)`, `R(to)`; a burn (`to` 0) `F(from)`, `L(from)`, never `P`; a move
    ///      `P`, `F(from)`, `L(from)`, `L(to)`, `R(to)` (round 3s: `L` two-sided, before `R`, so a list refusal costs no call).
    function _regMove(bytes32 from, bytes32 to, uint256) internal view virtual override {
        if (to != 0) _notPaused();
        if (from != 0) {
            _notFrozen(from);
            _listed(from);
        }
        if (to != 0) {
            _listed(to);
            _eligible(to);
        }
    }

    /// @dev The payer the moved balance's own call does not name: `_subject()` (a derived signer's ticket, else the caller).
    function _regPayer() internal view virtual override {
        _regSender(_subject());
    }

    function _regSender(bytes32 a) internal view virtual override {
        _notPaused();
        _notFrozen(a);
        _listed(a);
    }

    function _regName(bytes32 beneficiary) internal view virtual override {
        if (beneficiary != 0) _feeRecipient(beneficiary);
    }

    function _regReceiver(bytes32 recipient) internal view virtual override {
        _listed(recipient);
        _eligible(recipient);
    }

    // ------------------------------------------------------------------ the checks (spec §3.2)

    function _notPaused() internal view {
        if (RegulatedLib.paused()) revert IRegulatedToken.TokenPaused(RegulatedLib.$().pausedUntil);
    }

    function _notFrozen(bytes32 a) internal view {
        if (RegulatedLib.frozen(a)) revert IRegulatedToken.Frozen(a);
    }

    function _feeRecipient(bytes32 a) internal view {
        if (RegulatedLib.frozen(a)) revert IRegulatedToken.FeeRecipientFrozen(a);
        _listed(a);
        _eligible(a);
    }

    /// @dev `L(a)` (round 3s, spec §4.2): both lists off, no read; else one `SLOAD` for both: under `ALLOWLIST` not
    ///      `ALLOWED` ⇒ `NotAllowed(a)`, under `DENYLIST` `DENIED` ⇒ `Denied(a)`. On every account `F` or `R` checks, but a
    ///      forced transfer's subject and the unwrap recipient.
    function _listed(bytes32 a) internal view {
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        uint8 c = r.controls;
        if (c & RegulatedLib.C_LISTS == 0) return;
        uint8 fl = r.listFlags[a];
        if (c & RegulatedLib.C_ALLOW != 0 && fl & RegulatedLib.ALLOWED == 0) revert IRegulatedToken.NotAllowed(a);
        if (c & RegulatedLib.C_DENY != 0 && fl & RegulatedLib.DENIED != 0) revert IRegulatedToken.Denied(a);
    }

    /// @dev `R(a)` (CTR-GOV-0018, round 3s: under `KYC`), refused `NotEligible(a, 0)`: `KYC` off, no call; else the bounded
    ///      `hasFlags(a, requiredFlags, deniedFlags)` (a zero mask constrains nothing).
    function _eligible(bytes32 a) internal view {
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        uint8 c = r.controls;
        if (c & RegulatedLib.C_KYC == 0) return;
        address reg = r.complianceRegistry;
        uint256 w =
            _regCall(reg, abi.encodeCall(IComplianceRegistry.hasFlags, (a, r.requiredFlags, r.deniedFlags)), 32)[0];
        if (w > 1) revert IRegulatedToken.ComplianceRegistryUnavailable(reg);
        if (w == 0) revert IRegulatedToken.NotEligible(a, 0);
    }

    /// @dev `_regReceiver`'s reads as a decision (PQZ pool §6, PQP-0070, PQP-0071): `L(a)`, then `R(a)`, false where
    ///      `_listed` or `_eligible` refuses (`NotAllowed`, `Denied`, `NotEligible`); an outage reverts as there
    ///      (`ComplianceRegistryUnavailable`, `ComplianceRegistryGasStarved`), so it is never read as a decision. With
    ///      `frozenReceives` a frozen `a` passes without the reads (ruling 16: a deferred payout lands at a frozen
    ///      recipient). The same reads as the reverting checks, restated so the kinds without a pool keep their bytes.
    function _regReceives(bytes32 a, bool frozenReceives) internal view virtual returns (bool) {
        if (frozenReceives && RegulatedLib.frozen(a)) return true;
        RegulatedLib.RegulatedStorage storage r = RegulatedLib.$();
        uint8 c = r.controls;
        if (c & RegulatedLib.C_LISTS != 0) {
            uint8 fl = r.listFlags[a];
            if (c & RegulatedLib.C_ALLOW != 0 && fl & RegulatedLib.ALLOWED == 0) return false;
            if (c & RegulatedLib.C_DENY != 0 && fl & RegulatedLib.DENIED != 0) return false;
        }
        if (c & RegulatedLib.C_KYC == 0) return true;
        address reg = r.complianceRegistry;
        uint256 w =
            _regCall(reg, abi.encodeCall(IComplianceRegistry.hasFlags, (a, r.requiredFlags, r.deniedFlags)), 32)[0];
        if (w > 1) revert IRegulatedToken.ComplianceRegistryUnavailable(reg);
        return w == 1;
    }

    /// @dev `_regFeeTo`'s reads as a decision (PQZ pool §6, a deferred fee; controller call 58): `decided` iff `fee ≠ 0`;
    ///      `allowed` false where `_feeRecipient` refuses by a decision (`FeeRecipientFrozen`, then `NotAllowed`, `Denied`,
    ///      `NotEligible`, in its order); an outage reverts.
    function _feeToDecision(bytes32 feeTo, uint256 fee) internal view virtual returns (bool decided, bool allowed) {
        if (fee == 0) return (false, true);
        return (true, !RegulatedLib.frozen(feeTo) && _regReceives(feeTo, false));
    }

    /// @dev The bounded call (spec §5, Codex 4, F-11): never through a Solidity interface. With less than
    ///      `COMPLIANCE_REGISTRY_GAS x 64/63 + margin` left the call is not made (`ComplianceRegistryGasStarved`: a relayer
    ///      cannot starve it into a failure); a `STATICCALL` with gas `COMPLIANCE_REGISTRY_GAS` into a fixed buffer of `len`
    ///      bytes; success iff the call succeeded and returned exactly `len` bytes, else `ComplianceRegistryUnavailable`. A
    ///      failure never means eligible.
    function _regCall(address reg, bytes memory cd, uint256 len) private view returns (uint256[3] memory out) {
        uint256 left = gasleft();
        if (left < COMPLIANCE_REGISTRY_GAS * 64 / 63 + COMPLIANCE_REGISTRY_GAS_MARGIN) {
            revert IRegulatedToken.ComplianceRegistryGasStarved(COMPLIANCE_REGISTRY_GAS, left);
        }
        bool ok;
        uint256 size;
        assembly ("memory-safe") {
            ok := staticcall(COMPLIANCE_REGISTRY_GAS, reg, add(cd, 0x20), mload(cd), out, len)
            size := returndatasize()
        }
        if (!ok || size != len) revert IRegulatedToken.ComplianceRegistryUnavailable(reg);
    }

    /// @dev Clears `bit` in the mirror when it is one of 5-10 or 28, once the disable applied (Codex 3, I12).
    function _regDisabled(uint8 bit) internal {
        if (bit >= GovernanceBits.FREEZE && bit <= GovernanceBits.RECORD) {
            RegulatedLib.$().controls &= ~uint8(1 << (bit - GovernanceBits.FREEZE));
        } else if (bit == GovernanceBits.KYC) {
            RegulatedLib.$().controls &= ~RegulatedLib.C_KYC;
        }
    }

    /// @dev Round 3s: sets `bit` (8, 9 or 28, the only enableable ones) in the mirror once the enable applied (I12).
    function _regEnabled(uint8 bit) internal {
        RegulatedLib.$()
        .controls |= bit == GovernanceBits.KYC ? RegulatedLib.C_KYC : uint8(1 << (bit - GovernanceBits.FREEZE));
    }
}
