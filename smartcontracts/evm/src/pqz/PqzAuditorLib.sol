// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ChainEnvCode} from "../factory/ChainEnvCode.sol";
import {IOpenFactory} from "../factory/IOpenFactory.sol";
import {SigCheck} from "../common/SigCheck.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {SSTORE2} from "../common/SSTORE2.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";
import {UAKinds} from "../ua/UAKinds.sol";
import {GovernanceBits} from "../governance/GovernanceBits.sol";
import {GovernanceLib} from "../governance/GovernanceLib.sol";
import {GovernanceUse} from "../governance/GovernanceBase.sol";
import {IAdmin} from "../governance/IAdmin.sol";
import {IGovernanceRouter} from "../governance/IGovernanceRouter.sol";
import {IConfidentialToken} from "../confidential/IConfidentialToken.sol";
import {AuditorRules} from "../confidential/AuditorRules.sol";
import {IPqzToken} from "./IPqzToken.sol";
import {PqzCore} from "./PqzCore.sol";

/// @dev The token's own factory, which its implementation holds as an immutable.
interface IFactoryOf {
    function factory() external view returns (address);
}

/// @title The auditors of a PQZ token: the shared auditor's replacement (bit 32, CTR-PQZ-0043), the token's auditor list with its
///        assignments, and the checks of a payment's named auditor (spec 2026-12-24-auditor-by-sender.md, CTR-GOV-0037).
/// @notice **UNAUDITED.** Linked external library. A token's face declares each entry and hands it the call as it arrived
///         (`MetaTokenBase._forward`, `_forwardView`; `_forwardAs` for the two that take a consent, since a library's selector of
///         a struct is its own): `msg.sender` is the caller, `address(this)` and the storage are the token's. Each setter names
///         its caller as `GovernanceBaseCore` does (the router's subject, else the sender's padded address, never a delegated
///         account). `landing` is called by the payments' libraries.
library PqzAuditorLib {
    /// @dev `SaltedEIP712`'s domain of the PQZ kinds (`PqzLayer._domainName`, version 1).
    bytes32 private constant _DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)");
    bytes32 private constant _NAME_HASH = keccak256("SCaaS PqzToken");
    bytes32 private constant _VERSION_HASH = keccak256("1");

    /// @dev `auditorOf`'s levels (ABS-0002).
    uint8 internal constant LEVEL_SHARED = 0;
    uint8 internal constant LEVEL_GROUP = 1;
    uint8 internal constant LEVEL_OWN = 2;

    /// @dev `auditorCheck` (ABS-0015).
    uint8 internal constant CHECK_SENDER = 1;
    uint8 internal constant CHECK_RECIPIENT = 2;

    // ------------------------------------------------------------------ a payment (ABS-0001, ABS-0015)

    /// @notice ABS-0001 (1) to (4) for a payment that names an auditor (`named`: its UA, the signed key
    ///         version, `auditorCheck`), in its order: on the list now (`AuditorNotListed`); the
    ///         signed version its key's current one (`AuditorKeyMoved`); a known flag (`BadAuditorCheck`), and under 1 or 2 the
    ///         auditor of `from` or of every UA of `to` now (`AuditorNotAssigned`; 0 reads no assignment); the key usable.
    ///         Returns the key's pointer; the party checks are the caller's (`PqzCore._noAuditorParty`, `_distinct`).
    function landing(address registry, bytes32[3] memory named, bytes32 from, bytes32[] memory to)
        public
        view
        returns (address)
    {
        (bytes32 auditorUA, uint64 signed, uint8 check) =
            (named[0], uint64(uint256(named[1])), uint8(uint256(named[2])));
        PqzCore.PqzStorage storage s = PqzCore.$();
        if (auditorUA != s.auditorUA && !_enabled(s, auditorUA)) revert IConfidentialToken.AuditorNotListed(auditorUA);
        (uint64 v, address ptr, bool proven) = PqzCore._keyOf(registry, auditorUA);
        if (v != signed) revert IPqzToken.AuditorKeyMoved(auditorUA, signed, v);
        if (check > CHECK_RECIPIENT) revert IConfidentialToken.BadAuditorCheck(check);
        if (check == CHECK_SENDER) _requireAssigned(s, auditorUA, from);
        if (check == CHECK_RECIPIENT) {
            for (uint256 i; i < to.length; ++i) {
                _requireAssigned(s, auditorUA, to[i]);
            }
        }
        if (!PqzCore._usable(proven, ptr)) revert IPqzToken.AccountNotRegistered(auditorUA);
        return ptr;
    }

    function _requireAssigned(PqzCore.PqzStorage storage s, bytes32 auditorUA, bytes32 ua) private view {
        (, bytes32 a) = _resolve(s, ua);
        if (a != auditorUA) revert IConfidentialToken.AuditorNotAssigned(auditorUA, a);
    }

    /// @dev ABS-0002: the UA's own auditor, else its group's, each only while enabled, else the shared auditor.
    function _resolve(PqzCore.PqzStorage storage s, bytes32 ua) private view returns (uint8, bytes32 a) {
        a = s.uaAuditors[ua];
        if (_enabled(s, a)) return (LEVEL_OWN, a);
        uint32 g = s.uaGroups[ua];
        if (g != 0) {
            a = s.groupAuditors[g];
            if (_enabled(s, a)) return (LEVEL_GROUP, a);
        }
        return (LEVEL_SHARED, s.auditorUA);
    }

    /// @dev An entry that is enabled and past its `eta`. The UA 0 has no entry.
    function _enabled(PqzCore.PqzStorage storage s, bytes32 a) private view returns (bool) {
        if (a == 0) return false;
        PqzCore.ListedAuditor memory l = s.listedAuditors[a];
        return l.enabled && block.timestamp >= l.eta;
    }

    // ------------------------------------------------------------------ the list's setters (ABS-0003 to ABS-0006)

    /// @notice ABS-0006: `auditor` joins the list `D` from now, or comes back with a new consent.
    function enrolAuditorUA(bytes32 auditor, IUARegistry.UASig calldata consent, bytes32 chainUid_) public {
        _holder(chainUid_);
        PqzCore.PqzStorage storage s = PqzCore.$();
        PqzCore.ListedAuditor storage l = s.listedAuditors[auditor];
        if (l.enabled) revert IConfidentialToken.AuditorAlreadyListed(auditor);
        (uint64 v, bytes32 h) = _keyChecks(s, auditor);
        _requireConsent(auditor, AuditorRules.listConsentDigest(_domain(chainUid_), auditor, chainUid_), consent);
        s.auditorKeyOwner[h] = auditor;
        emit IConfidentialToken.AuditorEnrolled(auditor, _enable(l, v));
    }

    /// @notice ABS-0003: a disabled entry back on the list `D` from now, while the auditor's key is the one of its last consent
    ///         (`AuditorConsentRequired`).
    function enableAuditor(bytes32 auditorUA, bytes32 chainUid_) public {
        _holder(chainUid_);
        PqzCore.ListedAuditor storage l = PqzCore.$().listedAuditors[auditorUA];
        if (!l.enrolled) revert IConfidentialToken.AuditorNotListed(auditorUA);
        if (l.enabled) revert IConfidentialToken.AuditorAlreadyListed(auditorUA);
        (uint64 v,,) = PqzCore._keyOf(ChainEnvCode.registry(), auditorUA);
        if (v != l.keyVersion) revert IPqzToken.AuditorConsentRequired(auditorUA);
        emit IConfidentialToken.AuditorEnabled(auditorUA, _enable(l, v));
    }

    /// @notice ABS-0003: an enabled or waiting entry off the list from this block on; the entry and its key word stay.
    function disableAuditor(bytes32 auditorUA, bytes32 chainUid_) public {
        _holder(chainUid_);
        PqzCore.ListedAuditor storage l = PqzCore.$().listedAuditors[auditorUA];
        if (!l.enabled) revert IConfidentialToken.AuditorNotListed(auditorUA);
        (l.enabled, l.eta) = (false, 0);
        emit IConfidentialToken.AuditorDisabled(auditorUA);
    }

    function _enable(PqzCore.ListedAuditor storage l, uint64 v) private returns (uint64 eta) {
        eta = uint64(block.timestamp) + _delay();
        (l.enrolled, l.enabled, l.eta, l.keyVersion) = (true, true, eta, v);
    }

    /// @notice ABS-0004: `ua`'s own auditor, 0 for none.
    function setUaAuditor(bytes32 ua, bytes32 auditorUA, bytes32 chainUid_) public {
        _holder(chainUid_);
        if (auditorUA != 0 && ua == auditorUA) revert IPqzToken.AuditorAsParty(ua);
        PqzCore.PqzStorage storage s = PqzCore.$();
        _requireAssignable(s, auditorUA);
        s.uaAuditors[ua] = auditorUA;
        emit IConfidentialToken.UaAuditorSet(ua, auditorUA);
    }

    /// @notice ABS-0004: the group `ua` belongs to, 0 for none.
    function setUaAuditorGroup(bytes32 ua, uint32 group, bytes32 chainUid_) public {
        _holder(chainUid_);
        PqzCore.$().uaGroups[ua] = group;
        emit IConfidentialToken.UaAuditorGroupSet(ua, group);
    }

    /// @notice ABS-0004: the auditor of `group` (1 or more), 0 for none.
    function setGroupAuditor(uint32 group, bytes32 auditorUA, bytes32 chainUid_) public {
        _holder(chainUid_);
        if (group == 0) revert IConfidentialToken.AuditorGroupZero();
        PqzCore.PqzStorage storage s = PqzCore.$();
        _requireAssignable(s, auditorUA);
        s.groupAuditors[group] = auditorUA;
        emit IConfidentialToken.GroupAuditorSet(group, auditorUA);
    }

    /// @dev ABS-0004: an assignment names an entry enabled now, never the shared auditor without one.
    function _requireAssignable(PqzCore.PqzStorage storage s, bytes32 auditorUA) private view {
        if (auditorUA != 0 && !_enabled(s, auditorUA)) revert IConfidentialToken.AuditorNotListed(auditorUA);
    }

    // ------------------------------------------------------------------ the views (ABS-0012)

    function auditorListed(bytes32 auditorUA) public view returns (bool listed, bool shared) {
        PqzCore.PqzStorage storage s = PqzCore.$();
        shared = auditorUA != 0 && auditorUA == s.auditorUA;
        listed = shared || _enabled(s, auditorUA);
    }

    function listedAuditor(bytes32 auditorUA) public view returns (bool enabled, uint64 eta, uint64 keyVersion) {
        PqzCore.ListedAuditor memory l = PqzCore.$().listedAuditors[auditorUA];
        return (l.enabled, l.eta, l.keyVersion);
    }

    /// @notice ABS-0002; `keyVersion` the current one of that auditor's key of the token's class and scope.
    function auditorOf(bytes32 ua) public view returns (uint8 level, bytes32 auditorUA, uint64 keyVersion) {
        (level, auditorUA) = _resolve(PqzCore.$(), ua);
        if (auditorUA != 0) (keyVersion,,) = PqzCore._keyOf(ChainEnvCode.registry(), auditorUA);
    }

    function uaAuditorState(bytes32 ua) public view returns (bytes32 auditorUA, uint32 group) {
        PqzCore.PqzStorage storage s = PqzCore.$();
        return (s.uaAuditors[ua], s.uaGroups[ua]);
    }

    function groupAuditor(uint32 group) public view returns (bytes32) {
        return PqzCore.$().groupAuditors[group];
    }

    function entryAuditorUA(bytes32 entryRef) public view returns (bytes32) {
        return PqzCore.$().entryAuditorUA[entryRef];
    }

    function entryAuditorMeta(bytes32 entryRef) public view returns (bool shared, uint8 auditorCheck, uint32 epoch) {
        PqzCore.AuditorMeta memory m = PqzCore.$().entryAuditorMeta[entryRef];
        return (m.shared, m.auditorCheck, m.epoch);
    }

    /// @notice ABS-0008, CTR-PQZ-0043: the entry's recorded auditor (`PqzCore.auditorUAOf`).
    function auditorUAOf(bytes32 entryRef) public view returns (bytes32) {
        return PqzCore.auditorUAOf(entryRef);
    }

    /// @notice Set-auditor spec §8: the epoch and the stored proposal (`pending` the proposed UA).
    function auditorState()
        public
        view
        returns (uint32 epoch, bytes32 pending, uint64 eta, bytes32 proposer, uint8 status)
    {
        PqzCore.PqzStorage storage s = PqzCore.$();
        return AuditorRules.state(
            s.auditorEpoch, s.pendingAuditorUA, s.auditorEta, s.auditorProposer, s.auditorProposerRoleEpoch
        );
    }

    // ------------------------------------------------------------------ the shared auditor's replacement (CTR-PQZ-0043)

    /// @notice Bit 32 `AUDITOR` on the shared line (set-auditor spec §5.1, §6). `epoch` must be `auditorEpoch + 1`. A live
    ///         proposal (stored, unexpired, its proposer's role epoch unchanged) takes only its own UA (the proposer's confirm
    ///         from `eta` on: the checks again, then the apply) or the current auditor (the proposer's cancel); anything else
    ///         `AuditorPending`. Without one, the current auditor is `AuditorSame`; else the checks and a proposal that applies
    ///         at once when the delay is 0. An expired or void proposal is overwritten. Only the apply binds the auditor's key
    ///         (ABS-0003).
    function setAuditorUA(bytes32 newAuditor, uint32 epoch, IUARegistry.UASig calldata consent, bytes32 chainUid_)
        public
    {
        bytes32 caller = _holder(chainUid_);
        PqzCore.PqzStorage storage s = PqzCore.$();
        AuditorRules.requireNext(s.auditorEpoch, epoch);
        bool live = AuditorRules.live(s.auditorEta, s.auditorProposerRoleEpoch, s.auditorProposer);
        if (live) {
            if (newAuditor != s.pendingAuditorUA && newAuditor != s.auditorUA) {
                revert IConfidentialToken.AuditorPending();
            }
            AuditorRules.requireProposer(caller, s.auditorProposer);
            if (newAuditor != s.pendingAuditorUA) {
                _clearProposal(s);
                emit IConfidentialToken.AuditorProposalCancelled(epoch);
                return;
            }
            if (block.timestamp < s.auditorEta) revert IConfidentialToken.AuditorNotReady(s.auditorEta);
        } else if (newAuditor == s.auditorUA) {
            revert IConfidentialToken.AuditorSame();
        }
        (, bytes32 h) = _keyChecks(s, newAuditor);
        _requireConsent(
            newAuditor, AuditorRules.consentDigest(_domain(chainUid_), newAuditor, epoch, chainUid_), consent
        );
        if (!live) {
            uint64 delay = _delay();
            uint64 eta = uint64(block.timestamp) + delay;
            emit IPqzToken.AuditorUAProposed(epoch, newAuditor, caller, eta);
            if (delay != 0) {
                (s.auditorEta, s.auditorProposerRoleEpoch, s.auditorProposer, s.pendingAuditorUA) =
                (eta, AuditorRules.roleEpochOf(caller), caller, newAuditor);
                return;
            }
        }
        // Spec §5.4: the outgoing UA enters the history at its epoch, `newAuditor` is the auditor from `epoch` on
        s.auditorKeyOwner[h] = newAuditor;
        bytes32 previous = s.auditorUA;
        s.auditorUAs[epoch - 1] = previous;
        (s.auditorUA, s.auditorEpoch) = (newAuditor, epoch);
        _clearProposal(s);
        emit IPqzToken.AuditorUASet(epoch, previous, newAuditor);
    }

    function _clearProposal(PqzCore.PqzStorage storage s) private {
        (s.auditorEta, s.auditorProposerRoleEpoch, s.auditorProposer, s.pendingAuditorUA) = (0, 0, 0, 0);
    }

    // ------------------------------------------------------------------ the caller, the domain, the key and its consent

    /// @dev Set-auditor spec §5.2, ABS-0003: the auditor's current key of the token's class and scope under the mode's check
    ///      (`_keyOf`, `_usable`; `AccountNotRegistered`); `proven` where the registry's line has a `0x0142` verifier (spec
    ///      2026-11-19-registry-verify-only-kinds §11.2), `_usable`'s rule elsewhere; on an opening token the opening KEM key of
    ///      that version; and no other auditor's (`KeyReused`). Returns the version and `keccak256(key bytes)`.
    function _keyChecks(PqzCore.PqzStorage storage s, bytes32 a) private view returns (uint64 v, bytes32 h) {
        address registry = ChainEnvCode.registry();
        address ptr;
        bool proven;
        (v, ptr, proven) = PqzCore._keyOf(registry, a);
        if (
            !PqzCore._usable(proven, ptr) || (!proven && IUARegistry(registry).kindHome(UAKinds.PQZ_MLWE) != address(0))
                || (s.pqzOpening
                    && IUARegistry(registry).pqzOpenKemAt(a, s.pqzOwnKey ? address(this) : address(0), v).mlkemEk.length
                        == 0)
        ) {
            revert IPqzToken.AccountNotRegistered(a);
        }
        h = keccak256(SSTORE2.read(ptr));
        bytes32 owner = s.auditorKeyOwner[h];
        if (owner != 0 && owner != a) revert IPqzToken.KeyReused(a);
    }

    /// @dev `a`'s signature over `d` under the consent's own purpose (the registry's refusal).
    function _requireConsent(bytes32 a, bytes32 d, IUARegistry.UASig calldata consent) private view {
        IUARegistry(ChainEnvCode.registry()).requireAuthorized(a, UAKinds.PURPOSE_AUDITOR_CONSENT, d, consent);
    }

    /// @dev Bit 32's holder (ABS-0005): the caller's bit (`MissingRole` first), its chain word (CTR-GOV-0028), one use of its
    ///      grant. The token's `_holderOnChain` and `GovernanceUse`, on the caller the library sees.
    function _holder(bytes32 chainUid_) private returns (bytes32 c) {
        ChainEnvCode.Head memory h = ChainEnvCode.head();
        if (h.govRouter != address(0) && msg.sender == h.govRouter) {
            c = IGovernanceRouter(msg.sender).subject();
        } else {
            SigCheck.requireNotDelegated(msg.sender);
            c = MetaTxLib.pad(msg.sender);
        }
        if (GovernanceLib.$().roles[GovernanceBits.AUDITOR][c] != 0 && chainUid_ != h.chainUid) {
            revert IAdmin.ChainUidMismatch(h.chainUid, chainUid_);
        }
        GovernanceUse.use(GovernanceBits.AUDITOR, c, 0);
    }

    /// @dev `MetaTokenBase._auditorDelay`: `max(factory noticePeriod(), grantDelay)`, never `PqzStorage.noticePeriod`.
    function _delay() private view returns (uint64 d) {
        d = IOpenFactory(IFactoryOf(address(this)).factory()).noticePeriod();
        uint64 g = GovernanceLib.$().grantDelay;
        if (g > d) d = g;
    }

    /// @dev The token's EIP-712 separator under its word `uid`, which `_holder` compared with the clone's.
    function _domain(bytes32 uid) private view returns (bytes32) {
        return keccak256(abi.encode(_DOMAIN_TYPEHASH, _NAME_HASH, _VERSION_HASH, block.chainid, address(this), uid));
    }
}
