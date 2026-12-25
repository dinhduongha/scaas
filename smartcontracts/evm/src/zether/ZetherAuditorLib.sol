// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ChainEnvCode} from "../factory/ChainEnvCode.sol";
import {IOpenFactory} from "../factory/IOpenFactory.sol";
import {SigCheck} from "../common/SigCheck.sol";
import {MetaTxLib} from "../common/MetaTxLib.sol";
import {GovernanceBits} from "../governance/GovernanceBits.sol";
import {GovernanceLib} from "../governance/GovernanceLib.sol";
import {GovernanceUse} from "../governance/GovernanceBase.sol";
import {IAdmin} from "../governance/IAdmin.sol";
import {IGovernanceRouter} from "../governance/IGovernanceRouter.sol";
import {IConfidentialToken} from "../confidential/IConfidentialToken.sol";
import {AuditorRules} from "../confidential/AuditorRules.sol";
import {IZetherToken} from "./IZetherToken.sol";
import {IZetherVerifier} from "./IZetherVerifier.sol";
import {ZetherTranscript} from "./ZetherTranscript.sol";
import {ZetherTypes} from "./ZetherTypes.sol";
import {ZetherLib} from "./ZetherLib.sol";

/// @dev The token's own factory, which its implementation holds as an immutable.
interface IFactoryOf {
    function factory() external view returns (address);
}

/// @title The auditors of a Zether token: the shared auditor's replacement (bit 32, CTR-ZTH-0095), the token's auditor list with
///        its assignments, and the record of a landing's auditor (spec 2026-12-24-auditor-by-sender.md, CTR-GOV-0037).
/// @notice **UNAUDITED.** Linked external library. A token's face declares each entry and hands it the call as it arrived
///         (`MetaTokenBase._forward`, `_forwardView`): the selectors here are the entries' own, `msg.sender` is the caller,
///         `address(this)` and the storage are the token's. Each setter names its caller as `GovernanceBaseCore` does (the
///         router's subject, else the sender's padded address, never a delegated account). What a payment checks and records is
///         internal, compiled into `ZetherLib` and `ZetherTaxLib`.
library ZetherAuditorLib {
    /// @dev `SaltedEIP712`'s domain of the Zether kinds (`ZetherLayer._domainName`, version 1).
    bytes32 private constant _DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)");
    bytes32 private constant _NAME_HASH = keccak256("SCaaS ZetherToken");
    bytes32 private constant _VERSION_HASH = keccak256("1");

    /// @dev `auditorOf`'s levels (ABS-0002).
    uint8 internal constant LEVEL_SHARED = 0;
    uint8 internal constant LEVEL_GROUP = 1;
    uint8 internal constant LEVEL_OWN = 2;

    /// @dev `auditorCheck` (ABS-0015).
    uint8 internal constant CHECK_SENDER = 1;
    uint8 internal constant CHECK_RECIPIENT = 2;

    // ------------------------------------------------------------------ a payment (ABS-0001, ABS-0008; internal)

    /// @notice ABS-0001 (1) for a payment that names `auditorUA`: the key its statement takes, the shared auditor's as `c` has it
    ///         or an entry's enabled now, else `AuditorNotListed`. A payment that names none keeps the shared key, which
    ///         `ZetherLib._auditorOn` then refuses with the copy on; a `NONE` token has no list.
    function select(ZetherLib.ZetherStorage storage s, ZetherLib.Ctx memory c, bytes32 auditorUA) internal view {
        if (auditorUA == 0 || c.auditorMode == ZetherTypes.AuditorMode.NONE) return;
        if (auditorUA == _uaOfKey(c.auditorKey)) return;
        if (!_enabled(s, auditorUA)) revert IConfidentialToken.AuditorNotListed(auditorUA);
        c.auditorKey = s.listedAuditors[auditorUA].key;
    }

    /// @notice ABS-0001 (3), ABS-0015: under `check` 1 or 2 the named auditor is `ua`'s now (`AuditorNotAssigned`). Any other
    ///         value reads no assignment.
    function requireAssigned(ZetherLib.ZetherStorage storage s, bytes32 auditorUA, ZetherTypes.UA ua) internal view {
        (, bytes32 a) = resolve(s, ZetherTypes.UA.unwrap(ua));
        if (a != auditorUA) revert IConfidentialToken.AuditorNotAssigned(auditorUA, a);
    }

    /// @notice ABS-0002: the UA's own auditor, else its group's, each only while enabled, else the shared auditor.
    function resolve(ZetherLib.ZetherStorage storage s, bytes32 ua) internal view returns (uint8, bytes32 a) {
        a = s.uaAuditors[ua];
        if (_enabled(s, a)) return (LEVEL_OWN, a);
        a = s.groupAuditors[s.uaGroups[ua]]; // group 0 has none
        if (_enabled(s, a)) return (LEVEL_GROUP, a);
        return (LEVEL_SHARED, _sharedUA(s));
    }

    /// @dev An entry that is enabled and past its `eta`. The UA 0 has no entry.
    function _enabled(ZetherLib.ZetherStorage storage s, bytes32 a) private view returns (bool) {
        if (a == 0) return false;
        ZetherLib.ListedAuditor storage l = s.listedAuditors[a];
        return l.enabled && block.timestamp >= l.eta;
    }

    function _sharedUA(ZetherLib.ZetherStorage storage s) private view returns (bytes32) {
        return s.auditorMode == ZetherTypes.AuditorMode.NONE ? bytes32(0) : _uaOfKey(s.auditorKey);
    }

    function _uaOfKey(bytes memory key) private pure returns (bytes32) {
        return ZetherTypes.UA.unwrap(ZetherTypes.toUA(key));
    }

    // ------------------------------------------------------------------ the list's setters (ABS-0003 to ABS-0006)

    /// @notice ABS-0006: `key`'s auditor joins the list `D` from now, or comes back with a new consent.
    function enrolAuditorKey(bytes calldata key, bytes calldata pop, bytes32 chainUid_) public {
        _holder(chainUid_);
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        _requireKey(s.p, key);
        bytes32 a = _uaOfKey(key);
        ZetherLib.ListedAuditor storage l = s.listedAuditors[a];
        if (l.enabled) revert IConfidentialToken.AuditorAlreadyListed(a);
        _requirePop(s.p, key, pop, AuditorRules.listConsentDigest(_domain(chainUid_), a, chainUid_));
        l.key = key;
        emit IConfidentialToken.AuditorEnrolled(a, _enable(l));
    }

    /// @notice ABS-0003: a disabled entry back on the list `D` from now. Its key is the one of its consent: on Zether a new key
    ///         is a new UA.
    function enableAuditor(bytes32 auditorUA, bytes32 chainUid_) public {
        _holder(chainUid_);
        ZetherLib.ListedAuditor storage l = ZetherLib.$().listedAuditors[auditorUA];
        if (l.key.length == 0) revert IConfidentialToken.AuditorNotListed(auditorUA);
        if (l.enabled) revert IConfidentialToken.AuditorAlreadyListed(auditorUA);
        emit IConfidentialToken.AuditorEnabled(auditorUA, _enable(l));
    }

    /// @notice ABS-0003: an enabled or waiting entry off the list from this block on; the entry stays.
    function disableAuditor(bytes32 auditorUA, bytes32 chainUid_) public {
        _holder(chainUid_);
        ZetherLib.ListedAuditor storage l = ZetherLib.$().listedAuditors[auditorUA];
        if (!l.enabled) revert IConfidentialToken.AuditorNotListed(auditorUA);
        (l.enabled, l.eta) = (false, 0);
        emit IConfidentialToken.AuditorDisabled(auditorUA);
    }

    function _enable(ZetherLib.ListedAuditor storage l) private returns (uint64 eta) {
        eta = uint64(block.timestamp) + _delay();
        (l.enabled, l.eta) = (true, eta);
    }

    /// @notice ABS-0004: `ua`'s own auditor, 0 for none.
    function setUaAuditor(bytes32 ua, bytes32 auditorUA, bytes32 chainUid_) public {
        _holder(chainUid_);
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        if (auditorUA != 0 && ua == auditorUA) revert IZetherToken.AuditorKeyAsParty();
        _requireAssignable(s, auditorUA);
        s.uaAuditors[ua] = auditorUA;
        emit IConfidentialToken.UaAuditorSet(ua, auditorUA);
    }

    /// @notice ABS-0004: the group `ua` belongs to, 0 for none.
    function setUaAuditorGroup(bytes32 ua, uint32 group, bytes32 chainUid_) public {
        _holder(chainUid_);
        ZetherLib.$().uaGroups[ua] = group;
        emit IConfidentialToken.UaAuditorGroupSet(ua, group);
    }

    /// @notice ABS-0004: the auditor of `group` (1 or more), 0 for none.
    function setGroupAuditor(uint32 group, bytes32 auditorUA, bytes32 chainUid_) public {
        _holder(chainUid_);
        if (group == 0) revert IConfidentialToken.AuditorGroupZero();
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        _requireAssignable(s, auditorUA);
        s.groupAuditors[group] = auditorUA;
        emit IConfidentialToken.GroupAuditorSet(group, auditorUA);
    }

    /// @dev ABS-0004: an assignment names an entry enabled now, never the shared auditor without one.
    function _requireAssignable(ZetherLib.ZetherStorage storage s, bytes32 auditorUA) private view {
        if (auditorUA != 0 && !_enabled(s, auditorUA)) revert IConfidentialToken.AuditorNotListed(auditorUA);
    }

    // ------------------------------------------------------------------ the views (ABS-0012)

    function auditorListed(bytes32 auditorUA) public view returns (bool listed, bool shared) {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        shared = auditorUA != 0 && auditorUA == _sharedUA(s);
        listed = shared || _enabled(s, auditorUA);
    }

    function listedAuditor(bytes32 auditorUA) public view returns (bool enabled, uint64 eta, bytes memory key) {
        ZetherLib.ListedAuditor storage l = ZetherLib.$().listedAuditors[auditorUA];
        return (l.enabled, l.eta, l.key);
    }

    function auditorOf(bytes32 ua) public view returns (uint8 level, bytes32 auditorUA) {
        return resolve(ZetherLib.$(), ua);
    }

    function uaAuditorState(bytes32 ua) public view returns (bytes32 auditorUA, uint32 group) {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        return (s.uaAuditors[ua], s.uaGroups[ua]);
    }

    function groupAuditor(uint32 group) public view returns (bytes32) {
        return ZetherLib.$().groupAuditors[group];
    }

    function entryAuditorUA(bytes32 entryRef) public view returns (bytes32) {
        return ZetherLib.$().entryAuditorUA[entryRef];
    }

    function entryAuditorMeta(bytes32 entryRef) public view returns (bool shared, uint8 auditorCheck, uint32 epoch) {
        ZetherLib.AuditorMeta storage m = ZetherLib.$().entryAuditorMeta[entryRef];
        return (m.shared, m.auditorCheck, m.epoch);
    }

    /// @notice ABS-0008, CTR-ZTH-0095: the key of the entry's recorded auditor: its list entry's, else the shared line's of the
    ///         recorded epoch.
    function auditorKeyOf(bytes32 entryRef) public view returns (bytes memory) {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        bytes32 a = s.entryAuditorUA[entryRef];
        if (a != 0) return s.listedAuditors[a].key;
        uint32 e = s.entryAuditorMeta[entryRef].epoch;
        return e == s.auditorEpoch ? s.auditorKey : s.auditorKeys[e];
    }

    /// @notice Set-auditor spec §8: the epoch and the stored proposal (`pending` the proposed key's `keccak256`).
    function auditorState()
        public
        view
        returns (uint32 epoch, bytes32 pending, uint64 eta, bytes32 proposer, uint8 status)
    {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        return AuditorRules.state(
            s.auditorEpoch, s.pendingAuditorKeyHash, s.auditorEta, s.auditorProposer, s.auditorProposerRoleEpoch
        );
    }

    // ------------------------------------------------------------------ the shared auditor's replacement (CTR-ZTH-0095)

    /// @notice Bit 32 `AUDITOR` on the shared line (set-auditor spec §5.1). `epoch` must be `auditorEpoch + 1`. A live proposal
    ///         (stored, unexpired, its proposer's role epoch unchanged) takes only its own key (the proposer's confirm from
    ///         `eta` on: the checks again, then the apply) or the current key (the proposer's cancel); anything else
    ///         `AuditorPending`. Without one, the current key is `AuditorSame`; else the checks and a proposal that applies
    ///         at once when the delay is 0. An expired or void proposal is overwritten.
    function setAuditorKey(bytes calldata newKey, uint32 epoch, bytes calldata pop, bytes32 chainUid_) public {
        bytes32 caller = _holder(chainUid_);
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        AuditorRules.requireNext(s.auditorEpoch, epoch);
        bytes32 h = keccak256(newKey);
        bytes32 current = keccak256(s.auditorKey);
        if (AuditorRules.live(s.auditorEta, s.auditorProposerRoleEpoch, s.auditorProposer)) {
            if (h == s.pendingAuditorKeyHash) {
                AuditorRules.requireProposer(caller, s.auditorProposer);
                if (block.timestamp < s.auditorEta) revert IConfidentialToken.AuditorNotReady(s.auditorEta);
                _sharedChecks(s.p, newKey, epoch, pop, chainUid_);
                _applyAuditor(s, newKey, epoch);
            } else if (h == current) {
                AuditorRules.requireProposer(caller, s.auditorProposer);
                _clearAuditorProposal(s);
                emit IConfidentialToken.AuditorProposalCancelled(epoch);
            } else {
                revert IConfidentialToken.AuditorPending();
            }
            return;
        }
        if (h == current) revert IConfidentialToken.AuditorSame();
        _sharedChecks(s.p, newKey, epoch, pop, chainUid_);
        uint64 delay = _delay();
        uint64 eta = uint64(block.timestamp) + delay;
        emit IZetherToken.AuditorKeyProposed(epoch, newKey, caller, eta);
        if (delay == 0) {
            _applyAuditor(s, newKey, epoch);
            return;
        }
        (s.auditorEta, s.auditorProposerRoleEpoch, s.auditorProposer, s.pendingAuditorKeyHash) =
        (eta, AuditorRules.roleEpochOf(caller), caller, h);
    }

    /// @dev Spec §5.2, at the proposal and again at the apply: the key, then its proof of possession over the
    ///      `AuditorConsent` digest of `toUA(newKey)`, `epoch` and the token's word.
    function _sharedChecks(uint256 p, bytes calldata newKey, uint32 epoch, bytes calldata pop, bytes32 uid)
        private
        view
    {
        _requireKey(p, newKey);
        _requirePop(p, newKey, pop, AuditorRules.consentDigest(_domain(uid), _uaOfKey(newKey), epoch, uid));
    }

    /// @dev Spec §5.4: the outgoing key enters the history at its epoch, `newKey` is current from `epoch` on.
    function _applyAuditor(ZetherLib.ZetherStorage storage s, bytes calldata newKey, uint32 epoch) private {
        bytes memory previous = s.auditorKey;
        s.auditorKeys[epoch - 1] = previous;
        s.auditorKey = newKey;
        s.auditorEpoch = epoch;
        _clearAuditorProposal(s);
        emit IZetherToken.AuditorKeySet(epoch, previous, newKey);
    }

    function _clearAuditorProposal(ZetherLib.ZetherStorage storage s) private {
        (s.auditorEta, s.auditorProposerRoleEpoch, s.auditorProposer, s.pendingAuditorKeyHash) = (0, 0, 0, 0);
    }

    // ------------------------------------------------------------------ the caller, the domain, the key and its consent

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

    /// @dev `MetaTokenBase._auditorDelay`: `max(factory noticePeriod(), grantDelay)`.
    function _delay() private view returns (uint64 d) {
        d = IOpenFactory(IFactoryOf(address(this)).factory()).noticePeriod();
        uint64 g = GovernanceLib.$().grantDelay;
        if (g > d) d = g;
    }

    /// @dev The token's EIP-712 separator under its word `uid`, which `_holder` compared with the clone's.
    function _domain(bytes32 uid) private view returns (bytes32) {
        return keccak256(abi.encode(_DOMAIN_TYPEHASH, _NAME_HASH, _VERSION_HASH, block.chainid, address(this), uid));
    }

    /// @dev One valid point of `p` bytes, not `O` (`AuditorKeyInvalid`).
    function _requireKey(uint256 p, bytes calldata key) private view {
        if (key.length != p || ZetherLib._isO(key) || !ZetherLib._ver().isValidPoint(key)) {
            revert IZetherToken.AuditorKeyInvalid();
        }
    }

    /// @dev `pop = R ‖ be32(z)`, the proof of possession of `key` over `d` (`AuditorConsentInvalid`).
    function _requirePop(uint256 p, bytes calldata key, bytes calldata pop, bytes32 d) private view {
        if (pop.length != p + 32 || !popHolds(ZetherLib._ver(), key, pop[:p], uint256(bytes32(pop[p:])), d)) {
            revert IZetherToken.AuditorConsentInvalid();
        }
    }

    /// @notice The Schnorr proof of possession of `x_a` for `Y_a = y` over `d` (spec §5.2): `R` a valid point, `z < r`,
    ///         `c = hashToScalar(keccak256("SCAAS-ZETHER-AUDITOR-POP-V1" ‖ d ‖ G ‖ Y_a ‖ R), r)`, then `popEquation`.
    function popHolds(IZetherVerifier v, bytes memory y, bytes memory r, uint256 z, bytes32 d)
        internal
        view
        returns (bool)
    {
        uint256 n = v.groupOrder();
        if (z >= n || !v.isValidPoint(r)) return false;
        bytes memory g = v.g1MulBase(1);
        uint256 c =
            ZetherTranscript.hashToScalar(keccak256(abi.encodePacked("SCAAS-ZETHER-AUDITOR-POP-V1", d, g, y, r)), n);
        return popEquation(v, g, y, r, z, c);
    }

    /// @notice `c ≠ 0` and `[z]G − R − [c]Y_a == O`, one MSM.
    function popEquation(IZetherVerifier v, bytes memory g, bytes memory y, bytes memory r, uint256 z, uint256 c)
        internal
        view
        returns (bool)
    {
        if (c == 0) return false;
        uint256 n = v.groupOrder();
        uint256[] memory k = new uint256[](3);
        (k[0], k[1], k[2]) = (z, n - 1, n - c);
        return ZetherLib._isO(v.g1Msm(bytes.concat(g, r, y), k));
    }
}
