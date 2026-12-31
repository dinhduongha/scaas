// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {console2} from "forge-std/console2.sol";
import {OnchainBase} from "./OnchainBase.sol";
import {kindModuleNames, kindImplArgs} from "../KindModules.sol";
import {pqzLibs, withConfTaxLib} from "../PqzClosure.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {OpenFactoryLib} from "../../src/factory/OpenFactoryLib.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IWrappedToken} from "../../src/metatx/IWrappedToken.sol";
import {IMetaTx} from "../../src/metatx/IMetaTx.sol";
import {IUALedgerViews} from "../../src/metatx/IUALedgerViews.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {GovernanceRouter} from "../../src/governance/GovernanceRouter.sol";
import {GovernanceRouterLib} from "../../src/governance/GovernanceRouterLib.sol";
import {WrapLimitsHashLib} from "../../src/governance/WrapLimitsHashLib.sol";
import {GovernanceRouterBase} from "../../src/governance/GovernanceRouterBase.sol";
import {GovernanceLib} from "../../src/governance/GovernanceLib.sol";
import {RoleHolderLevelLib} from "../../src/governance/RoleHolderLevelLib.sol";
import {HederaLib} from "../../src/hedera/HederaLib.sol";
import {MtxPipelineLib} from "../../src/metatx/MtxPipelineLib.sol";
import {WrappedLib} from "../../src/metatx/WrappedLib.sol";
import {PublishGuard} from "../pqz/PublishGuard.sol";
import {MockERC20} from "../../test/helpers/Mocks.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// @notice Group `wraplimits` (group 3l T104; spec 2026-11-10-wrap-limits.md §11): the wrap and unwrap limits on hybrids of
///         kinds 1, 5 and 13 (the PQZ kinds in the `OFFCHAIN` verify mode: no PQZ precompile on the local chain), released by
///         this group's own factory with a non-zero `noticePeriod()`, so the two-call rows run. Two profiles (env
///         `WRAPLIMITS_PROFILE`, read at `setup()` and kept in the state file; owner 2026-11-15): `full` (the default, the local
///         anvil) notice 1 hour, windows 1 hour / 1 day, decay 2 days; `short` (the SCaaS testnet, real time) notice 5 min,
///         windows 5 min / 15 min, decay 1 day. Seven forge runs on one node (`wraplimits.sh`: `setup()` here, then
///         `p1()`..`p6()` of `WrapLimits`), each started at or after the time the previous one wrote (anvil: the clock set to
///         it; a remote chain: waited for; a forge script's `vm.warp` moves only its simulation). Every transaction asks an explicit
///         gas limit, measured first on the run's fork (`_tx`), at most 60 M. Each run's negatives are checked by
///         `coverage.py neg` (eth_call) against the chain at its end; each run reads the previous one's state back through
///         the views. Signers: test key 1 (owner, minter, lister, relayed signer), 2 (depositor, relayer), 3 (merchant and
///         redeemer), a fourth key derived from key 1 (the decay row's depositor), `A5` a keyless holder. Public addresses
///         only are printed. UNAUDITED.
abstract contract WrapLimitsKit is OnchainBase {
    uint256 internal constant Q = 1e4; // one quantum of the 6-decimal leg (unitExp 4), in raw units
    uint256 internal constant MAX_ASK = 60_000_000;
    uint256 internal constant N_K1 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    address internal constant A5 = address(0xA5A5); // a holder with units by transfer only, no key
    string internal constant TAIL =
        "uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)";
    string internal constant LIMIT_T = "WrapLimit(uint24 perUser,uint64 tokenWide,uint32 period)";
    string internal constant LEG_T =
        "WrapLegLimits(address underlying,uint8 unitExp,uint16 decayDays,WrapLimit wrapShort,WrapLimit wrapLong,WrapLimit unwrapShort,WrapLimit unwrapLong)";
    string internal constant TERMS_T =
        "GrantTerms(uint128 min,uint128 max,uint128 total,uint128 perWindow,uint32 window,uint64 validUntil,uint32 maxUses,bool delegable,bytes32 scope)";
    string internal constant WRAP_LEG =
        "WrapLeg(address from,address underlying,uint256 amount,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)";
    string internal constant UA_UNWRAP_LEG =
        "UAUnwrapLeg(bytes32 from,address underlying,uint256 wrapped,address recipient,uint256 minOut,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)";
    bytes4 internal constant WRAP = bytes4(keccak256("wrap(address,uint256)"));
    bytes4 internal constant UNWRAP = bytes4(keccak256("unwrap(address,uint256,address,uint256)"));
    bytes4 internal constant TRANSFER = bytes4(keccak256("transfer(address,uint256)"));
    bytes4 internal constant APPROVE = bytes4(keccak256("approve(address,uint256)"));
    uint8 internal constant WL = GovernanceBits.WRAP_LIMIT;
    uint8 internal constant WLIST = GovernanceBits.WRAP_LIST;
    uint8 internal constant RED = GovernanceBits.REDEEMER;

    OpenFactory internal fw;
    GovernanceRouter internal gr;
    MockERC20 internal usd;
    address[3] internal tk;
    uint256 internal k4;
    address internal a4;
    string internal ph;
    // the profile (`_profile`): this group's factory's noticePeriod(), the short and long windows' periods, the decay, and
    // the margin each run adds to the time it writes for the next
    bool internal short_;
    uint64 internal NOTICE;
    uint32 internal SHORT;
    uint32 internal LONG;
    uint16 internal DECAY;
    uint256 internal MARGIN;

    function _start(string memory p, bool load) internal {
        _init("wraplimits");
        ph = p;
        gr = GovernanceRouter(_dep("governance_router"));
        k4 = uint256(keccak256(abi.encode("scaas.onchain.wraplimits.k4", k1))) % (N_K1 - 1) + 1;
        a4 = vm.addr(k4);
        if (vm.exists(_file("rows.txt"))) vm.removeFile(_file("rows.txt"));
        string memory env = vm.envOr("WRAPLIMITS_PROFILE", string("full"));
        if (!load) {
            _profile(env);
            return;
        }
        string memory j = vm.readFile(_file("state.json"));
        string memory kept = vm.parseJsonString(j, ".profile");
        require(
            keccak256(bytes(vm.envOr("WRAPLIMITS_PROFILE", kept))) == keccak256(bytes(kept)),
            string.concat("WRAPLIMITS_PROFILE differs from the setup's: ", kept)
        );
        _profile(kept);
        (fw, usd) = (OpenFactory(vm.parseJsonAddress(j, ".fw")), MockERC20(vm.parseJsonAddress(j, ".usd")));
        gr = GovernanceRouter(vm.parseJsonAddress(j, ".gr"));
        if (vm.keyExistsJson(j, ".t0")) {
            for (uint256 i; i < 3; ++i) {
                tk[i] = vm.parseJsonAddress(j, string.concat(".t", vm.toString(i)));
            }
        }
    }

    /// @dev The profile's values (see the kit's notice); a name other than `full` or `short` is refused by name.
    function _profile(string memory p) internal {
        short_ = keccak256(bytes(p)) == keccak256("short");
        require(
            short_ || keccak256(bytes(p)) == keccak256("full"),
            string.concat("WRAPLIMITS_PROFILE: full or short, not ", p)
        );
        if (short_) (NOTICE, SHORT, LONG, DECAY, MARGIN) = (300, 300, 900, 1, 30);
        else (NOTICE, SHORT, LONG, DECAY, MARGIN) = (3600, 3600, 86_400, 2, 300);
    }

    /// @dev The next run's start after a run that proposed (or released) something: the notice passed and the short windows
    ///      this run opened ended (a window lasts at most its period + 60 s, the minute's rounding), plus the margin.
    ///      `wraplimits.sh` adds the time its broadcast took (the transactions land after this simulation's time).
    function _afterNotice() internal view returns (uint256) {
        uint256 n = NOTICE;
        uint256 w = uint256(SHORT) + 60;
        return block.timestamp + (n > w ? n : w) + MARGIN;
    }

    /// @dev `deployments/wraplimits-<net>-<name>` (git-ignored): the state, this run's rows, the time of the next run.
    function _file(string memory name) internal view returns (string memory) {
        bool perRun = keccak256(bytes(name)) == keccak256("rows.txt");
        return string.concat("deployments/wraplimits-", net, "-", perRun ? string.concat(ph, "-") : "", name);
    }

    /// @dev The state for the next run, the book, and `next` (0: none) the timestamp the next run starts at.
    function _save(uint256 next) internal {
        vm.serializeString("wls", "profile", short_ ? "short" : "full");
        vm.serializeAddress("wls", "fw", address(fw));
        vm.serializeAddress("wls", "gr", address(gr));
        string memory j = vm.serializeAddress("wls", "usd", address(usd));
        _book(address(fw), "OpenFactory");
        _book(address(gr), "GovernanceRouter");
        _book(address(usd), "MockERC20");
        for (uint256 i; i < 3; ++i) {
            if (tk[i] == address(0)) continue;
            j = vm.serializeAddress("wls", string.concat("t", vm.toString(i)), tk[i]);
            _book(tk[i], _label(i));
        }
        vm.writeJson(j, _file("state.json"));
        if (next != 0) vm.writeFile(_file("next.txt"), vm.toString(next));
        _writeBook();
    }

    function _kind(uint256 i) internal pure returns (uint8) {
        return [uint8(1), 5, 13][i];
    }

    function _label(uint256 i) internal pure returns (string memory) {
        string[3] memory n = ["WrappedToken", "WrappedPqzToken", "WrappedPqzRegulatedToken"];
        return n[i];
    }

    function _h(uint256 i) internal pure returns (string memory) {
        string[3] memory n = ["H1", "H5", "H13"];
        return n[i];
    }

    function _log(uint256 i, string memory what) internal view {
        console2.log(string.concat("wl ", ph, " ", _h(i), " ", what));
    }

    // ------------------------------------------------------------------ one transaction, its gas explicit

    /// @dev `pk` sends `data` (and `value`) to `to` with an explicit gas limit: the call is first run in a snapshot of this
    ///      run's fork and measured as `DeployBase._measuredGas` does (regular = `lastCallGas` x 64/63 plus its refund,
    ///      state = EIP-8037's), then asked as (regular + state) x 1.05 for a deploy (`DeploySend`'s rule) and x 1.30 +
    ///      100,000 for a call (a refund or a cold path the fork's run did not take); above 60 M it is refused by name.
    ///      The row (`type | detail`) and the ask go to this run's rows file, in send order, for `wraplimits.sh`.
    function _tx(uint256 pk, address to, uint256 value, bytes memory data, bool deploy, string memory row)
        internal
        returns (bytes memory ret)
    {
        uint256 ask = _ask(vm.addr(pk), to, value, data, deploy, row);
        vm.broadcast(pk);
        bool ok;
        (ok, ret) = to.call{gas: ask, value: value}(data);
        require(ok, string.concat(row, ": reverts at its limit"));
        vm.writeLine(_file("rows.txt"), string.concat(row, " | ", vm.toString(ask)));
    }

    /// @dev A call of `pk` without value or deploy.
    function _call(uint256 pk, address to, bytes memory data, string memory row) internal returns (bytes memory) {
        return _tx(pk, to, 0, data, false, row);
    }

    function _ask(address from, address to, uint256 value, bytes memory data, bool deploy, string memory row)
        internal
        returns (uint256 ask)
    {
        uint256 snap = vm.snapshotState();
        vm.prank(from, from);
        (bool ok, bytes memory r) = to.call{value: value}(data);
        Vm.Gas memory g = vm.lastCallGas();
        vm.revertToStateAndDelete(snap);
        if (!ok) {
            console2.log(string.concat("wl ", ph, " refused on the fork: ", row));
            assembly ("memory-safe") { revert(add(r, 32), mload(r)) }
        }
        uint256 need = uint256(g.gasTotalUsed) * 64 / 63 + (g.gasRefunded > 0 ? uint256(int256(g.gasRefunded)) : 0)
            + (g.gasStateUsed > 0 ? uint256(int256(g.gasStateUsed)) : 0);
        // a plain value transfer: also the node's own estimate (forge's EVM charges a transfer to a fresh account 21,000;
        // the SCaaS testnet's EIP-8037 state gas for the new account made it 207,391, and the ask of 130,032 ran out,
        // 2026-11-15). Estimated with 1 wei: the amount does not change the cost, and nothing else of this run is needed.
        if (data.length == 0 && !deploy && value != 0) {
            uint256 node = _nodeTransferGas(from, to);
            if (node > need) need = node;
        }
        ask = deploy ? need * 105 / 100 : need * 130 / 100 + 100_000;
        require(ask <= MAX_ASK, string.concat(row, ": asks ", vm.toString(ask), " > 60 M"));
    }

    function _nodeTransferGas(address from, address to) internal returns (uint256) {
        return vm.parseJsonUint(
            vm.rpcJson(
                "eth_estimateGas",
                string.concat('[{"from":"', vm.toString(from), '","to":"', vm.toString(to), '","value":"0x1"}]')
            ),
            "$"
        );
    }

    function _row(string memory kind, uint256 i, string memory detail) internal pure returns (string memory) {
        return string.concat(kind, " | ", _h(i), " ", detail);
    }

    function _q(uint256 n) internal pure returns (string memory) {
        return string.concat(vm.toString(n), " Q");
    }

    // ------------------------------------------------------------------ the token's entries

    function _wrap(uint256 pk, uint256 i, uint256 n, string memory kind) internal {
        string memory row = _row(kind, i, string.concat(vm.toString(vm.addr(pk)), " wraps ", _q(n)));
        _call(pk, tk[i], _wrapData(n), row);
    }

    function _unwrap(uint256 pk, uint256 i, uint256 n, string memory kind) internal {
        string memory row = _row(kind, i, string.concat(vm.toString(vm.addr(pk)), " unwraps ", _q(n)));
        _call(pk, tk[i], _unwrapData(vm.addr(pk), n), row);
    }

    function _wrapData(uint256 n) internal view returns (bytes memory) {
        return abi.encodeWithSelector(WRAP, address(usd), n * Q);
    }

    function _unwrapData(address who, uint256 n) internal view returns (bytes memory) {
        return abi.encodeWithSelector(UNWRAP, address(usd), n * Q, who, uint256(0));
    }

    function _qt(uint256 i, address who) internal view returns (IWrappedToken.WrapQuota memory) {
        return IWrappedToken(tk[i]).wrapQuotaOf(_pad(who), address(usd));
    }

    function _over(uint8 limit, address who, uint256 n, uint256 left) internal view returns (bytes memory) {
        return abi.encodeWithSelector(
            IWrappedToken.WrapLimitExceeded.selector, address(usd), limit, _pad(who), n * Q, left * Q
        );
    }

    function _capOver(uint8 limit, uint256 n, uint256 left) internal view returns (bytes memory) {
        return abi.encodeWithSelector(IWrappedToken.WrapCapExceeded.selector, address(usd), limit, n * Q, left * Q);
    }

    function _aboveNet(address who, uint256 n) internal view returns (bytes memory) {
        return abi.encodeWithSelector(IWrappedToken.UnwrapAboveNetWrapped.selector, address(usd), _pad(who), n * Q, 0);
    }

    // ------------------------------------------------------------------ the owner's configurations (spec §6)

    function _L(uint24 perUser, uint64 tokenWide, uint32 period)
        internal
        pure
        returns (IWrappedToken.WrapLimit memory)
    {
        return IWrappedToken.WrapLimit(perUser, tokenWide, period);
    }

    /// @dev The configurations in the order they are set (S, L the profile's short and long periods: 1 hour, 1 day or 5 min,
    ///      15 min): 0 the first (the wrap side: short 100 Q per user, 200 Q token-wide, per S; long 150 Q per L), 1 + the
    ///      unwrap side (30 Q / 50 Q per S, 40 Q per L), the net rule and the decay over DECAY days (an unwrap tightening:
    ///      waits the notice), 2 + the wrapper list (a wrap tightening: at once), 3 the unwrap side relaxed (100 Q / 200 Q per
    ///      S, 200 Q per L: at once), 4 the wrap side relaxed (200 Q / 400 Q per S, 400 Q per L) + the unwrapper list (waits
    ///      the notice, once for both).
    function _cfg(uint256 which)
        internal
        view
        returns (IWrappedToken.WrapLegLimits[] memory r, bool net_, bool wlist, bool ulist)
    {
        r = new IWrappedToken.WrapLegLimits[](1);
        IWrappedToken.WrapLegLimits memory l = r[0];
        (uint32 s, uint32 g) = (SHORT, LONG);
        (l.underlying, l.unitExp, l.wrapShort, l.wrapLong) = (address(usd), 4, _L(100, 200, s), _L(150, 0, g));
        if (which >= 1) (l.decayDays, l.unwrapShort, l.unwrapLong, net_) = (DECAY, _L(30, 50, s), _L(40, 0, g), true);
        if (which >= 2) wlist = true;
        if (which >= 3) (l.unwrapShort, l.unwrapLong) = (_L(100, 200, s), _L(200, 0, g));
        if (which >= 4) (l.wrapShort, l.wrapLong, ulist) = (_L(200, 400, s), _L(400, 0, g), true);
    }

    function _limHash(IWrappedToken.WrapLimit memory x) internal pure returns (bytes32) {
        return keccak256(abi.encode(keccak256(bytes(LIMIT_T)), x.perUser, x.tokenWide, x.period));
    }

    /// @dev EIP-712 `WrapLegLimits[]`, as `WrapLimitsHashLib.legsHash`.
    function _legsHash(IWrappedToken.WrapLegLimits[] memory legs) internal pure returns (bytes32) {
        bytes32[] memory h = new bytes32[](legs.length);
        for (uint256 i; i < legs.length; ++i) {
            IWrappedToken.WrapLegLimits memory l = legs[i];
            h[i] = keccak256(
                abi.encode(
                    keccak256(bytes(string.concat(LEG_T, LIMIT_T))),
                    l.underlying,
                    l.unitExp,
                    l.decayDays,
                    _limHash(l.wrapShort),
                    _limHash(l.wrapLong),
                    _limHash(l.unwrapShort),
                    _limHash(l.unwrapLong)
                )
            );
        }
        return keccak256(abi.encodePacked(h));
    }

    // ------------------------------------------------------------------ GovernanceRouter, signed by key 1, sent by key 2

    function _auth(string memory typ, address target, bytes memory words)
        internal
        view
        returns (MetaTxLib.UAEnvelope memory e, IUARegistry.UASig memory s)
    {
        (e.from, e.nonce, e.validUntil) = (_pad(a1), gr.mtxNonce(_pad(a1), 0), vu);
        s = _sig(k1, _named(address(gr), typ, bytes.concat(abi.encode(target), words), e));
    }

    function _setLimitsData(uint256 i, uint256 which) internal view returns (bytes memory) {
        (IWrappedToken.WrapLegLimits[] memory legs, bool n_, bool wl_, bool ul_) = _cfg(which);
        bytes32 u = IMetaTx(tk[i]).chainUid(); // the token's chain word (CTR-GOV-0028)
        (MetaTxLib.UAEnvelope memory e, IUARegistry.UASig memory s) = _auth(
            string.concat(
                "UASetWrapLimits(bytes32 from,address target,WrapLegLimits[] legs,bool netUnwrap,bool wrapList,bool unwrapList,bytes32 chainUid,",
                TAIL,
                LEG_T,
                LIMIT_T
            ),
            tk[i],
            abi.encode(_legsHash(legs), n_, wl_, ul_, u)
        );
        return abi.encodeCall(GovernanceRouter.mtxSetWrapLimits, (e, tk[i], legs, n_, wl_, ul_, u, s));
    }

    function _setLimits(uint256 i, uint256 which, string memory kind) internal {
        _send(_setLimitsData(i, which), _row(kind, i, string.concat("configuration ", vm.toString(which))));
    }

    /// @dev A router op: key 2 relays it.
    function _send(bytes memory data, string memory row) internal {
        _tx(k2, address(gr), 0, data, false, row);
    }

    function _member(uint256 i, address who, bool canWrap, bool canUnwrap) internal {
        _send(_memberData(i, _pad(who), canWrap, canUnwrap), _row("router mtxSetWrapMember", i, vm.toString(who)));
    }

    function _memberData(uint256 i, bytes32 who, bool canWrap, bool canUnwrap) internal view returns (bytes memory) {
        bytes32 u = IMetaTx(tk[i]).chainUid(); // the token's chain word (CTR-GOV-0028)
        (MetaTxLib.UAEnvelope memory e, IUARegistry.UASig memory s) = _auth(
            string.concat(
                "UASetWrapMember(bytes32 from,address target,bytes32 account,bool canWrap,bool canUnwrap,bytes32 chainUid,",
                TAIL
            ),
            tk[i],
            abi.encode(who, canWrap, canUnwrap, u)
        );
        return abi.encodeCall(GovernanceRouter.mtxSetWrapMember, (e, tk[i], who, canWrap, canUnwrap, u, s));
    }

    function _role(uint256 i, uint8 bit, address who, bool grant) internal {
        _send(
            _roleData(i, bit, _pad(who), grant),
            _row(
                grant ? "router mtxGrantRole" : "router mtxRevokeRole",
                i,
                string.concat("bit ", vm.toString(bit), " ", vm.toString(who))
            )
        );
    }

    function _roleData(uint256 i, uint8 bit, bytes32 who, bool grant) internal view returns (bytes memory) {
        bytes32 u = IMetaTx(tk[i]).chainUid(); // the token's chain word, signed and forwarded (CTR-GOV-0028)
        (MetaTxLib.UAEnvelope memory e, IUARegistry.UASig memory s) = _auth(
            string.concat(
                grant ? "UAGrantRole" : "UARevokeRole",
                "(bytes32 from,address target,uint8 bit,bytes32 account,bytes32 chainUid,",
                TAIL
            ),
            tk[i],
            abi.encode(bit, who, u)
        );
        if (grant) return abi.encodeCall(GovernanceRouterBase.mtxGrantRole, (e, tk[i], bit, who, u, s));
        return abi.encodeCall(GovernanceRouterBase.mtxRevokeRole, (e, tk[i], bit, who, u, s));
    }

    /// @dev Bit 27 to `who` as a limited grant: a budget of `budget` quanta (raw units of the leg above the entitlement).
    function _redeemer(uint256 i, address who, uint256 budget) internal {
        _send(
            _redeemerData(i, _pad(who), budget),
            _row("router mtxSetGrant", i, string.concat("bit 27 ", vm.toString(who), " budget ", _q(budget)))
        );
    }

    function _redeemerData(uint256 i, bytes32 who, uint256 budget) internal view returns (bytes memory) {
        IGovernance.GrantTerms memory t;
        (t.max, t.total) = (type(uint128).max, uint128(budget * Q));
        bytes32 u = IMetaTx(tk[i]).chainUid(); // the token's chain word (CTR-GOV-0028)
        (MetaTxLib.UAEnvelope memory e, IUARegistry.UASig memory s) = _auth(
            string.concat(
                "UASetGrant(bytes32 from,address target,uint8 bit,bytes32 holder,GrantTerms terms,bytes32 chainUid,",
                TAIL,
                TERMS_T
            ),
            tk[i],
            abi.encode(RED, who, keccak256(abi.encode(keccak256(bytes(TERMS_T)), t)), u)
        );
        return abi.encodeCall(GovernanceRouterBase.mtxSetGrant, (e, tk[i], RED, who, t, u, s));
    }

    function _ready(uint256 i, string memory what) internal {
        _neg(
            a2,
            address(gr),
            _setLimitsData(i, _pendingOf()),
            IGovernance.GrantNotReady.selector,
            string.concat("wraplimits ", ph, " ", _h(i), ": ", what)
        );
    }

    /// @dev The configuration waiting in this run: 1 in p1, 4 in p3.
    function _pendingOf() internal view returns (uint256) {
        return keccak256(bytes(ph)) == keccak256("p1") ? 1 : 4;
    }

    function _nx(address from, uint256 i, bytes memory data, bytes memory expected, string memory what) internal {
        _negData(from, tk[i], data, expected, string.concat("wraplimits ", ph, " ", _h(i), ": ", what));
    }

    function _nxSel(address from, uint256 i, bytes memory data, bytes4 expected, string memory what) internal {
        _neg(from, tk[i], data, expected, string.concat("wraplimits ", ph, " ", _h(i), ": ", what));
    }

    // ------------------------------------------------------------------ the token configs

    function _tokenCfg(uint256 i, uint256 features, bool hybrid)
        internal
        view
        returns (IFactoryToken.TokenConfig memory c)
    {
        (c.name, c.symbol, c.decimals, c.admin) =
        (string.concat("Onchain WL ", _h(i)), string.concat("oWL", _h(i)), 6, _pad(a1));
        c.features = 1 << GovernanceBits.PAYABLE | features;
        if (hybrid) {
            (c.features, c.roles.minter, c.maxSupply) = (c.features | 1 << GovernanceBits.MINTABLE, _pad(a1), 1e30);
        }
        c.legs = new IFactoryToken.Leg[](1);
        c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
        // the PQZ kinds in the OFFCHAIN verify mode (no PQZ precompile here): a fixed verifier, test key 3's native id
        if (i != 0) {
            c.conf = IFactoryToken.ConfidentialConfig({
                auditorKey: "",
                shieldScale: 10_000,
                maxShielded: uint256(1) << 40,
                confidentialFee: 2,
                disclosureMode: 0,
                auditorMode: 0,
                minDecoyFee: 0,
                pqzVerifyMode: 1,
                pqzVerifierUA: _pad(a3),
                pqzVerifierFixed: true,
                proofStore: 0,
                verifierFee: 0,
                verifierFeeMax: 0,
                pqzOwnKey: true,
                pqzOpening: false,
                pqzProofCarry: 0,
                pqzPool: IFactoryToken.PqzPoolConfig(0, 0, 0, 0, 0, bytes32(0), false, new uint64[](0), 0),
                zetherPool: IFactoryToken.ZetherPoolConfig(0, new uint64[](0), 0, false, 0, bytes32(0), 0)
            });
        }
        // round 3s (token-lists spec §5.5): kind 13 with an admin keeps its deny list enableable, so it carries terms
        if (_kind(i) >= 8) c.reg.termsHash = keccak256("onchain wl terms");
    }
}

/// @notice Run 0 (`setup()`): this group's factory (registrar test key 1, `noticePeriod()` the profile's, the Step 5 router), the
///         body modules, envs and releases of kinds 1, 5 and 13 on the Step 5 registry, the libraries forge links for this
///         contract (the kinds' link closures), and the leg, a 6-decimal MockERC20. The releases are usable after the notice.
contract WrapLimitsSetup is WrapLimitsKit {
    function setup() external {
        _start("setup", false);
        OpenFactory f5 = OpenFactory(_dep("token_factory"));
        // OpenFactory links OpenFactoryLib (G-3, 2026-11-25): referenced here, so forge links it and vm.getCode returns
        // the linked init code (unreferenced: "vm.getCode: no bytecode for contract; is it abstract or unlinked?")
        require(address(OpenFactoryLib).code.length != 0, "OpenFactoryLib");
        bytes memory init = abi.encodePacked(vm.getCode("OpenFactory.sol:OpenFactory"), abi.encode(_pad(a1)));
        fw = OpenFactory(_create2(init, "fw", "factory: this group's OpenFactory"));
        // G-3 (CTR-GOV-0033, 2026-11-25): configureChain refuses a router whose factory() is another factory
        // (RouterFactoryMismatch), so this group's factory takes a GovernanceRouter of its own, naming it, on the deploy
        // router's registry and Hedera flag; every router op below goes through it
        (address r0, address ska, bool h0) = (gr.registry(), _dep("smart_key_account_implementation"), gr.IS_HEDERA());
        // GovernanceRouter links GovernanceRouterLib and WrapLimitsHashLib: referenced here for the same reason as OpenFactoryLib
        require(address(GovernanceRouterLib).code.length != 0, "GovernanceRouterLib");
        require(address(WrapLimitsHashLib).code.length != 0, "WrapLimitsHashLib");
        init = abi.encodePacked(
            vm.getCode("GovernanceRouter.sol:GovernanceRouter"),
            abi.encode(vm.parseJsonBytes32(dj, ".chain_uid"), r0, ska, h0, address(fw))
        );
        gr = GovernanceRouter(_create2(init, "gr", "router: this group's GovernanceRouter, naming its factory (G-3)"));
        _tx(
            k1,
            address(fw),
            0,
            abi.encodeCall(
                OpenFactory.configureChain,
                (vm.parseJsonBytes32(dj, ".chain_uid"), NOTICE, address(gr), address(gr).codehash, 0, bytes32(0))
            ),
            false,
            string.concat("factory | configureChain, noticePeriod ", vm.toString(NOTICE), " s")
        );
        init = abi.encodePacked(type(MockERC20).creationCode, abi.encode("Onchain WL USD", "oWLUSD", uint8(6)));
        usd = MockERC20(_create2(init, "usd", "leg | MockERC20, 6 decimals"));
        IFactoryToken.Env memory e5 = f5.tokenEnvOf(IOpenFactory.TokenKind.WRAPPED, 1);
        for (uint256 i; i < 3; ++i) {
            _release(i, e5);
        }
        console2.log(
            string.concat(
                "wl setup factory ",
                vm.toString(address(fw)),
                " leg ",
                vm.toString(address(usd)),
                " notice ",
                vm.toString(fw.noticePeriod()),
                " profile ",
                short_ ? "short" : "full"
            )
        );
        _save(_afterNotice());
    }

    function _create2(bytes memory init, string memory what, string memory row) internal returns (address a) {
        bytes32 s = _salt(what);
        a = vm.computeCreate2Address(s, keccak256(init), CREATE2_FACTORY);
        _tx(k1, CREATE2_FACTORY, 0, bytes.concat(s, init), true, row);
        require(a.code.length != 0, what);
    }

    /// @dev The link closure of kind `_kind(i)`: a PQZ kind's the release's own (`pqzLibs`, its eight pool libraries with it;
    ///      module O links them whether the token has a pool or not); referenced here, so forge links and deploys them.
    function _libs(uint256 i) internal pure returns (address[] memory l) {
        if (i != 0) return i == 2 ? withConfTaxLib(pqzLibs(true)) : pqzLibs(true);
        l = new address[](5);
        (l[0], l[1], l[2], l[3], l[4]) =
        (
            address(GovernanceLib),
            address(HederaLib),
            address(MtxPipelineLib),
            address(RoleHolderLevelLib),
            address(WrappedLib)
        );
    }

    /// @dev Kind `k`'s body modules for this group's factory (`abi.encode(factory, core)`), each by CREATE2.
    function _modules(uint8 k, bytes memory core) internal returns (address[] memory ms) {
        string[] memory n = kindModuleNames(k);
        ms = new address[](n.length);
        for (uint256 j; j < n.length; ++j) {
            ms[j] = _create2(
                bytes.concat(vm.getCode(n[j]), abi.encode(address(fw), core)),
                n[j],
                string.concat("module | ", vm.split(n[j], ":")[1])
            );
        }
    }

    /// @dev Env 1 of kind `_kind(i)`: the Step 5 registry and SmartKeyAccount implementation, the link closure, the modules;
    ///      a PQZ kind's deps the release verifier 0 (the OFFCHAIN mode reads none).
    function _env(uint256 i, IFactoryToken.Env memory e5, address[] memory ms)
        internal
        view
        returns (IFactoryToken.Env memory)
    {
        address[] memory libs = _libs(i);
        address[] memory l = new address[](libs.length + ms.length);
        bytes32[] memory h = new bytes32[](l.length);
        for (uint256 j; j < l.length; ++j) {
            l[j] = j < libs.length ? libs[j] : ms[j - libs.length];
            h[j] = l[j].codehash;
        }
        return IFactoryToken.Env(
            e5.registry, e5.smartKeyAccountImpl, false, new address[](i == 0 ? 0 : 1), new bytes32[](0), l, h
        );
    }

    function _release(uint256 i, IFactoryToken.Env memory e5) internal {
        uint8 k = _kind(i);
        bytes memory core = k >= 8 ? abi.encode(vm.parseJsonBytes32(dj, ".compliance_registry_codehash")) : bytes("");
        address[] memory ms = _modules(k, core);
        IOpenFactory.TokenKind kind = IOpenFactory.TokenKind(k);
        IFactoryToken.Env memory env = _env(i, e5, ms);
        if (k != 1) PublishGuard.harnessEnv(env.deps); // PWR-0016: the PQZ kinds 5, 13 here hold no pool
        _tx(
            k1,
            address(fw),
            0,
            abi.encodeCall(OpenFactory.publishTokenEnv, (kind, 1, fw.chainUid(), env)),
            false,
            string.concat("factory | publishTokenEnv kind ", vm.toString(k))
        );
        string memory face = string.concat(_label(i), ".sol:", _label(i));
        _tx(
            k1,
            address(fw),
            0,
            abi.encodeCall(
                OpenFactory.deployTokenImplementation,
                (kind, 1, 1, vm.getCode(face), kindImplArgs(k, ms, core), fw.chainUid())
            ),
            true,
            string.concat("release | ", _label(i))
        );
        if (k != 1) {
            _tx(
                k1,
                address(fw),
                0,
                abi.encodeCall(OpenFactory.setTokenKindEnabled, (kind, true, fw.chainUid())),
                false,
                string.concat("factory | setTokenKindEnabled kind ", vm.toString(k))
            );
        }
    }
}

/// @notice Runs 1-6 of group `wraplimits` (`p1()`..`p6()`), each at the time the previous one wrote.
contract WrapLimits is WrapLimitsKit {
    /// p1 (the releases usable): the three hybrids, the pure-wrap refusals of bits 25-27, the first configuration
    /// (direct), the short window per user and token-wide, a relayed wrap counted on its signer, units paid away, an
    /// unwrap tracked with no rule on, the redeemer's budgeted grant, the unwrap tightening proposed (the three proposals
    /// last and together, so their etas lie a few blocks apart: p2 confirms each in `[eta, eta + notice]`).
    function p1() external {
        _start("p1", true);
        for (uint256 i; i < 3; ++i) {
            IFactoryToken.TokenConfig memory c = _tokenCfg(i, GovernanceBits.WRAP_CONTROLS, true);
            tk[i] = abi.decode(
                _tx(
                    k1,
                    address(fw),
                    0,
                    abi.encodeCall(
                        OpenFactory.createToken, (IOpenFactory.TokenKind(_kind(i)), 1, abi.encode(c), _salt(_h(i)))
                    ),
                    false,
                    _row("factory createToken", i, "hybrid, bits 25-27")
                ),
                (address)
            );
            _log(i, string.concat(_label(i), " ", vm.toString(tk[i])));
            for (uint8 bit = WL; bit <= RED; ++bit) {
                c = _tokenCfg(i, uint256(1) << bit, false);
                _negData(
                    a1,
                    address(fw),
                    abi.encodeCall(
                        OpenFactory.createToken,
                        (
                            IOpenFactory.TokenKind(_kind(i)),
                            1,
                            abi.encode(c),
                            _salt(string.concat("pure", vm.toString(bit)))
                        )
                    ),
                    abi.encodeWithSelector(IWrappedToken.WrapControlNeedsHybrid.selector, bit),
                    string.concat(
                        "wraplimits p1 kind ",
                        vm.toString(_kind(i)),
                        ": a pure-wrap token with bit ",
                        vm.toString(bit),
                        ": WrapControlNeedsHybrid"
                    )
                );
            }
        }
        _tx(k1, a4, 1 ether, "", false, "fund | 1 ether to the fourth key");
        uint256[4] memory pks = [k1, k2, k3, k4];
        for (uint256 p; p < 4; ++p) {
            _tx(
                k1,
                address(usd),
                0,
                abi.encodeCall(MockERC20.mint, (vm.addr(pks[p]), 1e12)),
                false,
                "fund | the leg minted"
            );
            for (uint256 i; i < 3; ++i) {
                _tx(
                    pks[p],
                    address(usd),
                    0,
                    abi.encodeWithSelector(APPROVE, tk[i], type(uint256).max),
                    false,
                    _row("fund approve", i, vm.toString(vm.addr(pks[p])))
                );
            }
        }
        for (uint256 i; i < 3; ++i) {
            _p1(i);
        }
        for (uint256 i; i < 3; ++i) {
            _propose1(i);
        }
        // the router's negatives last: each signs the router's next nonce of key 1 at this run's end
        for (uint256 i; i < 3; ++i) {
            _ready(i, "the unwrap tightening confirmed before the notice: GrantNotReady");
        }
        _save(_afterNotice());
    }

    function _p1(uint256 i) internal {
        address t = tk[i];
        (IWrappedToken.WrapLegLimits[] memory legs, bool n_, bool wl_, bool ul_) = _cfg(0);
        _tx(
            k1,
            t,
            0,
            abi.encodeCall(IWrappedToken.setWrapLimits, (legs, n_, wl_, ul_, IMetaTx(t).chainUid())),
            false,
            _row("setWrapLimits direct (first, at once)", i, "configuration 0")
        );
        _wrap(k2, i, 100, "wrap (tracked, first use)");
        // relayed: key 1 signs, key 2 (at its own cap) submits; the signer's quota counts
        MetaTxLib.Envelope memory e = _aenv(a1, 11, IUALedgerViews(t).mtxNonce(_pad(a1), 11));
        bytes memory sg = _ecdsa(k1, _namedA(t, WRAP_LEG, abi.encode(address(usd), 100 * Q), e));
        _tx(
            k2,
            t,
            0,
            abi.encodeCall(IWrappedToken.mtxWrapLeg, (e, address(usd), 100 * Q, sg)),
            false,
            _row("mtxWrapLeg relayed (tracked, first use)", i, string.concat("signed by ", vm.toString(a1), ", 100 Q"))
        );
        require(_qt(i, a1).netWrapped == 100 * Q && _qt(i, a2).wrapShort.left == 0, "p1: the signer counted");
        _tx(k2, t, 0, abi.encodeWithSelector(TRANSFER, a3, 40 * Q), false, _row("transfer", i, "40 Q to the merchant"));
        _tx(k2, t, 0, abi.encodeWithSelector(TRANSFER, A5, 10 * Q), false, _row("transfer", i, "10 Q to A5"));
        _unwrap(k2, i, 10, "unwrap (tracked, no rule)");
        _redeemer(i, a3, 18);
        require(
            _qt(i, a2).netWrapped == 90 * Q && _qt(i, a3).redeemer && _qt(i, a3).netWrapped == 0, "p1: net and role"
        );
        _nx(a2, i, _wrapData(1), _over(0, a2, 1, 0), "a wrap over the short per-user cap: WrapLimitExceeded");
        _nx(a3, i, _wrapData(1), _capOver(0, 1, 0), "a wrap over the short token-wide cap: WrapCapExceeded");
    }

    function _propose1(uint256 i) internal {
        _setLimits(i, 1, "router mtxSetWrapLimits (unwrap tighter: proposed)");
        (, bool net_,,,, uint64 eta, bool live, uint64 delay) = IWrappedToken(tk[i]).wrapLimits();
        require(!net_ && live && delay == NOTICE && eta >= block.timestamp + NOTICE, "p1: proposed, nothing applied");
        _log(i, string.concat("proposed, eta ", vm.toString(eta)));
    }

    /// p2 (after the notice; the short windows ended): the tightening confirmed, the long window, the unwrap windows per
    /// user and token-wide, the net rule, the redeemer within and over its budget, the decay row's wrap, the lister. The
    /// three confirmations first (each in `[eta, eta + notice]`). Next: the short windows ended; the short profile also
    /// waits for a2's long window of p1 to end (15 min: p3 reads it ended; the full profile's 1 day is still open there).
    function p2() external {
        _start("p2", true);
        for (uint256 i; i < 3; ++i) {
            _confirm1(i);
        }
        for (uint256 i; i < 3; ++i) {
            _p2(i);
        }
        uint256 next = block.timestamp + SHORT + MARGIN;
        for (uint256 i; short_ && i < 3; ++i) {
            uint256 r = _qt(i, a2).wrapLong.resetAt;
            if (r + MARGIN > next) next = r + MARGIN;
        }
        _save(next);
    }

    function _confirm1(uint256 i) internal {
        address t = tk[i];
        (, bool net_,,,,, bool live,) = IWrappedToken(t).wrapLimits();
        require(!net_ && live, "p2: still pending");
        require(
            _qt(i, a2).netWrapped == 90 * Q && _qt(i, a1).netWrapped == 100 * Q && _qt(i, A5).netWrapped == 0
                && _qt(i, a2).wrapLong.left == 50 * Q
                && IWrappedToken(t).wrapQuotaTotal(address(usd)).wrapShort.left == 200 * Q,
            "p2: p1's state read back"
        );
        _log(
            i,
            "read back: b(a2) 90 Q, b(a1) 100 Q, b(A5) 0, a2's long window 50 Q left, the token-wide short window over, pending live"
        );
        _setLimits(i, 1, "router mtxSetWrapLimits (unwrap tighter: confirmed)");
        (IWrappedToken.WrapLegLimits[] memory legs, bool n2,,,,, bool live2,) = IWrappedToken(t).wrapLimits();
        require(n2 && !live2 && legs[0].decayDays == DECAY && legs[0].unwrapShort.perUser == 30, "p2: applied");
    }

    function _p2(uint256 i) internal {
        address t = tk[i];
        _wrap(k2, i, 50, "wrap (tracked)");
        _unwrap(k2, i, 30, "unwrap (tracked, net rule and decay)");
        _unwrap(k3, i, 15, "unwrap by the redeemer (past E, its budget)");
        _wrap(k4, i, 100, "wrap (tracked, first use)");
        IWrappedToken.WrapQuota memory q = _qt(i, a4);
        require(q.netWrapped == 100 * Q && q.entitlement == 100 * Q && q.entitlementZeroAt != 0, "p2: the decay row");
        _log(i, string.concat("a4 E ", vm.toString(q.entitlement), " zero at ", vm.toString(q.entitlementZeroAt)));
        _role(i, WLIST, a1, true);
        _nx(
            a2,
            i,
            _wrapData(1),
            _over(1, a2, 1, 0),
            "a wrap over the long per-user cap (the short has room): WrapLimitExceeded"
        );
        _nx(a2, i, _unwrapData(a2, 1), _over(2, a2, 1, 0), "an unwrap over the short per-user cap: WrapLimitExceeded");
        _nx(a1, i, _unwrapData(a1, 10), _capOver(2, 10, 5), "an unwrap over the short token-wide cap: WrapCapExceeded");
        _nx(
            A5,
            i,
            _unwrapData(A5, 5),
            _aboveNet(A5, 5),
            "an unwrap of units received by transfer (the net rule): UnwrapAboveNetWrapped"
        );
        _nx(
            a3,
            i,
            _unwrapData(a3, 4),
            abi.encodeWithSelector(IGovernance.GrantExhausted.selector, uint8(2)),
            "the redeemer past its budget (15 of 18 Q spent): GrantExhausted"
        );
        _nx(
            a1,
            i,
            abi.encodeCall(IGovernance.disableFeature, (WL, IMetaTx(tk[i]).chainUid())),
            abi.encodeWithSelector(IWrappedToken.WrapControlActive.selector, WL),
            "disableFeature(25) with the limits on: WrapControlActive"
        );
        _nx(
            a1,
            i,
            abi.encodeCall(IGovernance.disableFeature, (RED, IMetaTx(tk[i]).chainUid())),
            abi.encodeWithSelector(IWrappedToken.WrapControlActive.selector, RED),
            "disableFeature(27) with a holder: WrapControlActive"
        );
    }

    /// p3 (the windows ended): the wrapper list at once, members direct and by the router, a listed wrap, the unwrap side
    /// relaxed at once, a relayed unwrap counted on its signer, the wrap side relaxed with the unwrapper list proposed (the
    /// three proposals last and together, as in p1).
    function p3() external {
        _start("p3", true);
        for (uint256 i; i < 3; ++i) {
            _p3(i);
        }
        for (uint256 i; i < 3; ++i) {
            _setLimits(i, 4, "router mtxSetWrapLimits (wrap looser + unwrapper list: proposed)");
        }
        for (uint256 i; i < 3; ++i) {
            _ready(i, "the wrap relaxation confirmed before the notice: GrantNotReady");
        }
        _save(_afterNotice());
    }

    function _p3(uint256 i) internal {
        address t = tk[i];
        IWrappedToken.WrapQuota memory q = _qt(i, a4);
        // E < b one minute after the wrap; >= 95 Q while the age is <= 5 % of H (72 min short, 144 min full): p3 runs
        // ~1 h (full) or ~10 min (short) after a4's wrap in p2
        require(q.netWrapped == 100 * Q && q.entitlement < 100 * Q && q.entitlement >= 95 * Q, "p3: a4's line decays");
        // a2's long window of p1 (150 Q, filled in p2): full (1 day) still open and full; short (15 min) ended, all left
        IWrappedToken.WindowView memory lw = _qt(i, a2).wrapLong;
        require(
            (short_ ? lw.left == 150 * Q && lw.resetAt == 0 : lw.left == 0) && _qt(i, a3).redeemer,
            "p3: p2's state read back"
        );
        _log(
            i,
            string.concat(
                "read back: b(a4) 100 Q, a2's long window ",
                short_ ? "ended (150 Q left)" : "full",
                ", the merchant a redeemer"
            )
        );
        _log(i, string.concat("a4 E at p3 ", vm.toString(q.entitlement)));
        _setLimits(i, 2, "router mtxSetWrapLimits (wrap tighter: at once)");
        (,, bool wl2,,,,,) = IWrappedToken(t).wrapLimits();
        require(wl2, "p3: the wrapper list on");
        _member(i, a2, true, true);
        _tx(
            k1,
            t,
            0,
            abi.encodeCall(IWrappedToken.setWrapMember, (_pad(a1), true, true, IMetaTx(t).chainUid())),
            false,
            _row("setWrapMember direct", i, vm.toString(a1))
        );
        _tx(
            k1,
            t,
            0,
            abi.encodeCall(IWrappedToken.setWrapMember, (_pad(a4), false, true, IMetaTx(t).chainUid())),
            false,
            _row("setWrapMember direct", i, vm.toString(a4))
        );
        _tx(
            k1,
            t,
            0,
            abi.encodeCall(IWrappedToken.setWrapMember, (_pad(a3), false, true, IMetaTx(t).chainUid())),
            false,
            _row("setWrapMember direct", i, vm.toString(a3))
        );
        _wrap(k1, i, 10, "wrap (tracked, listed)");
        _setLimits(i, 3, "router mtxSetWrapLimits (unwrap looser: at once)");
        (IWrappedToken.WrapLegLimits[] memory legs,,,,,,,) = IWrappedToken(t).wrapLimits();
        require(legs[0].unwrapShort.perUser == 100, "p3: the unwrap side relaxed");
        _unwrap(k2, i, 50, "unwrap (tracked, net rule and decay)");
        MetaTxLib.UAEnvelope memory e = _env(a1, 12, IUALedgerViews(t).mtxNonce(_pad(a1), 12));
        IUARegistry.UASig memory s =
            _sig(k1, _named(t, UA_UNWRAP_LEG, abi.encode(address(usd), 10 * Q, a1, uint256(0)), e));
        _tx(
            k2,
            t,
            0,
            abi.encodeCall(IWrappedToken.mtxUnwrapLeg, (e, address(usd), 10 * Q, a1, 0, s)),
            false,
            _row("mtxUnwrapLeg relayed (tracked)", i, string.concat("signed by ", vm.toString(a1), ", 10 Q"))
        );
        require(_qt(i, a1).unwrapShort.left == 90 * Q, "p3: the signer counted");
        _nx(
            a3,
            i,
            _wrapData(1),
            abi.encodeWithSelector(IWrappedToken.WrapperNotListed.selector, _pad(a3)),
            "a wrap by an id not on the wrapper list: WrapperNotListed"
        );
        _nx(
            a1,
            i,
            abi.encodeCall(IGovernance.disableFeature, (WLIST, IMetaTx(tk[i]).chainUid())),
            abi.encodeWithSelector(IWrappedToken.WrapControlActive.selector, WLIST),
            "disableFeature(26) with a list on: WrapControlActive"
        );
    }

    /// p4 (after the notice): the wrap relaxation and the unwrapper list confirmed; a wrap over the old caps; a listed
    /// unwrap. Next: the decay row's half horizon.
    function p4() external {
        _start("p4", true);
        uint256 zero;
        for (uint256 i; i < 3; ++i) {
            _p4(i);
            uint256 z = _qt(i, a4).entitlementZeroAt;
            if (z > zero) zero = z;
        }
        _save(zero - uint256(DECAY) * 1 days / 2 + 30); // H = DECAY days: E at H/2
    }

    function _p4(uint256 i) internal {
        address t = tk[i];
        (,, bool wl1,,,, bool live,) = IWrappedToken(t).wrapLimits();
        require(wl1 && live && !_qt(i, a3).canWrap && _qt(i, a2).canWrap, "p4: p3's state read back");
        _log(i, "read back: the wrapper list on, the merchant not a wrapper, a2 a wrapper, pending live");
        _setLimits(i, 4, "router mtxSetWrapLimits (wrap looser + unwrapper list: confirmed)");
        (IWrappedToken.WrapLegLimits[] memory legs,,, bool ul,,, bool live2,) = IWrappedToken(t).wrapLimits();
        require(ul && !live2 && legs[0].wrapShort.perUser == 200, "p4: applied");
        _wrap(k2, i, 120, "wrap (tracked, listed)");
        _unwrap(k2, i, 10, "unwrap (tracked, listed)");
        _nx(
            A5,
            i,
            _unwrapData(A5, 1),
            abi.encodeWithSelector(IWrappedToken.UnwrapperNotListed.selector, _pad(A5)),
            "an unwrap by an id not on the unwrapper list: UnwrapperNotListed"
        );
    }

    /// p5 (the decay row's H/2): E is half of what it wrapped; an unwrap within it, one above it refused.
    function p5() external {
        _start("p5", true);
        uint256 zero;
        for (uint256 i; i < 3; ++i) {
            IWrappedToken.WrapQuota memory q = _qt(i, a4);
            require(q.netWrapped == 100 * Q && q.entitlement >= 49 * Q && q.entitlement <= 50 * Q, "p5: E at H/2");
            _log(i, string.concat("a4 E at H/2 ", vm.toString(q.entitlement)));
            _unwrap(k4, i, 10, "unwrap (tracked, decay at H/2)");
            _nxSel(
                a4,
                i,
                _unwrapData(a4, 45),
                IWrappedToken.UnwrapAboveNetWrapped.selector,
                "an unwrap above E at H/2: UnwrapAboveNetWrapped"
            );
            if (q.entitlementZeroAt > zero) zero = q.entitlementZeroAt;
        }
        _save(zero + 30);
    }

    /// p6 (the decay row's H): E is 0; the redeemer revoked through the router, at once. Round 3zc (CTR-GOV-0030) on two more
    /// tokens per kind (`_caps`): the counter and the wrap cap on a pure wrap, the hybrid's cap set direct.
    function p6() external {
        _start("p6", true);
        for (uint256 i; i < 3; ++i) {
            _caps(i);
        }
        for (uint256 i; i < 3; ++i) {
            IWrappedToken.WrapQuota memory q = _qt(i, a4);
            // b after the H/2 unwrap: 80 Q at E = 50 Q, 79 Q at E = 49 Q (a minute later on that token)
            require(q.entitlement == 0 && q.netWrapped >= 79 * Q && q.netWrapped <= 80 * Q, "p6: E at H");
            _log(i, string.concat("a4 E at H ", vm.toString(q.entitlement), ", b ", vm.toString(q.netWrapped)));
            _role(i, RED, a3, false);
            require(!_qt(i, a3).redeemer, "p6: revoked");
            _nx(a4, i, _unwrapData(a4, 1), _aboveNet(a4, 1), "an unwrap at H (E = 0): UnwrapAboveNetWrapped");
            _nx(a3, i, _unwrapData(a3, 1), _aboveNet(a3, 1), "the revoked redeemer: UnwrapAboveNetWrapped");
        }
        _save(0);
    }

    function _wrapped(address t) internal view returns (uint256) {
        return IWrappedToken(t).totalWrapped();
    }

    /// @dev A pure wrap P with bit 31 (grantDelay 0): `setMaxWrapSupply(200 Q)` direct, at once; `totalWrapped()` after a
    ///      wrap (100 Q), an unwrap (30 Q), a signature wrap (`mtxWrapLeg` signed by key 1, sent by key 2, 50 Q) and a wrap to
    ///      the cap (80 Q), each equal to `totalSupply()`; one unit more refused (`MaxWrapSupplyExceeded`, its arguments
    ///      fixed). A hybrid H with bit 31: `setMaxSupply` direct, at once.
    function _caps(uint256 i) internal {
        uint8 sc = GovernanceBits.SUPPLY_CAP_ADJUSTABLE;
        IFactoryToken.TokenConfig memory c = _tokenCfg(i, uint256(1) << sc, false);
        c.symbol = string.concat("oWC", _h(i));
        address t = abi.decode(
            _tx(
                k1,
                address(fw),
                0,
                abi.encodeCall(
                    OpenFactory.createToken,
                    (IOpenFactory.TokenKind(_kind(i)), 1, abi.encode(c), _salt(string.concat("caps", _h(i))))
                ),
                false,
                _row("factory createToken", i, "pure wrap, bit 31")
            ),
            (address)
        );
        _book(t, _label(i));
        _tx(
            k1,
            t,
            0,
            abi.encodeCall(IWrappedToken.setMaxWrapSupply, (200 * Q, IMetaTx(t).chainUid())),
            false,
            _row("setMaxWrapSupply direct (at once)", i, "pure wrap, 200 Q")
        );
        require(IWrappedToken(t).maxWrapSupply() == 200 * Q, "caps: the wrap cap set");
        _tx(
            k1,
            address(usd),
            0,
            abi.encodeWithSelector(APPROVE, t, type(uint256).max),
            false,
            _row("fund approve", i, vm.toString(a1))
        );
        _tx(
            k2,
            address(usd),
            0,
            abi.encodeWithSelector(APPROVE, t, type(uint256).max),
            false,
            _row("fund approve", i, vm.toString(a2))
        );
        _call(
            k2, t, _wrapData(100), _row("wrap (counted)", i, string.concat(vm.toString(a2), " wraps 100 Q, pure wrap"))
        );
        require(_wrapped(t) == 100 * Q && IERC20(t).totalSupply() == 100 * Q, "caps: after a wrap");
        _call(
            k2,
            t,
            _unwrapData(a2, 30),
            _row("unwrap (counted)", i, string.concat(vm.toString(a2), " unwraps 30 Q, pure wrap"))
        );
        require(_wrapped(t) == 70 * Q && IERC20(t).totalSupply() == 70 * Q, "caps: after an unwrap");
        MetaTxLib.Envelope memory e = _aenv(a1, 13, IUALedgerViews(t).mtxNonce(_pad(a1), 13));
        bytes memory sg = _ecdsa(k1, _namedA(t, WRAP_LEG, abi.encode(address(usd), 50 * Q), e));
        _tx(
            k2,
            t,
            0,
            abi.encodeCall(IWrappedToken.mtxWrapLeg, (e, address(usd), 50 * Q, sg)),
            false,
            _row("mtxWrapLeg relayed (counted)", i, string.concat("signed by ", vm.toString(a1), ", 50 Q, pure wrap"))
        );
        require(_wrapped(t) == 120 * Q && IERC20(t).totalSupply() == 120 * Q, "caps: after a signature wrap");
        _call(
            k2,
            t,
            _wrapData(80),
            _row("wrap (counted, to the cap)", i, string.concat(vm.toString(a2), " wraps 80 Q, pure wrap"))
        );
        require(
            _wrapped(t) == 200 * Q && IERC20(t).totalSupply() == _wrapped(t),
            "caps: at the cap, totalWrapped == totalSupply"
        );
        _log(
            i,
            string.concat(
                "caps P ", vm.toString(t), " totalWrapped ", vm.toString(_wrapped(t)), " = totalSupply, cap 200 Q"
            )
        );
        _negData(
            a2,
            t,
            _wrapData(1),
            abi.encodeWithSelector(IWrappedToken.MaxWrapSupplyExceeded.selector, 201 * Q, 200 * Q),
            string.concat("wraplimits p6 ", _h(i), ": a wrap one quantum over maxWrapSupply: MaxWrapSupplyExceeded")
        );
        c = _tokenCfg(i, uint256(1) << sc, true);
        c.symbol = string.concat("oWCH", _h(i));
        t = abi.decode(
            _tx(
                k1,
                address(fw),
                0,
                abi.encodeCall(
                    OpenFactory.createToken,
                    (IOpenFactory.TokenKind(_kind(i)), 1, abi.encode(c), _salt(string.concat("capsH", _h(i))))
                ),
                false,
                _row("factory createToken", i, "hybrid, bit 31")
            ),
            (address)
        );
        _book(t, _label(i));
        _tx(
            k1,
            t,
            0,
            abi.encodeCall(IWrappedToken.setMaxSupply, (2e30, IMetaTx(t).chainUid())),
            false,
            _row("setMaxSupply direct (at once)", i, "hybrid, 1e30 -> 2e30")
        );
        require(IWrappedToken(t).maxSupply() == 2e30, "caps: the hybrid's cap set");
    }
}
