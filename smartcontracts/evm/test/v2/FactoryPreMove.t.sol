// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, Vm} from "forge-std/Test.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {OpenFactory} from "../../src/factory/OpenFactory.sol";
import {OpenFactoryLib} from "../../src/factory/OpenFactoryLib.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {NormalToken} from "../../src/metatx/NormalToken.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {SCaaSDex} from "../../src/dex/SCaaSDex.sol";
import {ISCaaSDex} from "../../src/dex/ISCaaSDex.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {Catalogue, plainEnv} from "../helpers/Catalogue.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {nid} from "../helpers/Ids.sol";
import {UID_, normalInit, wrappedInit, Rate} from "./helpers/V2Fixture.sol";
import {NoteKind, RosterKind, INoteKind} from "./mocks/GenericKinds.sol";

/// PWR-0018 obligations 1 and 3 (public wraps plan, Task A1, controller call 7): the factory after the move of its creation
/// engine and release checks into `OpenFactoryLib` behaves as the factory before it. The pre-move factory is built from
/// git by `script/factory/premove-build.sh` (three sources at the commit it names; every other source this tree's) into
/// the git-ignored `cache/test-fixtures/premove/`; a set lane of `script/pqz/lanes.sh` builds it itself. Both factories
/// run the same entries at the same address on the same inputs; the return and revert data of every call, the logs, every
/// slot written and every contract created must be equal. Scope: the pre-move entries (`createToken`,
/// `createTokenUnregistered`, `createDex`, `createInstance`, the publish, approval and deploy calls); a later entry of
/// this factory is outside it. **UNAUDITED.**
contract FactoryPreMoveTest is Test {
    using stdJson for string;

    /// The commit `premove-build.sh` names (its `PRE`): a fixture of another commit fails the test by name.
    string internal constant PRE = "de29418f10ae2a47d35cbbd2c48d8ca28dda7dd9";
    string internal constant FIXTURE = "cache/test-fixtures/premove/premove.json";
    /// @dev The one named difference since Task A2 (PWR-0017): `_firstVersion` (slot 26, test/v2/layout/OpenFactory.json),
    ///      written by a kind's first `deployTokenImplementation` on today's factory and absent from the pre-move one.
    uint256 internal constant FIRST_VERSION_SLOT = 26;

    address internal registrar = address(0xF00D);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);
    IOpenFactory.TokenKind internal constant NORMAL = IOpenFactory.TokenKind.NORMAL;
    IOpenFactory.TokenKind internal constant WRAPPED = IOpenFactory.TokenKind.WRAPPED;

    /// What one run leaves: each call's `(ok, return or revert data)`, each log, each slot written, each contract created.
    struct Run {
        bytes32[] calls;
        bytes32[] logs;
        bytes32[] writes;
        bytes32[] created;
        uint256 firstVersionWrites; // set aside from `writes`: the named difference above
    }

    /// A growable list in memory (`n` used of `x`).
    struct Buf {
        bytes32[] x;
        uint256 n;
    }

    function _fixture() internal view returns (string memory j) {
        assertTrue(
            vm.exists(FIXTURE),
            "FactoryPreMove: no pre-move factory (run script/factory/premove-build.sh; a lane builds it itself)"
        );
        j = vm.readFile(FIXTURE);
        assertEq(j.readString(".commit"), PRE, "FactoryPreMove: the pre-move factory was built from another commit");
    }

    /// The same entries on both factories at one address: every result, log, slot written and contract created equal.
    function test_preMove_sameBehaviour() public {
        string memory j = _fixture();
        uint256 snap = vm.snapshotState();
        Run memory a = _run(j, false);
        vm.revertToState(snap);
        Run memory b = _run(j, true);
        assertGt(a.calls.length, 20, "the scenario ran");
        assertEq(a.calls, b.calls, "return and revert data");
        assertEq(a.logs, b.logs, "logs");
        assertEq(a.writes, b.writes, "slots written");
        assertEq(a.created, b.created, "contracts created");
        // NORMAL and WRAPPED each get their first release in the scenario; the refused deploys write nothing
        assertEq(a.firstVersionWrites, 2, "today's factory: _firstVersion, once per kind");
        assertEq(b.firstVersionWrites, 0, "the pre-move factory has no _firstVersion");
    }

    /// A state-changing library function refuses a call that is not a DELEGATECALL (solc's call guard); a view one
    /// answers (the positive control: the selector reaches the library).
    function test_libraryDirectCallRefused() public {
        OpenFactoryLib.Spec memory s;
        (bool ok,) = address(OpenFactoryLib).call(abi.encodeWithSelector(OpenFactoryLib.instance.selector, 8, 0, s));
        assertFalse(ok, "instance by CALL");
        (ok,) = address(OpenFactoryLib)
            .call(abi.encodeWithSelector(OpenFactoryLib.createToken.selector, 8, 0, s, bytes("")));
        assertFalse(ok, "createToken by CALL");
        EnvKit.genesis(UID_); // no genesis to compare: `checkChain(UID_, 0, 0)` passes
        (ok,) = address(OpenFactoryLib)
            .call(abi.encodeWithSelector(OpenFactoryLib.checkChain.selector, UID_, uint256(0), bytes32(0)));
        assertTrue(ok, "a view function answers a CALL");
    }

    // ------------------------------------------------------------------ the run

    function _run(string memory j, bool pre) internal returns (Run memory r) {
        OpenFactory f = pre ? _preMove(j) : new OpenFactory(nid(registrar));
        vm.recordLogs();
        vm.startStateDiffRecording();
        r.calls = _scenario(f);
        VmSafe.AccountAccess[] memory acc = vm.stopAndReturnStateDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        Buf memory w = _buf(4096);
        Buf memory c = _buf(256);
        for (uint256 i; i < acc.length; ++i) {
            if (acc[i].reverted) continue;
            // the factory's creations (releases, CREATE3 proxies and their clones); not the test's own helpers, nor the
            // libraries forge places through the deterministic deployer on the first run
            address by = acc[i].accessor;
            if (acc[i].kind == VmSafe.AccountAccessKind.Create && by != address(this) && by != CREATE2_FACTORY) {
                _push(c, keccak256(abi.encode(acc[i].account, keccak256(acc[i].deployedCode))));
            }
            VmSafe.StorageAccess[] memory s = acc[i].storageAccesses;
            for (uint256 k; k < s.length; ++k) {
                if (!s[k].isWrite || s[k].reverted || s[k].account == address(this)) continue;
                if (s[k].account == address(f) && _isFirstVersionSlot(s[k].slot)) {
                    r.firstVersionWrites++;
                    continue;
                }
                _push(w, keccak256(abi.encode(s[k].account, s[k].slot, s[k].newValue)));
            }
        }
        r.writes = _done(w);
        r.created = _done(c);
        Buf memory l = _buf(logs.length);
        for (uint256 i; i < logs.length; ++i) {
            _push(l, keccak256(abi.encode(logs[i].emitter, logs[i].topics, logs[i].data)));
        }
        r.logs = _done(l);
    }

    /// `_firstVersion[kind]`'s slot for some token kind.
    function _isFirstVersionSlot(bytes32 slot) internal pure returns (bool) {
        for (uint256 k; k < 16; ++k) {
            if (slot == keccak256(abi.encode(k, FIRST_VERSION_SLOT))) return true;
        }
        return false;
    }

    /// The pre-move factory where `new OpenFactory` would put it: its library etched at the address it was linked to,
    /// its init code run there (`deployCodeTo`'s way), the test's nonce set as the CREATE leaves it (under `isolate` each
    /// of the two constructor calls is a transaction of the test contract and moves its nonce too).
    function _preMove(string memory j) internal returns (OpenFactory) {
        uint64 n = vm.getNonce(address(this));
        address at = vm.computeCreateAddress(address(this), n);
        _deployAt(j.readAddress(".lib"), j.readBytes(".libInit"));
        _deployAt(at, bytes.concat(j.readBytes(".factoryInit"), abi.encode(nid(registrar))));
        vm.setNonceUnsafe(address(this), n + 1);
        vm.setNonce(at, 1);
        return OpenFactory(at);
    }

    function _deployAt(address at, bytes memory init) internal {
        vm.etch(at, init);
        (bool ok, bytes memory runtime) = at.call("");
        assertTrue(ok, "pre-move constructor");
        vm.etch(at, runtime);
    }

    /// Releases of every class, by the admin's own deploy and by an approval a stranger uses, refused deploys, and every
    /// creation entry with its refusals, then the index views.
    function _scenario(OpenFactory f) internal returns (bytes32[] memory) {
        Buf memory c = _buf(64);
        _target = address(f);
        EnvKit.configure(f, UID_, 0, address(0));
        address nImpl = _releases(c, f);
        _refusedDeploys(c, f);
        _approved(c, f);
        _creations(c, f, nImpl);
        return _done(c);
    }

    function _releases(Buf memory c, OpenFactory f) internal returns (address nImpl) {
        nImpl = Catalogue.plain(f, NORMAL, 1, type(NormalToken).creationCode, address(0), address(0), false);
        Catalogue.plain(f, WRAPPED, 1, type(WrappedToken).creationCode, address(0), address(0), false);
        Catalogue.dex(f, 1, type(SCaaSDex).creationCode, address(0));
        _call(c, registrar, abi.encodeCall(f.publishClassEnv, (4, 0, 1, UID_, _classEnv(f))));
        bytes memory d = abi.encodeCall(
            f.deployImplementation,
            (
                _id(4, 0, 1),
                1,
                INoteKind.initialize.selector,
                type(INoteKind).interfaceId,
                type(NoteKind).creationCode,
                "",
                UID_
            )
        );
        _call(c, registrar, d);
        _call(c, registrar, abi.encodeCall(f.setClassKindEnabled, (4, 0, true, UID_)));
    }

    /// A release of another kind (`checkToken`), a generic release without its interface (`checkRelease`), a token
    /// release as a DEX (`checkDex`).
    function _refusedDeploys(Buf memory c, OpenFactory f) internal {
        uint16 vw = f.latestTokenEnvVersion(WRAPPED);
        bytes memory wArgs = Catalogue.argsOn(f, WRAPPED, vw, "");
        bytes memory code = type(NormalToken).creationCode;
        _call(c, registrar, abi.encodeCall(f.deployTokenImplementation, (WRAPPED, 2, vw, code, wArgs, UID_)));
        bytes memory d = abi.encodeCall(
            f.deployImplementation,
            (
                _id(4, 0, 2),
                1,
                INoteKind.initialize.selector,
                type(INoteKind).interfaceId,
                type(RosterKind).creationCode,
                "",
                UID_
            )
        );
        _call(c, registrar, d);
        uint16 vd = f.latestDexEnvVersion();
        _call(c, registrar, abi.encodeCall(f.deployDexImplementation, (2, vd, code, wArgs, UID_)));
    }

    /// A release by approval, deployed by a stranger.
    function _approved(Buf memory c, OpenFactory f) internal {
        uint16 vn = f.latestTokenEnvVersion(NORMAL);
        bytes memory nArgs = Catalogue.argsOn(f, NORMAL, vn, "");
        bytes memory code = type(NormalToken).creationCode;
        bytes memory a = abi.encodeCall(
            f.approveTokenRelease,
            (
                NORMAL,
                2,
                vn,
                keccak256(code),
                keccak256(nArgs),
                UID_,
                address(f),
                f.adminGeneration(),
                uint64(block.timestamp + 1 days)
            )
        );
        _call(c, registrar, a);
        _call(c, bob, abi.encodeCall(f.deployTokenImplementation, (NORMAL, 2, vn, code, nArgs, UID_)));
    }

    /// Every creation entry with its refusals, then the index as the views read it.
    function _creations(Buf memory c, OpenFactory f, address nImpl) internal {
        MockERC20 usd = new MockERC20("USD", "USD", 6);
        bytes memory n = abi.encode(normalInit("N", "N", 0, 1000, alice, address(0)));
        bytes memory w = _wrapped(address(usd));
        address t = abi.decode(_call(c, alice, abi.encodeCall(f.createToken, (NORMAL, 1, n, "a"))), (address));
        _call(c, bob, abi.encodeCall(f.createToken, (WRAPPED, 1, w, "w")));
        _call(c, alice, abi.encodeCall(f.createToken, (NORMAL, 1, n, "a"))); // SaltAlreadyUsed
        _call(c, alice, abi.encodeCall(f.createToken, (NORMAL, 7, n, "b"))); // VersionUnknown
        _call(c, alice, abi.encodeCall(f.createToken, (NORMAL, 2, n, "v2")));
        _call(c, alice, abi.encodeCall(f.createTokenUnregistered, (NORMAL, nImpl, n, "u")));
        _call(
            c, alice, abi.encodeCall(f.createTokenUnregistered, (IOpenFactory.TokenKind.NORMAL_ZETHER, nImpl, n, "z"))
        );
        _call(c, registrar, abi.encodeCall(f.setTokenKindEnabled, (WRAPPED, false, UID_)));
        _call(c, bob, abi.encodeCall(f.createToken, (WRAPPED, 1, w, "w2"))); // KindDisabled
        _call(c, registrar, abi.encodeCall(f.setTokenKindEnabled, (WRAPPED, true, UID_)));
        _call(c, bob, abi.encodeCall(f.createToken, (WRAPPED, 1, w, "w2")));
        _call(c, alice, abi.encodeCall(f.createDex, (1, _dexCfg(nid(alice)), "d")));
        _call(c, alice, abi.encodeCall(f.createDex, (1, _dexCfg(nid(alice)), "d"))); // SaltAlreadyUsed
        bytes memory note = abi.encodeCall(INoteKind.initialize, (nid(alice), "hi"));
        _call(c, alice, abi.encodeCall(f.createInstance, (_id(4, 0, 1), "i", note)));
        _call(c, bob, abi.encodeCall(f.createInstance, (_id(4, 0, 1), "i", note)));
        _call(c, alice, abi.encodeCall(f.infoOf, (t)));
        _call(c, alice, abi.encodeCall(f.contractsPage, (1, 0, 10)));
        _call(c, alice, abi.encodeCall(f.contractsPage, (2, 0, 10)));
        _call(c, alice, abi.encodeCall(f.contractsPage, (4, 0, 10)));
        _call(c, alice, abi.encodeCall(f.contractsOfCreator, (nid(alice), 1, 0, 10)));
        _call(c, alice, abi.encodeCall(f.getWrapperCount, (nid(bob), address(usd))));
        _call(c, alice, abi.encodeCall(f.deployCountFor, (address(usd))));
        _call(c, alice, abi.encodeCall(f.versionOf, (t)));
        _call(c, alice, abi.encodeCall(f.predictAddress, (nid(alice), 1, 0, "a")));
    }

    function _wrapped(address u) internal pure returns (bytes memory) {
        Rate memory rate;
        address[] memory us = new address[](1);
        us[0] = u;
        uint256[] memory one = new uint256[](1);
        one[0] = 1;
        return abi.encode(wrappedInit(us, one, one, 6, rate, address(0), address(0)));
    }

    /// One call, its outcome recorded; returns its data.
    function _call(Buf memory c, address from, bytes memory data) internal returns (bytes memory ret) {
        bool ok;
        vm.prank(from);
        (ok, ret) = address(_target).call(data);
        _push(c, keccak256(abi.encode(ok, ret)));
    }

    /// The factory of the current run (`_call`'s target).
    address internal _target;

    function _classEnv(OpenFactory f) internal view returns (IFactoryToken.Env memory e) {
        e = plainEnv(address(f), address(0), UID_, address(0), false);
    }

    function _id(uint16 cl, uint16 k, uint64 v) internal pure returns (IOpenFactory.ReleaseId memory) {
        return IOpenFactory.ReleaseId(cl, k, v);
    }

    function _dexCfg(bytes32 admin_) internal pure returns (bytes memory) {
        return abi.encode(ISCaaSDex.DexConfig(admin_, 0, address(0xD7), false, 0, address(0), 0, 0));
    }

    function _buf(uint256 cap) internal pure returns (Buf memory b) {
        b.x = new bytes32[](cap);
    }

    function _push(Buf memory b, bytes32 v) internal pure {
        b.x[b.n++] = v;
    }

    function _done(Buf memory b) internal pure returns (bytes32[] memory x) {
        x = b.x;
        uint256 n = b.n;
        assembly ("memory-safe") {
            mstore(x, n)
        }
    }
}
