// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {OpenFactory} from "../../../src/factory/OpenFactory.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {SSTORE2} from "../../../src/common/SSTORE2.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {IPqzPoolTax} from "../../../src/pqz/pool/IPqzPoolTax.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {PqzPoolStore} from "../../../src/pqz/pool/PqzPoolStore.sol";
import {PqzPoolTree} from "../../../src/pqz/pool/PqzPoolTree.sol";
import {PqzPoolDigest, POOL_SINK} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {PoolSinkKey} from "../../../script/pqz/PoolSinkKey.sol";
import {PqzRegFixture} from "../../as/confidential/PqzRegFixture.sol";
import {PQZ_UID} from "../helpers/PqzRegistryBase.sol";
import {Catalogue, pqzEnv} from "../../helpers/Catalogue.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {PqzPoolFixture} from "./PqzPoolFixture.sol";

Vm constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

// the pinned slots of `scaas.pqz.pool` (`test/v2/layout/namespaces.json`, row `pqzPool`): a tree's packed counters, its
// ring's first root
uint256 constant NOTES = 0;
uint256 constant NOTES_ROOT0 = 65;
uint256 constant ASSOC = 136;
uint256 constant ASSOC_ROOT0 = 201;

/// a tree's `rootCount` (byte 16 of its first slot) and the ring's first root
function ringOf(address t, uint256 base, uint256 root0) view returns (uint256 count, PqzPoolDigest memory r) {
    uint256 s = uint256(PqzPoolStore.SLOT);
    count = uint64(uint256(VM.load(t, bytes32(s + base))) >> 128);
    r.w0 = uint256(VM.load(t, bytes32(s + root0)));
    r.w1 = uint256(VM.load(t, bytes32(s + root0 + 1)));
}

// the `PRECOMPILE()` getter of CTR-UA-0023's verifiers
bytes constant PRECOMPILE_CALL = abi.encodeWithSignature("PRECOMPILE()");

/// PQP-0003, PQP-0005 on kinds 4 and 5 (pqz-pool L2 Task 7): what `initialize` fixes on a pool token (the sink key's
/// pointer checked against the expansion, `π`, `poolPsid`, the empty roots, the withdraw form) and the env's sink slot
/// (`deps[ENV_PQZ_POOL_SINK]`). The fixture's env names the sink key of `PQZ_UID` (`PoolSinkKey`); a test of another
/// pointer publishes a release of its own. A pool-on test is skipped at a set without a pool. **UNAUDITED.**
contract PqzPoolInitTest is PqzPoolFixture {
    uint256 internal fSalt;

    function setUp() public {
        _stack();
        _releaseWrapped();
    }

    /// a `NORMAL_PQZ` release on a factory of its own whose env's deps are `deps`
    function _factoryWith(address[] memory deps) internal returns (OpenFactory f) {
        f = EnvKit.factory(registrar, PQZ_UID, 0);
        IFactoryToken.Env memory e = pqzEnv(address(f), PQZ_UID, address(reg), address(pqv));
        e.deps = deps;
        Catalogue.release(f, IOpenFactory.TokenKind.NORMAL_PQZ, 1, e, type(NormalPqzToken).creationCode);
        vm.prank(registrar);
        f.setTokenKindEnabled(IOpenFactory.TokenKind.NORMAL_PQZ, true, EnvKit.uidOf(address(f)));
    }

    function _deps(address sink) internal view returns (address[] memory d) {
        d = new address[](2);
        (d[0], d[1]) = (address(pqv), sink);
    }

    function _newOn(OpenFactory f, IFactoryToken.PqzPoolConfig memory p) internal returns (IPqzPool) {
        return
            IPqzPool(
                f.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(_kindCfg(false, p)), bytes32(++fSalt))
            );
    }

    function _refusedOn(OpenFactory f, IFactoryToken.PqzPoolConfig memory p) internal {
        vm.expectRevert(IPqzPool.PoolSinkKeyMismatch.selector);
        f.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(_kindCfg(false, p)), bytes32(++fSalt));
    }

    /// `CUSTOM` with every field zero: a pool on with the default fields
    function _custom() internal pure returns (IFactoryToken.PqzPoolConfig memory p) {
        p = _poolCfg(1);
    }

    function _merged() internal pure returns (uint8) {
        return PqzSet.POOL_MERGED_WITHDRAW ? 1 : 2;
    }

    // ------------------------------------------------------------------ the sink key (PQP-0005)

    /// The seed from `chainUid` and `PqzSet.NAME`, the expansion's `keccak256` and its first and last four coefficients
    /// equal `derive.json`'s rows (clientkeys' `sinkSeed` / `sinkKey`), for both of its chains.
    function test_sinkSeedAndKey_rows() public {
        vm.skip(!PqzSet.HAS_POOL);
        string memory j =
            vm.readFile(string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", PqzSet.NAME, "/derive.json"));
        uint256 rows;
        for (uint256 i; vm.keyExistsJson(j, string.concat(".sink[", vm.toString(i), "]")); ++i) {
            string memory k = string.concat(".sink[", vm.toString(i), "]");
            assertEq(vm.parseJsonString(j, string.concat(k, ".setName")), PqzSet.NAME);
            bytes32 seed = PqzPoolStore.sinkSeed(vm.parseJsonBytes32(j, string.concat(k, ".chainUid")));
            assertEq(seed, vm.parseJsonBytes32(j, string.concat(k, ".seed")), "the seed");
            bytes memory key = PqzPoolStore.sinkKey(seed);
            assertEq(key.length, 8 * vm.parseJsonUint(j, string.concat(k, ".n")), "N coefficients, 8 bytes each");
            assertEq(keccak256(key), vm.parseJsonBytes32(j, string.concat(k, ".keyKeccak")), "the key");
            string[] memory f4 = vm.parseJsonStringArray(j, string.concat(k, ".first4"));
            string[] memory l4 = vm.parseJsonStringArray(j, string.concat(k, ".last4"));
            uint256 n = key.length / 8;
            for (uint256 c; c < 4; ++c) {
                assertEq(_coef(key, c), vm.parseUint(f4[c]), "first4");
                assertEq(_coef(key, n - 4 + c), vm.parseUint(l4[c]), "last4");
            }
            ++rows;
        }
        assertEq(rows, 2, "two chains");
    }

    function _coef(bytes memory key, uint256 i) internal pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := shr(192, mload(add(add(key, 32), mul(i, 8))))
        }
    }

    /// The fixture's env names the key of its chain: on, the views read the pointer, the seed and `π`.
    function test_init_acceptsMatchingPointer() public {
        vm.skip(!PqzSet.HAS_POOL);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        for (uint256 w; w < 2; ++w) {
            IPqzPool t = _create(w == 1, _kindCfg(w == 1, _poolCfg(w == 1 ? 1 : 0)));
            assertTrue(t.poolOn());
            (bytes32 sink, address ptr, bytes32 seed) = t.poolSink();
            assertEq(sink, POOL_SINK);
            assertEq(sink, keccak256("scaas.pqz.pool.sink.v1"));
            assertEq(ptr, poolSink, "the env's pointer");
            assertEq(seed, PqzPoolStore.sinkSeed(PQZ_UID));
            assertEq(abi.encode(t.poolConstant()), abi.encode(PqzPoolStore.poolDom(PQZ_UID, address(t))), "pi");
        }
    }

    function test_init_pointerNoCode_reverts() public {
        vm.skip(!PqzSet.HAS_POOL);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        _refusedOn(_factoryWith(_deps(address(0xD00D))), _custom());
        _refusedOn(_factoryWith(_deps(address(0))), _custom());
    }

    /// One coefficient's last byte changed; the key with a byte appended; the key cut by a byte.
    function test_init_pointerOtherBytes_reverts() public {
        vm.skip(!PqzSet.HAS_POOL);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        bytes memory key = PqzPoolStore.sinkKey(PqzPoolStore.sinkSeed(PQZ_UID));
        key[key.length - 1] ^= 0x01;
        _refusedOn(_factoryWith(_deps(SSTORE2.write(key))), _custom());
        key[key.length - 1] ^= 0x01;
        _refusedOn(_factoryWith(_deps(SSTORE2.write(bytes.concat(key, hex"00")))), _custom());
        assembly ("memory-safe") {
            mstore(key, sub(mload(key), 1))
        }
        _refusedOn(_factoryWith(_deps(SSTORE2.write(key))), _custom());
    }

    /// A key of the same length expanded for another chain's `chainUid`.
    function test_init_pointerOtherChainsKey_reverts() public {
        vm.skip(!PqzSet.HAS_POOL);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        _refusedOn(_factoryWith(_deps(PoolSinkKey.write(keccak256("another chain")))), _custom());
        assertTrue(_newOn(_factoryWith(_deps(poolSink)), _custom()).poolOn(), "the control");
    }

    /// `DEFAULT` builds its pool as `CUSTOM` does: a wrong pointer fails closed.
    function test_default_wrongPointer_reverts() public {
        vm.skip(!PqzSet.HAS_POOL);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        _refusedOn(_factoryWith(_deps(PoolSinkKey.write(keccak256("another chain")))), _poolCfg(0));
    }

    /// A pool-off token reads no pointer: a pointer with no code is accepted, and the view names none.
    function test_poolOff_readsNoPointer() public {
        OpenFactory f = _factoryWith(_deps(address(0xD00D)));
        IPqzPool t = _newOn(f, _poolCfg(2)); // OFF
        (, address ptr,) = t.poolSink();
        assertEq(ptr, address(0));
        t = _newOn(f, _poolCfg(0)); // DEFAULT, op 15 the zero word: off
        assertFalse(t.poolOn());
        (, ptr,) = t.poolSink();
        assertEq(ptr, address(0));
        assertEq(t.poolPsid(), bytes32(0));
        assertEq(t.poolWithdrawForm(), 0);
        assertEq(t.poolAssocStep(), 0);
        uint256[6] memory none;
        assertEq(abi.encode(t.poolConstant()), abi.encode(none));
        (uint256 count,) = ringOf(address(t), NOTES, NOTES_ROOT0);
        assertEq(count, 0, "no root pushed");
    }

    // ------------------------------------------------------------------ the env's sink slot

    /// Pool on with an env of one dependency: `PoolSinkKeyMismatch()`, never an index panic.
    function test_poolOn_oneDepEnv_reverts() public {
        vm.skip(!PqzSet.HAS_POOL);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        address[] memory one = new address[](1);
        one[0] = address(pqv);
        OpenFactory f = _factoryWith(one);
        _refusedOn(f, _custom());
        _refusedOn(f, _poolCfg(0));
    }

    function test_poolOff_oneDepEnv_and_twoDepEnv_accepted() public {
        address[] memory one = new address[](1);
        one[0] = address(pqv);
        assertFalse(_newOn(_factoryWith(one), _poolCfg(2)).poolOn());
        assertFalse(_newOn(_factoryWith(_deps(address(0xD00D))), _poolCfg(2)).poolOn());
        assertFalse(_newOn(_factoryWith(_deps(address(0))), _poolCfg(0)).poolOn());
    }

    /// The PQZ kinds' `validateEnv`: one dependency or two; zero and three refused `BadInit`.
    function test_validateEnv_oneOrTwoDeps() public {
        IFactoryToken.ChainEnv memory e = IFactoryToken.ChainEnv(
            PQZ_UID, address(reg), address(0), address(0), false, new address[](0), new bytes32[](0)
        );
        vm.expectRevert(abi.encodeWithSignature("BadInit()"));
        normalImpl.validateEnv(e);
        e.deps = new address[](3);
        e.deps[0] = address(pqv);
        vm.expectRevert(abi.encodeWithSignature("BadInit()"));
        normalImpl.validateEnv(e);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST); // PWR-0016: a verifier env is accepted under the complete schedule
        e.deps = _deps(address(0));
        normalImpl.validateEnv(e);
        e.deps = new address[](1);
        e.deps[0] = address(pqv);
        normalImpl.validateEnv(e);
    }

    // ------------------------------------------------------------------ poolPsid, the roots, the form (PQP-0003)

    function test_poolPsid_followsHashMatrix() public {
        vm.skip(!PqzSet.HAS_POOL);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        IFactoryToken.PqzPoolConfig memory p = _custom();
        assertEq(_create(false, _kindCfg(false, p)).poolPsid(), PqzSet.PQZH_POOL_ID_MDS);
        p.hashMatrix = 1;
        assertEq(_create(true, _kindCfg(true, p)).poolPsid(), PqzSet.PQZH_POOL_ID_P2);
        assertTrue(PqzSet.PQZH_POOL_ID_MDS != PqzSet.PQZH_POOL_ID_P2);
    }

    /// The note ring holds `z_32` of the token's matrix; no association root without `CHAIN_DERIVED`.
    function test_emptyRoots_pushed() public {
        vm.skip(!PqzSet.HAS_POOL);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        for (uint8 m; m < 2; ++m) {
            IFactoryToken.PqzPoolConfig memory p = _custom();
            p.hashMatrix = m;
            IPqzPool t = _create(m == 1, _kindCfg(m == 1, p));
            (uint256 count, PqzPoolDigest memory r) = ringOf(address(t), NOTES, NOTES_ROOT0);
            assertEq(count, 1, "one root");
            assertEq(abi.encode(r), abi.encode(PqzPoolTree.zero(m, 32)), "z_32");
            (count,) = ringOf(address(t), ASSOC, ASSOC_ROOT0);
            assertEq(count, 0, "no association ring");
        }
        assertTrue(PqzPoolTree.zero(0, 32).w0 != PqzPoolTree.zero(1, 32).w0, "the matrices differ");
    }

    /// Form 1 only for `ALL`, no link, Cauchy, `PRECOMPILE` and `POOL_MERGED_WITHDRAW` true; 2 for each single deviation
    /// (`NAMED_ASP`, the link, `hashMatrix = 1`, `OFFCHAIN`); `CHAIN_DERIVED` is the regulated cases'.
    function test_withdrawForm_table() public {
        vm.skip(!PqzSet.HAS_POOL);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        for (uint256 w; w < 2; ++w) {
            bool wr = w == 1;
            assertEq(_create(wr, _kindCfg(wr, _custom())).poolWithdrawForm(), _merged(), "CUSTOM, the defaults");
            assertEq(_create(wr, _kindCfg(wr, _poolCfg(0))).poolWithdrawForm(), _merged(), "DEFAULT");
            IFactoryToken.PqzPoolConfig memory p = _custom();
            (p.associationMode, p.aspUA) = (2, alice);
            assertEq(_create(wr, _kindCfg(wr, p)).poolWithdrawForm(), 2, "NAMED_ASP");
            p = _custom();
            p.auditorLink = true;
            assertEq(_create(wr, _kindCfg(wr, p)).poolWithdrawForm(), 2, "the link");
            p = _custom();
            p.hashMatrix = 1;
            assertEq(_create(wr, _kindCfg(wr, p)).poolWithdrawForm(), 2, "Poseidon2");
            assertEq(_create(wr, _offCfg(wr, _custom())).poolWithdrawForm(), 2, "OFFCHAIN");
        }
    }

    /// The form reads `POOL_MERGED_WITHDRAW`, never the set's name: every other condition met, the form is the flag's
    /// (the mutant `form-ignores-merged-flag` runs at a set whose flag is false).
    function test_withdrawForm_readsFlagNotName() public {
        vm.skip(!PqzSet.HAS_POOL);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        assertEq(_create(false, _kindCfg(false, _custom())).poolWithdrawForm(), PqzSet.POOL_MERGED_WITHDRAW ? 1 : 2);
    }

    /// Review F-2: the sink's whole code is checked, `0x00 ‖ key`: the key behind another first byte (a contract that runs) is
    /// `PoolSinkKeyMismatch()`, as a byte more; the stored form is accepted.
    function test_sinkCheck_firstByteAndLength() public {
        vm.skip(!PqzSet.HAS_POOL);
        SinkCheckProbe h = new SinkCheckProbe();
        bytes memory code = poolSink.code;
        assertEq(code[0], bytes1(0), "SSTORE2's STOP");
        address p = address(0x51A7);
        vm.etch(p, code);
        assertTrue(h.check(PQZ_UID, p), "the control");
        code[0] = 0x5b;
        vm.etch(p, code);
        assertFalse(h.check(PQZ_UID, p), "a JUMPDEST before the key");
        code[0] = 0;
        vm.etch(p, bytes.concat(code, hex"00"));
        assertFalse(h.check(PQZ_UID, p), "a byte more");
        assertFalse(h.check(PQZ_UID, address(0xDEAD51)), "no code");
    }

    /// The sink check's regular gas (PQP-0005: under 1 M) and a pool-on creation's whole gas, under 2^24 (EIP-7825).
    function test_gas_sinkCheckAndCreation() public {
        vm.skip(!PqzSet.HAS_POOL);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        SinkCheckProbe h = new SinkCheckProbe();
        uint256 g = gasleft();
        assertTrue(h.check(PQZ_UID, poolSink));
        g -= gasleft();
        emit log_named_uint("sink check gas (an external call to the probe)", g);
        assertLt(g, 1_000_000, "PQP-0005: under 1 M");
        IFactoryToken.TokenConfig memory c = _kindCfg(false, _custom());
        g = gasleft();
        factory.createToken(IOpenFactory.TokenKind.NORMAL_PQZ, 1, abi.encode(c), bytes32(++poolSalt));
        g -= gasleft();
        emit log_named_uint("pool-on NORMAL_PQZ creation gas", g);
        assertLt(g, 1 << 24, "under the transaction cap");
    }
}

/// the token's sink check, alone
contract SinkCheckProbe {
    function check(bytes32 chainUid, address ptr) external view returns (bool) {
        return PqzPoolStore.sinkMatches(chainUid, ptr);
    }
}

/// PQP-0003 on kinds 12 and 13: the form table and `poolAssocStep()`'s read (controller call 12) on `CHAIN_DERIVED`
/// tokens, the association ring, and the Cauchy matrix refused where the step is 2. **UNAUDITED.**
abstract contract PqzPoolInitRegCases is PqzRegFixture {
    uint256 internal regSalt;
    uint256 internal vers;

    function setUp() public override {
        poolSink = PoolSinkKey.write(PQZ_UID);
        super.setUp();
    }

    function _pc() internal pure returns (IFactoryToken.PqzPoolConfig memory p) {
        (p.mode, p.maxFee) = (1, 1);
        p.denominations = new uint64[](0);
    }

    function _derived(uint8 matrix) internal pure returns (IFactoryToken.PqzPoolConfig memory p) {
        p = _pc();
        (p.associationMode, p.ragequitMode, p.hashMatrix) = (1, 1, matrix);
    }

    function _new(IFactoryToken.PqzPoolConfig memory p) internal returns (IPqzPool t) {
        IFactoryToken.TokenConfig memory c = _regCfg();
        c.conf.pqzPool = p;
        t = IPqzPool(factory.createToken(_kind(), 1, abi.encode(c), bytes32(++regSalt)));
        assertTrue(t.poolOn());
    }

    function _refused(IFactoryToken.PqzPoolConfig memory p, bytes memory err) internal {
        IFactoryToken.TokenConfig memory c = _regCfg();
        c.conf.pqzPool = p;
        vm.expectRevert(err);
        factory.createToken(_kind(), 1, abi.encode(c), bytes32(++regSalt));
    }

    /// the registry's `verifierOf(mldsa65)` answers `v`
    function _verifier(address v) internal {
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.verifierOf, (UAKinds.MLDSA65)), abi.encode(v));
    }

    /// a verifier at a fresh address with code `code`, `answer` its `PRECOMPILE()` answer when non-empty, named by the
    /// registry; op 15 answers `POOL_SELFTEST`
    function _ver(bytes memory code, bytes memory answer) internal {
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        address v = address(uint160(0x0B5E00 + ++vers));
        vm.etch(v, code);
        if (answer.length != 0) vm.mockCall(v, PRECOMPILE_CALL, answer);
        _verifier(v);
    }

    function _form1() internal pure returns (uint8) {
        return PqzSet.POOL_MERGED_WITHDRAW ? 1 : 2;
    }

    function test_withdrawForm_table_regulated() public {
        vm.skip(!PqzSet.HAS_POOL);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        assertEq(_new(_pc()).poolWithdrawForm(), _form1(), "the defaults (maxFee 1)");
        assertEq(_new(_derived(1)).poolWithdrawForm(), 2, "CHAIN_DERIVED");
        IFactoryToken.PqzPoolConfig memory p = _pc();
        (p.associationMode, p.aspUA) = (2, alice);
        assertEq(_new(p).poolWithdrawForm(), 2, "NAMED_ASP");
        p = _pc();
        p.auditorLink = true;
        assertEq(_new(p).poolWithdrawForm(), 2, "the link");
        p = _pc();
        p.hashMatrix = 1;
        assertEq(_new(p).poolWithdrawForm(), 2, "Poseidon2");
    }

    /// `_new` with features 23, 33, 34 and the public tax recipient the kind asks for beside 23.
    function _newTaxed(IFactoryToken.PqzPoolConfig memory p) internal returns (address t) {
        IFactoryToken.TokenConfig memory c = _regCfg();
        c.conf.pqzPool = p;
        c.features |= (uint256(1) << GovernanceBits.TAX) | (uint256(1) << GovernanceBits.RELAY_FEE_MIN)
            | (uint256(1) << GovernanceBits.TAX_ACCOUNT);
        c.reg.taxRecipient = nid(address(0x7A0));
        t = factory.createToken(_kind(), 1, abi.encode(c), bytes32(++regSalt));
    }

    /// PPX-0002: created with feature 23 a pool token is two-step whatever else would merge it (without 23: the table's first
    /// row, form 1 where the set merges); `poolTaxPsid()` is the matrix's tax id with or without the feature, 0 without a pool.
    function test_form_taxFeature_twoStep() public {
        vm.skip(!PqzSet.HAS_POOL);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        assertEq(IPqzPool(_newTaxed(_pc())).poolWithdrawForm(), 2);
        address plain = address(_new(_pc()));
        assertEq(IPqzPool(plain).poolWithdrawForm(), _form1(), "control");
        assertEq(IPqzPoolTax(plain).poolTaxPsid(), PqzSet.PQZH_POOL_TAX_ID_MDS);
        IFactoryToken.PqzPoolConfig memory p = _pc();
        p.hashMatrix = 1;
        assertEq(IPqzPoolTax(_newTaxed(p)).poolTaxPsid(), PqzSet.PQZH_POOL_TAX_ID_P2);
        assertEq(IPqzPoolTax(address(tok)).poolTaxPsid(), 0, "no pool");
        assertFalse(IPqzPool(address(tok)).poolOn());
    }

    /// The form is fixed at creation: feature 23 disabled later leaves the token two-step.
    function test_form_taxDisabledLater_staysTwoStep() public {
        vm.skip(!PqzSet.HAS_POOL);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        address t = _newTaxed(_pc());
        bytes32 c = EnvKit.codeUidOf(t);
        vm.prank(ownerA);
        NormalPqzToken(t).disableFeature(GovernanceBits.TAX, c);
        assertEq(IPqzPool(t).poolWithdrawForm(), 2);
    }

    /// Controller call 12's four rows on a `CHAIN_DERIVED` token (Poseidon2, so step 2 is taken): no verifier, a
    /// verifier without the getter (a call with no word, a failed call), the zero word: 2; a non-zero word: 1.
    function test_assocStep_readRows() public {
        vm.skip(!PqzSet.HAS_POOL);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        _verifier(address(0));
        assertEq(_new(_derived(1)).poolAssocStep(), 2, "no verifier");
        // review A-4: the registry's own answer is read the same way; a failing or short one is 2, never the creation's revert
        bytes memory q = abi.encodeCall(IUARegistry.verifierOf, (UAKinds.MLDSA65));
        vm.mockCallRevert(address(reg), q, "");
        assertEq(_new(_derived(1)).poolAssocStep(), 2, "verifierOf fails");
        vm.mockCall(address(reg), q, hex"01");
        assertEq(_new(_derived(1)).poolAssocStep(), 2, "verifierOf answers one byte");
        _ver(hex"00", "");
        assertEq(_new(_derived(1)).poolAssocStep(), 2, "no getter: no word");
        _ver(hex"5f5ffd", "");
        assertEq(_new(_derived(1)).poolAssocStep(), 2, "no getter: the call fails");
        _ver(hex"00", abi.encodePacked(uint256(1), uint256(2)));
        assertEq(_new(_derived(1)).poolAssocStep(), 2, "two words");
        _ver(hex"00", abi.encode(address(0)));
        assertEq(_new(_derived(1)).poolAssocStep(), 2, "the zero word");
        _ver(hex"00", abi.encode(address(0x0100)));
        IPqzPool t = _new(_derived(1));
        assertEq(t.poolAssocStep(), 1, "a precompile");
        (uint256 count, PqzPoolDigest memory r) = ringOf(address(t), ASSOC, ASSOC_ROOT0);
        assertEq(count, 1, "the association ring's first root");
        assertEq(abi.encode(r), abi.encode(PqzPoolTree.zero(1, 32)));
    }

    /// `ALL` and `NAMED_ASP`: 0, and the registry's `verifierOf` is never called.
    function test_assocStep_zero_whenNotChainDerived_noRegistryRead() public {
        vm.skip(!PqzSet.HAS_POOL);
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
        vm.expectCall(address(reg), abi.encodeCall(IUARegistry.verifierOf, (UAKinds.MLDSA65)), 0);
        IPqzPool t = _new(_pc());
        assertEq(t.poolAssocStep(), 0, "ALL");
        (uint256 count,) = ringOf(address(t), ASSOC, ASSOC_ROOT0);
        assertEq(count, 0);
        IFactoryToken.PqzPoolConfig memory p = _pc();
        (p.associationMode, p.aspUA) = (2, alice);
        assertEq(_new(p).poolAssocStep(), 0, "NAMED_ASP");
    }

    /// `CHAIN_DERIVED` with the Cauchy matrix where the step is 2: `PoolConfigInvalid(2)`; where it is 1, taken.
    function test_chainDerived_cauchy_whereStep2_reverts() public {
        vm.skip(!PqzSet.HAS_POOL);
        _ver(hex"00", abi.encode(address(0)));
        _refused(_derived(0), abi.encodeWithSelector(IFactoryToken.PoolConfigInvalid.selector, uint8(2)));
        _ver(hex"00", abi.encode(address(0x0100)));
        IPqzPool t = _new(_derived(0));
        assertEq(t.poolAssocStep(), 1);
        (uint256 count, PqzPoolDigest memory r) = ringOf(address(t), ASSOC, ASSOC_ROOT0);
        assertEq(count, 1);
        assertEq(abi.encode(r), abi.encode(PqzPoolTree.zero(0, 32)));
    }
}

contract PqzPoolInitReg12Test is PqzPoolInitRegCases {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract PqzPoolInitReg13Test is PqzPoolInitRegCases {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}
