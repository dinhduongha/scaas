// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IUARegistry, IUARegistrationRead} from "../../src/ua/IUARegistry.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {UARegistryPayLib} from "../../src/ua/UARegistryPayLib.sol";
import {BlsMultiBls12381Verifier} from "../../src/ua/verifiers/BlsMultiBls12381Verifier.sol";
import {UARegistryBase} from "./UARegistryBase.sol";
import {UACall} from "./UACall.sol";

/// Plan 2026-12-05-pqz-anonymity-l2 Task 25-0 (owner 2026-12-06: a fourth registry library, every contract at its current
/// line): the registry rearranged before any payment code. For every registration form (a single key, a PQ key holding a
/// PQZ key, a classical `msig`, `bls12381-multi`, MuSig2, FROST, a record read through a generation 2) the raw return data
/// of `registrationOf` and of each view moved off the face equals the bytes recorded from the tree before the move
/// (`smartcontracts/vectors/ua/registration_of.json`, written once by `REG_OF=1`, a plain `forge test` at the default set in
/// the work tree); the face declares the same entries, the six registration selectors keep their values, the storage layout
/// is unchanged and the constructor refuses a registry whose fourth library has no code. UNAUDITED.
contract UARegistryRoomTest is UARegistryBase {
    string internal constant ROWS = "../vectors/ua/registration_of.json";
    string internal constant ROWS_V2 = "../vectors/ua/registration_of_v2.json";
    uint16 internal constant BLS = 0x0121;
    uint256 internal constant N = 7;
    string[N] internal names = ["single", "pqzHolder", "msig", "blsMulti", "muSig2", "frost", "gen2"];
    string[5] internal viewNames = ["registrationOf", "keyOf", "kemKeyOf", "muSig2KeyOf", "frostKeyOf"];

    /// Each moved view's gas through the face (one isolated call, `vm.lastCallGas`), on the fixture named in
    /// `test_movedViews_gasPinned`; old (the view on the face) -> new (forwarded to `UARegistryPayLib`).
    uint256 internal constant GAS_KEY_OF = 11_026; // 6,852 -> 11,092 (25-0) -> 11,136 (25a: six more face selectors) -> 11,070 (25b: four more) -> 11,114 (25c: six selectors moved) -> 11,026 (CTR-UA-0078)
    uint256 internal constant GAS_KEM_KEY_OF = 21_292; // 14,478 -> 21,034 (25-0) -> 21,268 (25a) -> 21,248 (25b) -> 21,292 (25c) -> 21,270 (25d) -> 21,292 (CTR-UA-0078)
    uint256 internal constant GAS_MUSIG2_KEY_OF = 22_788; // 18,458 -> 22,768 (25-0) -> 22,765 (25a) -> 22,677 (25c) -> 22,788 (CTR-UA-0078)
    uint256 internal constant GAS_FROST_KEY_OF = 31_964; // 27,386 -> 31,992 (25-0) -> 32,006 (25a) -> 32,008 (25b) -> 31,985 (25c) -> 31,963 (25d) -> 31,964 (CTR-UA-0078)

    function _fixtures() internal returns (UARegistry[N] memory r, bytes32[N] memory ua) {
        // a single key (kinds.json valid[1], 0x0101)
        (r[0], ua[0]) = (reg, _register(reg, 0x0101, keys[1]));
        // an mldsa65 holder with an (unproven) PQZ key and a KEM key (version 0): a registry without the 0x0142 verifier
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](1);
        c[0] = UARegistry.KindConfig(UAKinds.MLDSA65, address(mock), 1_000_000, false, 0);
        r[1] = _deploy(address(0x5ca6), chainUidA, address(0), false, BUDGET, address(0), true, c);
        bytes memory kemPk = new bytes(UAKinds.KEM_PK_LENGTH); // scheme 1: ML-KEM-1024 ‖ X25519
        (kemPk[0], kemPk[1], kemPk[1600]) = (0x01, 0x5a, 0x25);
        IUARegistry.UAAttrs memory a = UACall.attrs(new bytes(16_384), keccak256(hex"07"), kemPk);
        a.pqzKey[0] = 0x07;
        bytes memory pk = new bytes(1952);
        pk[0] = 0x01;
        ua[1] = UACall.register(r[1], UAKinds.MLDSA65, pk, a, _pop(r[1], UAKinds.MLDSA65, pk, a), hex"07");
        // a classical msig of two EOAs, threshold 1 (no member signature at registration)
        IUARegistry.MsigStructure memory st;
        st.threshold = 1;
        st.members = new IUARegistry.MsigMember[](2);
        st.members[0] = IUARegistry.MsigMember(UAKinds.EVM_EOA, bytes32(uint256(0xA1)), 1);
        st.members[1] = IUARegistry.MsigMember(UAKinds.EVM_EOA, bytes32(uint256(0xB2)), 1);
        (r[2], ua[2]) = (reg, reg.registerMsig(st, _none(), new IUARegistry.MemberSig[](0), ""));
        // bls12381-multi, portable.json `blsMultiRegistrations[0]` (the packed `register`)
        c[0] = UARegistry.KindConfig(BLS, address(new BlsMultiBls12381Verifier()), 330_000, false, 0);
        r[3] = _deploy(address(0x5ca7), chainUidA, address(0), false, BUDGET, address(0), true, c);
        string memory portable = vm.readFile("../vectors/ua/portable.json");
        bytes memory d = vm.parseJsonBytes(portable, ".blsMultiRegistrations[0].keyData");
        r[3].register(BLS, d, _none(), vm.parseJsonBytes(portable, ".blsMultiRegistrations[0].pop"), "");
        ua[3] = vm.parseJsonBytes32(portable, ".blsMultiRegistrations[0].ua");
        // MuSig2 and FROST on secp256k1 (kinds.json valid[8], valid[9]) on a registry that enables them
        c = new UARegistry.KindConfig[](2);
        c[0] = UARegistry.KindConfig(UAKinds.MUSIG2_SECP256K1, address(mock), 400_000, false, 0);
        c[1] = UARegistry.KindConfig(UAKinds.FROST_SECP256K1, address(mock), 400_000, false, 0);
        r[4] = _deploy(address(0x5ca8), chainUidA, address(0), false, BUDGET, address(0), true, c);
        r[5] = r[4];
        string memory j = _kindsJson();
        d = vm.parseJsonBytes(j, ".valid[8].keyData");
        ua[4] = UACall.register(r[4], UAKinds.MUSIG2_SECP256K1, d, _none(), _pop(r[4], UAKinds.MUSIG2_SECP256K1, d), "");
        d = vm.parseJsonBytes(j, ".valid[9].keyData");
        ua[5] = UACall.register(r[5], UAKinds.FROST_SECP256K1, d, _none(), _pop(r[5], UAKinds.FROST_SECP256K1, d), "");
        // the FROST record read through a generation 2 over its registry (every moved view forwards to its holder)
        r[6] = _deploy(
            address(0x5ca9), chainUidA, address(r[5]), false, BUDGET, address(0), true, new UARegistry.KindConfig[](0)
        );
        ua[6] = ua[5];
    }

    function _artifact() internal view returns (string memory) {
        return
            vm.readFile(string.concat("./", vm.envOr("FOUNDRY_OUT", string("out")), "/UARegistry.sol/UARegistry.json"));
    }

    /// The raw return data of `call` on `r` (a revert fails the test: a forwarder to the wrong library reverts).
    function _raw(UARegistry r, bytes memory call) internal view returns (bytes memory ret) {
        bool ok;
        (ok, ret) = address(r).staticcall(call);
        assertTrue(ok, "the view answers");
    }

    function _views(bytes32 ua) internal pure returns (bytes[5] memory v) {
        v[0] = abi.encodeCall(IUARegistry.registrationOf, (ua));
        v[1] = abi.encodeCall(IUARegistry.keyOf, (ua));
        v[2] = abi.encodeCall(IUARegistry.kemKeyOf, (ua));
        v[3] = abi.encodeCall(IUARegistry.muSig2KeyOf, (ua));
        v[4] = abi.encodeCall(IUARegistry.frostKeyOf, (ua));
    }

    function _row(uint256 f, uint256 v) internal view returns (string memory) {
        return string.concat(".", names[f], ".", viewNames[v]);
    }

    /// The pre-split shape of `UAAttrs` (`registration_of.json`, written by `REG_OF=1` at Task 25-0). CTR-UA-0079: the
    /// holder's recorded `pk_X` had bit 255 set, a key the registry now refuses, so `pqzHolder`'s rows take the two words
    /// that the fixture's admissible key moves, as in `registration_of_v2.json`: `x25519` (0xa5 -> 0x25) and the pop.
    struct OldAttrs {
        bytes pqzKey;
        bytes32 pqzPopHash;
        IUARegistry.KemKey kem;
        bytes32 kemPkHash;
    }

    function _oldFields(bytes memory raw) internal pure returns (bytes memory) {
        (uint16 k, bytes memory d, OldAttrs memory a, bytes memory p, bytes memory z) =
            abi.decode(raw, (uint16, bytes, OldAttrs, bytes, bytes));
        return abi.encode(k, d, a.pqzKey, a.pqzPopHash, a.kem, a.kemPkHash, p, z);
    }

    function _newFields(bytes memory raw) internal pure returns (bytes memory) {
        (uint16 k, bytes memory d, IUARegistrationRead.Attrs memory a, bytes memory p, bytes memory z) =
            abi.decode(raw, (uint16, bytes, IUARegistrationRead.Attrs, bytes, bytes));
        assertEq(a.paymentKems.length, 0, "paymentKems empty");
        return abi.encode(k, d, a.pqzKey, a.pqzPopHash, a.kem, a.kemPkHash, p, z);
    }

    /// Task 25c replaces 25-0's byte identity of `registrationOf` (the new `paymentKems` member moves its head and offsets,
    /// so the raw bytes cannot stay equal): every field of the old shape, decoded from the new return data, equals the field
    /// decoded from the recorded pre-split row; the other four views' raw answers still equal theirs.
    function test_registrationOf_oldFieldsEqualPreSplit() public {
        (UARegistry[N] memory r, bytes32[N] memory ua) = _fixtures();
        string memory j = vm.readFile(ROWS);
        for (uint256 f; f < N; ++f) {
            assertEq(vm.parseJsonBytes32(j, string.concat(".", names[f], ".ua")), ua[f], names[f]);
            bytes[5] memory v = _views(ua[f]);
            assertEq(_newFields(_raw(r[f], v[0])), _oldFields(vm.parseJsonBytes(j, _row(f, 0))), _row(f, 0));
            for (uint256 i = 1; i < 5; ++i) {
                assertEq(_raw(r[f], v[i]), vm.parseJsonBytes(j, _row(f, i)), _row(f, i));
            }
        }
    }

    /// `registrationOf`'s raw return data in the new shape (`paymentKems` empty) per fixture form: `REG_OF=2` writes
    /// `registration_of_v2.json` once (Task 25c); otherwise every answer equals its row.
    function test_registrationOf_newShape_pinned() public {
        (UARegistry[N] memory r, bytes32[N] memory ua) = _fixtures();
        if (vm.envOr("REG_OF", uint256(0)) == 2) {
            string memory all;
            for (uint256 f; f < N; ++f) {
                vm.serializeBytes32(names[f], "ua", ua[f]);
                string memory row = vm.serializeBytes(names[f], "registrationOf", _raw(r[f], _views(ua[f])[0]));
                all = vm.serializeString("rows", names[f], row);
            }
            vm.writeJson(all, ROWS_V2);
        }
        string memory j = vm.readFile(ROWS_V2);
        for (uint256 f; f < N; ++f) {
            assertEq(vm.parseJsonBytes32(j, string.concat(".", names[f], ".ua")), ua[f], names[f]);
            assertEq(
                _raw(r[f], _views(ua[f])[0]),
                vm.parseJsonBytes(j, string.concat(".", names[f], ".registrationOf")),
                names[f]
            );
        }
        // the forms are what they claim
        (uint16 k,, IUARegistry.UAAttrs memory a,,) = UACall.registrationOf(address(r[1]), ua[1]);
        assertEq(a.pqzKey.length, 16_384, "a PQZ key on the holder");
        assertEq(r[2].msigOf(ua[2]).members.length, 2, "the msig's members");
        (k,,,,) = UACall.registrationOf(address(r[3]), ua[3]);
        assertEq(k, BLS);
        assertGt(r[4].muSig2KeyOf(ua[4]).memberKeys.length, 0, "a MuSig2 key");
        assertGt(r[5].frostKeyOf(ua[5]).members.length, 0, "a FROST key");
        (k,,,,) = UACall.registrationOf(address(r[6]), ua[6]);
        assertEq(k, UAKinds.FROST_SECP256K1, "generation 2 forwards");
    }

    /// The face declares the entries it declared before the move (the artifact's `methodIdentifiers` against the recorded
    /// list), each `selector_audit/UARegistry.json` row of the registry among them; the six registration selectors at Task 25c's values;
    /// each moved view answers through the face (the call-through rows).
    function test_everySelector_unchanged() public {
        string memory art = _artifact();
        string[] memory sigs = vm.parseJsonKeys(art, ".methodIdentifiers");
        string[] memory pinned = vm.parseJsonStringArray(vm.readFile(ROWS), ".abi.methods");
        // Tasks 25a and 25b (ZAP-0054) add the payment KEM record's and the payment request's entries; every recorded one stays;
        // CTR-UA-0078 the four rotation-list views
        string[14] memory added = [
            "paymentKemAt(bytes32,uint8,uint64)",
            "paymentKemCount(bytes32,uint8)",
            "paymentKemFamilies()",
            "paymentKemLatest(bytes32,uint8)",
            "paymentKemVersions(bytes32,uint8,uint256,uint256)",
            "paymentRequestCount(bytes32,uint8,address)",
            "paymentRequestLatest(bytes32,uint8,address)",
            "paymentRequests(bytes32,uint8,address,uint256,uint256)",
            "setPaymentRequest(bytes32,uint8,bytes32,address,uint32,uint64,bytes32,uint32,bytes,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))",
            "setPaymentKemKey(bytes32,uint8,uint64,(uint8,bytes,bytes32),(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))",
            "pqzRotationCount()",
            "pqzRotationPage(uint256,uint256)",
            "pqzScopedRotationCount(address)",
            "pqzScopedRotationPage(address,uint256,uint256)"
        ];
        assertEq(sigs.length, pinned.length + added.length, "the face declares the recorded entries and the added ones");
        // Task 25c (ZAP-0054): `UAAttrs.paymentKems` moved the six registration entries; each recorded one has its new form
        string memory o = "(bytes,bytes32,(uint8,bytes,bytes32),bytes32)";
        string memory n =
            "(bytes,bytes32,(uint8,bytes,bytes32),bytes32,(uint8,uint64,(uint8,bytes,bytes32),(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))[])";
        uint256 moved;
        for (uint256 i; i < pinned.length; ++i) {
            string memory s = vm.replace(pinned[i], o, n);
            if (keccak256(bytes(s)) != keccak256(bytes(pinned[i]))) ++moved;
            assertTrue(vm.keyExistsJson(art, string.concat(".methodIdentifiers['", s, "']")), s);
        }
        assertEq(moved, 6, "the six registration entries");
        for (uint256 i; i < added.length; ++i) {
            assertTrue(vm.keyExistsJson(art, string.concat(".methodIdentifiers['", added[i], "']")), added[i]);
        }
        string memory audit = vm.readFile("test/vectors/selector_audit/UARegistry.json");
        for (uint256 i; vm.keyExistsJson(audit, string.concat(".UARegistry[", vm.toString(i), "]")); ++i) {
            string memory s = vm.parseJsonString(audit, string.concat(".UARegistry[", vm.toString(i), "].sig"));
            assertTrue(vm.keyExistsJson(art, string.concat(".methodIdentifiers['", s, "']")), s);
        }
        assertEq(UARegistry.register.selector, bytes4(0xb0f5a5a1)); // Task 25c: was 0x4e229efb
        assertEq(UARegistry.registerWebAuthn.selector, bytes4(0x4fabfcbe)); // 0xee03a1fe
        assertEq(UARegistry.registerMuSig2.selector, bytes4(0x0839f58c)); // 0xe1eddcdf
        assertEq(UARegistry.registerFrost.selector, bytes4(0x58c49db0)); // 0x7bd63410
        assertEq(UARegistry.registerBlsMulti.selector, bytes4(0x8af5d800)); // 0x5f0c0ad6
        assertEq(UARegistry.registerMsig.selector, bytes4(0x0d379d6f)); // 0x61947129
        (UARegistry[N] memory r, bytes32[N] memory ua) = _fixtures();
        assertEq(r[4].keyOf(ua[4]), r[4].muSig2KeyOf(ua[4]).aggKey, "keyOf: the MuSig2 aggregate key");
        assertEq(r[6].keyOf(ua[6]), r[5].frostKeyOf(ua[5]).groupKey, "keyOf through generation 2: the FROST group key");
        assertEq(
            abi.encode(r[6].frostKeyOf(ua[6])), abi.encode(r[5].frostKeyOf(ua[5])), "frostKeyOf through generation 2"
        );
        (uint64 v, IUARegistry.KemKey memory kem,) = r[1].kemKeyOf(ua[1]);
        assertEq(v, 0);
        assertEq(kem.mlkemEk.length, 1568, "kemKeyOf: the holder's KEM key");
    }

    /// The registry's storage: `UAStore.Layout _s` at slot 0, its 33 members in the recorded order and slots, nothing else
    /// (Task 25a: `payKem`, `payKemHash`, `payKemList` appended at 27-29, slots 0-26 unmoved; Task 25b: `payReq` at 30; CTR-UA-0078: the
    /// PQZ rotation lists `pqzRotations` at 31, `scopedRotations` at 32).
    function test_layoutUnchanged() public view {
        string memory art = _artifact();
        assertEq(vm.parseJsonString(art, ".storageLayout.storage[0].label"), "_s");
        assertEq(vm.parseJsonString(art, ".storageLayout.storage[0].slot"), "0");
        assertFalse(vm.keyExistsJson(art, ".storageLayout.storage[1]"), "one variable");
        string memory t = vm.parseJsonString(art, ".storageLayout.storage[0].type");
        string memory p = string.concat(".storageLayout.types['", t, "'].members");
        string[33] memory want = [
            "records",
            "keyOwner",
            "pqzKey",
            "ekPtr",
            "uaCount",
            "uaAt",
            "reg",
            "pqzPopHash",
            "pqzPop",
            "pqzKeySig",
            "kem",
            "kemMax",
            "kemCommit",
            "retiredRegPqzKey",
            "retiredRegPqzPopHash",
            "accepted",
            "memberSigHash",
            "pqzVersions",
            "pqzKeyUsed",
            "popSlots",
            "scopedKey",
            "scopedPopHash",
            "scopedPop",
            "scopedOpenKem",
            "scopedVersions",
            "scopedCount",
            "scopedAt",
            "payKem",
            "payKemHash",
            "payKemList",
            "payReq",
            "pqzRotations",
            "scopedRotations"
        ];
        for (uint256 i; i < want.length; ++i) {
            string memory m = string.concat(p, "[", vm.toString(i), "]");
            assertEq(vm.parseJsonString(art, string.concat(m, ".label")), want[i]);
            assertEq(vm.parseJsonString(art, string.concat(m, ".slot")), vm.toString(i));
            assertEq(vm.parseJsonUint(art, string.concat(m, ".offset")), 0);
        }
        assertFalse(vm.keyExistsJson(art, string.concat(p, "[33]")), "no member appended");
    }

    function _gas(UARegistry r, bytes memory call) internal returns (uint256) {
        _raw(r, call);
        return vm.lastCallGas().gasTotalUsed;
    }

    /// The moved views' gas on a stored MuSig2 / FROST key (`keyOf`, `muSig2KeyOf`, `frostKeyOf`) and the PQ holder's KEM key
    /// (`kemKeyOf`): one library hop more than on the face. `REG_OF=1` prints the figures.
    function test_movedViews_gasPinned() public {
        (UARegistry[N] memory r, bytes32[N] memory ua) = _fixtures();
        uint256[4] memory g = [
            _gas(r[4], _views(ua[4])[1]),
            _gas(r[1], _views(ua[1])[2]),
            _gas(r[4], _views(ua[4])[3]),
            _gas(r[5], _views(ua[5])[4])
        ];
        if (vm.envOr("REG_OF", uint256(0)) == 1) {
            for (uint256 i; i < 4; ++i) {
                emit log_named_uint(viewNames[i + 1], g[i]);
            }
            return;
        }
        assertEq(g[0], GAS_KEY_OF, "keyOf");
        assertEq(g[1], GAS_KEM_KEY_OF, "kemKeyOf");
        assertEq(g[2], GAS_MUSIG2_KEY_OF, "muSig2KeyOf");
        assertEq(g[3], GAS_FROST_KEY_OF, "frostKeyOf");
    }

    /// The constructor's `UAConfig(0)` rule covers the fourth library: without its code every moved view would answer empty.
    function test_payLib_missingCode_refused() public {
        new UARegistry(chainUidA, address(0), false, BUDGET, 1 << 24, address(0), true, _cfgs(address(mock))); // control
        vm.etch(address(UARegistryPayLib), "");
        vm.expectRevert(abi.encodeWithSelector(UARegistry.UAConfig.selector, uint16(0)));
        new UARegistry(chainUidA, address(0), false, BUDGET, 1 << 24, address(0), true, _cfgs(address(mock)));
    }
}
