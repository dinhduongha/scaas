// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {UARegistryBase} from "./UARegistryBase.sol";
import {UACall} from "./UACall.sol";
import {MockScopeToken} from "./PqzScopedKeys.t.sol";

/// CTR-UA-0079: every write of a `KemKey` runs the public admission check (FIPS 203 §7.2's modulus check, `pk_X` canonical and
/// of no small order) and refuses a failing key with `UAKemCheck()`, after the scheme and length refusals. The rows are
/// `admission` of vectors/pqchat/tree.json: each refused key has one fault, and its accepted twins are the control. Every
/// refused write here carries a signature valid for that very key, so the check alone refuses it. UNAUDITED.
contract UAKemCheckTest is UARegistryBase {
    uint16 internal constant ML = UAKinds.MLDSA65;

    UARegistry internal r;
    MockScopeToken internal tok; // pqzOpening = true
    bytes[] internal good;
    bytes[] internal bad;
    bytes[] internal why; // bad[i]'s refusal
    uint256 internal seed;

    function setUp() public override {
        super.setUp();
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](2);
        c[0] = UARegistry.KindConfig(ML, address(mock), 400_000, false, 0);
        c[1] = UARegistry.KindConfig(UAKinds.PQZ_MLWE, address(mock), 1_000_000, false, 0);
        r = _deploy(address(0x5ca79), chainUidA, address(0), false, BUDGET, address(0), true, c);
        tok = new MockScopeToken(1);
        string memory j = vm.readFile("../vectors/pqchat/tree.json");
        good = abi.decode(vm.parseJson(j, ".admission.accepted[*].kemPk"), (bytes[]));
        bad = abi.decode(vm.parseJson(j, ".admission.refused[*].kemPk"), (bytes[]));
        string[] memory e = abi.decode(vm.parseJson(j, ".admission.refused[*].error"), (string[]));
        uint256 checked;
        for (uint256 i; i < bad.length; ++i) {
            bytes32 h = keccak256(bytes(e[i]));
            if (h == keccak256("wrong scheme byte")) {
                why.push(abi.encodeWithSelector(IUARegistry.UAKemScheme.selector, uint8(bad[i][0])));
            } else if (h == keccak256("wrong length")) {
                why.push(abi.encodeWithSelector(IUARegistry.UAKemKeyLength.selector, bad[i].length));
            } else {
                why.push(abi.encodeWithSelector(IUARegistry.UAKemCheck.selector));
                ++checked;
            }
        }
        assertEq(good.length, 5, "accepted rows");
        assertEq(checked, 12, "rows the check refuses");
    }

    function _key() internal returns (bytes memory k) {
        k = new bytes(1952);
        bytes32 w = keccak256(abi.encode("uakemcheck", ++seed));
        assembly ("memory-safe") {
            mstore(add(k, 32), w)
        }
    }

    function _signed(bytes memory key, bytes32 purpose, bytes32 digest)
        internal
        pure
        returns (IUARegistry.UASig memory s)
    {
        s.signature = _sig(key, UAKinds.uaMessage(ML, purpose, digest));
    }

    /// The full key at `register`; the key reads back.
    function test_register_fullKey() public {
        for (uint256 i; i < bad.length; ++i) {
            bytes memory key = _key();
            IUARegistry.UAAttrs memory a = UACall.attrs("", 0, bad[i]);
            bytes memory pop = _pop(r, ML, key, a);
            vm.expectRevert(why[i]);
            UACall.register(r, ML, key, a, pop, "");
            assertFalse(r.isRegistered(UAKinds.uaOf(ML, key)));
        }
        for (uint256 i; i < good.length; ++i) {
            bytes memory key = _key();
            IUARegistry.UAAttrs memory a = UACall.attrs("", 0, good[i]);
            bytes32 ua = UACall.register(r, ML, key, a, _pop(r, ML, key, a), "");
            (IUARegistry.KemKey memory k,) = r.kemKeyAt(ua, 0);
            assertEq(UAKinds.kemPk(k), good[i]);
        }
    }

    /// The empty key is no key (accepted at `register`), and refused by its length at `setKemKey`, as before.
    function test_emptyKey_unchanged() public {
        bytes memory key = _key();
        bytes32 ua = _register(r, ML, key);
        IUARegistry.KemKey memory none;
        IUARegistry.UASig memory s;
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKemKeyLength.selector, uint256(0)));
        r.setKemKey(ua, 1, none, s);
    }

    function test_setKemKey_fromVersion1() public {
        bytes memory key = _key();
        bytes32 ua = _register(r, ML, key);
        for (uint256 i; i < bad.length; ++i) {
            IUARegistry.UASig memory s = _signed(key, UAKinds.PURPOSE_KEM, UAKinds.kemRecordDigest(ua, 1, bad[i]));
            vm.expectRevert(why[i]);
            r.setKemKey(ua, 1, UACall.kem(bad[i]), s);
        }
        for (uint64 v = 1; v <= good.length; ++v) {
            bytes memory pk = good[v - 1];
            r.setKemKey(ua, v, UACall.kem(pk), _signed(key, UAKinds.PURPOSE_KEM, UAKinds.kemRecordDigest(ua, v, pk)));
            (IUARegistry.KemKey memory k,) = r.kemKeyAt(ua, v);
            assertEq(UAKinds.kemPk(k), pk);
        }
    }

    /// `register` by the hash alone is unchanged (it cannot see the key); the version-0 fill of a failing key is refused.
    function test_setKemKey_fillOfACommit() public {
        IUARegistry.UASig memory none;
        for (uint256 i; i < bad.length + good.length; ++i) {
            bool ok = i >= bad.length;
            bytes memory pk = ok ? good[i - bad.length] : bad[i];
            if (pk[0] != 0x01) continue; // the commit names the scheme: `UAKemScheme` at `register`
            bytes memory key = _key();
            IUARegistry.UAAttrs memory a = UACall.commit(UACall.attrs("", 0, pk));
            bytes32 ua = UACall.register(r, ML, key, a, _pop(r, ML, key, a), "");
            if (!ok) vm.expectRevert(why[i]);
            r.setKemKey(ua, 0, UACall.kem(pk), none);
            (IUARegistry.KemKey memory k,) = r.kemKeyAt(ua, 0);
            assertEq(UAKinds.kemPk(k), ok ? pk : bytes(""));
        }
    }

    function test_setPaymentKemKey_bothFamilies() public {
        bytes memory key = _key();
        bytes32 ua = _register(r, ML, key);
        for (uint8 f = 1; f <= 2; ++f) {
            for (uint256 i; i < bad.length; ++i) {
                IUARegistry.UASig memory s =
                    _signed(key, UAKinds.PURPOSE_PAYMENT_KEM, UAKinds.paymentKemRecordDigest(ua, f, 1, bad[i]));
                vm.expectRevert(why[i]);
                r.setPaymentKemKey(ua, f, 1, UACall.kem(bad[i]), s);
            }
            for (uint64 v = 1; v <= good.length; ++v) {
                bytes memory pk = good[v - 1];
                r.setPaymentKemKey(
                    ua,
                    f,
                    v,
                    UACall.kem(pk),
                    _signed(key, UAKinds.PURPOSE_PAYMENT_KEM, UAKinds.paymentKemRecordDigest(ua, f, v, pk))
                );
            }
            assertEq(r.paymentKemCount(ua, f), good.length);
        }
    }

    /// `attrs.paymentKems`: the entry of a failing key refuses the whole registration.
    function test_register_paymentKems() public {
        for (uint256 i; i < bad.length + good.length; ++i) {
            bool ok = i >= bad.length;
            bytes memory pk = ok ? good[i - bad.length] : bad[i];
            bytes memory key = _key();
            bytes32 ua = UAKinds.uaOf(ML, key);
            IUARegistry.UAAttrs memory a;
            a.paymentKems = new IUARegistry.UAPaymentKemAttr[](1);
            (a.paymentKems[0].family, a.paymentKems[0].version, a.paymentKems[0].kem) = (2, 7, UACall.kem(pk));
            a.paymentKems[0].sig =
                _signed(key, UAKinds.PURPOSE_PAYMENT_KEM, UAKinds.paymentKemRecordDigest(ua, 2, 7, pk));
            bytes memory pop = _pop(r, ML, key);
            if (!ok) vm.expectRevert(why[i]);
            UACall.register(r, ML, key, a, pop, "");
            assertEq(r.isRegistered(ua), ok);
        }
    }

    /// The opening key of a scoped PQZ record, both classes (scope 0, a token that carries the opening).
    function test_setPqzScopedKey_openKem() public {
        bytes memory key = _key();
        bytes32 ua = _register(r, ML, key);
        address[2] memory scopes = [address(0), address(tok)];
        for (uint256 c; c < 2; ++c) {
            for (uint256 i; i < bad.length; ++i) {
                _scoped(key, ua, scopes[c], 0, bad[i], why[i]);
            }
            for (uint64 v; v < good.length; ++v) {
                _scoped(key, ua, scopes[c], v, good[v], "");
            }
            assertEq(r.pqzScopedKeyLatest(ua, scopes[c]), good.length - 1);
        }
    }

    function _scoped(bytes memory key, bytes32 ua, address scope, uint64 v, bytes memory pk, bytes memory err)
        internal
    {
        bytes memory pqz = new bytes(PqzSet.PK);
        (pqz[13], pqz[14]) = (bytes1(uint8(v + 1)), bytes1(uint8(uint160(scope))));
        bytes32 rd = UAKinds.pqzScopedKeyRecordDigest(
            ua,
            scope == address(0) ? 2 : 3,
            chainUidA,
            scope,
            v,
            UAKinds.keyHashOf(UAKinds.PQZ_MLWE, pqz),
            keccak256(hex"aa"),
            keccak256(pk),
            type(uint64).max
        );
        IUARegistry.UASig memory s = _signed(key, UAKinds.PURPOSE_PQZ_SCOPED_KEY, rd);
        if (err.length != 0) vm.expectRevert(err);
        r.setPqzScopedKey(ua, scope, v, pqz, keccak256(hex"aa"), UACall.kem(pk), type(uint64).max, s);
    }

    /// Before any signature: a failing key with no signature is `UAKemCheck`, an admitted one with none `UAUnauthorized`.
    function test_checkBeforeTheSignature() public {
        bytes32 ua = _register(r, ML, _key());
        IUARegistry.UASig memory none;
        IUARegistry.KemKey memory k = UACall.kem(bad[0]);
        vm.expectRevert(why[0]);
        r.setKemKey(ua, 1, k, none);
        vm.expectRevert(why[0]);
        r.setPaymentKemKey(ua, 1, 1, k, none);
        k = UACall.kem(good[0]);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        r.setKemKey(ua, 1, k, none);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        r.setPaymentKemKey(ua, 1, 1, k, none);
    }

    /// `register` checks the key before the PoP: a failing key with no valid PoP is `UAKemCheck`, an admitted one `UAPoP`.
    function test_register_checkBeforeThePop() public {
        bytes memory key = _key();
        IUARegistry.UAAttrs memory a = UACall.attrs("", 0, bad[0]);
        vm.expectRevert(why[0]);
        UACall.register(r, ML, key, a, hex"01", "");
        a = UACall.attrs("", 0, good[0]);
        vm.expectRevert(IUARegistry.UAPoP.selector);
        UACall.register(r, ML, key, a, hex"01", "");
    }

    /// `setPqzScopedKey` checks `openKem` before the signature.
    function test_setPqzScopedKey_checkBeforeTheSignature() public {
        bytes32 ua = _register(r, ML, _key());
        bytes memory pqz = new bytes(PqzSet.PK);
        pqz[13] = 0x01;
        IUARegistry.UASig memory none;
        IUARegistry.KemKey memory k = UACall.kem(bad[0]);
        vm.expectRevert(why[0]);
        r.setPqzScopedKey(ua, address(0), 0, pqz, keccak256(hex"aa"), k, type(uint64).max, none);
        k = UACall.kem(good[0]);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        r.setPqzScopedKey(ua, address(0), 0, pqz, keccak256(hex"aa"), k, type(uint64).max, none);
    }

    /// The fill of a hash commit checks the key before it compares the hash: a failing key that is not the committed one is
    /// `UAKemCheck`, an admitted one that is not it `UAKemKeyHash`.
    function test_fill_checkBeforeTheHash() public {
        bytes memory key = _key();
        IUARegistry.UAAttrs memory a = UACall.commit(UACall.attrs("", 0, good[0]));
        bytes32 ua = UACall.register(r, ML, key, a, _pop(r, ML, key, a), "");
        IUARegistry.UASig memory none;
        IUARegistry.KemKey memory k = UACall.kem(bad[0]);
        vm.expectRevert(why[0]);
        r.setKemKey(ua, 0, k, none);
        k = UACall.kem(good[1]);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAKemKeyHash.selector, ua));
        r.setKemKey(ua, 0, k, none);
    }
}
