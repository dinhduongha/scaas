// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, Vm} from "forge-std/Test.sol";
import {IUARegistry, IUARegistrationRead} from "../../src/ua/IUARegistry.sol";
import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UARegistryRegLib} from "../../src/ua/UARegistryRegLib.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {BlsMultiBls12381Verifier} from "../../src/ua/verifiers/BlsMultiBls12381Verifier.sol";
import {UARegistryBase} from "./UARegistryBase.sol";
import {UACall} from "./UACall.sol";
import {BlsMultiKit} from "./BlsMultiKit.sol";
import {PayAcceptAll} from "./PaymentKem.t.sol";

/// ZAP-0054 / PQP-0080 (plan 2026-12-05-pqz-anonymity-l2 Task 25c): the payment KEM entries at registration, `attrs.paymentKems`,
/// each checked and stored as `setPaymentKemKey` (one internal path), outside the PoP, at most one per family, any refusal
/// reverting the whole registration; `registrationOf` and `UARegistered` carry the list empty. UNAUDITED.
contract PaymentKemRegisterTest is UARegistryBase {
    uint16 internal constant ML = UAKinds.MLDSA65;
    uint256 internal constant ALICE = 0xA11CE;
    uint256 internal constant BOB = 0xB0B;
    address internal constant REG_P = 0x5Ca0000000000000000000000000000000000015;
    address internal constant REG_Q = 0x5CA0000000000000000000000000000000000016;
    address internal constant REG_BIG = 0x5ca0000000000000000000000000000000000017;

    UARegistry internal r;

    function setUp() public override {
        super.setUp();
        r = _deploy(REG_P, chainUidA, address(0), false, BUDGET, address(0), true, _pcfgs(address(mock)));
    }

    function _pcfgs(address v) internal returns (UARegistry.KindConfig[] memory c) {
        UARegistry.KindConfig[] memory base = _cfgs(v);
        c = new UARegistry.KindConfig[](base.length + 1);
        for (uint256 i; i < base.length; ++i) {
            c[i] = base[i];
        }
        c[base.length] = UARegistry.KindConfig(ML, v, 400_000, false, 0);
    }

    function _ml(uint256 salt) internal pure returns (bytes memory pk) {
        pk = new bytes(1952);
        for (uint256 i; i < pk.length; i += 32) {
            bytes32 w = keccak256(abi.encode(salt, i));
            for (uint256 j; j < 32 && i + j < pk.length; ++j) {
                pk[i + j] = w[j];
            }
        }
    }

    function _kemPk(uint256 seed) internal pure returns (bytes memory pk) {
        pk = new bytes(UAKinds.KEM_PK_LENGTH);
        for (uint256 i; i < pk.length; ++i) {
            pk[i] = bytes1(uint8(uint256(keccak256(abi.encode(seed, i)))));
        }
        UACall.admitted(pk);
    }

    /// The entry `(f, v, pk)` of the ML-DSA-65 holder of `key`, signed by it (the stand-in verifier).
    function _entry(bytes memory key, uint8 f, uint64 v, bytes memory pk)
        internal
        pure
        returns (IUARegistry.UAPaymentKemAttr memory e)
    {
        bytes32 ua = UAKinds.uaOf(ML, key);
        (e.family, e.version, e.kem) = (f, v, UACall.kem(pk));
        e.sig.signature =
            _sig(key, UAKinds.uaMessage(ML, UAKinds.PURPOSE_PAYMENT_KEM, UAKinds.paymentKemRecordDigest(ua, f, v, pk)));
    }

    function _one(IUARegistry.UAPaymentKemAttr memory e)
        internal
        pure
        returns (IUARegistry.UAPaymentKemAttr[] memory es)
    {
        es = new IUARegistry.UAPaymentKemAttr[](1);
        es[0] = e;
    }

    function _two(IUARegistry.UAPaymentKemAttr memory a, IUARegistry.UAPaymentKemAttr memory b)
        internal
        pure
        returns (IUARegistry.UAPaymentKemAttr[] memory es)
    {
        es = new IUARegistry.UAPaymentKemAttr[](2);
        (es[0], es[1]) = (a, b);
    }

    function _with(IUARegistry.UAPaymentKemAttr[] memory es) internal pure returns (IUARegistry.UAAttrs memory a) {
        a.paymentKems = es;
    }

    /// `register` of the ML-DSA-65 key `key` carrying `es`; its PoP is the one without entries (they are outside it).
    function _reg(UARegistry x, bytes memory key, IUARegistry.UAPaymentKemAttr[] memory es) internal returns (bytes32) {
        return UACall.register(x, ML, key, _with(es), _pop(x, ML, key), "");
    }

    function _stored(UARegistry x, bytes32 ua, uint8 f, uint64 v)
        internal
        view
        returns (bytes memory pk, bytes memory s)
    {
        (IUARegistry.KemKey memory k, bytes32 h, bytes memory sig) = x.paymentKemAt(ua, f, v);
        pk = UACall.kemPk(k);
        assertEq(h, pk.length == 0 ? bytes32(0) : keccak256(pk), "kemPkHash");
        s = sig;
    }

    // ----- selectors and the event -----

    /// The six registration entries and `UARegistered` move with `UAAttrs` (controller call 89): each old value reproduced
    /// from its old canonical signature, then the new one pinned.
    function test_sixSelectors_andTopic_pinned() public pure {
        string memory o = "(bytes,bytes32,(uint8,bytes,bytes32),bytes32)";
        string[6] memory pre = [
            "register(uint16,bytes,",
            "registerMsig((uint16,(uint16,bytes32,uint16)[]),",
            "registerWebAuthn((bytes32,bytes32,bytes32),",
            "registerMuSig2(uint16,(bytes,bytes[]),",
            "registerFrost(uint16,(bytes,uint16,(bytes[],bytes,bytes32)[]),",
            "registerBlsMulti((bytes,uint16,(bytes,uint16)[]),"
        ];
        string[6] memory post = [
            ",bytes,bytes)",
            ",(uint16,(uint16,bytes)[],bytes)[],bytes)",
            ",bytes,bytes)",
            ",bytes,bytes)",
            ",bytes,bytes)",
            ",bytes,bytes)"
        ];
        bytes4[6] memory old = [
            bytes4(0x4e229efb),
            bytes4(0x61947129),
            bytes4(0xee03a1fe),
            bytes4(0xe1eddcdf),
            bytes4(0x7bd63410),
            0x5f0c0ad6
        ];
        for (uint256 i; i < 6; ++i) {
            assertEq(bytes4(keccak256(bytes(string.concat(pre[i], o, post[i])))), old[i], pre[i]);
        }
        assertEq(UARegistry.register.selector, bytes4(0xb0f5a5a1));
        assertEq(UARegistry.registerMsig.selector, bytes4(0x0d379d6f));
        assertEq(UARegistry.registerWebAuthn.selector, bytes4(0x4fabfcbe));
        assertEq(UARegistry.registerMuSig2.selector, bytes4(0x0839f58c));
        assertEq(UARegistry.registerFrost.selector, bytes4(0x58c49db0));
        assertEq(UARegistry.registerBlsMulti.selector, bytes4(0x8af5d800));
        assertEq(
            keccak256(
                bytes(string.concat("UARegistered(bytes32,uint16,bytes,", o, ",bytes32,bytes,uint8,uint8,uint8)"))
            ),
            0x32628882357d12dfde4238123ceb3f57598bc153123d1b890c0997721c16c2bd
        );
        assertEq(IUARegistry.UARegistered.selector, 0x4ec00da2333d3b261d859c3642549467171fc8e283cc43581d323073c04202da);
    }

    // ----- entries -----

    function test_register_zeroOneTwoEntries() public {
        bytes memory k0 = _ml(10);
        bytes32 u0 = _reg(r, k0, new IUARegistry.UAPaymentKemAttr[](0));
        assertEq(r.kindOf(u0), ML);
        assertEq(r.paymentKemCount(u0, 1) + r.paymentKemCount(u0, 2), 0, "none");
        for (uint8 f = 1; f <= 2; ++f) {
            bytes memory k = _ml(10 + f);
            IUARegistry.UAPaymentKemAttr memory e = _entry(k, f, 1, _kemPk(f));
            bytes32 u = _reg(r, k, _one(e));
            assertEq(r.paymentKemCount(u, f), 1);
            assertEq(r.paymentKemCount(u, 3 - f), 0, "the other family");
            (bytes memory pk, bytes memory s) = _stored(r, u, f, 1);
            assertEq(pk, _kemPk(f));
            assertEq(s, e.sig.signature, "the entry's signature kept");
        }
        bytes memory k2 = _ml(13);
        bytes32 u2 = _reg(r, k2, _two(_entry(k2, 2, 7, _kemPk(7)), _entry(k2, 1, 1, _kemPk(8))));
        (bytes memory p1,) = _stored(r, u2, 1, 1);
        (bytes memory p2,) = _stored(r, u2, 2, 7);
        assertEq(p1, _kemPk(8));
        assertEq(p2, _kemPk(7));
        assertEq(r.paymentKemLatest(u2, 1), 1);
        assertEq(r.paymentKemLatest(u2, 2), 7);
    }

    /// The one-transaction form against the split form (`register`, then one `setPaymentKemKey` per family) on a second
    /// registry: every view and every event (topics and data, in order) equal.
    function test_splitForm_sameStateWordForWord() public {
        UARegistry q = _deploy(REG_Q, chainUidA, address(0), false, BUDGET, address(0), true, _pcfgs(address(mock)));
        bytes memory k = _ml(20);
        IUARegistry.UAPaymentKemAttr memory e1 = _entry(k, 1, 4, _kemPk(41));
        IUARegistry.UAPaymentKemAttr memory e2 = _entry(k, 2, 9, _kemPk(42));
        vm.recordLogs();
        bytes32 ua = _reg(r, k, _two(e1, e2));
        Vm.Log[] memory one = vm.getRecordedLogs();
        _reg(q, k, new IUARegistry.UAPaymentKemAttr[](0));
        q.setPaymentKemKey(ua, e1.family, e1.version, e1.kem, e1.sig);
        q.setPaymentKemKey(ua, e2.family, e2.version, e2.kem, e2.sig);
        Vm.Log[] memory split = vm.getRecordedLogs();
        assertEq(one.length, split.length, "event count");
        for (uint256 i; i < one.length; ++i) {
            assertEq(abi.encode(one[i].topics), abi.encode(split[i].topics), "topics");
            assertEq(one[i].data, split[i].data, "data");
        }
        bytes memory ro = abi.encodeCall(IUARegistry.registrationOf, (ua));
        assertEq(_call(r, ro), _call(q, ro), "registrationOf: raw return data");
        for (uint8 f = 1; f <= 2; ++f) {
            assertEq(r.paymentKemCount(ua, f), q.paymentKemCount(ua, f));
            assertEq(abi.encode(r.paymentKemVersions(ua, f, 0, 100)), abi.encode(q.paymentKemVersions(ua, f, 0, 100)));
            assertEq(r.paymentKemLatest(ua, f), q.paymentKemLatest(ua, f));
            uint64 v = r.paymentKemLatest(ua, f);
            bytes memory at = abi.encodeCall(IUARegistry.paymentKemAt, (ua, f, v));
            assertEq(_call(r, at), _call(q, at), "paymentKemAt");
        }
        bytes memory kk = abi.encodeCall(IUARegistry.kemKeyAt, (ua, 0));
        assertEq(_call(r, kk), _call(q, kk), "the chat KEM space");
    }

    /// A view's raw return data.
    function _call(UARegistry x, bytes memory call) internal view returns (bytes memory ret) {
        bool ok;
        (ok, ret) = address(x).staticcall(call);
        assertTrue(ok);
    }

    /// A bad entry signature, a second entry for one family, a family the release does not list: the whole registration
    /// reverts, nothing stored.
    function test_badEntry_revertsWholeRegistration() public {
        bytes memory k = _ml(30);
        bytes32 ua = UAKinds.uaOf(ML, k);
        bytes memory pop = _pop(r, ML, k);
        IUARegistry.UAPaymentKemAttr memory bad = _entry(k, 1, 1, _kemPk(1));
        bad.version = 2; // signed for version 1
        _refused(k, pop, _one(bad), abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        _refused(
            k,
            pop,
            _two(_entry(k, 1, 1, _kemPk(1)), _entry(k, 1, 2, _kemPk(2))),
            abi.encodeWithSelector(IUARegistry.PaymentKemFamily.selector, uint8(1))
        );
        _refused(
            k,
            pop,
            _two(_entry(k, 2, 1, _kemPk(1)), _entry(k, 2, 1, _kemPk(1))),
            abi.encodeWithSelector(IUARegistry.PaymentKemFamily.selector, uint8(2))
        );
        _refused(
            k,
            pop,
            _one(_entry(k, 0, 1, _kemPk(1))),
            abi.encodeWithSelector(IUARegistry.PaymentKemFamily.selector, uint8(0))
        );
        _refused(
            k,
            pop,
            _one(_entry(k, 3, 1, _kemPk(1))),
            abi.encodeWithSelector(IUARegistry.PaymentKemFamily.selector, uint8(3))
        );
        // a good first entry and a bad second one: the first is not kept either
        IUARegistry.UAPaymentKemAttr memory late = _entry(k, 2, 1, _kemPk(3));
        late.kem = UACall.kem(_kemPk(4)); // signed for another key
        _refused(
            k,
            pop,
            _two(_entry(k, 1, 1, _kemPk(1)), late),
            abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua)
        );
        assertEq(r.kindOf(ua), 0, "not registered");
        assertEq(r.paymentKemCount(ua, 1) + r.paymentKemCount(ua, 2), 0, "no entry stored");
        assertEq(_reg(r, k, _one(_entry(k, 1, 1, _kemPk(1)))), ua, "the good form lands after");
    }

    function _refused(bytes memory k, bytes memory pop, IUARegistry.UAPaymentKemAttr[] memory es, bytes memory err)
        internal
    {
        IUARegistry.UAAttrs memory a = _with(es);
        vm.expectRevert(err);
        UACall.register(r, ML, k, a, pop, "");
    }

    // ----- msig -----

    /// A classical-dominant `msig` (empty `pop`) has no accepted slot at registration: its entry is `UAUnauthorized`, with
    /// `members` empty or an EOA member's signature (controller call 87).
    function test_msig_classicalDominant_refused() public {
        Member[] memory m = new Member[](2);
        m[0] = Member(UAKinds.EVM_EOA, _pad(vm.addr(ALICE)), 1);
        m[1] = Member(UAKinds.EVM_EOA, _pad(vm.addr(BOB)), 1);
        bytes memory d = _msigKey(1, m);
        bytes32 ua = UAKinds.uaOf(UAKinds.MSIG, d);
        bytes memory pk = _kemPk(1);
        IUARegistry.UAPaymentKemAttr memory e;
        (e.family, e.version, e.kem) = (1, 1, UACall.kem(pk));
        IUARegistry.UAAttrs memory a = _with(_one(e));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        UACall.register(r, UAKinds.MSIG, d, a, "", "");
        e.sig.members = new IUARegistry.MemberSig[](1);
        e.sig.members[0] = IUARegistry.MemberSig(
            _indexOf(d, _pad(vm.addr(ALICE))),
            new IUARegistry.InnerSig[](0),
            _ecdsa(ALICE, UAKinds.paymentKemRecordDigest(ua, 1, 1, pk))
        );
        a = _with(_one(e));
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAUnauthorized.selector, ua));
        UACall.register(r, UAKinds.MSIG, d, a, "", "");
        assertEq(r.kindOf(ua), 0);
        assertEq(UACall.register(r, UAKinds.MSIG, d, _none(), "", ""), ua, "without the entry it registers");
    }

    /// A PQ-eligible `msig`'s `pop` slots are accepted in the registration itself (CTR-UA-0037), before the entries are
    /// checked, so an entry those slots sign lands with it.
    function test_msig_pqEligible_accepted() public {
        UARegistry.KindConfig[] memory c = _cfgs(address(mock));
        UARegistry.KindConfig[] memory k = new UARegistry.KindConfig[](c.length + 1);
        for (uint256 i; i < c.length; ++i) {
            k[i] = c[i];
        }
        k[c.length] = UARegistry.KindConfig(ML, address(new PayAcceptAll()), 400_000, false, 0);
        UARegistry big = _deploy(REG_BIG, chainUidA, address(0), false, BUDGET, address(0), true, k);
        Member[] memory m = new Member[](2);
        IUARegistry.MemberSig[] memory ms = new IUARegistry.MemberSig[](2);
        for (uint256 i; i < 2; ++i) {
            bytes memory key = _ml(50 + i);
            UACall.register(big, ML, key, _none(), hex"01", "");
            m[i] = Member(ML, UAKinds.uaOf(ML, key), 1);
        }
        bytes memory d = _msigKey(2, m);
        for (uint256 i; i < 2; ++i) {
            ms[i] = IUARegistry.MemberSig(uint16(i), new IUARegistry.InnerSig[](0), abi.encodePacked(uint8(i + 1)));
        }
        IUARegistry.UAPaymentKemAttr memory e;
        (e.family, e.version, e.kem) = (2, 1, UACall.kem(_kemPk(5)));
        e.sig.members = ms;
        bytes32 ua = UACall.register(big, UAKinds.MSIG, d, _with(_one(e)), abi.encode(ms), "");
        assertEq(big.paymentKemCount(ua, 2), 1);
        (bytes memory pk, bytes memory s) = _stored(big, ua, 2, 1);
        assertEq(pk, _kemPk(5));
        assertEq(s, abi.encode(ms), "abi.encode(members), an empty tag (version 0)");
    }

    /// Review E-1 (CTR-UA-0079): the registration with the most payment entries, two (one per family), of the widest structure
    /// a registration takes, 16 `mldsa65` slots: regular gas with intrinsic and calldata, a verifier that costs nothing (a real
    /// one adds one verification a signature: the `pop`'s and each entry's). Two entries: 1,170,479 with 1 signer (555,311
    /// without them), 3,120,024 with 4, 11,230,104 with 16 (from 4 signers on, EIP-7976's calldata floor). `MSIG_REGISTER_GAS` is a
    /// registration without attributes and without a `pop`; only a PQ-eligible `msig` holds an entry, and there `_hard` takes
    /// `PQZ_KEY_WRITE_GAS` instead. `_hard` counts one authorization, never the entries' own: a structure near `txGasCap`
    /// registers without its entries and sets each by `setPaymentKemKey`.
    function test_gas_mostEntries_msig16() public {
        UARegistry.KindConfig[] memory k = new UARegistry.KindConfig[](1);
        k[0] = UARegistry.KindConfig(ML, address(new PayAcceptAll()), 400_000, false, 0);
        UARegistry big = _deploy(REG_BIG, chainUidA, address(0), false, BUDGET, address(0), true, k);
        Member[] memory m = new Member[](16);
        for (uint256 i; i < 16; ++i) {
            bytes memory key = _ml(100 + i);
            UACall.register(big, ML, key, _none(), hex"01", "");
            m[i] = Member(ML, UAKinds.uaOf(ML, key), 1);
        }
        uint256 snap = vm.snapshotState();
        for (uint16 t = 1; t <= 16; t *= 4) {
            uint256[3] memory g;
            for (uint256 n; n <= 2; ++n) {
                g[n] = _msigRegisterGas(big, m, t, n);
                assertTrue(vm.revertToState(snap));
                string memory what = string.concat(vm.toString(t), " signer(s), ", vm.toString(n), " entries");
                emit log_named_uint(string.concat("registerMsig regular gas, 16 mldsa65 slots, ", what), g[n]);
                assertLt(g[n], 1 << 24, "EIP-7825");
                if (t == 1) assertLt(g[n], UARegistryRegLib.PQZ_KEY_WRITE_GAS, "the row of a PQ-eligible structure");
            }
        }
    }

    function _msigRegisterGas(UARegistry big, Member[] memory m, uint16 t, uint256 n) internal returns (uint256) {
        bytes memory one = new bytes(3309); // an `mldsa65` signature, no zero byte
        for (uint256 i; i < one.length; ++i) {
            one[i] = 0x5a;
        }
        IUARegistry.MemberSig[] memory ms = new IUARegistry.MemberSig[](t);
        for (uint256 i; i < t; ++i) {
            ms[i] = IUARegistry.MemberSig(uint16(i), new IUARegistry.InnerSig[](0), one);
        }
        IUARegistry.UAAttrs memory a;
        a.paymentKems = new IUARegistry.UAPaymentKemAttr[](n);
        for (uint256 i; i < n; ++i) {
            (a.paymentKems[i].family, a.paymentKems[i].version) = (uint8(i + 1), 1);
            a.paymentKems[i].kem = UACall.kem(_kemPk(5 + i));
            a.paymentKems[i].sig.members = ms;
        }
        bytes32 ua = UACall.register(big, UAKinds.MSIG, _msigKey(t, m), a, abi.encode(ms), "");
        uint256 g = vm.lastCallGas().gasTotalUsed;
        for (uint8 f = 1; f <= 2; ++f) {
            assertEq(big.paymentKemCount(ua, f), f <= n ? 1 : 0);
        }
        return g;
    }

    // ----- the PoP, a front-run, the views -----

    /// A registration landed without its entries (a front-run with the same PoP) is repaired by `setPaymentKemKey` with the
    /// entry's own signature.
    function test_frontRunWithoutEntries_repaired() public {
        bytes memory k = _ml(60);
        IUARegistry.UAPaymentKemAttr memory e = _entry(k, 1, 1, _kemPk(6));
        bytes32 ua = _reg(r, k, new IUARegistry.UAPaymentKemAttr[](0)); // the front-runner's copy
        IUARegistry.UAAttrs memory a = _with(_one(e));
        bytes memory pop = _pop(r, ML, k);
        vm.expectRevert(abi.encodeWithSelector(IUARegistry.UAAlreadyRegistered.selector, ua));
        UACall.register(r, ML, k, a, pop, "");
        r.setPaymentKemKey(ua, e.family, e.version, e.kem, e.sig);
        (bytes memory pk, bytes memory s) = _stored(r, ua, 1, 1);
        assertEq(pk, _kemPk(6));
        assertEq(s, e.sig.signature);
    }

    /// The entries are outside the PoP (controller call 86): one PoP registers the UA with entries on one registry and
    /// without them on another; `registrationDigest` takes no entry.
    function test_entriesOutsidePop() public {
        UARegistry q = _deploy(REG_Q, chainUidA, address(0), false, BUDGET, address(0), true, _pcfgs(address(mock)));
        bytes memory k = _ml(70);
        bytes memory pop = _pop(r, ML, k);
        IUARegistry.UAAttrs memory a = _with(_two(_entry(k, 1, 1, _kemPk(1)), _entry(k, 2, 1, _kemPk(2))));
        bytes32 ua = UACall.register(r, ML, k, a, pop, "");
        assertEq(UACall.register(q, ML, k, _none(), pop, ""), ua, "the same PoP without entries");
        assertEq(r.paymentKemCount(ua, 1) + r.paymentKemCount(ua, 2), 2);
        assertEq(q.paymentKemCount(ua, 1) + q.paymentKemCount(ua, 2), 0);
    }

    /// `registrationOf` and `UARegistered` carry `paymentKems` empty in every case (controller calls 88, 101).
    function test_registrationOf_returnsEntriesEmpty() public {
        bytes memory k = _ml(80);
        vm.recordLogs();
        bytes32 ua = _reg(r, k, _two(_entry(k, 1, 1, _kemPk(1)), _entry(k, 2, 1, _kemPk(2))));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        (uint16 kind,, IUARegistrationRead.Attrs memory a,,) = IUARegistrationRead(address(r)).registrationOf(ua);
        assertEq(kind, ML);
        assertEq(a.paymentKems.length, 0, "registrationOf");
        uint256 seen;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] != IUARegistry.UARegistered.selector) continue;
            (, IUARegistrationRead.Attrs memory ea,,,,,) =
                abi.decode(logs[i].data, (bytes, IUARegistrationRead.Attrs, bytes32, bytes, uint8, uint8, uint8));
            assertEq(ea.paymentKems.length, 0, "UARegistered");
            ++seen;
        }
        assertEq(seen, 1);
    }

    function test_chatKemSpace_untouched() public {
        bytes memory k = _ml(90);
        bytes32 ua = _reg(r, k, _one(_entry(k, 2, 0, _kemPk(9))));
        (IUARegistry.KemKey memory kem,) = r.kemKeyAt(ua, 0);
        assertEq(kem.scheme, 0, "no chat KEM key from a payment entry");
        (,, uint8 kemChecked) = r.checkedOf(ua);
        assertEq(kemChecked, UAKinds.CHECKED_NONE);
    }
}

/// `bls12381-multi` (0x0121) carries an entry too (review R5-X-1), signed by its quorum through the real verifier.
contract PaymentKemRegisterBlsTest is Test {
    uint16 internal constant K = 0x0121;

    function test_bls12381Multi_withEntry() public {
        UARegistry.KindConfig[] memory c = new UARegistry.KindConfig[](1);
        c[0] = UARegistry.KindConfig(K, address(new BlsMultiBls12381Verifier()), 330_000, false, 0);
        UARegistry reg = new UARegistry(
            keccak256("scaas.payment-kem.bls"), address(0), false, 12_000_000, 1 << 24, address(0), true, c
        );
        uint256[] memory sks = new uint256[](3);
        uint16[] memory w = new uint16[](3);
        for (uint256 i; i < 3; ++i) {
            sks[i] = uint256(keccak256(abi.encode(uint256(25), i)))
                % 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
            w[i] = 1;
        }
        BlsMultiKit.Group memory g = BlsMultiKit.group(sks, w, 2);
        bytes memory pk = new bytes(UAKinds.KEM_PK_LENGTH);
        pk[0] = bytes1(UAKinds.KEM_SCHEME_MLKEM1024_X25519);
        pk[1600] = 0x5a;
        IUARegistry.UAPaymentKemAttr memory e;
        (e.family, e.version, e.kem) = (1, 3, UACall.kem(pk));
        e.sig.signature = BlsMultiKit.sign(
            g, 3, UAKinds.uaMessage(K, UAKinds.PURPOSE_PAYMENT_KEM, UAKinds.paymentKemRecordDigest(g.ua, 1, 3, pk))
        );
        IUARegistry.UAAttrs memory a;
        a.paymentKems = new IUARegistry.UAPaymentKemAttr[](1);
        a.paymentKems[0] = e;
        bytes memory pop = BlsMultiKit.pop(g, BlsMultiKit.popMsg(g.ua));
        assertEq(reg.register(K, g.d, a, pop, ""), g.ua);
        (IUARegistry.KemKey memory k, bytes32 h, bytes memory s) = reg.paymentKemAt(g.ua, 1, 3);
        assertEq(UACall.kemPk(k), pk);
        assertEq(h, keccak256(pk));
        assertEq(s, e.sig.signature);
    }
}
