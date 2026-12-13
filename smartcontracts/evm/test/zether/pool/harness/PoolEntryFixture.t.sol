// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IERC5267} from "@openzeppelin/contracts/interfaces/IERC5267.sol";
import {IOpenFactory} from "../../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../../../src/governance/GovernanceBits.sol";
import {NormalZetherToken} from "../../../../src/zether/NormalZetherToken.sol";
import {IZetherToken} from "../../../../src/zether/IZetherToken.sol";
import {IUARegistry} from "../../../../src/ua/IUARegistry.sol";
import {ZetherTypes} from "../../../../src/zether/ZetherTypes.sol";
import {ZetherPoolLib} from "../../../../src/zether/pool/ZetherPoolLib.sol";
import {IZetherPool} from "../../../../src/zether/pool/IZetherPool.sol";
import {PoseidonBls} from "../../../../src/zether/pool/PoseidonBls.sol";
import {ZetherPoolTypes} from "../../../../src/zether/pool/ZetherPoolTypes.sol";
import {nid} from "../../../helpers/Ids.sol";
import {ZetherKeys} from "../../helpers/ZetherKeys.sol";
import {Holder} from "../../../as/helpers/RegFixture.sol";
import {TypedHarness} from "../PoolTyped.t.sol";
import {PoolFixture} from "./PoolFixture.sol";

/// @notice zether-pool L2 Task 18 (controller call 6, its controller call of 2026-12-09): the scenario the entry-bound proof
///         rows are made for, shared by the fixture writer below and the entry tests. Four tokens made in a fixed order
///         (so fixed addresses): A and B `BUNDLE` kind 2, C `COMPACT` kind 2 (pool `DEFAULT`), D kind 10 with `CREATOR` and
///         `CHAIN_DERIVED`; alice, bob and carol hold `B_ACC` shielded units in `acc` on A, alice on B, C and D. The rows
///         (`_case`) name a token, a depositor, a beneficiary and a delivery; the transfer is zether-prover's, the deposit
///         proof, Σ and PoK the pool crate's (`smartcontracts/vectors/zether-pool/entries.json`). UNAUDITED.
abstract contract PoolEntryBase is PoolFixture {
    bytes32 constant DOMAIN_TH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)");
    bytes32 constant TAG_ENTRY = keccak256("SCAAS-ZETHER-ENTRY-V1");
    uint256 constant B_ACC = 10_000;
    uint64 constant V = 1_000;
    uint64 constant VUB = 1_000_000;
    /// the note's right pair `p` (the deposit witness's), a test word below r
    bytes32 constant P = bytes32(uint256(0x9a1));
    uint256 constant ROWS = 7;
    uint256 constant REG = (1 << GovernanceBits.FREEZE) | (1 << GovernanceBits.FORCE) | (1 << GovernanceBits.PAUSE)
        | (1 << GovernanceBits.RECORD);

    address[4] ptok;
    address issuer;
    address compliance;
    uint256 saltN;
    TypedHarness th;

    struct Case {
        string name;
        uint8 tokenIx;
        User from;
        bytes32 beneficiary;
        uint64 wv; // the deposit witness's value (`V` but on the forged row)
        bool delivery;
        bool tailByte; // the delivery's `creatorMemo` ends with the token's separator's first byte (review R1-2)
    }

    function _scenario() internal {
        _poolStack();
        th = new TypedHarness();
        issuer = address(new Holder());
        compliance = address(new Holder());
        ptok[0] = _ptoken(2, false);
        ptok[1] = _ptoken(2, false);
        dMode = 1;
        ptok[2] = _ptoken(2, false);
        dMode = 0;
        ptok[3] = _ptoken(10, true);
        _held(ptok[0], alice);
        _held(ptok[0], bob);
        _held(ptok[0], carol);
        _held(ptok[1], alice);
        _held(ptok[2], alice);
        _held(ptok[3], alice);
    }

    /// Kind `k` over the pool set: `DEFAULT` (kind 2), or `CUSTOM` with `CREATOR`, `CHAIN_DERIVED` and the regulated
    /// controls (kind 10, as `PoolDepositPublic.t.sol`'s).
    function _ptoken(uint8 k, bool creator) internal returns (address t) {
        IFactoryToken.ZetherPoolConfig memory z = _zp(creator ? 1 : 0);
        if (creator) {
            (z.ragequitMode, z.associationMode) = (1, 1);
            z.denominations = new uint64[](1);
            z.denominations[0] = V;
        }
        IFactoryToken.TokenConfig memory c = _pcfg(k, false, z);
        if (k >= 10) {
            c.lockedFeatures = 0;
            c.admin = nid(address(0x0A11));
            c.grantDelay = 1 days;
            c.features |= REG;
            (c.roles.issuer, c.roles.compliance) = (nid(issuer), nid(compliance));
            c.reg.termsHash = keccak256("terms");
        }
        t = factory.createToken(IOpenFactory.TokenKind(k), _release(k, SET_OK), abi.encode(c), bytes32(++saltN));
    }

    function _held(address t, User memory u) internal {
        _fund(NormalZetherToken(t), u, B_ACC);
        NormalZetherToken(t).mtxRollOver(ZetherTypes.UA.unwrap(u.ua), 1);
    }

    /// The rows: 0 alice self on A; 1 bob on A (a second depositor, both prepared on the same state); 2 alice on B with
    /// carol as the beneficiary; 3 alice on C (commit-reveal); 4 alice on D with a delivery (`CREATOR`); 5 carol on A, its
    /// deposit proof forged to another value (`cp_value_mismatch_deposit` made entry-bound); 6 row 4 again (its state,
    /// stale once row 4 lands) with a `creatorMemo` ending in D's separator's first byte, the byte a forwarded call's
    /// tail starts with on the digests' call (review R1-2).
    function _case(uint256 i) internal view returns (Case memory c) {
        c.wv = V;
        if (i == 0) (c.name, c.tokenIx, c.from) = ("bundle_self", 0, alice);
        if (i == 1) (c.name, c.tokenIx, c.from) = ("bundle_second_depositor", 0, bob);
        if (i == 2) {
            (c.name, c.tokenIx, c.from, c.beneficiary) =
            ("bundle_beneficiary_fee", 1, alice, ZetherTypes.UA.unwrap(carol.ua));
        }
        if (i == 3) (c.name, c.tokenIx, c.from) = ("compact_self", 2, alice);
        if (i == 4) (c.name, c.tokenIx, c.from, c.delivery) = ("creator_delivery", 3, alice, true);
        if (i == 5) (c.name, c.tokenIx, c.from, c.wv) = ("cp_value_mismatch_deposit", 0, carol, V + 7);
        if (i == 6) {
            (c.name, c.tokenIx, c.from, c.delivery, c.tailByte) = ("creator_delivery_tail_byte", 3, alice, true, true);
        }
    }

    function _delivery(bool on) internal pure returns (ZetherPoolTypes.ZetherPoolDelivery memory d) {
        if (!on) return d;
        d.kemScheme = 1;
        d.kemCt = _fill(1600, 0x6b);
        d.sealedNote = _fill(93, 0x5e);
        d.creatorMemo = _fill(49, 0xc4);
    }

    /// Case `c`'s delivery on token `t`: `_delivery`, the memo's last byte `t`'s separator's first on a `tailByte` row.
    function _deliveryOf(Case memory c, address t) internal view returns (ZetherPoolTypes.ZetherPoolDelivery memory d) {
        d = _delivery(c.delivery);
        if (c.tailByte) {
            (bytes32 sep,) = _separator(t);
            d.creatorMemo[d.creatorMemo.length - 1] = sep[0];
        }
    }

    function _fill(uint256 n, uint8 b) internal pure returns (bytes memory x) {
        x = new bytes(n);
        for (uint256 i; i < n; ++i) {
            x[i] = bytes1(uint8(b + i));
        }
    }

    function _separator(address t) internal view returns (bytes32 sep, bytes32 uid) {
        (, string memory name, string memory ver_, uint256 cid, address vc, bytes32 u,) = IERC5267(t).eip712Domain();
        uid = u;
        sep = keccak256(abi.encode(DOMAIN_TH, keccak256(bytes(name)), keccak256(bytes(ver_)), cid, vc, u));
    }

    function _labelOf(address t, bytes32 depositor, uint64 counter) internal view returns (bytes32) {
        (, bytes32 uid) = _separator(t);
        return bytes32(
            uint256(keccak256(abi.encode(ZetherPoolTypes.LABEL_TAG, uid, t, depositor, uint8(1), counter)))
                % ZetherPoolTypes.R
        );
    }

    function _leafOf(uint64 v, bytes32 label) internal pure returns (bytes32) {
        return bytes32(
            PoseidonBls.hash2(PoseidonBls.LEAF, PoseidonBls.hash2(PoseidonBls.PAIR, v, uint256(label)), uint256(P))
        );
    }

    function _entryRefOf(address t, bytes32 from, uint64 counter) internal view returns (bytes32) {
        (, bytes32 uid) = _separator(t);
        return keccak256(abi.encode(TAG_ENTRY, block.chainid, uid, t, from, uint256(counter)));
    }

    // ------------------------------------------------------------------ zether-prover's statement read back

    uint256 constant HEADER = 512;
    uint256 constant PT = 128;

    function _w(bytes memory b, uint256 at) internal pure returns (bytes32 w) {
        assembly ("memory-safe") {
            w := mload(add(add(b, 32), at))
        }
    }

    function _pt(bytes memory b, uint256 at) internal pure returns (IZetherToken.G1 memory) {
        return IZetherToken.G1(_w(b, at), _w(b, at + 32), _w(b, at + 64), _w(b, at + 96));
    }

    function _g1(bytes memory b) internal pure returns (IZetherToken.G1 memory) {
        require(b.length == 128, "G1");
        return _pt(b, 0);
    }

    function _cut(bytes memory b, uint256 at, uint256 n) internal pure returns (bytes memory o) {
        o = new bytes(n);
        for (uint256 i; i < n; ++i) {
            o[i] = b[at + i];
        }
    }

    /// The transfer `ZetherMulti` of a pool-deposit statement (zether.md §7 header, then `Y_f ‖ Y_a ‖ C_acc ‖ D_acc ‖ D_out ‖
    /// C_deb ‖ M ‖ legs`) and its memo (commit-reveal: `salt ‖ sealedMemo`), as `ZetherPoolStatement.t.sol` reads L0's rows.
    function _transferOf(bytes memory s, bytes memory memo, bool compact)
        internal
        pure
        returns (IZetherToken.ZetherMulti memory t)
    {
        require(uint256(_w(s, HEADER + 6 * PT)) == 1, "one leg");
        t.sendCounter = uint64(uint256(_w(s, 7 * 32)));
        t.accSeq = uint64(uint256(_w(s, 8 * 32)));
        t.beneficiaryUA = _w(s, 10 * 32);
        t.salt = bytes16(uint128(uint256(_w(s, 13 * 32))));
        t.validUntilBlock = uint256(_w(s, 15 * 32));
        t.yFrom = _pt(s, HEADER);
        t.dOut = _pt(s, HEADER + 4 * PT);
        t.cDeb = _pt(s, HEADER + 5 * PT);
        t.legs = new IZetherToken.ZetherLeg[](1);
        uint256 l = HEADER + 6 * PT + 32;
        t.legs[0] = IZetherToken.ZetherLeg(_pt(s, l), _pt(s, l + PT), _pt(s, l + 2 * PT), _pt(s, l + 3 * PT));
        t.sealedMemo = compact ? _cut(memo, 16, memo.length - 16) : bytes("");
    }

    function _compact(uint256 i) internal pure returns (bool) {
        return i == 3;
    }

    // ------------------------------------------------------------------ the fixture

    string constant FIX = "/../vectors/zether-pool/entries-fixture.json";
    string constant XFER = "/../vectors/zether-pool/entries-transfer.json";
    string constant ENTRIES = "/../vectors/zether-pool/entries.json";

    function _path(string memory f) internal view returns (string memory) {
        return string.concat(vm.projectRoot(), f);
    }

    function _kv(string memory k, string memory v) internal pure returns (string memory) {
        return string.concat('"', k, '": ', v);
    }

    function _q(string memory v) internal pure returns (string memory) {
        return string.concat('"', v, '"');
    }

    /// Row `i` of the fixture: the state zether-cli prepares the transfer on and, once `entries-transfer.json` holds the
    /// row's statement, the words the deposit proof binds (the statement digest `D`, label, leaf, `entryRef`).
    function _fixtureRow(uint256 i, string memory xfer) internal view returns (string memory r) {
        Case memory c = _case(i);
        address t = ptok[c.tokenIx];
        IZetherToken.AccountState memory st = NormalZetherToken(t).accountState(c.from.ua);
        (, bytes32 uid) = _separator(t);
        bytes32 dep = ZetherTypes.UA.unwrap(c.from.ua);
        r = string.concat(
            "{",
            _kv("name", _q(c.name)),
            ", ",
            _kv("seed", vm.toString(i)),
            ", ",
            _kv("token", _q(vm.toString(t))),
            ", ",
            _kv("chainUid", _q(vm.toString(uid))),
            ", ",
            _kv("chainId", vm.toString(block.chainid)),
            ", "
        );
        r = string.concat(
            r,
            _kv("mode", _q(_compact(i) ? "compact" : "bundle")),
            ", ",
            _kv("x", _q(vm.toString(bytes32(c.from.x)))),
            ", ",
            _kv("depositor", _q(vm.toString(dep))),
            ", ",
            _kv("accC", _q(vm.toString(st.accC))),
            ", ",
            _kv("accD", _q(vm.toString(st.accD))),
            ", "
        );
        r = string.concat(
            r,
            _kv("accSeq", vm.toString(st.accSeq)),
            ", ",
            _kv("sendCounter", vm.toString(st.sendCounter)),
            ", ",
            _kv("balance", vm.toString(B_ACC)),
            ", ",
            _kv("v", vm.toString(V)),
            ", ",
            _kv("wv", vm.toString(c.wv)),
            ", ",
            _kv("p", _q(vm.toString(P))),
            ", "
        );
        r = string.concat(
            r,
            _kv("beneficiary", _q(vm.toString(c.beneficiary))),
            ", ",
            _kv("fee", vm.toString(c.beneficiary == 0 ? 0 : NormalZetherToken(t).confidentialFee())),
            ", ",
            _kv("validUntilBlock", vm.toString(VUB)),
            ", ",
            _kv("hPool", _q(vm.toString(abi.encode(IZetherPool(t).poolSink()))))
        );
        bytes32 label = _labelOf(t, dep, st.sendCounter);
        r = string.concat(
            r,
            ", ",
            _kv("label", _q(vm.toString(label))),
            ", ",
            _kv("leaf", _q(vm.toString(_leafOf(c.wv, label)))),
            ", ",
            _kv("entryRef", _q(vm.toString(_entryRefOf(t, dep, st.sendCounter))))
        );
        if (bytes(xfer).length != 0) {
            string memory k = string.concat(".rows[", vm.toString(i), "]");
            require(
                keccak256(bytes(vm.parseJsonString(xfer, string.concat(k, ".name")))) == keccak256(bytes(c.name)),
                "entries-transfer.json: row order"
            );
            IZetherToken.ZetherMulti memory m = _transferOf(
                vm.parseJsonBytes(xfer, string.concat(k, ".statement")),
                vm.parseJsonBytes(xfer, string.concat(k, ".memo")),
                _compact(i)
            );
            (bytes32 digest,) = _digests(t, dep, m, _leafOf(c.wv, label), label, _deliveryOf(c, t));
            r = string.concat(r, ", ", _kv("D", _q(vm.toString(digest))));
        }
        r = string.concat(r, "}");
    }

    /// `(D, statementHash)` of the hidden deposit's statement on `t`, by the library's own builder.
    function _digests(
        address t,
        bytes32 depositor,
        IZetherToken.ZetherMulti memory m,
        bytes32 leaf,
        bytes32 label,
        ZetherPoolTypes.ZetherPoolDelivery memory d
    ) internal view returns (bytes32 digest, bytes32 structHash) {
        (bytes32 sep, bytes32 uid) = _separator(t);
        (structHash, digest) =
            th.depositHiddenStatement(ZetherPoolLib.Typed(sep, uid), depositor, m, leaf, label, d, VUB);
    }

    string entries;

    struct Row {
        Case c;
        address t;
        IZetherToken.ZetherMulti m;
        bytes transferProof;
        bytes32 leaf;
        ZetherPoolTypes.ZetherPoolSigma sigma;
        bytes depositProof;
        ZetherPoolTypes.ZetherPoolDelivery delivery;
        uint64 vub;
        IUARegistry.UASig auth;
        bytes32 label;
        bytes32 digest;
        bytes32 entryRef;
    }

    // ------------------------------------------------------------------ the rows (Task 18; Task 27's invariant reads them too)

    function _k(uint256 i, string memory f) internal pure returns (string memory) {
        return string.concat(".rows[", vm.toString(i), "].", f);
    }

    function _u(uint256 i, string memory f) internal view returns (uint256) {
        return uint256(vm.parseJsonBytes32(entries, _k(i, f)));
    }

    function _p(uint256 i, string memory f) internal view returns (IZetherToken.G1 memory) {
        return _g1(vm.parseJsonBytes(entries, _k(i, f)));
    }

    /// Row `i` of `entries.json`, its token, label, leaf and digest asserted equal to this scenario's, signed by its depositor.
    function _row(uint256 i) internal view returns (Row memory r) {
        r.c = _case(i);
        r.t = ptok[r.c.tokenIx];
        assertEq(vm.parseJsonAddress(entries, _k(i, "token")), r.t, "the row's token is this scenario's");
        r.m = _transferOf(
            vm.parseJsonBytes(entries, _k(i, "statement")), vm.parseJsonBytes(entries, _k(i, "memo")), _compact(i)
        );
        r.transferProof = vm.parseJsonBytes(entries, _k(i, "transferProof"));
        r.leaf = vm.parseJsonBytes32(entries, _k(i, "leaf"));
        r.sigma.cCp = _p(i, "cCp");
        r.sigma.a1 = _p(i, "sigma.a1");
        r.sigma.a2 = _p(i, "sigma.a2");
        (r.sigma.zV, r.sigma.zS, r.sigma.zR0, r.sigma.zR1) =
        (_u(i, "sigma.zV"), _u(i, "sigma.zS"), _u(i, "sigma.zR0"), _u(i, "sigma.zR1"));
        r.sigma.pok = ZetherPoolTypes.ZetherPoolOpeningPok(
            _p(i, "sigma.pok.a"), _u(i, "sigma.pok.zV"), _u(i, "sigma.pok.zR0"), _u(i, "sigma.pok.zR1")
        );
        r.depositProof = vm.parseJsonBytes(entries, _k(i, "depositProof"));
        r.delivery = _deliveryOf(r.c, r.t);
        r.vub = VUB;
        bytes32 dep = ZetherTypes.UA.unwrap(r.c.from.ua);
        r.label = _labelOf(r.t, dep, r.m.sendCounter);
        assertEq(r.label, vm.parseJsonBytes32(entries, _k(i, "label")), "label");
        assertEq(r.leaf, _leafOf(r.c.wv, r.label), "leaf");
        (r.digest,) = _digests(r.t, dep, r.m, r.leaf, r.label, r.delivery);
        assertEq(r.digest, vm.parseJsonBytes32(entries, _k(i, "D")), "the statement digest is the row's");
        r.entryRef = _entryRefOf(r.t, dep, r.m.sendCounter);
        assertEq(r.entryRef, vm.parseJsonBytes32(entries, _k(i, "entryRef")), "entryRef");
        _sign(r);
    }

    /// The depositor's Schnorr over the signed digest of `r` as it stands (purpose `zether-pool`).
    function _sign(Row memory r) internal view {
        (bytes32 sep,) = _separator(r.t);
        (, bytes32 sh) = _digests(r.t, ZetherTypes.UA.unwrap(r.c.from.ua), r.m, r.leaf, r.label, r.delivery);
        bytes32 signed = th.depositHiddenSigned(sep, sh, r.transferProof, r.sigma, r.depositProof);
        r.auth.signature =
            ZetherKeys.schnorr(r.c.from.x, reg.uaMessage(_zkind(), ZetherPoolTypes.PURPOSE_ZETHER_POOL, signed), bls);
    }

    function _send(Row memory r) internal returns (bytes32) {
        return IZetherPool(r.t)
            .mtxPoolDepositHidden(r.m, r.transferProof, r.leaf, r.sigma, r.depositProof, r.delivery, r.vub, r.auth);
    }
}

/// @notice Writes `entries-fixture.json` with `ENTRIES_FIXTURE=1` (controller call 6 of the L2 plan, its call of
///         2026-12-09). The three passes, from `smartcontracts/evm` (each step in `scripts/capped`):
///         1. `ENTRIES_FIXTURE=1 forge test --match-path test/zether/pool/harness/PoolEntryFixture.t.sol` (the state);
///         2. `zether-cli pool-entries prepare ../vectors/zether-pool` (zether-prover's transfer, C_out, D_out, `s`);
///         3. step 1 again (now with each row's statement digest `D`, from the library's own typed builder);
///         4. `zether-cli pool-entries prove ../vectors/zether-pool` (the transfer proof under the pool opTag over `D`);
///         5. `zether-pool-vectors entries write` (the deposit proof, Σ and PoK; `entries.json`). UNAUDITED.
contract PoolEntryFixtureTest is PoolEntryBase {
    function setUp() public {
        _scenario();
    }

    function test_writeEntriesFixture() public {
        string memory xfer = vm.isFile(_path(XFER)) ? vm.readFile(_path(XFER)) : "";
        string memory rows;
        for (uint256 i; i < ROWS; ++i) {
            rows = string.concat(rows, i == 0 ? "" : ",\n    ", _fixtureRow(i, xfer));
        }
        string memory out = string.concat(
            "{\n  ",
            _kv(
                "comment",
                _q(
                    "Written by test/zether/pool/harness/PoolEntryFixture.t.sol (ENTRIES_FIXTURE=1), do not edit: the state of each hidden deposit row (L2 plan controller call 6). Test keys only. UNAUDITED."
                )
            ),
            ",\n  ",
            _kv("rows", string.concat("[\n    ", rows, "\n  ]")),
            "\n}\n"
        );
        if (vm.envOr("ENTRIES_FIXTURE", false)) {
            vm.writeFile(_path(FIX), out);
        } else if (vm.isFile(_path(FIX))) {
            assertEq(out, vm.readFile(_path(FIX)), "entries-fixture.json is current (ENTRIES_FIXTURE=1 rewrites it)");
        }
    }
}
