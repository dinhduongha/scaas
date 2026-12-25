// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IERC5267} from "@openzeppelin/contracts/interfaces/IERC5267.sol";
import {IOpenFactory} from "../../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../../../src/governance/GovernanceBits.sol";
import {MetaTxLib} from "../../../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../../../src/ua/IUARegistry.sol";
import {WrappedToken} from "../../../../src/metatx/WrappedToken.sol";
import {NormalZetherToken} from "../../../../src/zether/NormalZetherToken.sol";
import {ZetherTypes} from "../../../../src/zether/ZetherTypes.sol";
import {ZetherPoolLib} from "../../../../src/zether/pool/ZetherPoolLib.sol";
import {IZetherPool} from "../../../../src/zether/pool/IZetherPool.sol";
import {PoseidonBls} from "../../../../src/zether/pool/PoseidonBls.sol";
import {ZetherPoolTypes} from "../../../../src/zether/pool/ZetherPoolTypes.sol";
import {EnvKit} from "../../../helpers/EnvKit.sol";
import {nid} from "../../../helpers/Ids.sol";
import {Holder} from "../../../as/helpers/RegFixture.sol";
import {TypedHarness} from "../PoolTyped.t.sol";
import {PoolFixture} from "./PoolFixture.sol";

/// @notice zether-pool L2 Task 19 (the L2 plan's controller call 18): the scenario the entry-bound withdraw proof rows are
///         made for, shared by the fixture writer below and `PoolWithdraw.t.sol`. Three tokens made in a fixed order (so
///         fixed addresses), each `CUSTOM` with the one denomination `V` under `associationMode = ALL`: W0 kind 2
///         `LINEAGE`, W1 kind 2 `CREATOR`, W2 kind 10 `LINEAGE` with the deny list. A native depositor makes public
///         deposits whose right pair is `hash2(PAIR, a, ρ)` for one owner `a` (the pool crate's test keys `ask`, `nk`,
///         `d`): four on W0, one on W1, two on W2. The rows (`_case`) name a note and the withdraw's payees; the proof is
///         the pool crate's (`smartcontracts/vectors/zether-pool/withdraw-entries.json`). UNAUDITED.
abstract contract PoolWithdrawBase is PoolFixture {
    bytes32 constant DOMAIN_TH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)");
    uint64 constant V = 1_000;
    uint64 constant VUB = 1_000_000;
    uint256 constant DK = 0xD3B0517;
    // the notes' owner: the pool crate's test keys (`kat::withdraw_wit`)
    uint256 constant ASK = 0xa5c;
    uint256 constant NK = 0x5eed;
    uint256 constant DIV = 0xd1;
    /// the foreign chain word row 4 is proved under
    bytes32 constant FOREIGN = bytes32(uint256(0xF0E1));
    address constant RCPT = address(0xBEEF);
    address constant RELAYER = address(0x4E1A);
    address constant RCPT_REG = address(0xF20);
    uint256 constant ROWS = 8;
    uint256 constant REG = (1 << GovernanceBits.FREEZE) | (1 << GovernanceBits.FORCE) | (1 << GovernanceBits.PAUSE)
        | (1 << GovernanceBits.RECORD) | (1 << GovernanceBits.DENYLIST);

    address[3] wtok;
    address dAddr;
    bytes32 dep;
    address issuer;
    address compliance;
    uint256 saltN;
    TypedHarness th;

    struct Case {
        string name;
        uint8 tokenIx;
        uint32 index;
        uint8 leg;
        bytes32 recipient;
        uint64 amount;
        bytes32 relayer;
        uint64 fee;
        bool delivery;
        bool foreign;
    }

    function _scenario() internal {
        _poolStack();
        th = new TypedHarness();
        dAddr = vm.addr(DK);
        dep = nid(dAddr);
        issuer = address(new Holder());
        compliance = address(new Holder());
        wtok[0] = _wtoken(2, false);
        wtok[1] = _wtoken(2, true);
        wtok[2] = _wtoken(10, false);
        for (uint256 i; i < 4; ++i) {
            _deposit(wtok[0], 0x70 + i);
        }
        _deposit(wtok[1], 0x80);
        _deposit(wtok[2], 0x90);
        _deposit(wtok[2], 0x91);
    }

    /// Kind `k`, `CUSTOM` with `V`, `ALL`, `LINEAGE` or `CREATOR`; kind 10 with the regulated controls and the deny list.
    /// The depositor holds `100 V` units.
    function _wtoken(uint8 k, bool creator) internal returns (address t) {
        IFactoryToken.ZetherPoolConfig memory z = _zp(1);
        z.ragequitMode = creator ? 1 : 0;
        t = _wtokenWith(k, z);
    }

    /// Kind `k` with the pool field `z` and the denomination `V`, as `_wtoken`.
    function _wtokenWith(uint8 k, IFactoryToken.ZetherPoolConfig memory z) internal returns (address t) {
        z.denominations = new uint64[](1);
        z.denominations[0] = V;
        IFactoryToken.TokenConfig memory c = _pcfg(k, false, z);
        if (k >= 10) {
            c.lockedFeatures = 0;
            c.admin = nid(address(0x0A11));
            c.grantDelay = 1 days;
            c.features |= REG;
            (c.roles.issuer, c.roles.compliance) = (nid(issuer), nid(compliance));
            c.reg.termsHash = keccak256("terms");
            if (k == 11) c.features = (1 << GovernanceBits.PAYABLE) | (c.features & ~uint256(0x1F));
        }
        t = _made(k, c);
    }

    /// A token of kind `k` from `c`; the depositor holds `100 V` units.
    function _made(uint8 k, IFactoryToken.TokenConfig memory c) internal returns (address t) {
        t = factory.createToken(IOpenFactory.TokenKind(k), _release(k, SET_OK), abi.encode(c), bytes32(++saltN));
        if (k == 2 || k == 10) {
            NormalZetherToken(t).mint(dAddr, 100 * V * SCALE, EnvKit.codeUidOf(t));
        } else {
            leg.mint(address(this), 100 * V * SCALE);
            leg.approve(t, 100 * V * SCALE);
            WrappedToken(payable(t)).wrap(address(leg), 100 * V * SCALE);
            NormalZetherToken(t).transfer(dAddr, 100 * V * SCALE);
        }
    }

    /// The owner's address `a = hash2(OWNER, hash2(IVK, hash2(AK, ask, 0), nk), d)` (ZAP-0028).
    function _owner() internal pure returns (uint256) {
        uint256 ak = PoseidonBls.hash2(PoseidonBls.AK, ASK, 0);
        return PoseidonBls.hash2(PoseidonBls.OWNER, PoseidonBls.hash2(PoseidonBls.IVK, ak, NK), DIV);
    }

    /// A public deposit of `V` by the native depositor whose note is the owner's with secret `rho`.
    function _deposit(address t, uint256 rho) internal returns (bytes32 label) {
        bytes32 right = bytes32(PoseidonBls.hash2(PoseidonBls.PAIR, _owner(), rho));
        uint64 nonce = IZetherPool(t).poolNonce(dep);
        ZetherPoolTypes.ZetherPoolDelivery memory none;
        (bytes32 sep, bytes32 uid) = _separator(t);
        bytes32 digest = th.depositPublic(ZetherPoolLib.Typed(sep, uid), dep, V, right, bytes16(0), nonce, none, VUB);
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(DK, reg.uaAuthDigest(dep, ZetherPoolTypes.PURPOSE_ZETHER_POOL, digest));
        IUARegistry.UASig memory auth;
        auth.signature = abi.encodePacked(r, s, v);
        label = IZetherPool(t).mtxPoolDepositPublic(dep, V, right, bytes16(0), nonce, none, VUB, auth);
    }

    /// The rows: 0 `PUBLIC` with a relayer fee on W0; 1 `ZETHER` to alice on W0; 2 the whole value out (a zero change);
    /// 3 a zero-value withdraw without relayer; 4 row 0's payees proved under a foreign chain word; 5 `CREATOR` with a
    /// delivery on W1; 6 `PUBLIC` with a relayer fee on W2 (kind 10); 7 `ZETHER` to alice on W2.
    function _case(uint256 i) internal view returns (Case memory c) {
        (c.leg, c.recipient, c.amount, c.relayer, c.fee) =
        (ZetherPoolTypes.LEG_PUBLIC, MetaTxLib.pad(RCPT), 600, MetaTxLib.pad(RELAYER), 5);
        if (i == 0) (c.name, c.tokenIx, c.index) = ("public_leg", 0, 0);
        if (i == 1) {
            (c.name, c.tokenIx, c.index, c.leg, c.recipient, c.amount) =
            ("zether_leg", 0, 1, ZetherPoolTypes.LEG_ZETHER, ZetherTypes.UA.unwrap(alice.ua), 300);
        }
        if (i == 2) (c.name, c.tokenIx, c.index, c.amount) = ("zero_change", 0, 2, 995);
        if (i == 3) (c.name, c.tokenIx, c.index, c.amount, c.relayer, c.fee) = ("zero_value", 0, 3, 0, 0, 0);
        if (i == 4) (c.name, c.tokenIx, c.index, c.foreign) = ("foreign_chainuid", 0, 0, true);
        if (i == 5) (c.name, c.tokenIx, c.index, c.delivery) = ("creator_delivery", 1, 0, true);
        if (i == 6) (c.name, c.tokenIx, c.index, c.recipient) = ("reg_public_fee", 2, 0, MetaTxLib.pad(RCPT_REG));
        if (i == 7) {
            (c.name, c.tokenIx, c.index, c.leg, c.recipient, c.amount, c.relayer, c.fee) =
            ("reg_zether", 2, 1, ZetherPoolTypes.LEG_ZETHER, ZetherTypes.UA.unwrap(alice.ua), 300, 0, 0);
        }
    }

    function _delivery(bool on) internal pure returns (ZetherPoolTypes.ZetherPoolDelivery memory d) {
        if (!on) return d;
        d.kemScheme = 1;
        d.kemCt = _fill(1600, 0x6b);
        d.sealedNote = _fill(93, 0x5e);
        d.creatorMemo = _fill(49, 0xc4);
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

    /// A public deposit's label (ZAP-0024: source 2, the depositor's nonce).
    function _labelOf(address t, uint64 nonce) internal view returns (bytes32) {
        (, bytes32 uid) = _separator(t);
        return bytes32(
            uint256(keccak256(abi.encode(ZetherPoolTypes.LABEL_TAG, uid, t, dep, uint8(2), nonce))) % ZetherPoolTypes.R
        );
    }

    // ------------------------------------------------------------------ the fixture

    string constant FIX = "/../vectors/zether-pool/withdraw-fixture.json";
    string constant WITHDRAWS = "/../vectors/zether-pool/withdraw-entries.json";

    function _path(string memory f) internal view returns (string memory) {
        return string.concat(vm.projectRoot(), f);
    }

    function _kv(string memory k, string memory v) internal pure returns (string memory) {
        return string.concat('"', k, '": ', v);
    }

    function _q(string memory v) internal pure returns (string memory) {
        return string.concat('"', v, '"');
    }

    function _leaves(address t) internal view returns (string memory out) {
        bytes32[] memory l = IZetherPool(t).poolLeaves(0, uint32(IZetherPool(t).poolNextIndex()));
        for (uint256 i; i < l.length; ++i) {
            out = string.concat(out, i == 0 ? "" : ", ", _q(vm.toString(l[i])));
        }
        out = string.concat("[", out, "]");
    }

    /// Row `i` of the fixture: the chain words the proof is made under, the pool constant, the tree's leaves, the note
    /// (`index`, `label`, `v`, `rho`) and the withdraw's fields; `deliveryHash` from the library's own rule (ZAP-0055).
    function _fixtureRow(uint256 i) internal view returns (string memory r) {
        Case memory c = _case(i);
        address t = wtok[c.tokenIx];
        (, bytes32 uid) = _separator(t);
        ZetherPoolTypes.ZetherPoolDelivery memory d = _delivery(c.delivery);
        r = string.concat(
            "{",
            _kv("name", _q(c.name)),
            ", ",
            _kv("seed", vm.toString(120 + i)),
            ", ",
            _kv("circuitId", vm.toString(c.tokenIx == 1 ? 4 : 0)),
            ", ",
            _kv("token", _q(vm.toString(t))),
            ", ",
            _kv("chainUid", _q(vm.toString(c.foreign ? FOREIGN : uid))),
            ", ",
            _kv("chainId", vm.toString(block.chainid)),
            ", "
        );
        r = string.concat(
            r,
            _kv("poolId", _q(vm.toString(bytes32(IZetherPool(t).poolId())))),
            ", ",
            _kv("index", vm.toString(c.index)),
            ", ",
            _kv("label", _q(vm.toString(_labelOf(t, c.index)))),
            ", ",
            _kv("v", vm.toString(V)),
            ", ",
            _kv("rho", vm.toString(0x70 + 0x10 * uint256(c.tokenIx) + c.index)),
            ", ",
            _kv("leg", vm.toString(c.leg)),
            ", "
        );
        r = string.concat(
            r,
            _kv("recipient", _q(vm.toString(c.recipient))),
            ", ",
            _kv("amount", vm.toString(c.amount)),
            ", ",
            _kv("relayer", _q(vm.toString(c.relayer))),
            ", ",
            _kv("fee", vm.toString(c.fee)),
            ", ",
            _kv("validUntilBlock", vm.toString(VUB)),
            ", ",
            _kv("deliveryHash", _q(vm.toString(c.delivery ? keccak256(abi.encode(d)) : bytes32(0)))),
            ", ",
            _kv("leaves", _leaves(t)),
            "}"
        );
    }
}

/// @notice Writes `withdraw-fixture.json` with `WITHDRAW_FIXTURE=1`, else checks it (the L2 plan's controller call 18).
///         Two steps, from `smartcontracts/evm` (each in `scripts/capped`): 1. `WITHDRAW_FIXTURE=1 forge test
///         --match-path test/zether/pool/harness/PoolWithdrawFixture.t.sol`; 2. `zether-pool-vectors withdraws write`
///         (the proofs; `withdraw-entries.json`). UNAUDITED.
contract PoolWithdrawFixtureTest is PoolWithdrawBase {
    function setUp() public {
        _scenario();
    }

    function test_writeWithdrawFixture() public {
        string memory rows;
        for (uint256 i; i < ROWS; ++i) {
            rows = string.concat(rows, i == 0 ? "" : ",\n    ", _fixtureRow(i));
        }
        string memory out = string.concat(
            "{\n  ",
            _kv(
                "comment",
                _q(
                    "Written by test/zether/pool/harness/PoolWithdrawFixture.t.sol (WITHDRAW_FIXTURE=1), do not edit: the state of each withdraw row (L2 plan controller call 18). Test keys only. UNAUDITED."
                )
            ),
            ",\n  ",
            _kv("rows", string.concat("[\n    ", rows, "\n  ]")),
            "\n}\n"
        );
        if (vm.envOr("WITHDRAW_FIXTURE", false)) {
            vm.writeFile(_path(FIX), out);
        } else {
            assertEq(out, vm.readFile(_path(FIX)), "withdraw-fixture.json is current (WITHDRAW_FIXTURE=1 rewrites it)");
        }
    }
}
