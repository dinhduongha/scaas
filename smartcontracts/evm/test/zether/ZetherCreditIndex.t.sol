// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MtxDigest} from "../helpers/MtxDigest.sol";
import {MockERC20} from "../helpers/Mocks.sol";
import {Catalogue} from "../helpers/Catalogue.sol";
import {ZetherFixture} from "./helpers/ZetherFixture.sol";
import {ZetherRegFixture} from "../as/confidential/ZetherRegFixture.sol";
import {ZetherTaxFixture} from "./helpers/ZetherTaxFixture.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IConfidentialWrappedToken} from "../../src/confidential/IConfidentialToken.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {IZetherTaxToken} from "../../src/zether/IZetherTaxToken.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {NormalZetherToken} from "../../src/zether/NormalZetherToken.sol";
import {WrappedZetherToken} from "../../src/zether/WrappedZetherToken.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";

/// PFS-0001, PFS-0002 (spec 2026-12-27-payment-from-state.md) on `tok`, a `BUNDLE` token of any Zether kind: every leg of every
/// transfer entry leaves its `entryRef` at the `pendingSeq` its credit produced, and the reference leads to the sender and
/// the counter; a credit of another origin leaves 0. UNAUDITED.
abstract contract ZetherCreditIndexSuite is ZetherFixture {
    uint256 private constant PK = 0x51647;

    /// `alice`'s acc balance.
    uint256 internal bal;

    struct Credit {
        ZetherTypes.UA ua;
        uint64 seq;
        bytes32 ref;
    }

    Credit[] private credits;

    /// `v` credited to `u` by a shield (a wrapped kind: a wrap-shield).
    function _shieldTo(User memory u, uint256 v) internal virtual;

    /// The payment number `counter` of `alice` landed and credited `to` in that order, each its next credit.
    function _landed(uint256 counter, User[] memory to, uint64[] memory before) internal {
        bytes32 ref = _ref(tok, alice, counter);
        (bytes32 from, uint64 c) = tok.entryOrigin(ref);
        assertEq(from, ZetherTypes.UA.unwrap(alice.ua), "the sender");
        assertEq(c, counter, "the counter before the payment");
        assertEq(tok.sendCounter(alice.ua), counter + 1);
        bytes memory r = tok.transferEntry(ref);
        for (uint256 j; j < to.length; ++j) {
            uint64 seq = tok.accountState(to[j].ua).pendingSeq;
            assertEq(seq, before[j] + 1, "control: credited once");
            assertEq(tok.creditAt(to[j].ua, seq), ref, "the credit's payment");
            assertEq(tok.creditAt(to[j].ua, seq + 1), 0, "no later credit");
            assertEq(_cut(r, 16 + 640 * j), to[j].y, "the leg is its own");
            credits.push(Credit(to[j].ua, seq, ref));
        }
    }

    /// Every credit of the test so far still answers its payment.
    function _allStand() internal view {
        for (uint256 i; i < credits.length; ++i) {
            Credit memory c = credits[i];
            assertEq(tok.creditAt(c.ua, c.seq), c.ref, "an earlier word");
        }
    }

    function _seqs(User[] memory to) internal view returns (uint64[] memory s) {
        s = new uint64[](to.length);
        for (uint256 j; j < to.length; ++j) {
            s[j] = tok.accountState(to[j].ua).pendingSeq;
        }
    }

    /// The envelope of a relayed call without its data, signed by `PK`'s address, no outer fee.
    function _envelope() private view returns (MetaTxLib.MetaTransaction memory m) {
        m.from = vm.addr(PK);
        m.nonce = tok.mtxNonce(MetaTxLib.pad(m.from), 0);
        m.validUntil = block.timestamp + 300;
        m.mode = MetaTxLib.MODE_RESTRICT_RELAYER | MetaTxLib.MODE_FEE_FIXED;
        m.relayer = relayer;
    }

    /// One payment of `alice` through the entry `sel`, direct or relayed: 10 to `bob`, and 7 to `carol` by a multi entry.
    function _send(bytes4 sel, bool relayed) internal {
        MetaTxLib.MetaTransaction memory m = _envelope();
        bytes32 b = relayed ? _addrBinding(tok, m) : bytes32(0);
        bool one = sel == IZetherToken.mtxConfidentialTransferSingle.selector;
        User[] memory to = new User[](one ? 1 : 2);
        uint256[] memory v = new uint256[](to.length);
        (to[0], v[0]) = (bob, 10);
        if (one) {
            Tx memory x = _proveTransfer(tok, alice, bob, 10, bal, _none(), b);
            IZetherToken.ZetherSingle memory s = _zSingle(x.payload, _none());
            m.data = abi.encodeWithSelector(sel, s, _namedAud(s), audCheck, x.proof);
        } else {
            (to[1], v[1]) = (carol, 7);
            ZetherTypes.TransferMode mode = sel == IZetherToken.mtxConfidentialTransferCompact.selector
                ? ZetherTypes.TransferMode.HASH
                : ZetherTypes.TransferMode.BUNDLE;
            Tx memory x = _proveMulti(tok, alice, to, v, bal, _none(), mode, b);
            IZetherToken.ZetherMulti memory s = _zMulti(x.payload, _none());
            m.data = abi.encodeWithSelector(sel, s, _namedAud(s), audCheck, x.proof);
        }
        uint64[] memory before = _seqs(to);
        uint256 counter = tok.sendCounter(alice.ua);
        if (relayed) {
            (uint8 w, bytes32 r, bytes32 q) = vm.sign(PK, MtxDigest.metaTx(address(tok), m));
            vm.prank(relayer);
            assertTrue(tok.executeMetaTransaction(m, abi.encodePacked(r, q, w)));
        } else {
            (bool ok, bytes memory ret) = address(tok).call(m.data);
            assertTrue(ok, "lands");
            assertEq(abi.decode(ret, (bytes32)), _ref(tok, alice, counter), "the entry's reference");
        }
        bal -= one ? 10 : 17;
        _landed(counter, to, before);
    }

    function test_creditIndex_everyEntry() public {
        _shieldTo(bob, 3);
        assertEq(tok.accountState(bob.ua).pendingSeq, 1, "control: credited");
        bytes4[3] memory sel = [
            IZetherToken.mtxConfidentialTransferSingle.selector,
            IZetherToken.mtxConfidentialTransfer.selector,
            IZetherToken.mtxConfidentialTransferCompact.selector
        ];
        for (uint256 i; i < 6; ++i) {
            _send(sel[i / 2], i % 2 == 1);
            if (i == 2) {
                _shieldTo(bob, 3); // between two payments
                tok.mtxRollOver(ZetherTypes.UA.unwrap(bob.ua), 1);
                _allStand();
            }
        }
        tok.mtxRollOver(ZetherTypes.UA.unwrap(bob.ua), 1);
        tok.mtxRollOver(ZetherTypes.UA.unwrap(carol.ua), 1);
        _allStand();
        assertEq(tok.accountState(bob.ua).pendingSeq, 8);
        for (uint64 s; s < 10; ++s) {
            bool shield = s == 1 || s == 5;
            assertEq(tok.creditAt(bob.ua, s) == 0, s == 0 || s == 9 || shield, "0: a shield's, or no credit");
        }
        (bytes32 from, uint64 c) = tok.entryOrigin(_ref(tok, alice, 6));
        assertEq(uint256(from) | c, 0, "an unknown reference");
    }

    /// `bob` from his key and the token's address alone, no log read: each credit's payment, its sender and counter, which hash to
    /// the reference, and the amount of the one leg under his key; in each stored form.
    function test_reads_recoverWithoutEvents() public {
        _shieldTo(bob, 3);
        _send(IZetherToken.mtxConfidentialTransferSingle.selector, false);
        _send(IZetherToken.mtxConfidentialTransfer.selector, true);
        _send(IZetherToken.mtxConfidentialTransferCompact.selector, false);
        uint64 n = tok.accountState(bob.ua).pendingSeq;
        assertEq(n, 4);
        assertEq(tok.creditAt(bob.ua, 1), 0, "the shield");
        (bytes32 payer_, uint64 amount,) = tok.shieldAt(bob.ua, 1);
        assertEq(payer_, MetaTxLib.pad(address(this)), "its payer");
        assertEq(amount, 3, "its amount");
        for (uint64 s = 2; s <= n; ++s) {
            bytes32 ref = tok.creditAt(bob.ua, s);
            (bytes32 from, uint64 c) = tok.entryOrigin(ref);
            assertEq(from, ZetherTypes.UA.unwrap(alice.ua), "the sender");
            User memory sender;
            sender.ua = ZetherTypes.UA.wrap(from);
            assertEq(_ref(tok, sender, c), ref, "they hash to the reference");
            assertEq(_openOwn(tok.transferEntry(ref), bob), 10, "the amount of his leg");
        }
    }

    function _openOwn(bytes memory r, User memory u) private view returns (uint256 v) {
        uint256 found;
        for (uint256 at = 16; at < r.length; at += 640) {
            if (ZetherTypes.UA.unwrap(ZetherTypes.toUA(_cut(r, at))) != ZetherTypes.UA.unwrap(u.ua)) continue;
            v = _decrypt(_cut(r, at + 128), _cut(r, at + 256), u.x, 100);
            ++found;
        }
        assertEq(found, 1, "one leg under the key");
    }

    function _cut(bytes memory r, uint256 at) private pure returns (bytes memory p) {
        p = new bytes(128);
        for (uint256 i; i < 128; ++i) {
            p[i] = r[at + i];
        }
    }

    /// An unshield takes a counter and credits nobody: no record under its reference.
    function test_entryOrigin_noneForAnUnshield() public {
        (bytes memory p, bytes memory proof) = _proveUnshield(tok, alice, 10, bal, address(0xB0C), _none(), 0);
        tok.mtxUnshield(_zBurn(p, _none()), 10, MetaTxLib.pad(address(0xB0C)), proof);
        assertEq(tok.sendCounter(alice.ua), 1, "control: it landed");
        (bytes32 from,) = tok.entryOrigin(_ref(tok, alice, 0));
        assertEq(from, 0, "no transfer");
    }
}

contract ZetherCreditIndexKind2Test is ZetherCreditIndexSuite {
    function setUp() public {
        _deploy(true);
        _fund(tok, alice, bal = 1000);
        tok.mtxRollOver(ZetherTypes.UA.unwrap(alice.ua), 1);
    }

    function _shieldTo(User memory u, uint256 v) internal override {
        _fund(tok, u, v);
    }
}

contract ZetherCreditIndexKind3Test is ZetherCreditIndexSuite {
    MockERC20 private usd = new MockERC20("USD", "USD", 6);

    function setUp() public {
        _stack();
        Catalogue.release(
            factory, IOpenFactory.TokenKind.WRAPPED_ZETHER, 1, _zenv(), type(WrappedZetherToken).creationCode
        );
        _users();
        IFactoryToken.TokenConfig memory c = _cfg(true, uint256(1) << 40);
        c.features = 1 << GovernanceBits.PAYABLE;
        (c.lockedFeatures, c.roles.minter) = (0, 0);
        c.legs = new IFactoryToken.Leg[](1);
        c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
        tok = NormalZetherToken(factory.createToken(IOpenFactory.TokenKind.WRAPPED_ZETHER, 1, abi.encode(c), "ci"));
        _shieldTo(alice, bal = 1000);
        tok.mtxRollOver(ZetherTypes.UA.unwrap(alice.ua), 1);
    }

    function _shieldTo(User memory u, uint256 v) internal override {
        usd.mint(address(this), v * SCALE);
        usd.approve(address(tok), v * SCALE);
        IConfidentialWrappedToken(address(tok)).mtxWrapShield(address(usd), v * SCALE, ZetherTypes.UA.unwrap(u.ua));
    }
}

/// Kinds 10 and 11: the same, and the taxed payment, direct and signed.
abstract contract ZetherCreditIndexTaxSuite is ZetherCreditIndexSuite, ZetherTaxFixture {
    function setUp() public override {
        super.setUp();
        bal = BAL;
    }

    function _public(NormalZetherToken t, address to, uint256 units)
        internal
        override(ZetherFixture, ZetherRegFixture)
    {
        super._public(t, to, units);
    }

    function _newToken(bool auditor, bytes32 s, uint256 maxShielded)
        internal
        override(ZetherFixture, ZetherRegFixture)
        returns (NormalZetherToken)
    {
        return super._newToken(auditor, s, maxShielded);
    }

    function _shieldTo(User memory u, uint256 v) internal override {
        _fund(tok, u, v);
    }

    function test_creditIndex_taxed() public {
        _floors(0, 5);
        _public(tok, payer, 1000);
        User[] memory to = new User[](3);
        (to[0], to[1], to[2]) = (bob, taxU, dave);
        for (uint256 i; i < 2; ++i) {
            Pay memory p = _payFee(100, 10, 5);
            uint64[] memory before = _seqs(to);
            if (i == 0) {
                _land(p, bal);
            } else {
                MetaTxLib.UAEnvelope memory e = _nEnv(0, 3);
                IZetherTaxToken.ZetherTaxPay memory t = _args(p);
                bytes memory cd = _named(e, t, _proof(t, p, bal, _uaBindingOf(tok, e)));
                vm.prank(relayer);
                (bool ok,) = address(tok).call(cd);
                assertTrue(ok, "lands");
            }
            bal -= 115;
            _landed(i, to, before);
            assertEq(_x().taxedEntry(_ref(tok, alice, i)).taxClass, 1);
        }
        _send(IZetherToken.mtxConfidentialTransferSingle.selector, false);
        _allStand();
        IZetherTaxToken.TaxedEntry memory want;
        (want.fromUA, want.sendCounter) = (aId, 2);
        assertEq(
            abi.encode(_x().taxedEntry(_ref(tok, alice, 2))), abi.encode(want), "no taxed payment: its origin alone"
        );
    }
}

contract ZetherCreditIndexKind10Test is ZetherCreditIndexTaxSuite {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract ZetherCreditIndexKind11Test is ZetherCreditIndexTaxSuite {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}
