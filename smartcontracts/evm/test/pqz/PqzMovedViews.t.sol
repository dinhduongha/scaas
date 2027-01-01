// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2} from "forge-std/console2.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {IConfidentialTax} from "../../src/regulated/IRegulatedToken.sol";
import {IConfidentialWrappedToken} from "../../src/confidential/IConfidentialToken.sol";
import {IPqzTaxedPayment} from "../../src/pqz/IPqzTaxedPayment.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {PqzCt} from "../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {WrappedPqzToken} from "../../src/pqz/WrappedPqzToken.sol";
import {IPqzPool} from "../../src/pqz/pool/IPqzPool.sol";
import {IPqzPoolTax} from "../../src/pqz/pool/IPqzPoolTax.sol";
import {
    PqzPoolDelivery,
    PqzPoolLink,
    PqzPoolLinkOpen,
    PqzPoolOutput,
    PqzPoolWithdraw,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "../../src/pqz/pool/PqzPoolTypes.sol";
import {noVerdict} from "./helpers/PqzVerdicts.sol";
import {PqzPoolTaxFixture} from "./pool/PqzPoolTaxFixture.sol";

/// The two overloads apart, so each has a `selector`.
interface IAmount {
    function verifyTransferAmount(bytes32, uint256, uint256, uint8, uint64, bytes calldata) external view returns (bool);
}

interface IAmountVerdict {
    function verifyTransferAmount(
        bytes32,
        uint256,
        uint256,
        uint8,
        uint64,
        bytes calldata,
        IPqzToken.PqzSignedVerdict calldata
    ) external view returns (bool);
}

/// @notice The built views that left a body module for a linked library behind the face's declared forwarder (the second
///         auditor's plan of 2026-12-27, "Built views move"): through the face, each has the selector, the answer and the
///         revert it had. A digest is `keccak256` over `(selector, success, return data)` of every call of a kind; the four
///         pinned values were read from commit `934e5f3d0`, where the modules held the bodies. Each view is called for an
///         answer, with an argument it refuses, and with its calldata cut to the selector. The design set. UNAUDITED.
abstract contract PqzMovedViews is PqzPoolTaxFixture {
    bytes32 private acc;
    uint256 private answers;
    uint256 private refusals;

    function _call(string memory what, bytes memory cd) private {
        (bool ok, bytes memory r) = address(tok).staticcall(cd);
        acc = keccak256(abi.encode(acc, bytes4(cd), ok, keccak256(r)));
        ok ? ++answers : ++refusals;
        console2.log(what, ok, r.length);
        console2.logBytes32(keccak256(r));
    }

    /// `cd` for an answer, `bad` for the view's own refusal, then the selector alone.
    function _view(string memory what, bytes memory cd, bytes memory bad) private {
        _call(what, cd);
        _call(what, bad);
        _call(what, _slice(cd, 0, 4));
    }

    /// A token of the plain `kind` (4 or 5) with a pool and the link, `alice` funded.
    function _plain(uint8 kind) internal {
        pLink = true;
        IFactoryToken.TokenConfig memory c = _cfg(uint256(1) << 40);
        (c.conf.pqzPool.mode, c.conf.pqzPool.maxFee, c.conf.pqzPool.auditorLink) = (1, 100, true);
        if (kind == 5) {
            _releaseWrapped();
            (c.features, c.lockedFeatures, c.roles.minter) = (_regCfg().features & 1, 0, 0);
            c.legs = new IFactoryToken.Leg[](1);
            c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
        }
        address t = factory.createToken(IOpenFactory.TokenKind(kind), 1, abi.encode(c), "moved");
        (tok, w) = (NormalPqzToken(t), WrappedPqzToken(payable(t)));
        delete pend[alice];
        delete accOf[alice];
        _shieldTo(alice, FUND);
    }

    /// A regulated token (12 or 13) with a pool, the link and the taxed payment.
    function _taxedToken() internal {
        pLink = true;
        _fresh("moved");
    }

    function _balance() private {
        IPqzToken.PqzTransferArgs memory a = _ts(_payloadFor(tok, alice, bob, 0, _out(3, true)));
        bytes4 s = NormalPqzToken.transferSingleStatement.selector;
        bytes memory good = abi.encodeWithSelector(s, a, aud, uint64(0), uint8(0), bytes32(uint256(7)));
        a.vTo = "short";
        _view("transferSingle", good, abi.encodeWithSelector(s, a, aud, uint64(0), uint8(0), bytes32(0)));

        IPqzToken.PqzMultiArgs memory m;
        (m.p, m.validUntilBlock, m.fromUA) = (tok.pqzAccount(alice, 0).pendingCount, block.number + 50, alice);
        (m.u, m.legs, m.vFrom) = (new bytes[](_groups(2, true)), new IPqzToken.PqzLeg[](2), _blob(40, PqzCt.V));
        for (uint256 i; i < m.u.length; ++i) {
            m.u[i] = _blob(41 + i, PqzCt.PK);
        }
        m.legs[0] = IPqzToken.PqzLeg(bob, _blob(51, PqzCt.V), _blob(52, PqzCt.V));
        m.legs[1] = IPqzToken.PqzLeg(carol, _blob(53, PqzCt.V), _blob(54, PqzCt.V));
        s = NormalPqzToken.transferStatement.selector;
        good = abi.encodeWithSelector(s, m, aud, uint64(0), uint8(0), bytes32(0));
        m.u = new bytes[](0);
        _view("transfer", good, abi.encodeWithSelector(s, m, aud, uint64(0), uint8(0), bytes32(0)));

        IPqzToken.PqzBurnArgs memory b;
        (b.p, b.validUntilBlock, b.fromUA) = (m.p, block.number + 50, alice);
        (b.u, b.vFrom) = (_blob(61, PqzCt.PK), _blob(62, PqzCt.V));
        IPqzToken.PqzBurnArgs memory x = abi.decode(abi.encode(b), (IPqzToken.PqzBurnArgs));
        x.u = "short";
        s = NormalPqzToken.burnStatement.selector;
        _view(
            "burn",
            abi.encodeWithSelector(s, b, uint256(5), bob, bytes32(uint256(9))),
            abi.encodeWithSelector(s, x, uint256(5), bob, bytes32(0))
        );
        if (_isWrapped()) {
            IConfidentialWrappedToken.Unwrap memory un = IConfidentialWrappedToken.Unwrap(address(usd), bob, 5, 1);
            s = WrappedPqzToken.unshieldUnwrapStatement.selector;
            _view(
                "unshieldUnwrap",
                abi.encodeWithSelector(s, b, un, bytes32(uint256(9))),
                abi.encodeWithSelector(s, x, un, bytes32(0))
            );
        }
    }

    function _disclosures() private {
        (bytes32 ref,) = _transfer(tok, alice, bob, 0, 5, true);
        _mockOp(3, 1);
        bytes4 s = NormalPqzToken.disclosureStatement.selector;
        for (uint8 k = 1; k < 3; ++k) {
            _call("disclosure", abi.encodeWithSelector(s, ref, uint256(0), uint256(5), k, uint64(0)));
        }
        _view(
            "disclosure",
            abi.encodeWithSelector(s, ref, uint256(0), uint256(5), uint8(0), uint64(0)),
            abi.encodeWithSelector(s, ref, uint256(3), uint256(5), uint8(0), uint64(0))
        );
        _verifies(IAmount.verifyTransferAmount.selector, ref, false);
        _verifies(IAmountVerdict.verifyTransferAmount.selector, ref, true);
    }

    function _verifies(bytes4 s, bytes32 ref, bool verdict) private {
        bytes memory good = verdict
            ? abi.encodeWithSelector(s, ref, uint256(0), uint256(5), uint8(0), uint64(0), PROOF, noVerdict())
            : abi.encodeWithSelector(s, ref, uint256(0), uint256(5), uint8(0), uint64(0), PROOF);
        bytes memory bad = verdict
            ? abi.encodeWithSelector(s, ref, uint256(0), uint256(5), uint8(0), uint64(9), PROOF, noVerdict())
            : abi.encodeWithSelector(s, ref, uint256(0), uint256(5), uint8(0), uint64(9), PROOF);
        _view("verifyTransferAmount", good, bad);
        _mockOp(3, 0);
        _call("verifyTransferAmount, refused", good);
        _mockOp(3, 1);
    }

    function _poolViews() private {
        IPqzPool p = _pool();
        (bytes32 sink,,) = p.poolSink();
        IPqzToken.PqzTransferArgs memory a = _ts(_payloadFor(tok, alice, sink, 0, _out(71, true)));
        PqzPoolDelivery memory d;
        bytes4 s = IPqzPool.poolDepositHiddenStatement.selector;
        bytes memory good = abi.encodeWithSelector(s, a, _c(72), d, bytes32(uint256(7)));
        d.kemScheme = 9;
        _view("poolDepositHidden", good, abi.encodeWithSelector(s, a, _c(72), d, bytes32(0)));

        PqzPoolWithdrawStepA memory sa = _sa(81, FEEB);
        s = IPqzPool.poolStepAStatement.selector;
        good = abi.encodeWithSelector(s, sa);
        sa.changeLeaf.w0 = type(uint256).max;
        _view("poolStepA", good, abi.encodeWithSelector(s, sa));

        PqzPoolWithdraw memory w1;
        sa = _sa(82, 0);
        (w1.chainUid, w1.token, w1.root, w1.nullifier) = (sa.chainUid, sa.token, sa.root, sa.nullifier);
        (w1.changeLeaf, w1.salt, w1.recipient, w1.amount) = (sa.changeLeaf, sa.salt, bob, 5);
        (w1.linkCommit, w1.validUntilBlock) = (sa.linkCommit, sa.validUntilBlock);
        s = IPqzPool.poolWithdrawStatement.selector;
        good = abi.encodeWithSelector(s, w1);
        w1.nullifier.w1 = type(uint256).max;
        _view("poolWithdraw", good, abi.encodeWithSelector(s, w1));

        PqzPoolWithdrawHidden memory h;
        (h.chainUid, h.token, h.root, h.nullifier) = (sa.chainUid, sa.token, sa.root, sa.nullifier);
        (h.changeLeaf, h.salt, h.recipient, h.validUntilBlock) = (sa.changeLeaf, sa.salt, bob, sa.validUntilBlock);
        (PqzPoolWithdrawStepB memory b, PqzPoolOutput memory o) = _landed();
        s = IPqzPool.poolWithdrawHiddenStatement.selector;
        good = abi.encodeWithSelector(s, h, o);
        h.root.w0 = type(uint256).max;
        _view("poolWithdrawHidden", good, abi.encodeWithSelector(s, h, o));

        s = IPqzPool.poolStepBStatement.selector;
        good = abi.encodeWithSelector(s, b, o);
        b.nullifier = _nf(99);
        _view("poolStepB", good, abi.encodeWithSelector(s, b, o));

        PqzPoolLink memory l = PqzPoolLink(_packed(_blob(91, PqzCt.PK)), _packed(_blob(92, PqzCt.V)));
        PqzPoolLinkOpen memory q;
        (q.chainUid, q.token, q.nullifier) = (_uid(), address(tok), _nf(83));
        (q.linkHash, q.validUntilBlock) = (keccak256(abi.encode(l)), uint64(block.number + 1));
        s = IPqzPool.poolLinkStatement.selector;
        good = abi.encodeWithSelector(s, q, l);
        q.nullifier = _nf(99);
        _view("poolLink", good, abi.encodeWithSelector(s, q, l));
    }

    /// Obligations 83 (no link yet) and 84 (linked) recorded; step B of 84.
    function _landed() private returns (PqzPoolWithdrawStepB memory b, PqzPoolOutput memory o) {
        _stepA(83, FEEB);
        _stepA(84, FEEB);
        _landLink(84);
        return _untaxed(84, true);
    }

    function _taxedViews() private {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, true, true, 9);
        bytes4 s = IPqzTaxedPayment.taxStatement.selector;
        bytes memory good = abi.encodeWithSelector(s, t, aud, uint64(0), uint8(0), bytes32(0));
        bytes32 ref = _tax().mtxConfidentialPayWithTax(t, aud, 0, 0, PROOF, _pqAuth(), "", noVerdict());
        t = _pay(false, true, true, 9);
        _call("tax, landed", good); // `p` no longer the account's
        good = abi.encodeWithSelector(s, t, aud, uint64(0), uint8(0), bytes32(uint256(7)));
        t.vNet = "short";
        _view("tax", good, abi.encodeWithSelector(s, t, aud, uint64(0), uint8(0), bytes32(0)));

        (address blob, IPqzTaxedPayment.TaxedBlobView memory v,) = _tax().taxedEntry(ref);
        assertTrue(v.other != address(0), "two blobs");
        s = IPqzTaxedPayment.taxedEntry.selector;
        _view("taxedEntry", abi.encodeWithSelector(s, ref), abi.encodeWithSelector(s, bytes32(uint256(1))));
        s = IPqzTaxedPayment.taxedBlob.selector;
        _view("taxedBlob", abi.encodeWithSelector(s, blob), abi.encodeWithSelector(s, address(this)));
        _call("taxedBlob, the fee's", abi.encodeWithSelector(s, v.other));

        Pay memory p = _pp(false, true, true, 84);
        s = IPqzPoolTax.poolPayWithTaxStatement.selector;
        good = abi.encodeWithSelector(s, p.b, p.o);
        p.b.nullifier = _nf(99);
        _view("poolPayWithTax", good, abi.encodeWithSelector(s, p.b, p.o));

        _call("confTaxClasses", abi.encodeWithSelector(IConfidentialTax.confTaxClasses.selector));
        _call("confMinAmt", abi.encodeWithSelector(IConfidentialTax.confMinAmt.selector));
        _call("confFeeFloors", abi.encodeWithSelector(IConfidentialTax.confFeeFloors.selector));
        _call("confTaxAccount", abi.encodeWithSelector(IConfidentialTax.confTaxAccount.selector));
        s = IConfidentialTax.confTaxClass.selector;
        _view("confTaxClass", abi.encodeWithSelector(s, uint8(1)), abi.encodeWithSelector(s, uint8(77)));
        s = IConfidentialTax.confTaxClassAt.selector;
        _view(
            "confTaxClassAt",
            abi.encodeWithSelector(s, uint8(2), uint16(1)),
            abi.encodeWithSelector(s, uint8(2), uint16(77))
        );
        s = IConfidentialTax.confMinAmtAt.selector;
        _view("confMinAmtAt", abi.encodeWithSelector(s, uint16(1)), abi.encodeWithSelector(s, uint16(77)));
        s = IConfidentialTax.confFeeFloorsAt.selector;
        _view("confFeeFloorsAt", abi.encodeWithSelector(s, uint16(1)), abi.encodeWithSelector(s, uint16(77)));
    }

    /// `n` calls answered and `x` refused, or a row is not the call it is meant to be.
    function _same(bool taxed, bytes32 want, uint256 n, uint256 x) internal {
        if (keccak256(bytes(PqzSet.NAME)) != keccak256("n2304-kmax4096")) vm.skip(true);
        _balance();
        _disclosures();
        _poolViews();
        if (taxed) _taxedViews();
        assertEq(answers, n, "the calls answered");
        assertEq(refusals, x, "the calls refused");
        assertEq(acc, want, "each moved view's answer and revert, as in its module");
    }
}

/// Kinds 4 and 12.
contract PqzMovedViewsNormalTest is PqzMovedViews {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function test_kind4() public {
        _plain(4);
        _same(false, 0xf0b86c746b7d2a3dbd7c23dd5ee2e47dbbb2c9cdefce4e8442ed8207fb7d829e, 18, 22);
    }

    function test_kind12() public {
        _taxedToken();
        _same(true, 0x62adec07e7650dadecc084651870d97a83e81554cd083e727dfb5cba6cb953de, 38, 32);
    }
}

/// Kinds 5 and 13: the wrapped pair, with `unshieldUnwrapStatement`.
contract PqzMovedViewsWrappedTest is PqzMovedViews {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }

    function test_kind5() public {
        _plain(5);
        _same(false, 0x5670451f3e32042755fbc124d06243d18bfc65183d61f8064b58bb8f69759473, 19, 24);
    }

    function test_kind13() public {
        _taxedToken();
        _same(true, 0xc9fab0d37aad75159749cea7501d64d5145d11c2437d5f66c666cde3ad73ff7b, 39, 34);
    }
}
