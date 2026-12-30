// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {WrappedToken} from "../../../src/metatx/WrappedToken.sol";
import {WrappedZetherToken} from "../../../src/zether/WrappedZetherToken.sol";
import {Catalogue} from "../../helpers/Catalogue.sol";
import {MockERC20} from "../../helpers/Mocks.sol";
import {IZetherSecondAuditor} from "../../../src/zether/IZetherSecondAuditor.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {NormalZetherToken} from "../../../src/zether/NormalZetherToken.sol";
import {ZetherTypes} from "../../../src/zether/ZetherTypes.sol";
import {EnvKit} from "../../helpers/EnvKit.sol";
import {nid} from "../../helpers/Ids.sol";
import {h, n} from "../../metatx/NamedEntry.t.sol";
import {T_G1, T_LEG, T_MULTI, ZetherNamedBase, multiJson, typedDigest} from "../ZetherTyped.t.sol";
import {ZetherKeys} from "./ZetherKeys.sol";
import {ZetherSecondAuditorProver} from "./ZetherSecondAuditorProver.sol";

/// The signed overload alone, so `abi.encodeCall` can name it.
interface ISecondSigned {
    function mtxConfidentialTransferSecondAuditor(
        MetaTxLib.UAEnvelope calldata e,
        IZetherToken.ZetherMulti calldata t,
        IZetherSecondAuditor.ZetherSecondAuditorArgs calldata a,
        bytes calldata proof,
        IUARegistry.UASig calldata auth
    ) external returns (bytes32);
}

/// @notice Transfers with a second auditor C (spec 2026-12-27-second-auditor) on the fixture's stack: `chloe` is C, registered;
///         `alice` pays from `acc`. A payment is a question (`Ask`), its call, then its proof by the test prover, so a test can
///         change one thing on either side of the proof. UNAUDITED.
abstract contract ZetherSecondAuditorFixture is ZetherNamedBase {
    uint256 internal constant X_C = 0xC410E;
    uint256 internal constant BAL = 100_000;
    uint8 internal constant BIT = 32;
    bytes32 internal constant PAY = keccak256("the reference's commitment");

    ZetherSecondAuditorProver internal prover2;
    User internal chloe;
    bytes32 internal cId;
    bytes32 internal uid;
    mapping(uint256 => User) private payees;
    MockERC20 internal usd;

    /// Kind 2 or 3: a kind 3 token's units are a 1:1 wrap of `usd`.
    function _kind() internal pure virtual returns (IOpenFactory.TokenKind) {
        return IOpenFactory.TokenKind.NORMAL_ZETHER;
    }

    function _wrapped() private pure returns (bool) {
        return _kind() == IOpenFactory.TokenKind.WRAPPED_ZETHER;
    }

    struct Ask {
        User[] to;
        uint256[] v;
        uint256 bal;
        bytes32 ben;
        bytes32 c; // C's UA and the key of its copies
        bytes yC;
        bytes32 payId;
        uint8 mode;
        bytes32 binding;
    }

    struct Call {
        IZetherToken.ZetherMulti t;
        IZetherSecondAuditor.ZetherSecondAuditorArgs a;
        bytes proof;
        uint256 s;
    }

    function _second() internal {
        _stack();
        if (_wrapped()) {
            usd = new MockERC20("USD", "USD", 6);
            Catalogue.release(factory, _kind(), 1, _zenv(), type(WrappedZetherToken).creationCode);
        }
        prover2 = new ZetherSecondAuditorProver();
        _users();
        chloe = _user(X_C, address(0xC4));
        cId = ZetherTypes.UA.unwrap(chloe.ua);
        _ids();
    }

    function _public(NormalZetherToken t, address to, uint256 units) internal override {
        if (!_wrapped()) return super._public(t, to, units);
        usd.mint(address(this), units);
        usd.approve(address(t), units);
        WrappedToken(payable(address(t))).wrap(address(usd), units);
        if (to != address(this)) t.transfer(to, units);
        minted[address(t)] += units;
    }

    /// Of `_kind()`, auditor mode `m` (a key unless `NONE`), disclosure mode `d`, bit 32 this contract's; `alice` with `BAL` in
    /// `acc`.
    function _token(uint8 m, uint8 d, uint256 minDecoy_) internal returns (NormalZetherToken t) {
        (aMode, dMode, minDecoy) = (m, d, minDecoy_);
        IFactoryToken.TokenConfig memory c = _cfg(m != 0, uint256(1) << 40);
        if (_wrapped()) {
            (c.features, c.roles.minter) = (1 << GovernanceBits.PAYABLE, 0);
            c.legs = new IFactoryToken.Leg[](1);
            c.legs[0] = IFactoryToken.Leg(address(usd), 1, 1);
        }
        if (m != 0) c.features |= uint256(1) << BIT;
        (c.admin, c.lockedFeatures) = (nid(address(this)), 0);
        t = NormalZetherToken(factory.createToken(_kind(), 1, abi.encode(c), keccak256(abi.encode(m, d, minDecoy_))));
        uid = EnvKit.codeUidOf(address(t));
        if (m != 0) IGovernance(address(t)).grantRole(BIT, nid(address(this)), uid);
        _fund(t, alice, BAL);
        t.mtxRollOver(aId, 1);
    }

    /// `m` payees (bob, carol, then registered as asked), 10 + j units to payee `j`, C `chloe`, no reference, record mode `mode`.
    function _ask(uint256 m, uint8 mode) internal returns (Ask memory q) {
        q.to = new User[](m);
        q.v = new uint256[](m);
        for (uint256 j; j < m; ++j) {
            q.to[j] = j == 0 ? bob : j == 1 ? carol : _payee(j);
            q.v[j] = 10 + j;
        }
        (q.bal, q.c, q.yC, q.mode) = (BAL, cId, chloe.y, mode);
    }

    function _payee(uint256 j) internal returns (User memory) {
        if (payees[j].x == 0) payees[j] = _user(0xF00 + j, address(uint160(0xF000 + j)));
        return payees[j];
    }

    /// The call of `q` on `tok` without its proof: the token's auditor and its copies as the fixture's switches say.
    function _bare(Ask memory q) internal view returns (Call memory k) {
        IZetherToken.AccountState memory st = tok.accountState(alice.ua);
        k.s = uint256(keccak256(abi.encode(alice.x, st.sendCounter, q.v, address(tok), "second"))) % ver.groupOrder();
        bytes memory p = _multiPayload(tok, alice, q.to, q.v, k.s, st);
        if (q.mode == 0) p = bytes.concat(p, _memo(q.to.length));
        k.t = _zMulti(p, ZetherTypes.UA.wrap(q.ben));
        k.a.cAud2 = new IZetherToken.G1[](q.to.length);
        for (uint256 j; j < q.to.length; ++j) {
            (bytes memory c, bytes memory d) = prover.audCopy(ver, q.yC, q.v[j], _tAud(k.s, j));
            (k.a.cAud2[j], k.t.legs[j].dAud) = (_zPoint(c, 0), _zPoint(d, 0));
        }
        (k.a.auditorUA, k.a.auditorCheck) = (_namedAud(k.t), audCheck);
        (k.a.secondAuditorUA, k.a.payId, k.a.recordMode) = (q.c, q.payId, q.mode);
    }

    /// `k`'s proof for the statement the token builds for it.
    function _prove(Ask memory q, Call memory k) internal view returns (bytes memory) {
        uint256 b = q.bal - q.to.length * decoyFee - (q.ben == 0 ? 0 : tok.confidentialFee());
        return prover2.proveTransferMulti(
            ver, tok.transferSecondAuditorStatement(k.t, k.a, q.binding), _multiWitness(alice.x, k.s, q.v, b)
        );
    }

    function _made(Ask memory q) internal view returns (Call memory k) {
        k = _bare(q);
        k.proof = _prove(q, k);
    }

    function _send(Call memory k) internal returns (bytes32) {
        return tok.mtxConfidentialTransferSecondAuditor(k.t, k.a, k.proof);
    }

    /// `UAZetherTransferSecondAuditor` as a client hashes it.
    function _signedDigest(MetaTxLib.UAEnvelope memory e, Call memory k) internal view returns (bytes32) {
        string memory own = string.concat(
            ',"secondAuditorUA":',
            h(k.a.secondAuditorUA),
            ',"payId":',
            h(k.a.payId),
            ',"recordMode":',
            n(k.a.recordMode)
        );
        string memory m = string.concat(
            '"args":', multiJson(k.t), ',"auditorUA":', h(k.a.auditorUA), ',"auditorCheck":', n(k.a.auditorCheck), own
        );
        return typedDigest(
            address(tok),
            "UAZetherTransferSecondAuditor",
            string.concat(
                '{"name":"from","type":"bytes32"},{"name":"args","type":"ZetherMulti"},{"name":"auditorUA","type":"bytes32"},{"name":"auditorCheck","type":"uint8"},',
                '{"name":"secondAuditorUA","type":"bytes32"},{"name":"payId","type":"bytes32"},{"name":"recordMode","type":"uint8"},{"name":"proof","type":"bytes"}'
            ),
            string.concat(",", T_G1, ",", T_LEG, ",", T_MULTI),
            _msg(e.from, string.concat(m, ',"proof":"', vm.toString(k.proof), '"'), e)
        );
    }

    /// `C = [v]G + [x]D`: the holder of `x` reads `v`.
    function _reads(uint256 x, bytes memory c, bytes memory d, uint256 v) internal view returns (bool) {
        return keccak256(ver.g1Sub(c, ver.g1Mul(d, x))) == keccak256(ver.g1MulBase(v));
    }

    function _point(bytes memory b, uint256 i, uint256 from) internal pure returns (bytes memory) {
        return abi.encode(_zPoint(b, from + 128 * i));
    }
}
