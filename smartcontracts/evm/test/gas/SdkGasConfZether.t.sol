// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {NormalZetherToken} from "../../src/zether/NormalZetherToken.sol";
import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IERC20MetaTx} from "../../src/metatx/IERC20MetaTx.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {IConfidentialWrappedToken} from "../../src/confidential/IConfidentialToken.sol";
import {typedDigest, burnJson, hexJson, T_G1, T_BURN, T_UNWRAP} from "../zether/ZetherTyped.t.sol";
import {n, a, h} from "../metatx/NamedEntry.t.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {nid} from "../helpers/Ids.sol";
import {EnvKit} from "../helpers/EnvKit.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {IGovernance} from "../../src/governance/IGovernance.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {ZetherKeys} from "../zether/helpers/ZetherKeys.sol";
import {SdkGasZetherBase} from "./SdkGasConfidential.t.sol";
import {IZetherSigned} from "../as/confidential/ZetherRegFixture.sol";

/// The enveloped (relayed) forms of the `zether` kind's confidential entries the SDK prepares (`entries/zether.rs`).
interface ISdkGasZether {
    function mtxShield(MetaTxLib.UAEnvelope calldata e, bytes32 toUA, uint256 amount, IUARegistry.UASig calldata auth)
        external
        returns (bytes memory);
    function mtxWrapShield(
        MetaTxLib.Envelope calldata e,
        address underlying,
        uint256 amountIn,
        bytes32 toUA,
        bytes calldata sig
    ) external returns (bytes memory);
    function mtxRollOver(MetaTxLib.UAEnvelope calldata e, bytes32 ua, uint256 n, IUARegistry.UASig calldata auth)
        external
        returns (bytes memory);
    function mtxRollOverBatch(
        MetaTxLib.UAEnvelope calldata e,
        ZetherTypes.UA[] calldata uas,
        IUARegistry.UASig calldata auth
    ) external returns (bytes memory);
    function mtxRollOverSigned(
        MetaTxLib.UAEnvelope calldata e,
        ZetherTypes.UA ua,
        uint64 expectedPendingSeq,
        uint64 validUntilBlock,
        IUARegistry.UASig calldata ownerSig,
        IUARegistry.UASig calldata auth
    ) external returns (bytes memory);
    function mtxSetRollOverMode(
        MetaTxLib.UAEnvelope calldata e,
        ZetherTypes.UA ua,
        ZetherTypes.RollOverMode mode,
        uint64 validUntilBlock,
        IUARegistry.UASig calldata ownerSig,
        IUARegistry.UASig calldata auth
    ) external returns (bytes memory);
    function mtxUnshield(
        MetaTxLib.UAEnvelope calldata e,
        IZetherToken.ZetherBurn calldata b,
        uint256 amount,
        bytes32 recipient,
        bytes calldata proof,
        IUARegistry.UASig calldata auth
    ) external returns (bytes memory);
    function mtxUnshieldUnwrap(
        MetaTxLib.UAEnvelope calldata e,
        IZetherToken.ZetherBurn calldata b,
        IConfidentialWrappedToken.Unwrap calldata x,
        bytes calldata proof,
        IUARegistry.UASig calldata auth
    ) external returns (bytes memory);
}

/// The `zether` kind's confidential base rows (scaas-sdk spec §13.3; Zether only, Zether ≠ PQZ): each entry's enveloped
/// form on the kind's Normal and Wrapped tokens, plain and regulated (`SdkGasKindBase`'s config: `KYC` with the deny mask,
/// every party attested, `TAX` at 10 %), relayed and signed by the reference signer (`payer`'s native key). The proofs are
/// real: the fixture's Solidity prover over the real BLS12-381 verifier, each bound to the envelope it is measured with.
/// Each token's state before a row: `payer` holds public units (and, on a Wrapped, the leg `usd` approved); `alice` holds
/// `Z_BAL` units in `acc` (shielded, rolled over), the sender of the transfers and unshields; `dave` holds one pending entry
/// and an empty `acc`, the account of the roll-overs and the mode change (the first roll-over: `acc` written the first
/// time); `bob`, the receiver of the transfers and shields, holds nothing (a first write), as does `SG_PAYEE`, the unshield's
/// recipient. G2: the derived reference signer (`SdkGasZetherBase`) holds `payer`'s public units
/// and signs the envelope (the transfer's builder too, `_auth`) in its run. `mtxRollOverSigned` and `mtxSetRollOverMode` are
/// measured in their enveloped form (`UARollOverSigned`, `UASetRollOverMode`: the owner's Schnorr signature and the
/// envelope's), a superset of the owner-only form (`ZetherRollOver`) the SDK also prepares; `mtxRollOver` rolls the
/// account's one pending ciphertext (Zether's `n` changes nothing). I1 part 2 (owner 2026-11-19, P3: at the bounds): the
/// counted rows (`test_sdkGas_zetherConfCounted…`), `mtxConfidentialTransfer` and `…Compact` at 1, 2, 4, 8 and 16 legs (the
/// contract's bound; `alice` pays 10 to the first, the others decoys of 0, every recipient holding nothing) and
/// `mtxRollOverBatch` at 1, 2, 4 and 8 accounts. Every roll-over is an account's first, after a received payment (`_zPay`).
abstract contract SdkGasConfZetherBase is SdkGasZetherBase {
    uint256 internal constant Z_BAL = 500;
    uint256 internal constant Z_LEGS = 16;
    uint256 internal constant Z_ACCTS = 8;
    /// the counted rows' recipients and accounts
    User[] internal zTo;
    User[] internal zRoll;
    /// the counted rows are measured (`_zRows`), on the Normal (1) or the Wrapped (2) token only
    uint256 internal zCounted;
    /// the tokens have an auditor list and the payments name an auditor of it (`_zAuditedRows`)
    bool internal zAudited;
    uint256 internal constant Z_LISTED = 0x63a37d32de25c85eafe97a566343e5cae9bf7b957229c247f3ab2c8dc20b1c5a; // m/12381/60/1/7

    function setUp() public virtual override {
        super.setUp();
        sgPk = PAYER_PK; // the fixture's transfer builders sign by `payer`
        for (uint256 i; i < Z_LEGS; ++i) {
            zTo.push(_user(0xD00 + i, address(uint160(0xE00 + i))));
        }
        for (uint256 i; i < Z_ACCTS; ++i) {
            zRoll.push(_user(0xD80 + i, address(uint160(0xE80 + i))));
        }
    }

    // ------------------------------------------------------------------ fixture

    /// The ledger token the Wrapped of the unwrap's row wraps (`_zLegToken`), 0 for `usd`: a leg with a UA ledger pays a derived UA, the
    /// dearer payee, where an ERC-20 pays a native address alone.
    address internal zLeg;

    /// A Wrapped of a plain Normal of the kind, funded as `_zPrep` funds one; `tok` is it.
    function _zLegToken(bool reg) internal returns (address t) {
        zLeg = _sgCreate(false, false, address(0), keccak256(abi.encode("sgz-leg", reg)));
        t = _sgCreate(true, reg, zLeg, keccak256(abi.encode("sgz-leg-w", reg)));
        _zPrep(t, true);
    }

    /// `units` public units of `t` to `to`: a mint, or a 1:1 wrap of `usd` (`zLeg` where set) on a Wrapped.
    function _zPub(address t, bool wrapped, address to, uint256 units) internal {
        if (!wrapped) return _public(NormalZetherToken(t), to, units);
        address leg = zLeg == address(0) ? address(usd) : zLeg;
        if (zLeg == address(0)) usd.mint(address(this), units);
        else _public(NormalZetherToken(zLeg), address(this), units);
        IERC20MetaTx(leg).approve(t, units);
        WrappedToken(payable(t)).wrap(leg, units);
        if (to != address(this)) WrappedToken(payable(t)).transfer(to, units);
    }

    function _zPrep(address t, bool wrapped) internal {
        tok = NormalZetherToken(t); // the fixture's builders read `tok`
        _zPub(t, wrapped, payer, 1e10);
        if (wrapped) {
            usd.mint(payer, 1e10);
            vm.prank(payer);
            usd.approve(t, type(uint256).max);
            sgLeg = address(usd); // A6: `_sgHold` wraps it
        }
        _zPub(t, wrapped, address(this), (Z_BAL + 20) * SCALE);
        tok.mtxShield(aId, Z_BAL);
        tok.mtxRollOver(aId, 1);
        tok.mtxShield(dId, 20);
        if (zCounted != 0) {
            _zPub(t, wrapped, address(this), Z_ACCTS * 20 * SCALE);
            for (uint256 i; i < Z_ACCTS; ++i) {
                tok.mtxShield(ZetherTypes.UA.unwrap(zRoll[i].ua), 20);
            }
        }
    }

    function _zAttest(bool reg) internal {
        if (reg) {
            address[6] memory ps = [payer, SG_PAYEE, SG_TAX_TO, SG_RELAYER, SG_FEE_TO, address(this)];
            for (uint256 i; i < ps.length; ++i) {
                _sgAttest(nid(ps[i]));
            }
            _sgAttest(aId);
            _sgAttest(bId);
            _sgAttest(dId);
            _sgAttest(UAKinds.uaOf(sgUaKind, sgUaKey)); // G2: the derived reference signer
            _sgAttest(_sgPayeeUa());
            for (uint256 i; i < Z_LEGS; ++i) {
                _sgAttest(ZetherTypes.UA.unwrap(zTo[i].ua));
            }
            for (uint256 i; i < Z_ACCTS; ++i) {
                _sgAttest(ZetherTypes.UA.unwrap(zRoll[i].ua));
            }
        }
    }

    function _zRows(bool reg) internal {
        _zAttest(reg);
        for (uint256 w; w < 2; ++w) {
            if (zCounted != 0 && zCounted != w + 1) continue;
            bool wrapped = w == 1;
            string memory v = wrapped ? (reg ? "wrapped_reg" : "wrapped") : (reg ? "normal_reg" : "normal");
            address t =
                _sgCreate(wrapped, reg, wrapped ? address(usd) : address(0), keccak256(abi.encode("sgz", w, reg)));
            _zPrep(t, wrapped);
            bytes32 from = _sgFrom();
            if (zCounted != 0) {
                uint256[] memory legs = new uint256[](5);
                (legs[0], legs[1], legs[2], legs[3], legs[4]) = (1, 2, 4, 8, Z_LEGS);
                // P4 (owner 2026-11-19): the per-leg rise grows with the legs, the chord holds; on the compact
                // form the first leg's rise is the largest (its memo), the chord below the 2-leg point: the worst slope's
                // line, about 606,000 above the largest count, the excess pinned and stated
                _bothN("zether", "mtxConfidentialTransfer", v, t, from, _zMultiFull, legs);
                sgLineLoose = true;
                _bothN("zether", "mtxConfidentialTransferCompact", v, t, from, _zMultiCompact, legs);
                sgLineLoose = false;
                uint256[] memory accts = new uint256[](4);
                (accts[0], accts[1], accts[2], accts[3]) = (1, 2, 4, Z_ACCTS);
                _zPay(zRoll);
                _bothN("zether", "mtxRollOverBatch", v, t, from, _zRollBatch, accts);
                continue;
            }
            _both("zether", "mtxShield", v, t, from, _zShield);
            _both("zether", "mtxConfidentialTransferSingle", v, t, from, _zTransferSingle);
            _both("zether", "mtxUnshield", v, t, from, _zUnshield);
            _both("zether", "mtxSetRollOverMode", v, t, from, _zSetMode);
            if (wrapped) {
                _both("zether", "mtxWrapShield", v, t, from, _zWrapShield);
                address tl = _zLegToken(reg);
                _both("zether", "mtxUnshieldUnwrap", v, tl, from, _zUnwrap);
                (tok, zLeg) = (NormalZetherToken(t), address(0));
            }
            User[] memory to = new User[](1);
            to[0] = dave;
            _zPay(to);
            _both("zether", "mtxRollOver", v, t, from, _zRoll);
            _both("zether", "mtxRollOverSigned", v, t, from, _zRollSigned);
        }
    }

    /// The audited variant: the direct transfers of a token with a shared auditor and an auditor list, naming a listed auditor
    /// under the recipients' check (ABS-0008, ABS-0015: its UA and the flag recorded, two slots; every recipient resolved through its
    /// group). The auditor's copy is five points a leg inline, zero words without one: eight slots a leg.
    function _zAuditedRows(bool reg, bool wrapped) internal {
        zAudited = true;
        _zAttest(reg);
        string memory v = wrapped ? (reg ? "wrapped_reg" : "wrapped") : (reg ? "normal_reg" : "normal");
        address t = _sgCreate(wrapped, reg, wrapped ? address(usd) : address(0), keccak256(abi.encode("sgz-aud", v)));
        _zPrep(t, wrapped);
        _zList(EnvKit.codeUidOf(t));
        bytes32 from = _sgFrom();
        _both("zether", "mtxConfidentialTransferSingle_audited", v, t, from, _zTransferSingle);
        uint256[] memory legs = new uint256[](5);
        (legs[0], legs[1], legs[2], legs[3], legs[4]) = (1, 2, 4, 8, Z_LEGS);
        sgLineLoose = true;
        _bothN("zether", "mtxConfidentialTransfer_audited", v, t, from, _zMultiFull, legs);
        _bothN("zether", "mtxConfidentialTransferCompact_audited", v, t, from, _zMultiCompact, legs);
        sgLineLoose = false;
    }

    /// A second auditor on `tok`'s list, the auditor of group 7, and every recipient of the rows in that group.
    function _zList(bytes32 u) internal {
        IGovernance(address(tok)).grantRole(GovernanceBits.AUDITOR, nid(address(this)), u);
        tok.enrolAuditorKey(ZetherKeys.pub(Z_LISTED, bls), _listPop(tok, Z_LISTED), u);
        bytes32 a = _uaOfKey(Z_LISTED);
        tok.setGroupAuditor(7, a, u);
        tok.setUaAuditorGroup(bId, 7, u);
        for (uint256 i; i < Z_LEGS; ++i) {
            tok.setUaAuditorGroup(ZetherTypes.UA.unwrap(zTo[i].ua), 7, u);
        }
        _nameAuditor(Z_LISTED, 2);
        (uint8 level, bytes32 theirs) = tok.auditorOf(bId);
        assertTrue(
            level == 1 && theirs == a && a != _uaOfKey(X_AUD), "the recipients' auditor is the listed one, by group"
        );
    }

    function _sgCfg(bool reg) internal view override returns (IFactoryToken.TokenConfig memory c) {
        if (!zAudited) return super._sgCfg(reg);
        c = reg ? _regCfg(true, uint256(1) << 40) : _cfg(true, uint256(1) << 40);
        c.features |= uint256(1) << GovernanceBits.AUDITOR;
        (c.admin, c.lockedFeatures, c.grantDelay) = (nid(address(this)), 0, 0);
    }

    /// `alice` pays 20 to each of `to`, landed: what waits there then has both points set, so their first roll-over writes both
    /// of `acc` (a shield alone leaves the second point zero, and the roll-over writes zero words over zero words).
    function _zPay(User[] memory to) internal {
        (IZetherToken.ZetherMulti memory x, bytes memory pr) = this.zPayment(to);
        tok.mtxConfidentialTransfer(x, _namedAud(x), 0, pr);
        for (uint256 i; i < to.length; ++i) {
            IZetherToken.AccountState memory st = tok.accountState(to[i].ua);
            assertTrue(
                st.accSeq == 0 && keccak256(st.pendingD) != keccak256(new bytes(st.pendingD.length)),
                "paid, never rolled"
            );
        }
    }

    /// `_zPay`'s proof in a call frame of its own (`zMultiCd`).
    function zPayment(User[] memory to) external view returns (IZetherToken.ZetherMulti memory x, bytes memory proof) {
        uint256[] memory vs = new uint256[](to.length);
        for (uint256 i; i < vs.length; ++i) {
            vs[i] = 20;
        }
        Tx memory y = _proveMulti(tok, alice, to, vs, Z_BAL, _none(), _defaultForm(tok));
        return (_zMulti(y.payload, _none()), y.proof);
    }

    /// G2: the fixture's envelope signature (the transfer's builder) by the derived reference signer in its run.
    function _auth(MetaTxLib.UAEnvelope memory e, bytes32 d, bool bad)
        internal
        view
        override
        returns (IUARegistry.UASig memory)
    {
        return sgKind != 0 && !bad ? _sgUaSig(d) : super._auth(e, d, bad);
    }

    function _sgPaidPrep(uint256, uint256 fee) internal override {
        decoyFee = fee;
    }

    /// The two multi transfers' second count, plain (`audited` false) or with the auditor's copy, on the token `_zPrep` left.
    function _zPaidRows(bool wrapped, bool audited) internal {
        zAudited = audited;
        string memory v = wrapped ? "wrapped" : "normal";
        address t = _sgCreate(wrapped, false, wrapped ? address(usd) : address(0), keccak256(abi.encode("sgz-paid", v)));
        _zPrep(t, wrapped);
        if (audited) _zList(EnvKit.codeUidOf(t));
        for (uint256 i; i < 2; ++i) {
            PaidRow memory r = PaidRow({
                kind: "zether",
                entry: string.concat(
                    i == 0 ? "mtxConfidentialTransfer" : "mtxConfidentialTransferCompact", audited ? "_audited" : ""
                ),
                variant: v,
                c: t,
                from: _sgFrom(),
                top: Z_LEGS,
                low: 1
            });
            _sgPaidLegs(r, i == 0 ? _zMultiFull : _zMultiCompact);
        }
    }

    /// The inline entry on a token whose every transfer is compact, `zether_mtxConfidentialTransfer[_audited]_state_hash_n<legs>`: it stores
    /// what the compact entry stores, so the SDK quotes it by that entry's row.
    function _zHash(bool audited) internal {
        zAudited = audited;
        dMode = 1;
        address t = _sgCreate(false, false, address(0), "sgz-hash");
        _zPrep(t, false);
        if (audited) _zList(EnvKit.codeUidOf(t));
        for (uint256 i; i < 2; ++i) {
            uint256 s = vm.snapshotState();
            (sgCount, sgCountTag) = (i == 0 ? 1 : Z_LEGS, "-");
            string memory k =
                string.concat("zether_mtxConfidentialTransfer", audited ? "_audited" : "", "_state_hash_n");
            _measure(string.concat(k, vm.toString(sgCount)), t, _zMultiFull(t, 0));
            vm.revertToState(s);
        }
    }

    // ------------------------------------------------------------------ the entries' calldata

    function _zShield(address c, uint256 nonce) internal view returns (bytes memory) {
        uint256 amt = _amt(10);
        bytes32 d = _sgNamed(c, "UAShield(bytes32 from,bytes32 toUA,uint256 amount,", abi.encode(bId, amt), nonce);
        return abi.encodeCall(ISdkGasZether.mtxShield, (_sgE(nonce), bId, amt, _sgUaSig(d)));
    }

    function _zWrapShield(address c, uint256 nonce) internal view returns (bytes memory) {
        uint256 amt = 10 * SCALE;
        bytes32 d = _sgNamed(
            c,
            "WrapShield(address from,address underlying,uint256 amountIn,bytes32 toUA,",
            abi.encode(address(usd), amt, bId),
            nonce
        );
        return abi.encodeCall(ISdkGasZether.mtxWrapShield, (_sgAddrE(nonce), address(usd), amt, bId, _sgSign(sgPk, d)));
    }

    function _zTransferSingle(address, uint256 nonce) internal view returns (bytes memory) {
        return _signedCall(2, _sgE(nonce), Z_BAL, false);
    }

    function _zUnshield(address c, uint256 nonce) internal view returns (bytes memory) {
        MetaTxLib.UAEnvelope memory e = _sgE(nonce);
        (uint256 amt, bytes32 rcpt) = (_amt(10), _sgPayeeUa()); // the dearer payee: its entry and the ledger's pool
        (bytes memory pl, bytes memory pr) =
            _proveUnshieldTo(tok, alice, amt, Z_BAL, rcpt, _none(), _uaBindingOf(tok, e));
        IZetherToken.ZetherBurn memory b = _zBurn(pl, _none());
        bytes32 d = _zUnshieldDigest(c, e, b, amt, rcpt, pr);
        return abi.encodeCall(ISdkGasZether.mtxUnshield, (e, b, amt, rcpt, pr, _sgUaSig(d)));
    }

    function _zUnshieldDigest(
        address c,
        MetaTxLib.UAEnvelope memory e,
        IZetherToken.ZetherBurn memory b,
        uint256 amt,
        bytes32 rcpt,
        bytes memory pr
    ) internal view returns (bytes32) {
        string memory op = string.concat(
            '"args":', burnJson(b), ',"amount":', n(amt), ',"recipient":', h(rcpt), ',"proof":', hexJson(pr)
        );
        return typedDigest(
            c,
            "UAZetherUnshield",
            string.concat(
                F_UA,
                ',{"name":"args","type":"ZetherBurn"},{"name":"amount","type":"uint256"},{"name":"recipient","type":"bytes32"},{"name":"proof","type":"bytes"}'
            ),
            string.concat(",", T_G1, ",", T_BURN),
            _msg(e.from, op, e)
        );
    }

    /// `minOut` 0: the regulated variant's tax lowers the payout; the leg pays `amount · SCALE` less it.
    function _zUnwrap(address c, uint256 nonce) internal view returns (bytes memory) {
        MetaTxLib.UAEnvelope memory e = _sgE(nonce);
        IConfidentialWrappedToken.Unwrap memory x = IConfidentialWrappedToken.Unwrap(zLeg, _sgPayeeUa(), _amt(10), 0);
        IZetherToken.ZetherBurn memory b = _zBurn(_unshieldPayload(tok, alice), _none());
        bytes memory pr = _proveU(
            alice,
            stm.unshieldUnwrapStatement(c, b, x.amount, x.recipient, x.underlying, x.minOut, _uaBindingOf(tok, e)),
            x.amount,
            Z_BAL,
            _none(),
            tok
        );
        return abi.encodeCall(ISdkGasZether.mtxUnshieldUnwrap, (e, b, x, pr, _sgUaSig(_zUnwrapDigest(c, e, b, x, pr))));
    }

    function _zUnwrapDigest(
        address c,
        MetaTxLib.UAEnvelope memory e,
        IZetherToken.ZetherBurn memory b,
        IConfidentialWrappedToken.Unwrap memory x,
        bytes memory pr
    ) internal view returns (bytes32) {
        string memory uw = string.concat(
            '{"underlying":',
            a(x.underlying),
            ',"recipient":',
            h(x.recipient),
            ',"amount":',
            n(x.amount),
            ',"minOut":',
            n(x.minOut),
            "}"
        );
        return typedDigest(
            c,
            "UAZetherUnshieldUnwrap",
            string.concat(
                F_UA,
                ',{"name":"args","type":"ZetherBurn"},{"name":"unwrap","type":"Unwrap"},{"name":"proof","type":"bytes"}'
            ),
            string.concat(",", T_G1, ",", T_UNWRAP, ",", T_BURN),
            _msg(e.from, string.concat('"args":', burnJson(b), ',"unwrap":', uw, ',"proof":', hexJson(pr)), e)
        );
    }

    /// `alice`'s multi transfer to the first `_sgN(1)` of `zTo` (10 to the first, decoys of 0), bound to the envelope; the
    /// token's default form, or COMPACT.
    function _zMultiOf(bool compact, uint256 nonce) internal view returns (bytes memory) {
        return this.zMultiCd(compact, nonce, _sgN(1));
    }

    /// `_zMultiOf`'s body in a call frame of its own: the prover's memory freed on return (a run proves dozens of legs).
    function zMultiCd(bool compact, uint256 nonce, uint256 m) external view returns (bytes memory) {
        MetaTxLib.UAEnvelope memory e = _sgE(nonce);
        User[] memory to = new User[](m);
        uint256[] memory vs = new uint256[](m);
        for (uint256 i; i < m; ++i) {
            to[i] = zTo[i];
        }
        vs[0] = 10;
        Tx memory y = _proveMulti(
            tok,
            alice,
            to,
            vs,
            Z_BAL,
            _none(),
            compact ? ZetherTypes.TransferMode.HASH : _defaultForm(tok),
            _uaBindingOf(tok, e)
        );
        IZetherToken.ZetherMulti memory x = _zMulti(y.payload, _none());
        IUARegistry.UASig memory s = _auth(e, _multiDigest(compact, e, x, y.proof), false);
        return compact
            ? abi.encodeCall(IZetherSigned.mtxConfidentialTransferCompact, (e, x, _namedAud(x), audCheck, y.proof, s))
            : abi.encodeCall(IZetherSigned.mtxConfidentialTransfer, (e, x, _namedAud(x), audCheck, y.proof, s));
    }

    function _zMultiFull(address, uint256 nonce) internal view returns (bytes memory) {
        return _zMultiOf(false, nonce);
    }

    function _zMultiCompact(address, uint256 nonce) internal view returns (bytes memory) {
        return _zMultiOf(true, nonce);
    }

    /// The roll-over of the first `_sgN(1)` accounts of `zRoll`.
    function _zRollBatch(address c, uint256 nonce) internal view returns (bytes memory) {
        uint256 m = _sgN(1);
        ZetherTypes.UA[] memory uas = new ZetherTypes.UA[](m);
        bytes32[] memory ids = new bytes32[](m);
        for (uint256 i; i < m; ++i) {
            (uas[i], ids[i]) = (zRoll[i].ua, ZetherTypes.UA.unwrap(zRoll[i].ua));
        }
        bytes32 d = _sgNamed(
            c, "UARollOverBatch(bytes32 from,bytes32[] uas,", abi.encode(keccak256(abi.encodePacked(ids))), nonce
        );
        return abi.encodeCall(ISdkGasZether.mtxRollOverBatch, (_sgE(nonce), uas, _sgUaSig(d)));
    }

    function _zRoll(address c, uint256 nonce) internal view returns (bytes memory) {
        bytes32 d = _sgNamed(c, "UARollOver(bytes32 from,bytes32 ua,uint256 n,", abi.encode(dId, uint256(1)), nonce);
        return abi.encodeCall(ISdkGasZether.mtxRollOver, (_sgE(nonce), dId, 1, _sgUaSig(d)));
    }

    function _zRollSigned(address c, uint256 nonce) internal view returns (bytes memory) {
        IZetherToken.AccountState memory st = tok.accountState(dave.ua);
        uint64 until = uint64(block.number + 10);
        IUARegistry.UASig memory o = _ownerAuth(dave, _rollOverDigest(tok, dave.ua, st.accSeq, st.pendingSeq, until));
        bytes32 d = _sgNamed(
            c,
            "UARollOverSigned(bytes32 from,bytes32 ua,uint64 expectedPendingSeq,uint64 validUntilBlock,",
            abi.encode(dId, st.pendingSeq, until),
            nonce
        );
        return
            abi.encodeCall(
                ISdkGasZether.mtxRollOverSigned, (_sgE(nonce), dave.ua, st.pendingSeq, until, o, _sgUaSig(d))
            );
    }

    function _zSetMode(address c, uint256 nonce) internal view returns (bytes memory) {
        uint64 until = uint64(block.number + 10);
        IUARegistry.UASig memory o =
            _ownerAuth(dave, _setModeDigest(tok, dave.ua, 1, tok.accountState(dave.ua).modeNonce, until));
        bytes32 d = _sgNamed(
            c,
            "UASetRollOverMode(bytes32 from,bytes32 ua,uint8 rollOverMode,uint64 validUntilBlock,",
            abi.encode(dId, uint8(1), until),
            nonce
        );
        return abi.encodeCall(
            ISdkGasZether.mtxSetRollOverMode,
            (_sgE(nonce), dave.ua, ZetherTypes.RollOverMode.OWNER_ONLY, until, o, _sgUaSig(d))
        );
    }
}

contract SdkGasConfZetherTest is SdkGasConfZetherBase {
    function test_sdkGas_zetherConf() public {
        _zRows(false);
    }

    function test_sdkGas_zetherConfRegulated() public {
        _zRows(true);
    }

    function test_sdkGas_zetherConfCounted() public {
        zCounted = 1;
        _zRows(false);
    }

    function test_sdkGas_zetherConfCountedWrapped() public {
        zCounted = 2;
        _zRows(false);
    }

    function test_sdkGas_zetherConfCountedRegulated() public {
        zCounted = 1;
        _zRows(true);
    }

    function test_sdkGas_zetherAudited() public {
        _zAuditedRows(false, false);
    }

    function test_sdkGas_zetherAuditedWrapped() public {
        _zAuditedRows(false, true);
    }

    function test_sdkGas_zetherAuditedRegulated() public {
        _zAuditedRows(true, false);
    }

    function test_sdkGas_zetherAuditedRegulatedWrapped() public {
        _zAuditedRows(true, true);
    }

    function test_sdkGas_zetherPaidLegs() public {
        _zPaidRows(false, false);
    }

    function test_sdkGas_zetherPaidLegsWrapped() public {
        _zPaidRows(true, false);
    }

    function test_sdkGas_zetherPaidLegsAudited() public {
        _zPaidRows(false, true);
    }

    function test_sdkGas_zetherPaidLegsAuditedWrapped() public {
        _zPaidRows(true, true);
    }

    function test_sdkGas_zetherHash() public {
        _zHash(false);
    }

    function test_sdkGas_zetherHashAudited() public {
        _zHash(true);
    }

    function test_sdkGas_zetherConfCountedRegulatedWrapped() public {
        zCounted = 2;
        _zRows(true);
    }
}
