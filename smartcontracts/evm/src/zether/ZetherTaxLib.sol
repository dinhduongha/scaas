// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ENV_ZETHER_POOL, ENV_ZETHER_TAX, ENV_ZETHER_POOL_TAX} from "../factory/IFactoryToken.sol";
import {SigCheck} from "../common/SigCheck.sol";
import {IUARegistry} from "../ua/IUARegistry.sol";
import {IRegulatedToken} from "../regulated/IRegulatedToken.sol";
import {IZetherToken} from "./IZetherToken.sol";
import {IZetherTaxToken} from "./IZetherTaxToken.sol";
import {IZetherTaxVerifier} from "./ZetherTaxVerifier.sol";
import {ZetherTypes} from "./ZetherTypes.sol";
import {ZetherLib} from "./ZetherLib.sol";

/// @title The taxed payment from the confidential balance (spec 2026-12-22-zether-taxed-payment.md §5; kinds 10 and 11): the
///        release's env check, the statement and its view, the typed struct.
/// @notice **UNAUDITED.** Linked external library, reached by `DELEGATECALL` as `ZetherLib` is (CTR-ZTH-0094): a forwarded
///         function reads its arguments as the token got them and the `ZetherLib.Env` from the call's tail, and the state it
///         touches is the token's `scaas.zether`. It adds no condition on gas, on a block limit or on a width (ZTX-0030).
library ZetherTaxLib {
    /// @dev ZTX-0010; both pinned by `vectors/zether/tax_ids.json`.
    bytes32 internal constant PSID_TAX = keccak256("scaas/zether/sigma-bullets/bls12-381/n64-n64/v3/tax");
    bytes32 internal constant OP_TAX = keccak256("SCAAS-ZETHER-OP-TRANSFER-TAX-V1/HASH");
    /// @dev The role view of the pool's taxed verifier (ZTX-0025), which the balance's does not declare.
    bytes4 internal constant ROLE_POOL = bytes4(keccak256("taxRolePool()"));

    /// @dev The registry's payment KEM family of an envelope's key (`zether-pool`) and an envelope's length.
    uint8 internal constant KEM_FAMILY = 1;
    uint256 internal constant ENVELOPE_BYTES = 1680;

    bytes32 internal constant TH_TAX_PAY = keccak256(
        "ZetherTaxPay(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,G1 yFrom,G1 dOut,G1 cDeb,bytes sealedMemo,ZetherLeg net,ZetherLeg tax,ZetherLeg relayFee,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes envelopePayee,uint64 kemVersionPayee,bytes envelopeTax,uint64 kemVersionTax)G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)ZetherLeg(G1 yTo,G1 cOut,G1 cAud,G1 dAud)"
    );
    bytes32 internal constant UA_PAY_WITH_TAX_TYPEHASH = keccak256(
        "UAZetherPayWithTax(bytes32 from,ZetherTaxPay args,bytes proof,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)ZetherLeg(G1 yTo,G1 cOut,G1 cAud,G1 dAud)ZetherTaxPay(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,G1 yFrom,G1 dOut,G1 cDeb,bytes sealedMemo,ZetherLeg net,ZetherLeg tax,ZetherLeg relayFee,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes envelopePayee,uint64 kemVersionPayee,bytes envelopeTax,uint64 kemVersionTax)"
    );

    // ------------------------------------------------------------------ the release (ZTX-0025)

    /// @notice A taxed release's env: six dependencies with position 4 zero (no pool) or seven with it. Positions 0 to 3 (0
    ///         to 4 with the pool) are `ZetherLib.validateEnv`'s, unchanged; position 5 is the balance's taxed verifier and
    ///         position 6 the pool's, two contracts of ZTX-0010's id, each in its role by a view that only it answers.
    function validateEnv(address[] calldata d, bool hedera, address registry) public view {
        uint256 n = d.length;
        if (n != 6 && n != 7) revert IZetherToken.BadInit();
        bool pool = d[ENV_ZETHER_POOL] != address(0);
        if (pool != (n == 7)) revert IZetherToken.BadInit();
        ZetherLib.validateEnv(d[:pool ? ENV_ZETHER_TAX : ENV_ZETHER_POOL], hedera, registry);
        _role(d[ENV_ZETHER_TAX], IZetherTaxVerifier.taxRoleBalance.selector, ROLE_POOL);
        if (!pool) return;
        if (d[ENV_ZETHER_TAX] == d[ENV_ZETHER_POOL_TAX]) revert IZetherToken.BadInit();
        _role(d[ENV_ZETHER_POOL_TAX], ROLE_POOL, IZetherTaxVerifier.taxRoleBalance.selector);
    }

    function _role(address v, bytes4 own, bytes4 other) private view {
        if (
            !SigCheck.isContract(v) || !ZetherLib._answers(v, own) || ZetherLib._answers(v, other)
                || IZetherTaxVerifier(v).proofSystemIdTax() != PSID_TAX
        ) revert IZetherToken.BadInit();
    }

    // ------------------------------------------------------------------ the statement (ZTX-0011)

    /// @notice The statement view's body. Forwarded: the view's arguments as the token got them, then its `Env`, whose
    ///         binding the argument replaces.
    function taxStatement(IZetherTaxToken.ZetherTaxPay calldata t, bytes32 envelopeBinding)
        public
        view
        returns (bytes memory)
    {
        ZetherLib.Env memory e = ZetherLib.envTail();
        (e.tag, e.binding) = (ZetherLib.tagOf(envelopeBinding), envelopeBinding);
        (ZetherLib.Ctx memory c, ZetherLib.Acct memory a, ZetherLib.Prepared memory pp) = _open(t, e);
        _prepare(c, a, pp, t);
        return pp.statement;
    }

    /// @dev The token's context, the sender's account, and ZTX-0022 step 1's expiry and counters.
    function _open(IZetherTaxToken.ZetherTaxPay calldata t, ZetherLib.Env memory e)
        private
        view
        returns (ZetherLib.Ctx memory c, ZetherLib.Acct memory a, ZetherLib.Prepared memory pp)
    {
        ZetherLib.ZetherStorage storage s = ZetherLib.$();
        c = ZetherLib.ctx(s, e);
        pp.from = ZetherLib.uaOf(t.yFrom);
        a = ZetherLib.acct(s.acct[pp.from], c.p);
        (pp.sendCounter, pp.validUntil) = ZetherLib._checkSeqs(a, t.accSeq, t.sendCounter, t.validUntilBlock);
    }

    /// @dev ZTX-0022 steps 3 to 5 in order (the parties and the auditor, the shapes, the public fee word), then the statement.
    function _prepare(
        ZetherLib.Ctx memory c,
        ZetherLib.Acct memory a,
        ZetherLib.Prepared memory pp,
        IZetherTaxToken.ZetherTaxPay calldata t
    ) private view {
        pp.to = _parties(c, pp.from, t);
        bytes memory ya = ZetherLib._auditorPoint(c, _audOff(t, pp.to.length), pp.to.length);
        if (t.sealedMemo.length != 1 + 40 * pp.to.length) revert IZetherToken.BadPayload(t.sealedMemo.length);
        (pp.salt, pp.memoHash) = (t.salt, keccak256(bytes.concat(t.salt, t.sealedMemo)));
        bytes32 envHash = _envHash(c, pp.to, t);
        pp.beneficiary = ZetherTypes.UA.wrap(t.beneficiaryUA);
        pp.fee = ZetherLib._innerFee(c, pp.beneficiary);
        if (pp.fee >> 64 != 0) revert IZetherToken.AmountOutOfRange(pp.fee, 1 << 64);
        bytes memory head = bytes.concat(ZetherLib._header(c, OP_TAX, PSID_TAX, a, pp, 0, 0), _block(pp.to, envHash, t));
        head = bytes.concat(head, abi.encode(t.yFrom), ya, a.accC, a.accD, abi.encode(t.dOut, t.cDeb));
        pp.statement =
            bytes.concat(head, abi.encode(t.net, t.tax), pp.to.length == 3 ? abi.encode(t.relayFee) : bytes(""));
    }

    /// @dev The fee leg is present iff its key is not `O`. Without one every other point of it is `O` and both fee words are
    ///      0 (`BadPayload`).
    function _feeLeg(IZetherTaxToken.ZetherTaxPay calldata t) internal pure returns (bool on) {
        on = !ZetherLib._isO(abi.encode(t.relayFee.yTo));
        if (!on && (!ZetherLib._isO(abi.encode(t.relayFee)) || t.feeRateLo != 0 || t.feeFloor != 0)) {
            revert IZetherToken.BadPayload(0);
        }
    }

    /// @dev ZTX-0022 step 3: the legs' UAs. The sender and each leg registered, pairwise distinct by name; on a token with an
    ///      auditor key no party's key is that key, whether or not this payment carries the copies: the comparison is with
    ///      the key in state, not with the statement's `Y_a`.
    function _parties(ZetherLib.Ctx memory c, ZetherTypes.UA from, IZetherTaxToken.ZetherTaxPay calldata t)
        private
        view
        returns (ZetherTypes.UA[] memory to)
    {
        to = new ZetherTypes.UA[](_feeLeg(t) ? 3 : 2);
        (to[0], to[1]) = (ZetherLib.uaOf(t.net.yTo), ZetherLib.uaOf(t.tax.yTo));
        if (to.length == 3) to[2] = ZetherLib.uaOf(t.relayFee.yTo);
        ZetherLib._requireRegistered(c, from);
        for (uint256 j; j < to.length; ++j) {
            ZetherLib._requireRegistered(c, to[j]);
            if (_same(to[j], from)) revert IZetherToken.SelfTransfer();
        }
        if (_same(to[0], to[1])) revert IRegulatedToken.TaxRecipientIsPayee();
        if (to.length == 3 && (_same(to[2], to[0]) || _same(to[2], to[1]))) {
            revert IZetherToken.DuplicateRecipient(to[2]);
        }
        if (c.auditorMode == ZetherTypes.AuditorMode.NONE) return to;
        ZetherTypes.UA key = ZetherTypes.toUA(c.auditorKey);
        bool party = _same(from, key);
        for (uint256 j; j < to.length; ++j) {
            party = party || _same(to[j], key);
        }
        if (party) revert IZetherToken.AuditorKeyAsParty();
    }

    function _same(ZetherTypes.UA a, ZetherTypes.UA b) private pure returns (bool) {
        return ZetherTypes.UA.unwrap(a) == ZetherTypes.UA.unwrap(b);
    }

    /// @dev Number of the legs with `C_aud_j = O` (the verifier then requires `D_aud_j = O` too).
    function _audOff(IZetherTaxToken.ZetherTaxPay calldata t, uint256 m) private pure returns (uint256 n) {
        if (ZetherLib._isO(abi.encode(t.net.cAud))) ++n;
        if (ZetherLib._isO(abi.encode(t.tax.cAud))) ++n;
        if (m == 3 && ZetherLib._isO(abi.encode(t.relayFee.cAud))) ++n;
    }

    /// @dev ZTX-0022 step 4 for the envelopes, then block word 11: 0 without one, else `keccak256(u8(n) ‖ (u8(role) ‖
    ///      envelope ‖ be8(kemVersion)) per present envelope, in role order)`.
    function _envHash(ZetherLib.Ctx memory c, ZetherTypes.UA[] memory to, IZetherTaxToken.ZetherTaxPay calldata t)
        private
        view
        returns (bytes32)
    {
        bytes memory e0 = _envelope(c, 0, to[0], t.payId, t.envelopePayee, t.kemVersionPayee);
        bytes memory e1 = _envelope(c, 1, to[1], t.payId, t.envelopeTax, t.kemVersionTax);
        uint8 n = (e0.length != 0 ? 1 : 0) + (e1.length != 0 ? 1 : 0);
        return n == 0 ? bytes32(0) : keccak256(bytes.concat(bytes1(n), e0, e1));
    }

    /// @dev One envelope's part of `envHash`, empty when absent.
    function _envelope(
        ZetherLib.Ctx memory c,
        uint8 role,
        ZetherTypes.UA ua,
        bytes32 payId,
        bytes calldata env,
        uint64 version
    ) private view returns (bytes memory) {
        if (env.length == 0) {
            if (version != 0) revert IZetherToken.BadPayload(0);
            return "";
        }
        if (env.length != ENVELOPE_BYTES) revert IZetherTaxToken.PayEnvelopeLength(role, env.length);
        if (payId == 0) revert IZetherTaxToken.PayEnvelopeWithoutPayId();
        (, bytes32 key,) = IUARegistry(c.registry).paymentKemAt(ZetherTypes.UA.unwrap(ua), KEM_FAMILY, version);
        if (key == 0) revert IZetherTaxToken.PayEnvelopeNoKey(ZetherTypes.UA.unwrap(ua), version);
        return bytes.concat(bytes1(role), env, bytes8(version));
    }

    /// @dev The rule block (12 words, PTX-0001's order), then the class word.
    function _block(ZetherTypes.UA[] memory to, bytes32 envHash, IZetherTaxToken.ZetherTaxPay calldata t)
        private
        pure
        returns (bytes memory)
    {
        return bytes.concat(
            abi.encode(to[0], to[1], to.length == 3 ? to[2] : ZetherTypes.UA.wrap(0)),
            abi.encode(t.taxRateLo, t.taxFloor, t.taxRateHi, t.taxCap, t.minAmt),
            abi.encode(t.feeRateLo, t.feeFloor, t.payId, envHash, t.taxClass)
        );
    }

    // ------------------------------------------------------------------ the typed struct (ZTX-0020, ZTX-0021)

    /// @notice EIP-712's `hashStruct` of the parameters.
    function hashTaxPay(IZetherTaxToken.ZetherTaxPay calldata t) internal pure returns (bytes32) {
        bytes memory a = abi.encode(TH_TAX_PAY, t.accSeq, t.sendCounter, t.validUntilBlock, t.salt, t.beneficiaryUA);
        a = bytes.concat(
            a,
            abi.encode(ZetherLib._hash(t.yFrom), ZetherLib._hash(t.dOut), ZetherLib._hash(t.cDeb)),
            abi.encode(keccak256(t.sealedMemo), _hashLeg(t.net), _hashLeg(t.tax), _hashLeg(t.relayFee))
        );
        a = bytes.concat(a, abi.encode(t.taxClass, t.taxRateLo, t.taxFloor, t.taxRateHi, t.taxCap, t.minAmt));
        return keccak256(
            bytes.concat(
                a,
                abi.encode(t.feeRateLo, t.feeFloor, t.payId),
                abi.encode(keccak256(t.envelopePayee), t.kemVersionPayee, keccak256(t.envelopeTax), t.kemVersionTax)
            )
        );
    }

    function _hashLeg(IZetherToken.ZetherLeg calldata l) private pure returns (bytes32) {
        return keccak256(
            abi.encode(
                ZetherLib.TH_LEG,
                ZetherLib._hash(l.yTo),
                ZetherLib._hash(l.cOut),
                ZetherLib._hash(l.cAud),
                ZetherLib._hash(l.dAud)
            )
        );
    }
}
