// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzTaxFixture} from "../../as/confidential/PqzTaxFixture.sol";
import {PqzFixture} from "../helpers/PqzFixture.sol";
import {GovernanceBits} from "../../../src/governance/GovernanceBits.sol";
import {PQZ_UID} from "../helpers/PqzRegistryBase.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {nid} from "../../helpers/Ids.sol";
import {PoolSinkKey} from "../../../script/pqz/PoolSinkKey.sol";
import {IFactoryToken} from "../../../src/factory/IFactoryToken.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {IPqzPoolTax} from "../../../src/pqz/pool/IPqzPoolTax.sol";
import {
    PqzPoolDigest,
    PqzPoolLink,
    PqzPoolLinkOpen,
    PqzPoolOutput,
    PqzPoolPayWithTax,
    PqzPoolStepARecord,
    PqzPoolTaxOutput,
    PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepB
} from "../../../src/pqz/pool/PqzPoolTypes.sol";

/// @notice `PqzTaxFixture`'s tokens with a pool (spec 2026-12-22-pqz-pool-taxed-payment.md §4, §7): a step A over the empty
///         tree's root records the obligation to `bob`, the taxed step B splits it. The forms are `(S, F, A)`; the expected
///         statement and blobs are assembled here from the arguments, never by the library. Op 9 and op 17 answer 1 unless a
///         test changes it, op 13 a fixed node. UNAUDITED.
abstract contract PqzPoolTaxFixture is PqzTaxFixture {
    /// The call and the parts it was made of in 64-bit lanes, in the statement's order: `u_pay`, `u_fee`, then `v` and `v_a` of
    /// the payee's, the tax account's and the fee payee's leg.
    struct Pay {
        PqzPoolPayWithTax b;
        PqzPoolTaxOutput o;
        bytes[8] raw;
    }

    uint64 internal constant FEEB = 7;
    bytes32 internal feeTo = nid(address(0xFEE));
    uint8 internal pMatrix; // the next token's `hashMatrix`
    bool internal pLink; // the next token's `auditorLink`
    bool internal audBit; // the next token's feature `AUDITOR`

    function setUp() public virtual override {
        if (!PqzSet.HAS_POOL) vm.skip(true);
        poolSink = PoolSinkKey.write(PQZ_UID);
        super.setUp();
        _mockOp(9, 1);
        _mockOp(17, 1);
        PqzPoolDigest memory d = _c(0xD);
        vm.mockCall(PQZ, abi.encodePacked(uint8(13)), abi.encode(d, d));
    }

    function _stack() internal virtual override(PqzFixture) {
        super._stack();
        _mockPoolSelftest(PqzSet.POOL_SELFTEST);
    }

    function _taxCfg() internal view virtual override returns (IFactoryToken.TokenConfig memory c) {
        c = super._taxCfg();
        (c.conf.pqzPool.mode, c.conf.pqzPool.maxFee, c.conf.pqzPool.hashMatrix) = (1, 100, pMatrix);
        c.conf.pqzPool.auditorLink = pLink;
        if (audBit) c.features |= uint256(1) << GovernanceBits.AUDITOR;
    }

    function _pool() internal view returns (IPqzPool) {
        return IPqzPool(address(tok));
    }

    function _ptax() internal view returns (IPqzPoolTax) {
        return IPqzPoolTax(address(tok));
    }

    /// A canonical digest from `seed`.
    function _c(uint256 seed) internal pure returns (PqzPoolDigest memory) {
        return abi.decode(_blob(seed + 0xC0, 64), (PqzPoolDigest));
    }

    function _nf(uint256 seed) internal pure returns (PqzPoolDigest memory) {
        return _c(seed * 3 + 1);
    }

    // ------------------------------------------------------------------ step A

    function _sa(uint256 seed, uint64 feeB) internal view returns (PqzPoolWithdrawStepA memory w) {
        (PqzPoolDigest[30] memory roots, uint64 n) = _pool().poolRoots();
        (w.chainUid, w.token, w.root) = (_uid(), address(tok), roots[(n - 1) % 30]);
        (w.nullifier, w.changeLeaf, w.cw) = (_nf(seed), _c(seed * 3 + 2), _c(seed * 3 + 3));
        (w.salt, w.recipient, w.wMemo, w.feeB) = (SALT, bob, "memo", feeB);
        w.validUntilBlock = uint64(block.number + 50);
        if (pLink) w.linkCommit = _c(0x11);
    }

    /// The obligation `seed` to `bob` recorded by the untaxed built step A.
    function _stepA(uint256 seed, uint64 feeB) internal {
        PqzPoolWithdrawStepA memory w = _sa(seed, feeB);
        IPqzToken.PqzSignedVerdict memory v = _verdictAt(_pool().poolStepAStatement(w), _pool().poolPsid());
        _pool().mtxPoolWithdrawStepA(w, PROOF, v);
        assertFalse(_consumed(seed));
    }

    /// The auditor link of obligation `seed`.
    function _landLink(uint256 seed) internal {
        PqzPoolLink memory l = PqzPoolLink(_packed(_blob(1, PqzCt.PK)), _packed(_blob(2, PqzCt.V)));
        PqzPoolLinkOpen memory o;
        (o.chainUid, o.token, o.nullifier) = (_uid(), address(tok), _nf(seed));
        (o.linkHash, o.validUntilBlock) = (keccak256(abi.encode(l)), uint64(block.number + 1));
        _mockOp(14, 1);
        _pool().mtxPoolLink(o, l, PROOF, noVerdict());
    }

    function _consumed(uint256 seed) internal view returns (bool) {
        return _pool().poolStepA(_nf(seed)).consumed;
    }

    // ------------------------------------------------------------------ the taxed step B

    /// The taxed step B of obligation `seed` in class 1 of the form `(s, f, a)` at the parties' current key versions; no
    /// envelope, no reference, no relayer.
    function _pp(bool s, bool f, bool a_, uint256 seed) internal view returns (Pay memory p) {
        PqzPoolPayWithTax memory b = p.b;
        (b.chainUid, b.token, b.nullifier, b.salt) = (_uid(), address(tok), _nf(seed), bytes16(uint128(seed + 1)));
        (b.taxAccount, b.taxClass, b.payId) = (carol, 1, PAY_ID);
        (b.taxRateLo, b.taxRateHi, b.minAmt) = (80_000, 80_000, 10);
        (b.payeeKeyVersion, b.taxKeyVersion) = (_ver(bob), _ver(carol));
        b.validUntilBlock = uint64(block.number + 50);
        if (_pool().poolStepA(b.nullifier).feeB != 0) b.feeRecipient = feeTo;
        if (f) (b.feePayee, b.feeRateLo, b.feeKeyVersion) = (feeUA, 10_000, _ver(feeUA));
        bool own = f && (s || (a_ && PqzSet.S_AUD < 3));
        for (uint256 i; i < 8; ++i) {
            bool on = i == 0 || (i == 1 ? own : (i & 1 == 0 || a_) && (i < 6 || f));
            if (on) p.raw[i] = _blob(seed * 1000 + i, i < 2 ? PqzCt.PK : PqzCt.V);
        }
        _pack(p);
        if (!s) return p;
        (p.o.openingPayee, p.o.openingTax) = (_opening(seed + 20), _opening(seed + 30));
        if (a_) p.o.openingAuditor = _opening(seed + 40);
        if (f) p.o.openingFee = _opening(seed + 50);
        if (f && a_) p.o.openingFeeAuditor = _opening(seed + 60);
        _hashOpenings(p);
    }

    function _pack(Pay memory p) internal pure {
        PqzPoolTaxOutput memory o = p.o;
        (o.uPay, o.uFee) = (_packed(p.raw[0]), _packed(p.raw[1]));
        (o.vNet, o.vNetAuditor) = (_packed(p.raw[2]), _packed(p.raw[3]));
        (o.vTax, o.vTaxAuditor) = (_packed(p.raw[4]), _packed(p.raw[5]));
        (o.vFee, o.vFeeAuditor) = (_packed(p.raw[6]), _packed(p.raw[7]));
    }

    function _hashOpenings(Pay memory p) internal pure {
        p.b.openingsHash = keccak256(
            abi.encode(p.o.openingPayee, p.o.openingTax, p.o.openingAuditor, p.o.openingFee, p.o.openingFeeAuditor)
        );
    }

    function _envs(Pay memory p, bool e0, bool e1) internal {
        _kem(e0 ? bob : bytes32(0), 3, keccak256("kem0"));
        _kem(e1 ? carol : bytes32(0), 4, keccak256("kem1"));
        if (e0) (p.o.envPayee, p.o.envPayeeKemVersion) = (_blob(901, 1_680), 3);
        if (e1) (p.o.envTax, p.o.envTaxKemVersion) = (_blob(902, 1_680), 4);
    }

    /// The verifier's verdict over `st` naming `psid` (empty on a `PRECOMPILE` token).
    function _verdictAt(bytes memory st, bytes32 psid) internal view returns (IPqzToken.PqzSignedVerdict memory) {
        if (tok.pqzVerifyConfig().pqzVerifyMode != PqzCore.OFFCHAIN) return noVerdict();
        return _signTax(st, psid);
    }

    function _landP(Pay memory p) internal returns (bytes32) {
        IPqzToken.PqzSignedVerdict memory v =
            _verdictAt(_ptax().poolPayWithTaxStatement(p.b, p.o), _ptax().poolTaxPsid());
        _ptax().mtxPoolPayWithTax(p.b, p.o, PROOF, v);
        return _entry(p.b.nullifier);
    }

    function _entry(PqzPoolDigest memory nf) internal view returns (bytes32) {
        return keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", PQZ_UID, address(tok), nf));
    }

    /// The payment is refused with `err` before the proof and nothing of the token moved, the obligation least of all.
    function _refusedP(Pay memory p, bytes memory err) internal {
        IPqzPoolTax x = _ptax();
        bytes32 before = _stateP(p.b.nullifier);
        vm.expectRevert(err);
        x.mtxPoolPayWithTax(p.b, p.o, PROOF, noVerdict());
        assertEq(_stateP(p.b.nullifier), before, "nothing moved");
    }

    function _stateP(PqzPoolDigest memory nf) internal view returns (bytes32) {
        return
            keccak256(abi.encode(_state(), _pool().poolStepA(nf), _pool().poolNullifier(nf), tok.balanceOf(feeToA())));
    }

    function feeToA() internal pure returns (address) {
        return address(0xFEE);
    }

    /// The untaxed step B of obligation `seed` on a token without the opening.
    function _untaxed(uint256 seed, bool a_)
        internal
        view
        returns (PqzPoolWithdrawStepB memory b, PqzPoolOutput memory o)
    {
        (b.chainUid, b.token, b.nullifier) = (_uid(), address(tok), _nf(seed));
        b.validUntilBlock = uint64(block.number + 50);
        if (_pool().poolStepA(b.nullifier).feeB != 0) b.feeRecipient = feeTo;
        (o.u, o.vRecipient) = (_packed(_blob(seed + 5000, PqzCt.PK)), _packed(_blob(seed + 5001, PqzCt.V)));
        if (a_) o.vAuditor = _packed(_blob(seed + 5002, PqzCt.V));
    }

    // ------------------------------------------------------------------ the expected bytes

    /// PPX-0014 of `p` on the token's stored state: the tag from its text, `π` read out of the built step B's statement, the
    /// record's `cw` and recipient, the block from the call, the keys from the registry.
    function _stRef(Pay memory p, bytes32 epochAud) internal view returns (bytes memory) {
        bytes memory pi = _slice(_pool().poolStepAStatement(_sa(1, 0)), 192, 48);
        PqzPoolStepARecord memory r = _pool().poolStepA(p.b.nullifier);
        bytes memory hd = abi.encode(_tagRef(p), _psidRef(), block.chainid, address(tok), PQZ_UID, _ctxRef(p.b));
        bytes memory b1 = abi.encode(
            r.recipient, p.b.taxAccount, p.b.feePayee, p.b.taxRateLo, p.b.taxFloor, p.b.taxRateHi, p.b.taxCap
        );
        bytes memory b2 = abi.encode(p.b.minAmt, p.b.feeRateLo, p.b.feeFloor, p.b.payId, _envRefP(p));
        bytes memory k = bytes.concat(_keyOf(r.recipient), _keyOf(p.b.taxAccount));
        if (p.b.feePayee != 0) k = bytes.concat(k, _keyOf(p.b.feePayee));
        if (epochAud != 0) k = bytes.concat(k, _keyOf(epochAud));
        for (uint256 i; i < 8; ++i) {
            k = bytes.concat(k, p.raw[i]);
        }
        return bytes.concat(hd, pi, abi.encode(r.cw), b1, b2, k);
    }

    function _psidRef() internal view returns (bytes32) {
        return pMatrix == 0 ? PqzSet.PQZH_POOL_TAX_ID_MDS : PqzSet.PQZH_POOL_TAX_ID_P2;
    }

    function _tagRef(Pay memory p) internal pure returns (bytes32) {
        string memory f = p.b.feePayee == 0 ? "" : p.raw[1].length == 0 ? "-FEE" : "-FEE2";
        return keccak256(
            bytes(
                string.concat("SCAAS-PQZ-OP-POOL-NOTE-OUT-TAX", f, "-A0C0L0U", p.raw[3].length == 0 ? "0" : "1", "-V1")
            )
        );
    }

    string internal constant PAY_TYPE =
        "PqzPoolPayWithTax(bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes16 salt,bytes32 taxAccount,bytes32 feePayee,uint64 payeeKeyVersion,uint64 taxKeyVersion,uint64 feeKeyVersion,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock)PqzPoolDigest(uint256 w0,uint256 w1)";

    /// `ctx`: forge's own EIP-712 over the struct's ABI form.
    function _ctxRef(PqzPoolPayWithTax memory b) internal pure returns (bytes32) {
        return vm.eip712HashStruct(PAY_TYPE, abi.encode(b));
    }

    function _envRefP(Pay memory p) internal pure returns (bytes32) {
        if (p.o.sealedRef.length != 0) return keccak256(bytes.concat(hex"0102", p.o.sealedRef));
        (bool e0, bool e1) = (p.o.envPayee.length != 0, p.o.envTax.length != 0);
        if (!e0 && !e1) return 0;
        return keccak256(
            bytes.concat(
                e0 && e1 ? bytes1(0x02) : bytes1(0x01),
                e0 ? bytes.concat(hex"00", p.o.envPayee, bytes8(p.o.envPayeeKemVersion)) : bytes(""),
                e1 ? bytes.concat(hex"01", p.o.envTax, bytes8(p.o.envTaxKemVersion)) : bytes("")
            )
        );
    }

    /// PPX-0043's `R` and main blob, and the fee blob, the tails the registry's current key versions.
    function _rRefP(Pay memory p) internal pure returns (bytes memory r) {
        PqzPoolTaxOutput memory o = p.o;
        r = bytes.concat(p.b.salt, o.uPay, o.vNet, o.vNetAuditor, bytes32(0), o.vTax, o.vTaxAuditor, p.b.taxAccount);
        if (p.b.feePayee != 0 && o.uFee.length == 0) r = bytes.concat(r, o.vFee, o.vFeeAuditor, p.b.feePayee);
        r = bytes.concat(
            r,
            p.b.payId,
            bytes.concat(bytes4(p.b.taxRateLo), bytes8(p.b.taxFloor), bytes4(p.b.taxRateHi), bytes8(p.b.taxCap)),
            bytes.concat(bytes8(p.b.minAmt), bytes4(p.b.feeRateLo), bytes8(p.b.feeFloor)),
            o.envPayee.length == 0 ? bytes("") : bytes.concat(o.envPayee, bytes8(o.envPayeeKemVersion)),
            o.envTax.length == 0 ? bytes("") : bytes.concat(o.envTax, bytes8(o.envTaxKemVersion)),
            o.sealedRef
        );
    }

    function _mainRefP(Pay memory p, bytes32 payee) internal view returns (bytes memory m) {
        PqzPoolTaxOutput memory o = p.o;
        bytes memory kv = abi.encodePacked(_ver(payee), _ver(p.b.taxAccount));
        if (p.b.feePayee != 0 && o.uFee.length == 0) kv = abi.encodePacked(kv, _ver(p.b.feePayee));
        if (o.vNetAuditor.length != 0) kv = abi.encodePacked(kv, _ver(aud));
        m = bytes.concat(
            _rRefP(p),
            bytes.concat(_openRefOr(o.openingPayee), _openRefOr(o.openingTax), _openRefOr(o.openingAuditor)),
            bytes32(0),
            kv,
            _originRefP(p),
            bytes1(uint8(kv.length / 8))
        );
        _putPayee(m, p, payee);
    }

    /// The payee's UA in its place after `salt`, `u_pay` and the payee's leg.
    function _putPayee(bytes memory m, Pay memory p, bytes32 payee) internal pure {
        uint256 at = 48 + p.o.uPay.length + p.o.vNet.length + p.o.vNetAuditor.length;
        assembly ("memory-safe") { mstore(add(m, at), payee) }
    }

    function _feeRefP(Pay memory p) internal view returns (bytes memory) {
        PqzPoolTaxOutput memory o = p.o;
        bytes memory kv = abi.encodePacked(_ver(p.b.feePayee));
        if (o.vFeeAuditor.length != 0) kv = abi.encodePacked(kv, _ver(aud));
        return bytes.concat(
            bytes.concat(o.uFee, o.vFee, o.vFeeAuditor, p.b.feePayee),
            _openRefOr(o.openingFee),
            _openRefOr(o.openingFeeAuditor),
            kv,
            _originRefP(p),
            bytes1(uint8(kv.length / 8))
        );
    }

    /// PFS-0003: the origin in both blobs of a pool payment, its nullifier.
    function _originRefP(Pay memory p) internal pure returns (bytes memory) {
        return abi.encodePacked(p.b.nullifier.w0, p.b.nullifier.w1, uint8(2));
    }
}
