// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {noVerdict} from "./PqzVerdicts.sol";
import {PqzFixture} from "./PqzFixture.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IPqzSecondAuditor} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";

/// The signed overload alone, so `abi.encodeCall` can name it.
interface IPqzSecondAuditorSigned {
    function mtxConfidentialTransferSecondAuditor(
        MetaTxLib.UAEnvelope calldata e,
        IPqzToken.PqzMultiArgs calldata t,
        IPqzSecondAuditor.PqzSecondAuditorArgs calldata a,
        bytes calldata proof,
        IUARegistry.UASig calldata pqzAuth,
        bytes calldata accHint,
        IUARegistry.UASig calldata auth,
        IPqzToken.PqzSignedVerdict calldata pqzVerdict
    ) external returns (bytes32);
}

/// @notice The client of a PQZ transfer with a second auditor C (op 18): the payment's fields from filler ciphertexts, and the
///         statement, the record and the digest it computes itself (SAU-0022, SAU-0023, SAU-0031, SAU-0038). UNAUDITED.
abstract contract PqzSecondAuditorKit is PqzFixture {
    uint8 internal constant HASH = 0; // `ZetherTypes.TransferMode`
    uint8 internal constant FULL = 1;
    bytes internal constant P18 = hex"c0de18";
    bytes32 internal cAud; // C
    bytes32[8] internal payee; // `bob` first

    struct Pay {
        IPqzToken.PqzMultiArgs t;
        IPqzSecondAuditor.PqzSecondAuditorArgs a;
    }

    /// C and eight payees, op 18's proof accepted.
    function _kit() internal {
        _mockOp(18, 1);
        cAud = _pqzUA(_pk(90), 90);
        payee[0] = bob;
        for (uint8 j = 1; j < 8; ++j) {
            payee[j] = _pqzUA(_pk(90 + j), 90 + j);
        }
    }

    function _second(address t) internal pure returns (IPqzSecondAuditor) {
        return IPqzSecondAuditor(t);
    }

    function _groupLegs(bool aud_) internal pure returns (uint256) {
        return aud_ ? PqzSet.S_AUD2 : PqzSet.S_AUD;
    }

    function _groups2(uint256 m, bool aud_) internal pure returns (uint256) {
        return (m + _groupLegs(aud_) - 1) / _groupLegs(aud_);
    }

    function _filler(uint256 seed, string memory what, uint256 i, uint256 len) internal pure returns (bytes memory) {
        return _blob(uint256(keccak256(abi.encode(seed, what, i))), len);
    }

    function _anOpening(uint256 seed, string memory who) internal pure returns (IPqzToken.PqzOpening memory o) {
        o.mlkemCt = _filler(seed, who, 1, PqzCore.MLKEM_CT);
        o.x25519Eph = keccak256(abi.encode(seed, who));
        o.sealedSeed = _slice(_filler(seed, who, 2, 64), 0, PqzCore.SEALED_SEED);
    }

    /// `from`'s payment at its `pendingCount` to the first `m` payees, with the state's auditor's copies or not.
    function _payC(address t, bytes32 from, uint256 m, bool aud_, uint8 mode, uint256 seed)
        internal
        view
        returns (Pay memory k)
    {
        NormalPqzToken tk = NormalPqzToken(t);
        k.t.p = tk.pqzAccount(from, 0).pendingCount;
        (k.t.validUntilBlock, k.t.fromUA, k.t.salt) = (block.number + 100, from, salt);
        k.t.ownTag = keccak256(abi.encode("tag", seed));
        k.t.u = new bytes[](_groups2(m, aud_));
        for (uint256 g; g < k.t.u.length; ++g) {
            k.t.u[g] = _filler(seed, "u", g, PqzCt.PK);
        }
        k.t.legs = new IPqzToken.PqzLeg[](m);
        k.a.vSecondAuditor = new bytes[](m);
        for (uint256 j; j < m; ++j) {
            k.t.legs[j].ua = payee[j];
            k.t.legs[j].v = _filler(seed, "v", j, PqzCt.V);
            if (aud_) k.t.legs[j].vAuditor = _filler(seed, "va", j, PqzCt.V);
            k.a.vSecondAuditor[j] = _filler(seed, "vc", j, PqzCt.V);
        }
        k.t.vFrom = _filler(seed, "vf", 0, PqzCt.V);
        if (mode == HASH) k.t.sealedMemo = _slice(_filler(seed, "memo", 0, 352), 0, 2 + 40 * m);
        if (aud_) k.a.auditorUA = tk.auditorUA();
        (k.a.secondAuditorUA, k.a.recordMode) = (cAud, mode);
        k.a.payId = keccak256(abi.encode("pay", seed));
        if (!tk.pqzVerifyConfig().pqzOpening) return k;
        k.a.uFrom = _filler(seed, "uf", 0, PqzCt.PK);
        k.a.openingTo = _anOpening(seed, "to");
        if (aud_) k.a.openingAuditor = _anOpening(seed, "auditor");
        k.a.openingSecondAuditor = _anOpening(seed, "second");
    }

    function _sendC(address t, Pay memory k) internal returns (bytes32) {
        return _second(t).mtxConfidentialTransferSecondAuditor(k.t, k.a, P18, _pqAuth(), "", noVerdict());
    }

    /// `k` refused with `err`; the token writes no slot before it.
    function _refuseC(address t, Pay memory k, bytes memory err) internal {
        vm.record();
        vm.expectRevert(err);
        _second(t).mtxConfidentialTransferSecondAuditor(k.t, k.a, P18, _pqAuth(), "", noVerdict());
        (, bytes32[] memory w) = vm.accesses(t);
        assertEq(w.length, 0, "no state written");
    }

    // ------------------------------------------------------------------ what the client computes

    /// `P(v) ‖ [P(v_a)] ‖ P(v_c) ‖ word(UA)` of every leg from `j` to `j1`.
    function _legBytes(Pay memory k, uint256 j, uint256 j1) internal pure returns (bytes memory r) {
        for (; j < j1; ++j) {
            IPqzToken.PqzLeg memory l = k.t.legs[j];
            bytes memory va = l.vAuditor.length == 0 ? bytes("") : _packed(l.vAuditor);
            r = bytes.concat(r, _packed(l.v), va, _packed(k.a.vSecondAuditor[j]), l.ua);
        }
    }

    function _uBytes(Pay memory k, uint256 g, uint256 g1) internal pure returns (bytes memory r) {
        for (; g < g1; ++g) {
            r = bytes.concat(r, _packed(k.t.u[g]));
        }
    }

    function _r2(Pay memory k) internal pure returns (bytes memory) {
        return bytes.concat(k.t.salt, _uBytes(k, 0, k.t.u.length), _legBytes(k, 0, k.t.legs.length));
    }

    function _oBytes(IPqzToken.PqzOpening memory o) internal pure returns (bytes memory) {
        return o.mlkemCt.length == 0 ? bytes("") : abi.encodePacked(o.mlkemCt, o.x25519Eph, o.sealedSeed);
    }

    function _openingBytes(Pay memory k) internal pure returns (bytes memory) {
        return bytes.concat(_oBytes(k.a.openingTo), _oBytes(k.a.openingAuditor), _oBytes(k.a.openingSecondAuditor));
    }

    function _memoOf(Pay memory k) internal pure returns (bytes32) {
        bytes memory m = k.a.recordMode == HASH
            ? abi.encodePacked(k.t.salt, k.t.sealedMemo, k.t.ownTag)
            : abi.encodePacked(k.t.ownTag);
        if (k.a.uFrom.length != 0) m = abi.encodePacked(m, keccak256(_openingBytes(k)));
        return keccak256(m);
    }

    /// The statement up to the keys: op 7's header (op 1's on an opening token) under the form's tag and id, then `payId`.
    function _head(address t, Pay memory k, bytes32 binding, uint256 fee) internal view returns (bytes memory) {
        bool open = k.a.uFrom.length != 0;
        bytes memory rec;
        for (uint256 j; j < k.t.legs.length; ++j) {
            rec = bytes.concat(rec, k.t.legs[j].ua);
        }
        bytes32[20] memory w; // word 9, the amount, is 0
        w[0] = PqzSet.AUD2_OP_TAG;
        w[1] = open ? PqzSet.PQZL_AUD2_SPLIT_ID : PqzSet.PQZL_AUD2_ID;
        w[2] = bytes32(block.chainid);
        w[3] = MetaTxLib.pad(t);
        w[4] = MetaTxLib.pad(address(reg));
        w[5] = k.t.fromUA;
        w[6] = open ? k.t.legs[0].ua : keccak256(rec);
        w[7] = k.t.beneficiaryUA;
        w[8] = bytes32(fee);
        w[10] = bytes32(open ? 0 : k.t.legs.length);
        w[11] = bytes32(uint256(NormalPqzToken(t).pqzAccount(k.t.fromUA, 0).sendCounter));
        w[12] = bytes32(uint256(k.t.p));
        w[13] = bytes32(k.t.validUntilBlock);
        w[14] = bytes32(uint256(k.t.legs[0].vAuditor.length == 0 ? 0 : 1));
        w[15] = bytes32(k.t.shieldIn);
        w[16] = NormalPqzToken(t).chainUid();
        w[17] = binding;
        w[18] = bytes32(uint256(uint128(k.t.salt)));
        w[19] = _memoOf(k);
        return bytes.concat(abi.encode(w), k.a.payId);
    }

    /// `u_0 … ‖ v_0 … ‖ v_f ‖ [v_{a,0} …] ‖ v_{c,0} … ‖ [u_f]`.
    function _outBytes(Pay memory k) internal pure returns (bytes memory r) {
        for (uint256 g; g < k.t.u.length; ++g) {
            r = bytes.concat(r, k.t.u[g]);
        }
        for (uint256 j; j < k.t.legs.length; ++j) {
            r = bytes.concat(r, k.t.legs[j].v);
        }
        r = bytes.concat(r, k.t.vFrom);
        for (uint256 j; j < k.t.legs.length; ++j) {
            r = bytes.concat(r, k.t.legs[j].vAuditor);
        }
        for (uint256 j; j < k.t.legs.length; ++j) {
            r = bytes.concat(r, k.a.vSecondAuditor[j]);
        }
        return bytes.concat(r, k.a.uFrom);
    }

    bytes32 internal constant AUTH2 = keccak256(
        "PqzSecondAuditorAuth(uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes32 payId,uint8 recordMode)"
    );

    /// The digest the holder signs over the statement `st` and the proof's hash.
    function _digest2(address t, bytes memory st, bytes32 ph, IPqzSecondAuditor.PqzSecondAuditorArgs memory a)
        internal
        view
        returns (bytes32)
    {
        bytes32 h = keccak256(
            bytes.concat(
                abi.encode(AUTH2, uint256(18)),
                _slice(st, 0, 640),
                abi.encode(keccak256(_slice(st, 640, st.length - 640)), ph),
                abi.encode(a.auditorUA, a.auditorKeyVersion, a.auditorCheck),
                abi.encode(a.secondAuditorUA, a.secondAuditorKeyVersion, a.payId, a.recordMode)
            )
        );
        return keccak256(abi.encodePacked(hex"1901", _domainOf(t), h));
    }

    function _domainOf(address t) internal view returns (bytes32) {
        (, string memory n, string memory ver, uint256 cid, address vc, bytes32 s,) = NormalPqzToken(t).eip712Domain();
        return keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
                ),
                keccak256(bytes(n)),
                keccak256(bytes(ver)),
                cid,
                vc,
                s
            )
        );
    }

    /// The most data of one blob, and the length of the payment's one-blob form (SAU-0078).
    uint256 internal constant ONE_BLOB = 65_534;

    function _oneBlob(Pay memory k) internal pure returns (uint256) {
        uint256 a_ = k.t.legs[0].vAuditor.length == 0 ? 0 : 1;
        uint256 own = k.a.uFrom.length == 0 ? 0 : PqzCt.PKP + _openingBytes(k).length;
        return _r2(k).length + own + PqzCt.VP + 32 + 8 * (k.t.legs.length + a_ + 1) + 42;
    }
}
