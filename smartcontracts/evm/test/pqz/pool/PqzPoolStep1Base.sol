// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IERC5267} from "@openzeppelin/contracts/interfaces/IERC5267.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {POOL_SINK, PqzPoolDigest, PqzPoolDelivery} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {nid} from "../../helpers/Ids.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzPoolEntriesBase} from "./PqzPoolEntriesBase.sol";

/// @notice pqz-pool L2 Task 10 (PQP-0020, PQP-0005): the hidden deposit's step-1 suites' helpers. No op-1 proof is made
///         (controller call 1 of Task 10): every op-1 input the precompile is asked about answers 0 (`setUp`'s prefix mock,
///         which replaces the fixture's accept-all one on the same key), and a positive accepts exactly its own input
///         `u8(1) ‖ be32(|st|) ‖ st ‖ proof` (`_accept`; exact calldata wins over the prefix), as `PqzRegistryBase` does
///         for op 3; any other statement or proof byte misses it and reads `ProofRejected()`. UNAUDITED.
abstract contract PqzPoolStep1Base is PqzPoolEntriesBase {
    bytes internal constant P = hex"c0de0001";
    /// `scaas.pqz.pool`'s root (`test/v2/layout/namespaces.json` row `pqzPool`)
    uint256 internal constant ROOT = 0x997b267b1521885216829dbe1f28e2ddf10c1e4e8d7d3605ae7d1a677a885100;
    uint256 internal constant S_DEPOSIT_COUNT = 126; // depositCount (byte 0, 8 B), deliveryCount (byte 8)
    uint256 internal constant S_DEPOSITS = 127; // deposits[n]: 6 words
    uint256 internal constant S_DEPOSITS_OF = 128; // depositsOf[ua]
    uint256 internal constant S_SINK_POINTER = 330; // sinkPointer (byte 1, 20 B)
    uint256 internal constant S_SINK_CREDIT = 332; // sinkCredit[n]: blob ‖ uOff ‖ vOff ‖ consumed

    function setUp() public virtual override {
        super.setUp();
        vm.mockCall(PQZ, abi.encodePacked(uint8(1)), abi.encode(uint256(0)));
    }

    // ------------------------------------------------------------------ the fixture tokens step 1 uses

    function _u0() internal pure returns (V memory) {
        return V(4, false, 0, ALL, false, false, false); // R_TX0 (auditor NONE)
    }

    function _u1() internal pure returns (V memory) {
        return V(4, false, 0, ALL, false, false, true); // R_TX (auditor OPTIONAL, the leg with v_a)
    }

    function _off() internal pure returns (V memory) {
        return V(4, true, 0, ALL, false, false, false); // OFFCHAIN
    }

    function _reg() internal pure returns (V memory) {
        return V(12, false, 0, CHAIN, true, false, true); // kind 12 (PAUSE)
    }

    /// An `OFFCHAIN` opening token (class `offchain-token` with the sealed opening, CTR-PQZ-0037), auditor `OPTIONAL`.
    function _opening() internal returns (address t) {
        vOpening = true;
        t = _make(V(4, true, 0, ALL, false, false, true));
        vOpening = false;
    }

    // ------------------------------------------------------------------ arguments

    /// Op 1 of `alice` at her `pendingCount` to `to`, beneficiary `ben`, `shieldIn` from this test's public balance.
    function _args(address t, bytes32 to, bytes32 ben, uint256 shieldIn, uint256 seed, bool aud)
        internal
        view
        returns (IPqzToken.PqzTransferArgs memory a)
    {
        a = _ts(_payload(IPqzToken(t).pqzAccount(alice, 0).pendingCount, shieldIn, alice, to, ben, _out(seed, aud), ""));
    }

    function _sinkArgs(address t, uint256 seed, bool aud) internal view returns (IPqzToken.PqzTransferArgs memory) {
        return _args(t, POOL_SINK, 0, 0, seed, aud);
    }

    /// A canonical commitment (every 64-bit lane below q)
    function _c(uint256 seed) internal pure returns (PqzPoolDigest memory) {
        return PqzPoolDigest((seed << 192) | seed, ((seed + 1) << 128) | (seed + 2));
    }

    function _dEmpty() internal pure returns (PqzPoolDelivery memory d) {}

    /// PQP-0081's populated delivery: `kemScheme` 1, 1,600 / 133 / 81 bytes
    function _dFull(uint256 seed) internal pure returns (PqzPoolDelivery memory) {
        return PqzPoolDelivery(1, _blob(seed, 1600), _blob(seed + 1, 133), _blob(seed + 2, 81));
    }

    // ------------------------------------------------------------------ the entry

    /// The precompile accepts exactly `u8(1) ‖ be32(|st|) ‖ st ‖ proof`.
    function _accept(bytes memory st, bytes memory proof) internal {
        vm.mockCall(PQZ, abi.encodePacked(uint8(1), uint32(st.length), st, proof), abi.encode(uint256(1)));
    }

    function _dep(address t, IPqzToken.PqzTransferArgs memory a, PqzPoolDigest memory c, PqzPoolDelivery memory d)
        internal
        returns (bytes32)
    {
        return IPqzPool(t).mtxPoolDepositHidden(a, c, d, P, _pqAuth(), "", _verdictFor(t, _stmt(t, a, c, d), P));
    }

    /// Step 1 with its own statement accepted (the precompile's exact input, or the verdict on `OFFCHAIN`).
    function _land(address t, IPqzToken.PqzTransferArgs memory a, PqzPoolDigest memory c, PqzPoolDelivery memory d)
        internal
        returns (bytes32)
    {
        _accept(_stmt(t, a, c, d), P);
        return _dep(t, a, c, d);
    }

    function _stmt(address t, IPqzToken.PqzTransferArgs memory a, PqzPoolDigest memory c, PqzPoolDelivery memory d)
        internal
        view
        returns (bytes memory)
    {
        return IPqzPool(t).poolDepositHiddenStatement(a, c, d, 0);
    }

    // ------------------------------------------------------------------ the entries rows (Task 9)

    function _dir() internal view returns (string memory) {
        return string.concat(vm.projectRoot(), "/../vectors/pqz-pool/", PqzSet.NAME, "/");
    }

    /// The step-1 row (k = 0) of fixture token `variant` in `entries.json`: its arguments and its statement bytes.
    function _row(string memory variant)
        internal
        view
        returns (
            IPqzToken.PqzTransferArgs memory a,
            PqzPoolDigest memory c,
            PqzPoolDelivery memory d,
            bytes memory st,
            bytes32 m1
        )
    {
        string memory j = vm.readFile(string.concat(_dir(), "entries.json"));
        uint256 i;
        while (
            keccak256(bytes(vm.parseJsonString(j, string.concat(".tokens[", vm.toString(i), "].variant"))))
                != keccak256(bytes(variant))
        ) {
            ++i;
        }
        string memory r = string.concat(".tokens[", vm.toString(i), "].rows[0]");
        assertEq(vm.parseJsonString(j, string.concat(r, ".entry")), "mtxPoolDepositHidden");
        string memory x = string.concat(r, ".args.t.");
        a.p = uint64(vm.parseJsonUint(j, string.concat(x, "p")));
        a.validUntilBlock = vm.parseJsonUint(j, string.concat(x, "validUntilBlock"));
        a.shieldIn = vm.parseJsonUint(j, string.concat(x, "shieldIn"));
        a.fromUA = vm.parseJsonBytes32(j, string.concat(x, "fromUA"));
        a.keyVersion = uint64(vm.parseJsonUint(j, string.concat(x, "keyVersion")));
        a.toUA = vm.parseJsonBytes32(j, string.concat(x, "toUA"));
        a.beneficiaryUA = vm.parseJsonBytes32(j, string.concat(x, "beneficiaryUA"));
        a.salt = bytes16(vm.parseJsonBytes(j, string.concat(x, "salt")));
        a.ownTag = vm.parseJsonBytes32(j, string.concat(x, "ownTag"));
        a.u = vm.parseJsonBytes(j, string.concat(x, "u"));
        a.vTo = vm.parseJsonBytes(j, string.concat(x, "vTo"));
        a.vFrom = vm.parseJsonBytes(j, string.concat(x, "vFrom"));
        a.vAuditor = vm.parseJsonBytes(j, string.concat(x, "vAuditor"));
        a.uFrom = vm.parseJsonBytes(j, string.concat(x, "uFrom"));
        a.sealedMemo = vm.parseJsonBytes(j, string.concat(x, "sealedMemo"));
        c.w0 = vm.parseJsonUint(j, string.concat(r, ".args.commitment.w0"));
        c.w1 = vm.parseJsonUint(j, string.concat(r, ".args.commitment.w1"));
        d.kemScheme = uint8(vm.parseJsonUint(j, string.concat(r, ".args.delivery.kemScheme")));
        d.kemCt = vm.parseJsonBytes(j, string.concat(r, ".args.delivery.kemCt"));
        d.sealedNote = vm.parseJsonBytes(j, string.concat(r, ".args.delivery.sealedNote"));
        d.creatorMemo = vm.parseJsonBytes(j, string.concat(r, ".args.delivery.creatorMemo"));
        m1 = vm.parseJsonBytes32(j, string.concat(r, ".m1"));
        string memory f = vm.readFile(string.concat(_dir(), vm.parseJsonString(j, string.concat(r, ".rowFile"))));
        st = vm.parseJsonBytes(f, ".stmt");
        assertEq(keccak256(st), vm.parseJsonBytes32(j, string.concat(r, ".stmtKeccak")), "the row file's statement");
        assertEq(st.length, vm.parseJsonUint(j, string.concat(r, ".stmtLen")));
    }

    // ------------------------------------------------------------------ OFFCHAIN: the verdict, accepted exactly

    function _sep(address t) internal view returns (bytes32) {
        (, string memory name, string memory ver, uint256 cid, address vc, bytes32 s,) = IERC5267(t).eip712Domain();
        bytes32 th = keccak256(
            "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
        );
        return keccak256(abi.encode(th, keccak256(bytes(name)), keccak256(bytes(ver)), cid, vc, s));
    }

    /// On an `OFFCHAIN` token: the verdict over `st` and `proof`, the registry accepting exactly its signature by the
    /// token's verifier over exactly its digest (the fixture verifier's key is unknown); a `PRECOMPILE` token: none.
    function _verdictFor(address t, bytes memory st, bytes memory proof)
        internal
        returns (IPqzToken.PqzSignedVerdict memory sv)
    {
        IPqzToken.PqzVerifyConfig memory vc = IPqzToken(t).pqzVerifyConfig();
        if (vc.pqzVerifyMode != PqzCore.OFFCHAIN) return noVerdict();
        sv.pqzVerdict = IPqzToken.PqzVerdict(
            t,
            block.chainid,
            NormalPqzToken(t).proofSystemId(),
            keccak256(st),
            keccak256(proof),
            vc.pqzVerifierEpoch,
            uint64(block.timestamp + 600)
        );
        sv.sig.signature = hex"5157";
        bytes32 d =
            MessageHashUtils.toTypedDataHash(_sep(t), keccak256(abi.encode(PqzCore.VERDICT_TYPEHASH, sv.pqzVerdict)));
        vm.mockCall(
            address(reg),
            abi.encodeCall(IUARegistry.requireAuthorized, (vc.verifier, UAKinds.PURPOSE_PQZ_VERDICT, d, sv.sig)),
            ""
        );
    }

    // ------------------------------------------------------------------ the PqzAuth digest (TS-D19)

    /// `PqzAuth`'s digest of op 1's statement `st` and `proof` in `t`'s domain, as `PqzCore.authDigest` builds it.
    function _authDigest(address t, bytes memory st, bytes memory proof) internal view returns (bytes32) {
        bytes memory head = new bytes(640);
        bytes memory body = new bytes(st.length - 640);
        for (uint256 i; i < 640; ++i) {
            head[i] = st[i];
        }
        for (uint256 i; i < body.length; ++i) {
            body[i] = st[640 + i];
        }
        bytes32 h = keccak256(
            abi.encodePacked(PqzCore.AUTH_TYPEHASH, uint256(1), head, keccak256(body), keccak256(proof), new bytes(96))
        );
        return MessageHashUtils.toTypedDataHash(_sep(t), h);
    }

    /// The registry accepts `ua`'s `zether-auth` signature `_pqAuth()` over `d` only.
    function _onlyDigest(bytes32 ua, bytes32 d) internal {
        vm.mockCallRevert(
            address(reg),
            abi.encodeWithSelector(IUARegistry.requireAuthorized.selector, ua, UAKinds.PURPOSE_ZETHER_AUTH),
            "another digest"
        );
        vm.mockCall(
            address(reg),
            abi.encodeCall(IUARegistry.requireAuthorized, (ua, UAKinds.PURPOSE_ZETHER_AUTH, d, _pqAuth())),
            ""
        );
    }

    // ------------------------------------------------------------------ the pool's state, read as an indexer does

    function _pw(address t, uint256 slot) internal view returns (uint256) {
        return uint256(vm.load(t, bytes32(ROOT + slot)));
    }

    function _at(uint256 key, uint256 slot) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(key, ROOT + slot)));
    }

    function _depositCount(address t) internal view returns (uint64) {
        return uint64(_pw(t, S_DEPOSIT_COUNT));
    }

    function _reserved(address t) internal view returns (uint64) {
        return uint64(_pw(t, 0) >> 64);
    }

    function _depositWord(address t, uint256 n, uint256 w) internal view returns (uint256) {
        return uint256(vm.load(t, bytes32(_at(n, S_DEPOSITS) + w)));
    }

    function _sinkCredit(address t, uint256 n)
        internal
        view
        returns (address blob, uint16 uOff, uint16 vOff, bool consumed)
    {
        uint256 w = uint256(vm.load(t, bytes32(_at(n, S_SINK_CREDIT))));
        (blob, uOff, vOff, consumed) = (address(uint160(w)), uint16(w >> 160), uint16(w >> 176), uint8(w >> 192) != 0);
    }

    function _sinkKey(address t) internal view returns (bytes memory) {
        (, address ptr,) = IPqzPool(t).poolSink();
        return _slice(ptr.code, 1, ptr.code.length - 1);
    }

    function _stWord(bytes memory st, uint256 i) internal pure returns (bytes32 w) {
        assembly ("memory-safe") { w := mload(add(st, add(32, mul(32, i)))) }
    }

    function _vub() internal view returns (uint256) {
        return block.number + 100;
    }

    function _nid(address a) internal pure returns (bytes32) {
        return nid(a);
    }

    function _set() internal pure returns (bool) {
        return keccak256(bytes(PqzSet.NAME)) == keccak256("n2304-kmax4096");
    }
}
