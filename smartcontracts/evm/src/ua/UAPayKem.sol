// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {SSTORE2} from "../common/SSTORE2.sol";
import {IUARegistry} from "./IUARegistry.sol";
import {UAKinds} from "./UAKinds.sol";
import {UAStore} from "./UAStore.sol";

/// @title The payment KEM record's checks and effects (ZAP-0054 / PQP-0080, plan 2026-12-05-pqz-anonymity-l2 Task 25a), as
///        internal code: `UARegistryPayLib.setPaymentKemKey` runs it, and the registration's entries (Task 25c) compile
///        their own copy (no library hop on registration). The signature check is the caller's (one nested DELEGATECALL
///        to `UARegistryCoreLib.portableOk`), between `check` and `store`. UNAUDITED.
library UAPayKem {
    /// `PaymentKemFamily` unless this release lists family `f`.
    function listed(uint8 f) internal pure {
        if ((UAKinds.PAYMENT_KEM_FAMILIES >> f) & 1 == 0) revert IUARegistry.PaymentKemFamily(f);
    }

    /// The checks after the holder's, in ZAP-0054's order: family, version unused, scheme 1, 1,601 B; the assembled key and
    /// the record's digest the signature must sign.
    function check(bytes32 ua, uint8 f, uint64 version, IUARegistry.KemKey calldata kem)
        internal
        view
        returns (bytes memory kemPk, bytes32 digest)
    {
        listed(f);
        if (UAStore.layout().payKemHash[ua][f][version] != 0) revert IUARegistry.UAKemVersion(ua, version);
        if (kem.scheme != UAKinds.KEM_SCHEME_MLKEM1024_X25519) revert IUARegistry.UAKemScheme(kem.scheme);
        kemPk = UAKinds.kemPk(kem);
        if (kemPk.length != UAKinds.KEM_PK_LENGTH) revert IUARegistry.UAKemKeyLength(kemPk.length);
        digest = UAKinds.paymentKemRecordDigest(ua, f, version, kemPk);
    }

    /// The effects: `kemPk ‖ sig` by `writeChunks` (any signature length the kind allows), the hash, the version appended.
    function store(bytes32 ua, uint8 f, uint64 version, bytes memory kemPk, bytes memory sig) internal {
        UAStore.Layout storage s = UAStore.layout();
        bytes32 h = keccak256(kemPk);
        s.payKem[ua][f][version] = SSTORE2.writeChunks(bytes.concat(kemPk, sig));
        s.payKemHash[ua][f][version] = h;
        s.payKemList[ua][f].push(version);
        emit IUARegistry.UAPaymentKemSet(ua, f, version, h);
    }

    /// `setPaymentRequest`'s checks after the holder's, in ZAP-0054's order (family, chain word, token, KEM version published,
    /// `aK`'s length, `seq`); the request record's digest.
    function reqCheck(
        bytes32 ua,
        uint8 f,
        bytes32 chainUid,
        address token,
        uint32 seq,
        uint64 kemVersion,
        uint32 k,
        bytes calldata aK
    ) internal view returns (bytes32) {
        listed(f);
        if (chainUid != IUARegistry(address(this)).chainUid()) revert IUARegistry.UAPaymentRequestChain(chainUid);
        if (token == address(0)) revert IUARegistry.UAPaymentRequestToken();
        UAStore.Layout storage s = UAStore.layout();
        if (s.payKemHash[ua][f][kemVersion] == 0) revert IUARegistry.UAPaymentRequestVersion(ua, kemVersion);
        if (aK.length != (f == 1 ? 32 : 64)) revert IUARegistry.UAPaymentRequestLength(aK.length);
        if (seq != s.payReq[ua][f][token].length) revert IUARegistry.UAPaymentRequestSeq(seq);
        return UAKinds.paymentRequestDigest(ua, f, chainUid, token, seq, kemVersion, k, aK);
    }

    /// The request appended (`kemVersion ‖ k ‖ sig` one word, `aK` its words) and its signature in one `SSTORE2.write` blob.
    function reqStore(
        bytes32 ua,
        uint8 f,
        address token,
        uint32 seq,
        uint64 kemVersion,
        uint32 k,
        bytes calldata aK,
        bytes memory sig
    ) internal {
        UAStore.PayReq storage q = UAStore.layout().payReq[ua][f][token].push();
        (q.kemVersion, q.k, q.sig) = (kemVersion, k, SSTORE2.write(sig));
        q.aK[0] = bytes32(aK[0:32]);
        if (aK.length == 64) q.aK[1] = bytes32(aK[32:64]);
        emit IUARegistry.UAPaymentRequestSet(ua, f, token, seq, kemVersion, k);
    }

    /// A stored request as the views return it (`aK` the family's length).
    function req(UAStore.PayReq storage q, uint8 f) internal view returns (IUARegistry.PaymentRequest memory p) {
        (p.kemVersion, p.k, p.sig) = (q.kemVersion, q.k, SSTORE2.read(q.sig));
        p.aK = f == 1 ? abi.encodePacked(q.aK[0]) : abi.encodePacked(q.aK[0], q.aK[1]);
    }

    /// The stored form of a portable signature (`UARegistryAuxLib._portableBytes`, CTR-UA-0074): the raw signature, or
    /// `abi.encode(members)` followed by the tag.
    function sigBytes(IUARegistry.UASig calldata sig) internal pure returns (bytes memory) {
        return sig.members.length != 0 ? bytes.concat(abi.encode(sig.members), sig.signature) : sig.signature;
    }
}
