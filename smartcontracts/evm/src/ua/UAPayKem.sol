// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {SSTORE2} from "../common/SSTORE2.sol";
import {IUARegistry} from "./IUARegistry.sol";
import {UAKinds} from "./UAKinds.sol";
import {UAStore} from "./UAStore.sol";

/// @title The payment KEM record's checks and effects (ZAP-54 / PQP-80, plan 2026-12-05-pqz-anonymity-l2 Task 25a), as
///        internal code: `UARegistryPayLib.setPaymentKemKey` runs it, and the registration's entries (Task 25c) compile
///        their own copy (no library hop on registration). The signature check is the caller's (one nested DELEGATECALL
///        to `UARegistryCoreLib.portableOk`), between `check` and `store`. UNAUDITED.
library UAPayKem {
    /// `PaymentKemFamily` unless this release lists family `f`.
    function listed(uint8 f) internal pure {
        if ((UAKinds.PAYMENT_KEM_FAMILIES >> f) & 1 == 0) revert IUARegistry.PaymentKemFamily(f);
    }

    /// The checks after the holder's, in ZAP-54's order: family, version unused, scheme 1, 1,601 B; the assembled key and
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

    /// The stored form of a portable signature (`UARegistryAuxLib._portableBytes`, CTR-UA-74): the raw signature, or
    /// `abi.encode(members)` followed by the tag.
    function sigBytes(IUARegistry.UASig calldata sig) internal pure returns (bytes memory) {
        return sig.members.length != 0 ? bytes.concat(abi.encode(sig.members), sig.signature) : sig.signature;
    }
}
