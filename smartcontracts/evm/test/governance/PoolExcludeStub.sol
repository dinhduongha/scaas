// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzPoolDigest} from "../../src/pqz/pool/PqzPoolTypes.sol";

/// The two forwarded entries exactly as CTR-GOV-0034 names them: a test stub standing in for both pool tokens (the router-only
/// release, CTR-GOV-0034's Change of 2026-12-02 (c)); it records the arguments it decoded, and nothing else.
contract PoolExcludeStub {
    uint256 public calls;
    uint64 public depositNo;
    bytes32 public label;
    bytes32 public ref;
    bytes32 public chainUid;
    PqzPoolDigest[] internal _path;
    bytes32[32] internal _siblings;
    address public sender;

    function poolExclude(uint64 depositNo_, bytes32 ref_, PqzPoolDigest[] calldata path_, bytes32 chainUid_) external {
        ++calls;
        (depositNo, ref, chainUid, sender) = (depositNo_, ref_, chainUid_, msg.sender);
        delete _path;
        for (uint256 i; i < path_.length; ++i) {
            _path.push(path_[i]);
        }
    }

    function poolExclude(bytes32 label_, bytes32 ref_, bytes32[32] calldata siblings_, bytes32 chainUid_) external {
        ++calls;
        (label, ref, chainUid, sender, _siblings) = (label_, ref_, chainUid_, msg.sender, siblings_);
    }

    function path() external view returns (PqzPoolDigest[] memory) {
        return _path;
    }

    function siblings() external view returns (bytes32[32] memory) {
        return _siblings;
    }
}

/// The gas rows' target (`SdkGasRouterPoolTest`): both entries, each recording its arguments as one word (the `keccak256` of
/// its calldata), so the row measures the router's pipeline and the holder's signature over one write, never a token's
/// exclusion.
contract PoolExcludeGasStub {
    bytes32 public last;

    function poolExclude(uint64, bytes32, PqzPoolDigest[] calldata, bytes32) external {
        last = keccak256(msg.data);
    }

    function poolExclude(bytes32, bytes32, bytes32[32] calldata, bytes32) external {
        last = keccak256(msg.data);
    }
}
