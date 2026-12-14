// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

/// @notice An ERC-1271 holder for the on-chain run (zether-pool L2 Task 36): a regulated bit's limited holder has code
///         (`RoleNotContract`), and a relayed entry signed for it checks the signature here: valid when its deployer's
///         key signed the hash (65 bytes `r ‖ s ‖ v`, low `s`). A file of its own, no imports (as `OnchainForwarder`: its
///         standard JSON on the explorer is this file alone). Test chains only.
contract OnchainWallet {
    address internal immutable O;

    constructor() {
        O = msg.sender;
    }

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        if (sig.length != 65) return 0xffffffff;
        (bytes32 r, bytes32 s, uint8 v) = (bytes32(sig[0:32]), bytes32(sig[32:64]), uint8(sig[64]));
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) return 0xffffffff;
        address a = ecrecover(hash, v, r, s);
        return a != address(0) && a == O ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }
}
