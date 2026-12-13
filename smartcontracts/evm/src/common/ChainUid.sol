// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

/// NET-ALL-0022: the chain's one word, `keccak256("scaas.chain-uid.v1" ‖ genesisHash ‖ uint256(chainId))`. Total: any
/// genesis hash (zero included) and any chain id; the callers keep their own checks (no block 0 answer, a zero word).
/// KAT: `smartcontracts/vectors/chainuid/chain_uid.json`.
library ChainUid {
    function derive(bytes32 genesisHash, uint256 chainId) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("scaas.chain-uid.v1", genesisHash, chainId));
    }
}
