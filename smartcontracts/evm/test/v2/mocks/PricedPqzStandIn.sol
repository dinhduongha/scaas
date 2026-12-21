// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

/// This plan's priced PQZ stand-in for Part A's stub tests (public wraps plan, controller call 4; spec section 10): code
/// etched at the `PQZ` precompile's address, ops 6 and 13 only, each row set by `setOp(op, word, price)`. A call of a
/// row's op given less than `price` fails and consumes its gas (INVALID); given `price` or more it burns `price` (to
/// the loop's step) and answers `word`. **Op 13 answers its word only for its exact input,** the five bytes
/// `u8(13) ‖ be32(0)`; any other input that opens with op 13 is charged the same and answered with 32 zero bytes, as the
/// precompile does. An op with no row: 32 zero bytes, uncharged. Not `RowBurner` (which answers 1 to every input) and not
/// the pool's `test/pqz/pool/PqzPoolPrecompile.sol` (PQZ L2 Task 6's file). Test-only. **UNAUDITED.**
contract PricedPqzStandIn {
    struct Row {
        bytes32 word;
        uint256 price;
        bool set;
    }

    mapping(uint8 => Row) internal _rows;

    function setOp(uint8 op, bytes32 word, uint256 price) external {
        require(op == 6 || op == 13, "PricedPqzStandIn: ops 6 and 13 only");
        _rows[op] = Row(word, price, true);
    }

    fallback(bytes calldata d) external returns (bytes memory) {
        uint8 op = d.length == 0 ? 0 : uint8(d[0]);
        Row memory r = _rows[op];
        if (!r.set) return abi.encode(bytes32(0));
        uint256 g0 = gasleft();
        if (g0 < r.price) {
            assembly ("memory-safe") {
                invalid() // fails and consumes every gas unit it was given
            }
        }
        while (g0 - gasleft() < r.price) {}
        if (op == 13 && keccak256(d) != keccak256(hex"0d00000000")) return abi.encode(bytes32(0));
        return abi.encode(r.word);
    }
}
