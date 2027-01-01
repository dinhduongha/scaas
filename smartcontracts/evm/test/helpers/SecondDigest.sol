// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {MtxDigest} from "./MtxDigest.sol";

/// The digest of an enveloped call with C as the token's own library `lib` makes it of the call's arguments (`sel`, its relayed form;
/// `args`, the entry's), held to the clients' vectors by the `*Typed` suites: the wallet's JSON of such a call is megabytes.
function secondDigest(address lib, bytes4 sel, bytes memory args, MetaTxLib.UAEnvelope memory u, address token)
    view
    returns (bytes32)
{
    (bool ok, bytes memory ret) = lib.staticcall(bytes.concat(sel, args));
    require(ok, "the relayed form");
    (bytes32 typehash, bytes memory words,) = abi.decode(ret, (bytes32, bytes, bytes));
    return MtxDigest.typed(
        token,
        keccak256(
            bytes.concat(
                abi.encode(typehash, u.from),
                words,
                abi.encode(u.batch, u.nonce, u.validUntil, u.mode, address(0), u.fee, bytes32(0))
            )
        )
    );
}
