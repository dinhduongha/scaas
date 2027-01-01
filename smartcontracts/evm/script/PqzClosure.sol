// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {GovernanceLib} from "../src/governance/GovernanceLib.sol";
import {RoleHolderLevelLib} from "../src/governance/RoleHolderLevelLib.sol";
import {HederaLib} from "../src/hedera/HederaLib.sol";
import {MtxPipelineLib} from "../src/metatx/MtxPipelineLib.sol";
import {RegulatedLib} from "../src/regulated/RegulatedLib.sol";
import {ConfTaxLib} from "../src/regulated/ConfTaxLib.sol";
import {FaceLedgerLib} from "../src/metatx/FaceLedgerLib.sol";
import {PqzAuditorLib} from "../src/pqz/PqzAuditorLib.sol";
import {PqzSecondAuditorLib} from "../src/pqz/PqzSecondAuditorLib.sol";
import {PqzSecondAuditorTaxLib} from "../src/pqz/PqzSecondAuditorTaxLib.sol";
import {PqzSecondAuditorViewLib} from "../src/pqz/PqzSecondAuditorViewLib.sol";
import {PqzTaxLib} from "../src/pqz/PqzTaxLib.sol";
import {PqzPoolTaxLib} from "../src/pqz/pool/PqzPoolTaxLib.sol";
import {PqzPoolSecondAuditorLib} from "../src/pqz/pool/PqzPoolSecondAuditorLib.sol";
import {PqzPoolSecondAuditorTaxLib} from "../src/pqz/pool/PqzPoolSecondAuditorTaxLib.sol";
import {WrappedLib} from "../src/metatx/WrappedLib.sol";
import {PqzStateLib} from "../src/pqz/PqzStateLib.sol";
import {PqzTransferLib} from "../src/pqz/PqzTransferLib.sol";
import {PqzBurnLib} from "../src/pqz/PqzBurnLib.sol";
import {PqzViewLib} from "../src/pqz/PqzViewLib.sol";
import {PqzWrappedLib} from "../src/pqz/PqzWrappedLib.sol";
import {PqzPoolInitLib} from "../src/pqz/pool/PqzPoolInitLib.sol";
import {PqzPoolDepositLib} from "../src/pqz/pool/PqzPoolDepositLib.sol";
import {PqzPoolStmtLib} from "../src/pqz/pool/PqzPoolStmtLib.sol";
import {PqzPoolWithdrawLib} from "../src/pqz/pool/PqzPoolWithdrawLib.sol";
import {PqzPoolExitLib} from "../src/pqz/pool/PqzPoolExitLib.sol";
import {PqzPoolViewLib} from "../src/pqz/pool/PqzPoolViewLib.sol";
import {PqzPoolHashMds} from "../src/pqz/pool/PqzPoolHashMds.sol";
import {PqzPoolHashP2} from "../src/pqz/pool/PqzPoolHashP2.sol";

/// @notice The link closure of a PQZ token (`test/helpers/Catalogue.sol` `closureLibs`, the order of e2e.py's link
///         references as a set): `WrappedLib` and `PqzWrappedLib` only in `WRAPPED_PQZ`; `PqzPoolInitLib` in every PQZ kind (pqz-pool L2 Task 6);
///         `PqzPoolDepositLib` in every PQZ kind (module O's link reference, Task 10); `PqzPoolStmtLib`, `PqzPoolHashMds`,
///         `PqzPoolHashP2` in every PQZ kind (step 2's statement and module O's `_poolHash`, Task 11); `PqzPoolWithdrawLib`
///         in every PQZ kind (module O's spends, Task 13); `PqzPoolExitLib` in every PQZ kind (module O's ragequit,
///         Task 17); `PqzPoolViewLib` in every PQZ kind (module O's views, Task 21); `PqzAuditorLib` in every
///         PQZ kind and `FaceLedgerLib` in the wrapped ones (CTR-GOV-0037); `PqzSecondAuditorViewLib` in every PQZ kind (the
///         face's views of the payments with a second auditor, SAU-0035) and `PqzSecondAuditorLib` (the transfer, SAU-0030), `PqzPoolSecondAuditorLib` (the pool's payouts, SAU-0033). One list for `DeployBase` and the on-chain
///         run's own releases (`WrapLimits.s.sol`, `PqzKeys.s.sol`), whose modules link the same libraries whether the token
///         has a pool or not (`LinkClosure.t.sol` holds both to `closureLibs`).
function pqzLibs(bool underlying) pure returns (address[] memory l) {
    l = new address[](underlying ? 23 : 20);
    (l[0], l[1], l[2]) = (address(GovernanceLib), address(HederaLib), address(MtxPipelineLib));
    l[3] = address(RoleHolderLevelLib);
    uint256 n = 4;
    if (underlying) l[n++] = address(WrappedLib);
    (l[n], l[n + 1], l[n + 2], l[n + 3]) =
    (address(PqzStateLib), address(PqzTransferLib), address(PqzBurnLib), address(PqzViewLib));
    l[n + 4] = address(PqzPoolInitLib); // PqzStateLib's link reference (PQP-0002's resolution)
    l[n + 5] = address(PqzPoolDepositLib); // module O's link reference (PQP-0020's step 1)
    l[n + 6] = address(PqzPoolStmtLib); // PqzPoolDepositLib's and module O's link reference (PQP-0021's statement)
    (l[n + 7], l[n + 8]) = (address(PqzPoolHashMds), address(PqzPoolHashP2)); // module O's `_poolHash` (T11-1)
    l[n + 9] = address(PqzPoolWithdrawLib); // module O's link reference (PQP-0026's spends, Task 13)
    l[n + 10] = address(PqzPoolExitLib); // module O's link reference (PQP-0030's ragequit, Task 17)
    l[n + 11] = address(PqzPoolViewLib); // module O's link reference (PQP-0042's views, Task 21)
    l[n + 12] = address(PqzAuditorLib); // the face's and the payment libraries' link reference (CTR-GOV-0037)
    l[n + 13] = address(PqzSecondAuditorViewLib); // the face's link reference (SAU-0035)
    l[n + 14] = address(PqzSecondAuditorLib); // the face's and module Q's (SAU-0030)
    l[n + 15] = address(PqzPoolSecondAuditorLib); // the face's and module O's (SAU-0033)
    if (underlying) {
        l[n + 16] = address(PqzWrappedLib);
        l[n + 17] = address(FaceLedgerLib); // the two faces' at their size line
    }
}

/// @notice `libs` and `RegulatedLib` last: a regulated kind's closure (it links only `GovernanceLib`, already in `libs`).
function withRegulatedLib(address[] memory libs) pure returns (address[] memory l) {
    l = new address[](libs.length + 1);
    for (uint256 i; i < libs.length; ++i) {
        l[i] = libs[i];
    }
    l[libs.length] = address(RegulatedLib);
}

/// @notice `withRegulatedLib`, then `ConfTaxLib`, `PqzTaxLib`, `PqzPoolTaxLib`, `PqzSecondAuditorTaxLib` and `PqzPoolSecondAuditorTaxLib`: the closure of a kind that offers the taxed
///         confidential payment (module R's and module O's link references; the first links only `GovernanceLib`, the second
///         `PqzAuditorLib`, `PqzPoolStmtLib`, already in `libs`, and `ConfTaxLib`, the third `ConfTaxLib`, the fourth as the second, the fifth
///         as the third with `PqzPoolStmtLib`). The PQZ kinds 12, 13.
function withConfTaxLib(address[] memory libs) pure returns (address[] memory l) {
    address[] memory r = withRegulatedLib(libs);
    l = new address[](r.length + 5);
    for (uint256 i; i < r.length; ++i) {
        l[i] = r[i];
    }
    l[r.length] = address(ConfTaxLib);
    l[r.length + 1] = address(PqzTaxLib);
    l[r.length + 2] = address(PqzPoolTaxLib);
    l[r.length + 3] = address(PqzSecondAuditorTaxLib); // SAU-0030
    l[r.length + 4] = address(PqzPoolSecondAuditorTaxLib); // the face's and module O's (SAU-0039)
}
