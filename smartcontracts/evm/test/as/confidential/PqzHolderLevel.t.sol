// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IGovernance} from "../../../src/governance/IGovernance.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {UAKinds} from "../../../src/ua/UAKinds.sol";
import {nid} from "../../helpers/Ids.sol";
import {GrantMatrix} from "../../governance/GrantMatrix.sol";
import {MockGovRouter} from "../../governance/GovIdentity.t.sol";
import {Holder} from "../helpers/RegFixture.sol";
import {PqzRegFixture} from "./PqzRegFixture.sol";

/// CTR-GOV-0038 on a confidential regulated kind (12), a real factory and registry: every grant path x level x grantee on bits 5
/// and 7; the single-key UA is `alice`'s ML-DSA one, the `msig` a record the registry answers for. A pool exclusion by an EOA
/// granted bit 5 at level 0: `PqzPoolExclude.t.sol`. UNAUDITED.
contract PqzHolderLevelTest is PqzRegFixture, GrantMatrix {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function setUp() public override {
        super.setUp();
        holder = address(new Holder());
        vm.mockCall(address(reg), abi.encodeCall(IUARegistry.kindOf, (MSIG)), abi.encode(UAKinds.MSIG));
    }

    function _ids() internal view override returns (bytes32[4] memory) {
        return [nid(EOA), alice, MSIG, nid(holder)];
    }

    /// No derived id acts here: every caller of the matrix is native.
    function _router() internal pure override returns (MockGovRouter) {
        return MockGovRouter(address(0));
    }

    function test_everyGrantPath_kind12() public {
        IGovernance t = IGovernance(address(tok));
        _matrix(t, 5, true);
        _matrix(t, 7, true);
    }
}
