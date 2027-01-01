// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {secondDigest} from "../helpers/SecondDigest.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IZetherSecondAuditorTax} from "../../src/zether/IZetherSecondAuditor.sol";
import {IZetherTaxToken} from "../../src/zether/IZetherTaxToken.sol";
import {ZetherSecondAuditorTaxLib} from "../../src/zether/ZetherSecondAuditorTaxLib.sol";
import {ITaxSecondSigned, ZetherTaxFixture} from "./helpers/ZetherTaxFixture.sol";
import {ZetherSecondAuditorTaxKit} from "./ZetherSecondAuditorTaxed.t.sol";
import {ZetherTaxGasBase} from "./ZetherTaxGas.t.sol";

/// The SDK's rows of the taxed payment from the Zether balance with a second auditor C (`mtxConfidentialPayWithTaxSecondAuditor`,
/// SAU-0070), the 78 forms of the twin's (`ZetherTaxGasTest`, `_sdkForms`), each on C's first entry. UNAUDITED.
contract ZetherSecondTaxGasTest is ZetherTaxGasBase, ZetherSecondAuditorTaxKit {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function setUp() public override(ZetherTaxGasBase, ZetherSecondAuditorTaxKit) {
        super.setUp();
    }

    function _entry() internal pure override returns (string memory) {
        return "mtxConfidentialPayWithTaxSecondAuditor";
    }

    function _signed(MetaTxLib.UAEnvelope memory e, IZetherTaxToken.ZetherTaxPay memory, Pay memory p)
        internal
        view
        override
        returns (bytes memory)
    {
        (IZetherTaxToken.ZetherTaxPay memory t, IZetherSecondAuditorTax.ZetherTaxSecondAuditorArgs memory a) = _both(p);
        bytes memory proof = _proof2(t, a, p, BAL, _uaBindingOf(tok, e));
        IUARegistry.UASig memory none;
        bytes32 d = secondDigest(
            address(ZetherSecondAuditorTaxLib),
            ZetherSecondAuditorTaxLib.uaTaxCall.selector,
            abi.encode(e, t, a, proof, none),
            e,
            address(tok)
        );
        return abi.encodeCall(ITaxSecondSigned.mtxConfidentialPayWithTaxSecondAuditor, (e, t, a, proof, _eoa(d)));
    }

    function _rows(bool copy, uint256 n) private {
        if (copy) _nameListed();
        else audOut = true;
        _sdkForms(string.concat("_env", vm.toString(n), copy ? "_listed" : "_nocopy"), n);
    }

    function test_sdkGas_secondPayWithTax_listed_env0() public {
        _rows(true, 0);
    }

    function test_sdkGas_secondPayWithTax_listed_env1() public {
        _rows(true, 1);
    }

    function test_sdkGas_secondPayWithTax_listed_env2() public {
        _rows(true, 2);
    }

    function test_sdkGas_secondPayWithTax_noCopy_env0() public {
        _rows(false, 0);
    }

    function test_sdkGas_secondPayWithTax_noCopy_env1() public {
        _rows(false, 1);
    }

    function test_sdkGas_secondPayWithTax_noCopy_env2() public {
        _rows(false, 2);
    }
}
