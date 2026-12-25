// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {WrappedToken} from "../../src/metatx/WrappedToken.sol";
import {GovernanceBits} from "../../src/governance/GovernanceBits.sol";
import {WrapLimitsBase} from "./WrapLimitsBase.sol";

/// Group 3l, plan T100 (wrap limits spec §10): the gas of a wrap and an unwrap, each its own transaction (`isolate`,
/// `vm.lastCallGas`): a hybrid without the bits, with them never configured, and tracked (the net rule and a per-user
/// window on), the id's first use (a new quota slot) and a later one. Pinned; a move is old -> new in the commit. UNAUDITED.
contract WrapLimitsGasTest is WrapLimitsBase {
    function _g() internal view returns (uint256) {
        return vm.lastCallGas().gasTotalUsed;
    }

    function _pair(WrappedToken w) internal returns (uint256 wrap1, uint256 wrap2, uint256 unwrap1, uint256 unwrap2) {
        _fundW(w, alice, 300);
        vm.prank(alice);
        w.wrap(u, 100);
        wrap1 = _g();
        vm.prank(alice);
        w.wrap(u, 100);
        wrap2 = _g();
        vm.prank(alice);
        w.unwrap(u, 50, alice, 0);
        unwrap1 = _g();
        vm.prank(alice);
        w.unwrap(u, 50, alice, 0);
        unwrap2 = _g();
    }

    function test_gas_wrapUnwrap() public {
        (uint256 a1, uint256 a2, uint256 a3, uint256 a4) =
            _pair(_hybWith(1 | (uint256(1) << GovernanceBits.MINTABLE), u, 1));
        (uint256 b1, uint256 b2, uint256 b3, uint256 b4) = _pair(_hyb());
        WrappedToken w = _hyb();
        _set(w, _cfg1(0, 730, L(1000, 0, 1 days), OFF(), L(1000, 0, 1 days), OFF()), true, false, false);
        (uint256 c1, uint256 c2, uint256 c3, uint256 c4) = _pair(w);
        emit log_named_uint("off: wrap first", a1);
        emit log_named_uint("off: wrap later", a2);
        emit log_named_uint("off: unwrap first", a3);
        emit log_named_uint("off: unwrap later", a4);
        emit log_named_uint("bits, unconfigured: wrap first", b1);
        emit log_named_uint("bits, unconfigured: wrap later", b2);
        emit log_named_uint("bits, unconfigured: unwrap first", b3);
        emit log_named_uint("bits, unconfigured: unwrap later", b4);
        emit log_named_uint("tracked: wrap first", c1);
        emit log_named_uint("tracked: wrap later", c2);
        emit log_named_uint("tracked: unwrap first", c3);
        emit log_named_uint("tracked: unwrap later", c4);
        assertEq(b2, a2, "+0: a later wrap with the bits unconfigured");
        assertEq(b4, a4, "+0: a later unwrap with the bits unconfigured");
        // the pins (group 3l, new): regular gas of the transaction (EIP-8037 state gas apart); fix3 CTR-GOV-0028 (the admin
        // entries' selectors move the dispatch tree, nothing in the wrap path): wrap 114,814 -> 114,836, unwrap 113,481 ->
        // 113,436, tracked 135,718 -> 135,740, 135,855 -> 135,877, 140,032 -> 139,987, 140,446 -> 140,401; fix3 owner
        // 2026-11-13 (`renounceRole(uint8,bytes32)`: the dispatch tree again): wrap 114,836 -> 114,814, unwrap 113,436 ->
        // 113,414, tracked 135,740 -> 135,718, 135,877 -> 135,855, 139,987 -> 139,965, 140,401 -> 140,379; round 3zc (CTR-GOV-0030,
        // the counter `totalWrapped` and the cap `maxWrapSupply`, two new slots of `scaas.underlying`): a wrap +14,531 to
        // +14,547 (a cold read-modify-write of `totalWrapped` and a cold read of `maxWrapSupply`), an unwrap +12,497 to
        // +12,513 (the read-modify-write of `totalWrapped`; the unwrap reads no cap): wrap 114,814 -> 129,361, unwrap
        // 113,414 -> 125,927, tracked 135,718 -> 150,249, 135,855 -> 150,386, 139,965 -> 152,462, 140,379 -> 152,876;
        // contract toolchain round 2026-11-29 (solc 0.8.38, OpenZeppelin 5.7.0 codegen): wrap 129,361 -> 129,185, unwrap
        // 125,927 -> 125,758, tracked 150,249 -> 150,072, 150,386 -> 150,209, 152,462 -> 152,292, 152,876 -> 152,706;
        // core-l0 T2d (CTR-TOK-0004 Change, owner 2026-12-04: a wrap pulls only the multiple, `WrappedLib._used`): a wrap
        // +1,113, the unwrap unchanged: wrap 129,185 -> 130,298, tracked 150,072 -> 151,185, 150,209 -> 151,322;
        // the role-holder level (CTR-GOV-0038: its entries in the dispatch tree, nothing in the wrap path): the unwrap alone +22,
        // 125,758 -> 125,780, tracked 152,292 -> 152,314, 152,706 -> 152,728
        assertEq(a1, 130_298, "off wrap");
        assertEq(a3, 125_780, "off unwrap");
        assertEq(b1, 130_298, "unconfigured wrap");
        assertEq(b3, 125_780, "unconfigured unwrap");
        assertEq(c1, 151_185, "tracked wrap first");
        assertEq(c2, 151_322, "tracked wrap later");
        assertEq(c3, 152_314, "tracked unwrap first");
        assertEq(c4, 152_728, "tracked unwrap later");
    }
}
