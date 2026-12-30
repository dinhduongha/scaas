// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2, Vm} from "forge-std/Test.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IZetherSecondAuditor} from "../../src/zether/IZetherSecondAuditor.sol";
import {IZetherToken} from "../../src/zether/IZetherToken.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {ZetherSecondAuditorFixture} from "./helpers/ZetherSecondAuditorFixture.sol";

/// The signed overload alone, so `abi.encodeCall` can name it.
interface ISecondSigned {
    function mtxConfidentialTransferSecondAuditor(
        MetaTxLib.UAEnvelope calldata e,
        IZetherToken.ZetherMulti calldata t,
        IZetherSecondAuditor.ZetherSecondAuditorArgs calldata a,
        bytes calldata proof,
        IUARegistry.UASig calldata auth
    ) external returns (bytes32);
}

/// @notice SAU-0030 (plan Task Z6): the largest number of payees of a transfer with C per record mode, by `ZetherGasLimit.t.sol`'s
///         method: each call an isolated transaction, every account's first credit, an inner fee to `carol`, the longest record
///         form of the mode; regular gas within 2^24 less 1 %, state gas out of the limit above it. 2^24 is one chain's cap
///         (EIP-7825): the contract takes sixteen in every form, and the prover's `aud2::max_recipients_aud2` takes its chain's
///         cap and reads the rows this file measures. `ZETHER_GAS_PROBE=1` with `--match-test test_measure --gas-limit
///         9000000000000000000 -vv` prints every `M`. UNAUDITED.
/// forge-config: default.isolate = true
contract ZetherSecondAuditorGasLimitTest is ZetherSecondAuditorFixture {
    uint256 private constant CAP = 1 << 24;
    uint256 private constant MARGIN = CAP / 100;
    /// The limit above the regular cap pays state gas: 54.3 M at fifteen payees with the full record and both auditors, 57.9 M at
    /// sixteen, whose regular gas is over 2^24 too.
    uint256 private constant LIMIT = CAP + 70_000_000;

    /// As `max_recipients_aud2(mode, auditor, Some(2^24))`.
    function _largest(uint8 mode, bool copy) private pure returns (uint256) {
        return mode == 0 ? 16 : copy ? 13 : 14;
    }

    function setUp() public {
        _second();
        tok = _token(uint8(ZetherTypes.AuditorMode.OPTIONAL), 0, 0);
        _public(tok, payer, 1000);
        for (uint256 j = 2; j < 18; ++j) {
            _payee(j);
        }
    }

    /// `m` payees none of whom has an account's credit yet, `carol` the inner fee's; `way` 0 direct, 1 `mtxExecute`, 2 the signed entry.
    function _call(uint256 m, uint8 mode, uint256 way) private returns (bytes memory) {
        Ask memory q = _ask(m, mode);
        for (uint256 j; j < m; ++j) {
            q.to[j] = _payee(j + 2);
        }
        (q.ben, q.payId) = (ZetherTypes.UA.unwrap(carol.ua), PAY);
        MetaTxLib.UAEnvelope memory e = _nEnv(0, 3);
        if (way != 0) q.binding = _uaBindingOf(tok, e);
        Call memory k = _made(q);
        bytes memory d = abi.encodeCall(IZetherSecondAuditor.mtxConfidentialTransferSecondAuditor, (k.t, k.a, k.proof));
        if (way == 0) return d;
        if (way == 2) {
            return abi.encodeCall(
                ISecondSigned.mtxConfidentialTransferSecondAuditor, (e, k.t, k.a, k.proof, _eoa(_signedDigest(e, k)))
            );
        }
        MetaTxLib.UAMetaTransaction memory t = MetaTxLib.UAMetaTransaction(
            e.from, d, e.batch, e.nonce, e.validUntil, e.mode, e.relayer, e.fee, e.feeRecipient
        );
        return abi.encodeCall(tok.mtxExecute, (t, _eoa(tok.mtxDigest(t))));
    }

    function _run(uint256 m, uint8 mode, uint256 way) private returns (bool ok, uint256 regular, uint256 state) {
        bytes memory d = _call(m, mode, way);
        uint256 snap = vm.snapshotState();
        (ok,) = address(tok).call{gas: LIMIT - 21_000}(d);
        Vm.Gas memory g = vm.lastCallGas();
        (regular, state) = (g.gasTotalUsed, uint256(int256(g.gasStateUsed)));
        vm.revertToState(snap);
        console2.log(
            string.concat(
                "AUD2 ",
                mode == 0 ? "commit-reveal" : "full record",
                audOut ? ", C alone" : ", both",
                [", direct", ", mtxExecute", ", signed entry"][way]
            )
        );
        console2.log("  M, calldata bytes", m, d.length);
        console2.log("  regular, state", regular, state);
    }

    function _edge(uint8 mode, bool copy) private {
        audOut = !copy;
        for (uint256 way; way < 3; ++way) {
            (bool ok, uint256 regular,) = _run(_largest(mode, copy), mode, way);
            assertTrue(ok, "the largest form settles");
            assertLe(regular, CAP - MARGIN, "regular gas within the cap less the margin");
        }
        if (_largest(mode, copy) == 16) return;
        (, uint256 next,) = _run(_largest(mode, copy) + 1, mode, 2);
        assertGt(next, CAP - MARGIN, "one payee more is over that cap");
        (bool all,,) = _run(16, mode, 2);
        assertTrue(all, "a chain with more gas a transaction settles sixteen: the contract has no lower bound");
    }

    function test_edge_commitReveal_both() public {
        _edge(0, true);
    }

    function test_edge_commitReveal_cAlone() public {
        _edge(0, false);
    }

    function test_edge_full_both() public {
        _edge(1, true);
    }

    function test_edge_full_cAlone() public {
        _edge(1, false);
    }

    /// Row 30: one and eight payees, the full record, both auditors: the reference limits of SAU-0060.
    function test_gas_tableRows() public {
        for (uint256 m = 1; m <= 8; m += 7) {
            (bool ok, uint256 regular, uint256 state) = _run(m, 1, 0);
            assertTrue(ok);
            assertLe(regular, CAP, "a transaction's regular gas");
            assertLe(regular + state, 60_000_000, "the reference block");
        }
    }

    /// The rows of `aud2.rs`'s gas table, over a chain's cap too; the contract takes no more than 16 whatever the gas.
    function test_measure_everyM() public {
        vm.skip(!vm.envOr("ZETHER_GAS_PROBE", false));
        for (uint256 c; c < 4; ++c) {
            audOut = c & 1 == 1;
            for (uint256 way; way < 3; ++way) {
                for (uint256 m = 1; m <= 16; ++m) {
                    (bool ok,,) = _run(m, uint8(c >> 1), way);
                    assertTrue(ok);
                }
            }
        }
    }
}
