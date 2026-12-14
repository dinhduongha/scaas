// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IOpenFactory} from "../../../../src/factory/IOpenFactory.sol";
import {IFactoryToken} from "../../../../src/factory/IFactoryToken.sol";
import {GovernanceBits} from "../../../../src/governance/GovernanceBits.sol";
import {IGovernance} from "../../../../src/governance/IGovernance.sol";
import {MetaTxLib} from "../../../../src/common/MetaTxLib.sol";
import {NormalZetherToken} from "../../../../src/zether/NormalZetherToken.sol";
import {ZetherKeys} from "../../helpers/ZetherKeys.sol";
import {IZetherPool} from "../../../../src/zether/pool/IZetherPool.sol";
import {ZetherPoolTypes} from "../../../../src/zether/pool/ZetherPoolTypes.sol";
import {EnvKit} from "../../../helpers/EnvKit.sol";
import {nid} from "../../../helpers/Ids.sol";
import {PoolWithdrawBase} from "./PoolWithdrawFixture.t.sol";

/// @notice zether-pool L2 Task 21 (the L2 plan's controller call 23): the scenario the entry-bound auditor-link rows are
///         made for, shared by the fixture writer below and `PoolAuditorLink.t.sol`. `PoolWithdrawBase`'s scenario, then
///         one more token L (kind 2, `CUSTOM` with `V`, `ALL`, `LINEAGE`, `auditorLink` on, the auditor bit 32 held by
///         this contract) whose auditor key is replaced once (`K1`, epoch 1) before three public deposits of the owner's
///         notes (`ρ = 0xA0 + i`). The rows (`_lcase`): 0 an honest linked `PUBLIC` withdraw; 1 the link over another
///         value (`cp_value_mismatch_auditor`); 2 circuit 1's `forgedCpOnPublicRow`. The proofs are the pool crate's
///         (`smartcontracts/vectors/zether-pool/link-entries.json`). UNAUDITED.
abstract contract PoolLinkBase is PoolWithdrawBase {
    uint256 constant K1 = 0xB0D1E5;
    uint256 constant LROWS = 3;

    address ltok;

    function _linkScenario() internal {
        _scenario();
        IFactoryToken.ZetherPoolConfig memory z = _zp(1);
        z.auditorLink = true;
        z.denominations = new uint64[](1);
        z.denominations[0] = V;
        IFactoryToken.TokenConfig memory c = _pcfg(2, true, z);
        c.features |= uint256(1) << GovernanceBits.AUDITOR;
        (c.admin, c.lockedFeatures) = (nid(address(this)), 0);
        ltok = factory.createToken(IOpenFactory.TokenKind(2), _release(2, SET_OK), abi.encode(c), bytes32(++saltN));
        bytes32 uid = EnvKit.codeUidOf(ltok);
        NormalZetherToken(ltok).mint(dAddr, 100 * V * SCALE, uid);
        IGovernance(ltok).grantRole(GovernanceBits.AUDITOR, nid(address(this)), uid);
        _rotate(K1, 1);
        for (uint256 i; i < LROWS; ++i) {
            _deposit(ltok, 0xA0 + i);
        }
    }

    /// The auditor key of L replaced by `[x]G` at `epoch` (no notice: the factory's `noticePeriod()` is 0).
    function _rotate(uint256 x, uint32 epoch) internal {
        NormalZetherToken t = NormalZetherToken(ltok);
        t.setAuditorKey(ZetherKeys.pub(x, bls), epoch, _auditorPop(t, x, epoch), EnvKit.codeUidOf(ltok));
    }

    /// Row `i`: its name, note index and forgery (`"forge"` of the pool crate's `Forge`, empty for none).
    function _lcase(uint256 i) internal pure returns (string memory name, string memory forge) {
        if (i == 0) return ("linked_public", "");
        if (i == 1) return ("value_mismatch", '{"sigmaValue": 7}');
        return ("cp_on_public_row", '{"cpOnNf": 5}');
    }

    string constant LFIX = "/../vectors/zether-pool/link-fixture.json";
    string constant LINKS = "/../vectors/zether-pool/link-entries.json";

    /// Row `i` of the fixture: `PUBLIC` 600 to `RCPT`, fee 5 to `RELAYER`, the token's auditor key and epoch.
    function _lfixtureRow(uint256 i) internal view returns (string memory r) {
        (string memory name, string memory forge) = _lcase(i);
        (, bytes32 uid) = _separator(ltok);
        (uint32 epoch,,,,) = NormalZetherToken(ltok).auditorState();
        r = string.concat(
            "{",
            _kv("name", _q(name)),
            ", ",
            _kv("seed", vm.toString(140 + i)),
            ", ",
            _kv("circuitId", "1"),
            ", ",
            _kv("token", _q(vm.toString(ltok))),
            ", ",
            _kv("chainUid", _q(vm.toString(uid))),
            ", ",
            _kv("chainId", vm.toString(block.chainid)),
            ", ",
            _kv("poolId", _q(vm.toString(bytes32(IZetherPool(ltok).poolId())))),
            ", "
        );
        r = string.concat(
            r,
            _kv("index", vm.toString(i)),
            ", ",
            _kv("label", _q(vm.toString(_labelOf(ltok, uint64(i))))),
            ", ",
            _kv("v", vm.toString(V)),
            ", ",
            _kv("rho", vm.toString(0xA0 + i)),
            ", ",
            _kv("leg", vm.toString(ZetherPoolTypes.LEG_PUBLIC)),
            ", ",
            _kv("recipient", _q(vm.toString(MetaTxLib.pad(RCPT)))),
            ", ",
            _kv("amount", "600"),
            ", ",
            _kv("relayer", _q(vm.toString(MetaTxLib.pad(RELAYER)))),
            ", "
        );
        r = string.concat(
            r,
            _kv("fee", "5"),
            ", ",
            _kv("validUntilBlock", vm.toString(VUB)),
            ", ",
            _kv("deliveryHash", _q(vm.toString(bytes32(0)))),
            ", ",
            _kv("yA", _q(vm.toString(NormalZetherToken(ltok).auditorKey()))),
            ", ",
            _kv("keyEpoch", vm.toString(epoch)),
            bytes(forge).length == 0 ? "" : string.concat(", ", _kv("forge", forge)),
            ", ",
            _kv("leaves", _leaves(ltok)),
            "}"
        );
    }
}

/// @notice Writes `link-fixture.json` with `LINK_FIXTURE=1`, else checks it (the L2 plan's controller call 23). Two steps,
///         from `smartcontracts/evm` (each in `scripts/capped`): 1. `LINK_FIXTURE=1 forge test --match-path
///         test/zether/pool/harness/PoolLinkFixture.t.sol`; 2. `zether-pool-vectors links write` (the proofs;
///         `link-entries.json`). UNAUDITED.
contract PoolLinkFixtureTest is PoolLinkBase {
    function setUp() public {
        _linkScenario();
    }

    function test_writeLinkFixture() public {
        string memory rows;
        for (uint256 i; i < LROWS; ++i) {
            rows = string.concat(rows, i == 0 ? "" : ",\n    ", _lfixtureRow(i));
        }
        string memory out = string.concat(
            "{\n  ",
            _kv(
                "comment",
                _q(
                    "Written by test/zether/pool/harness/PoolLinkFixture.t.sol (LINK_FIXTURE=1), do not edit: the state of each auditor-link withdraw row (L2 plan controller call 23). Test keys only. UNAUDITED."
                )
            ),
            ",\n  ",
            _kv("rows", string.concat("[\n    ", rows, "\n  ]")),
            "\n}\n"
        );
        if (vm.envOr("LINK_FIXTURE", false)) {
            vm.writeFile(_path(LFIX), out);
        } else {
            assertEq(out, vm.readFile(_path(LFIX)), "link-fixture.json is current (LINK_FIXTURE=1 rewrites it)");
        }
    }
}
