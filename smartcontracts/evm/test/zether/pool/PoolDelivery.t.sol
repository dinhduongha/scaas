// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IOpenFactory} from "../../../src/factory/IOpenFactory.sol";
import {IZetherPool} from "../../../src/zether/pool/IZetherPool.sol";
import {ZetherPoolLib} from "../../../src/zether/pool/ZetherPoolLib.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {PoolFixture} from "./harness/PoolFixture.sol";

/// FORGE-ONLY: the delivery helpers of `ZetherPoolLib` over this contract's own pool storage.
contract DeliveryHarness {
    function hash(ZetherPoolTypes.ZetherPoolDelivery calldata d) external pure returns (bytes32) {
        return ZetherPoolLib._deliveryHash(d);
    }

    function check(ZetherPoolTypes.ZetherPoolDelivery calldata d, bool creator) external pure {
        ZetherPoolLib._checkDelivery(d, creator);
    }

    function store(uint32 leafIndex, ZetherPoolTypes.ZetherPoolDelivery calldata d) external {
        ZetherPoolLib._storeDelivery(leafIndex, d);
    }

    function deliveries(uint32 from, uint32 n)
        external
        view
        returns (ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory)
    {
        return ZetherPoolLib.poolDeliveries(from, n);
    }

    function count() external view returns (uint64) {
        return ZetherPoolLib.poolDeliveryCount();
    }
}

/// @notice zether-pool L2 Task 15 (ZAP-0011, ZAP-0055's contract checks): the one empty form and its zero hash, the populated
///         hash against `smartcontracts/vectors/zether-pool/delivery.json` (written by clientkeys), the length checks
///         (`DeliveryMalformed`) under `CREATOR` and `LINEAGE`, and the records stored by SSTORE2 and read back from state
///         (`poolDeliveries`, `poolDeliveryCount`, on a token's face too). UNAUDITED.
contract PoolDeliveryTest is PoolFixture {
    DeliveryHarness h;
    string vec;

    function setUp() public {
        h = new DeliveryHarness();
        vec = vm.readFile(string.concat(vm.projectRoot(), "/../vectors/zether-pool/delivery.json"));
    }

    function _n() internal view returns (uint256 n) {
        while (vm.keyExistsJson(vec, string.concat(".rows[", vm.toString(n), "]"))) ++n;
    }

    function _row(uint256 i)
        internal
        view
        returns (string memory name, bool creator, bool ok, bytes32 want, ZetherPoolTypes.ZetherPoolDelivery memory d)
    {
        string memory p = string.concat(".rows[", vm.toString(i), "]");
        name = vm.parseJsonString(vec, string.concat(p, ".name"));
        creator = vm.parseJsonBool(vec, string.concat(p, ".creator"));
        ok = keccak256(bytes(vm.parseJsonString(vec, string.concat(p, ".result")))) == keccak256("ok");
        want = vm.parseJsonBytes32(vec, string.concat(p, ".deliveryHash"));
        d.kemScheme = uint8(vm.parseJsonUint(vec, string.concat(p, ".kemScheme")));
        d.kemCt = vm.parseJsonBytes(vec, string.concat(p, ".kemCt"));
        d.sealedNote = vm.parseJsonBytes(vec, string.concat(p, ".sealedNote"));
        d.creatorMemo = vm.parseJsonBytes(vec, string.concat(p, ".creatorMemo"));
    }

    function _find(string memory want)
        internal
        view
        returns (bool creator, ZetherPoolTypes.ZetherPoolDelivery memory d)
    {
        for (uint256 i; i < _n(); ++i) {
            string memory name;
            (name, creator,,, d) = _row(i);
            if (keccak256(bytes(name)) == keccak256(bytes(want))) return (creator, d);
        }
        revert(string.concat("no row ", want));
    }

    function test_emptyFormHashIsZero() public view {
        ZetherPoolTypes.ZetherPoolDelivery memory d;
        assertEq(h.hash(d), bytes32(0), "the empty form");
        h.check(d, true);
        h.check(d, false);
        (, d) = _find("empty");
        assertEq(h.hash(d), bytes32(0), "the vector's empty row");
    }

    /// Every well-formed row: its hash is the vector's and `keccak256(abi.encode(d))`, non-zero when populated.
    function test_populatedHashEqualsVector() public view {
        uint256 populated;
        for (uint256 i; i < _n(); ++i) {
            (string memory name, bool creator, bool ok, bytes32 want, ZetherPoolTypes.ZetherPoolDelivery memory d) =
                _row(i);
            if (!ok) continue;
            h.check(d, creator);
            assertEq(h.hash(d), want, name);
            if (d.kemScheme != 0) {
                assertEq(want, keccak256(abi.encode(d)), name);
                assertTrue(want != 0, name);
                ++populated;
            }
        }
        assertEq(populated, 2, "CREATOR and LINEAGE");
    }

    /// Each malformed row of the vectors (`kemScheme = 0` with one field, each length off by one either way, a memo
    /// under `LINEAGE`, none under `CREATOR`, `kemScheme = 2`) refused, beside its mode's accepted record.
    function test_malformedForms() public {
        uint256 refused;
        for (uint256 i; i < _n(); ++i) {
            (string memory name, bool creator, bool ok,, ZetherPoolTypes.ZetherPoolDelivery memory d) = _row(i);
            if (ok) continue;
            (, ZetherPoolTypes.ZetherPoolDelivery memory good) =
                _find(creator ? "populated/creator" : "populated/lineage");
            h.check(good, creator);
            vm.expectRevert(IZetherPool.DeliveryMalformed.selector);
            h.check(d, creator);
            ++refused;
            emit log(name);
        }
        assertEq(refused, 12, "the malformed rows");
    }

    /// `_storeDelivery` writes `kemScheme ‖ kemCt ‖ sealedNote ‖ creatorMemo` by SSTORE2 under the next index with its
    /// leaf (the empty form stores nothing); `poolDeliveries` reads every field back from state, pages bounded at 100.
    function test_recordReadBackFromState() public {
        (, ZetherPoolTypes.ZetherPoolDelivery memory c) = _find("populated/creator");
        (, ZetherPoolTypes.ZetherPoolDelivery memory l) = _find("populated/lineage");
        ZetherPoolTypes.ZetherPoolDelivery memory e;
        h.store(7, c);
        h.store(9, e);
        h.store(11, l);
        assertEq(h.count(), 2, "two records, the empty form none");
        ZetherPoolTypes.ZetherPoolDeliveryRecord[] memory r = h.deliveries(0, 100);
        assertEq(r.length, 2);
        assertEq(r[0].leafIndex, 7);
        assertEq(abi.encode(r[0].delivery), abi.encode(c), "CREATOR record");
        assertEq(r[1].leafIndex, 11);
        assertEq(abi.encode(r[1].delivery), abi.encode(l), "LINEAGE record");
        assertEq(h.hash(r[0].delivery), h.hash(c), "the hash of what was read");
        r = h.deliveries(1, 5);
        assertEq(r.length, 1, "a page across the end");
        assertEq(r[0].leafIndex, 11);
        assertEq(h.deliveries(2, 5).length, 0, "from at the end");
        assertEq(h.deliveries(9, 5).length, 0, "from past the end");
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.PageTooLarge.selector, uint256(101)));
        h.deliveries(0, 101);
    }

    /// The views on a token's face (module O): a pool token has no record yet.
    function test_viewsOnTheFace() public {
        _poolStack();
        uint64 v = _release(2, SET_OK);
        address t = factory.createToken(
            IOpenFactory.TokenKind.NORMAL_ZETHER, v, abi.encode(_pcfg(2, false, _zp(0))), "delivery"
        );
        assertTrue(IZetherPool(t).poolOn());
        assertEq(IZetherPool(t).poolDeliveryCount(), 0);
        assertEq(IZetherPool(t).poolDeliveries(0, 100).length, 0);
        vm.expectRevert(abi.encodeWithSelector(IOpenFactory.PageTooLarge.selector, uint256(101)));
        IZetherPool(t).poolDeliveries(0, 101);
    }
}
