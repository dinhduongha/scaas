// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {NormalToken} from "../../src/metatx/NormalToken.sol";

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IRig, PlainRig, PqzRig, ZetherRig} from "./helpers/KindRigs.sol";
import {RegRig, ZetherRegRig, PqzRegRig} from "./helpers/RegKindRigs.sol";
import {RefServiceEscrow} from "./helpers/RefServiceEscrow.sol";
import {spDepositRef, spNoteRef, spPull} from "./helpers/ServicePullKit.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../src/ua/IUARegistry.sol";
import {IUALedger} from "../../src/metatx/IUALedger.sol";
import {MetaTokenBase} from "../../src/metatx/MetaTokenBase.sol";

/// @notice Service pull on every EVM kind (spec 2026-11-09-service-pull §6, §11; plan T77): `NORMAL`, `WRAPPED`, `NORMAL`
///         with the UA ledger off, the public side of `NORMAL_PQZ`, `WRAPPED_PQZ`, `NORMAL_ZETHER`, `WRAPPED_ZETHER`, and
///         the regulated kinds 8-13 (lists off, so S is eligible). One `RefServiceEscrow` per token; the signer `0xA11CE`,
///         funded on every rig, deposits, notes and is released to. The PQZ kinds are the committed set here; the gate runs
///         this file at the four sets (`script/pqz/at-set.sh`). UNAUDITED.
contract ServicePullKindsTest is Test {
    uint256 internal constant PK = 0xA11CE;
    address internal constant REL = address(0x7E1A);
    uint256 internal constant AMT = 1_000;
    uint256 internal constant LANE = 7;

    address internal signer = vm.addr(PK);
    string[] internal kinds;
    address[] internal toks;

    /// One rig per test (owner 2026-11-29): Foundry 1.9.0 charges `vm.deployCode` to the test, and the six rigs in one
    /// `setUp` passed the 2^33 test gas at n2816-kmax65536 (8,571,561,607 gas; 5,487,312,065 under Foundry 1.8.5, which
    /// charged the 3,086,303,941 of its `vm.deployCode` frames nothing). Each test loads its rig; their kinds sum to the 13.
    function _count(uint256 r) internal pure returns (uint256) {
        return [uint256(2), 3, 2, 2, 2, 2][r]; // 8-9; NORMAL, WRAPPED, NORMAL ledger off; 4-5; 2-3; 10-11; 12-13
    }

    function _load(uint256 r) internal {
        IRig rig;
        if (r == 0) {
            RegRig x = new RegRig();
            x.init();
            rig = IRig(address(x));
        } else if (r == 1) {
            PlainRig x = new PlainRig();
            x.init();
            rig = IRig(address(x));
        } else if (r == 2) {
            PqzRig x = new PqzRig();
            x.init();
            rig = IRig(address(x));
        } else if (r == 3) {
            ZetherRig x = new ZetherRig();
            x.init();
            rig = IRig(address(x));
        } else if (r == 4) {
            ZetherRegRig x = new ZetherRegRig();
            x.init();
            rig = IRig(address(x));
        } else {
            PqzRegRig x = new PqzRegRig();
            x.init();
            rig = IRig(address(x));
        }
        (string[] memory k, address[] memory t,) = rig.setup();
        for (uint256 i; i < t.length; ++i) {
            kinds.push(k[i]);
            toks.push(t[i]);
        }
        assertEq(toks.length, _count(r), "the rig's kinds");
    }

    function test_rigsCoverEveryKind() public pure {
        uint256 n;
        for (uint256 r; r < 6; ++r) {
            n += _count(r);
        }
        assertEq(n, 13, "the twelve kinds 0-5, 8-13 and NORMAL with the ledger off");
    }

    function _sig(address t, MetaTxLib.UAMetaTransfer memory x) internal view returns (IUARegistry.UASig memory a) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(PK, NormalToken(t).mtxTransferDigest(x));
        a.signature = abi.encodePacked(r, s, v);
    }

    function _regulated(string memory k) internal pure returns (bool) {
        bytes memory b = bytes(k);
        bytes memory suffix = bytes("_REGULATED");
        if (b.length < suffix.length) return false;
        for (uint256 i; i < suffix.length; ++i) {
            if (b[b.length - suffix.length + i] != suffix[i]) return false;
        }
        return true;
    }

    /// Every kind: `deposit` and `note` pulled (payer -> S, `UAPaymentSettled` with the operation digest), the custody
    /// recorded, both released back; `REGULATED` as the kind.
    function test_positive_everyKind_regulated() public {
        _load(0);
        _positive();
    }

    function test_positive_everyKind_plain() public {
        _load(1);
        _positive();
    }

    function test_positive_everyKind_pqz() public {
        _load(2);
        _positive();
    }

    function test_positive_everyKind_zether() public {
        _load(3);
        _positive();
    }

    function test_positive_everyKind_zetherRegulated() public {
        _load(4);
        _positive();
    }

    function test_positive_everyKind_pqzRegulated() public {
        _load(5);
        _positive();
    }

    function _positive() internal {
        for (uint256 i; i < toks.length; ++i) {
            address t = toks[i];
            RefServiceEscrow s = new RefServiceEscrow(t);
            assertEq(s.REGULATED(), _regulated(kinds[i]), kinds[i]);
            uint256 b0 = IERC20(t).balanceOf(signer);
            RefServiceEscrow.Deposit memory op =
                RefServiceEscrow.Deposit(MetaTxLib.pad(signer), AMT, uint64(block.timestamp + 1 hours), "kinds");
            bytes32 ref = spDepositRef(address(s), block.chainid, op);
            MetaTxLib.UAMetaTransfer memory x = spPull(op.payer, address(s), AMT, ref, LANE, 0, block.timestamp + 300);
            IUARegistry.UASig memory a = _sig(t, x);
            vm.expectEmit(t);
            emit IUALedger.UAPaymentSettled(op.payer, MetaTxLib.pad(address(s)), AMT, 0, address(s), ref);
            vm.prank(REL);
            s.deposit(op, x, a);
            RefServiceEscrow.Note memory nt = RefServiceEscrow.Note(op.payer, AMT, kinds[i], bytes(kinds[i]), "kinds");
            bytes32 nref = spNoteRef(address(s), block.chainid, nt);
            x = spPull(op.payer, address(s), AMT, nref, LANE, 1, block.timestamp + 300);
            a = _sig(t, x);
            vm.prank(REL);
            s.note(nt, x, a);
            assertEq(IERC20(t).balanceOf(address(s)), 2 * AMT, kinds[i]);
            assertEq(IERC20(t).balanceOf(signer), b0 - 2 * AMT, kinds[i]);
            assertEq(s.owed(), 2 * AMT, kinds[i]);
            s.release(nref);
            vm.warp(block.timestamp + 1 hours);
            s.release(ref);
            assertEq(IERC20(t).balanceOf(signer), b0, kinds[i]);
            assertEq(IERC20(t).balanceOf(address(s)), 0, kinds[i]);
        }
    }
}
