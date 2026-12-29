// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {noVerdict} from "./helpers/PqzVerdicts.sol";
import {PqzFixture} from "./helpers/PqzFixture.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {UACall} from "../ua/UACall.sol";
import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {PqzNamed} from "./helpers/PqzNamed.sol";

using PqzNamed for NormalPqzToken;
using PqzNamed for IPqzToken;

/// UA-8 Task A6 (UA8-D8, D9; ruling A5-c1): a PQZ token holds only proven PQZ keys. `PqzCore._keyPtr` reads
/// `pqzKeyOf(ua)` and refuses an unproven key with `AccountNotRegistered(ua)`, as for a UA without a key.
contract PqzUaPortableTest is PqzFixture {
    function setUp() public {
        _stack();
        tok = _newToken("pqz");
    }

    /// An `mldsa65` UA registered with a PQZ key and its proof hash but without the proof bytes: unproven.
    function _unproven(uint8 seed) internal returns (bytes32 u) {
        u = UACall.register(reg, UAKinds.MLDSA65, _mlPk(seed), _pqzAttrs(_pk(seed)), new bytes(ML65_SIG), "");
        (, address ptr,, bool proven) = reg.pqzKeyOf(u);
        assertTrue(ptr != address(0), "the key is stored");
        assertFalse(proven);
    }

    /// `u` is no PQZ account: shield target, recipient leg and sender alike.
    function _assertNoAccount(bytes32 u) internal {
        bytes memory err = abi.encodeWithSelector(IPqzToken.AccountNotRegistered.selector, u);
        _public(tok, address(this), SCALE);
        vm.expectRevert(err);
        tok.mtxShield(u, 1);
        _transfer(tok, carol, alice, bytes32(0), 100, false); // alice: one pending entry
        bytes memory out = _out(60, true);
        bytes memory pl = _payload(1, 0, alice, u, bytes32(0), out, "");
        vm.expectRevert(err); // credit to `u`
        tok.mtxConfidentialTransferSingle(_ts(pl), hex"01", _pqAuth(), "", noVerdict());
        pl = _payload(0, 0, u, bob, bytes32(0), out, "");
        vm.expectRevert(err); // `u` as sender
        tok.mtxConfidentialTransferSingle(_ts(pl), hex"01", _pqAuth(), "", noVerdict());
    }

    function test_ua_portable_pqzTokenRefusesUnproven() public {
        _assertNoAccount(_unproven(30));
    }

    /// `u` is a PQZ account: a shield and a credit land as pending entries.
    function _assertAccount(bytes32 u) internal {
        _fund(tok, u, 5);
        _transfer(tok, carol, u, bytes32(0), 101, false);
        assertEq(tok.pqzAccount(u, 0).pendingCount, 2, "a shield and a credit");
    }

    /// The proof stored later by a third party (`storePqzPop`, `R_REG` accepted by the verifier) makes the key proven:
    /// the token takes it.
    function test_ua_portable_pqzTokenAcceptsAfterStorePqzPop() public {
        bytes32 u = _unproven(31);
        vm.prank(address(0x7111D), address(0x7111D));
        reg.storePqzPop(u, 0, hex"aa");
        (,,, bool proven) = reg.pqzKeyOf(u);
        assertTrue(proven);
        _assertAccount(u);
    }

    /// Ruling A1-I1: a key added after `register` by `setPqzKey` is unproven (no PQZ account) until its proof, over
    /// `uaMessage(0x0142, PURPOSE_PQZ_KEY, pqzKeyDigest(ua, keyHash))`, is stored by `storePqzPop`.
    function test_ua_portable_pqzTokenSetPqzKeyThenProve() public {
        bytes32 u = _mldsaUA(32);
        reg.setPqzKey(u, 0, _pk(32), keccak256(hex"bb"), UACall.sig(new bytes(ML65_SIG)));
        _assertNoAccount(u);
        reg.storePqzPop(u, 0, hex"bb");
        (,,, bool proven) = reg.pqzKeyOf(u);
        assertTrue(proven);
        _assertAccount(u);
    }
}
