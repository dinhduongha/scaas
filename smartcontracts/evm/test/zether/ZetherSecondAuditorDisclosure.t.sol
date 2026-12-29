// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {ITransferDisclosure} from "../../src/zether/ITransferDisclosure.sol";
import {ZetherTypes} from "../../src/zether/ZetherTypes.sol";
import {ZetherKeys} from "./helpers/ZetherKeys.sol";
import {ZetherSecondAuditorFixture} from "./helpers/ZetherSecondAuditorFixture.sol";

/// @notice SAU-0050 (plan Task Z9; SAU-0080 rows 11, 15, 17): C opens its own copy with the key the entry's word fixes. The taxed
///         payment's case is in `ZetherSecondAuditorTaxed.t.sol`. UNAUDITED.
contract ZetherSecondAuditorDisclosureTest is ZetherSecondAuditorFixture {
    ITransferDisclosure.OpeningKind private constant K = ITransferDisclosure.OpeningKind.SECOND_AUDITOR;
    bytes private yA; // the shared auditor's key

    function setUp() public {
        _second();
        yA = ZetherKeys.pub(X_AUD, bls);
        tok = _token(uint8(ZetherTypes.AuditorMode.OPTIONAL), 0, 0);
    }

    function _open(bytes32 ref, uint256 j, uint256 v, uint256 x, bytes memory y, bytes memory d)
        private
        view
        returns (bytes memory)
    {
        (bytes memory a1, bytes memory a2, uint256 z) =
            abi.decode(_cpOpening(tok, x, ref, j, v, K, d), (bytes, bytes, uint256));
        return abi.encode(y, a1, a2, z);
    }

    /// Each leg of a two-payee transfer; another amount, leg, entry or key opens nothing.
    function test_eachLeg_andWhatItBinds() public {
        Ask memory q = _ask(2, 0);
        Call memory k = _made(q);
        bytes32 ref = _send(k);
        q.bal -= 21;
        Call memory l = _made(q);
        bytes32 other = _send(l);
        for (uint256 j; j < 2; ++j) {
            bytes memory d = abi.encode(k.t.legs[j].dAud);
            bytes memory o = _open(ref, j, q.v[j], X_C, chloe.y, d);
            assertTrue(_vta(tok, ref, j, q.v[j], K, o));
            assertFalse(_vta(tok, ref, j, q.v[j] + 1, K, o));
            assertFalse(_vta(tok, ref, 1 - j, q.v[1 - j], K, o), "another leg");
            assertFalse(_vta(tok, other, j, q.v[j], K, o), "another entry");
            // the same relation under another holder's key: its opening is good for it, and the entry's word is not its UA
            assertFalse(_vta(tok, ref, j, q.v[j], K, _open(ref, j, q.v[j], X_AUD, yA, d)), "another key");
            // C's key with another's response
            (, bytes memory a1, bytes memory a2, uint256 z) = abi.decode(o, (bytes, bytes, bytes, uint256));
            assertFalse(_vta(tok, ref, j, q.v[j], K, abi.encode(chloe.y, a1, a2, addmod(z, 1, ver.groupOrder()))));
            vm.expectRevert(ITransferDisclosure.OpeningMalformed.selector);
            dis.verifyTransferAmount(address(tok), ref, j, q.v[j], K, abi.encode(chloe.y, a1, a2, ver.groupOrder()));
            vm.expectRevert(ITransferDisclosure.OpeningMalformed.selector);
            dis.verifyTransferAmount(address(tok), ref, j, q.v[j], K, abi.encode(new bytes(96), a1, a2, z));
        }
    }

    /// The token's auditor, the payee and the sender open an entry with C as any entry.
    function test_builtKinds_onAnEntryWithC() public {
        Ask memory q = _ask(2, 1);
        Call memory k = _made(q);
        bytes32 ref = _send(k);
        ITransferDisclosure.OpeningKind o = ITransferDisclosure.OpeningKind.AUDITOR;
        bytes memory d = abi.encode(k.t.legs[1].dAud);
        assertTrue(_vta(tok, ref, 1, 11, o, _cpOpening(tok, X_AUD, ref, 1, 11, o, d)));
        assertFalse(_vta(tok, ref, 1, 11, o, _cpOpening(tok, X_C, ref, 1, 11, o, d)));
        o = ITransferDisclosure.OpeningKind.RECEIVER_X;
        assertTrue(_vta(tok, ref, 1, 11, o, _cpOpening(tok, carol.x, ref, 1, 11, o, abi.encode(k.t.dOut))));
        o = ITransferDisclosure.OpeningKind.SENDER_S;
        assertTrue(_vta(tok, ref, 1, 11, o, abi.encode(k.s)));
        assertFalse(_vta(tok, ref, 1, 12, o, abi.encode(k.s)));
        o = ITransferDisclosure.OpeningKind.SENDER_CP;
        assertTrue(_vta(tok, ref, 1, 11, o, _cpOpening(tok, k.s, ref, 1, 11, o, carol.y)));
        (bytes memory ct, bytes memory y) = dis.transferCiphertext(address(tok), ref, 1);
        assertEq(y, carol.y);
        assertEq(
            ct,
            bytes.concat(
                abi.encode(k.t.legs[1].cOut, k.t.dOut, k.t.legs[1].cAud, k.t.legs[1].dAud), abi.encode(k.a.cAud2[1])
            )
        );
        vm.expectRevert(abi.encodeWithSelector(ITransferDisclosure.BadRecipientIndex.selector, 2));
        dis.transferCiphertext(address(tok), ref, 2);
    }

    /// An entry without C has no such opening; its own kinds open it as before.
    function test_entryWithoutC() public {
        User[] memory to = new User[](1);
        to[0] = bob;
        uint256[] memory v = new uint256[](1);
        v[0] = 10;
        Tx memory t = _proveMulti(tok, alice, to, v, BAL, _none(), ZetherTypes.TransferMode.HASH);
        bytes32 ref = tok.mtxConfidentialTransferCompact(
            _zMulti(t.payload, _none()), _namedAud(_zMulti(t.payload, _none())), 0, t.proof
        );
        bytes memory d = abi.encode(_zMulti(t.payload, _none()).legs[0].dAud);
        assertFalse(_vta(tok, ref, 0, 10, K, _open(ref, 0, 10, X_C, chloe.y, d)));
        assertFalse(_vta(tok, ref, 0, 10, K, _open(ref, 0, 10, X_AUD, yA, d)), "the auditor's copy is not C's");
        ITransferDisclosure.OpeningKind o = ITransferDisclosure.OpeningKind.AUDITOR;
        assertTrue(_vta(tok, ref, 0, 10, o, _cpOpening(tok, X_AUD, ref, 0, 10, o, d)));
    }

    /// Row 11: the shared auditor as C, without its own copy; replaced since, its old copy still opens under the old key.
    function test_sharedKeyReplaced_oldEntryOpens() public {
        audOut = true;
        Ask memory q = _ask(1, 1);
        (q.c, q.yC) = (_uaOfKey(X_AUD), yA);
        Call memory k = _made(q);
        bytes32 ref = _send(k);
        bytes memory d = abi.encode(k.t.legs[0].dAud);
        bytes memory o = _open(ref, 0, 10, X_AUD, yA, d);
        assertTrue(_vta(tok, ref, 0, 10, K, o));
        tok.setAuditorKey(ZetherKeys.pub(0xB0D1E5, bls), 1, _auditorPop(tok, 0xB0D1E5, 1), uid);
        assertTrue(keccak256(tok.auditorKey()) != keccak256(yA), "control: replaced");
        assertTrue(_vta(tok, ref, 0, 10, K, o), "no key source is read");
        assertFalse(_vta(tok, ref, 0, 10, K, _open(ref, 0, 10, 0xB0D1E5, tok.auditorKey(), d)));
    }
}
