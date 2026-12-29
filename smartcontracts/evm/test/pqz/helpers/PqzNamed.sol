// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzTaxedPayment} from "../../../src/pqz/IPqzTaxedPayment.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";

// The three fields as an EIP-712 JSON field list, after `args`.
string constant T_NAMED =
    '{"name":"auditorUA","type":"bytes32"},{"name":"auditorKeyVersion","type":"uint64"},{"name":"auditorCheck","type":"uint8"},';

/// @notice The payments of a test that does not look at the named auditor (ABS-0001), as attached overloads without the three
///         fields: a payment with the auditor copies names the shared auditor, key version 0, flag 0; one without them names
///         none. The UA is read with `vm.load`, which no `vm.expectRevert` or `vm.prank` counts as the next call. A test of the
///         auditor, of its key's rotation or of a gas pin passes the fields itself.
library PqzNamed {
    Vm private constant _VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    // `scaas.pqz`'s `auditorUA` (`test/v2/layout/namespaces.json`: slot 7)
    bytes32 private constant _AUDITOR_UA =
        bytes32(uint256(0xda865ec17214f25b93cdb133d719c79392c290a4b9089fd0bba156256c521500) + 7);

    function sharedAuditor(address token) internal view returns (bytes32) {
        return _VM.load(token, _AUDITOR_UA);
    }

    function shared(address token, bool on) internal view returns (bytes32) {
        return on ? sharedAuditor(token) : bytes32(0);
    }

    function _on(IPqzToken.PqzTransferArgs memory t) private pure returns (bool) {
        return t.vAuditor.length != 0;
    }

    function _on(IPqzToken.PqzMultiArgs memory t) private pure returns (bool) {
        return t.legs.length != 0 && t.legs[0].vAuditor.length != 0;
    }

    function _on(IPqzTaxedPayment.PqzPayWithTaxArgs memory t) private pure returns (bool) {
        return t.vNetAuditor.length != 0;
    }

    function aud(address token, IPqzToken.PqzTransferArgs memory t) internal view returns (bytes32) {
        return shared(token, _on(t));
    }

    function aud(address token, IPqzToken.PqzMultiArgs memory t) internal view returns (bytes32) {
        return shared(token, _on(t));
    }

    function aud(address token, IPqzTaxedPayment.PqzPayWithTaxArgs memory t) internal view returns (bytes32) {
        return shared(token, _on(t));
    }

    /// The three fields as typed data's JSON members, after `args`.
    function json(bytes32 auditorUA) internal pure returns (string memory) {
        return string.concat('"auditorUA":"', _VM.toString(auditorUA), '","auditorKeyVersion":0,"auditorCheck":0,');
    }

    function mtxConfidentialTransfer(
        NormalPqzToken tok,
        IPqzToken.PqzMultiArgs memory t,
        bytes memory proof,
        IUARegistry.UASig memory pqzAuth,
        bytes memory accHint,
        IPqzToken.PqzSignedVerdict memory v
    ) internal returns (bytes32) {
        return tok.mtxConfidentialTransfer(t, aud(address(tok), t), 0, 0, proof, pqzAuth, accHint, v);
    }

    function mtxConfidentialTransfer(
        NormalPqzToken tok,
        MetaTxLib.UAEnvelope memory e,
        IPqzToken.PqzMultiArgs memory t,
        bytes memory proof,
        IUARegistry.UASig memory pqzAuth,
        bytes memory accHint,
        IUARegistry.UASig memory auth,
        IPqzToken.PqzSignedVerdict memory v
    ) internal returns (bytes32) {
        return tok.mtxConfidentialTransfer(e, t, aud(address(tok), t), 0, 0, proof, pqzAuth, accHint, auth, v);
    }

    function mtxConfidentialTransfer(
        IPqzToken tok,
        IPqzToken.PqzMultiArgs memory t,
        bytes memory proof,
        IUARegistry.UASig memory pqzAuth,
        bytes memory accHint,
        IPqzToken.PqzSignedVerdict memory v
    ) internal returns (bytes32) {
        return tok.mtxConfidentialTransfer(t, aud(address(tok), t), 0, 0, proof, pqzAuth, accHint, v);
    }

    function mtxConfidentialTransferCompact(
        NormalPqzToken tok,
        IPqzToken.PqzMultiArgs memory t,
        bytes memory proof,
        IUARegistry.UASig memory pqzAuth,
        bytes memory accHint,
        IPqzToken.PqzSignedVerdict memory v
    ) internal returns (bytes32) {
        return tok.mtxConfidentialTransferCompact(t, aud(address(tok), t), 0, 0, proof, pqzAuth, accHint, v);
    }

    function mtxConfidentialTransferCompact(
        NormalPqzToken tok,
        MetaTxLib.UAEnvelope memory e,
        IPqzToken.PqzMultiArgs memory t,
        bytes memory proof,
        IUARegistry.UASig memory pqzAuth,
        bytes memory accHint,
        IUARegistry.UASig memory auth,
        IPqzToken.PqzSignedVerdict memory v
    ) internal returns (bytes32) {
        return tok.mtxConfidentialTransferCompact(e, t, aud(address(tok), t), 0, 0, proof, pqzAuth, accHint, auth, v);
    }

    function mtxConfidentialTransferCompact(
        IPqzToken tok,
        IPqzToken.PqzMultiArgs memory t,
        bytes memory proof,
        IUARegistry.UASig memory pqzAuth,
        bytes memory accHint,
        IPqzToken.PqzSignedVerdict memory v
    ) internal returns (bytes32) {
        return tok.mtxConfidentialTransferCompact(t, aud(address(tok), t), 0, 0, proof, pqzAuth, accHint, v);
    }

    function mtxConfidentialTransferSingle(
        NormalPqzToken tok,
        IPqzToken.PqzTransferArgs memory t,
        bytes memory proof,
        IUARegistry.UASig memory pqzAuth,
        bytes memory accHint,
        IPqzToken.PqzSignedVerdict memory v
    ) internal returns (bytes32) {
        return tok.mtxConfidentialTransferSingle(t, aud(address(tok), t), 0, 0, proof, pqzAuth, accHint, v);
    }

    function mtxConfidentialTransferSingle(
        NormalPqzToken tok,
        MetaTxLib.UAEnvelope memory e,
        IPqzToken.PqzTransferArgs memory t,
        bytes memory proof,
        IUARegistry.UASig memory pqzAuth,
        bytes memory accHint,
        IUARegistry.UASig memory auth,
        IPqzToken.PqzSignedVerdict memory v
    ) internal returns (bytes32) {
        return tok.mtxConfidentialTransferSingle(e, t, aud(address(tok), t), 0, 0, proof, pqzAuth, accHint, auth, v);
    }

    function mtxConfidentialTransferSingle(
        IPqzToken tok,
        IPqzToken.PqzTransferArgs memory t,
        bytes memory proof,
        IUARegistry.UASig memory pqzAuth,
        bytes memory accHint,
        IPqzToken.PqzSignedVerdict memory v
    ) internal returns (bytes32) {
        return tok.mtxConfidentialTransferSingle(t, aud(address(tok), t), 0, 0, proof, pqzAuth, accHint, v);
    }

    function mtxConfidentialTransferSingleCompact(
        NormalPqzToken tok,
        IPqzToken.PqzTransferArgs memory t,
        bytes memory proof,
        IUARegistry.UASig memory pqzAuth,
        bytes memory accHint,
        IPqzToken.PqzSignedVerdict memory v
    ) internal returns (bytes32) {
        return tok.mtxConfidentialTransferSingleCompact(t, aud(address(tok), t), 0, 0, proof, pqzAuth, accHint, v);
    }

    function mtxConfidentialTransferSingleCompact(
        NormalPqzToken tok,
        MetaTxLib.UAEnvelope memory e,
        IPqzToken.PqzTransferArgs memory t,
        bytes memory proof,
        IUARegistry.UASig memory pqzAuth,
        bytes memory accHint,
        IUARegistry.UASig memory auth,
        IPqzToken.PqzSignedVerdict memory v
    ) internal returns (bytes32) {
        return tok.mtxConfidentialTransferSingleCompact(
            e, t, aud(address(tok), t), 0, 0, proof, pqzAuth, accHint, auth, v
        );
    }

    function mtxConfidentialTransferSingleCompact(
        IPqzToken tok,
        IPqzToken.PqzTransferArgs memory t,
        bytes memory proof,
        IUARegistry.UASig memory pqzAuth,
        bytes memory accHint,
        IPqzToken.PqzSignedVerdict memory v
    ) internal returns (bytes32) {
        return tok.mtxConfidentialTransferSingleCompact(t, aud(address(tok), t), 0, 0, proof, pqzAuth, accHint, v);
    }

    function transferStatement(NormalPqzToken tok, IPqzToken.PqzMultiArgs memory t, bytes32 binding)
        internal
        view
        returns (bytes memory)
    {
        return tok.transferStatement(t, aud(address(tok), t), 0, 0, binding);
    }

    function transferSingleStatement(NormalPqzToken tok, IPqzToken.PqzTransferArgs memory t, bytes32 binding)
        internal
        view
        returns (bytes memory)
    {
        return tok.transferSingleStatement(t, aud(address(tok), t), 0, 0, binding);
    }

    function mtxConfidentialPayWithTax(
        IPqzTaxedPayment tok,
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t,
        bytes memory proof,
        IUARegistry.UASig memory pqzAuth,
        bytes memory accHint,
        IPqzToken.PqzSignedVerdict memory v
    ) internal returns (bytes32) {
        return tok.mtxConfidentialPayWithTax(t, aud(address(tok), t), 0, 0, proof, pqzAuth, accHint, v);
    }

    function taxStatement(IPqzTaxedPayment tok, IPqzTaxedPayment.PqzPayWithTaxArgs memory t, bytes32 binding)
        internal
        view
        returns (bytes memory)
    {
        return tok.taxStatement(t, aud(address(tok), t), 0, 0, binding);
    }
}
