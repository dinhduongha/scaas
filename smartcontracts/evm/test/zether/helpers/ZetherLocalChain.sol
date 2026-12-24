// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {SG_VM} from "../../gas/SdkGasOps.sol";

/// One call and all the state it reads, for a real chain (`runs/2026-12-22-zether-tax-local-chain.py`, from the repository's
/// root, which sets `ZTAX_LOCAL_CHAIN` and reads the file): `cache/test-fixtures/ztax-<name>.json`. The call is made here
/// first and must land; the file holds the code of every account it reaches and every slot access in order with the value
/// before it (`dumpState` leaves out the libraries forge linked). A mocked answer is no state: none may be in the call. Test
/// only.
function localChainCall(string memory name, address from, address to, bytes memory data) {
    string memory k = "ztax-call";
    SG_VM.serializeAddress(k, "from", from);
    SG_VM.serializeAddress(k, "to", to);
    SG_VM.serializeUint(k, "nonce", SG_VM.getNonce(to)); // `to` creates the memos' data contracts
    SG_VM.serializeUint(k, "timestamp", block.timestamp);
    SG_VM.serializeUint(k, "chainId", block.chainid);
    SG_VM.startStateDiffRecording();
    SG_VM.prank(from);
    (bool ok,) = to.call(data);
    require(ok, "the call lands in forge");
    Vm.AccountAccess[] memory a = SG_VM.stopAndReturnStateDiff();
    uint256 n;
    for (uint256 i; i < a.length; ++i) {
        n += a[i].storageAccesses.length;
    }
    (address[] memory at, bytes[] memory code) = (new address[](a.length), new bytes[](a.length));
    (address[] memory slotAt, bytes32[] memory slot, bytes32[] memory value) =
        (new address[](n), new bytes32[](n), new bytes32[](n));
    n = 0;
    for (uint256 i; i < a.length; ++i) {
        (at[i], code[i]) = (a[i].account, _codeBefore(a, i, to));
        for (uint256 j; j < a[i].storageAccesses.length; ++j) {
            Vm.StorageAccess memory s = a[i].storageAccesses[j];
            (slotAt[n], slot[n], value[n++]) = (s.account, s.slot, s.previousValue);
        }
    }
    SG_VM.serializeAddress(k, "accounts", at);
    SG_VM.serializeAddress(k, "slotAccounts", slotAt);
    SG_VM.serializeBytes32(k, "slots", slot);
    SG_VM.serializeBytes32(k, "values", value);
    SG_VM.serializeBytes(k, "data", data);
    SG_VM.createDir("cache/test-fixtures", true);
    // the largest field last: each `serialize` returns the whole object
    SG_VM.writeJson(SG_VM.serializeBytes(k, "codes", code), string.concat("cache/test-fixtures/ztax-", name, ".json"));
}

/// The code of the account of access `n` at its first access, empty at a later one and for a contract `to` creates (forge's
/// own deployments of the libraries it linked are in the record too: those are the state).
function _codeBefore(Vm.AccountAccess[] memory a, uint256 n, address to) view returns (bytes memory) {
    if (a[n].kind == VmSafe.AccountAccessKind.Create && a[n].accessor == to) return "";
    for (uint256 i; i < n; ++i) {
        if (a[i].account == a[n].account) return "";
    }
    return a[n].account.code;
}

function localChainOn() view returns (bool) {
    return SG_VM.envOr("ZTAX_LOCAL_CHAIN", false);
}
