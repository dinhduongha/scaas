// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";

Vm constant PRICES_VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

/// The node's own file, whose rows are the committed set's, and the path of its schedule in force last.
function lastSchedule() view returns (string memory j, string memory at) {
    j = PRICES_VM.readFile("../../pqz-core/nethermind/chain/engine-pqz.json");
    uint256 last;
    while (PRICES_VM.keyExistsJson(j, string.concat(".schedules[", PRICES_VM.toString(last + 1), "]"))) ++last;
    at = string.concat(".schedules[", PRICES_VM.toString(last), "]");
}

/// A price of that schedule that is no row's (`poolAppendMdsGas` and the like).
function scheduleWord(string memory name) view returns (uint256) {
    (string memory j, string memory at) = lastSchedule();
    return PRICES_VM.parseJsonUint(j, string.concat(at, ".", name));
}

/// The price of that schedule's row `(op, id, stmtLen)`.
function schedulePrice(uint256 op, bytes32 id, uint256 stmtLen) view returns (uint256) {
    (string memory j, string memory at) = lastSchedule();
    string memory rows = string.concat(at, ".pqz[");
    for (uint256 i;; ++i) {
        string memory r = string.concat(rows, PRICES_VM.toString(i), "]");
        try PRICES_VM.parseJsonUint(j, string.concat(r, ".op")) returns (uint256 o) {
            if (o != op) continue;
        } catch {
            revert(
                string.concat(
                    "engine-pqz.json: no price of op ",
                    PRICES_VM.toString(op),
                    " at ",
                    PRICES_VM.toString(stmtLen),
                    " bytes"
                )
            );
        }
        if (PRICES_VM.parseJsonUint(j, string.concat(r, ".stmtLen")) != stmtLen) continue;
        if (PRICES_VM.parseJsonBytes32(j, string.concat(r, ".id")) != id) continue;
        return PRICES_VM.parseJsonUint(j, string.concat(r, ".gas"));
    }
}
