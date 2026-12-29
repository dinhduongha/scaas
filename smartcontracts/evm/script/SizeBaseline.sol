// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";

// The size gate's baseline (CTR-TOK-0024, ARCH-POS-0041): one file per source directory of `src/`,
// `size-baseline/<dir>.json`, read by scripts/size_gate.py and by these helpers.
string constant SIZE_BASELINE_DIR = "./size-baseline";

/// The baseline row `name` (a contract's runtime bytes): `false` when no file holds it. A row in two files is refused.
function sizeBaselineRow(string memory name) view returns (bool found, uint256 v) {
    Vm vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    Vm.DirEntry[] memory es = vm.readDir(SIZE_BASELINE_DIR);
    string memory k = string.concat(".", name);
    for (uint256 i; i < es.length; ++i) {
        if (es[i].isDir) continue;
        string memory j = vm.readFile(es[i].path);
        if (!vm.keyExistsJson(j, k)) continue;
        require(!found, string.concat("size-baseline: ", name, " in two files"));
        (found, v) = (true, vm.parseJsonUint(j, k));
    }
}

/// The baseline row `name`, which must exist.
function sizeBaseline(string memory name) view returns (uint256 v) {
    bool found;
    (found, v) = sizeBaselineRow(name);
    require(found, string.concat("size-baseline: no row ", name));
}
