// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The sibling code set fixed at deploy (controller call D1, review T-4), from the compiled build/<name>.json: what the
// Mandate and the DEX store of the jetton wallet code (hash, depth) and the router's whole set. The tests build their
// init data with it; a deployer builds the same and checks a deployed contract's `get_code_set` against it.
//   node scripts/codes.js    prints the set as JSON (hashes 0x-hex, the router's codes cell as BOC hex)
const { beginCell, Cell } = require("@ton/core");
const fs = require("fs");
const path = require("path");

const BUILD = path.join(__dirname, "..", "build");

function codeOf(name) {
  return Cell.fromBase64(JSON.parse(fs.readFileSync(path.join(BUILD, `${name}.json`), "utf8")).codeBoc64);
}

/// CDATASIZE: distinct cells of the tree (by hash) and their data bits.
function dataSize(c) {
  const seen = new Set();
  let bits = 0;
  const walk = (x) => {
    const h = x.hash().toString("hex");
    if (seen.has(h)) return;
    seen.add(h);
    bits += x.bits.length;
    x.refs.forEach(walk);
  };
  walk(c);
  return { cells: seen.size, bits };
}

const u256 = (c) => BigInt("0x" + c.hash().toString("hex"));

/// What the Mandate, the DEX and the router store of the wallet code: `hash:uint256 depth:uint16`.
function storeWalletRef(b) {
  const w = codeOf("jetton-wallet");
  return b.storeUint(u256(w), 256).storeUint(w.depth(), 16);
}

/// The router's code set: `walletCodeHash walletCodeDepth walletCells walletBits mandateHash ^executorCode`.
function routerCodes() {
  const ws = dataSize(codeOf("jetton-wallet"));
  return storeWalletRef(beginCell())
    .storeUint(ws.cells, 32)
    .storeUint(ws.bits, 32)
    .storeUint(u256(codeOf("mandate")), 256)
    .storeRef(codeOf("relay-executor"))
    .endCell();
}

module.exports = { codeOf, dataSize, storeWalletRef, routerCodes };

if (require.main === module) {
  const w = codeOf("jetton-wallet");
  const ws = dataSize(w);
  const hex = (c) => "0x" + c.hash().toString("hex");
  const out = {
    wallet: { hash: hex(w), depth: w.depth(), cells: ws.cells, bits: ws.bits },
    mandate: hex(codeOf("mandate")),
    executor: hex(codeOf("relay-executor")),
    routerCodes: routerCodes().toBoc().toString("hex"),
  };
  console.log(JSON.stringify(out, null, 2));
}
