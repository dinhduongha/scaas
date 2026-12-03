// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// gen-wallets.mjs (run through gen-wallets.sh): ROOT 24 words + passphrase -> SECONDARY 24 words (BIP-39 seed of ROOT
// with the passphrase, BIP-85 child index 0, 24 words). Prints the wallets of both seeds (each its BIP-39 seed with an
// empty BIP-39 passphrase): UAs (zether bls12381 EIP-2333 m/12381/60/0/7; mldsa44/65/87, fndsa512/1024, slhdsa128s at
// account 0 index 0) and the native wallets of every network clientkeys derives (account 0; Pi Network = Stellar keys
// under SLIP-44 314159; TON and Hedera ed25519 have no key-derived address: public key only).
// Same ROOT + same passphrase => same SECONDARY => same wallets. clientkeys is the byte reference. UNAUDITED tool.
// Env: SCAAS_PP passphrase (required). SCAAS_ROOT set: recover mode, print once for that ROOT and exit.
//      Unset: generate mode, loop until kept. SCAAS_OUT: file for the kept SECONDARY words (mode 600).
import { createInterface } from "node:readline/promises";
import { stdin, stdout, env, exit } from "node:process";
import { writeFileSync } from "node:fs";
const ck = (f) => import(new URL(`../src/${f}`, import.meta.url));
const { generateEntropy, entropyToWords, wordsToEntropy, normalizeMnemonic, seedFromWords, bip85Child, deriveKey } =
  await ck("seed.js");
const { deriveUAKey } = await ck("uakey.js");
const { deriveConfKey } = await ck("zether.js");
const { uaUrn } = await ck("soroban.js");
const { polkadotKey } = await ck("substrate.js");

const pp = env.SCAAS_PP ?? "";
const given = env.SCAAS_ROOT ? normalizeMnemonic(env.SCAAS_ROOT) : null;
const outFile = env.SCAAS_OUT;
delete env.SCAAS_PP;
delete env.SCAAS_ROOT;
if (!pp) {
  console.error("empty passphrase");
  exit(1);
}
if (given) {
  if (given.split(" ").length !== 24) {
    console.error("ROOT must be 24 words");
    exit(1);
  }
  wordsToEntropy(given).fill(0); // refuses a bad checksum
}

const PQ = [
  ["mldsa44", 0x0130],
  ["mldsa65", 0x0131],
  ["mldsa87", 0x0134],
  ["fndsa512", 0x0132],
  ["fndsa1024", 0x0135],
  ["slhdsa128s", 0x0133],
];
const hx = (b) => (typeof b === "string" ? b.replace(/^0x/, "") : Buffer.from(b).toString("hex"));

// Native wallets of every network clientkeys derives (account 0). No address on chain-assigned ids (Hedera ed25519, TON
// contract wallets): the public key only.
const NATIVE = [
  ["evm", "ETH/EVM"],
  ["bitcoin_p2wpkh", "BTC p2wpkh"],
  ["bitcoin_p2tr", "BTC p2tr"],
  ["cosmos", "Cosmos"],
  ["stellar", "XLM"],
  ["pi", "Pi Network"],
  ["solana", "Solana"],
  ["near", "NEAR"],
  ["aptos", "Aptos"],
  ["sui", "Sui"],
  ["ton", "TON"],
  ["hedera_ecdsa", "Hedera ecdsa"],
  ["hedera_ed25519", "Hedera ed25519"],
];
function wallets(words) {
  const seed = seedFromWords(words);
  const rows = [];
  for (const [net, label] of NATIVE) {
    // Pi Network: Stellar keys and addresses under its SLIP-44 coin type 314159
    const k = net === "pi" ? deriveKey(seed, "stellar", 0, { coinType: 314159 }) : deriveKey(seed, net, 0);
    k.privateKey.fill(0);
    rows.push(k.address ? [label, k.address] : [`${label} pk`, `${k.curve} ${hx(k.publicKey)}`]);
  }
  const e = wordsToEntropy(words);
  const dot = polkadotKey(e, "");
  e.fill(0);
  dot.privateKey.fill(0);
  rows.push(["Polkadot", dot.address]);
  const z = deriveConfKey(seed, { curve: "bls12381", coin: 60, account: 0 });
  z.x.fill(0);
  rows.push(["UA zether", uaUrn(0x0141, "0x" + hx(z.UA))]);
  for (const [name, kind] of PQ) rows.push([`UA ${name}`, uaUrn(kind, "0x" + hx(deriveUAKey(seed, { kind }).ua))]);
  seed.fill(0);
  return rows;
}
function secondaryOf(root) {
  const rootSeed = seedFromWords(root, pp);
  const child = bip85Child(rootSeed, 0, 24);
  rootSeed.fill(0);
  child.entropy.fill(0);
  return child.words.join(" ");
}
const printRows = (title, words) => {
  console.log(`\n== ${title}`);
  for (const [k, v] of wallets(words)) console.log(`   ${k.padEnd(17)} ${v}`);
};
function show(root, second, showRootWords) {
  if (showRootWords) console.log(`\n== ROOT (store it):\n${root}`);
  printRows("Wallets of the ROOT seed (no BIP-39 passphrase)", root);
  console.log(`\n== SECONDARY (from ROOT + passphrase):\n${second}`);
  printRows("Wallets of the SECONDARY seed", second);
}

if (given) {
  const second = secondaryOf(given);
  show(given, second, false);
  if (outFile) writeFileSync(outFile, second + "\n", { mode: 0o600 });
  exit(0);
}
const rl = createInterface({ input: stdin, output: stdout });
for (;;) {
  const e = generateEntropy();
  const root = entropyToWords(e).join(" ");
  e.fill(0);
  const second = secondaryOf(root);
  show(root, second, true);
  const a = (await rl.question("\nKeep? [y = keep / Enter = new pair / q = quit] ")).trim().toLowerCase();
  stdout.write("\x1b[2J\x1b[3J\x1b[H");
  if (a === "y") {
    console.log("Kept.");
    printRows("Wallets of the ROOT seed (no BIP-39 passphrase)", root);
    printRows("Wallets of the SECONDARY seed", second);
    if (outFile) writeFileSync(outFile, second + "\n", { mode: 0o600 });
    break;
  }
  if (a === "q") break;
}
rl.close();
