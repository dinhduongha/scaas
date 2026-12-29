// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// scripts/gen-wallets.{sh,mjs}: secrets on fd 3, never the environment (Fable D-6); passphrases read exactly (cx D-13);
// recover mode explicit, an empty or invalid ROOT refused (cx G-10); the 24-word lines on /dev/tty only, the public listing
// on stdout, no terminal no run (cx G-9); every UA signing handle wiped (cx D-15). The pty runs use util-linux `script`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, existsSync, rmSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const DIR = fileURLToPath(new URL("..", import.meta.url));
const SH = join(DIR, "scripts/gen-wallets.sh");
const MJS = join(DIR, "scripts/gen-wallets.mjs");
const SPY = join(DIR, "test/gen-wallets-spy.mjs");
const ROOT = "abandon ".repeat(23) + "art";
const q = (s) => `'${s.replaceAll("'", "'\\''")}'`;

function withTmp(f) {
  const t = mkdtempSync(join(tmpdir(), "gen-wallets-"));
  try {
    return f(t);
  } finally {
    rmSync(t, { recursive: true, force: true });
  }
}

// A stand-in `node` first on PATH: records its argv, whether the environment holds a secret, and fd 3's bytes.
function fakeNode(t) {
  const bin = join(t, "bin");
  spawnSync("mkdir", [bin]);
  writeFileSync(
    join(bin, "node"),
    `#!/usr/bin/env bash\nprintf '%s\\n' "$@" > ${q(t)}/argv\nenv | grep -c '^SCAAS_PP=\\|^SCAAS_ROOT=' > ${q(t)}/env\n` +
      `if [ -e /dev/fd/3 ]; then cat <&3 > ${q(t)}/fd3; fi\n`,
  );
  chmodSync(join(bin, "node"), 0o755);
  return { ...process.env, PATH: `${bin}:${process.env.PATH}` };
}

test("gen-wallets.sh: the passphrase reaches node on fd 3 exactly, never in its environment", () =>
  withTmp((t) => {
    const r = spawnSync("bash", [SH], { input: " pp \n pp \nn\n", env: fakeNode(t) });
    assert.equal(r.status, 0, r.stderr.toString());
    assert.equal(readFileSync(join(t, "fd3"), "latin1"), " pp \0");
    assert.equal(readFileSync(join(t, "env"), "utf8").trim(), "0");
    assert.equal(readFileSync(join(t, "argv"), "utf8"), `${MJS}\n`);
  }));

test("gen-wallets.sh --recover: passphrase then ROOT on fd 3, the mode in argv; an empty ROOT never reaches node", () =>
  withTmp((t) => {
    const env = fakeNode(t);
    const r = spawnSync("bash", [SH, "--recover"], { input: `${ROOT}\n q \n\n`, env });
    assert.equal(r.status, 0, r.stderr.toString());
    assert.equal(readFileSync(join(t, "fd3"), "latin1"), ` q \0${ROOT}\0`);
    assert.equal(readFileSync(join(t, "env"), "utf8").trim(), "0");
    assert.equal(readFileSync(join(t, "argv"), "utf8"), `${MJS}\n--recover\n`);
    rmSync(join(t, "argv"));
    const e = spawnSync("bash", [SH, "--recover"], { input: "\nx\n", env });
    assert.equal(e.status, 1);
    assert.match(e.stderr.toString(), /empty ROOT/);
    assert.ok(!existsSync(join(t, "argv")), "node ran");
  }));

const run = (args, secrets, env = {}) =>
  withTmp((t) => {
    writeFileSync(join(t, "sec"), secrets);
    // setsid: no controlling terminal
    const r = spawnSync("setsid", ["-w", "bash", "-c", `exec node ${args} 3<${q(join(t, "sec"))}`], {
      env: { ...process.env, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { status: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
  });

test("gen-wallets.mjs refuses secrets in the environment, an empty or bad ROOT, and a run without a terminal", () => {
  const env = run(`${q(MJS)} --recover`, "", { SCAAS_PP: "x", SCAAS_ROOT: ROOT });
  assert.equal(env.status, 1);
  assert.match(env.err, /never go through the environment/);
  for (const [root, why] of [
    ["", /24 words/],
    ["   ", /24 words/],
    [ROOT.replace(/art$/, "abandon"), /./],
  ]) {
    const r = run(`${q(MJS)} --recover`, `x\0${root}\0`);
    assert.equal(r.status, 1, root);
    assert.match(r.err, why);
    assert.equal(r.out, "", root);
  }
  const plain = run(q(MJS), `x\0${ROOT}\0`);
  assert.equal(plain.status, 1, "a ROOT without --recover");
  for (const args of [`${q(MJS)} --recover`, q(MJS)]) {
    const r = run(args, args.endsWith("--recover") ? `x\0${ROOT}\0` : "x\0");
    assert.equal(r.status, 1, args);
    assert.match(r.err, /no terminal/);
    assert.equal(r.out, "", args);
  }
});

test("gen-wallets.mjs --recover on a terminal: words on the tty, addresses on stdout, every UA handle wiped", () =>
  withTmp((t) => {
    writeFileSync(join(t, "sec"), ` pp \0${ROOT}\0`);
    const cmd = `node --import ${q(SPY)} ${q(MJS)} --recover 3<${q(join(t, "sec"))} >${q(join(t, "out"))} 2>${q(join(t, "err"))}`;
    const r = spawnSync("script", ["-qec", cmd, join(t, "tty")], { stdio: ["ignore", "pipe", "pipe"] });
    assert.equal(r.status, 0, readFileSync(join(t, "err"), "utf8"));
    const [out, tty] = [readFileSync(join(t, "out"), "utf8"), readFileSync(join(t, "tty"), "utf8")];
    const second = tty.match(/== SECONDARY[^\n]*\r?\n([a-z ]+)/)[1].trim();
    assert.equal(second.split(" ").length, 24);
    assert.equal(out.split("\n").filter((l) => l.startsWith("   ")).length, 2 * 21);
    for (const w of [...ROOT.split(" "), ...second.split(" ")]) assert.ok(!out.includes(w), `"${w}" on stdout`);
    assert.match(readFileSync(join(t, "err"), "utf8"), /^uakey handles 12 wiped 12$/m);
    // the passphrase taken exactly: " pp " is another SECONDARY than "pp"
    writeFileSync(join(t, "sec"), `pp\0${ROOT}\0`);
    spawnSync("script", ["-qec", cmd, join(t, "tty")], { stdio: "ignore" });
    const other = readFileSync(join(t, "tty"), "utf8")
      .match(/== SECONDARY[^\n]*\r?\n([a-z ]+)/)[1]
      .trim();
    assert.notEqual(other, second);
  }));
