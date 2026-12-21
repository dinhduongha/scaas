// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Shared by `e2e`, `e2e_hedera`, `e2e_ua_portable_soroban` and `scaas-pqz-verifier/tests/anvil.rs` (by `#[path]`,
//! review V-8): the live fork gate (spec 2026-12-21-pq-kind-path
//! KP-23, plan Task 6) on a harness's own anvil, after it is up and before the harness's first broadcast. It runs
//! `smartcontracts/evm/script/fork_live_gate.py` (the gate's one implementation) from the deploy key's address, with
//! `--out out`: the probe built into the out directory the harness's `forge script` uses, the anvil's chain id and
//! block 0 hash read from it. A refusal fails the harness with the gate's line and the deploy key's nonce on that anvil,
//! read before the harness stops it.
#![allow(dead_code)]
use std::process::Command;
use std::sync::Mutex;

/// One gate at a time in a test binary: the probe's build writes one out directory.
static GATE: Mutex<()> = Mutex::new(());

fn sc() -> &'static str {
    concat!(env!("CARGO_MANIFEST_DIR"), "/../smartcontracts/evm")
}

/// The harness's anvil hardfork: `SCAAS_TEST_HARDFORK` (test code only, so the refusal case can run), else amsterdam.
pub fn hardfork() -> String {
    std::env::var("SCAAS_TEST_HARDFORK").unwrap_or_else(|_| "amsterdam".into())
}

/// The gate on `rpc` from `from`: Ok(the pass line), or Err(the refusal line, then `; the deploy key's nonce: <n>`).
pub fn gate(rpc: &str, from: &str) -> Result<String, String> {
    let _one = GATE.lock().unwrap_or_else(|e| e.into_inner());
    let o = Command::new("python3")
        .current_dir(sc())
        .args([
            "-I",
            "script/fork_live_gate.py",
            rpc,
            "--from",
            from,
            "--out",
            "out",
        ])
        .output()
        .map_err(|e| format!("[fork-gate] FAIL python3: {e}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    let line = text
        .lines()
        .find(|l| l.contains("[fork-gate]"))
        .unwrap_or(text.trim())
        .to_string();
    if o.status.success() {
        return Ok(line);
    }
    let nonce = Command::new("cast")
        .args(["nonce", "--rpc-url", rpc, from])
        .output()
        .map(|n| String::from_utf8_lossy(&n.stdout).trim().to_string())
        .unwrap_or_else(|e| format!("unread ({e})"));
    Err(format!("{line}; the deploy key's nonce: {nonce}"))
}
