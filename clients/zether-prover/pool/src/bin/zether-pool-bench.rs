// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The prove-cost harness, native (ZAP-0034, review Z-7; test-hooks: the INSECURE test string, product provers):
//!
//! - `zether-pool-bench [--dry] [--n N] [id...]`: each `circuitId` (default 0–18) in its own process, one JSON line
//!   each on stdout: gates, domain, p50 / p99 over `N` proofs (default 20; nearest rank, so p99 of 20 is the
//!   slowest) and the absolute `VmHWM` after the keys were made (`setupVmHwmKiB`) and over the proofs alone, the mark
//!   reset after the setup (`proveVmHwmKiB`). Every proof is verified, outside that clock: `verifyP50Ms` / `verifyP99Ms`
//!   of the product verifier with the keys loaded, and `verifyVmHwmKiB` over the last proof's calls alone. `--dry`: one proof each,
//!   verified, also from its bytes, no clock and no memory figure.
//! - `zether-pool-bench --case <id> [--dry] [--n N]`: one case in this process.
//! - `zether-pool-bench --check <file>`: the wasm32 runner's lines (`smoke/bench.cjs`); each case's last proof
//!   verified here from its bytes under a key made here (ZAP-0035: the wasm32 transcript against the verifier's bytes).
//!
//! A timing run only with the owner's go (ZAP-0034); `bench.sh` checks the load first. UNAUDITED.

use serde_json::{json, Value};
use std::process::{exit, Command, Stdio};
use std::time::Instant;
use zether_pool::bench::{self, Case, Made};

fn die(m: impl std::fmt::Display) -> ! {
    eprintln!("[bench] FAIL {m}");
    exit(1)
}

fn vm_hwm_kib() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap_or_else(|| die("VmHWM: not readable"))
}

/// Nearest rank: the smallest sample with at least `q` of the samples at or below it.
fn rank(sorted: &[f64], q: f64) -> f64 {
    sorted[((q * sorted.len() as f64).ceil() as usize).max(1) - 1]
}

fn one(id: u8, n: usize, dry: bool) -> Value {
    eprintln!("[bench] native case {id}: keys");
    let mut c = Case::new(id).unwrap_or_else(|m| die(m));
    let setup = vm_hwm_kib();
    // `5` resets the peak resident size to the current one (proc(5) clear_refs), so the mark below is the proofs'
    let reset = std::fs::write("/proc/self/clear_refs", "5").is_ok();
    let (mut ms, mut verify_ms) = (vec![], vec![]);
    let mut last = None;
    for i in 0..n {
        let t = Instant::now();
        c.prove()
            .unwrap_or_else(|m| die(format!("case {id} proof {i}: {m}")));
        ms.push(t.elapsed().as_secs_f64() * 1e3);
        let t = Instant::now();
        last = Some(
            c.verify()
                .unwrap_or_else(|m| die(format!("case {id} proof {i}: {m}"))),
        );
        verify_ms.push(t.elapsed().as_secs_f64() * 1e3);
    }
    let prove = vm_hwm_kib();
    let reset_again = std::fs::write("/proc/self/clear_refs", "5").is_ok();
    c.verify()
        .unwrap_or_else(|m| die(format!("case {id}, again: {m}")));
    let verify = vm_hwm_kib();
    let mut o =
        json!({"target": "native", "circuitId": id, "gates": c.gates(), "domain": c.domain()});
    if dry {
        let (_, vk) = bench::keys(id).unwrap_or_else(|m| die(m));
        bench::check_bytes(&vk, &last.expect("a proof"))
            .unwrap_or_else(|m| die(format!("case {id} from bytes: {m}")));
        o["dry"] = json!(true);
        o["verified"] = json!(n);
    } else {
        ms.sort_by(f64::total_cmp);
        verify_ms.sort_by(f64::total_cmp);
        o["proofs"] = json!(n);
        o["p50Ms"] = json!((rank(&ms, 0.5) * 10.0).round() / 10.0);
        o["p99Ms"] = json!((rank(&ms, 0.99) * 10.0).round() / 10.0);
        o["verifyP50Ms"] = json!((rank(&verify_ms, 0.5) * 10.0).round() / 10.0);
        o["verifyP99Ms"] = json!((rank(&verify_ms, 0.99) * 10.0).round() / 10.0);
        o["setupVmHwmKiB"] = json!(setup);
        o["verifyVmHwmKiB"] = if reset_again {
            json!(verify)
        } else {
            Value::Null
        };
        o["proveVmHwmKiB"] = if reset { json!(prove) } else { Value::Null };
    }
    eprintln!("[bench] native case {id}: ok");
    o
}

fn check(file: &str) {
    let text = std::fs::read_to_string(file).unwrap_or_else(|m| die(format!("{file}: {m}")));
    let mut done = 0;
    for l in text.lines().filter(|l| l.starts_with('{')) {
        let v: Value = serde_json::from_str(l).unwrap_or_else(|m| die(format!("{file}: {m}")));
        let id = v["circuitId"]
            .as_u64()
            .unwrap_or_else(|| die("a line without circuitId")) as u8;
        let hexf = |k: &str| {
            hex::decode(
                v["bytes"][k]
                    .as_str()
                    .unwrap_or_else(|| die(format!("case {id}: no bytes.{k}"))),
            )
            .unwrap_or_else(|m| die(format!("case {id} bytes.{k}: {m}")))
        };
        let m = Made {
            public: hexf("public"),
            ccp: hexf("ccp"),
            proof: hexf("proof"),
        };
        let (_, vk) = bench::keys(id).unwrap_or_else(|m| die(m));
        bench::check_bytes(&vk, &m)
            .unwrap_or_else(|m| die(format!("case {id} ({}): {m}", v["target"])));
        eprintln!(
            "[bench] {} case {id}: verified natively from bytes",
            v["target"]
        );
        done += 1;
    }
    if done == 0 {
        die(format!("{file}: no case"));
    }
    eprintln!("[bench] check: ok {done}/{done}");
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let dry = a.iter().any(|x| x == "--dry");
    let flag = |f: &str| {
        a.iter().position(|x| x == f).map(|i| {
            a.get(i + 1)
                .cloned()
                .unwrap_or_else(|| die(format!("{f}: no value")))
        })
    };
    if let Some(f) = flag("--check") {
        return check(&f);
    }
    let n = if dry {
        1
    } else {
        flag("--n").map_or(20, |x| x.parse().unwrap_or_else(|_| die("--n: a number")))
    };
    if n == 0 {
        die("--n: at least 1");
    }
    if let Some(id) = flag("--case") {
        let id = id.parse().unwrap_or_else(|_| die("--case: a circuitId"));
        return println!("{}", one(id, n, dry));
    }
    let mut ids: Vec<u8> = vec![];
    let mut skip = false;
    for x in &a {
        if std::mem::take(&mut skip) || x == "--dry" {
            continue;
        }
        if x == "--n" {
            skip = true;
            continue;
        }
        ids.push(
            x.parse()
                .unwrap_or_else(|_| die(format!("{x}: not a circuitId"))),
        );
    }
    if ids.is_empty() {
        ids = (0..=18).collect();
    }
    let me = std::env::current_exe().unwrap_or_else(|m| die(m));
    for (k, id) in ids.iter().enumerate() {
        eprintln!("[bench] native {}/{}: circuit {id}", k + 1, ids.len());
        let mut cmd = Command::new(&me);
        cmd.args(["--case", &id.to_string(), "--n", &n.to_string()]);
        if dry {
            cmd.arg("--dry");
        }
        let out = cmd
            .stderr(Stdio::inherit())
            .output()
            .unwrap_or_else(|m| die(m));
        if !out.status.success() {
            die(format!("case {id}: {}", out.status));
        }
        print!("{}", String::from_utf8_lossy(&out.stdout));
    }
}
