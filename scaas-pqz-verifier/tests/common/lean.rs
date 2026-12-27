// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A request of the lean routes and the service it is asked of, over the fake chain of `world.rs`, under a clock the test sets.
#![allow(dead_code)] // each test file takes its part

use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use pqz_ffi::stmt;
use scaas_pqz_verifier::lean::{read, Encoding, Request, SIG_MAX_LEAST};
use scaas_pqz_verifier::{Config, Pqz, Service};
use serde_json::{json, Value};

use crate::common;
use crate::world::*;

/// The tests' time, a multiple of 60.
pub const NOW: u64 = 1_800_000_000;
pub const SINGLE: &str = "mtxConfidentialTransferSingle";
pub const TAX: &str = "mtxConfidentialPayWithTax";

pub struct Lean {
    pub svc: Service,
    pub fake: Arc<Fake>,
    pub now: Arc<AtomicU64>,
}

impl Lean {
    pub fn new(w: World, pqz: Pqz, config: &str) -> Self {
        let fake = Arc::new(Fake(Mutex::new(w)));
        let now = Arc::new(AtomicU64::new(NOW));
        let clock = now.clone();
        let cfg = Config::parse(config).unwrap();
        let svc = Service::new(fake.clone(), pqz, signer(), &cfg).unwrap();
        Self {
            svc: svc.with_clock(Arc::new(move || clock.load(SeqCst))),
            fake,
            now,
        }
    }
    /// What the chain was asked: heads and reads.
    pub fn asked(&self) -> usize {
        let w = self.fake.0.lock().unwrap();
        w.heads + w.seen.len()
    }
}

pub fn decoded(q: &Value) -> Result<Request, &'static str> {
    read(q.to_string().as_bytes(), Encoding::Json, SIG_MAX_LEAST).map_err(|e| e.error)
}

/// clientkeys' request of `entry`, asked of this service on this token with `st` and `proof`.
pub fn asking(entry: &str, st: &[u8], proof: &[u8]) -> Value {
    let mut q = common::request(entry);
    q["chainId"] = json!(CHAIN_ID);
    q["token"] = json!(TOKEN);
    q["verifier"] = json!(signer().address().into_word());
    q["pqzVerifierEpoch"] = json!(EPOCH);
    q["statement"] = json!(hx(st));
    q["proof"] = json!(hx(proof));
    q["expiresAt"] = json!((NOW + 300).to_string());
    q["verdictValidUntil"] = json!((NOW + 600).to_string());
    q
}

/// `n` zero bytes with the proof system `id` in word 1.
pub fn blank(n: usize, id: [u8; 32]) -> Vec<u8> {
    let mut st = vec![0; n];
    st[32..64].copy_from_slice(&id);
    st
}

/// A transfer's statement of the shortest form, blank.
pub fn transfer() -> Vec<u8> {
    blank(stmt::Form::Transfer0.stmt_len(), stmt::PQZL_ID)
}
