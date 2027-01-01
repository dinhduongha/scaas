// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `pqz-wallet-sim`: the matrix's wallet for opening tokens (spec 2026-11-13-pqz-three-keys §15.2; CLI-SGN-0051). One JSON
//! object on stdin, one on stdout. UNAUDITED test tool: test wallets only (each record names its BIP-39 `entropy`), through
//! scaas-ua's release API (`Wallet::from_mnemonic`, `Wallet::pqz_scoped_key`; no `vectors`, owner 2026-11-17).
//!
//! - `keys`: a holder's PQZ public key and opening KEM key of one record (the handle's public data, `PqzKeyHandle::pk` /
//!   `open_kem_pk`); `bip39Seed`, the test wallet's BIP-39 seed, for the matrix to
//!   register its UA; `accWords`, the words of a materialised `acc`; with `prove`, `regProof`: the record's
//!   `R_REG` proof (`PqzKeyHandle::prove_reg`).
//! - `credit`: a PLANTED op 1 on an opening token, which no release entry builds (pqz-ffi `enc_split`, `seal`; the parts without a
//!   proof, `honest` its baseline): `u`, `vTo`, `[vAuditor]`, `uFrom`, `vFrom`, the openings; `variant` the bad credit (`junk`,
//!   `wrongseed`, `craftedv`; with the auditor `junk_oa`, `junk_ot`, `oa_coins`). A real send is `debit`.
//! - `wallet`: the holder side, ALL through ua-rs `pqz3k::PqzKeyHandle` (T21 O5 (b): the handle in a store of its own, the
//!   release path `Wallet::pqz_scoped_key`): each pending credit checked (`check`: the blob read, K3-0007 by pqz-ffi
//!   `check_recipient` inside the handle, an acceptance or a skip), the marks a wallet may sign (`PqzKeyHandle::marks`: reads
//!   at a finalized block in strict-majority mode), and a debit (`open_debit`: the PQZ secret reaches the decryption
//!   of `T` only when every window entry is accepted, TRIVIAL or marked, and the own part, required when `lastDebit > 0`,
//!   verifies). Since the review of the handle (owner decision (a)) through `open_debit`: the handle builds `T` from the own
//!   part (`window.ownCode`, the account's last debit blob), the window and `window.shieldIn`, and decrypts it; the request
//!   carries no `T`. The acceptances live in this process only, so one call checks and opens the window.
//! - `debit`: a debit of a token with the opening (op 1, a migration included; burn; refresh) by the release entries alone:
//!   every window entry through `check`, the readers' keys out of their verified records (`ReaderKeys::verified`),
//!   `prove_transfer` / `prove_burn` / `prove_refresh`, `sign_debit` by the wallet's own ML-DSA-65 key. The answer names the
//!   transaction's parts, cut from the statement.
//! - `roll`: `PqzRollOver` by `sign_roll_over` over the first `n` entries and every skip of the entries given.
//! - `plain`: a debit of a token with its own key and no opening (`Wallet::pqz_token_key_without_opening`), the facade's request.
//! - `verify`: the verifier's side, a proof over the statement the token returned.
//! - `audit`: the auditor tool (pqz-ffi `check_auditor` with the auditor's opening KEM seed; never a PQZ secret) and
//!   `unreadable, taken` from state.
use pqz_ffi::opening::{self as op, AuditorOutcome, Party, Role};
use pqz_ffi::pqzl::PK_BYTES;
use pqz_ffi::stmt::{Stmt, H_P, H_SALT};
use scaas_ua::facade::pqz::{bind_mode, AcceptTokenKeyExposure, Mode, Verification};
use scaas_ua::facade::pqz_pack::{ACC_WORDS, PKP, VP};
use scaas_ua::facade::pqz_path::tail;
use scaas_ua::pqz3k::{
    self as k3, Action, AuditorKeys, Checked, Debit, DebitShown, DebitTerms, LandingAuditor,
    Layout, Own, PqzKeyHandle, ReaderKeys, ReaderRecord, Reads, RollEntry, RollOver, RollShown,
    Scope, Skip, WindowEntry,
};
use scaas_ua::ua_portable::{ScopedKeyRecord, UASig};
use scaas_ua::wallet::Wallet;
use serde_json::{json, Value};
use std::io::Read;

fn unhex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or("").trim_start_matches("0x");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}
fn hex(b: &[u8]) -> String {
    format!(
        "0x{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}
fn arr<const L: usize>(v: &Value) -> [u8; L] {
    unhex(v)
        .try_into()
        .unwrap_or_else(|b: Vec<u8>| panic!("{L} bytes, got {}", b.len()))
}
fn num(v: &Value) -> u64 {
    v.as_u64()
        .unwrap_or_else(|| v.as_str().map(|s| s.parse().expect("number")).unwrap_or(0))
}
fn opt20(v: &Value) -> Option<[u8; 20]> {
    (!v.is_null() && !unhex(v).is_empty()).then(|| arr(v))
}

/// The set's packing width (P46): `ceil(log2 q)` bits per coefficient.
fn pack_bits() -> usize {
    64 - (pqz_ffi::stmt::Q - 1).leading_zeros() as usize
}
fn layout() -> Layout {
    Layout::of(pqz_ffi::stmt::N, pack_bits())
}
/// The inverse of pqz-ffi `opening::pack`: each `b`-bit big-endian field back to a be8 lane.
fn unpack(p: &[u8]) -> Vec<u8> {
    let b = pack_bits();
    let n = p.len() * 8 / b;
    let mut out = Vec::with_capacity(8 * n);
    let (mut acc, mut bits, mut at) = (0u128, 0usize, 0usize);
    for _ in 0..n {
        while bits < b {
            acc = (acc << 8) | p[at] as u128;
            at += 1;
            bits += 8;
        }
        let x = (acc >> (bits - b)) as u64 & ((1u64 << b) - 1);
        bits -= b;
        acc &= (1u128 << bits) - 1;
        out.extend(x.to_be_bytes());
    }
    out
}
fn digits(amount: u64) -> [u8; 16] {
    let mut d = [0u8; 16];
    for (i, x) in d.iter_mut().enumerate() {
        *x = ((amount >> (4 * i)) & 15) as u8;
    }
    d
}
fn amount(d: &[u8; 16]) -> u64 {
    d.iter()
        .enumerate()
        .map(|(i, x)| (*x as u64) << (4 * i))
        .sum()
}

/// The wallet's UA key: ML-DSA-65, account 0, index 0.
const HOLDER: u16 = 0x0131;

/// One record's inputs: the holder's BIP-39 entropy (the matrix's test wallet; `entropy`, 16 to 32 bytes), its UA, the chain,
/// the scope and the key version. Owner 2026-11-17 (option (b)): the handle comes through the release path, a
/// `Wallet` restored from the entropy's mnemonic and `Wallet::pqz_scoped_key`; this tool builds scaas-ua without `vectors`.
struct Rec {
    words: String,
    bip39_seed: [u8; 64],
    ua: [u8; 32],
    cu: [u8; 32],
    scope: Option<[u8; 20]>,
    version: u64,
}
impl Rec {
    fn of(r: &Value) -> Self {
        let m = bip39::Mnemonic::from_entropy(&unhex(&r["entropy"]))
            .expect("entropy: 16 to 32 bytes, a multiple of 4");
        Rec {
            words: m.to_string(),
            bip39_seed: m.to_seed_normalized(""),
            ua: arr(&r["ua"]),
            cu: arr(&r["chainUid"]),
            scope: opt20(&r["scope"]),
            version: num(&r["version"]),
        }
    }
    /// The holder's wallet (kept alive beside its handle: dropping a wallet locks it).
    fn wallet(&self) -> Wallet {
        Wallet::from_mnemonic(&self.words, "").expect("the wallet")
    }
    fn handle(&self, w: &Wallet) -> PqzKeyHandle {
        let s = Scope {
            account: 0,
            index: 0,
            ua: self.ua,
            kind: HOLDER,
            chain_uid: self.cu,
            token: self.scope,
            version: self.version,
        };
        w.pqz_scoped_key(&s).expect("the handle")
    }
    /// The auditor tool's opening KEM seed (the auditor tool is pqz-ffi's `check_auditor`, which takes it; no handle entry): the
    /// BIP-39 seed of the same mnemonic through pqz-ffi's K3-0006b, equal to the wallet's (`auditor_kem_seed_is_the_wallets`).
    fn open_kem_seed(&self) -> [u8; 96] {
        op::open_kem_seed(
            &self.bip39_seed,
            &self.ua,
            &self.cu,
            self.scope.as_ref(),
            self.version,
        )
    }
}

fn keys(r: &Value) -> Value {
    let rec = Rec::of(r);
    let w = rec.wallet();
    let h = rec.handle(&w);
    json!({"pqzKey": hex(&h.pk()), "openKem": hex(&h.open_kem_pk()), "seedCommitment": hex(&h.seed_commitment().expect("open")),
        "accWords": ACC_WORDS, "bip39Seed": hex(&rec.bip39_seed),
        "regProof": (r["prove"] == true).then(|| hex(&h.prove_reg(&pqz_ffi::PQZL_ID).expect("R_REG").proof))})
}

fn credit(r: &Value) -> Value {
    let (cu, token, to_ua): ([u8; 32], [u8; 20], [u8; 32]) =
        (arr(&r["chainUid"]), arr(&r["token"]), arr(&r["toUA"]));
    let (pk_f, pk_t): ([u8; PK_BYTES], [u8; PK_BYTES]) = (arr(&r["pkF"]), arr(&r["pkT"]));
    let kem_t = unhex(&r["kemPkT"]);
    let aud = &r["auditor"];
    let (aud_ua, pk_a, kem_a): (Option<[u8; 32]>, Option<[u8; PK_BYTES]>, Vec<u8>) =
        if aud.is_null() {
            (None, None, vec![])
        } else {
            (
                Some(arr(&aud["ua"])),
                Some(arr(&aud["pk"])),
                unhex(&aud["kemPk"]),
            )
        };
    let split = op::enc_split(
        &pk_f,
        digits(num(&r["balanceF"])),
        &to_ua,
        &pk_t,
        digits(num(&r["amount"])),
        pk_a.as_ref(),
        &arr(&r["seedEnc"]),
    )
    .expect("no fault")
    .expect("enc_split");
    let variant = r["variant"].as_str().unwrap_or("honest");
    let mut v_t: [u8; 128] = split.leg.vs[0];
    if variant == "craftedv" {
        // a planted leg: v_t moved by one off the lattice of Δ·d (the opening itself honest, sealed over the moved v)
        let x = u64::from_be_bytes(v_t[..8].try_into().unwrap());
        v_t[..8].copy_from_slice(&((x + 1) % pqz_ffi::stmt::Q).to_be_bytes());
    }
    let v_a: Option<[u8; 128]> = pk_a.map(|_| split.leg.vs[1]);
    let (kv_t, kv_a) = (num(&r["toVersion"]), num(&aud["version"]));
    let to = Party {
        ua: &to_ua,
        key_version: kv_t,
        pk: &pk_t,
        kem_pk: &kem_t,
        v: &v_t,
        opening: &[],
    };
    let a = match (aud_ua.as_ref(), pk_a.as_ref(), v_a.as_ref()) {
        (Some(ua), Some(pk), Some(v)) => Some(Party {
            ua,
            key_version: kv_a,
            pk,
            kem_pk: &kem_a,
            v,
            opening: &[],
        }),
        _ => None,
    };
    let c = op::Credit {
        chain_uid: &cu,
        token: &token,
        u: &split.leg.u,
        to,
        auditor: a,
    };
    let junk = |seed: u8| -> Vec<u8> {
        (0..op::OPENING)
            .map(|i| (i as u8).wrapping_mul(31) ^ seed)
            .collect()
    };
    let other = op::keccak(&[&split.seed_leg[..]]);
    let o_t = match variant {
        "junk" | "junk_ot" => junk(1),
        "wrongseed" => op::seal(Role::Recipient, &c, &c.to, &other).expect("seal"),
        _ => op::seal(Role::Recipient, &c, &c.to, &split.seed_leg).expect("seal"),
    };
    let o_a = a.map(|p| match variant {
        "junk_oa" => junk(2),
        "oa_coins" => op::seal(Role::Recipient, &c, &p, &split.seed_leg).expect("seal"), // a valid opening, other coins
        _ => op::seal(Role::Auditor, &c, &p, &split.seed_leg).expect("seal"),
    });
    let empty = json!({"mlkemCt": "0x", "x25519Eph": hex(&[0u8; 32]), "sealedSeed": "0x"});
    json!({"u": hex(&split.leg.u[..]), "vTo": hex(&v_t), "vAuditor": v_a.map_or("0x".into(), |v| hex(&v)),
        "uFrom": hex(&split.own.u[..]), "vFrom": hex(&split.own.vs[0]), "openingTo": opening(&o_t),
        "openingAuditor": o_a.as_ref().map_or(empty, |o| opening(o))})
}

/// One pending entry as the matrix read it: a credit's code, its auditor's UA and keys, the version of the record they are of.
struct E {
    index: u64,
    slot: [u8; 32],
    code: Vec<u8>,
    aud: Option<([u8; 32], Vec<u8>, Vec<u8>, u64)>,
}
impl E {
    /// TRIVIAL or skip-marked: nothing to check.
    fn settled(&self) -> bool {
        k3::slot_trivial(&self.slot) || k3::slot_marked(&self.slot)
    }
    fn code(&self) -> Option<&[u8]> {
        (!self.code.is_empty()).then_some(&self.code[..])
    }
    fn check(
        &self,
        h: &PqzKeyHandle,
        token: [u8; 20],
        reads: Reads,
    ) -> Result<Checked, k3::Refused> {
        h.check(&k3::Credit {
            token,
            index: self.index,
            slot: self.slot,
            code: &self.code,
            auditor: self.aud.as_ref().map(|(ua, pk, kem, v)| LandingAuditor {
                version: *v,
                keys: AuditorKeys {
                    ua: *ua,
                    pk,
                    kem_pk: kem,
                },
            }),
            reads,
        })
    }
}
fn entries_of(r: &Value) -> Vec<E> {
    r["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .map(|e| E {
            index: num(&e["index"]),
            slot: arr(&e["slot"]),
            code: unhex(&e["code"]),
            aud: (!e["auditor"].is_null()).then(|| {
                (
                    arr(&e["auditor"]["ua"]),
                    unhex(&e["auditor"]["pk"]),
                    unhex(&e["auditor"]["kemPk"]),
                    e["auditor"]["version"].as_u64().expect("version"),
                )
            }),
        })
        .collect()
}
fn reads_of(r: &Value) -> Reads {
    let rd = &r["reads"];
    Reads {
        block: num(&rd["block"]),
        finalized: rd["finalized"].as_bool().unwrap_or(false),
        strict_majority: rd["strictMajority"].as_bool().unwrap_or(false),
    }
}
/// The own part of the account's last debit blob (`accBlob`'s code; none without a code): `P(u)`, `P(v_f)`, `ownTag`.
type OwnParts = (Vec<u8>, Vec<u8>, [u8; 32]);
fn own_of(code: &Value) -> Option<OwnParts> {
    let own_code = unhex(code);
    let d = own_code.get(1..)?;
    if let Some(b) = k3::opening_blob(d, layout()) {
        return Some((b.puf.to_vec(), b.pvf.to_vec(), b.own_tag)); // an op 1's own ciphertext is `(u_f, v_f)`
    }
    let t = tail(d).expect("the own blob's tail"); // a burn / refresh: `P(u) ‖ P(v_f) ‖ …`
    assert_eq!(t.r_len, PKP, "a burn's or a refresh's blob");
    let (u, v) = (&d[..PKP], &d[PKP..PKP + VP]);
    Some((u.to_vec(), v.to_vec(), t.own_tag))
}
fn own_ref(p: &OwnParts) -> Own<'_> {
    Own {
        pu: &p.0,
        pvf: &p.1,
        own_tag: p.2,
        by_proof: None,
    }
}

fn wallet(r: &Value) -> Value {
    let rec = Rec::of(r);
    let w = rec.wallet();
    let h = rec.handle(&w);
    let pk = h.pk();
    let token: [u8; 20] = arr(&r["token"]);
    let reads = reads_of(r);
    let es = entries_of(r);
    let mut out = vec![];
    let mut accepted = vec![];
    let mut skips = vec![];
    for e in &es {
        if k3::slot_trivial(&e.slot) || k3::slot_marked(&e.slot) {
            out.push(json!({"index": e.index, "outcome": if k3::slot_marked(&e.slot) { "marked" } else { "trivial" }}));
            continue;
        }
        match e.check(&h, token, reads) {
            Ok(Checked::Accepted(a, amt)) => {
                out.push(json!({"index": e.index, "outcome": "accepted", "amount": amt, "entryHash": hex(&a.entry_hash())}));
                accepted.push(a);
            }
            Ok(Checked::Skip(s)) => {
                out.push(
                    json!({"index": e.index, "outcome": "skip", "entryHash": hex(&s.entry_hash())}),
                );
                skips.push(s);
            }
            Err(x) => {
                out.push(json!({"index": e.index, "outcome": "refused", "why": format!("{x:?}")}))
            }
        }
    }
    let marks = match h.marks(&skips) {
        Ok(m) => json!(m),
        Err(x) => json!(format!("refused: {x:?}")),
    };
    let mut window = Value::Null;
    if !r["window"].is_null() {
        let rw = &r["window"];
        let (from, to) = (num(&rw["from"]), num(&rw["to"]));
        let last_debit = rw["lastDebit"]
            .as_u64()
            .expect("window.lastDebit: the account's, a number");
        let w: Vec<WindowEntry> = es
            .iter()
            .filter(|e| e.index >= from && e.index < to)
            .map(|e| WindowEntry {
                token,
                index: e.index,
                slot: e.slot,
                code: (!e.code.is_empty()).then_some(&e.code[..]),
                accepted: accepted.iter().find(|a| a.index() == e.index),
            })
            .collect();
        let own_parts = own_of(&rw["ownCode"]);
        let own = own_parts.as_ref().map(own_ref);
        let shield_in = rw["shieldIn"].as_u64().expect("window.shieldIn: a number");
        // T21 O5 (b) review (Fable F4, Codex 3): the handle builds `T` from the gated parts and decrypts it; no `T` from the request
        window = match h.open_debit(&Debit {
            token,
            last_debit,
            own,
            window: &w,
            shield_in,
        }) {
            Ok(o) => json!({"opened": true, "balance": o.balance, "t": hex(&o.t)}),
            Err(x) => json!({"opened": false, "why": format!("{x:?}")}),
        };
    }
    json!({"entries": out, "marks": marks, "window": window, "secretLoads": h.secret_loads(), "keygens": h.keygens(),
        "pqzKey": hex(&pk[..])})
}

/// A reader's keys out of its record as the matrix sent it to the registry, its signature verified.
fn reader(v: &Value, reads: Reads) -> ReaderKeys {
    let (key_data, sig) = (unhex(&v["keyData"]), unhex(&v["sig"]));
    let (pqz_key, open_kem) = (unhex(&v["pqzKey"]), unhex(&v["openKem"]));
    ReaderKeys::verified(&ReaderRecord {
        ua: arr(&v["ua"]),
        kind: HOLDER,
        key_data: &key_data,
        record: &ScopedKeyRecord {
            scope: opt20(&v["scope"]).unwrap_or_default(),
            chain_uid: arr(&v["chainUid"]),
            version: num(&v["version"]),
            pqz_key: &pqz_key,
            pqz_pop_hash: arr(&v["popHash"]),
            open_kem: &open_kem,
            valid_until_block: num(&v["validUntilBlock"]),
        },
        sig: &sig,
        members: &|_| None,
        at: &|_, _| None,
        accepted: None,
        reads,
    })
    .expect("a verified record")
}

/// A debit's transaction parts, cut from its statement: what the token's `PqzTransferArgs` / `PqzBurnArgs` carry.
fn parts(op: u8, stmt: &[u8]) -> Value {
    let Ok(Stmt::Debit(d)) = pqz_ffi::stmt::parse(op, stmt) else {
        panic!("a debit's statement");
    };
    let o = |v: Option<&[u8]>| hex(v.unwrap_or_default());
    json!({"p": u64::from_be_bytes(d.header[H_P][24..].try_into().unwrap()), "salt": hex(&d.header[H_SALT][16..]),
        "u": hex(d.u), "vTo": o(d.v_t), "vFrom": hex(d.v_f), "vAuditor": o(d.v_a), "uFrom": o(d.u_f)})
}

fn opening(o: &[u8]) -> Value {
    json!({"mlkemCt": hex(&o[..op::MLKEM_CT]), "x25519Eph": hex(&o[op::MLKEM_CT..op::MLKEM_CT + 32]),
        "sealedSeed": hex(&o[op::MLKEM_CT + 32..])})
}

fn sig(s: &UASig) -> Value {
    json!(hex(&s.signature))
}

/// See the module: `entries` are the window `[terms.pLast, p)`.
fn debit(r: &Value) -> Value {
    let rec = Rec::of(r);
    let w = rec.wallet();
    let h = rec.handle(&w);
    let key = w.ua_key(HOLDER, 0, 0).expect("the UA key");
    let token: [u8; 20] = arr(&r["token"]);
    let (reads, es) = (reads_of(r), entries_of(r));
    let mut got = vec![];
    for e in &es {
        got.push(match e.settled() {
            true => None,
            false => match e.check(&h, token, reads).expect("a check that ran") {
                Checked::Accepted(a, amount) => Some((a, amount)),
                Checked::Skip(_) => panic!("entry {}: a skip, mark it first", e.index),
            },
        });
    }
    let window: Vec<WindowEntry> = es
        .iter()
        .zip(&got)
        .map(|(e, a)| WindowEntry {
            token,
            index: e.index,
            slot: e.slot,
            code: e.code(),
            accepted: a.as_ref().map(|(a, _)| a),
        })
        .collect();
    let (t, own) = (&r["terms"], own_of(&r["ownCode"]));
    let terms = DebitTerms {
        chain_id: num(&t["chainId"]),
        registry: arr(&t["registry"]),
        send_counter: num(&t["sendCounter"]),
        p_last: num(&t["pLast"]),
        beneficiary_ua: [0; 32],
        confidential_fee: num(&t["confidentialFee"]),
        verifier_fee: num(&t["verifierFee"]),
        valid_until_block: num(&t["validUntilBlock"]),
        envelope_binding: [0; 32],
    };
    let d = Debit {
        token,
        last_debit: num(&t["lastDebit"]),
        own: own.as_ref().map(own_ref),
        window: &window,
        shield_in: 0,
    };
    let amount = num(&r["amount"]);
    let (b, action) = match r["op"].as_str().expect("op") {
        "transfer" => {
            let mode = match r["compact"].as_bool().expect("compact") {
                true => Mode::Hash,
                false => Mode::Bundle,
            };
            let to = reader(&r["to"], reads);
            let aud = (!r["auditor"].is_null()).then(|| reader(&r["auditor"], reads));
            let action = Action::Transfer {
                to_ua: to.ua(),
                amount,
                mode,
                auditor_ua: aud.as_ref().map(ReaderKeys::ua),
            };
            let b = h.prove_transfer(&d, &terms, &to, aud.as_ref(), amount, mode);
            (b, action)
        }
        "burn" => {
            let recipient = arr(&r["recipient"]);
            let action = Action::Burn {
                amount,
                recipient,
                unwrap: None,
            };
            (h.prove_burn(&d, &terms, amount, recipient, None), action)
        }
        "refresh" => (h.prove_refresh(&d, &terms), Action::Refresh),
        x => panic!("unknown op {x}"),
    };
    let b = b.expect("the debit proved");
    let shown = DebitShown {
        token,
        terms,
        p: r["p"].as_u64().expect("p"),
        shield_in: 0,
        action,
    };
    let s = h.sign_debit(&b, &shown, &key).expect("the debit signed");
    json!({"op": b.op(), "stmt": hex(b.stmt()), "proof": hex(b.proof()), "ownTag": hex(&b.own_tag()),
        "sealedMemo": hex(b.memo().get(16..).unwrap_or_default()), "parts": parts(b.op(), b.stmt()),
        "openings": b.openings().iter().map(|o| opening(o)).collect::<Vec<_>>(), "signature": sig(&s),
        "accepted": got.iter().flatten().map(|(_, n)| *n).collect::<Vec<_>>()})
}

/// See the module: `entries` are `[rolled, rolled + n)`; every skip among them is marked.
fn roll(r: &Value) -> Value {
    let rec = Rec::of(r);
    let w = rec.wallet();
    let h = rec.handle(&w);
    let key = w.ua_key(HOLDER, 0, 0).expect("the UA key");
    let token: [u8; 20] = arr(&r["token"]);
    let (reads, es) = (reads_of(r), entries_of(r));
    let got: Vec<Option<Checked>> = es
        .iter()
        .map(|e| (!e.settled()).then(|| e.check(&h, token, reads).expect("a check that ran")))
        .collect();
    let skips: Vec<Skip> = got
        .iter()
        .filter_map(|c| match c {
            Some(Checked::Skip(s)) => Some(s.clone()),
            _ => None,
        })
        .collect();
    let marks = h.marks(&skips).expect("the marks");
    let entries: Vec<RollEntry> = es
        .iter()
        .zip(&got)
        .map(|(e, c)| RollEntry {
            index: e.index,
            slot: e.slot,
            code: e.code(),
            outcome: c.as_ref(),
        })
        .collect();
    let n = es.len() as u64;
    let s = h.sign_roll_over(
        &RollOver {
            token,
            token_slot0: arr(&r["slot0"]),
            chain_id: num(&r["chainId"]),
            roll_seq: num(&r["rollSeq"]),
            rolled: num(&r["rolled"]),
            n,
            marks: &marks,
            entries: &entries,
            valid_until_block: num(&r["validUntilBlock"]),
            reads,
        },
        &RollShown {
            n,
            mark_count: marks.len() as u64,
            marks: &marks,
        },
        &key,
    );
    json!({"n": n, "skip": marks, "signature": sig(&s.expect("the rollover signed"))})
}

/// See the module: `request` is the facade's, of `command`; signed by the matrix, which holds the UA key's seed.
fn plain(r: &Value) -> Value {
    let rec = Rec::of(r);
    let w = rec.wallet();
    let token = rec.scope.expect("scope: the token");
    let ok = AcceptTokenKeyExposure {
        chain_uid: rec.cu,
        token,
    };
    let k = w
        .pqz_token_key_without_opening(0, 0, &rec.cu, &token, rec.version)
        .expect("the token's key");
    let cmd = r["command"].as_str().expect("command");
    let (slot0, slot2) = (arr(&r["slot0"]), arr(&r["slot2"]));
    let mut q = r["request"].clone();
    if cmd == "proveTransfer" {
        let mode = Mode::Bundle; // the request's; direct, on an `OFFCHAIN` token
        let vf = Verification::Offchain { verifier_fee: 0 };
        q["envelopeBinding"] = json!(hex(&bind_mode(&[0; 32], mode, vf)));
    }
    let out = k
        .call(cmd, &slot0, &slot2, q.to_string().as_bytes(), Some(&ok))
        .expect("the debit proved");
    let mut out: Value = serde_json::from_str(&out).expect("json");
    let op = if cmd == "proveTransfer" { 1 } else { 2 };
    out["parts"] = parts(op, &unhex(&out["stmt"]));
    out
}

fn verify(r: &Value) -> Value {
    let (stmt, proof) = (unhex(&r["stmt"]), unhex(&r["proof"]));
    json!({"ok": pqz_ffi::pqzl::verify_fast(num(&r["op"]) as u8, &stmt, &proof) == Ok(true)})
}

fn audit(r: &Value) -> Value {
    let rec = Rec::of(r);
    let kem = rec.open_kem_seed();
    let kem_pk = op::open_kem_pk(&kem);
    let token: [u8; 20] = arr(&r["token"]);
    let (rolled, floor) = (num(&r["rolled"]), num(&r["floor"]));
    let to_ua: [u8; 32] = arr(&r["recipient"]["ua"]);
    let to_pk: [u8; PK_BYTES] = arr(&r["recipient"]["pk"]);
    let to_kem = unhex(&r["recipient"]["kemPk"]);
    let mut out = vec![];
    for e in r["entries"].as_array().expect("entries") {
        let (index, slot, code): (u64, [u8; 32], Vec<u8>) =
            (num(&e["index"]), arr(&e["slot"]), unhex(&e["code"]));
        let Some(b) = code.get(1..).and_then(|d| k3::opening_blob(d, layout())) else {
            out.push(json!({"index": index, "outcome": "not an opening blob"}));
            continue;
        };
        if b.pva.is_none() {
            out.push(json!({"index": index, "outcome": "no auditor leg"})); // a credit sent without the auditor (OPTIONAL)
            continue;
        }
        let parts = (
            unpack(b.pu).try_into(),
            unpack(b.pvt).try_into(),
            b.pva.map(|p| unpack(p).try_into()),
        );
        let (Ok(u), Ok(v_t), Some(Ok(v_a))) = parts else {
            out.push(json!({"index": index, "outcome": "unreadable"}));
            continue;
        };
        let (u, v_t, v_a): ([u8; PK_BYTES], [u8; 128], [u8; 128]) = (u, v_t, v_a);
        let to = Party {
            ua: &to_ua,
            key_version: b.kv[0],
            pk: &to_pk,
            kem_pk: &to_kem,
            v: &v_t,
            opening: b.o_t,
        };
        let a = Party {
            ua: &rec.ua,
            key_version: b.kv[1],
            pk: &arr(&r["pk"]),
            kem_pk: &kem_pk,
            v: &v_a,
            opening: b.o_a.unwrap_or(&[]),
        };
        let fc = op::Credit {
            chain_uid: &rec.cu,
            token: &token,
            u: &u,
            to,
            auditor: Some(a),
        };
        // a check that did not run is no outcome (early audit 2026-12-02, PQH-1)
        let Ok(o) = op::check_auditor(&kem, &fc) else {
            out.push(json!({"index": index, "outcome": "not checked (a local fault)"}));
            continue;
        };
        let marked = k3::slot_marked(&slot);
        let mut s = match o {
            AuditorOutcome::Read(d) => {
                json!({"index": index, "outcome": "read", "amount": amount(&d)})
            }
            AuditorOutcome::RecipientUnreadable => {
                json!({"index": index, "outcome": "recipient-unreadable"})
            }
            AuditorOutcome::Unreadable => json!({"index": index, "outcome": "unreadable"}),
        };
        if !matches!(o, AuditorOutcome::Read(_)) && op::taken(index, rolled, floor, marked) {
            s["outcome"] = json!(format!("{}, taken", s["outcome"].as_str().unwrap()));
        }
        out.push(s);
    }
    json!({"entries": out})
}

fn main() {
    let mut s = String::new();
    std::io::stdin().read_to_string(&mut s).expect("stdin");
    let r: Value = serde_json::from_str(&s).expect("json");
    let out = match r["cmd"].as_str().unwrap_or("") {
        "keys" => keys(&r),
        "credit" => credit(&r),
        "wallet" => wallet(&r),
        "debit" => debit(&r),
        "roll" => roll(&r),
        "plain" => plain(&r),
        "verify" => verify(&r),
        "audit" => audit(&r),
        c => json!({"error": format!("unknown cmd {c}")}),
    };
    println!("{out}");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(scope: serde_json::Value) -> Value {
        json!({"entropy": hex(&[0x5d; 32]), "ua": hex(&[0x11; 32]), "chainUid": hex(&[0xc1; 32]), "scope": scope, "version": 0})
    }

    /// The handle through the release path; the auditor tool's KEM seed (pqz-ffi, from the same mnemonic) is the wallet's: the
    /// opening KEM key the handle registers is the one the auditor tool opens with; `keys` repeats (a deterministic wallet).
    #[test]
    fn auditor_kem_seed_is_the_wallets() {
        for scope in [Value::Null, json!(hex(&[0x70; 20]))] {
            let r = Rec::of(&rec(scope.clone()));
            let w = r.wallet();
            let h = r.handle(&w);
            assert_eq!(h.open_kem_pk(), op::open_kem_pk(&r.open_kem_seed()));
            let mut q = rec(scope);
            q["cmd"] = json!("keys");
            assert_eq!(keys(&q), keys(&q));
            assert_eq!(keys(&q)["openKem"], json!(hex(&h.open_kem_pk())));
        }
    }

    /// `wallet`: a TRIVIAL entry and `shieldIn`, opened inside the handle: balance 100 + 5, the seed used once; a request with
    /// `lastDebit > 0` and no own blob is refused `OwnRequired`, the seed unused.
    #[test]
    fn wallet_opens_the_gated_parts_only() {
        let mut slot = [0u8; 32];
        slot[19] = 100;
        slot[31] = 9;
        let mut q = rec(Value::Null);
        q["token"] = json!(hex(&[0x70; 20]));
        q["entries"] = json!([{"index": 0, "slot": hex(&slot), "code": "0x", "auditor": null}]);
        q["reads"] = json!({"block": 1, "finalized": true, "strictMajority": true});
        q["window"] = json!({"from": 0, "to": 1, "lastDebit": 0, "shieldIn": 5, "ownCode": "0x"});
        let o = wallet(&q);
        assert_eq!(
            (
                o["window"]["opened"].clone(),
                o["window"]["balance"].clone(),
                o["secretLoads"].clone()
            ),
            (json!(true), json!(105), json!(1))
        );
        q["window"]["lastDebit"] = json!(3);
        let o = wallet(&q);
        assert_eq!(
            (o["window"]["why"].clone(), o["secretLoads"].clone()),
            (json!("OwnRequired"), json!(0))
        );
    }
}
