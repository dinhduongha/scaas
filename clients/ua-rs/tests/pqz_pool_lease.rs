// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3, Codex P1-01 (CLI-UAL-0009, T21 L82): every use of a pool slot's secret, or of a value derived from one, runs
//! under the lease of its store, so `lock()` returns only after the last use. One test per kind of use: `lock()` on another
//! thread does not return while the use is paused at its last step, the use's result is whole, and the same use after it is
//! `KeyRevoked`. The uses of a deposit (rebuilt, signed, proved) and the outside signers are `pqz_pool_deposit`'s. And the
//! module's source: a slot's secret is reached in one place. UNAUDITED.
use std::path::Path;

#[cfg(all(feature = "vectors", not(feature = "pqz-set-n2816-kmax65536")))]
mod lock_during;

fn source(f: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/facade/pqz_pool")
        .join(f);
    std::fs::read_to_string(p).unwrap()
}
/// The code of `s`: no comment line.
fn code_of(s: &str) -> String {
    let code = |l: &&str| !l.trim_start().starts_with("//");
    s.lines().filter(code).collect::<Vec<_>>().join("\n")
}
/// The names of the functions in every `impl <name>` block of `s` (a block ends at a `}` in its own column).
fn fns_of(s: &str, name: &str) -> Vec<String> {
    let (mut out, mut inside) = (vec![], None::<usize>);
    for l in s.lines() {
        let indent = l.len() - l.trim_start().len();
        let t = l.trim_start();
        if t.strip_prefix("impl ")
            .is_some_and(|x| x.trim_end_matches(" {") == name)
        {
            inside = Some(indent);
        } else if inside == Some(indent) && t == "}" {
            inside = None;
        } else if let (Some(at), Some(i)) = (inside, t.find("fn ")) {
            let head = &t[..i];
            if indent == at + 4 && (head.is_empty() || head.starts_with("pub")) {
                out.push(t[i + 3..].split(['(', '<']).next().unwrap().to_string());
            }
        }
    }
    out
}

/// Every call `.leased(..)` of `s`: the function it is in, and what its closure gives back: the last expression, or the whole
/// closure where that is only names (`Ok(p)`), spaces and line ends removed.
fn leased_calls(s: &str) -> Vec<(String, String)> {
    const CALL: &str = ".leased(";
    let mut out = vec![];
    for (at, _) in s.match_indices(CALL) {
        let head = &s[..at];
        let name = &head[head.rfind("fn ").unwrap() + 3..];
        let name = name.split(['(', '<']).next().unwrap().to_string();
        let mut depth = 1;
        let body: String = s[at + CALL.len()..]
            .chars()
            .take_while(|c| {
                depth += i32::from("({[".contains(*c)) - i32::from(")}]".contains(*c));
                depth > 0
            })
            .filter(|c| !c.is_whitespace())
            .collect();
        let body = body.trim_start_matches("|l|").trim_end_matches(',');
        let body = body
            .strip_prefix('{')
            .and_then(|b| b.strip_suffix('}'))
            .unwrap_or(body);
        let mut last = 0;
        for (k, c) in body.char_indices() {
            depth += i32::from("({[".contains(c)) - i32::from(")}]".contains(c));
            if c == ';' && depth == 0 {
                last = k + 1;
            }
        }
        let tail = &body[last..];
        let names = tail
            .trim_start_matches("Ok")
            .chars()
            .all(|c| c.is_alphanumeric() || "_(),".contains(c));
        out.push((name, if names { body } else { tail }.to_string()));
    }
    out
}

/// What a leased closure gives back lives on after the lease, so none is a secret: every call with what it gives (public, or a
/// handle into the store), the test accessors last. A new call, or a call that gives back something else, fails.
const GIVEN: &[(&str, &str, &str)] = &[
    (
        "custody.rs",
        "rebuild",
        "Ok(crate::keccak256(&l.payment_kem_pk(k.version)?))",
    ),
    (
        "custody.rs",
        "own_deposit",
        r#"Ok(matchdeposit{PqzPoolDepositRecord::Hidden{commitment,..}=>{letdom=pool_dom(q_of(set),&t.chain_uid,&t.token);step1_commitment(set,m,&dom,&p,passed)?==**commitment}PqzPoolDepositRecord::Public{..}=>{letmutown=d.td.message().clone();own["precommitment"]=pool_digest(&p);own["passed"]=u8::from(passed).into();domain.typed_data("PqzPoolPublicDeposit",&own)?.digest()?==d.digest}})"#,
    ),
    (
        "delivery.rs",
        "open_delivery",
        "Ok(PqzPoolOpened{v:note.v,beta:note.beta,deposit_no:note.deposit_no,k:note.k,})",
    ),
    (
        "deposit.rs",
        "hidden_deposit",
        "letpre=Zeroizing::new(l.precommitment(set,m,a.token,salt,a.payee)?);letc=step1_commitment(set,m,&dom,&pre,beta)?;letseed=matcha.payee{Some(_)=>step1.seed_leg(&salt,&pk_pool,l)?,None=>Zeroizing::new([0;32]),};letd=l.deposit_delivery(set,a.token,a.payee,t.amount,beta,salt,&c,seed)?;Ok((c,d))",
    ),
    (
        "deposit.rs",
        "completed",
        "Ok(PqzPoolDepositComplete{stmt,proof,note_in,leaf,})",
    ),
    (
        "deposit.rs",
        "public_deposit",
        "letp=l.precommitment(set,m,t,salt,a.payee)?;letnone=Zeroizing::new([0;32]);letd=l.deposit_delivery(set,t,a.payee,a.denomination,beta,salt,&p,none)?;Ok((p,d))",
    ),
    (
        "keys.rs",
        "address",
        "l.address(set,m,version,k)",
    ),
    (
        "keys.rs",
        "payment_kem_key",
        "l.payment_kem(version)",
    ),
    (
        "keys.rs",
        "full_view",
        "l.view_of(Branch::Fvk)",
    ),
    (
        "keys.rs",
        "incoming_view",
        "l.view_of(held)",
    ),
    (
        "keys.rs",
        "payment_kem_key",
        "l.payment_kem(version)",
    ),
    (
        "keys.rs",
        "address",
        "l.address(set,m,version,k)",
    ),
    (
        "keys.rs",
        "payment_kem_key",
        "l.payment_kem(version)",
    ),
    (
        "keys.rs",
        "address",
        "l.address(set,m,version,k)",
    ),
    (
        "request.rs",
        "kem_pk",
        "l.payment_kem_pk(version)",
    ),
    (
        "request.rs",
        "addr",
        "l.address(self.set,self.m,version,k)",
    ),
    (
        "typed.rs",
        "sign_public_deposit",
        "letp=l.precommitment(set,m,t,salt,payee)?;l.at(PqzPoolUse::Rebuild);Ok(p)",
    ),
    (
        "viewkey.rs",
        "view_key_export",
        "export(l,self.0.held,ask,|want|l.view_bytes(want))",
    ),
    (
        "viewkey.rs",
        "view_key_export",
        "export(l,self.0.held,ask,|want|l.view_form(want))",
    ),
    (
        "viewkey.rs",
        "view_key_export",
        "export(l,self.0.held,ask,|want|l.view_form(want))",
    ),
    (
        "delivery.rs",
        "vectors_open_note",
        "Ok(PqzPoolNote{v:n.v,beta:n.beta,rho:*n.rho,deposit_no:n.deposit_no,seed_leg:*n.seed_leg,})",
    ),
    (
        "delivery.rs",
        "vectors_seal_os",
        "l.seal(req,t,note.note(),anchor,id)",
    ),
    (
        "delivery.rs",
        "vectors_seal_k",
        "ifbeta!=u8::from(note.beta){letmutplain=Note{k,..note.note()}.plain();plain[8]=beta;(d.kem_ct,d.sealed_note)=kdf::seal(FAMILY,&req.kem_pk,&[3;32],&[5;32],&t.chain_uid,&t.token,&be(anchor),&plain,)?;}Ok(d)",
    ),
    (
        "delivery.rs",
        "vectors_seal",
        "l.seal_with(req,t,note.note(),anchor,id,m,e)",
    ),
    (
        "delivery.rs",
        "vectors_memo_open",
        "l.memo_open(chain_uid,token,id,memo)",
    ),
    (
        "keys.rs",
        "vectors_slot",
        "l.with(|s|Ok(s.to_vec()))",
    ),
    (
        "keys.rs",
        "vectors_derive",
        "Ok(out(l.derive(set,line)?))",
    ),
    (
        "prove.rs",
        "vectors_payout",
        "l.payout(t,&op,nf,keys)",
    ),
    (
        "prove.rs",
        "vectors_payout_leg_seed",
        "Ok(*l.payout_seeds(t,&op,nf,keys)?.1)",
    ),
    (
        "withdraw.rs",
        "spend",
        "Ok(Spending{built:PqzPoolWithdrawBuilt{op,stmt,proof,out,second,},value:s.note.v,change:s.change_v,deposit_no:s.note.deposit_no,creator_knows:rules.creator&&!own&&(s.note.by_deposit||s.note.beta),})",
    ),
    (
        "withdraw.rs",
        "step_b",
        "Ok(PqzPoolWithdrawBuilt{op,stmt,proof,out:Some(out),second,})",
    ),
    // the owner's own total, to split it again
    ("tax.rs", "prepare_tax_step_b", "Ok(a.amount())"),
    (
        "tax.rs",
        "prove_tax_step_b",
        "Ok(PqzPoolTaxBuilt{op,out,stmt,proof,})",
    ),
    ("tax_read.rs", "read_tax_payment", "l.tax_paid(t,at)"),
    (
        "tax_read.rs",
        "read_tax_payment_second_auditor",
        "l.tax_paid_second(t,at)",
    ),
    (
        "exit.rs",
        "prove_ragequit",
        "Ok(PqzPoolWithdrawBuilt{op,stmt,proof,out:paid.map(|(_,_,out,_)|out),second:None,})",
    ),
    (
        "exit.rs",
        "prove_link",
        "Ok(PqzPoolLinkBuilt{op,stmt,proof,u,v,})",
    ),
    (
        "read.rs",
        "pool_scan",
        "l.scan_in(p,&w,None)",
    ),
    (
        "read.rs",
        "pool_import",
        "l.scan_in(p,&w,Some(r))",
    ),
    (
        "read.rs",
        "pool_record_seal",
        "l.record_seal(kind,scope,plain)",
    ),
    (
        "read.rs",
        "pool_record_open",
        "l.record_open(kind,scope,&iv,&ct)",
    ),
    (
        "read.rs",
        "pool_index_seal",
        "store_seal::seal_index(&*l.record_key(scope)?,&aad,plain)",
    ),
    (
        "read.rs",
        "pool_index_open",
        "store_seal::open_index(&*l.record_key(scope)?,&aad,s)",
    ),
    (
        "read.rs",
        "pool_store_name",
        "l.with(|s|{letseed=s.first_chunk::<32>().ok_or(Error::Argument)?;store_seal::store_name(seed,STORE_NAME,&chain_uid,&token,of)})",
    ),
    (
        // the payer's opening made again: numbers of the chain and ciphertexts to the payee
        "resend.rs",
        "pool_resend",
        "Ok(PqzPoolResend{chain_uid:t.chain_uid,token:t.token,deposit_no,leaf_index,kem_version:request.kem_version,kem_ct,sealed_note,})",
    ),
    (
        "recover.rs",
        "pool_recover",
        "l.recover_in(p,&c)",
    ),
    (
        "kept.rs",
        "vectors_keep_entry",
        "l.entry_seal(t,&e)",
    ),
    (
        "kept.rs",
        "vectors_entry_fields",
        "Ok(fields(&l.entry_open(t,s)?))",
    ),
    (
        "kept.rs",
        "vectors_entry_fields",
        "Ok(fields(&l.entry_open(t,s)?))",
    ),
];

/// The compiler keeps the store handle inside `slot.rs`. This test keeps what it cannot see: a method there of `Slot` (it holds
/// the handle and no lease), a closure that gives a secret back ([`GIVEN`]), a lease taken by hand, a derivation over a seed and
/// a decapsulation outside the leased functions; in the module and in step 2's part of the PQZ key.
#[test]
fn a_secret_is_reached_through_the_helper_alone() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/facade/pqz_pool");
    // every file of the module, those of a directory of its own (`cmd/`) by their path in it
    let (mut files, mut dirs) = (vec![], vec![String::new()]);
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(dir.join(&d)).unwrap() {
            let e = e.unwrap();
            let name = format!("{d}{}", e.file_name().into_string().unwrap());
            if e.file_type().unwrap().is_dir() {
                dirs.push(name + "/");
            } else {
                files.push(name);
            }
        }
    }
    assert!(files.iter().any(|f| f.starts_with("cmd/")));
    files.push("../pqz/step1.rs".to_string());
    files.push("../pqz/leg.rs".to_string());
    files.sort();
    assert!(files.len() >= 14 && files.contains(&"slot.rs".to_string()));
    let mut given = vec![];
    for f in &files {
        let s = code_of(&source(f));
        let count = |x: &str| s.matches(x).count();
        // the helper takes the slot's lease; an import leases the store it fills, step 1 and a leg's check the PQZ key's: each a `Held`, whose
        // nesting is checked
        let by_hand = match f.as_str() {
            "slot.rs" | "viewkey.rs" | "../pqz/leg.rs" => 1,
            // step 1's proof under a key without and with the opening, and a cosigner's check of the latter's leg
            "../pqz/step1.rs" => 3,
            _ => 0,
        };
        assert_eq!(
            (count(".lease()"), count("Held::new(")),
            (by_hand, by_hand),
            "{f}: a lease taken by hand"
        );
        if f != "slot.rs" {
            let handle = s.contains("wallet::Handle") || s.contains(" Handle,");
            assert!(!handle, "{f}: a store handle");
        }
        let decaps = usize::from(f == "delivery.rs");
        assert_eq!(count(".decaps("), decaps, "{f}: a decapsulation");
        for x in [
            "pool_seed(",
            "branch(pool",
            "derive::{at",
            "derive::derive",
            "derive::raw",
        ] {
            assert!(
                ["derive.rs", "keys.rs"].contains(&f.as_str()) || !s.contains(x),
                "{f}: a derivation over a seed ({x})"
            );
        }
        // an imported key's slot is its store entry's one owner, as its drop wipes the entry: made at one place, never doubled
        let own = (count(".dup()"), count("store.put("), count(".forget()"));
        let one = usize::from(f == "slot.rs");
        assert!(
            f.starts_with("../") || own == (0, one, one),
            "{f}: a second owner of an imported key: {own:?}"
        );
        let allowed: &[&str] = match f.as_str() {
            "slot.rs" => &["of_seed", "of_bytes", "of_chain", "one_wallet", "leased"],
            "keys.rs" => &["vectors_slot", "vectors_derive"],
            "delivery.rs" => &["open_delivery"],
            "request.rs" => &["issue_request"],
            _ => &[],
        };
        assert_eq!(
            fns_of(&s, "Slot"),
            allowed,
            "{f}: a method of Slot, which holds no lease"
        );
        given.extend(leased_calls(&s).into_iter().map(|(n, t)| (f.clone(), n, t)));
    }
    let table: Vec<_> = GIVEN
        .iter()
        .map(|g| (g.0.to_string(), g.1.to_string(), g.2.to_string()))
        .collect();
    for g in &given {
        assert!(
            table.contains(g),
            "a leased call that gives back what the table does not name: {g:?}"
        );
    }
    assert_eq!(given.len(), table.len(), "a call gone: its row too");
    // the control: the readers find a method, a closure's result and a closure of names whole
    let bad = "impl Slot {\n    pub(super) fn leak(&self) {\n        self.0.leased(|l| { let r = l.rho()?; Ok(r) })\n    }\n}\n";
    assert_eq!(fns_of(bad, "Slot"), ["leak"]);
    let want = ("leak".to_string(), "letr=l.rho()?;Ok(r)".to_string());
    assert_eq!(leased_calls(bad), [want]);
}

#[cfg(all(feature = "vectors", not(feature = "pqz-set-n2816-kmax65536")))]
mod v {
    use super::lock_during::lock_during;
    use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
    use pqz_ffi::pqzl::keygen;
    use scaas_ua::facade::pqz_pool::{
        vectors_pqz_pool_pause_at, Elem, MemoId, PqzPoolCustodyRecord, PqzPoolCustodyShown,
        PqzPoolDeliveryAt, PqzPoolIssueRead, PqzPoolKemRead, PqzPoolKemRecord, PqzPoolNote,
        PqzPoolPayoutKeys, PqzPoolPayoutOp, PqzPoolPublishRead, PqzPoolRequest,
        PqzPoolRequestOrigin, PqzPoolSpend, PqzPoolToken, PqzPoolUse, PqzPoolViewTerms, ViewKeyAsk,
        POOL_NO_DEPOSIT,
    };
    use scaas_ua::ua_portable::PaymentRequestRecord;
    use scaas_ua::wallet::{
        vectors_before_lock_waits, vectors_pause_after_copy, Error, PaymentKemRecord, RequestShown,
        Result, UaKey, Wallet,
    };
    use scaas_ua::{derive_ua, keccak256};
    use serde_json::json;

    const WORDS: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    const OTHER: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const KIND: u16 = 0x0131;

    fn wallet() -> Wallet {
        scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
        Wallet::from_mnemonic(WORDS, "").unwrap()
    }
    /// The wallet's first key, its UA and that UA's spend handle.
    fn owner(w: &Wallet) -> (UaKey, [u8; 32], PqzPoolSpend) {
        let k = w.ua_key(KIND, 0, 0).unwrap();
        let ua = derive_ua(KIND, &k.key_data(), false).unwrap();
        let h = w.pqz_pool_spend(ua).unwrap();
        (k, ua, h)
    }
    /// A panic inside a leased use (its hook's) ends the lease: `lock()` returns with nothing to wait for, and before it the
    /// same thread leases again.
    #[test]
    fn a_panic_in_a_use_ends_its_lease() {
        let w = wallet();
        let h = owner(&w).2;
        let t = token();
        vectors_pqz_pool_pause_at(PqzPoolUse::Copy);
        vectors_pause_after_copy(|| panic!("inside the use"));
        let used = std::panic::AssertUnwindSafe(|| h.address(t.set, t.matrix, 1, 3));
        let r = std::panic::catch_unwind(used);
        assert!(r.is_err(), "control: the use panicked");
        assert!(h.address(t.set, t.matrix, 1, 3).is_ok(), "a lease again");
        vectors_before_lock_waits(|| panic!("lock() waits for a lease that ended"));
        w.lock();
        let after = h.address(t.set, t.matrix, 1, 3);
        assert_eq!(after.err(), Some(Error::KeyRevoked));
    }

    fn token() -> PqzPoolToken {
        PqzPoolToken {
            chain_uid: [0xC1; 32],
            token: [0x70; 20],
            set: PoolSet::from_name(pqz_ffi::stmt::SET).unwrap(),
            matrix: PoolMatrix::Mds,
            pool_psid: pqz_ffi::stmt::pool::PQZH_POOL_ID_MDS,
        }
    }

    /// [`leased`] of an `op` made of two leased parts, each giving a public value: `lock()` waits for the part it met and may
    /// come before the next, so the answer is whole or `KeyRevoked`.
    fn leased_in_parts<S: Sync, T: Send + core::fmt::Debug>(
        points: &[PqzPoolUse],
        make: impl Fn(&Wallet) -> S,
        op: impl Fn(&S) -> Result<T> + Sync,
    ) {
        for p in points {
            let w = wallet();
            let s = make(&w);
            assert!(op(&s).is_ok(), "control");
            let r = lock_during(*p, &w, || op(&s));
            let whole = matches!(r, Ok(_) | Err(Error::KeyRevoked));
            assert!(whole, "{p:?}: whole or refused: {r:?}");
            assert_eq!(op(&s).err(), Some(Error::KeyRevoked), "{p:?}: after lock()");
        }
    }
    /// The use `op` whole while `lock()` waits at each of `points` (a fresh wallet each, made by `make`), then refused.
    fn leased<S: Sync, T: Send>(
        points: &[PqzPoolUse],
        make: impl Fn(&Wallet) -> S,
        op: impl Fn(&S) -> Result<T> + Sync,
    ) {
        for p in points {
            let w = wallet();
            let s = make(&w);
            let r = lock_during(*p, &w, || op(&s));
            assert!(r.is_ok(), "{p:?}: the result whole: {:?}", r.err());
            assert_eq!(op(&s).err(), Some(Error::KeyRevoked), "{p:?}: after lock()");
        }
    }

    fn issue_read(h: &PqzPoolSpend) -> PqzPoolIssueRead {
        PqzPoolIssueRead {
            kem_pk_hash: h.payment_kem_key(1).unwrap().kem_pk_hash(),
            record: None,
            reads_agreed: true,
        }
    }
    fn request(h: &PqzPoolSpend) -> PqzPoolRequest {
        let f = h
            .issue_request(&token(), 1, 1, &issue_read(h), None)
            .unwrap();
        PqzPoolRequest::read(&f, PqzPoolRequestOrigin::OffChain).unwrap()
    }
    const ANCHOR: Elem = [3; 8];
    fn note() -> PqzPoolNote {
        PqzPoolNote {
            v: 1_000,
            beta: false,
            rho: [5; 8],
            deposit_no: POOL_NO_DEPOSIT,
            seed_leg: [0; 32],
        }
    }
    /// A delivery to the handle's own request.
    fn delivery(h: &PqzPoolSpend) -> PqzPoolDeliveryAt {
        let id = MemoId::Deposit([1; 16]);
        let d = h
            .vectors_seal_os(&request(h), &token(), &note(), &ANCHOR, &id)
            .unwrap();
        PqzPoolDeliveryAt {
            chain_uid: [0xC1; 32],
            token: [0x70; 20],
            deposit_no: 4,
            kem_version: 1,
            kem_ct: d.kem_ct,
            sealed_note: d.sealed_note,
            commitment: Some(ANCHOR),
            leaf: None,
        }
    }

    /// A delivery's open, to the note's last read, on each tier.
    #[test]
    fn lock_waits_open_delivery() {
        let points = [PqzPoolUse::Copy, PqzPoolUse::Open];
        let spend = |w: &Wallet| {
            let h = owner(w).2;
            let d = delivery(&h);
            (h, d)
        };
        leased(&points, spend, |(h, d)| h.vectors_open_delivery(d));
        let full = |w: &Wallet| {
            let (h, d) = spend(w);
            (h.full_view().unwrap(), d)
        };
        leased(&points, full, |(h, d)| h.vectors_open_delivery(d));
        let incoming = |w: &Wallet| {
            let (h, d) = spend(w);
            (h.incoming_view(Some(1)).unwrap(), d)
        };
        leased(&points, incoming, |(h, d)| h.vectors_open_delivery(d));
    }

    /// A delivery's seal, to the creator memo under the seed's key.
    #[test]
    fn lock_waits_seal_delivery() {
        let make = |w: &Wallet| {
            let h = owner(w).2;
            let r = request(&h);
            (h, r)
        };
        leased(&[PqzPoolUse::Seal], make, |(h, r)| {
            h.vectors_seal_os(r, &token(), &note(), &ANCHOR, &MemoId::Deposit([2; 16]))
        });
    }

    /// An address, of `o` and `d`, on each tier; a payment KEM key; a view handle made.
    #[test]
    fn lock_waits_derive() {
        let t = token();
        let points = [PqzPoolUse::Copy, PqzPoolUse::Derive];
        let spend = |w: &Wallet| owner(w).2;
        leased(&points, spend, |h| h.address(t.set, t.matrix, 1, 3));
        let full = |w: &Wallet| spend(w).full_view().unwrap();
        leased(&points, full, |h| h.address(t.set, t.matrix, 1, 3));
        let incoming = |w: &Wallet| spend(w).incoming_view(None).unwrap();
        leased(&points, incoming, |h| h.address(t.set, t.matrix, 1, 3));
        leased(&points[..1], spend, |h| h.payment_kem_key(1));
        leased(&points[..1], full, |h| h.payment_kem_key(1));
        leased(&points[..1], incoming, |h| h.payment_kem_key(1));
        leased(&points[..1], spend, |h| h.full_view().map(|v| v.ua()));
        leased(&points[..1], spend, |h| {
            h.incoming_view(Some(2)).map(|v| v.ua())
        });
    }

    /// A request issued, on each tier, and a published one signed.
    #[test]
    fn lock_waits_issue_request() {
        let t = token();
        let points = [PqzPoolUse::Copy, PqzPoolUse::Derive];
        let spend = |w: &Wallet| {
            let h = owner(w).2;
            let r = issue_read(&h);
            (h, r)
        };
        leased_in_parts(&points, spend, |(h, r)| h.issue_request(&t, 1, 2, r, None));
        let full = |w: &Wallet| {
            let (h, r) = spend(w);
            (h.full_view().unwrap(), r)
        };
        leased_in_parts(&points, full, |(h, r)| h.issue_request(&t, 1, 2, r, None));
        let incoming = |w: &Wallet| {
            let (h, r) = spend(w);
            (h.incoming_view(None).unwrap(), r)
        };
        leased_in_parts(&points, incoming, |(h, r)| {
            h.issue_request(&t, 1, 2, r, None)
        });

        // the published request: `lock()` waits for the check; the key, asked after it, is revoked by then
        for p in points {
            let w = wallet();
            let (k, ua, h) = owner(&w);
            let hash = issue_read(&h).kem_pk_hash;
            let a: Vec<u8> = h
                .address(t.set, t.matrix, 1, 2)
                .unwrap()
                .iter()
                .flat_map(|x| x.to_be_bytes())
                .collect();
            let r = PaymentRequestRecord {
                ua,
                family: 2,
                chain_uid: t.chain_uid,
                token: t.token,
                seq: 0,
                kem_version: 1,
                kem_pk_hash: hash,
                k: 2,
                a_k: a,
            };
            let read = PqzPoolPublishRead {
                kem_pk_hash: hash,
                request_count: 0,
                reads_agreed: true,
            };
            let shown = RequestShown {
                chain_uid: t.chain_uid,
                token: t.token,
                version: 1,
                k: 2,
                kem_pk_hash: hash,
                zero_limit: false,
                not_own_seed: None,
            };
            let sign = || h.sign_payment_request(&k, &t, &r, &read, &shown);
            assert!(sign().is_ok(), "control");
            let got = lock_during(p, &w, sign);
            assert!(
                matches!(got, Ok(_) | Err(Error::KeyRevoked)),
                "{p:?}: {got:?}"
            );
            assert_eq!(sign().err(), Some(Error::KeyRevoked), "after lock()");
        }
    }

    /// The attestation of a KEM record (role 2): this seed's key rebuilt under the lease, the signature after it.
    #[test]
    fn lock_waits_custody_attest() {
        let w = wallet();
        let (k, ua, _) = owner(&w);
        let h = w.pqz_pool_spend([0x44; 32]).unwrap();
        let kem_pk = h.payment_kem_key(1).unwrap().kem_pk();
        let r = PaymentKemRecord {
            ua: [0x44; 32],
            family: 2,
            version: 1,
            kem_pk_hash: keccak256(&kem_pk),
            kem_pk,
        };
        let shown = PqzPoolCustodyShown {
            msig: [0x44; 32],
            member: ua,
            role: 2,
            payee: None,
        };
        let rec = PqzPoolCustodyRecord::KemRecord(&r);
        let confirmed = h.custody_decode(&rec).unwrap();
        let attest = || h.custody_attest(&k, &rec, &shown, &confirmed);
        assert!(attest().is_ok(), "control");
        // the signer is asked after the lease: `lock()` may come between, never during the rebuild
        let got = lock_during(PqzPoolUse::Copy, &w, attest);
        assert!(matches!(got, Ok(_) | Err(Error::KeyRevoked)), "{got:?}");
        assert_eq!(attest().err(), Some(Error::KeyRevoked), "after lock()");
    }

    /// Codex P1-03's class: a proposed KEM record (role 2) and a request (issued, or attested as role 3: one check) name a version;
    /// the check rebuilds that version's public key and keeps no key of it.
    #[test]
    fn a_proposed_version_keeps_no_key() {
        let w = wallet();
        let (k, ua, _) = owner(&w);
        let h = w.pqz_pool_spend([0x44; 32]).unwrap();
        let shown = PqzPoolCustodyShown {
            msig: [0x44; 32],
            member: ua,
            role: 2,
            payee: None,
        };
        let used = || w.vectors_arena_used().unwrap();
        let before = used();
        for version in [2, 1 << 50, u64::MAX] {
            let kem_pk = vec![1; 1601];
            let r = PaymentKemRecord {
                ua: [0x44; 32],
                family: 2,
                version,
                kem_pk_hash: keccak256(&kem_pk),
                kem_pk,
            };
            let rec = PqzPoolCustodyRecord::KemRecord(&r);
            let got = h.custody_attest(&k, &rec, &shown, &serde_json::Value::Null);
            assert_eq!(got.err(), Some(Error::Argument), "version {version}");
            assert_eq!(used(), before, "role 2, version {version}: a key kept");
            let read = PqzPoolIssueRead {
                kem_pk_hash: [1; 32],
                record: None,
                reads_agreed: true,
            };
            let got = h.issue_request(&token(), version, 1, &read, None);
            assert_eq!(got.err(), Some(Error::KemHashMismatch));
            assert_eq!(used(), before, "a request, version {version}: a key kept");
        }
        h.payment_kem_key(2).unwrap();
        assert!(used() > before, "control: the holder's own key");
    }

    /// A payout: its encryption's seed and randomness, to the openings.
    #[test]
    fn lock_waits_payout() {
        let hx = |b: &[u8]| format!("0x{}", hex::encode(b));
        let pk = keygen(&[2; 32]).unwrap().pk.to_vec();
        let keys = PqzPoolPayoutKeys::read(&json!({"recipient": hx(&[0x11; 32]),
            "keyVersion": hx(&3u64.to_be_bytes()), "pqzKey": hx(&pk[..])}))
        .unwrap();
        let points = [PqzPoolUse::Copy, PqzPoolUse::Payout];
        leased(
            &points,
            |w| owner(w).2,
            |h| {
                h.vectors_payout(&token(), PqzPoolPayoutOp::Withdraw, &[1; 8], &keys, 7)
                    .map(|p| p.salt)
            },
        );
        // the leg seed rebuilt by the full view
        leased(
            &points[..1],
            |w| owner(w).2.full_view().unwrap(),
            |h| h.vectors_payout_leg_seed(&token(), false, &[1; 8], [4; 16], &keys),
        );
    }

    /// A view key's export from each tier that has one, to its bytes; and an import, until the arena holds the key.
    #[test]
    fn lock_waits_view_key() {
        let points = [PqzPoolUse::Copy, PqzPoolUse::Export];
        let ask = |version: Option<u64>, confirmed: Option<&'static PqzPoolViewTerms>| ViewKeyAsk {
            tier: 1,
            version,
            dedications: &[],
            known_versions: version.is_none().then_some(&[1]),
            confirmed,
        };
        let spend = |w: &Wallet| owner(w).2;
        leased(&points, spend, |h| {
            h.view_key_export(&ask(Some(1), None)).map(|e| e.terms)
        });
        leased(
            &points,
            |w| spend(w).full_view().unwrap(),
            |h| h.view_key_export(&ask(None, None)).map(|e| e.terms),
        );
        leased(
            &points,
            |w| spend(w).incoming_view(None).unwrap(),
            |h| h.view_key_export(&ask(Some(1), None)).map(|e| e.terms),
        );

        let w = wallet();
        let (_, ua, h) = owner(&w);
        let terms = h.view_key_export(&ask(None, None)).unwrap().terms;
        let shown: &'static PqzPoolViewTerms = Box::leak(Box::new(terms));
        let bytes = h
            .view_key_export(&ask(None, Some(shown)))
            .unwrap()
            .bytes
            .unwrap();
        let records = [PqzPoolKemRecord {
            version: 1,
            kem_pk_hash: issue_read(&h).kem_pk_hash,
        }];
        let import = || {
            let read = PqzPoolKemRead {
                records: &records,
                reads_agreed: true,
            };
            w.pqz_pool_view_import(&bytes, ua, [7; 32], &read)
                .map(|i| i.check)
        };
        assert_eq!(lock_during(PqzPoolUse::Copy, &w, import), Ok(shown.check));
        assert_eq!(import().err(), Some(Error::WalletLocked), "after lock()");
    }

    /// An imported handle dropped while another handle's use holds the lease: by the thread of that use, and by the thread of a
    /// `lock()` just before it waits. Both drops return at once and wipe; the use ends whole; `lock()` returns after it.
    #[test]
    fn a_drop_waits_for_no_lease() {
        let t = token();
        let imported = |w: &Wallet| {
            let from = wallet();
            let (_, ua, h) = owner(&from);
            let ask = |confirmed| ViewKeyAsk {
                tier: 1,
                version: None,
                dedications: &[],
                known_versions: Some(&[1]),
                confirmed,
            };
            let terms = h.view_key_export(&ask(None)).unwrap().terms;
            let bytes = h.view_key_export(&ask(Some(&terms))).unwrap().bytes;
            let bytes = bytes.unwrap();
            let records = [PqzPoolKemRecord {
                version: 1,
                kem_pk_hash: issue_read(&h).kem_pk_hash,
            }];
            let read = PqzPoolKemRead {
                records: &records,
                reads_agreed: true,
            };
            let i = w.pqz_pool_view_import(&bytes, ua, [7; 32], &read).unwrap();
            (i.handle, bytes[34..66].to_vec())
        };
        scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
        let w = Wallet::from_mnemonic(OTHER, "").unwrap();
        let h = owner(&w).2;
        let (mine, seed) = imported(&w);
        let (its, _) = imported(&w);
        assert!(w.vectors_arena_holds(&seed).unwrap(), "the control");

        let (in_tx, in_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let (w, h, seed) = (&w, &h, &seed);
        std::thread::scope(|s| {
            let using = s.spawn(move || {
                vectors_pqz_pool_pause_at(PqzPoolUse::Copy);
                vectors_pause_after_copy(move || {
                    drop(mine);
                    in_tx.send(()).unwrap();
                    go_rx.recv().unwrap();
                });
                h.address(t.set, t.matrix, 1, 3)
            });
            in_rx.recv().expect("the drop beside this thread's lease");
            s.spawn(move || {
                vectors_before_lock_waits(move || {
                    drop(its);
                    go_tx.send(()).unwrap();
                });
                w.lock();
            });
            assert!(using.join().unwrap().is_ok(), "the use whole");
        });
        assert_eq!(
            h.address(t.set, t.matrix, 1, 3).err(),
            Some(Error::KeyRevoked)
        );
        assert_eq!(w.vectors_arena_holds(seed).err(), Some(Error::WalletLocked));
    }
}
