// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Test-only (features `zether`, `vectors`, `signers`): the prover of `smartcontracts/vectors/zether-pool/state.json`'s
//! histories (zether-pool L3 Task 20). The forge writer `test/zether/pool/PoolStateVectors.t.sol` calls it through
//! `vm.ffi` once per proof: forge writes the state a proof is made over, this proves it with `ua-rs`'s own calls on the
//! spend handle of a `derivations.json` seed (the `vectors` entry points: every draw from a ChaCha20 stream at the
//! request's `rng`), forge lands it. One JSON request on stdin, one JSON answer on stdout; hex words `0x`-prefixed.
//! The test string's keys (`PoolKeys::vectors_test_string`); the seeds are `smartcontracts/vectors/ua/keys.json`'s test
//! mnemonics. Never a release tool. UNAUDITED.
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use scaas_ua::facade::zether::ZetherKey;
use scaas_ua::facade::zether_pool::keys::PoolKeys;
use scaas_ua::facade::zether_pool::tree::{TreeState, PAGE_MAX};
use scaas_ua::facade::zether_pool::typed::{self, PayeeTerms, PoolDomain};
use scaas_ua::facade::zether_pool::wire::{request_check, PaymentRequest};
use scaas_ua::wallet::entries::entry;
use scaas_ua::wallet::{
    sign_ragequit, DepositShown, DepositSignature, DepositSigner, HiddenDepositArgs, LabelRecord,
    NativeKey, Network, NoteOpening, PublicDepositArgs, RagequitArgs, RagequitShown, TransferShown,
    Wallet, WithdrawArgs, WithdrawAuditor, WithdrawPayout, ZetherPoolSpend, POOL_MARK_HEAD,
};
use scaas_ua::Domain;
use serde_json::{json, Value};
use std::io::Read;
use zether_pool::poseidon::tag;
use zether_pool::tree::words::hash2_word;

type R<T> = Result<T, String>;

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn get<'a>(v: &'a Value, k: &str) -> R<&'a Value> {
    v.get(k).ok_or(format!("missing `{k}`"))
}

fn bytes(v: &Value, k: &str) -> R<Vec<u8>> {
    let s = get(v, k)?.as_str().ok_or(format!("`{k}` not a string"))?;
    hex::decode(s.trim_start_matches("0x")).map_err(|e| format!("`{k}`: {e}"))
}

fn fixed<const N: usize>(v: &Value, k: &str) -> R<[u8; N]> {
    bytes(v, k)?
        .try_into()
        .map_err(|_| format!("`{k}` not {N} bytes"))
}

fn num(v: &Value, k: &str) -> R<u64> {
    let x = get(v, k)?;
    x.as_u64()
        .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
        .ok_or(format!("`{k}` not a number"))
}

/// The seed `id` of `ua/keys.json`.
fn wallet(id: &str) -> R<Wallet> {
    let p = format!(
        "{}/../../smartcontracts/vectors/ua/keys.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let k: Value = serde_json::from_str(&std::fs::read_to_string(&p).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let m = k["mnemonics"]
        .as_array()
        .and_then(|a| a.iter().find(|m| m["id"] == id))
        .ok_or(format!("no seed `{id}`"))?;
    Wallet::from_mnemonic(
        m["words"].as_str().unwrap_or_default(),
        m["passphrase"].as_str().unwrap_or_default(),
    )
    .map_err(|e| format!("{e:?}"))
}

/// The seed's Zether key of `account` (`m/12381/60/<account>/7`).
fn zkey(w: &Wallet, r: &Value) -> R<ZetherKey> {
    w.zether_key(
        60,
        u32::try_from(num(r, "account")?).map_err(|e| e.to_string())?,
        7,
    )
    .map_err(|e| format!("{e:?}"))
}

fn domain(r: &Value) -> R<PoolDomain> {
    Ok(PoolDomain {
        contract: fixed(r, "token")?,
        chain_id: num(r, "chainId")?,
        chain_uid: fixed(r, "chainUid")?,
    })
}

fn spend(w: &Wallet, r: &Value, ua: [u8; 32]) -> R<ZetherPoolSpend> {
    let d = domain(r)?;
    w.zether_pool_spend(ua, d.chain_uid, d.contract)
        .map_err(|e| format!("{e:?}"))
}

fn rng(r: &Value) -> R<ChaCha20Rng> {
    Ok(ChaCha20Rng::seed_from_u64(num(r, "rng")?))
}

/// `account`: the seed's Zether UA, its key `Y` and the registration's proof of possession.
fn account(r: &Value) -> R<Value> {
    let w = wallet(get(r, "seed")?.as_str().unwrap_or_default())?;
    let k = zkey(&w, r)?;
    let pop: Value = serde_json::from_str(
        &k.vectors_call("pop", br#"{"curve":"bls12381"}"#, &mut rng(r)?)
            .map_err(|e| format!("{e:?}"))?,
    )
    .map_err(|e| e.to_string())?;
    Ok(
        json!({"ua": hx(&k.ua()), "y": hx(&k.y()), "pop": pop["pop"], "native": hx(&native_id(&native(&w)?)[12..])}),
    )
}

/// `auditor`: the seed's Zether key of `account` as the token's auditor of `epoch`: its key and its proof over the consent.
fn auditor(r: &Value) -> R<Value> {
    let w = wallet(get(r, "seed")?.as_str().unwrap_or_default())?;
    let k = zkey(&w, r)?;
    let d = domain(r)?;
    let q = json!({"curve": "bls12381", "chainId": d.chain_id.to_string(), "chainUid": hx(&d.chain_uid),
        "token": hx(&d.contract), "epoch": num(r, "epoch")?});
    let out = k
        .vectors_call("auditorPop", q.to_string().as_bytes(), &mut rng(r)?)
        .map_err(|e| format!("{e:?}"))?;
    let pop: Value = serde_json::from_str(&out).map_err(|e| e.to_string())?;
    Ok(json!({"key": hx(&k.y()), "pop": pop["pop"]}))
}

/// The seed's EVM native key at index 0, the public depositor of the histories.
fn native(w: &Wallet) -> R<NativeKey> {
    w.native_key(Network::Evm, 0, None)
        .map_err(|e| format!("{e:?}"))
}

/// A native id: 12 zero bytes and the address.
fn native_id(n: &NativeKey) -> [u8; 32] {
    let a =
        hex::decode(n.address().unwrap_or_default().trim_start_matches("0x")).unwrap_or_default();
    let mut id = [0u8; 32];
    id[32 - a.len().min(20)..].copy_from_slice(&a[..a.len().min(20)]);
    id
}

/// The registry domain a native id signs `UAAuth` under (`registry`, `regGeneration`, `regChainUid`).
fn registry(r: &Value) -> R<Domain> {
    Ok(Domain {
        generation: u32::try_from(num(r, "regGeneration")?).map_err(|e| e.to_string())?,
        chain_id: num(r, "chainId")?,
        registry: fixed(r, "registry")?,
        chain_uid: fixed(r, "regChainUid")?,
    })
}

/// `payee`: `{seed, account, k}`, the payee's Zether UA's request of payment KEM version 1 at `k`, issued by its own
/// handle against its own key's hash (Task 11's form) and checked for this pool; with `ua`, that UA's request (an `msig`'s
/// or a group-key UA's) issued by the seed's member handle of it; absent: "self".
fn payee(r: &Value, d: &PoolDomain) -> R<Option<PaymentRequest>> {
    let Some(p) = r.get("payee") else {
        return Ok(None);
    };
    let w = wallet(get(p, "seed")?.as_str().unwrap_or_default())?;
    let ua = match p.get("ua") {
        Some(_) => fixed(p, "ua")?,
        None => zkey(&w, p)?.ua(),
    };
    let registered = w
        .payment_kem_key(ua, 1, 1)
        .map_err(|e| format!("{e:?}"))?
        .kem_pk_hash();
    let k = u32::try_from(num(p, "k")?).map_err(|e| e.to_string())?;
    let f = w
        .zether_pool_spend(ua, d.chain_uid, d.contract)
        .and_then(|h| h.issue_request(1, k, &registered))
        .map_err(|e| format!("{e:?}"))?;
    request_check(&f, &d.chain_uid, &d.contract)
        .map(Some)
        .map_err(|e| format!("{e:?}"))
}

/// The note a delivery to the request `q` seals, as the writer stores it for `state.json`'s `expect` (review C-10): who
/// opens it (`payee.seed` and the request's UA), its leaf and its fields `v`, `label`, `k`, `kemVersion`, `passed`.
fn sealed_note(
    r: &Value,
    q: &PaymentRequest,
    leaf: &[u8; 32],
    v: u64,
    label: &[u8; 32],
    passed: bool,
) -> R<Value> {
    Ok(
        json!({"seed": get(get(r, "payee")?, "seed")?, "ua": hx(&q.recipient()), "leaf": hx(leaf), "v": v,
        "label": hx(label), "k": q.k(), "kemVersion": q.kem_version(), "passed": passed}),
    )
}

fn terms(q: &PaymentRequest) -> PayeeTerms {
    PayeeTerms {
        recipient: q.recipient(),
        kem_version: q.kem_version(),
        kem_pk_hash: q.kem_pk_hash(),
        k: q.k(),
        a_k: q.a_k(),
    }
}

fn flag(r: &Value, k: &str) -> bool {
    r.get(k).and_then(Value::as_bool) == Some(true)
}

/// A single key's signature in the entry's `@ua` form.
fn ua_sig(s: &DepositSignature) -> R<Value> {
    match s {
        DepositSignature::Ua(s) => {
            Ok(json!({"keyData": hx(&s.key_data), "signature": hx(&s.signature), "members": []}))
        }
        _ => Err("not a single key's signature".into()),
    }
}

/// `depositHidden`: a self-deposit of `amount` from the account words forge read, with the copy for `auditor.key` when it is
/// given; the entry's calldata.
fn deposit_hidden(r: &Value, keys: &PoolKeys) -> R<Value> {
    let w = wallet(get(r, "seed")?.as_str().unwrap_or_default())?;
    let k = zkey(&w, r)?;
    let d = domain(r)?;
    let h = spend(&w, r, k.ua())?;
    let mut g = rng(r)?;
    let entries = json!({ format!("{}:{}", hx(&k.ua()), hx(&d.contract)):
        {"balance": num(r, "balance")?.to_string(), "accSeq": num(r, "accSeq")?} });
    let bx: Value = serde_json::from_str(
        &k.vectors_seal_balance_cache(entries.to_string().as_bytes(), &[7; 12])
            .map_err(|e| format!("{e:?}"))?,
    )
    .map_err(|e| e.to_string())?;
    let words = json!({"family": "evm", "block": num(r, "block")?, "psid": get(r, "psid")?,
        "ua": hx(&k.ua()), "account": get(r, "accountWords")?, "accountData": get(r, "accountData")?,
        "cacheBox": bx});
    let (amount, compact) = (
        num(r, "amount")?,
        get(r, "compact")?.as_bool() == Some(true),
    );
    let h_pool = bytes(r, "hPool")?;
    let req = payee(r, &d)?;
    let aud = r.get("auditor").map(|a| bytes(a, "key")).transpose()?;
    let args = HiddenDepositArgs {
        domain: &d,
        amount,
        payee: req.as_ref(),
        compact,
        h_pool: &h_pool,
        auditor: aud.as_deref(),
        fee: 0,
        beneficiary: [0; 32],
        valid_until_block: num(r, "validUntilBlock")?,
        creator: flag(r, "creator"),
        dummy: flag(r, "dummy"),
        account: &words,
    };
    let shown = DepositShown {
        amount,
        fee: 0,
        auditor: aud.is_some(),
        payee: req.as_ref().map(terms),
        group_terms: false,
        attesting: None,
    };
    let o = h
        .vectors_deposit_hidden(&k, keys, &args, &shown, &mut g)
        .map_err(|e| format!("{e:?}"))?;
    let f = &o.fields;
    let extra = json!({"transferProof": f["transferProof"], "sigma": f["sigma"],
        "depositProof": f["depositProof"], "delivery": f["delivery"]});
    let sig = json!({"keyData": "0x", "signature": hx(&o.signature.signature), "members": []});
    let b = entry(
        "ZetherPoolDepositHidden",
        "zether",
        &d.contract,
        &o.typed.to_value()["message"],
        &extra,
        &sig,
    )
    .map_err(|e| format!("entry: {e:?}"))?;
    let mut out = json!({"calldata": hx(&b.calldata), "label": hx(&o.label), "leaf": hx(&o.leaf),
        "transfer": hx(&o.transfer)});
    if let Some(q) = &req {
        // ZAP-0059 (review cx-F-3): a CREATOR deposit for another owner is passed
        out["note"] = sealed_note(r, q, &o.leaf, amount, &o.label, flag(r, "creator"))?;
    }
    Ok(out)
}

/// `depositPublic`: the seed's native id's public deposit of `amount` (a denomination) at its `nonce`, to `payee` or
/// "self", signed by `UAAuth` under the registry domain; with `ua`, that UA's deposit (an `msig`'s or a group-key UA's)
/// built unsigned by the seed's member handle of it (its authorization is the registry's, mocked by the writer); the
/// entry's calldata.
fn deposit_public(r: &Value) -> R<Value> {
    let w = wallet(get(r, "seed")?.as_str().unwrap_or_default())?;
    let d = domain(r)?;
    let n = native(&w)?;
    let member = r.get("ua").is_some();
    let h = spend(
        &w,
        r,
        if member {
            fixed(r, "ua")?
        } else {
            native_id(&n)
        },
    )?;
    let req = payee(r, &d)?;
    let amount = num(r, "amount")?;
    let args = PublicDepositArgs {
        domain: &d,
        denomination: amount,
        payee: req.as_ref(),
        nonce: num(r, "nonce")?,
        valid_until_block: num(r, "validUntilBlock")?,
        creator: flag(r, "creator"),
        dummy: flag(r, "dummy"),
    };
    let shown = DepositShown {
        amount,
        fee: 0,
        auditor: false,
        payee: req.as_ref().map(terms),
        group_terms: false,
        attesting: None,
    };
    let reg = registry(r)?;
    let by = DepositSigner::Native {
        key: &n,
        registry: &reg,
    };
    let mut g = rng(r)?;
    let mut draw = |n: usize| -> Vec<u8> {
        let mut b = vec![0u8; n];
        rand_chacha::rand_core::RngCore::fill_bytes(&mut g, &mut b);
        b
    };
    let (salt, m, e, iv) = (draw(16), draw(32), draw(32), draw(12));
    let p = h
        .vectors_deposit_public(
            &args,
            &shown,
            (!member).then_some(&by),
            salt.try_into().unwrap_or_default(),
            m.try_into().unwrap_or_default(),
            e.try_into().unwrap_or_default(),
            iv.try_into().unwrap_or_default(),
        )
        .map_err(|e| format!("{e:?}"))?;
    let sig = match &p.signature {
        Some(s) => ua_sig(s)?,
        None => json!({"keyData": "0x", "signature": "0x", "members": []}),
    };
    let b = entry(
        "ZetherPoolDepositPublic",
        "zether",
        &d.contract,
        &p.typed.to_value()["message"],
        &json!({"delivery": p.fields["delivery"]}),
        &sig,
    )
    .map_err(|e| format!("entry: {e:?}"))?;
    let mut out = json!({"calldata": hx(&b.calldata), "label": hx(&p.label), "leaf": hx(&p.leaf),
        "salt": p.fields["salt"]});
    if let Some(q) = &req {
        // ZAP-0059 (review cx-F-3): a CREATOR deposit for another owner is passed
        out["note"] = sealed_note(r, q, &p.leaf, amount, &p.label, flag(r, "creator"))?;
    }
    Ok(out)
}

/// `depositPublic` with `count`: that many deposits at nonces `nonce`, `nonce + 1`, ... (one `rng`, drawn on in turn), as
/// arrays `{calldata, label, note}` (zether-pool L3 Task 22's `many_imports`: one process for every deposit).
fn deposit_public_many(r: &Value) -> R<Value> {
    let (n0, count) = (num(r, "nonce")?, num(r, "count")?);
    let mut q = r.clone();
    let (mut calldata, mut labels, mut notes) = (Vec::new(), Vec::new(), Vec::new());
    for i in 0..count {
        q["nonce"] = json!(n0 + i);
        q["rng"] = json!(num(r, "rng")? * 1_000_000 + i);
        let p = deposit_public(&q)?;
        calldata.push(p["calldata"].clone());
        labels.push(p["label"].clone());
        notes.push(p.get("note").cloned().unwrap_or_default());
    }
    Ok(json!({"calldata": calldata, "label": labels, "note": notes}))
}

/// The opening of the note at `index` (`opening`): `deposit` (an own deposit's public fields), `delivery` (a received
/// note's record, payment KEM `version`), `created` (the depositor's `CREATOR` opening of its deposit for another owner:
/// the deposit's public fields and its `creatorMemo`), `change` (the change of the spend `nf` this handle made, its
/// value `v`, `label` and `k` under `version`: `ρ′` the handle's change row, `owner2` its address under `CREATOR`, kept
/// as a head entry at `index`), or `passed` (a note of a passed line, ZAP-0033: the line's `root` opening at `rootIndex`
/// (`rootLeaf`), `hops` changes on (`ρ′ = hash2(RHO, ρ, 0)` each), its value `v`, `label`, `k` under `version`, owned
/// by the root's owner, kept as a head entry at `index`). `leaves` the words from index 0.
fn opening(
    h: &ZetherPoolSpend,
    o: &Value,
    index: u32,
    entry: &mut String,
    root_bytes: &mut (Vec<u8>, Vec<u8>),
) -> R<(u64, u8)> {
    if let Some(c) = o.get("passed") {
        let root = get(c, "root")?;
        let at = u32::try_from(num(c, "rootIndex")?).map_err(|e| e.to_string())?;
        let mut held = String::new();
        let (rv, rform) = opening(h, root, at, &mut held, root_bytes)?;
        let ro = note_opening(root, rform, rv, &held, root_bytes)?;
        let (mut rho, owner) = h
            .vectors_opening_rho(&ro, at, &fixed(c, "rootLeaf")?)
            .map_err(|e| format!("{e:?}"))?;
        for _ in 0..num(c, "hops")? {
            rho = hash2_word(tag::RHO, &rho, &[0; 32]).map_err(|e| format!("{e:?}"))?;
        }
        let version = num(c, "version")?;
        let k = u32::try_from(num(c, "k")?).map_err(|e| e.to_string())?;
        let (e, _) = h
            .vectors_keep(
                POOL_MARK_HEAD,
                u64::from(index),
                num(c, "v")?,
                &fixed(c, "label")?,
                &rho,
                true,
                k,
                &owner,
            )
            .map_err(|e| format!("{e:?}"))?;
        *entry = e;
        return Ok((version, 2));
    }
    if let Some(c) = o.get("created") {
        root_bytes.0 = bytes(c, "creatorMemo")?;
        return Ok((0, 3));
    }
    if let Some(c) = o.get("change") {
        let version = num(c, "version")?;
        let k = u32::try_from(num(c, "k")?).map_err(|e| e.to_string())?;
        let a = h.address(version, k).map_err(|e| format!("{e:?}"))?;
        let rho2 = h
            .vectors_rho_change(&fixed(c, "nf")?, flag(c, "creator").then_some(&a))
            .map_err(|e| format!("{e:?}"))?;
        let (e, _) = h
            .vectors_keep(
                POOL_MARK_HEAD,
                u64::from(index),
                num(c, "v")?,
                &fixed(c, "label")?,
                &rho2,
                false,
                k,
                &a,
            )
            .map_err(|e| format!("{e:?}"))?;
        *entry = e;
        return Ok((version, 2));
    }
    if let Some(d) = o.get("delivery") {
        root_bytes.0 = bytes(d, "kemCt")?;
        root_bytes.1 = bytes(d, "sealedNote")?;
        return Ok((num(d, "version")?, 1));
    }
    Ok((0, 0))
}

/// The [`NoteOpening`] of `o` as [`opening`] read it (`form`, `version`, the kept `entry`, the delivery's or the memo's
/// `bytes`).
fn note_opening<'a>(
    o: &'a Value,
    form: u8,
    version: u64,
    entry: &'a str,
    bytes: &'a (Vec<u8>, Vec<u8>),
) -> R<NoteOpening<'a>> {
    let d = o.get("created").unwrap_or(o);
    Ok(match form {
        2 => NoteOpening::Kept { version, entry },
        1 => NoteOpening::Delivery {
            version,
            kem_ct: &bytes.0,
            sealed_note: &bytes.1,
        },
        3 => NoteOpening::Created {
            v: num(d, "v")?,
            label: fixed(d, "label")?,
            source: u8::try_from(num(d, "source")?).map_err(|e| e.to_string())?,
            nonce: num(d, "nonce")?,
            salt: fixed(d, "salt")?,
            creator_memo: &bytes.0,
        },
        _ => NoteOpening::Deposit {
            v: num(o, "v")?,
            label: fixed(o, "label")?,
            source: u8::try_from(num(o, "source")?).map_err(|e| e.to_string())?,
            nonce: num(o, "nonce")?,
            salt: fixed(o, "salt")?,
        },
    })
}

/// `withdraw`: a withdraw of `amount` from the note at `index` (its opening as [`opening`] reads it), the leaves from 0
/// as forge read them: public on `leg`, or hidden to `yRcpt` with the `auditorCopy` choice under the token's `auditor`
/// (`{key, epoch, full}`); under `CREATOR` with `payee` (as [`payee`]), an in-pool transfer of the `change` it shows,
/// with `foreignMemo` (an `fvk` word) its creator memo sealed under that key's (controller call 20s); the withdraw's
/// fields, proof, the change's `delivery`, hidden, its credit and Σ, and with `auditorLink` (the token's, L3 Task 23) the
/// auditor link under the token's `auditor`.
fn withdraw(r: &Value, keys: &PoolKeys) -> R<Value> {
    let w = wallet(get(r, "seed")?.as_str().unwrap_or_default())?;
    let d = domain(r)?;
    let h = spend(&w, r, fixed(r, "ua")?)?;
    let req = payee(r, &d)?;
    let leaves = bytes(r, "leaves")?;
    let pages: Vec<&[u8]> = leaves.chunks(PAGE_MAX * 32).collect();
    let index = u32::try_from(num(r, "index")?).map_err(|e| e.to_string())?;
    let o = get(r, "opening")?;
    let (mut kept, mut ob) = (String::new(), (vec![], vec![]));
    let (version, form) = opening(&h, o, index, &mut kept, &mut ob)?;
    let opening = note_opening(o, form, version, &kept, &ob)?;
    let (au_key, y_rcpt): ([u8; 128], [u8; 128]) = (
        r.get("auditor").map_or(Ok([0; 128]), |a| fixed(a, "key"))?,
        r.get("yRcpt").map_or(Ok([0; 128]), |_| fixed(r, "yRcpt"))?,
    );
    let auditor = match r.get("auditor") {
        Some(a) => Some(WithdrawAuditor {
            key: &au_key,
            epoch: num(a, "epoch")?,
            full: flag(a, "full"),
        }),
        None => None,
    };
    let payout = match r.get("yRcpt") {
        Some(_) => WithdrawPayout::Hidden {
            y_rcpt: &y_rcpt,
            auditor_copy: flag(r, "auditorCopy"),
        },
        None => WithdrawPayout::Public {
            leg: u8::try_from(num(r, "leg")?).map_err(|e| e.to_string())?,
        },
    };
    let args = WithdrawArgs {
        domain: &d,
        creator: flag(r, "creator"),
        auditor_link: flag(r, "auditorLink"),
        auditor,
        index,
        from: &TreeState::empty(),
        pages: &pages,
        path: None,
        opening,
        association: None,
        payout,
        recipient: fixed(r, "recipient")?,
        amount: num(r, "amount")?,
        relayer: fixed(r, "relayer")?,
        fee: num(r, "fee")?,
        valid_until_block: num(r, "validUntilBlock")?,
        payee: req.as_ref(),
    };
    let shown = match &req {
        Some(q) => Some(TransferShown {
            payee: terms(q),
            amount: num(r, "change")?,
        }),
        None => None,
    };
    let foreign: Option<[u8; 32]> = match r.get("foreignMemo") {
        Some(_) => Some(fixed(r, "foreignMemo")?),
        None => None,
    };
    let x = h
        .vectors_withdraw(keys, &args, shown.as_ref(), &mut rng(r)?, foreign.as_ref())
        .map_err(|e| format!("{e:?}"))?;
    let mut out = json!({"root": hx(&x.out.root), "aspRoot": hx(&x.out.asp_root), "nullifier": hx(&x.out.nf),
        "changeLeaf": hx(&x.out.change_leaf), "wMemo": hx(&x.out.wmemo), "proof": hx(&x.out.proof)});
    if let Some(dl) = &x.delivery {
        out["delivery"] = json!({"kemCt": hx(&dl.kem_ct), "sealedNote": hx(&dl.sealed_note),
            "creatorMemo": hx(&dl.creator_memo)});
    }
    if let Some(q) = &req {
        // an in-pool transfer: the change, passed on, keeps the spent note's label (known from a deposit or change
        // opening; a received note's label is sealed, so a transfer from one is refused here)
        let label: [u8; 32] = match (o.get("change"), o.get("delivery")) {
            (Some(c), _) => fixed(c, "label")?,
            (None, None) => fixed(o, "label")?,
            (None, Some(_)) => {
                return Err("a transfer from a received note: its label is sealed".into())
            }
        };
        out["note"] = sealed_note(r, q, &x.out.change_leaf, num(r, "change")?, &label, true)?;
    }
    if let Some(c) = &x.out.credit {
        // `ZetherPoolCredit`'s five points, then Σ's five points, five scalars and the PoK (a ‖ zV ‖ zR0 ‖ zR1)
        let words = [
            &c.c_w[..],
            &c.d_w,
            &c.c_wa,
            &c.d_wa,
            &c.ccp_w,
            &c.a.concat(),
            &c.z_w,
            &c.z_s,
            &c.z_t,
            &c.z_r0,
            &c.z_r1,
            &c.pok,
        ]
        .concat();
        out["credit"] = hx(&words).into();
    }
    if let Some(l) = &x.out.link {
        // `ZetherPoolAuditorLink`: cA, dA, cCp, a1, a2, a3, zL, zT, zR0, zR1 and the PoK (a ‖ zV ‖ zR0 ‖ zR1)
        let words = [
            &l.c_a[..],
            &l.d_a,
            &l.ccp,
            &l.a1,
            &l.a2,
            &l.a3,
            &l.z_l,
            &l.z_t,
            &l.z_r0,
            &l.z_r1,
            &l.pok,
        ]
        .concat();
        out["link"] = hx(&words).into();
    }
    Ok(out)
}

/// `ragequit`: the ragequit of the note at `index` (its opening as [`opening`] reads it) proved on the handle of `ua`,
/// the label's `record` (`depositor`, `source`, `nonce`), signed by the seed `signer`'s native id under the registry
/// domain; the entry's calldata.
fn ragequit(r: &Value, keys: &PoolKeys) -> R<Value> {
    let w = wallet(get(r, "seed")?.as_str().unwrap_or_default())?;
    let d = domain(r)?;
    let h = spend(&w, r, fixed(r, "ua")?)?;
    let leaves = bytes(r, "leaves")?;
    let pages: Vec<&[u8]> = leaves.chunks(PAGE_MAX * 32).collect();
    let index = u32::try_from(num(r, "index")?).map_err(|e| e.to_string())?;
    let o = get(r, "opening")?;
    let (mut kept, mut ob) = (String::new(), (vec![], vec![]));
    let (version, form) = opening(&h, o, index, &mut kept, &mut ob)?;
    let opening = note_opening(o, form, version, &kept, &ob)?;
    let rec = get(r, "record")?;
    let record = LabelRecord {
        depositor: fixed(rec, "depositor")?,
        source: u8::try_from(num(rec, "source")?).map_err(|e| e.to_string())?,
        nonce: num(rec, "nonce")?,
    };
    let shown = RagequitShown {
        depositor: record.depositor,
        value: num(r, "value")?,
    };
    let args = RagequitArgs {
        domain: &d,
        creator: flag(r, "creator"),
        index,
        from: &TreeState::empty(),
        pages: &pages,
        opening,
        record,
        valid_until_block: num(r, "validUntilBlock")?,
    };
    let q = h
        .ragequit(keys, &args, &shown)
        .map_err(|e| format!("{e:?}"))?;
    let sw = wallet(get(r, "signer")?.as_str().unwrap_or_default())?;
    let (n, reg) = (native(&sw)?, registry(r)?);
    let by = DepositSigner::Native {
        key: &n,
        registry: &reg,
    };
    let s = sign_ragequit(&d, &q.fields, &record, &shown, &by).map_err(|e| format!("{e:?}"))?;
    let td = typed::ragequit(&d, &q.fields)
        .map_err(|e| format!("{e:?}"))?
        .signed
        .ok_or("unsigned")?;
    let b = entry(
        "ZetherPoolRagequit",
        "zether",
        &d.contract,
        &td.to_value()["message"],
        &json!({"proof": q.fields["proof"]}),
        &ua_sig(&s)?,
    )
    .map_err(|e| format!("entry: {e:?}"))?;
    Ok(json!({"calldata": hx(&b.calldata), "nullifier": q.fields["nullifier"]}))
}

fn main() {
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let mut s = String::new();
    let out = std::io::stdin()
        .read_to_string(&mut s)
        .map_err(|e| e.to_string())
        .and_then(|_| serde_json::from_str::<Value>(&s).map_err(|e| e.to_string()))
        .and_then(|r| {
            // the proving keys only for the commands that prove (a public deposit proves nothing)
            let keys = PoolKeys::vectors_test_string;
            match get(&r, "cmd")?.as_str() {
                Some("account") => account(&r),
                Some("auditor") => auditor(&r),
                Some("depositHidden") => deposit_hidden(&r, &keys()),
                Some("depositPublic") if r.get("count").is_some() => deposit_public_many(&r),
                Some("depositPublic") => deposit_public(&r),
                Some("withdraw") => withdraw(&r, &keys()),
                Some("ragequit") => ragequit(&r, &keys()),
                c => Err(format!("unknown command {c:?}")),
            }
        });
    match out {
        Ok(v) => print!("{v}"),
        Err(e) => {
            eprintln!("zether_pool_history: {e}");
            std::process::exit(1);
        }
    }
}
