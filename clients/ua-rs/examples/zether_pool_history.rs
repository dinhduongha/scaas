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
use scaas_ua::facade::zether_pool::tree::TreeState;
use scaas_ua::facade::zether_pool::typed::PoolDomain;
use scaas_ua::wallet::entries::entry;
use scaas_ua::wallet::{
    DepositShown, HiddenDepositArgs, NoteOpening, Wallet, WithdrawArgs, WithdrawPayout,
    ZetherPoolSpend,
};
use serde_json::{json, Value};
use std::io::Read;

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
    Ok(json!({"ua": hx(&k.ua()), "y": hx(&k.y()), "pop": pop["pop"]}))
}

/// `depositHidden`: a self-deposit of `amount` from the account words forge read; the entry's calldata.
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
    let args = HiddenDepositArgs {
        domain: &d,
        amount,
        payee: None,
        compact,
        h_pool: &h_pool,
        auditor: None,
        fee: 0,
        beneficiary: [0; 32],
        valid_until_block: num(r, "validUntilBlock")?,
        creator: false,
        dummy: false,
        account: &words,
    };
    let shown = DepositShown {
        amount,
        fee: 0,
        auditor: false,
        payee: None,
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
    Ok(
        json!({"calldata": hx(&b.calldata), "label": hx(&o.label), "leaf": hx(&o.leaf),
        "transfer": hx(&o.transfer)}),
    )
}

/// `withdraw`: a public-amount withdraw on `leg` of the own deposit (`v`, `label`, `source`, `nonce`, `salt`) at `index`,
/// the leaves from 0 as forge read them; the withdraw's fields and proof.
fn withdraw(r: &Value, keys: &PoolKeys) -> R<Value> {
    let w = wallet(get(r, "seed")?.as_str().unwrap_or_default())?;
    let d = domain(r)?;
    let h = spend(&w, r, fixed(r, "ua")?)?;
    let leaves = bytes(r, "leaves")?;
    let pages: [&[u8]; 1] = [&leaves];
    let o = get(r, "opening")?;
    let opening = NoteOpening::Deposit {
        v: num(o, "v")?,
        label: fixed(o, "label")?,
        source: u8::try_from(num(o, "source")?).map_err(|e| e.to_string())?,
        nonce: num(o, "nonce")?,
        salt: fixed(o, "salt")?,
    };
    let args = WithdrawArgs {
        domain: &d,
        creator: false,
        auditor_link: false,
        auditor: None,
        index: u32::try_from(num(r, "index")?).map_err(|e| e.to_string())?,
        from: &TreeState::empty(),
        pages: &pages,
        opening,
        association: None,
        payout: WithdrawPayout::Public {
            leg: u8::try_from(num(r, "leg")?).map_err(|e| e.to_string())?,
        },
        recipient: fixed(r, "recipient")?,
        amount: num(r, "amount")?,
        relayer: fixed(r, "relayer")?,
        fee: num(r, "fee")?,
        valid_until_block: num(r, "validUntilBlock")?,
        payee: None,
    };
    let x = h
        .vectors_withdraw(keys, &args, None, &mut rng(r)?)
        .map_err(|e| format!("{e:?}"))?;
    Ok(
        json!({"root": hx(&x.out.root), "aspRoot": hx(&x.out.asp_root), "nullifier": hx(&x.out.nf),
        "changeLeaf": hx(&x.out.change_leaf), "proof": hx(&x.out.proof)}),
    )
}

fn main() {
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let mut s = String::new();
    let out = std::io::stdin()
        .read_to_string(&mut s)
        .map_err(|e| e.to_string())
        .and_then(|_| serde_json::from_str::<Value>(&s).map_err(|e| e.to_string()))
        .and_then(|r| {
            let keys = PoolKeys::vectors_test_string();
            match get(&r, "cmd")?.as_str() {
                Some("account") => account(&r),
                Some("depositHidden") => deposit_hidden(&r, &keys),
                Some("withdraw") => withdraw(&r, &keys),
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
