// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool vector generator's stage `entries` (pqz-pool L2 Task 9 Step 3b, controller call 5): the forge fixture's
//! schema is checked both ways (a field dropped, an unknown one, a wrong type: one row each, beside a positive
//! control), and the same scripted call on two fixture tokens gives two statements that differ in the header's `token`
//! word and in `ctx`, each its own token's and each the committed row. Mutants `POOL_TASK=9`. UNAUDITED.

mod pool_common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pool_common::{unhex, vectors};

use pqz_stmt::SET;

const BIN: &str = env!("CARGO_BIN_EXE_pqz-pool-vectors");

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("the generator runs")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// a temp directory holding the stage's inputs, the fixture as `fixture` (removed on drop)
struct Tmp(PathBuf);

impl Tmp {
    fn new(name: &str, fixture: &str) -> Tmp {
        let d =
            std::env::temp_dir().join(format!("pqz-pool-entries-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join(SET)).unwrap();
        fs::copy(
            vectors().join("entries-fixture.schema.json"),
            d.join("entries-fixture.schema.json"),
        )
        .unwrap();
        fs::copy(
            vectors().join(SET).join("typed.json"),
            d.join(SET).join("typed.json"),
        )
        .unwrap();
        fs::write(d.join(SET).join("entries-fixture.json"), fixture).unwrap();
        Tmp(d)
    }
    fn dir(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> String {
    fs::read_to_string(vectors().join(SET).join("entries-fixture.json"))
        .expect("the committed fixture")
}

/// one row each: a field dropped (the first token's `shieldScale`), an unknown one (top level), a wrong type (a token's
/// `verifyMode` a string); the positive control, the unmodified file, passes the schema and stops at `--tokens`
#[test]
fn entries_refuses_schema_violation() {
    let f = fixture();
    let drop_line = |s: &str, key: &str| {
        let at = s.find(key).expect("the key");
        let start = s[..at].rfind('\n').unwrap() + 1;
        let end = at + s[at..].find('\n').unwrap() + 1;
        format!("{}{}", &s[..start], &s[end..])
    };
    let rows = [
        (
            "dropped",
            drop_line(&f, "\"shieldScale\":"),
            "SCHEMA tokens[0].shieldScale: missing",
        ),
        (
            "unknown",
            f.replacen("\"set\": ", "\"bogus\": 1,\n  \"set\": ", 1),
            "SCHEMA top.bogus: unknown field",
        ),
        (
            "type",
            f.replacen("\"verifyMode\": 0", "\"verifyMode\": \"x\"", 1),
            "SCHEMA tokens[0].verifyMode: not of type uint8",
        ),
    ];
    for (name, bad, want) in rows {
        assert_ne!(bad, f, "{name}: the edit applies");
        let t = Tmp::new(name, &bad);
        let o = run(&["entries", "--tokens", "no-such-token", "--dir", t.dir()]);
        assert_eq!(o.status.code(), Some(1), "{name}: {}", text(&o));
        assert!(text(&o).contains(want), "{name}: {}", text(&o));
    }
    let t = Tmp::new("control", &f);
    let o = run(&["entries", "--tokens", "no-such-token", "--dir", t.dir()]);
    assert!(
        text(&o).contains("--tokens: no fixture token no-such-token"),
        "the positive control: {}",
        text(&o)
    );
    assert!(
        !text(&o).contains("SCHEMA"),
        "the positive control: {}",
        text(&o)
    );
}

/// a taxed token's variant: `…-TAX`, `…-TAX-FEE`, `…-TAX-FEE2`
fn taxed(variant: &str) -> bool {
    variant.contains("-TAX")
}

/// `entries.json`'s tokens: `(variant, address, row files)`
fn tokens(doc: &str) -> Vec<(String, String, Vec<String>)> {
    let key = |s: &str, k: &str| -> Vec<String> {
        let k = format!("\"{k}\":\"");
        s.match_indices(&k)
            .map(|(i, _)| {
                let a = i + k.len();
                s[a..a + s[a..].find('"').unwrap()].to_string()
            })
            .collect()
    };
    doc.split("{\"variant\":")
        .skip(1)
        .map(|seg| {
            let seg = format!("{{\"variant\":{seg}");
            (
                key(&seg, "variant")[0].clone(),
                key(&seg, "address")[0].clone(),
                key(&seg, "rowFile"),
            )
        })
        .collect()
}

fn stmt_of(dir: &Path, file: &str) -> Vec<u8> {
    let t = fs::read_to_string(dir.join(file)).unwrap_or_else(|_| panic!("{file}"));
    let k = "\"stmt\": \"";
    let a = t.find(k).unwrap() + k.len();
    unhex(&t[a..a + t[a..].find('"').unwrap()])
}

/// the same scripted call (row 1: the first deposit's step 2, NOTE-IN) on the two fixture tokens with the fewest rows,
/// written by `entries --tokens`: the header's `token` word (bytes [96, 128)) each token's address, the two statements'
/// `token` words and `ctx` (bytes [160, 192)) apart, and each statement the committed row's (which `--check` rebuilds)
#[test]
fn entries_two_tokens_two_statements() {
    let committed = vectors().join(SET);
    let doc =
        fs::read_to_string(committed.join("entries.json")).expect("the committed entries.json");
    let mut all = tokens(&doc);
    all.retain(|t| !taxed(&t.0)); // their row 1 is step A
    all.sort_by_key(|(_, _, rows)| rows.len());
    let pick = &all[..2];
    let t = Tmp::new("two", &fixture());
    let names = format!("{},{}", pick[0].0, pick[1].0);
    let o = run(&["entries", "--tokens", &names, "--dir", t.dir()]);
    assert!(o.status.success(), "{}", text(&o));
    let out = t.0.join(SET);
    let fresh = tokens(&fs::read_to_string(out.join("entries.json")).unwrap());
    assert_eq!(fresh.len(), 2, "only the two tokens' rows");
    let mut st = Vec::new();
    for (v, a, rows) in &fresh {
        let (_, _, crows) = pick
            .iter()
            .find(|(cv, _, _)| cv == v)
            .expect("one of the two tokens");
        assert_eq!(rows, crows, "{v}: the rows the full stage wrote");
        let s = stmt_of(&out, &rows[1]);
        assert_eq!(
            s,
            stmt_of(&committed, &crows[1]),
            "{v}: row 1 is the committed one"
        );
        assert_eq!(
            &s[108..128],
            &unhex(a)[..],
            "{v}: the header's token word is the token's address"
        );
        st.push(s);
    }
    assert_ne!(
        st[0][96..128],
        st[1][96..128],
        "two tokens, two token words"
    );
    assert_ne!(st[0][160..192], st[1][160..192], "two tokens, two ctx");
}

// ------------------------------------------------------------------ Step 3c: the op 13 calls

/// `(variant, verifyMode, associationMode, assocStep, rows)`, each row `(entry, its line)`, of an `entries.json`
type Tok = (String, u64, u64, u64, Vec<(String, String)>);

fn toks(doc: &str) -> Vec<Tok> {
    let mut out: Vec<Tok> = Vec::new();
    for line in doc.lines().map(str::trim) {
        if line.starts_with("{\"variant\":") {
            let n = |k: &str| pool_common::num(line, k) as u64;
            let v = pool_common::field(line, "variant").to_string();
            out.push((
                v,
                n("verifyMode"),
                n("associationMode"),
                n("assocStep"),
                vec![],
            ));
        } else if line.starts_with("{\"k\":") {
            let e = pool_common::field(line, "entry").to_string();
            out.last_mut()
                .expect("a token")
                .4
                .push((e, line.to_string()));
        }
    }
    out
}

/// a row's op 13 calls: `(tree, mode, input, output)`
fn calls(line: &str) -> Vec<(String, String, Vec<u8>, Vec<u8>)> {
    let at = line.find("\"merkle\":[").expect("the row's merkle list");
    line[at..]
        .split("{\"tree\":")
        .skip(1)
        .map(|c| {
            let c = format!("{{\"tree\":{c}");
            let f = |k: &str| pool_common::field(&c, k).to_string();
            (
                f("tree"),
                f("mode"),
                unhex(&f("input")),
                unhex(&f("output")),
            )
        })
        .collect()
}

/// a row's digest after `key` (`{"w0":…,"w1":…}`) as 64 bytes
fn digest_after(line: &str, key: &str) -> Vec<u8> {
    // the last: the row's own field after its args (whose `root` is the statement's)
    let at = line
        .rfind(&format!("\"{key}\":{{"))
        .unwrap_or_else(|| panic!("{key} in {}", &line[..80]));
    let s = &line[at..];
    [pool_common::field(s, "w0"), pool_common::field(s, "w1")]
        .iter()
        .flat_map(|w| unhex(w))
        .collect()
}

/// the stage run on the tokens these tests read (every CHAIN_DERIVED token, the first OFFCHAIN token, the precompile
/// token with the fewest rows), its `entries.json`, and the committed one's rows for them
fn op13_run(name: &str) -> (Tmp, Vec<Tok>) {
    let committed = fs::read_to_string(vectors().join(SET).join("entries.json"))
        .expect("the committed entries.json");
    let all = toks(&committed);
    let mut pick: Vec<String> = all
        .iter()
        .filter(|t| t.2 == 1)
        .map(|t| t.0.clone())
        .collect();
    pick.extend(all.iter().find(|t| t.1 == 1).map(|t| t.0.clone()));
    pick.extend(
        all.iter()
            .filter(|t| t.1 == 0 && !taxed(&t.0))
            .min_by_key(|t| t.4.len())
            .map(|t| t.0.clone()),
    );
    pick.dedup();
    let t = Tmp::new(name, &fixture());
    let o = run(&["entries", "--tokens", &pick.join(","), "--dir", t.dir()]);
    assert!(o.status.success(), "{}", text(&o));
    let fresh = toks(&fs::read_to_string(t.0.join(SET).join("entries.json")).unwrap());
    assert_eq!(fresh.len(), pick.len());
    for f in &fresh {
        let c = all.iter().find(|c| c.0 == f.0).unwrap();
        assert_eq!(f.4, c.4, "{}: the committed rows", f.0);
    }
    (t, fresh)
}

/// §10.1's table "The tree writes of each entry": per scripted entry the op 13 calls (tree and mode, in order) of its
/// token's verify mode and association mode and step; an `OFFCHAIN` row none
#[test]
fn entries_records_merkle_calls() {
    let (_t, fresh) = op13_run("calls");
    let (mut appends, mut offchain_rows, mut exclusions) = (0, 0, 0);
    for (v, off, assoc, step, rows) in &fresh {
        let (c1, c2) = (*assoc == 1 && *step == 1, *assoc == 1 && *step == 2);
        for (entry, line) in rows {
            let (a, n) = (("assoc", "APPEND"), ("note", "APPEND"));
            let p = ("assoc", "PATH");
            let want: Vec<(&str, &str)> = if *off == 1 {
                offchain_rows += 1;
                vec![]
            } else if line.contains("\"refusal\":") {
                vec![]
            } else {
                match entry.as_str() {
                    "mtxPoolDepositHidden" if c1 => vec![a],
                    "mtxPoolDepositComplete" if c2 => vec![n, p],
                    "mtxPoolDepositComplete" => vec![n],
                    "mtxPoolDepositPublic" if c1 => vec![n, a],
                    "mtxPoolDepositPublic" if c2 => vec![n, p],
                    "mtxPoolDepositPublic" => vec![n],
                    "mtxPoolWithdraw" | "mtxPoolWithdrawStepA" | "mtxPoolWithdrawHidden" => vec![n],
                    "poolExclude" | "mtxPqzPoolExclude" => {
                        exclusions += 1;
                        if c1 {
                            vec![p, p]
                        } else {
                            vec![p]
                        }
                    }
                    _ => vec![],
                }
            };
            let have: Vec<(String, String)> = calls(line).into_iter().map(|c| (c.0, c.1)).collect();
            let want: Vec<(String, String)> = want
                .iter()
                .map(|(x, y)| (x.to_string(), y.to_string()))
                .collect();
            appends += have.iter().filter(|c| c.1 == "APPEND").count();
            assert_eq!(have, want, "{v} {entry}: the op 13 calls");
        }
    }
    assert!(appends > 0, "some APPEND recorded");
    if SET == "n2304-kmax4096" {
        assert!(
            offchain_rows > 0 && exclusions >= 2,
            "the OFFCHAIN rows and both exclusions are scripted"
        );
    }
}

/// each call's returned root is the root its row says the write leaves (`root` the note tree's, `assocRoot` the
/// association tree's, after the row's last call of that tree), and each `APPEND`'s input is its leaf with the frontier
/// the earlier calls returned (the node of each set bit of its index): the calls chain
#[test]
fn entries_merkle_calls_chain() {
    let (_t, fresh) = op13_run("chain");
    let mut checked = 0;
    for (v, _, _, _, rows) in &fresh {
        let mut front: std::collections::HashMap<(String, usize), Vec<u8>> = Default::default();
        for (entry, line) in rows {
            let cs = calls(line);
            for tree in ["note", "assoc"] {
                let mine: Vec<_> = cs.iter().filter(|c| c.0 == tree).collect();
                for c in &mine {
                    let (inp, out) = (&c.2, &c.3);
                    let idx = u32::from_be_bytes(inp[28..32].try_into().unwrap());
                    if c.1 == "APPEND" {
                        let mut want = inp[..96].to_vec();
                        for i in (0..32).filter(|i| (idx >> i) & 1 == 1) {
                            let f = front.get(&(tree.to_string(), i));
                            want.extend(
                                f.unwrap_or_else(|| panic!("{v} {entry}: no frontier node {i}")),
                            );
                        }
                        assert_eq!(
                            inp, &want,
                            "{v} {entry}: the APPEND's input is the chained frontier"
                        );
                        let t = (!idx).trailing_zeros() as usize;
                        if t < 32 {
                            front.insert((tree.to_string(), t), out[64..128].to_vec());
                        }
                        checked += 1;
                    }
                }
                if let Some(c) = mine.last() {
                    let root = if c.1 == "APPEND" {
                        c.3[..64].to_vec()
                    } else {
                        c.3[c.3.len() - 64..].to_vec()
                    };
                    let key = if tree == "note" { "root" } else { "assocRoot" };
                    assert_eq!(
                        root,
                        digest_after(line, key),
                        "{v} {entry}: the op's root is the row's {key}"
                    );
                }
            }
        }
    }
    assert!(checked > 0);
}

/// the same deposit number on two fixture tokens: two association leaves (`H_5(H_6(π; n))` with each token's `π`); every
/// pool set's fixture holds two CHAIN_DERIVED precompile tokens (controller 2026-12-14)
#[test]
fn entries_assoc_leaf_takes_token_pi() {
    let (_t, fresh) = op13_run("asp");
    let chain: Vec<_> = fresh
        .iter()
        .filter(|t| t.1 == 0 && t.2 == 1 && t.3 == 1)
        .collect();
    assert!(chain.len() >= 2, "two CHAIN_DERIVED tokens at {SET}");
    let leaf0 = |t: &Tok| {
        let (entry, line) = &t.4[0];
        assert_eq!(entry, "mtxPoolDepositHidden");
        assert!(line.contains("\"depositNo\":0"));
        let c = calls(line);
        assert_eq!((c[0].0.as_str(), c[0].1.as_str()), ("assoc", "APPEND"));
        c[0].2[32..96].to_vec()
    };
    assert_ne!(
        leaf0(chain[0]),
        leaf0(chain[1]),
        "two tokens, two association leaves at deposit 0"
    );
}

// ------------------------------------------------------------------ T10-7: an OFFCHAIN token's holder keys

/// the first `"key": "<hex>"` value after `from` in `s`
fn hex_after(s: &str, from: usize, key: &str) -> Vec<u8> {
    let k = format!("\"{key}\": \"");
    let a = from + s[from..].find(&k).unwrap_or_else(|| panic!("{key}")) + k.len();
    unhex(&s[a..a + s[a..].find('"').unwrap()])
}

/// T10-7 (a Task 9 follow-up; PqzCore._keyOf, CTR-PQZ-0037): an `OFFCHAIN` token's step-1 row (k 0, op 1) carries as
/// `pk_f` the depositor's scoped key the token reads (the fixture's `holderKeys[0]`), never her registry key (`uas[0]`,
/// which differs: the control), and the row is the committed one; at a set with no `OFFCHAIN` fixture token, nothing
#[test]
fn entries_offchain_reads_holder_keys() {
    let f = fixture();
    let Some(at) = f.find("\"variant\": \"k4-offchain-mds-all-A0C0L0U0\"") else {
        return; // n2048-kmax1024, n2560-kmax16384: no OFFCHAIN token in the fixture
    };
    let pk = pqz_stmt::PK_BYTES;
    let scoped = hex_after(&f, f[at..].find("\"holderKeys\"").unwrap() + at, "pqzKey");
    let registry = hex_after(&f, f.find("\"uas\"").unwrap(), "pqzKey");
    assert_ne!(
        scoped[..pk],
        registry[..pk],
        "the control: the scoped key is not the registry key"
    );
    let t = Tmp::new("holder-keys", &f);
    let o = run(&[
        "entries",
        "--tokens",
        "k4-offchain-mds-all-A0C0L0U0",
        "--dir",
        t.dir(),
    ]);
    assert!(o.status.success(), "{}", text(&o));
    let out = t.0.join(SET);
    let (_, _, rows) = tokens(&fs::read_to_string(out.join("entries.json")).unwrap())
        .into_iter()
        .next()
        .expect("the token's rows");
    let s = stmt_of(&out, &rows[0]);
    let h = pqz_stmt::HEADER_BYTES;
    assert_eq!(
        s[h..h + pk],
        scoped[..pk],
        "pk_f: the depositor's scoped key"
    );
    assert_eq!(
        s,
        stmt_of(&vectors().join(SET), &rows[0]),
        "the committed step-1 row"
    );
}

// ------------------------------------------------------------------ the taxed step B (the pqz-tax plan, Task PC6)

/// op 17's six tags, one scripted token each at the design set (none at the other sets yet): step A's `cw` is the taxed
/// step B's, step A's public `feeB` is 0 exactly where the payment has a fee leg (PPX-0042), and the header names the tag of
/// the token's suffix and the pool's tax id, never the untaxed one step A names
#[test]
fn entries_taxed_step_b_completes_step_a() {
    use pqz_stmt::pool::{PQZH_POOL_TAX_ID_MDS, PQZH_POOL_TAX_ID_P2};
    let dir = vectors().join(SET);
    let doc = fs::read_to_string(dir.join("entries.json")).expect("the committed entries.json");
    let committed = toks(&doc);
    // the stage as built writes the committed rows: a form with a fee leg and one without
    let pick: Vec<_> = (committed.iter())
        .filter(|t| t.1 == 0 && taxed(&t.0))
        .collect();
    if !pick.is_empty() {
        let names: Vec<_> = pick.iter().map(|t| t.0.as_str()).collect();
        let t = Tmp::new("taxed", &fixture());
        let o = run(&["entries", "--tokens", &names.join(","), "--dir", t.dir()]);
        assert!(o.status.success(), "{}", text(&o));
        let fresh = toks(&fs::read_to_string(t.0.join(SET).join("entries.json")).unwrap());
        assert_eq!(fresh.len(), 2);
        for (f, c) in fresh.iter().zip(&pick) {
            assert_eq!(f, *c, "the committed rows");
        }
    }
    let mut tags = std::collections::BTreeSet::new();
    for (v, _, _, _, rows) in committed.iter().filter(|t| taxed(&t.0)) {
        let row = |entry: &str| {
            let (_, line) = rows.iter().find(|r| r.0 == entry).expect("the row");
            let st = stmt_of(&dir, pool_common::field(line, "rowFile"));
            (pool_common::field(line, "relation").to_string(), st)
        };
        let (_, a) = row("mtxPoolWithdrawStepA");
        let (rel, b) = row("mtxPoolPayWithTax");
        let suffix = &v[v.find("-TAX").unwrap()..];
        assert_eq!(rel, format!("NOTE-OUT{suffix}"), "{v}");
        assert_eq!(b[240..304], a[432..496], "{v}: cw");
        let fee_b = u64::from_be_bytes(a[504..512].try_into().unwrap());
        assert_eq!(fee_b == 0, suffix != "-TAX", "{v}: feeB {fee_b}");
        let id = if v.contains("-p2-") {
            PQZH_POOL_TAX_ID_P2
        } else {
            PQZH_POOL_TAX_ID_MDS
        };
        assert_eq!(b[32..64], id, "{v}: the tax id");
        assert_ne!(b[32..64], a[32..64], "{v}: step A's id is the untaxed one");
        tags.insert(b[..32].to_vec());
    }
    assert_eq!(tags.len(), if SET == "n2304-kmax4096" { 6 } else { 0 });
}

/// an opening token has a script as the fee group's own form alone: under any other name its step 1 is refused, as before
#[test]
fn entries_refuses_opening_without_fee_group() {
    let f = fixture();
    let Some(at) = f.find("-TAX-FEE2\",\n") else {
        return; // no opening token in the other sets' fixtures
    };
    let name = f[f[..at].rfind('"').unwrap() + 1..at].to_string();
    for (suffix, refused) in [
        ("-TAX-FEE2", false),
        ("-TAX-FEE", true),
        ("-TAX", true),
        ("", true),
    ] {
        let v = format!("{name}{suffix}");
        let own = format!("\"variant\": \"{name}-TAX-FEE2\"");
        assert!(f.contains(&own));
        // the token renamed alone (the plain forms of the name exist already, so its own is marked)
        let v = if refused {
            v.replacen("k12-", "k12x-", 1)
        } else {
            v
        };
        let t = Tmp::new(
            &format!("opening{suffix}"),
            &f.replacen(&own, &format!("\"variant\": \"{v}\""), 1),
        );
        let o = run(&["entries", "--tokens", &v, "--dir", t.dir()]);
        assert_eq!(
            text(&o).contains("STEP1_OPENING_TOKEN"),
            refused,
            "{v}: {}",
            text(&o)
        );
        assert_eq!(o.status.success(), !refused, "{v}: {}", text(&o));
    }
}
