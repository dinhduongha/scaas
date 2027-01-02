// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan B3a: the TUI's multi-PTY acceptance over one local chain and one Synapse (`tests/support/group.rs`; gate `tui-group`,
//! ignored by default: needs `anvil`, `forge`, `cast`, `smartcontracts/evm/lib` and Docker). A `dev-chain-profiles` build
//! with `pqchat` and `test-hooks`. Local only, never the SCaaS testnet.
//!
//! `two_ptys`, the harness's smoke: two real binaries, each on its own pseudo-terminal and data directory, each its seed
//! unlocked, its UA's chat view opened and its Matrix user signed in to the world's Synapse; the server holds one device of
//! each user's login (by the TUI's device name); both quit cleanly. Then each byte stream: no passphrase canary, no Matrix password, nothing outside the
//! allow-list (no OSC, DCS, APC, PM).
//!
//! `tree_session` (plan B2c, gate `tui-tree-chain`): a tree session (`groupMode` 1) through the TUI's own `Topics` layer on
//! three devices of the world's chain (pqchat-core's fake world cannot carry a tree): created small in one transaction, found
//! and previewed by a member (its head followed, no warning), grown by a commit of an Add that carries its path (never
//! path-less: the owner's ruling of 2026-11-30 gives path-less commits `groupMode` 2), each transaction its own review and the
//! next one asked until the commit is complete, opened by the added member, a message written and read, a member removed by a
//! commit (the removed member follows nothing after it), a leave.
#![cfg(all(
    feature = "pqchat",
    feature = "dev-chain-profiles",
    feature = "test-hooks"
))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../pqchat-core/tests/common/chain.rs"]
mod chain;
#[path = "support/group.rs"]
mod group;
#[path = "support/node.rs"]
mod node;
#[path = "support/pty.rs"]
mod pty;
#[path = "../../pqchat-core/tests/e2e/matrix.rs"]
#[allow(dead_code)]
mod synapse;
#[path = "support/user_profile.rs"]
mod user_profile;
#[cfg(feature = "pqvault")]
#[path = "support/vault.rs"]
mod vault;

use group::{Instance, World};
use pqchat_core::tree::TreeCommit;
use pqchat_core::{MemoryStore, PqChat};
use pty::{contains, drawn, foreign_sequences};
use scaas_tui::topics::{commit_rows, Change, Exit, Next, Topics, Write};
use serde_json::json;
use std::sync::Arc;

/// The byte stream of a finished instance: no canary, no password; the positive control (its UA drawn) in it.
fn scanned(i: &Instance) {
    let b = i.p.bytes();
    assert!(
        contains(&b, &i.ua.as_bytes()[..18]),
        "[{}] the scan's control: the UA drawn",
        i.user
    );
    assert!(
        !drawn(&b, &i.pass),
        "[{}] the passphrase reached the terminal",
        i.user
    );
    assert!(
        !drawn(&b, synapse::PASSWORD),
        "[{}] the Matrix password reached the terminal",
        i.user
    );
    assert!(
        !drawn(&b, user_profile::PROFILE_PASS),
        "[{}] the user profile's passphrase reached the terminal",
        i.user
    );
    assert_eq!(foreign_sequences(&b), Vec::<String>::new(), "[{}]", i.user);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast, smartcontracts/evm/lib and Docker (gate tui-group)"]
async fn two_ptys() {
    let w = World::start(2).await;
    let mut a = w.instance(0).await;
    let mut b = w.instance(1).await;
    for i in [&mut a, &mut b] {
        i.unlock();
        i.chat();
        i.login(&w.synapse().base, synapse::PASSWORD);
        println!("[{}] signed in on its own PTY", i.user);
    }
    for i in [&a, &b] {
        // the login's device by the name the TUI gives it (the server also keeps the registration's and hidden ones)
        let devices = w.synapse().sql(
            "select count(*) from devices where user_id=? and display_name=? and not hidden",
            &[
                &format!("@{}:localhost", i.user),
                scaas_tui::vm::chat::DEVICE,
            ],
        );
        assert_eq!(devices, 1, "[{}] the TUI's device on the server", i.user);
    }
    for i in [&mut a, &mut b] {
        assert!(i.quit().success(), "[{}] exit", i.user);
        scanned(i);
    }
    println!("two_ptys: both signed in, both quit, both streams scanned");
}

/// A chain store a later epoch lists: no contract is there, and nothing may ask it.
const ADDED_STORE: &str = "0x00000000000000000000000000000000000ab1e5";

/// Another port to the node at `rpc`, for as long as the test runs.
fn port_to(rpc: &str) -> String {
    let to = rpc.trim_start_matches("http://").to_string();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let l = tokio::net::TcpListener::from_std(l).unwrap();
    tokio::spawn(async move {
        while let Ok((mut from, _)) = l.accept().await {
            let to = to.clone();
            tokio::spawn(async move {
                let mut node = tokio::net::TcpStream::connect(to).await?;
                tokio::io::copy_bidirectional(&mut from, &mut node).await
            });
        }
    });
    url
}

/// The call a confirm or a change leaves to send (its own review is the App's; here sent as reviewed).
fn call_of(n: Next) -> scaas_sdk::app_core::AppCall {
    match n {
        Next::Send(c) | Next::Second(c, _) => *c,
        Next::Relayed(_) => panic!("relayed: no payer's call"),
        Next::NotSent(code) => panic!("not sent: {code}"),
    }
}

/// Every transaction of the commit kept for `s`, each landed before the next is asked (C37), the first from its confirm.
async fn land_commit(
    l: &chain::Local,
    t: &Topics,
    s: &pqchat_core::reads::SessionRef,
    me: &pqchat_core::session::Me,
    first: Next,
) -> usize {
    chain::land(l, call_of(first)).await;
    let mut n = 1;
    loop {
        match t.exit(s, me, &Exit::Next, l.payer.clone(), true).await {
            Ok(Change::Call(c)) => {
                chain::land(l, *c).await;
                n += 1;
                assert!(n < 64, "a commit that never completes");
            }
            Err("CommitComplete") => return n,
            Err(code) => panic!("the next transaction: {code}"),
            Ok(_) => panic!("not a call"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate tui-tree-chain)"]
async fn tree_session() {
    // three named endpoints: a changed info is built only where a strict majority of three serves the head (R13). One node
    // behind three ports here: the precondition met, no disagreement tried
    let three = |rpc: &str, uid: &str, registry: &str, factory: &str| {
        let (a, b) = (port_to(rpc), port_to(rpc));
        let named = [rpc, &a, &b].map(|u| (u, scaas_rpc::Class::Named));
        let last = scaas_sdk::Finality::Depth(0);
        vec![chain::profile_of(
            chain::CHAIN,
            &named,
            uid,
            registry,
            factory,
            last,
        )]
    };
    let accounts = [0, 1, 2].map(|n| (n, true, chain::KIND));
    let (l, m, _) = chain::local_with_extra(&accounts, 0, &three).await;
    let (alice, bob, carol) = (m[0].clone(), m[1].clone(), m[2].clone());
    // one live PqChat scope: three devices over it, each its own store
    let app = pqchat_core::scope(&l.sdk).unwrap();
    let device = || {
        Topics::with(PqChat::with_net(
            app.clone(),
            Arc::new(pqchat_core::net::SdkNet {
                sdk: l.sdk.clone(),
                app: app.clone(),
            }),
            Arc::new(MemoryStore::new()),
            l.conf(),
        ))
    };
    let (ta, tb, tc) = (device(), device(), device());
    // created small: alice and bob in one transaction
    let (w, _) = ta
        .create(
            chain::CHAIN,
            (31337, l.uid.clone()),
            &alice,
            vec![bob.ua.clone()],
            ("tree".into(), "B2c".into()),
            l.payer.clone(),
            true,
            true,
        )
        .await
        .unwrap();
    assert!(matches!(w, Write::Tree(..)), "a tree creation");
    chain::land(&l, call_of(ta.confirm(w).await.unwrap())).await;
    // bob finds it from state, previews it: its head followed, no warning
    let s = tb
        .pq
        .sessions(&bob)
        .await
        .unwrap()
        .into_iter()
        .find(|x| x.tree)
        .expect("the tree session listed")
        .s;
    let p = tb.preview(&s, &bob, true).await.unwrap();
    let t = p.tree.clone().expect("a tree state");
    assert!(
        t.followed && t.head == 0 && t.warnings.is_empty() && t.suspects.is_empty(),
        "{t:?}"
    );
    assert_eq!((p.name.as_str(), p.topic.as_str()), ("tree", "B2c"));
    assert_eq!(p.members.len(), 2);
    tb.consent(&s, true, true).await.unwrap();
    println!("[tree] created and previewed: {}", s.session_id);
    // alice adds carol: a commit with its path
    let Change::Commit(w, sr, payer) = ta
        .exit(
            &s,
            &alice,
            &Exit::Add(vec![carol.ua.clone()], false),
            l.payer.clone(),
            true,
        )
        .await
        .unwrap()
    else {
        panic!("not a commit")
    };
    assert!(commit_rows(&w).iter().any(|r| r.name == "transactions"));
    let first = ta.confirm(Write::Commit(w, sr, payer)).await.unwrap();
    let record = ta.commits.lock().unwrap()[&s.session_id]
        .1
        .signed
        .record
        .clone();
    assert_eq!(
        record["pathless"],
        json!(false),
        "groupMode 1: the commit carries its path"
    );
    let n = land_commit(&l, &ta, &s, &alice, first).await;
    println!("[tree] carol added by a path commit in {n} transaction(s)");
    // carol opens it at the head; alice writes; carol reads it
    tc.consent(&s, true, true).await.unwrap();
    assert!(
        tc.preview(&s, &carol, true)
            .await
            .unwrap()
            .tree
            .unwrap()
            .followed
    );
    ta.open(&s, &alice, true).await.unwrap();
    let sent = ta
        .send(&s, &alice, "under the tree".into(), l.payer.clone())
        .await
        .unwrap();
    assert_eq!((sent.sent, sent.failed), (1, None));
    let mut read = false;
    for _ in 0..120 {
        let said = tc.open(&s, &carol, true).await.unwrap().said;
        if said
            .iter()
            .any(|x| x.text.as_deref() == Some("under the tree"))
        {
            read = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(read, "carol never read alice's message");
    // alice removes bob by a commit; bob keeps what he was in, and writes nothing after it
    let Change::Commit(w, sr, payer) = ta
        .exit(
            &s,
            &alice,
            &Exit::Evict(vec![bob.ua.clone()], false),
            l.payer.clone(),
            true,
        )
        .await
        .unwrap()
    else {
        panic!("not a commit")
    };
    let first = ta.confirm(Write::Commit(w, sr, payer)).await.unwrap();
    land_commit(&l, &ta, &s, &alice, first).await;
    let gone = tb.preview(&s, &bob, true).await.unwrap().tree.unwrap();
    assert_eq!(
        (gone.head, gone.followed, gone.ended),
        (2, false, Some(1)),
        "ended for bob at the epoch before his removal"
    );
    let kept = tb.open(&s, &bob, true).await.unwrap().said;
    assert!(
        kept.iter()
            .any(|x| x.text.as_deref() == Some("under the tree")),
        "bob lost the messages of an epoch he was in"
    );
    let sent = tb
        .send(&s, &bob, "after".into(), l.payer.clone())
        .await
        .err();
    assert_eq!(sent, Some("SessionEnded"), "a write");
    for x in [Exit::Leave, Exit::Refresh(true)] {
        let r = tb.exit(&s, &bob, &x, l.payer.clone(), true).await.err();
        assert_eq!(r, Some("SessionEnded"), "{x:?}");
    }
    // carol's second device previews and accepts the session before the next epoch, and opens it only after
    let late = device();
    late.preview(&s, &carol, true).await.unwrap();
    late.consent(&s, true, true).await.unwrap();
    // alice's next epoch lists a second chain store: carol's open neither confirms nor reads it, the first is still read
    let st = ta.pq.tree_state(&s, &alice, 0, None).await.unwrap();
    let mut info: serde_json::Value =
        serde_json::from_str(st.replay.info_to_seal.as_ref().expect("the info in force")).unwrap();
    let mut added = info["stores"][0].clone();
    added["contract"] = json!(ADDED_STORE);
    info["stores"].as_array_mut().unwrap().push(added.clone());
    let leaf = st.replay.rosters[&st.head]
        .iter()
        .position(|x| matches!(x, Some((u, _)) if u.eq_ignore_ascii_case(&alice.ua)))
        .unwrap();
    let commit = TreeCommit {
        me: alice.clone(),
        key_id: ta.pq.kem_version(&s.chain, &alice.ua).await.unwrap().0,
        removes: vec![],
        adds: vec![],
        admins: st.replay.head_admins.clone(),
        info: Some(info.to_string()),
        info_reviewed: false,
        payer: l.payer.clone(),
        refresh: true,
        review_acknowledged: false,
    };
    let w = ta
        .pq
        .tree_commit(&s, &st, commit, leaf as u32)
        .await
        .unwrap();
    let w = Write::Commit(Box::new(w), Box::new(s.clone()), l.payer.clone());
    let first = ta.confirm(w).await.unwrap();
    land_commit(&l, &ta, &s, &alice, first).await;
    ta.open(&s, &alice, true).await.unwrap();
    let sent = ta
        .send(&s, &alice, "two stores".into(), l.payer.clone())
        .await
        .unwrap();
    assert_eq!(sent.sent, 1, "alice too wrote to the confirmed one only");
    let added = serde_json::from_value(added).unwrap();
    for t in [&tc, &late] {
        let said = t.open(&s, &carol, true).await.unwrap().said;
        assert!(
            said.iter().any(|x| x.text.as_deref() == Some("two stores")),
            "the confirmed store is read"
        );
        let st = t.pq.tree_state(&s, &carol, 0, None).await.unwrap();
        let head = st.replay.epochs.last().unwrap().epoch_id.clone();
        let ep = t.pq.tree_open(&s, &st, &head).unwrap();
        let r = t.pq.read_chain_store(&ep, &added).await;
        assert_eq!(r.err().map(|e| e.code()), Some("StoreUnconfirmed"));
    }
    // it waits, named with alice's epoch; confirmed as that read drew it, it is asked (no contract is there: said so)
    let t = late.open(&s, &carol, true).await.unwrap();
    let waits = t.waits;
    assert!(t.unread.is_empty() && waits.list.len() == 1);
    let by = pqchat_core::stores::StoreAdded::By {
        epoch: st.head + 1,
        author: alice.ua.to_ascii_lowercase(),
        by_admin: true,
    };
    assert_eq!(waits.list[0].added, by);
    let old = late.confirm_stores(&s.session_id, waits.read + 1).await;
    assert_eq!(old, Err("StoreListChanged"), "another list");
    assert_eq!(
        late.confirm_stores(&s.session_id, waits.read).await,
        Ok(true)
    );
    let t = late.open(&s, &carol, true).await.unwrap();
    assert!(
        t.waits.list.is_empty() && t.asks_spend && t.unread.len() == 1,
        "{:?}",
        t.unread
    );
    println!("[tree] a second store listed, not confirmed by an open, then by the user");
    // carol leaves: her `treeLeave` naming the head
    let Change::Record(w) = tc
        .exit(&s, &carol, &Exit::Leave, l.payer.clone(), true)
        .await
        .unwrap()
    else {
        panic!("not a record")
    };
    let in_it = tc.preview(&s, &carol, true).await.unwrap().tree.unwrap();
    assert_eq!(in_it.ended, None, "the control: signed, not landed");
    chain::land(&l, call_of(tc.confirm(Write::Exit(w)).await.unwrap())).await;
    // no commit follows her leave: the head still holds her leaf, and the session has ended for her there
    let out = tc.preview(&s, &carol, true).await.unwrap().tree.unwrap();
    assert_eq!(out.ended, Some(out.head), "ended under the head");
    tc.open(&s, &carol, true).await.unwrap();
    let sent = tc.send(&s, &carol, "after".into(), l.payer.clone()).await;
    assert_eq!(sent.err(), Some("SessionEnded"), "a write after her leave");
    println!("[tree] bob removed, carol left");
}

/// The seed's native EVM key 0 (the funded payer of every instance): its address.
fn payer_address() -> String {
    native_address(0)
}

/// The seed's native EVM key `index`: its address.
fn native_address(index: u32) -> String {
    scaas_ua::wallet::Wallet::from_mnemonic(chain::REPO, "")
        .unwrap()
        .native_key(scaas_ua::wallet::Network::Evm, index, None)
        .unwrap()
        .address()
        .unwrap()
}

/// An EVM address's native id: the address in the low 20 bytes of a word.
fn native_id(address: &str) -> String {
    let a = address.trim_start_matches("0x").to_ascii_lowercase();
    format!("0x{a:0>64}")
}

fn balance_at(rpc: &str, who: &str) -> String {
    chain::cast(&["balance", "--rpc-url", rpc, who])
}

/// Plan B3 (owner 2026-11-28, 4 and 8): the node list and a chain-profile switch on the real binary. Chain profile `anvil`
/// lists a dead endpoint first, then the world's node (failover, the default): the payer's native balance is read and
/// equals the node's. Then `c` while the balances view is open switches to `anvil-majority`, two nodes of another chain whose
/// answers differ (one funded the payer), under `strict_majority`: the two disagree, so the read is refused
/// by name (`EndpointNoMajority`'s line), never a balance. `c` again: back on `anvil`, read again. The stream scanned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate tui-b3-chain)"]
async fn b3_node_list() {
    let w = World::chain(1).await;
    // another chain of two nodes that disagree: one funded the payer (one word names one chain, NET-ALL-0022: a second
    // chain profile cannot name the world's)
    let ((_one, one), (_two, two)) = (group::other_chain().await, group::other_chain().await);
    let uid = chain::chain_uid_at(&one);
    assert_eq!(uid, chain::chain_uid_at(&two), "one chain");
    assert_ne!(uid, w.chain.uid, "not the world's");
    // a port nothing listens on: the dead endpoint (its control: a connect refused)
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        format!("http://127.0.0.1:{port}")
    };
    assert!(
        std::net::TcpStream::connect(dead.trim_start_matches("http://")).is_err(),
        "the dead endpoint answers"
    );
    let payer = payer_address();
    chain::cast(&["rpc", "--rpc-url", &one, "anvil_setBalance", &payer, "0x7"]);
    let live = balance_at(&w.chain.rpc, &payer);
    let (a, b) = (balance_at(&one, &payer), balance_at(&two, &payer));
    assert!(
        live != "0" && a == "7" && b == "0",
        "the control: the nodes disagree ({live}; {a} / {b})"
    );
    let mut majority = w.chain_profile("anvil-majority", &[&one, &two], "strict_majority");
    majority["chain_uid"] = json!(uid);
    let chain_profiles = json!({"chain_profiles": [
        w.chain_profile(chain::CHAIN, &[&dead, &w.chain.rpc], "failover"),
        majority,
    ]})
    .to_string();
    let mut a = w.instance_with(0, &chain_profiles).await;
    a.unlock();
    assert_eq!(
        a.balances("payer"),
        live,
        "failover: the live node's balance"
    );
    a.wait("chain: anvil");
    a.p.write(b"c");
    a.wait("chain: anvil-majority");
    a.wait("could not be read: EndpointNoMajority");
    assert!(
        !a.text().contains("native, smallest units"),
        "a balance drawn without a majority\n{}",
        a.text()
    );
    a.p.write(b"c");
    a.wait("at block");
    assert!(!a.text().contains("anvil-majority"), "{}", a.text());
    assert_eq!(a.native(), live, "read again after the switch back");
    assert!(a.quit().success());
    scanned(&a);
    println!("b3_node_list: failover read, majority refused, switched both ways");
}

/// Plan B3 (owner 2026-11-28, 2 and 3): a UA of a PQ kind (FN-DSA-512, `0x0132`, with its KEM key; no PQZ key) registered
/// through the TUI on the world's chain: the whole registration reviewed and signed, then each write the SDK gives quoted
/// and confirmed on its own once the one before it landed (the payer the picker's default, the quote from the SDK's
/// reference gas rows), the activity shows each landed. Asked again, the registration is
/// refused by name: the registry holds it. The stream scanned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate tui-b3-chain)"]
async fn b3_register() {
    let w = World::chain(1).await;
    let mut a = w
        .instance_extra(0, &w.chain_profiles, &[(7, chain::FNDSA512, "fresh")])
        .await;
    a.unlock();
    let register = |a: &mut Instance| {
        a.row("fresh");
        a.op("Register the UA key (its payer sends it)");
        a.wait("pqz key");
        a.p.write(b"no\tyes\t");
        a.wait(&format!("* {}", payer_address()));
        a.p.write(b"\r");
    };
    register(&mut a);
    a.wait_long(
        std::time::Duration::from_secs(120),
        "Every line below is what you sign",
    );
    let steps = a
        .text()
        .split("Write 1 of ")
        .nth(1)
        .and_then(|t| t.split(':').next()?.trim().parse::<usize>().ok())
        .expect("the first write's place on the review");
    a.confirm_at("Ctrl-Y: sign this registration", &["signatures"]);
    println!("[register] signed, {steps} write(s)");
    for k in 1..=steps {
        a.wait_long(
            std::time::Duration::from_secs(180),
            &format!("Write {k} of {steps}: "),
        );
        a.confirm_at("Ctrl-Y: send this write", &["max cost"]);
        println!("[register] write {k} of {steps} confirmed");
    }
    // the activity (the confirm opens it): every step landed
    a.wait("[Activity]");
    let landed = |b: &[u8]| {
        let t = pty::screen(b).contents();
        t.lines()
            .filter(|l| l.contains("landed  ") && l.contains("  anvil"))
            .count()
            >= steps
    };
    assert!(
        a.p.wait_until(std::time::Duration::from_secs(180), landed),
        "not every write landed\n{}",
        a.text()
    );
    println!("{}", a.text());
    // asked again: refused by name, nothing to review
    register(&mut a);
    a.wait("the registry holds this key's registration already");
    assert!(a.quit().success());
    scanned(&a);
    println!("b3_register: {steps} write(s) landed, the second ask refused");
}

/// A Normal token ([`create_token`], kind 0) without a confidential part. The router's `UACreateToken` through the TUI waits for
/// the gas rows (decisions CLI-TUI-0032, the controller's Change (j)).
fn create_normal(
    w: &World,
    name: &str,
    features: u64,
    admin: &str,
    supply: (&str, &str),
) -> String {
    let conf = ["0x,0,0,0,0,0,0,0", "0"];
    create_token(w, "0", name, features, admin, supply, conf)
}

/// A token of `kind` created by the deployer through the factory's `createToken` (release 1; `cast`), its config `name`,
/// `features`, `admin` the UA id and its minter, its supply `supply` (the amount, its holder), `conf` its confidential part's
/// first eight fields and its pool's mode, every other field zero: its address.
fn create_token(
    w: &World,
    kind: &str,
    name: &str,
    features: u64,
    admin: &str,
    supply: (&str, &str),
    conf: [&str; 2],
) -> String {
    let (amount, holder) = supply;
    let [conf, pool] = conf;
    let z32 = format!("0x{}", "0".repeat(64));
    let z20 = format!("0x{}", "0".repeat(40));
    let ty = "f((string,string,uint8,uint256,uint256,bytes32,(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32),uint256,\
              address,(address,uint256,uint256)[],(uint32,uint16),(bytes,uint256,uint256,uint256,uint8,uint8,uint256,uint8,\
              bytes32,bool,uint8,uint64,uint64,bool,bool,uint8,(uint8,uint8,uint8,uint8,uint8,bytes32,bool,uint64[],uint64),\
              (uint8,uint64[],uint8,bool,uint8,bytes32,uint8)),uint64,address,uint256,uint256,(address,uint64,uint64,bytes32,\
              bytes32)))";
    let v = format!(
        "({name},{name},6,{features},0,{admin},({admin},{z32},{z32},{z32},{z32},{z32}),{amount},{holder},[],(0,0),\
         ({conf},{z32},false,0,0,0,false,false,0,(0,0,0,0,0,{z32},false,[],0),({pool},[],0,false,0,{z32},0)),0,{z20},0,0,({z20},0,0,{z32},{z32}))"
    );
    let init = chain::cast(&["abi-encode", ty, &v]);
    // one salt a name: a test's second token is another contract
    let salt = format!(
        "0x{:0>64}",
        chain::cast(&["from-utf8", name]).trim_start_matches("0x")
    );
    let sig = "createToken(uint8,uint64,bytes,bytes32)";
    let f = w.chain.factory.as_str();
    let rpc = w.chain.rpc.as_str();
    let token = chain::cast(&[
        "call",
        "--rpc-url",
        rpc,
        "--from",
        chain::DEPLOYER_ADDRESS,
        f,
        &format!("{sig}(address)"),
        kind,
        "1",
        &init,
        &salt,
    ]);
    chain::cast(&[
        "send",
        "--rpc-url",
        rpc,
        "--private-key",
        chain::DEPLOYER,
        f,
        sig,
        kind,
        "1",
        &init,
        &salt,
    ]);
    assert_ne!(
        chain::cast(&["code", "--rpc-url", rpc, &token]),
        "0x",
        "no token at {token}"
    );
    token
}

/// The chain's last block.
fn head(w: &World) -> u64 {
    chain::cast(&["block-number", "--rpc-url", &w.chain.rpc])
        .parse()
        .unwrap()
}

/// The senders of the transactions to `to` after the block `from`.
fn senders(w: &World, to: &str, from: u64) -> Vec<String> {
    let mut v = vec![];
    for b in from + 1..=head(w) {
        let b = format!("{b:#x}");
        let get = "eth_getBlockByNumber";
        let b = chain::cast(&["rpc", "--rpc-url", &w.chain.rpc, get, &b, "true"]);
        let b: serde_json::Value = serde_json::from_str(&b).unwrap();
        let all = b["transactions"].as_array().unwrap();
        let ours = all
            .iter()
            .filter(|t| t["to"].as_str().is_some_and(|x| x.eq_ignore_ascii_case(to)));
        v.extend(ours.map(|t| t["from"].as_str().unwrap().to_ascii_lowercase()));
    }
    v
}

/// Half an hour after the chain's last block.
fn deadline(w: &World) -> u64 {
    let at = [
        "block",
        "latest",
        "--field",
        "timestamp",
        "--rpc-url",
        &w.chain.rpc,
    ];
    chain::cast(&at).parse::<u64>().unwrap() + 1800
}

/// `of` once it is not empty, within a minute (a relayed write lands by the node, after the view said it is queued).
fn landed<T>(what: &str, of: impl Fn() -> Vec<T>) -> Vec<T> {
    for _ in 0..120 {
        let v = of();
        if !v.is_empty() {
            return v;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    panic!("{what}: never landed");
}

/// An app call's review and confirm (a second one when its fresh quote is above the reviewed), then landed.
fn called(i: &mut Instance, entry: &str) {
    let long = std::time::Duration::from_secs(180);
    i.confirm_at(
        "Ctrl-Y: sign, then send or review again",
        &["max cost", "unquoted: no gas row"],
    );
    let next = i.p.wait_until(long, |b| {
        let s = pty::screen(b).contents();
        s.contains("second review") || s.contains("[Activity]")
    });
    assert!(next, "[{}] {entry} was not sent\n{}", i.user, i.text());
    if i.text().contains("second review") {
        i.confirm();
    }
    i.wait("[Activity]");
    i.key(b"\x1b[F");
    // the activity names it by the call's signature, or `transfer` after a second review
    let landed = |b: &[u8]| pty::screen(b).contents().contains("> landed  ");
    assert!(
        i.p.wait_until(long, landed),
        "[{}] {entry} never landed\n{}",
        i.user,
        i.text()
    );
    println!("[{}] {entry}: landed", i.user);
}

/// The open review paged on until it shows `what` (a refusal stands at its end).
fn read_to(a: &mut Instance, what: &str) {
    for _ in 0..120 {
        if a.text().contains(what) {
            return;
        }
        a.key(b"\x1b[6~");
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    panic!("never {what:?}\n{}", a.text());
}

/// The line of the screen that holds `what`.
fn said(a: &Instance, what: &str) -> String {
    let t = a.text();
    t.lines()
        .find(|l| l.contains(what))
        .unwrap()
        .trim_matches(['|', ' '])
        .to_owned()
}

/// A pay of the row `holder` filled in, its review open: `what` the token, the receiver, the amount and the payment number,
/// until `until`, by `path`; `payer` picked.
fn pay(a: &mut Instance, payer: &str, what: [&str; 4], until: u64, path: &str) {
    a.row("holder");
    a.p.write(b"p");
    a.wait("Pay (with its PayMeta)");
    let until = until.to_string();
    let rest = ["no", "b3", &until, "0", "0", "", "", path];
    a.fill(&[&what[..], &rest].concat(), payer);
}

/// Plan S9's `b3_activity` (owner 2026-11-28, 3): the ends of an operation on the activity list, on the real binary; three pays of
/// one Normal token by the seed's native key 1, its gas paid by key 0, each reviewed and confirmed. The first lands (the
/// control). The second is held in the pool (automine off) while a plain transfer of the holder's own moves most of its
/// tokens away in the same block ahead of it: it reverts, and is drawn as reverted and still able to land, never as an end.
/// The third is dropped from the pool: a block before its deadline leaves it in flight (the control), one past it makes it
/// `expired`, and the second with it. The contract's error name is not on the operation (CLI-TUI-0032 Change (i)). The
/// stream scanned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate tui-b3-activity)"]
async fn b3_activity() {
    let w = World::chain(1).await;
    group::clock_to_now(&w);
    let rpc = w.chain.rpc.clone();
    let node = |m: &[&str]| chain::cast(&[&["rpc", "--rpc-url", &rpc][..], m].concat());
    let payer = payer_address();
    let holder = native_address(1);
    let n = native_id(&holder);
    let to = w.mes[0].ua.clone();
    let token = create_normal(&w, "TUIA", 7, &n, ("1000", &holder));
    let bal = |who: &str| group::view(&w.chain, &token, "balanceOfUA(bytes32)(uint256)", &[who]);
    let mut a = w
        .instance_extra(0, &w.chain_profiles, &[(1, 0, "holder")])
        .await;
    a.unlock();
    let deadline = || -> u64 {
        let at = ["block", "latest", "--field", "timestamp", "--rpc-url", &rpc];
        chain::cast(&at).parse::<u64>().unwrap() + 1800
    };
    let pay = |a: &mut Instance, value: &str, no: &str, until: u64| {
        pay(a, &payer, [&token, &to, value, no], until, "self-relay")
    };
    let no = |i: u8| format!("01890a5d-ac96-774b-bcce-b302099a805{i}");
    // the control: it lands
    pay(&mut a, "100", &no(1), deadline());
    a.sent("mtxPay", "landed");
    assert_eq!((bal(&n), bal(&to)), ("900".into(), "100".into()));
    println!("[activity] landed");
    // its balance taken in its own block, ahead of it
    node(&["evm_setAutomine", "false"]);
    pay(&mut a, "500", &no(2), deadline());
    a.sent("mtxPay", "in flight: sent");
    node(&["anvil_setBalance", &holder, "0x8ac7230489e80000"]);
    node(&["anvil_impersonateAccount", &holder]);
    // its gas limit given: an estimate runs on the pending block, where the pay took its 500 already
    let first = [
        "--gas-limit",
        "500000",
        "--gas-price",
        "300gwei",
        "--priority-gas-price",
        "200gwei",
    ];
    let by = [
        "send",
        "--async",
        "--rpc-url",
        &rpc,
        "--unlocked",
        "--from",
        &holder,
    ];
    let to_other = "transfer(address,uint256)";
    let what = [token.as_str(), to_other, chain::DEPLOYER_ADDRESS, "800"];
    chain::cast(&[&by[..], &first, &what].concat());
    node(&["evm_mine"]);
    assert_eq!(
        (bal(&n), bal(&to)),
        ("100".into(), "100".into()),
        "taken ahead of the pay"
    );
    a.newest(
        "mtxPay",
        "in flight: its transaction reverted, it may still land",
    );
    println!("[activity] reverted, still in flight");
    // the holder's gas taken back: the picker's default payer is the first one with a balance, read one block below the head
    node(&["anvil_setBalance", &holder, "0x0"]);
    node(&["evm_mine"]);
    node(&["evm_mine"]);
    // dropped from the pool: in flight until the chain's time is past its deadline
    let until = deadline();
    pay(&mut a, "10", &no(3), until);
    a.sent("mtxPay", "in flight: sent");
    node(&["anvil_dropAllTransactions"]);
    node(&["evm_mine"]);
    // longer than the follow's interval: it was read again since that block
    std::thread::sleep(scaas_tui::app::FOLLOW + std::time::Duration::from_secs(10));
    let t = a.text();
    assert!(t.contains("> in flight: ") && !t.contains("expired"), "{t}");
    node(&["evm_setNextBlockTimestamp", &(until + 1).to_string()]);
    node(&["evm_mine"]);
    a.newest("mtxPay", "expired");
    let ends = |b: &[u8]| {
        let t = pty::screen(b).contents();
        (
            t.matches("expired  mtxPay").count(),
            t.matches("landed  mtxPay").count(),
        ) == (2, 1)
    };
    assert!(
        a.p.wait_until(std::time::Duration::from_secs(60), ends),
        "two expired, one landed\n{}",
        a.text()
    );
    assert_eq!(
        (bal(&n), bal(&to)),
        ("100".into(), "100".into()),
        "neither moved a token"
    );
    println!("{}", a.text());
    assert!(a.quit().success());
    scanned(&a);
    println!("b3_activity: landed, reverted in flight, expired");
}

/// A hidden user profile's name: a canary, in no stream.
const HIDDEN_NAME: &str = "Uv8Umbra73Violet2Canary";
/// Plan S9a: the name of the hidden one the TUI makes, the export file's passphrase.
const SECOND_HIDDEN: &str = "Dw6Dusk41Walnut9Canary";
const FILE_PASS: &str = "Gt3Glacier58Tundra7Canary";

/// The connections established from this machine to `base` (`http://127.0.0.1:<port>`): the TUI's sync holds one. Read from the
/// kernel's table: the TUI is not dumpable, so its own open files cannot be read.
fn connections_to(base: &str) -> usize {
    let port: u16 = base.rsplit(':').next().unwrap().parse().unwrap();
    let to = format!("0100007F:{port:04X}");
    let t = std::fs::read_to_string("/proc/net/tcp").unwrap();
    let rows = t.lines().map(|l| l.split_whitespace().collect::<Vec<_>>());
    rows.filter(|c| c.get(2) == Some(&to.as_str()) && c.get(3) == Some(&"01"))
        .count()
}

/// Plan S9's `b3_profiles` (owner 2026-11-28, 7): two visible user profiles and a hidden one of one data directory, made by the
/// fixture through the SDK, opened in turn by a switch, each with its own UA. After each switch the bytes written since hold
/// no row of the ones before (the control: each one's rows are in its own part of the stream). The first signs in to Matrix and
/// accepts a PqChat session another UA made; its Matrix client is connected until the switch (the control) and not after; in
/// a new process over the same directory the session is still accepted. There the TUI itself makes a visible and a hidden
/// user profile and exports the first one; an instance over another data directory imports the file and has its UA (S9a). No
/// hidden name and no file passphrase is in a stream. Each stream scanned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast, smartcontracts/evm/lib and Docker (gate tui-b3-user-profiles)"]
async fn b3_profiles() {
    let w = World::start(4).await;
    // a session of account 3's with account 0, pending there
    let t = Topics::with(w.chain.pq());
    let (made, _) = t
        .create(
            chain::CHAIN,
            (31337, w.chain.uid.clone()),
            &w.mes[3],
            vec![w.mes[0].ua.clone()],
            ("kept".into(), "S9".into()),
            w.chain.payer.clone(),
            false,
            true,
        )
        .await
        .unwrap();
    chain::land(&w.chain, call_of(t.confirm(made).await.unwrap())).await;
    let chains = || {
        scaas_tui::chain_profiles::parse(&w.chain_profiles)
            .map_err(|r| r.code)
            .unwrap()
    };
    let d = pty::dirs();
    let file = d.path().join("chain profiles.json");
    std::fs::write(&file, &w.chain_profiles).unwrap();
    let args = ["--chain-profiles", file.to_str().unwrap()];
    let pass = group::canary();
    let (up, sdk) = user_profile::default_open(d.path(), chains()).await;
    w.seed_into(&sdk, 0, &pass, &[]).await;
    drop(sdk);
    up.lock().await;
    let all = user_profile::root(d.path()).await;
    let word = || user_profile::sec(user_profile::PROFILE_PASS);
    let id = all.create("Second".into()).await.unwrap().id;
    let second = all.open(id, None).await.unwrap();
    let kdf = user_profile::kdf();
    second
        .set_passphrase(word(), kdf, None, None)
        .await
        .unwrap();
    let hidden = all
        .create_hidden(user_profile::sec(HIDDEN_NAME), word(), user_profile::kdf())
        .await
        .unwrap();
    for (i, up) in [(1, second), (2, hidden)] {
        let sdk = up.sdk(user_profile::sdk_config(chains())).await.unwrap();
        w.seed_into(&sdk, i, &pass, &[]).await;
        drop(sdk);
        up.lock().await;
    }
    drop(all);
    let mut a = Instance {
        p: pty::Pty::spawn(&args, &[], d),
        pass,
        ua: w.mes[0].ua.clone(),
        user: group::user(0),
    };
    // the picker's row `name` opened; what is drawn of an open one waited for
    let open = |a: &mut Instance, name: &str| {
        a.wait("The user profile to open:");
        // its rows come after its title: a Down before them would step past the row once they are in
        a.wait(name);
        a.select(name, b"\x1b[B", 3);
        a.p.write(b"\r");
        a.p.open_with(user_profile::PROFILE_PASS);
    };
    // the accounts screen of the one open, its UA (account `i`) on it
    let accounts = |a: &mut Instance, i: usize| {
        a.ua = w.mes[i].ua.clone();
        a.row(&format!("ua{i}"));
    };
    // switched: the first byte of the next one's part
    let switch = |a: &mut Instance| {
        let at = a.p.bytes().len();
        a.p.write(b"U");
        let picker = |b: &[u8]| {
            pty::screen(&b[at..])
                .contents()
                .contains("The user profile to open:")
        };
        assert!(
            a.p.wait_until(pty::DEADLINE, picker),
            "no picker\n{}",
            a.text()
        );
        // the locked one's last frames end where the terminal is cleared for the picker
        let b = a.p.bytes();
        let clear = scaas_tui::term::clear_bytes(80, 24);
        let from = b[at..].windows(clear.len()).position(|w| w == clear);
        at + from.expect("the terminal cleared at a switch")
    };
    let mut starts = vec![0];
    open(&mut a, "default");
    a.unlock();
    a.chat();
    a.login(&w.synapse().base, synapse::PASSWORD);
    a.wait_long(
        std::time::Duration::from_secs(60),
        "PqChat sessions pending",
    );
    a.select("session 0x", b"\x1b[A", 8);
    a.op("PqChat: preview this pending session");
    a.wait_long(std::time::Duration::from_secs(60), "  name kept");
    a.op("PqChat: accept this session");
    a.wait(scaas_tui::vm::chat::CHAIN_SPEND);
    a.submit(&["no"]);
    a.wait("accepted: Enter opens it");
    let base = w.synapse().base.clone();
    assert!(connections_to(&base) > 0, "the control: the client's sync");
    println!("[user profiles] the first: signed in, a session accepted");
    a.p.write(b"\x1b");
    a.p.write(b"\x1b");
    starts.push(switch(&mut a));
    let left = connections_to(&base);
    assert_eq!(left, 0, "the switch closed the Matrix client");
    open(&mut a, "Second");
    accounts(&mut a, 1);
    starts.push(switch(&mut a));
    a.p.write(b"a");
    a.wait("profile name");
    a.submit(&[HIDDEN_NAME, user_profile::PROFILE_PASS]);
    a.wait(scaas_tui::vm::user_profile::HIDDEN);
    accounts(&mut a, 2);
    starts.push(switch(&mut a));
    open(&mut a, "default");
    accounts(&mut a, 0);
    println!("[user profiles] opened in turn: default, Second, the hidden one, default");
    assert!(a.quit().success());
    scanned(&a);
    let b = a.p.bytes();
    starts.push(b.len());
    let parts: Vec<&[u8]> = starts.windows(2).map(|x| &b[x[0]..x[1]]).collect();
    for (at, part) in parts.iter().enumerate() {
        let own = at % 3;
        for (i, me) in w.mes.iter().enumerate().take(3) {
            for row in [format!("seed{i}"), format!("ua{i}"), me.ua[..18].to_owned()] {
                assert_eq!(contains(part, row.as_bytes()), i == own, "part {at}: {row}");
            }
        }
    }
    assert!(!drawn(&b, HIDDEN_NAME), "the hidden name drawn");
    // a new process over the same directory
    let d = std::mem::replace(&mut a.p.dirs, pty::dirs());
    a.p = pty::Pty::spawn(&args, &[], d);
    // a form of plan S9a: its fields, then its review's confirm
    let asked = |a: &mut Instance, key: &[u8], title: &str, values: &[&str]| {
        a.p.write(key);
        a.wait(title);
        a.submit(values);
        a.wait(scaas_tui::ui::review::LOCAL_PROMPT);
        std::thread::sleep(std::time::Duration::from_millis(800));
        a.p.write(b"\x19");
    };
    a.wait("The user profile to open:");
    a.wait("Second");
    asked(&mut a, b"N", "A new user profile", &["Third"]);
    a.wait("no passphrase  Third");
    let word = user_profile::PROFILE_PASS;
    let twice = [SECOND_HIDDEN, SECOND_HIDDEN, word, word];
    asked(&mut a, b"A", "A new hidden user profile", &twice);
    a.p.wait_for(scaas_tui::vm::user_profile::HIDDEN);
    a.wait("n new seed");
    switch(&mut a);
    open(&mut a, "default");
    a.unlock();
    a.chat();
    a.wait_long(
        std::time::Duration::from_secs(90),
        "accepted: Enter opens it",
    );
    assert!(
        !a.text().contains("PqChat sessions pending"),
        "{}",
        a.text()
    );
    for _ in 0..2 {
        a.key(b"\x1b");
    }
    a.screen("Seeds");
    let out = a.p.dirs.path().join("exported.scaas");
    let out = out.to_str().unwrap().to_owned();
    let values = ["default", word, FILE_PASS, FILE_PASS, &out];
    asked(&mut a, b"E", "Export the user profile", &values);
    a.wait("is exported to the new file");
    assert!(a.quit().success());
    scanned(&a);
    // another instance, its own data directory: the first run's "default" opens by itself, then the picker
    let mut b = Instance {
        p: pty::Pty::spawn(&args, &[], pty::dirs()),
        pass: a.pass.clone(),
        ua: w.mes[0].ua.clone(),
        user: group::user(1),
    };
    b.p.wait_for("n new seed");
    b.p.write(b"U");
    b.wait("The user profile to open:");
    b.p.write(b"I");
    b.wait("Import a user profile");
    b.submit(&[&out, FILE_PASS]);
    b.wait("name in the file");
    b.submit(&["Moved", word, word]);
    b.wait(scaas_tui::ui::review::LOCAL_PROMPT);
    assert!(b.text().contains("name here  Moved"), "{}", b.text());
    std::thread::sleep(std::time::Duration::from_millis(800));
    b.p.write(b"\x19");
    b.wait("passphrase     Moved");
    open(&mut b, "Moved");
    accounts(&mut b, 0);
    b.screen("Seeds");
    b.unlock();
    println!("[user profiles] exported by one instance, imported and unlocked by another");
    assert!(b.quit().success());
    scanned(&b);
    for s in [&a.p.bytes(), &b.p.bytes()] {
        for word in [HIDDEN_NAME, SECOND_HIDDEN, FILE_PASS] {
            assert!(!drawn(s, word), "drawn: {word}");
        }
    }
    println!("b3_profiles: opened in turn, made, exported and imported, every stream scanned");
}

/// The envelope's fields of a form after its own (lane, chain word where the entry has one, valid until, fee mode, fee,
/// relayer, fee recipient, path): lane 1, the chain profile's word, half an hour after the chain's last block (the SDK checks
/// it against its own clock, the signing policy against the chain's: [`group::clock_to_now`] first), fee 0, self-relay.
#[cfg(any(feature = "admin", feature = "zether"))]
fn envelope(rpc: &str, chain_word: bool) -> Vec<String> {
    let now: u64 = chain::cast(&["block", "latest", "--field", "timestamp", "--rpc-url", rpc])
        .parse()
        .unwrap();
    let until = (now + 1800).to_string();
    let mut v = vec!["1".to_string()];
    if chain_word {
        v.push(String::new());
    }
    v.extend([
        until,
        "0".into(),
        "0".into(),
        String::new(),
        String::new(),
        "self-relay".into(),
    ]);
    v
}

/// Plan B3 (owner 2026-11-28, 9): a Normal token's admin and holder sides on the real binary (feature `admin`). The
/// instance holds the UA of account 1 (`ua1`, registered, `0x0131`) and the seed's native EVM key 0 (`payer`, funded); the
/// token is made by the factory's `createToken` with the payer's native id `N` its admin and minter ([`create_normal`]).
/// `N` mints to `ua1` (`UAMintToUA`); `N` grants `ua1` the minter role (`UAGrantRole`, bit 1) and revokes it
/// (`UARevokeRole`); `N` mints to its address (`UAMint`), burns (`UABurn`) and sends to `ua1` (a transfer on ids); last, `ua1`'s own mint
/// is refused (no minter role: the simulation from the payer refuses it, nothing sent, the balance unchanged). Each write
/// reviewed and confirmed with the picker's payer, each step read back on the chain. The stream scanned. Waiting for the SDK's gas rows
/// (decisions CLI-TUI-0032 Change (j)): the router's `UACreateToken` from the TUI and every write a `0x0131` UA signs as admin
/// or holder (its payer's simulation needs more gas than the reference row quotes).
#[cfg(feature = "admin")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate tui-b3-tokens)"]
async fn b3_tokens() {
    let w = World::chain(2).await;
    group::clock_to_now(&w);
    let ua1 = w.mes[1].ua.clone();
    let mut a = w
        .instance_extra(0, &w.chain_profiles, &[(1, chain::KIND, "ua1")])
        .await;
    a.unlock();
    let payer = payer_address();
    let n = native_id(&payer);
    let nobody = format!("0x{}", "0".repeat(40));
    let token = create_normal(&w, "TUIN", 7, &n, ("0", &nobody));
    let env = envelope(&w.chain.rpc, false);
    let envc = envelope(&w.chain.rpc, true);
    let with = |head: &[&str], env: &[String]| -> Vec<String> {
        head.iter()
            .map(|s| s.to_string())
            .chain(env.iter().cloned())
            .collect()
    };
    let go =
        |a: &mut Instance, row: &str, entry: &str, vals: Vec<String>, state: &str, fun: &str| {
            a.admin(row, entry);
            let v: Vec<&str> = vals.iter().map(String::as_str).collect();
            a.fill(&v, &payer);
            a.sent(fun, state);
            println!("[tokens] {row} {entry}: {state}");
        };
    let bal = |who: &str| group::view(&w.chain, &token, "balanceOfUA(bytes32)(uint256)", &[who]);
    let role = || {
        group::view(
            &w.chain,
            &token,
            "hasRole(uint8,bytes32)(bool)",
            &["1", &ua1],
        )
    };
    // a chain fact the last landed write made, read until it holds (the row's `landed` may be an earlier one's)
    let until = |what: &str, f: &dyn Fn() -> bool| {
        for _ in 0..240 {
            if f() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        panic!("never on the chain: {what}");
    };
    let mint = |to: &str, v: &str| with(&[&token, to, v], &envc);
    go(
        &mut a,
        "payer",
        "UAMintToUA",
        mint(&ua1, "1000"),
        "landed",
        "mtxMintToUA",
    );
    until("minted 1000", &|| bal(&ua1) == "1000");
    go(
        &mut a,
        "payer",
        "UAGrantRole",
        with(&[&token, "1", &ua1], &envc),
        "landed",
        "mtxGrantRole",
    );
    until("the role granted", &|| role() == "true");
    go(
        &mut a,
        "payer",
        "UARevokeRole",
        with(&[&token, "1", &ua1], &envc),
        "landed",
        "mtxRevokeRole",
    );
    until("the role revoked", &|| role() == "false");
    // the holder's side, the admin's own balance: a mint to itself, a burn, a transfer on ids
    go(
        &mut a,
        "payer",
        "UAMint",
        mint(&payer, "300"),
        "landed",
        "mtxMint",
    );
    until("minted 300", &|| bal(&n) == "300");
    a.row("payer");
    a.op("Burn (UABurn)");
    a.wait("fee recipient");
    let v = with(&[&token, "100"], &env);
    a.fill(&v.iter().map(String::as_str).collect::<Vec<_>>(), &payer);
    a.sent("mtxBurn", "landed");
    until("burnt 100", &|| bal(&n) == "200");
    a.row("payer");
    a.p.write(b"s");
    a.wait("fee recipient");
    let v = with(&[&token, &ua1, "50"], &env);
    a.fill(&v.iter().map(String::as_str).collect::<Vec<_>>(), &payer);
    a.sent("mtxExecuteTransfer", "landed");
    until("sent 50", &|| bal(&n) == "150" && bal(&ua1) == "1050");
    // a holder without the minter role: refused before anything is sent (the last write: the SDK keeps the refused
    // transaction's payer nonce, so a later self-relay of that payer would wait behind it, decisions CLI-TUI-0032 Change (l))
    go(
        &mut a,
        "ua1",
        "UAMintToUA",
        mint(&ua1, "5"),
        "in flight: simulation refused, not sent",
        "mtxMintToUA",
    );
    assert_eq!(bal(&ua1), "1050", "a refused mint changed the balance");
    assert!(a.quit().success());
    scanned(&a);
    println!(
        "b3_tokens: a Normal token minted, a mint refused, a role granted and revoked, burnt, sent"
    );
}

/// The CPU seconds the process `pid` has used (`/proc/<pid>/stat`, in the kernel's 100 ticks a second).
#[cfg(feature = "zether")]
fn cpu_seconds(pid: i32) -> u64 {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    // the fields after the name in parentheses: user and system time are the 12th and 13th of them
    let f: Vec<&str> = s.rsplit(')').next().unwrap().split_whitespace().collect();
    (f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap()) / 100
}

/// `zether-bls12381`, the Zether key of a seed's account as a UA.
#[cfg(feature = "zether")]
const ZETHER: u16 = 0x0141;

/// Plan S9's `b3_zether`: a Zether token on the real binary, two instances, each with the Zether UA of its account
/// (`zether{i}`, registered by the fixture) and the payer. The payer sends A's Zether UA public tokens; A shields, rolls over
/// and transfers to B (its proof made by the SDK); B rolls over and unshields to the payer. Each balance is read by its holder
/// on its Zether view, the public ones on the chain. What each has left is a number the other never typed: it is in its
/// holder's stream only. Zether is UNAUDITED.
#[cfg(feature = "zether")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate tui-b3-zether)"]
async fn b3_zether() {
    const VIEW: &str = "Zether: balances and operations (confidential)";
    const OPEN: &str = "Zether (confidential)";
    // shielded, transferred, unshielded; what A and B have left
    const IN: u64 = 765_432;
    const OVER: u64 = 234_567;
    const OUT: u64 = 11_111;
    let (left_a, left_b) = ((IN - OVER).to_string(), (OVER - OUT).to_string());
    // `forge` takes it from this process: the deploy adds the Zether stack
    std::env::set_var("DEPLOY_ZETHER", "true");
    let w = World::chain(2).await;
    group::clock_to_now(&w);
    let (payer, rpc) = (payer_address(), w.chain.rpc.as_str());
    let n = native_id(&payer);
    // `NORMAL_ZETHER`, its amounts up to 2^40, no pool (the SDK's e2e's configuration)
    let none = format!("0x{}", "0".repeat(64));
    let conf = ["0x,1,1099511627776,0,0,0,0,0", "2"];
    let token = create_token(&w, "2", "TUIZ", 1, &none, ("1000000", &payer), conf);
    let mut uas = vec![];
    for i in 0..2 {
        let me = chain::register_kind(&w.chain.sdk, &w.chain.seed, i, false, ZETHER).await;
        uas.push(me.ua);
    }
    println!("[zether] token {token}, the Zether UAs {uas:?}");
    let rows = [[(0, ZETHER, "zether0")], [(1, ZETHER, "zether1")]];
    let mut a = w.instance_extra(0, &w.chain_profiles, &rows[0]).await;
    let mut b = w.instance_extra(1, &w.chain_profiles, &rows[1]).await;
    a.unlock();
    b.unlock();
    let env = || envelope(rpc, false);
    // a proof's last block after the lane: 1,000 blocks on
    let proved = || {
        let mut v = envelope(rpc, false);
        let head = chain::cast(&["block-number", "--rpc-url", rpc]);
        v.insert(1, (head.parse::<u64>().unwrap() + 1000).to_string());
        v
    };
    let write = |i: &mut Instance, op: &str, entry: &str, head: &[&str], env: Vec<String>| {
        let v: Vec<&str> = head
            .iter()
            .copied()
            .chain(env.iter().map(String::as_str))
            .collect();
        match op {
            "" => i.p.write(b"s"),
            _ => i.op(op),
        }
        i.wait("fee recipient");
        i.fill(&v, &payer);
        i.sent(entry, "landed");
        // the SDK reads below the head by its finality; anvil mines only on a transaction
        chain::cast(&["rpc", "--rpc-url", rpc, "evm_mine"]);
        println!("[zether] {entry} landed");
    };
    // a write shows the activity; the accounts screen keeps the view it had
    let zether = |i: &mut Instance| {
        i.screen("Accounts");
        if i.text().contains(OPEN) {
            return;
        }
        let row = format!("zether{}", &i.user[1..]);
        i.row(&row);
        i.op(VIEW);
        i.wait(OPEN);
    };
    // the amount stands under its own part: the same number is pending before the rollover and spendable after it
    let read = |i: &mut Instance, pending: &str, amount: &str| {
        zether(i);
        i.key(b"\r");
        i.wait("pending");
        i.submit(&[&token, pending]);
        // a spendable read builds its own table of up to 2^26 entries (zether-prover `BsgsParams::desktop`), anew after each
        // pending read, whose table is another one. The times printed are of a development build on a shared machine (the
        // dependencies optimised, many codegen units): no figure of a release
        let (long, since) = (
            std::time::Duration::from_secs(600),
            std::time::Instant::now(),
        );
        let of = match pending {
            "yes" => "of     received, not rolled over",
            _ => "of     spendable",
        };
        let amount = format!("amount {amount} smallest units");
        let shown = |b: &[u8]| {
            group::rows_of(&pty::screen(b))
                .windows(2)
                .any(|l| l[0].contains(of) && l[1].contains(&amount))
        };
        let (pid, used) = (i.p.pid, cpu_seconds(i.p.pid));
        assert!(
            i.p.wait_until(long, shown),
            "[{}] not read: {of}, {amount}\nin {} s, {} s of them computing (none: stuck)\n{}",
            i.user,
            since.elapsed().as_secs(),
            cpu_seconds(pid) - used,
            i.text()
        );
        println!(
            "[zether] {} read in {} s: {of}, {amount}",
            i.user,
            since.elapsed().as_secs()
        );
    };
    let of = |who: &str| group::view(&w.chain, &token, "balanceOfUA(bytes32)(uint256)", &[who]);
    let (shield, over, out) = (IN.to_string(), OVER.to_string(), OUT.to_string());

    a.row("payer");
    write(
        &mut a,
        "",
        "mtxExecuteTransfer",
        &[&token, &uas[0], "900000"],
        env(),
    );
    assert_eq!(of(&uas[0]), "900000", "A's public balance");
    zether(&mut a);
    write(
        &mut a,
        "Zether: shield (UAShield)",
        "mtxShield",
        &[&token, &uas[0], &shield],
        env(),
    );
    assert_eq!(of(&uas[0]), (900_000 - IN).to_string(), "shielded");
    read(&mut a, "yes", &shield);
    write(
        &mut a,
        "Zether: roll over (UARollOver)",
        "mtxRollOver",
        &[&token, &uas[0], "1"],
        env(),
    );
    read(&mut a, "no", &shield);
    let to = [&token, uas[1].as_str(), &over];
    write(
        &mut a,
        "Zether: transfer (UAZetherTransferSingle)",
        "mtxConfidentialTransferSingle",
        &to,
        proved(),
    );
    read(&mut a, "no", &left_a);

    read(&mut b, "yes", &over);
    write(
        &mut b,
        "Zether: roll over (UARollOver)",
        "mtxRollOver",
        &[&token, &uas[1], "1"],
        env(),
    );
    read(&mut b, "no", &over);
    let before: u64 = of(&n).parse().unwrap();
    write(
        &mut b,
        "Zether: unshield (UAZetherUnshield)",
        "mtxUnshield",
        &[&token, &n, &out],
        proved(),
    );
    assert_eq!(
        of(&n),
        (before + OUT).to_string(),
        "unshielded to the payer"
    );
    read(&mut b, "no", &left_b);

    assert!(a.quit().success() && b.quit().success());
    for (i, mine, other) in [(&a, &left_a, &left_b), (&b, &left_b, &left_a)] {
        let s = i.p.bytes();
        assert!(
            contains(&s, mine.as_bytes()),
            "[{}] its own amount, the control",
            i.user
        );
        assert!(
            !drawn(&s, other),
            "[{}] the other's amount on its terminal",
            i.user
        );
        scanned(i);
    }
    println!("b3_zether: shielded, rolled over, transferred, rolled over, unshielded; each amount in its holder's stream only");
}

/// Member B's words: `pqvault-core`'s e2e's (records.json `pqvAccount`, public test words).
#[cfg(feature = "pqvault")]
const OTHER: &str = "math street property crazy mercy device click story exist velvet cute angle unusual satisfy limit copy resource media rough deal fragile panther acoustic agent";

/// Member `i` of the vault slice, of the seed `words`: its own user profile with the UA `ua{i}` (FN-DSA-512) and the payer,
/// funded, the UA registered with its KEM key; then `name`'s vault: under `pass` the UA's own shared one (B is added by the
/// TUI), without it the index vault of the seed's per-vault UA 0 (what an accept writes into). Its vault's id.
#[cfg(feature = "pqvault")]
async fn vault_member(
    w: &World,
    i: u32,
    words: &str,
    name: &str,
    pass: Option<&str>,
) -> (Instance, String) {
    use pqvault_core::{Passphrase, PqVault, FNDSA512};
    use scaas_sdk::account::{AddNative, AddUa};
    use scaas_sdk::op::KeyRef;
    let sec = user_profile::sec;
    let d = pty::dirs();
    let file = d.path().join("chain profiles.json");
    std::fs::write(&file, &w.chain_profiles).unwrap();
    let chains = scaas_tui::chain_profiles::parse(&w.chain_profiles)
        .map_err(|r| r.code)
        .unwrap();
    let (up, sdk) = user_profile::default_open(d.path(), chains).await;
    let canary = group::canary();
    let words = scaas_sdk::vault::ImportWords {
        label: format!("seed {i}"),
        words: sec(words),
        vault_passphrase: sec(&canary),
    };
    let seed = sdk.vault().import_words(words).await.unwrap().id;
    let ua = AddUa {
        seed: seed.clone(),
        kind: FNDSA512,
        account: 0,
        index: 0,
        name: format!("ua{i}"),
    };
    let ua = sdk.account().add_ua(ua).await.unwrap().id_text;
    let native = AddNative {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
        name: "payer".into(),
    };
    let from = sdk.account().add_native(native).await.unwrap().id_text;
    let ten = "0x8ac7230489e80000";
    let rpc = w.chain.rpc.as_str();
    chain::cast(&["rpc", "--rpc-url", rpc, "anvil_setBalance", &from, ten]);
    let payer = KeyRef::Native {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let main = KeyRef::Ua {
        seed: seed.clone(),
        kind: FNDSA512,
        account: 0,
        index: 0,
    };
    vault::register(&sdk, &main, &payer).await;
    let (key, word) = match pass {
        Some(p) => (main, Passphrase::On(sec(p))),
        None => {
            let k = PqVault::vault_key(&seed, 0);
            vault::register(&sdk, &k, &payer).await;
            (k, Passphrase::Off)
        }
    };
    // the instance as the TUI finds it: the factory's catalogue
    let all = scaas_tui::vault::Vaults::new(PqVault::new(sdk.clone()).unwrap());
    let cfg = scaas_tui::vm::vault::VaultChain {
        chain_id: 31337,
        factory: Some(w.chain.factory.clone()),
        contract: None,
    };
    let at = all.instance(chain::CHAIN, &cfg).await.unwrap();
    let at = pqvault_core::Instance {
        chain: at.chain,
        chain_id: at.chain_id,
        contract: serde_json::from_value(json!(at.contract)).unwrap(),
    };
    let made = vault::create(
        &all.pv,
        &sdk,
        &payer,
        &at,
        &key,
        &word,
        name,
        pass.is_some(),
    )
    .await;
    drop(all);
    let _ = sdk.vault().lock_all().await;
    drop(sdk);
    up.lock().await;
    let mut p = pty::Pty::spawn(&["--chain-profiles", file.to_str().unwrap()], &[], d);
    p.open_with(user_profile::PROFILE_PASS);
    let it = Instance {
        p,
        pass: canary,
        ua: ua.to_ascii_lowercase(),
        user: group::user(i),
    };
    (it, pqvault_core::records::hex(&made.vault_id.0))
}

/// Plan S9, the vault: A shares its vault with B on the terminal, B accepts it and reads A's item (its password revealed: the
/// control), A removes B and changes the passphrase as the removal's review says, from the view as it stands; the item A
/// writes then is read by A and not by B, whose list still holds the first one. Neither passphrase on a terminal.
#[cfg(feature = "pqvault")]
#[test]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate tui-b3-vault)"]
fn b3_vault() {
    on_big_stacks(vault_of_two(false));
}

/// [`b3_vault`] with B leaving by itself in place of its removal: the contract only flags a leaver, so the re-key is what keeps
/// it out.
#[cfg(feature = "pqvault")]
#[test]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate tui-b3-vault)"]
fn b3_vault_left() {
    on_big_stacks(vault_of_two(true));
}

#[cfg(feature = "pqvault")]
fn on_big_stacks(f: impl std::future::Future<Output = ()>) {
    // `forge` takes it from this process: the deploy lists a PqVault instance beside the others
    std::env::set_var("DEPLOY_PQVAULT", "true");
    // pqvault-core's work overflows the default 2 MiB at opt-level 0 (tests/e2e_vault.rs)
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(8 << 20)
        .enable_all()
        .build()
        .unwrap()
        .block_on(f);
}

#[cfg(feature = "pqvault")]
async fn vault_of_two(leaves: bool) {
    const DOWN: &[u8] = b"\x1b[B";
    const FIRST: &str = "first-item";
    const SECOND: &str = "second-item";
    let long = std::time::Duration::from_secs(120);
    let w = World::chain(0).await;
    let (old, new) = (group::canary(), group::canary());
    let (first, second) = (group::canary(), group::canary());
    let (mut a, vid) = vault_member(&w, 0, chain::REPO, "shared", Some(&old)).await;
    let (mut b, _) = vault_member(&w, 1, OTHER, "index", None).await;
    println!("[vault] A's vault {vid}, B's index vault");
    // the vaults of the UA read anew (the view closed first), A's selected
    let list = |i: &mut Instance| {
        i.screen("Accounts");
        for _ in 0..3 {
            i.key(b"\x1b");
        }
        let row = format!("ua{}", &i.user[1..]);
        i.row(&row);
        i.op("PqVault: your vaults");
        i.wait_long(long, "offers");
        i.select(&vid[..40], DOWN, 8);
    };
    let open = |i: &mut Instance, pass: &str, shown: &str| {
        list(i);
        i.key(b"\r");
        i.wait("Unlock the vault");
        i.key(pass.as_bytes());
        i.key(b"\r");
        i.wait_long(long, shown);
    };
    let login = |i: &mut Instance, title: &str, word: &str| {
        i.op("A new login");
        i.wait("username");
        i.submit(&[title, "ann", word, "", ""]);
        called(i, "createItem");
    };
    let them = b.ua.clone();

    a.unlock();
    open(&mut a, &old, "no item in this vault");
    login(&mut a, FIRST, &first);
    open(&mut a, &old, FIRST);
    a.op("Share: add a member");
    a.wait("member");
    a.submit(&[&them, ""]);
    called(&mut a, "rekeyVault");

    b.unlock();
    list(&mut b);
    b.wait("> pending vault");
    b.op("Accept the vault");
    b.wait("payer");
    b.submit(&[""]);
    called(&mut b, "createItem");
    open(&mut b, &old, FIRST);
    b.key(b"\r");
    b.wait("(secret)");
    b.select("password", DOWN, 8);
    b.p.write(b"v");
    b.wait(&first);
    println!("[vault] the control: B reads A's item");

    if leaves {
        open(&mut a, &old, FIRST);
        open(&mut b, &old, FIRST);
        b.op("Leave the vault");
        b.wait("payer");
        b.submit(&[""]);
        called(&mut b, "leaveVault");
    } else {
        open(&mut a, &old, FIRST);
        a.op("Remove a member");
        a.wait("member");
        a.submit(&[&them, ""]);
        called(&mut a, "removeVaultMembers");
        a.screen("Accounts");
    }
    // from the view as it stands, unlocked before the exit
    a.op("Change the vault passphrase");
    a.wait("again");
    a.submit(&[&new, &new, ""]);
    called(&mut a, "rekeyVault");
    open(&mut a, &new, FIRST);
    login(&mut a, SECOND, &second);
    open(&mut a, &new, SECOND);
    println!("[vault] B gone, the passphrase changed, a later item written and read by A");

    // B with the new passphrase too: what keeps it out is the key never wrapped to it
    list(&mut b);
    b.key(b"\r");
    b.wait("Unlock the vault");
    b.key(new.as_bytes());
    b.key(b"\r");
    b.wait_long(long, "the vault passphrase is wrong");
    b.key(b"\x1b");
    open(&mut b, &old, FIRST);
    b.wait("unreadable");
    for i in [&mut a, &mut b] {
        assert!(i.quit().success());
        scanned(i);
        let s = i.p.bytes();
        for word in [&old, &new] {
            assert!(!contains(&s, word.as_bytes()), "a vault passphrase drawn");
        }
    }
    let s = b.p.bytes();
    assert!(
        contains(&s, FIRST.as_bytes()),
        "the control: the first item"
    );
    for later in [SECOND, &second] {
        assert!(!contains(&s, later.as_bytes()), "B read the later item");
    }
    println!("[vault] B reads the first item only");
}

/// Plan S9's `b3_relay` (owner 2026-11-28, 5) over the real `scaas-node` beside the TUI. Relayed, a pay's and a public topic's
/// transaction is the node's lane's. The node stopped: a pay by the gateway, or by `auto`, gets no quote and a topic's record is
/// signed and not sent, each refusal named, nothing on the chain; `p` reaches the payer's path, and the same pays and topic land
/// by the payer. The stream scanned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast, smartcontracts/evm/lib and the scaas-node binary (gate tui-b3-relay)"]
async fn b3_relay() {
    let w = World::chain(1).await;
    group::clock_to_now(&w);
    let rpc = w.chain.rpc.clone();
    let (payer, holder) = (payer_address(), native_address(1));
    let n = native_id(&holder);
    let to = w.mes[0].ua.clone();
    let token = create_normal(&w, "TUIR", 7, &n, ("1000", &holder));
    let bal = |who: &str| group::view(&w.chain, &token, "balanceOfUA(bytes32)(uint256)", &[who]);
    let mut node = node::Node::start(&w.chain, &[&token]).await;
    let mut row = w.chain_profile(chain::CHAIN, &[&rpc], "failover");
    row["gateways"] = json!([{"url": node.url}]);
    let chain_profiles = json!({ "chain_profiles": [row] }).to_string();
    let mut a = w
        .instance_extra(0, &chain_profiles, &[(1, 0, "holder")])
        .await;
    a.unlock();
    let (lane, payer_low) = (node.lane.to_ascii_lowercase(), payer.to_ascii_lowercase());
    // relayed: each transaction is the lane's, no payer picked
    let v = node.get("/v1/gateway").await;
    assert_eq!(v["chains"][0]["chain_uid"], w.chain.uid.as_str(), "{v}");
    let from = head(&w);
    let no = "01890a5d-ac96-774b-bcce-b302099a8060";
    let what = [token.as_str(), &to, "100", no];
    pay(&mut a, &payer, what, deadline(&w), "gateway");
    a.sent("mtxPay", "landed");
    let by = std::slice::from_ref(&lane);
    assert_eq!(senders(&w, &token, from), by, "relayed\n{}", node.log());
    assert_eq!(bal(&to), "100");
    println!("[relay] a pay by the gateway: landed, sent by the lane");
    let from = head(&w);
    new_topic(&mut a, "relayed");
    a.confirm_at(
        "Ctrl-Y: sign this record and relay it",
        &["relayed: the chain's"],
    );
    a.wait(QUEUED);
    let got = landed("the relayed topic", || senders(&w, &w.chain.home, from));
    assert_eq!(got, by, "relayed\n{}", node.log());
    println!("[relay] a topic by the gateway: landed, sent by the lane");
    a.screen("Accounts");
    a.key(b"\x1b");
    node.stop();
    for (i, path) in ["gateway", "auto"].into_iter().enumerate() {
        // a pay by the gateway, or by `auto` (the gateway first): no quote, named; the payer picked on the form is one `p`
        // on, or two, and lands it
        let (from, before) = (head(&w), bal(&to).parse::<u64>().unwrap());
        let no = format!("01890a5d-ac96-774b-bcce-b302099a807{i}");
        let what = [token.as_str(), &to, "100", &no];
        pay(&mut a, &payer, what, deadline(&w), path);
        read_to(&mut a, "no quote: ");
        println!("[relay] stopped, by {path}: {}", said(&a, "no quote: "));
        assert_eq!(senders(&w, &token, from), [] as [String; 0], "nothing sent");
        for _ in 0..=i {
            a.key(b"p");
        }
        for _ in 0..20 {
            a.key(b"\x1b[5~");
        }
        a.sent("mtxPay", "landed");
        assert_eq!(senders(&w, &token, from), std::slice::from_ref(&payer_low));
        assert_eq!(bal(&to), (before + 100).to_string());
    }
    // a public topic's record: signed, not sent, named; then the payer's own transaction
    let from = head(&w);
    new_topic(&mut a, "stopped");
    a.confirm_at(
        "Ctrl-Y: sign this record and relay it",
        &["relayed: the chain's"],
    );
    // at the document's end already; a key would clear the line
    a.wait(scaas_tui::ui::review::NOTHING_SENT);
    println!(
        "[relay] stopped: {}",
        said(&a, scaas_tui::ui::review::NOTHING_SENT)
    );
    assert_eq!(
        senders(&w, &w.chain.home, from),
        [] as [String; 0],
        "nothing sent"
    );
    a.p.write(b"p");
    called(&mut a, "createTopic");
    assert_eq!(
        senders(&w, &w.chain.home, from),
        std::slice::from_ref(&payer_low)
    );
    println!("[relay] stopped: two pays and a topic landed by the payer");
    assert!(a.quit().success());
    scanned(&a);
}

/// What the topics view says of a record a gateway queued, and of one none did (the first words: the line is wrapped).
const QUEUED: &str = "relayed: a gateway queued";

const UNQUEUED: &str = "relayed: no gateway queued";

/// A topic write of the open topics view (`op`, its form `values`, known by its `field`) signed and relayed.
fn relay(i: &mut Instance, op: &str, field: &str, values: &[&str]) {
    i.op(op);
    i.wait(field);
    i.submit(values);
    i.confirm_at(
        "Ctrl-Y: sign this record and relay it",
        &["relayed: the chain's"],
    );
}

/// The topics view of `ua0` and the review of a new topic `name` in it.
fn new_topic(a: &mut Instance, name: &str) {
    a.row("ua0");
    a.op("Public topics (pqchat-core, UNAUDITED)");
    a.wait("Public topics (pqchat-core): public");
    a.op("A new topic (replies open to any registered UA)");
    a.wait("about");
    a.submit(&[name, "b3", ""]);
}

/// A topic write of the open topics view (`op`, its form `values`, known by its `field`) by the payer's own transaction (`p` on
/// the review, the relayed path being the first): landed, the view shown again.
fn by_payer(i: &mut Instance, op: &str, field: &str, values: &[&str], entry: &str) {
    i.op(op);
    i.wait(field);
    i.submit(values);
    i.wait("Every line below is what you sign");
    i.p.write(b"p");
    called(i, entry);
    i.screen("Accounts");
}

/// The topics view of the instance's UA, closed if open, and the one topic named `name` opened in it.
fn topic(i: &mut Instance, name: &str) {
    i.screen("Accounts");
    for _ in 0..3 {
        i.key(b"\x1b");
    }
    let row = format!("ua{}", &i.user[1..]);
    i.row(&row);
    i.op("Public topics (pqchat-core, UNAUDITED)");
    i.wait("Topics: every topic of the instance");
    i.select(&format!("topic {name}"), b"\x1b[B", 2);
    i.key(b"\r");
    i.wait("  about  the group");
}

/// Plan S9's `b3_topics` (owner 2026-11-28, 10) on three instances: A's public topic, B made a writer by A, C a reader. A's and
/// B's posts are read by C, each under its author's UA. C's own post is refused before anything is sent: the topic's posts,
/// C's entries and C's entry nonces on the chain are as before. A's post goes by the gateway, its transaction the node's lane's,
/// B's by the payer; C's is refused on both paths. The streams scanned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast, smartcontracts/evm/lib and the scaas-node binary (gate tui-b3-topics)"]
async fn b3_topics() {
    const POST: &str = "A new post";
    let w = World::chain(3).await;
    group::clock_to_now(&w);
    let home = w.chain.home.clone();
    let uas: Vec<String> = w.mes.iter().map(|m| m.ua.to_ascii_lowercase()).collect();
    let node = node::Node::start(&w.chain, &[]).await;
    let mut row = w.chain_profile(chain::CHAIN, &[&w.chain.rpc], "failover");
    row["gateways"] = json!([{"url": node.url}]);
    let chain_profiles = json!({ "chain_profiles": [row] }).to_string();
    let mut a = w.instance_with(0, &chain_profiles).await;
    let mut b = w.instance_with(1, &chain_profiles).await;
    let mut c = w.instance_with(2, &chain_profiles).await;
    for i in [&mut a, &mut b, &mut c] {
        i.unlock();
    }
    // A's topic, then B its writer
    a.row("ua0");
    a.op("Public topics (pqchat-core, UNAUDITED)");
    a.wait("Topics: every topic of the instance");
    let create = "A new topic (replies open to any registered UA)";
    by_payer(
        &mut a,
        create,
        "about",
        &["garden", "the group", ""],
        "createTopic",
    );
    let id = chain::cast(&[
        "call",
        "--rpc-url",
        &w.chain.rpc,
        &home,
        "topics(uint256,uint256)(bytes32[],uint256)",
        "0",
        "1",
    ]);
    let id = id
        .lines()
        .next()
        .unwrap()
        .trim_matches(['[', ']'])
        .to_owned();
    let granted = |ua: &str| {
        group::view(
            &w.chain,
            &home,
            "writerOf(bytes32,bytes32)(bool,uint64)",
            &[&id, ua],
        )
    };
    assert_eq!(granted(&uas[1]), "false");
    topic(&mut a, "garden");
    let grant = "Grant or revoke a writer (the topic owner's)";
    by_payer(
        &mut a,
        grant,
        "granted",
        &[&uas[1], "", ""],
        "setTopicWriter",
    );
    assert_eq!(
        [&uas[1], &uas[2]].map(|u| granted(u)),
        ["true", "false"],
        "B is a writer, C is none"
    );
    println!("[topics] {id}: A's, B a writer, C none");
    // a post of each, read by C under its author
    topic(&mut a, "garden");
    let from = head(&w);
    relay(
        &mut a,
        POST,
        "ref instance",
        &["tomatoes-by-A", "", "", "", "", ""],
    );
    a.wait(QUEUED);
    let got = landed("A's post", || senders(&w, &home, from));
    let lane = node.lane.to_ascii_lowercase();
    assert_eq!(got, [lane], "relayed\n{}", node.log());
    println!("[topics] A's post by the gateway: landed, sent by the lane");
    topic(&mut b, "garden");
    by_payer(
        &mut b,
        POST,
        "ref instance",
        &["beans-by-B", "", "", "", "", ""],
        "postEntry",
    );
    topic(&mut c, "garden");
    for (body, ua) in [("tomatoes-by-A", &uas[0]), ("beans-by-B", &uas[1])] {
        // the second post is below the first's four lines: selected, it is scrolled onto the screen whole
        if body == "beans-by-B" {
            c.wait("posts 1-2 of 2");
            c.key(b"\x1b[B");
        }
        c.wait(body);
        let rows = group::rows_of(&pty::screen(&c.p.bytes()));
        let at = rows.iter().position(|r| r.contains(body)).unwrap();
        let by = rows[..at]
            .iter()
            .rev()
            .find(|r| r.contains("  by "))
            .unwrap();
        assert!(
            by.to_ascii_lowercase().contains(&ua[..18]),
            "not under its author: {body}, {by}\n{}",
            c.text()
        );
    }
    println!("[topics] C reads both posts under their authors");
    // C's post: refused, nothing of it on the chain
    let list = |sig: &str, of: &str| {
        let sig = format!("{sig}(bytes32,uint256,uint256)(bytes32[],uint256)");
        let v = chain::cast(&["call", "--rpc-url", &w.chain.rpc, &home, &sig, of, "0", "9"]);
        v.lines().nth(1).unwrap().to_owned()
    };
    assert_eq!(
        [list("posts", &id), list("byAuthor", &uas[1])],
        ["2", "1"],
        "the control"
    );
    let at = head(&w);
    relay(
        &mut c,
        POST,
        "ref instance",
        &["weeds-by-C", "", "", "", "", ""],
    );
    c.wait(UNQUEUED);
    println!("[topics] C by the gateway: {}", said(&c, UNQUEUED));
    assert_eq!(head(&w), at, "no transaction\n{}", node.log());
    c.op(POST);
    c.wait("ref instance");
    c.submit(&["weeds-by-C", "", "", "", "", ""]);
    c.wait("Every line below is what you sign");
    c.p.write(b"p");
    // no gas row: the signed call is quoted on the confirm, and the contract refuses it there
    c.confirm_at(
        "Ctrl-Y: sign, then send or review again",
        &["unquoted: no gas row"],
    );
    c.wait(scaas_tui::ui::review::NOTHING_SENT);
    let why = said(&c, scaas_tui::ui::review::NOTHING_SENT);
    println!("[topics] C: {why}");
    assert!(why.contains("the contract reverted"), "{}", c.text());
    assert_eq!(head(&w), at, "no transaction");
    assert_eq!([list("posts", &id), list("byAuthor", &uas[2])], ["2", "0"]);
    println!("[topics] C's post refused, nothing on the chain");
    for i in [&mut a, &mut b, &mut c] {
        assert!(i.quit().success());
        scanned(i);
    }
}

/// A DEX of release 1 on the world's chain, its admin the UA id `admin`, every client market served, no relayer's share.
#[cfg(feature = "dex")]
fn create_dex(w: &World, admin: &str) -> String {
    let (f, rpc) = (w.chain.factory.as_str(), w.chain.rpc.as_str());
    let z20 = format!("0x{}", "0".repeat(40));
    let conf = format!("({admin},0,{},false,0,{z20},0,0)", payer_address());
    let ty = "f((bytes32,uint32,address,bool,uint64,address,uint256,uint256))";
    let init = chain::cast(&["abi-encode", ty, &conf]);
    let salt = format!("0x{}", "0".repeat(64));
    let sig = "createDex(uint64,bytes,bytes32)";
    let call = format!("{sig}(address)");
    let from = ["call", "--rpc-url", rpc, "--from", chain::DEPLOYER_ADDRESS];
    let dex = chain::cast(&[&from[..], &[f, &call, "1", &init, &salt]].concat());
    let send = ["send", "--rpc-url", rpc, "--private-key", chain::DEPLOYER];
    chain::cast(&[&send[..], &[f, sig, "1", &init, &salt]].concat());
    assert_ne!(
        chain::cast(&["code", "--rpc-url", rpc, &dex]),
        "0x",
        "no DEX at {dex}"
    );
    dex
}

/// The names of `sample`, a made-up answer of the TUI's tests, are the ones of the node's `real`: each object's, an array's by
/// its first element, each value of the kind (an object, a text, a number) the node gives. `seen` takes what was compared: an
/// empty array and a null of the node's compare nothing.
#[cfg(feature = "dex")]
fn same_names(
    at: &str,
    sample: &serde_json::Value,
    real: &serde_json::Value,
    seen: &mut std::collections::BTreeSet<String>,
) {
    use serde_json::Value;
    match (sample, real) {
        (_, Value::Null) => return,
        (Value::Object(x), Value::Object(y)) => {
            let names = |m: &serde_json::Map<String, Value>| -> std::collections::BTreeSet<String> {
                m.keys().cloned().collect()
            };
            assert_eq!(names(x), names(y), "{at}");
            for (k, v) in x {
                same_names(&format!("{at}.{k}"), v, &y[k], seen);
            }
        }
        (Value::Array(x), Value::Array(y)) => match (x.first(), y.first()) {
            (Some(a), Some(b)) => same_names(&format!("{at}[0]"), a, b, seen),
            _ => return,
        },
        (a, b) => assert_eq!(
            std::mem::discriminant(a),
            std::mem::discriminant(b),
            "{at}: {a} against {b}"
        ),
    }
    seen.insert(at.into());
}

/// Every name of `v` under `at`, as [`same_names`] writes them.
#[cfg(feature = "dex")]
fn names_of(at: &str, v: &serde_json::Value, out: &mut std::collections::BTreeSet<String>) {
    use serde_json::Value;
    out.insert(at.into());
    match v {
        Value::Object(x) => x
            .iter()
            .for_each(|(k, v)| names_of(&format!("{at}.{k}"), v, out)),
        Value::Array(x) => x
            .iter()
            .take(1)
            .for_each(|v| names_of(&format!("{at}[0]"), v, out)),
        _ => {}
    }
}

/// The screen without its breaks: a line longer than the view is one text again.
#[cfg(feature = "dex")]
fn flat(a: &Instance) -> String {
    let t = a.text();
    t.chars()
        .filter(|c| !c.is_whitespace() && *c != '|')
        .collect()
}

/// Plan S9's `b3_dex` (owner 2026-11-28, 9) over the real `scaas-node` with a venue of one market: a trade order of the holder's
/// (the seed's native key 1) is reviewed, signed and placed, and sends no transaction; the view lists it by the venue's hash. A
/// chain without a gateway answers no read and shows no order; back, the order is there. The order selected, its cancel takes
/// every term from the venue's answer and lands by the node's lane, its row names the order it closed, and the venue drops the
/// order. Then a trade with a second account (the seed's native key 2): every name of the answers the TUI's own tests are made of
/// (`tests/data/dex_answers.json`) is one of the node's, those of a trade, of both sides of the depth and of its `min_fill`
/// among them. The stream scanned.
#[cfg(feature = "dex")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast, smartcontracts/evm/lib and the scaas-node binary (gate tui-b3-dex)"]
async fn b3_dex() {
    const VIEW: &str = "DEX: markets, depth, trades and your orders";
    const TRADE: &str = "DEX: a trade order (UATradeOrder or DexOrder)";
    const CANCEL: &str = "DEX: cancel one order (CancelUAOrder or CancelDexOrder)";
    let w = World::chain(1).await;
    group::clock_to_now(&w);
    let holder = native_address(1);
    let n = native_id(&holder);
    let taker = native_address(2);
    let sell = create_normal(&w, "TUIS", 7, &n, ("1000", &holder));
    let buy = create_normal(&w, "TUIB", 7, &n, ("1000", &taker));
    let dex = create_dex(&w, &n);
    let node = node::Node::venue(&w.chain, [&sell, &buy], &dex).await;
    println!("[dex] {dex}: {sell} for {buy}");
    let mut row = w.chain_profile(chain::CHAIN, &[&w.chain.rpc], "failover");
    row["gateways"] = json!([{"url": node.url}]);
    row["dexes"] = json!([{"address": dex, "liquidity": false, "position_readers": []}]);
    let (_other, rpc) = group::other_chain().await;
    let mut other = w.chain_profile("anvil-other", &[&rpc], "failover");
    other["chain_uid"] = json!(format!("0x{}", "0d".repeat(32)));
    let chain_profiles = json!({ "chain_profiles": [row, other] }).to_string();
    let extra = [(1, 0, "holder"), (2, 0, "taker")];
    let mut a = w.instance_extra(0, &chain_profiles, &extra).await;
    a.unlock();
    let mut sample: serde_json::Value =
        serde_json::from_str(include_str!("data/dex_answers.json")).unwrap();
    // the sample's `min_fill` is empty: its levels are the depth's own
    for side in ["bids", "asks"] {
        sample["depth"]["min_fill"][side] = sample["depth"][side].clone();
    }
    let mut seen = std::collections::BTreeSet::new();
    let orders = format!("/v1/dex/orders?chain=31337&maker={holder}");
    let open = async || {
        node.get(&orders).await["orders"]
            .as_array()
            .unwrap()
            .clone()
    };
    // placed: the review, one signature, no transaction
    let at = head(&w);
    a.row("holder");
    a.op(VIEW);
    a.select("market 1", b"\x1b[B", 1);
    a.op(TRADE);
    a.wait("receive amount");
    let (until, lane) = (deadline(&w).to_string(), node.lane.clone());
    // the sell token, the DEX and the receive token are the selected market's
    a.submit(&[
        "", "", "", "100", "200", "10", "3000", &lane, "", "0", "7", "", &until,
    ]);
    a.confirm_at("Ctrl-Y: sign this order and place it", &["place it"]);
    a.wait("placed: order 0x");
    let drawn = flat(&a);
    let placed = open().await;
    assert_eq!(placed.len(), 1, "{placed:?}\n{}", node.log());
    let hash = placed[0]["order_hash"].as_str().unwrap().to_owned();
    assert!(
        drawn.contains(&format!("placed:order{hash}")),
        "the SDK's hash is the venue's\n{drawn}"
    );
    let o = &placed[0];
    assert_eq!(
        [&o["sell_token"], &o["order"]["from"], &o["state"]],
        [&json!(sell.to_ascii_lowercase()), &json!(n), &json!("open")],
        "{o}"
    );
    assert_eq!(head(&w), at, "an order is no transaction");
    println!("[dex] placed {hash}");
    let reads = [
        ("markets", "/v1/dex/markets?chain=31337"),
        ("ticker", "/v1/dex/ticker?chain=31337&market=1"),
        ("depth", "/v1/dex/depth?chain=31337&market=1"),
        ("trades", "/v1/dex/trades?chain=31337&market=1"),
        ("orders", orders.as_str()),
    ];
    for (read, path) in reads {
        same_names(read, &sample[read], &node.get(path).await, &mut seen);
    }
    a.select("order 1", b"\x1b[B", 1);
    a.key(b"\x1b[6~"); // a page down: the order is longer than the view
    a.wait(&format!("order_hash: {}", &hash[..18]));
    // another chain, without a gateway: no read, no order; back, the order again
    a.key(b"\x1b");
    a.key(b"c");
    a.wait("chain: anvil-other");
    a.row("holder");
    a.op(VIEW);
    a.wait("not read: ");
    println!("[dex] anvil-other: {}", said(&a, "not read: "));
    assert!(!a.text().contains("order 1"), "{}", a.text());
    a.key(b"\x1b");
    a.key(b"c");
    a.row("holder");
    a.op(VIEW);
    // the markets and the orders are two reads: whichever comes first has the selection
    a.select("order 1", b"\x1b[B", 50);
    a.key(b"\x1b[6~"); // a page down: the order is longer than the view
    a.wait(&format!("order_hash: {}", &hash[..18]));
    // the cancel: every term the venue's, nothing typed
    let at = head(&w);
    a.op(CANCEL);
    a.wait("order lane");
    a.submit(&[""; 14]);
    a.sent("mtxCancelOrder", "landed");
    assert!(
        flat(&a).contains(&format!("cancelsorder{hash}")),
        "the order closed\n{}",
        a.text()
    );
    let by = senders(&w, &sell, at);
    assert_eq!(by, [lane.to_ascii_lowercase()], "{}", node.log());
    for _ in 0..120 {
        if open().await.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    let left = open().await;
    assert!(left.is_empty(), "the venue keeps {left:?}\n{}", node.log());
    a.screen("Accounts");
    a.key(b"\r");
    a.wait("Markets: the answer");
    // the orders are the last of the view
    for _ in 0..8 {
        assert!(!a.text().contains("order 1"), "{}", a.text());
        if a.text().contains("Orders: the answer") {
            break;
        }
        a.key(b"\x1b[6~");
    }
    a.key(b"\x1b[6~");
    a.wait("Orders: the answer");
    assert!(flat(&a).contains("Orders:theanswernone"), "{}", a.text());
    println!("[dex] cancelled by the lane's transaction, dropped by the venue");
    // a trade: an ask whose minimum is over the market's, half of it taken, then two bids below it
    // that rest, the second with a minimum over the market's
    let wiped = "\x7f".repeat(42); // the market's token out of its field
    let [other_sell, other_buy] = [&buy, &sell].map(|t| format!("{wiped}{t}"));
    let ask = ["", "", "", "100", "200", "20"];
    let cross = [&other_sell, "", &other_buy, "100", "50", "100"];
    let small = [&other_sell, "", &other_buy, "10", "10", "10"];
    let large = [&other_sell, "", &other_buy, "20", "20", "20"];
    let orders = [
        ("holder", ask),
        ("taker", cross),
        ("taker", small),
        ("taker", large),
    ];
    for (who, terms) in orders {
        a.key(b"\x1b");
        a.row(who);
        a.op(VIEW);
        // the markets and the orders are two reads: whichever comes first has the selection
        a.select("market 1", b"\x1b[A", 50);
        a.op(TRADE);
        a.wait("receive amount");
        let signed = ["3000", lane.as_str(), "", "0", "7", "", until.as_str()];
        a.submit(&[&terms[..], &signed[..]].concat());
        a.confirm_at("Ctrl-Y: sign this order and place it", &["place it"]);
        a.wait("placed: order 0x");
        println!("[dex] {who}: {}", said(&a, "placed: order 0x"));
    }
    for (read, path) in reads {
        same_names(read, &sample[read], &node.get(path).await, &mut seen);
    }
    let mut all = std::collections::BTreeSet::new();
    for (read, _) in reads {
        names_of(read, &sample[read], &mut all);
    }
    let unread: Vec<&String> = all.difference(&seen).collect();
    assert!(
        unread.is_empty(),
        "never compared: {unread:?}\n{}",
        node.log()
    );
    println!("[dex] {} names of the venue's answers compared", all.len());
    assert!(a.quit().success());
    scanned(&a);
}
