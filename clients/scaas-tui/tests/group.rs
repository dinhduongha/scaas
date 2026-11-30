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
#[path = "support/pty.rs"]
mod pty;
#[path = "../../pqchat-core/tests/e2e/matrix.rs"]
#[allow(dead_code)]
mod synapse;

use group::{Instance, World};
use pqchat_core::{MemoryStore, PqChat};
use pty::{contains, foreign_sequences};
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
        !contains(&b, i.pass.as_bytes()),
        "[{}] the passphrase reached the terminal",
        i.user
    );
    assert!(
        !contains(&b, synapse::PASSWORD.as_bytes()),
        "[{}] the Matrix password reached the terminal",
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
    let (l, m) = chain::local(&[(0, true), (1, true), (2, true)]).await;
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
        )
        .await
        .unwrap();
    assert!(matches!(w, Write::Tree(_)), "a tree creation");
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
        let said = tc.open(&s, &carol, true).await.unwrap();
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
    // alice removes bob by a commit; bob follows nothing after it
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
    let gone = tb.preview(&s, &bob, true).await;
    assert!(
        gone.as_ref()
            .map_or(true, |p| !p.tree.as_ref().unwrap().followed),
        "bob still follows the head"
    );
    assert!(
        tb.open(&s, &bob, true).await.is_err(),
        "bob opened the head"
    );
    // carol leaves: her `treeLeave` naming the head
    let Change::Record(w) = tc
        .exit(&s, &carol, &Exit::Leave, l.payer.clone(), true)
        .await
        .unwrap()
    else {
        panic!("not a record")
    };
    chain::land(&l, call_of(tc.confirm(Write::Exit(w)).await.unwrap())).await;
    println!("[tree] bob removed, carol left");
}

/// The seed's native EVM key 0 (the funded payer of every instance): its address.
fn payer_address() -> String {
    scaas_ua::wallet::Wallet::from_mnemonic(chain::REPO, "")
        .unwrap()
        .native_key(scaas_ua::wallet::Network::Evm, 0, None)
        .unwrap()
        .address()
        .unwrap()
}

fn balance_at(rpc: &str, who: &str) -> String {
    chain::cast(&["balance", "--rpc-url", rpc, who])
}

/// Plan B3 (owner 2026-11-28, 4 and 8): the node list and a chain-profile switch on the real binary. Chain profile `anvil`
/// lists a dead endpoint first, then the world's node (failover, the default): the payer's native balance is read and
/// equals the node's. Then `c` while the balances view is open switches to `anvil-majority`, the world's node and a second
/// node of the same genesis that was never deployed to, under `strict_majority`: the two disagree, so the read is refused
/// by name (`EndpointNoMajority`'s line), never a balance. `c` again: back on `anvil`, read again. The stream scanned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate tui-b3-chain)"]
async fn b3_node_list() {
    let w = World::chain(1).await;
    let (_other, other) = group::other_chain(&w).await;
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
    let (live, blank) = (balance_at(&w.chain.rpc, &payer), balance_at(&other, &payer));
    assert!(
        live != "0" && blank == "0",
        "the control: the nodes disagree ({live} / {blank})"
    );
    let profiles = json!({"chain_profiles": [
        w.profile(chain::CHAIN, &[&dead, &w.chain.rpc], "failover"),
        w.profile("anvil-majority", &[&w.chain.rpc, &other], "strict_majority"),
    ]})
    .to_string();
    let mut a = w.instance_with(0, &profiles).await;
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
/// through the TUI on the world's chain: each step the SDK gives is reviewed and confirmed on its own (the payer the picker's
/// default, the quote from the SDK's reference gas rows), the activity shows each landed. Asked again, the registration is
/// refused by name: the registry holds it. The stream scanned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast and smartcontracts/evm/lib (gate tui-b3-chain)"]
async fn b3_register() {
    let w = World::chain(1).await;
    let mut a = w
        .instance_extra(0, &w.profiles, &[(7, chain::FNDSA512, "fresh")])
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
        .split("Step 1 of ")
        .nth(1)
        .and_then(|t| t.split(':').next()?.trim().parse::<usize>().ok())
        .unwrap_or(1);
    for k in 1..=steps {
        if k > 1 {
            a.wait_long(
                std::time::Duration::from_secs(180),
                &format!("Step {k} of {steps}"),
            );
        }
        a.confirm();
        println!("[register] step {k} of {steps} confirmed");
    }
    // the activity (the confirm opens it): every step landed
    a.wait("[Activity]");
    let landed = |b: &[u8]| {
        let t = pty::screen(b).contents();
        t.matches("landed  register  anvil").count() >= steps
    };
    assert!(
        a.p.wait_until(std::time::Duration::from_secs(180), landed),
        "not every step landed\n{}",
        a.text()
    );
    println!("{}", a.text());
    // asked again: refused by name, nothing to review
    register(&mut a);
    a.wait("the registry holds this key's registration already");
    assert!(a.quit().success());
    scanned(&a);
    println!("b3_register: {steps} step(s) landed, the second ask refused");
}
