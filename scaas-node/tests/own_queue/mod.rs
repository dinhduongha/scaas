// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! NODE-GW-0011: a chain's own queue on a store of its own, as `main.rs` makes it for the doors and the lane `worker`.
use std::sync::Arc;

use scaas_node::config::ChainCfg;
use scaas_node::external_pull::OwnQueue;
use scaas_node::store::{bootstrap, create, ConfigSet, LaneRow};

pub async fn own_queue(
    cfg: &ChainCfg,
    worker: &str,
    lane: alloy::primitives::Address,
) -> Arc<OwnQueue> {
    let dir = std::env::temp_dir().join(format!(
        "scaas-door-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let store = create(
        &format!("sqlite://{}", dir.join("node.db").display()),
        "test",
    )
    .await
    .unwrap();
    let label = format!("{lane:#x}");
    let set = ConfigSet {
        chains: vec![cfg.chain_row()],
        lanes: vec![LaneRow {
            chain_key: cfg.chain_key(),
            label: label.clone(),
            account_index: 0,
            journal_max: None,
        }],
        ..Default::default()
    };
    bootstrap(store.as_ref(), &set, 1).await.unwrap();
    Arc::new(OwnQueue {
        store,
        chain_key: cfg.chain_key(),
        labels: [(worker.to_string(), label)].into(),
        mem: Default::default(),
    })
}
