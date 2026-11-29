#![allow(clippy::pedantic, clippy::nursery)]

//! Interop parity tests for commit proofs and inversion.
//!
//! Drives the official atproto fixtures from
//! `<workspace>/interop-test-files/firehose/commit-proof-fixtures.json`.
//! Each case is a tree (`keys`, every value `leafValue`), a commit on it
//! (`adds`, `dels`), the MST root before and after, and `blocksInProof`: the
//! MST nodes of the new tree that a `#commit` event must carry so a consumer
//! can invert the commit.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use proto_blue_lex_data::Cid;
use proto_blue_repo::mst::{Mst, MstOp, NoBlocks};
use proto_blue_repo::{BlockMap, MstNode, RepoOp, RepoOpAction, invert_ops};

fn read_cases() -> Vec<serde_json::Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../interop-test-files/firehose/commit-proof-fixtures.json");
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let cases: serde_json::Value = serde_json::from_str(&raw).expect("fixture is valid JSON");
    cases.as_array().expect("top-level array").clone()
}

fn strings(case: &serde_json::Value, field: &str) -> Vec<String> {
    case[field]
        .as_array()
        .unwrap_or_else(|| panic!("{field} is an array"))
        .iter()
        .map(|v| v.as_str().expect("a string").to_owned())
        .collect()
}

fn cid(case: &serde_json::Value, field: &str) -> Cid {
    case[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} is a string"))
        .parse()
        .unwrap_or_else(|e| panic!("{field} is a CID: {e}"))
}

/// The tree of exactly these keys: root CID and all node blocks.
fn eager(keys: &BTreeSet<String>, leaf: &Cid) -> (Cid, BlockMap) {
    let mut tree = MstNode::empty();
    for key in keys {
        tree = tree.add(key, leaf.clone()).unwrap();
    }
    tree.get_all_blocks().unwrap()
}

#[test]
fn commit_proof_fixtures() {
    let cases = read_cases();
    assert_eq!(cases.len(), 6, "fixture cases");
    for case in &cases {
        let name = case["comment"].as_str().expect("comment");
        let leaf = cid(case, "leafValue");
        let keys = strings(case, "keys");
        let adds = strings(case, "adds");
        let dels = strings(case, "dels");
        let root_before = cid(case, "rootBeforeCommit");
        let root_after = cid(case, "rootAfterCommit");
        let in_proof: BTreeSet<Cid> = strings(case, "blocksInProof")
            .iter()
            .map(|s| s.parse().expect("a CID"))
            .collect();

        // The tree before the commit.
        let mut before = Mst::empty();
        for key in &keys {
            before = before.add(key, leaf.clone(), &NoBlocks).unwrap();
        }
        assert_eq!(before.root_cid().unwrap(), root_before, "{name}: before");
        let before_keys: BTreeSet<String> = keys.iter().cloned().collect();
        assert_eq!(eager(&before_keys, &leaf).0, root_before, "{name}: before");

        // The commit, applied in the fixture's order and the other way round.
        let forward: Vec<MstOp> = adds
            .iter()
            .map(|key| MstOp::Add {
                key: key.clone(),
                value: leaf.clone(),
            })
            .chain(dels.iter().map(|key| MstOp::Delete { key: key.clone() }))
            .collect();
        let after = before.apply(&forward, &NoBlocks).unwrap();
        assert_eq!(after.root_cid().unwrap(), root_after, "{name}: after");
        let backward: Vec<MstOp> = forward.iter().rev().cloned().collect();
        let after = before.apply(&backward, &NoBlocks).unwrap();
        assert_eq!(after.root_cid().unwrap(), root_after, "{name}: after");

        // The new tree as stored blocks.
        let mut after_keys = before_keys.clone();
        after_keys.extend(adds.iter().cloned());
        for key in &dels {
            after_keys.remove(key);
        }
        let (root, stored) = eager(&after_keys, &leaf);
        assert_eq!(root, root_after, "{name}: after");

        // The covering proof of every key the commit touched is the
        // fixture's block set, exactly.
        let new_tree = Mst::load(root_after.clone());
        let mut proof = BlockMap::new();
        for key in adds.iter().chain(&dels) {
            proof.add_map(&new_tree.covering_proof(key, &stored).unwrap());
        }
        let ours: BTreeSet<Cid> = proof.cids().into_iter().collect();
        assert_eq!(ours, in_proof, "{name}: blocks in proof");

        // Inverting with the fixture's blocks and nothing else gives the
        // tree before the commit.
        let mut fixture_blocks = BlockMap::new();
        for c in &in_proof {
            let bytes = stored
                .get(c)
                .unwrap_or_else(|| panic!("{name}: {c} is not a node of the new tree"));
            fixture_blocks.set(c.clone(), bytes.to_vec());
        }
        let ops: Vec<RepoOp> = adds
            .iter()
            .map(|key| RepoOp {
                action: RepoOpAction::Create,
                path: key.clone(),
                cid: Some(leaf.clone()),
                prev: None,
            })
            .chain(dels.iter().map(|key| RepoOp {
                action: RepoOpAction::Delete,
                path: key.clone(),
                cid: None,
                prev: Some(leaf.clone()),
            }))
            .collect();
        let inverted = invert_ops(&root_after, &ops, &fixture_blocks)
            .unwrap_or_else(|e| panic!("{name}: inversion: {e}"));
        assert_eq!(inverted, root_before, "{name}: inversion");

        // The same with the ops the other way round.
        let reversed: Vec<RepoOp> = ops.iter().rev().cloned().collect();
        let inverted = invert_ops(&root_after, &reversed, &fixture_blocks)
            .unwrap_or_else(|e| panic!("{name}: inversion, reversed: {e}"));
        assert_eq!(inverted, root_before, "{name}: inversion, reversed");
    }
}
