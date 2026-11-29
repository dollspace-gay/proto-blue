#![cfg_attr(test, allow(clippy::pedantic, clippy::nursery))]

//! AT Protocol repository: MST, CAR files, commits, block storage.
//!
//! Implements the Merkle Search Tree (MST) used for AT Protocol repositories,
//! CAR file encoding/decoding, and block storage abstractions.
//!
//! # Examples
//!
//! ```
//! use proto_blue_repo::{MstNode, BlockMap, CidSet, blocks_to_car, read_car};
//! use proto_blue_lex_data::LexValue;
//! use proto_blue_lex_cbor::cid_for_lex;
//! use std::collections::BTreeMap;
//!
//! // Create a value and compute its CID
//! let mut map = BTreeMap::new();
//! map.insert("text".into(), LexValue::String("Hello!".into()));
//! let cid = cid_for_lex(&LexValue::Map(map)).unwrap();
//!
//! // Build an MST (immutable, copy-on-write)
//! let mst = MstNode::empty();
//! let mst = mst.add("app.bsky.feed.post/abc123", cid.clone()).unwrap();
//! assert_eq!(mst.leaves().len(), 1);
//!
//! // BlockMap for storing CID -> bytes
//! let mut blocks = BlockMap::new();
//! blocks.set(cid.clone(), vec![1, 2, 3]);
//! assert_eq!(blocks.len(), 1);
//!
//! // CidSet for tracking seen CIDs
//! let mut seen = CidSet::new();
//! seen.add(cid.clone());
//! assert!(seen.has(&cid));
//! ```

pub mod block_map;
pub mod car;
pub mod cid_set;
pub mod commit;
pub mod data_diff;
pub mod data_key;
pub mod error;
pub mod firehose;
#[cfg(feature = "firehose-client")]
pub mod firehose_client;
pub mod inversion;
pub mod mst;
pub mod proofs;
pub mod repo;
pub mod storage;
pub mod sync;

pub use block_map::BlockMap;
pub use car::{CarBlock, ReadCarOpts, blocks_to_car, read_car, read_car_opts, read_car_with_root};
pub use cid_set::CidSet;
pub use commit::{
    COMMIT_VERSION, SignedCommit, UnsignedCommit, ensure_commit_sig, sign_commit, verify_commit_sig,
};
pub use data_diff::{DataAdd, DataDelete, DataDiff, DataUpdate};
pub use data_key::{DataKey, DataKeyError, format_data_key, parse_data_key};
pub use error::RepoError;
pub use firehose::{
    AccountEvent, CommitEvent, FirehoseEvent, IdentityEvent, InfoEvent, RepoOp, RepoOpAction,
    SyncEvent, decode_event,
};
#[cfg(feature = "firehose-client")]
pub use firehose_client::Firehose;
pub use inversion::{CommitEventError, VerifiedCommit, invert_ops, verify_commit_event};
pub use mst::{Leaf, MstNode, NodeEntry};
pub use proofs::{
    RecordCidClaim, commit_proof, covering_proof, proof_for_key, proof_for_left_sibling,
    proof_for_right_sibling, verify_claims, verify_key_in_proof,
};
pub use repo::{CommitData, Repo, RepoWrite};
pub use storage::{MemoryBlockstore, RepoStorage};
pub use sync::{VerifiedDiff, VerifiedRepo, verify_diff_car, verify_repo, verify_repo_car};
