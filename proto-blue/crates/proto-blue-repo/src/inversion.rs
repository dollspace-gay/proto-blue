//! Verification of firehose `#commit` events by inversion.
//!
//! A `#commit` event carries a signed commit, the record operations it
//! claims to have made, and (since sync v1.1) `prevData`: the MST root of the
//! commit before it. A consumer can check the event on its own, without the
//! rest of the repository: undo every operation on the signed tree and the
//! result must be the tree at `prevData`. That shows the operations are
//! exactly the change between the two trees, so nothing was changed that the
//! event doesn't list, and nothing is listed that didn't change.
//!
//! [`verify_commit_event`] checks a whole event. [`invert_ops`] is the tree
//! part alone, for callers that have already checked the commit.
//!
//! The rules follow the sync specification (<https://atproto.com/specs/sync>,
//! "`#commit` Events" and "Firehose Validation Best Practices"), the
//! `com.atproto.sync.subscribeRepos` lexicon, and the atproto reference
//! implementation of this check (indigo's `atproto/repo`:
//! `VerifyCommitMessage`, `parseCommitOps`, `NormalizeOps` and `InvertOp`).

use std::collections::BTreeSet;

use proto_blue_lex_data::Cid;
use thiserror::Error;

use crate::car::read_car;
use crate::commit::{SignedCommit, ensure_commit_sig};
use crate::error::RepoError;
use crate::firehose::{CommitEvent, RepoOp, RepoOpAction};
use crate::mst::{BlockSource, Mst, deserialize_node_data, is_valid_mst_key};

/// The most layers an MST can have: a key's layer is its count of leading
/// zero bit pairs in a 256-bit hash.
const MAX_MST_LAYERS: usize = 128;

/// Why a `#commit` event failed verification.
///
/// Two variants don't say the event is wrong, only that it can't be checked:
/// [`NotInvertible`](Self::NotInvertible) (an event from before sync v1.1)
/// and [`MissingBlock`](Self::MissingBlock) (the event lacks a block the
/// check needs). Every other variant means the event is malformed or
/// contradicts itself or its signature.
#[derive(Debug, Error)]
pub enum CommitEventError {
    /// The first root of the event's CAR isn't the event's `commit`.
    #[error("the CAR's first root is {}, not the event's commit",
        .found.as_ref().map_or_else(|| "absent".to_owned(), ToString::to_string))]
    CarRoot { found: Option<Cid> },
    /// The event doesn't hold a block the check needs: the commit, an MST
    /// node on the path of an operation, or a created or updated record.
    #[error("block {0} is not in the event")]
    MissingBlock(Cid),
    /// The event's `repo` isn't the DID in the signed commit.
    #[error("event is for {event}, but its commit is for {commit}")]
    DidMismatch { event: String, commit: String },
    /// The event's `rev` isn't the revision in the signed commit.
    #[error("event has rev {event}, but its commit has rev {commit}")]
    RevMismatch { event: String, commit: String },
    /// The commit isn't signed by the given key.
    #[error("invalid signature on commit")]
    InvalidSignature,
    /// The event has no `prevData`, so there is nothing to invert to.
    #[error("event has no prevData, so it can't be verified by inversion")]
    NotInvertible,
    /// An operation is malformed.
    #[error("invalid op on {path}: {reason}")]
    InvalidOp { path: String, reason: &'static str },
    /// An update or delete has no `prev`, so it can't be undone.
    #[error("op on {path} has no prev")]
    MissingPrev { path: String },
    /// Two operations name the same path.
    #[error("more than one op on {0}")]
    DuplicatePath(String),
    /// A create or update names a record CID, but the signed tree holds
    /// `found` at that path (`None`: nothing).
    #[error("op on {path} doesn't match the tree, which has {}",
        .found.as_ref().map_or_else(|| "no record there".to_owned(), ToString::to_string))]
    RecordMismatch { path: String, found: Option<Cid> },
    /// A delete names a path the signed tree still holds.
    #[error("{path} is deleted by an op but still in the tree")]
    DeletedRecordPresent { path: String },
    /// Undoing the operations gave a tree other than the one at `prevData`:
    /// the operations aren't the change this commit made. A missing or
    /// surplus operation and a wrong `prev` all end here.
    #[error("undoing the ops gives tree {computed}, not prevData {expected}")]
    PrevDataMismatch { expected: Cid, computed: Cid },
    /// The event's CAR, commit or MST nodes are malformed, or the signature
    /// or the signing key can't be parsed.
    #[error(transparent)]
    Repo(RepoError),
}

impl From<RepoError> for CommitEventError {
    fn from(e: RepoError) -> Self {
        match e {
            RepoError::MissingBlock(cid) => Self::MissingBlock(cid),
            RepoError::InvalidSignature => Self::InvalidSignature,
            e => Self::Repo(e),
        }
    }
}

/// A `#commit` event that passed [`verify_commit_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCommit {
    /// CID of the signed commit.
    pub commit: Cid,
    /// The commit's revision.
    pub rev: String,
    /// MST root of the commit: the tree the signature covers.
    pub data: Cid,
    /// MST root the operations were applied to.
    pub prev_data: Cid,
}

/// Verifies a firehose `#commit` event by inversion, using only the event
/// and the account's signing key (a `did:key`).
///
/// On success, all of this holds:
///
/// - The first root of the event's CAR is `event.commit`, and that block is
///   a v3 commit for `event.repo` at `event.rev`, signed by `signing_key`
///   (strict: low-S, 64-byte compact, as [`ensure_commit_sig`]).
/// - Each operation is well formed, and no two name the same path.
/// - In the signed tree, every created or updated path holds the operation's
///   `cid`, and every deleted path is absent.
/// - Undoing every operation on the signed tree gives the tree whose root is
///   `event.prev_data`. So the operations are exactly the difference between
///   that tree and the signed one.
/// - The block of every created or updated record is in the event.
///
/// Only blocks from the event are read. One that is needed and absent fails
/// with [`CommitEventError::MissingBlock`], which names it.
///
/// What this does not show:
///
/// - That `prev_data` is the tree the consumer last saw for this repository.
///   An event is checked on its own. The caller chains events: `prev_data`
///   (returned in [`VerifiedCommit`]) must equal the `data` of the commit it
///   holds for `event.since`, and `rev` must be later than that commit's.
/// - That `signing_key` is the account's current key. The caller resolves it.
/// - Anything about record contents: blocks are checked against their CIDs,
///   records are not decoded or validated.
///
/// An event with no `prev_data` fails with
/// [`CommitEventError::NotInvertible`] once its commit and signature have
/// passed. Events from before sync v1.1 look like this, and a caller may
/// treat them as unverifiable rather than invalid.
///
/// `too_big` and `rebase` are deprecated and are ignored, as the
/// specification asks of consumers ("Producers should always set it to
/// `false`, and consumers should ignore it"). A `too_big` event leaves out
/// the data this check reads, so it fails as
/// [`NotInvertible`](CommitEventError::NotInvertible) or
/// [`MissingBlock`](CommitEventError::MissingBlock) like any other event
/// that leaves it out. `since`, `blobs`, `seq` and `time` aren't read, and
/// the specification's size limits (2,000,000 bytes of `blocks`, 200 ops)
/// aren't enforced here.
///
/// The order of `event.ops` doesn't matter: see [`invert_ops`].
pub fn verify_commit_event(
    event: &CommitEvent,
    signing_key: &str,
) -> Result<VerifiedCommit, CommitEventError> {
    // The specification, on `blocks`: "The commit object must always be
    // included, and the CAR header must indicate the commit block as the
    // first 'root'." On `rev`: "Must match the `rev` in the commit block
    // itself." `read_car` checks every block against its CID.
    let (roots, blocks) = read_car(&event.blocks)?;
    if roots.first() != Some(&event.commit) {
        return Err(CommitEventError::CarRoot {
            found: roots.into_iter().next(),
        });
    }
    let bytes = blocks
        .get(&event.commit)
        .ok_or_else(|| CommitEventError::MissingBlock(event.commit.clone()))?;
    let commit = SignedCommit::from_lex_value(
        &proto_blue_lex_cbor::decode(bytes).map_err(RepoError::from)?,
    )?;
    if commit.did != event.repo {
        return Err(CommitEventError::DidMismatch {
            event: event.repo.clone(),
            commit: commit.did,
        });
    }
    if commit.rev != event.rev {
        return Err(CommitEventError::RevMismatch {
            event: event.rev.clone(),
            commit: commit.rev,
        });
    }
    ensure_commit_sig(&commit, signing_key)?;

    let Some(prev_data) = &event.prev_data else {
        return Err(CommitEventError::NotInvertible);
    };
    let computed = invert_ops(&commit.data, &event.ops, &blocks)?;
    if computed != *prev_data {
        return Err(CommitEventError::PrevDataMismatch {
            expected: prev_data.clone(),
            computed,
        });
    }

    // The reference reads each created or updated record out of the event.
    // Checked last, so an event that is wrong is reported as wrong rather
    // than as incomplete.
    for op in event.ops.iter().filter(|op| !is_noop_update(op)) {
        if let Some(cid) = &op.cid
            && !blocks.has(cid)
        {
            return Err(CommitEventError::MissingBlock(cid.clone()));
        }
    }

    Ok(VerifiedCommit {
        commit: event.commit.clone(),
        rev: commit.rev,
        data: commit.data,
        prev_data: computed,
    })
}

/// Checks `ops` against the tree rooted at `data` and undoes them, returning
/// the root of the tree they were applied to.
///
/// This is the tree part of [`verify_commit_event`]: operations are well
/// formed and name distinct paths; every created or updated path holds its
/// `cid` in the tree and every deleted path is absent; then each operation
/// is undone (a create is deleted, an update is set back to `prev`, a delete
/// is added back with `prev`). The caller compares the result with the root
/// it expects. `blocks` is the only source of MST nodes; a node it lacks
/// fails with [`CommitEventError::MissingBlock`].
///
/// The order of `ops` doesn't matter. Paths are distinct, so the operations
/// don't interact, and an MST's shape depends only on its contents. They are
/// undone in the reference implementation's order (`NormalizeOps`): deletes
/// first, then the rest, each group by path. A producer that includes, for
/// every path it touched, the blocks [`Mst::covering_proof`] gives on the new
/// tree has included enough for this order.
pub fn invert_ops(
    data: &Cid,
    ops: &[RepoOp],
    blocks: &dyn BlockSource,
) -> Result<Cid, CommitEventError> {
    let mut paths = BTreeSet::new();
    for op in ops {
        check_op(op)?;
        if !paths.insert(op.path.as_str()) {
            return Err(CommitEventError::DuplicatePath(op.path.clone()));
        }
    }
    ensure_bounded_top(data, blocks)?;

    // Forward: the signed tree holds what the ops say it does.
    let mut tree = Mst::load(data.clone());
    for op in ops {
        let found = tree.get(&op.path, blocks)?;
        match op.action {
            RepoOpAction::Create | RepoOpAction::Update => {
                if found != op.cid {
                    return Err(CommitEventError::RecordMismatch {
                        path: op.path.clone(),
                        found,
                    });
                }
            }
            RepoOpAction::Delete => {
                if found.is_some() {
                    return Err(CommitEventError::DeletedRecordPresent {
                        path: op.path.clone(),
                    });
                }
            }
        }
    }

    // Backward: undo each op.
    let mut ordered: Vec<&RepoOp> = ops.iter().collect();
    ordered.sort_by_key(|&op| (op.action != RepoOpAction::Delete, op.path.as_str()));
    for op in ordered {
        if is_noop_update(op) {
            continue;
        }
        tree = match (op.action, &op.prev) {
            (RepoOpAction::Create, _) => tree.delete(&op.path, blocks)?,
            (RepoOpAction::Update, Some(prev)) => tree.update(&op.path, prev.clone(), blocks)?,
            (RepoOpAction::Delete, Some(prev)) => tree.add(&op.path, prev.clone(), blocks)?,
            // `check_op` has required `prev` on updates and deletes.
            (RepoOpAction::Update | RepoOpAction::Delete, None) => {
                return Err(CommitEventError::MissingPrev {
                    path: op.path.clone(),
                });
            }
        };
    }
    Ok(tree.root_cid()?)
}

/// The shape of one operation.
///
/// The lexicon, on `repoOp.cid`: "For creates and updates, the new record
/// CID. For deletions, null." On `repoOp.prev`: "For updates and deletes,
/// the previous record CID (required for inductive firehose). For creations,
/// field should not be defined." The reference (`parseCommitOps`) enforces
/// exactly that. An update whose `cid` equals its `prev` is allowed: the
/// reference doesn't count it as an operation (`IsUpdate`), and hosts do
/// emit them when a record is rewritten unchanged. See [`is_noop_update`].
/// An update whose `cid` equals its `prev`: the record was rewritten with
/// the same content. The tree is unchanged at its path, so it has nothing to
/// undo and no new record to carry. It is still checked against the signed
/// tree like any update.
fn is_noop_update(op: &RepoOp) -> bool {
    op.action == RepoOpAction::Update && op.cid.is_some() && op.cid == op.prev
}

fn check_op(op: &RepoOp) -> Result<(), CommitEventError> {
    let invalid = |reason| {
        Err(CommitEventError::InvalidOp {
            path: op.path.clone(),
            reason,
        })
    };
    let missing_prev = || {
        Err(CommitEventError::MissingPrev {
            path: op.path.clone(),
        })
    };
    if !is_valid_mst_key(&op.path) {
        return invalid("not a valid record path");
    }
    match (op.action, &op.cid, &op.prev) {
        (RepoOpAction::Create, Some(_), None) => Ok(()),
        (RepoOpAction::Create, None, _) => invalid("create without a cid"),
        (RepoOpAction::Create, _, Some(_)) => invalid("create with a prev"),
        (RepoOpAction::Update, Some(_), Some(_)) => Ok(()),
        (RepoOpAction::Update, None, _) => invalid("update without a cid"),
        (RepoOpAction::Delete, None, Some(_)) => Ok(()),
        (RepoOpAction::Delete, Some(_), _) => invalid("delete with a cid"),
        (RepoOpAction::Update | RepoOpAction::Delete, _, None) => missing_prev(),
    }
}

/// Rejects a tree topped by a run of nodes with no keys that is longer than
/// any tree can be deep.
///
/// A keyless node's layer is only known from the node under it, so loading
/// one recurses down the run. A canonical root always has a key, but these
/// blocks come from the network, and an unbounded run would exhaust the
/// stack. Below the first node with a key, depth is bounded by its layer.
fn ensure_bounded_top(data: &Cid, blocks: &dyn BlockSource) -> Result<(), RepoError> {
    let mut cid = data.clone();
    for _ in 0..=MAX_MST_LAYERS {
        let Some(bytes) = blocks.get_block(&cid) else {
            return Ok(());
        };
        let node = deserialize_node_data(&proto_blue_lex_cbor::decode(bytes)?)?;
        match node.left {
            Some(left) if node.entries.is_empty() => cid = left,
            _ => return Ok(()),
        }
    }
    Err(RepoError::InvalidMst(format!(
        "more than {MAX_MST_LAYERS} keyless nodes at the top of the tree"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_map::BlockMap;
    use crate::car::blocks_to_car;
    use crate::commit::{UnsignedCommit, sign_commit};
    use crate::mst::{MstNode, NodeData, serialize_node_data};
    use proto_blue_crypto::{K256Keypair, Keypair};
    use proto_blue_lex_data::LexValue;
    use std::collections::BTreeMap;

    const DID: &str = "did:plc:testrepo";
    const REV: &str = "3jzfcijpj2z2a";

    type Records = BTreeMap<String, Cid>;

    fn record(text: &str) -> LexValue {
        LexValue::String(text.into())
    }

    fn cid_of(text: &str) -> Cid {
        proto_blue_lex_cbor::cid_for_lex(&record(text)).unwrap()
    }

    fn key(i: u64) -> String {
        format!("app.bsky.feed.post/3m{i:011}")
    }

    /// `n` records, enough of them for a tree several layers deep.
    fn base(n: u64) -> Records {
        (0..n)
            .map(|i| (key(i * 31 % 50_021), cid_of(&format!("v{i}"))))
            .collect()
    }

    /// The tree of exactly these records: root CID and all node blocks.
    fn tree(records: &Records) -> (Cid, BlockMap) {
        let mut t = MstNode::empty();
        for (k, v) in records {
            t = t.add(k, v.clone()).unwrap();
        }
        t.get_all_blocks().unwrap()
    }

    fn root(records: &Records) -> Cid {
        tree(records).0
    }

    /// A small deterministic PRNG, so failures reproduce.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    enum Write {
        Create(String, &'static str),
        Update(String, &'static str),
        Delete(String),
    }

    impl Write {
        fn key(&self) -> &str {
            match self {
                Self::Create(k, _) | Self::Update(k, _) | Self::Delete(k) => k,
            }
        }
    }

    /// Everything a commit event is made of, before signing.
    struct Parts {
        did: String,
        rev: String,
        data: Cid,
        /// MST nodes and records, without the commit.
        blocks: BlockMap,
        ops: Vec<RepoOp>,
        prev_data: Option<Cid>,
        /// Every node of the new tree, to draw further proofs from.
        new_tree: BlockMap,
    }

    impl Parts {
        /// Adds the proof blocks for `key`, as if it had been written.
        fn cover(&mut self, key: &str) {
            let proof = Mst::load(self.data.clone())
                .covering_proof(key, &self.new_tree)
                .unwrap();
            self.blocks.add_map(&proof);
        }
    }

    /// What a correct producer emits for `writes` applied to `before`: ops
    /// with their `prev`, `prevData`, and as blocks the covering proof of
    /// every written key on the new tree plus the new records.
    fn event_parts(before: &Records, writes: &[Write]) -> (Parts, Records) {
        let mut after = before.clone();
        let mut ops = Vec::new();
        let mut blocks = BlockMap::new();
        for w in writes {
            let (action, cid, prev) = match w {
                Write::Create(k, text) => {
                    let cid = blocks.add_value(&record(text)).unwrap();
                    assert!(after.insert(k.clone(), cid.clone()).is_none());
                    (RepoOpAction::Create, Some(cid), None)
                }
                Write::Update(k, text) => {
                    let cid = blocks.add_value(&record(text)).unwrap();
                    let prev = after.insert(k.clone(), cid.clone()).unwrap();
                    (RepoOpAction::Update, Some(cid), Some(prev))
                }
                Write::Delete(k) => {
                    let prev = after.remove(k).unwrap();
                    (RepoOpAction::Delete, None, Some(prev))
                }
            };
            ops.push(RepoOp {
                action,
                path: w.key().to_owned(),
                cid,
                prev,
            });
        }
        let (data, new_tree) = tree(&after);
        let mut parts = Parts {
            did: DID.into(),
            rev: REV.into(),
            data,
            blocks,
            ops,
            prev_data: Some(root(before)),
            new_tree,
        };
        for w in writes {
            parts.cover(w.key());
        }
        (parts, after)
    }

    /// Signs the commit and wraps everything up as the decoded event.
    fn seal(parts: &Parts, kp: &K256Keypair) -> CommitEvent {
        let unsigned = UnsignedCommit::new(
            parts.did.clone(),
            parts.data.clone(),
            parts.rev.clone(),
            None,
        );
        let signed = sign_commit(&unsigned, kp).unwrap();
        let commit = signed.cid().unwrap();
        let mut blocks = parts.blocks.clone();
        blocks.set(commit.clone(), signed.to_cbor().unwrap());
        CommitEvent {
            seq: 1,
            rebase: false,
            too_big: false,
            repo: parts.did.clone(),
            commit: commit.clone(),
            rev: parts.rev.clone(),
            since: None,
            blocks: blocks_to_car(Some(&commit), &blocks).unwrap(),
            ops: parts.ops.clone(),
            blobs: Vec::new(),
            prev_data: parts.prev_data.clone(),
            time: "2025-01-01T00:00:00Z".into(),
        }
    }

    /// Seals and verifies with the signing key.
    fn check(parts: &Parts) -> Result<VerifiedCommit, CommitEventError> {
        let kp = K256Keypair::generate();
        verify_commit_event(&seal(parts, &kp), &kp.did())
    }

    fn create(k: &str, text: &'static str) -> Write {
        Write::Create(k.into(), text)
    }
    fn update(k: &str, text: &'static str) -> Write {
        Write::Update(k.into(), text)
    }
    fn delete(k: &str) -> Write {
        Write::Delete(k.into())
    }

    /// A key of `records`, by position.
    fn nth(records: &Records, n: usize) -> String {
        records.keys().nth(n).unwrap().clone()
    }

    /// A key that isn't in `base`.
    fn fresh(i: u64) -> String {
        key(60_000 + i)
    }

    // ── events that verify ──

    #[test]
    fn a_create_verifies_and_reports_the_commit() {
        let before = base(300);
        let (parts, after) = event_parts(&before, &[create(&fresh(1), "new")]);
        let kp = K256Keypair::generate();
        let event = seal(&parts, &kp);
        let verified = verify_commit_event(&event, &kp.did()).unwrap();
        assert_eq!(
            verified,
            VerifiedCommit {
                commit: event.commit.clone(),
                rev: REV.into(),
                data: root(&after),
                prev_data: root(&before),
            }
        );
    }

    #[test]
    fn an_update_verifies() {
        let before = base(300);
        let (parts, _) = event_parts(&before, &[update(&nth(&before, 150), "changed")]);
        check(&parts).unwrap();
    }

    /// An update to the same CID: a record rewritten unchanged. The event
    /// carries no record block for it, as the record didn't change.
    fn noop_update(path: &str, cid: &Cid) -> RepoOp {
        RepoOp {
            action: RepoOpAction::Update,
            path: path.to_owned(),
            cid: Some(cid.clone()),
            prev: Some(cid.clone()),
        }
    }

    #[test]
    fn an_update_to_the_same_cid_verifies() {
        let before = base(300);
        let k = nth(&before, 150);
        let unchanged = before[&k].clone();

        // On its own: the tree didn't change.
        let (mut alone, _) = event_parts(&before, &[]);
        alone.ops.push(noop_update(&k, &unchanged));
        alone.cover(&k);
        assert!(!alone.blocks.has(&unchanged));
        check(&alone).unwrap();

        // Next to ops that did change it.
        let (mut mixed, _) = event_parts(
            &before,
            &[
                create(&fresh(1), "new"),
                update(&nth(&before, 10), "changed"),
            ],
        );
        mixed.ops.push(noop_update(&k, &unchanged));
        mixed.cover(&k);
        check(&mixed).unwrap();
        mixed.ops.reverse();
        check(&mixed).unwrap();
    }

    #[test]
    fn an_update_to_the_same_cid_is_still_checked_against_the_tree() {
        let before = base(300);
        let k = nth(&before, 150);
        let (mut parts, _) = event_parts(&before, &[]);
        parts.ops.push(noop_update(&k, &cid_of("not its value")));
        parts.cover(&k);
        assert!(matches!(
            check(&parts),
            Err(CommitEventError::RecordMismatch { path, found })
                if path == k && found == Some(before[&k].clone())
        ));
    }

    #[test]
    fn a_delete_verifies() {
        let before = base(300);
        let (parts, _) = event_parts(&before, &[delete(&nth(&before, 150))]);
        check(&parts).unwrap();
    }

    #[test]
    fn a_mix_of_ops_verifies_in_any_order() {
        let before = base(300);
        let writes = [
            create(&fresh(1), "a"),
            delete(&nth(&before, 10)),
            update(&nth(&before, 11), "b"),
            create(&fresh(2), "c"),
            delete(&nth(&before, 299)),
            update(&nth(&before, 0), "d"),
        ];
        let (mut parts, _) = event_parts(&before, &writes);
        check(&parts).unwrap();
        parts.ops.reverse();
        check(&parts).unwrap();
        parts.ops.rotate_left(2);
        check(&parts).unwrap();
    }

    #[test]
    fn the_first_and_the_last_record_of_a_repo_verify() {
        let empty = Records::new();
        let k = fresh(1);
        let (first, one) = event_parts(&empty, &[create(&k, "only")]);
        assert_eq!(first.prev_data, Some(Mst::empty().root_cid().unwrap()));
        check(&first).unwrap();

        let (last, none) = event_parts(&one, &[delete(&k)]);
        assert!(none.is_empty());
        assert_eq!(last.data, Mst::empty().root_cid().unwrap());
        check(&last).unwrap();
    }

    #[test]
    fn a_commit_with_no_ops_verifies_when_the_tree_is_unchanged() {
        let before = base(50);
        let (mut parts, _) = event_parts(&before, &[]);
        check(&parts).unwrap();

        // No ops, but the tree did change.
        let mut other = before.clone();
        other.insert(fresh(1), cid_of("x"));
        parts.prev_data = Some(root(&other));
        assert!(matches!(
            check(&parts),
            Err(CommitEventError::PrevDataMismatch { .. })
        ));
    }

    #[test]
    fn the_deprecated_flags_change_nothing() {
        let before = base(50);
        let (parts, _) = event_parts(&before, &[create(&fresh(1), "new")]);
        let kp = K256Keypair::generate();
        let mut event = seal(&parts, &kp);
        event.too_big = true;
        event.rebase = true;
        verify_commit_event(&event, &kp.did()).unwrap();
    }

    /// Random batches against a tree deep enough that creates split nodes
    /// and deletes merge them. Each event verifies with its ops in the order
    /// given and reversed, and stops verifying when any one op is left out.
    #[test]
    fn random_batches_on_a_deep_tree_verify() {
        const TEXTS: [&str; 4] = ["p", "q", "r", "s"];
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let mut records = base(300);
        let kp = K256Keypair::generate();
        for round in 0..40 {
            let mut writes = Vec::new();
            let mut touched = BTreeSet::new();
            for _ in 0..(1 + rng.below(8)) {
                let existing = nth(&records, rng.below(records.len()));
                let text = TEXTS[rng.below(TEXTS.len())];
                let write = match rng.below(3) {
                    0 => create(&key(rng.next() % 50_021), text),
                    1 if records[&existing] != cid_of(text) => update(&existing, text),
                    1 => continue,
                    _ => delete(&existing),
                };
                let is_create = matches!(write, Write::Create(..));
                if is_create == records.contains_key(write.key())
                    || !touched.insert(write.key().to_owned())
                {
                    continue;
                }
                writes.push(write);
            }
            let (mut parts, after) = event_parts(&records, &writes);
            let event = seal(&parts, &kp);
            let verified = verify_commit_event(&event, &kp.did())
                .unwrap_or_else(|e| panic!("round {round}: {e}"));
            assert_eq!(verified.prev_data, root(&records), "round {round}");
            assert_eq!(verified.data, root(&after), "round {round}");

            parts.ops.reverse();
            verify_commit_event(&seal(&parts, &kp), &kp.did())
                .unwrap_or_else(|e| panic!("round {round}, reversed: {e}"));

            if !parts.ops.is_empty() {
                parts.ops.remove(rng.below(parts.ops.len()));
                let err = verify_commit_event(&seal(&parts, &kp), &kp.did()).unwrap_err();
                assert!(
                    matches!(err, CommitEventError::PrevDataMismatch { .. }),
                    "round {round}, an op left out: {err}"
                );
            }
            records = after;
        }
    }

    // ── the commit ──

    #[test]
    fn a_commit_signed_by_another_key_is_rejected() {
        let (parts, _) = event_parts(&base(50), &[create(&fresh(1), "new")]);
        let event = seal(&parts, &K256Keypair::generate());
        let other = K256Keypair::generate();
        assert!(matches!(
            verify_commit_event(&event, &other.did()),
            Err(CommitEventError::InvalidSignature)
        ));
    }

    #[test]
    fn an_event_for_another_repo_is_rejected() {
        let (parts, _) = event_parts(&base(50), &[create(&fresh(1), "new")]);
        let kp = K256Keypair::generate();
        let mut event = seal(&parts, &kp);
        event.repo = "did:plc:someoneelse".into();
        match verify_commit_event(&event, &kp.did()) {
            Err(CommitEventError::DidMismatch { event, commit }) => {
                assert_eq!(event, "did:plc:someoneelse");
                assert_eq!(commit, DID);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_event_with_another_rev_is_rejected() {
        let (parts, _) = event_parts(&base(50), &[create(&fresh(1), "new")]);
        let kp = K256Keypair::generate();
        let mut event = seal(&parts, &kp);
        event.rev = "3jzfcijpj2z2b".into();
        match verify_commit_event(&event, &kp.did()) {
            Err(CommitEventError::RevMismatch { event, commit }) => {
                assert_eq!(event, "3jzfcijpj2z2b");
                assert_eq!(commit, REV);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_car_whose_root_is_not_the_commit_is_rejected() {
        let (parts, _) = event_parts(&base(50), &[create(&fresh(1), "new")]);
        let kp = K256Keypair::generate();
        let event = seal(&parts, &kp);
        let (_, blocks) = read_car(&event.blocks).unwrap();

        // The root is some other block of the event.
        let mut wrong_root = event.clone();
        wrong_root.blocks = blocks_to_car(Some(&parts.data), &blocks).unwrap();
        match verify_commit_event(&wrong_root, &kp.did()) {
            Err(CommitEventError::CarRoot { found }) => assert_eq!(found, Some(parts.data.clone())),
            other => panic!("{other:?}"),
        }

        // No root at all.
        let mut no_root = event.clone();
        no_root.blocks = blocks_to_car(None, &blocks).unwrap();
        match verify_commit_event(&no_root, &kp.did()) {
            Err(CommitEventError::CarRoot { found }) => assert_eq!(found, None),
            other => panic!("{other:?}"),
        }

        // The CAR is right, the event names another commit.
        let mut wrong_commit = event.clone();
        wrong_commit.commit = cid_of("not the commit");
        match verify_commit_event(&wrong_commit, &kp.did()) {
            Err(CommitEventError::CarRoot { found }) => assert_eq!(found, Some(event.commit)),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_car_without_the_commit_block_names_it() {
        let (parts, _) = event_parts(&base(50), &[create(&fresh(1), "new")]);
        let kp = K256Keypair::generate();
        let mut event = seal(&parts, &kp);
        event.blocks = blocks_to_car(Some(&event.commit), &parts.blocks).unwrap();
        match verify_commit_event(&event, &kp.did()) {
            Err(CommitEventError::MissingBlock(cid)) => assert_eq!(cid, event.commit),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_block_that_does_not_match_its_cid_is_rejected() {
        let (parts, _) = event_parts(&base(50), &[create(&fresh(1), "new")]);
        let kp = K256Keypair::generate();
        let mut event = seal(&parts, &kp);
        *event.blocks.last_mut().unwrap() ^= 0xff;
        assert!(matches!(
            verify_commit_event(&event, &kp.did()),
            Err(CommitEventError::Repo(RepoError::CidMismatch { .. }))
        ));
    }

    // ── prevData ──

    #[test]
    fn an_event_without_prev_data_is_not_invertible() {
        let (mut parts, _) = event_parts(&base(50), &[create(&fresh(1), "new")]);
        parts.prev_data = None;
        assert!(matches!(
            check(&parts),
            Err(CommitEventError::NotInvertible)
        ));

        // A legacy event's ops have no `prev` either; still not invertible,
        // rather than invalid.
        let before = base(50);
        let (mut legacy, _) = event_parts(&before, &[delete(&nth(&before, 3))]);
        legacy.prev_data = None;
        legacy.ops[0].prev = None;
        assert!(matches!(
            check(&legacy),
            Err(CommitEventError::NotInvertible)
        ));

        // Its commit and signature are checked all the same.
        let event = seal(&legacy, &K256Keypair::generate());
        assert!(matches!(
            verify_commit_event(&event, &K256Keypair::generate().did()),
            Err(CommitEventError::InvalidSignature)
        ));
    }

    #[test]
    fn a_wrong_prev_data_is_rejected() {
        let before = base(300);
        let (mut parts, _) = event_parts(&before, &[create(&fresh(1), "new")]);
        let wrong = cid_of("some other tree");
        parts.prev_data = Some(wrong.clone());
        match check(&parts) {
            Err(CommitEventError::PrevDataMismatch { expected, computed }) => {
                assert_eq!(expected, wrong);
                assert_eq!(computed, root(&before));
            }
            other => panic!("{other:?}"),
        }
    }

    // ── ops against the signed tree ──

    #[test]
    fn an_op_whose_cid_is_not_in_the_tree_is_rejected() {
        let before = base(300);
        let k = fresh(1);
        let existing = nth(&before, 7);

        // A create and an update naming a CID the tree doesn't hold there.
        for write in [create(&k, "new"), update(&existing, "new")] {
            let (mut parts, _) = event_parts(&before, &[write]);
            let path = parts.ops[0].path.clone();
            parts.ops[0].cid = Some(cid_of("something else"));
            match check(&parts) {
                Err(CommitEventError::RecordMismatch { path: p, found }) => {
                    assert_eq!(p, path);
                    assert_eq!(found, Some(cid_of("new")));
                }
                other => panic!("{other:?}"),
            }
        }

        // A create of a path the tree doesn't hold at all.
        let (mut parts, _) = event_parts(&before, &[create(&k, "new")]);
        let absent = fresh(2);
        parts.cover(&absent);
        parts.ops[0].path.clone_from(&absent);
        match check(&parts) {
            Err(CommitEventError::RecordMismatch { path, found }) => {
                assert_eq!(path, absent);
                assert_eq!(found, None);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_delete_of_a_record_still_in_the_tree_is_rejected() {
        let before = base(300);
        let (mut parts, _) = event_parts(&before, &[delete(&nth(&before, 7))]);
        let kept = nth(&before, 8);
        parts.cover(&kept);
        parts.ops[0].path.clone_from(&kept);
        match check(&parts) {
            Err(CommitEventError::DeletedRecordPresent { path }) => assert_eq!(path, kept),
            other => panic!("{other:?}"),
        }
    }

    /// The tree changed more than the ops say: undoing them stops short of
    /// `prevData`, at exactly the tree that still has the unlisted change.
    #[test]
    fn a_missing_op_is_rejected() {
        let before = base(300);
        let (a, b, c) = (fresh(1), nth(&before, 20), nth(&before, 200));
        let writes = [create(&a, "new"), update(&b, "changed"), delete(&c)];
        for left_out in 0..writes.len() {
            let (mut parts, after) = event_parts(&before, &writes);
            let op = parts.ops.remove(left_out);

            // `before`, with the unlisted change still applied.
            let mut expected = before.clone();
            match after.get(&op.path) {
                Some(v) => expected.insert(op.path.clone(), v.clone()),
                None => expected.remove(&op.path),
            };
            match check(&parts) {
                Err(CommitEventError::PrevDataMismatch {
                    expected: e,
                    computed,
                }) => {
                    assert_eq!(e, root(&before));
                    assert_eq!(computed, root(&expected), "op {left_out} left out");
                }
                other => panic!("op {left_out} left out: {other:?}"),
            }
        }
    }

    /// The ops say more than the tree changed. Each surplus op agrees with
    /// the signed tree, and its blocks are there, so only inversion tells.
    #[test]
    fn an_extra_op_is_rejected() {
        let before = base(300);
        let unchanged = nth(&before, 100);
        let never = fresh(2);
        let surplus = [
            // A create of a record that was already there.
            RepoOp {
                action: RepoOpAction::Create,
                path: unchanged.clone(),
                cid: Some(before[&unchanged].clone()),
                prev: None,
            },
            // An update of a record that didn't change.
            RepoOp {
                action: RepoOpAction::Update,
                path: unchanged.clone(),
                cid: Some(before[&unchanged].clone()),
                prev: Some(cid_of("never its value")),
            },
            // A delete of a record that never existed.
            RepoOp {
                action: RepoOpAction::Delete,
                path: never.clone(),
                cid: None,
                prev: Some(cid_of("never there")),
            },
        ];
        for extra in surplus {
            let (mut parts, _) = event_parts(&before, &[create(&fresh(1), "new")]);
            parts.cover(&extra.path);

            // `before`, with the surplus op undone on top.
            let mut expected = before.clone();
            match &extra.prev {
                Some(prev) => expected.insert(extra.path.clone(), prev.clone()),
                None => expected.remove(&extra.path),
            };
            let action = extra.action;
            parts.ops.push(extra);
            match check(&parts) {
                Err(CommitEventError::PrevDataMismatch {
                    expected: e,
                    computed,
                }) => {
                    assert_eq!(e, root(&before));
                    assert_eq!(computed, root(&expected), "surplus {action:?}");
                }
                other => panic!("surplus {action:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_wrong_prev_is_rejected() {
        let before = base(300);
        let k = nth(&before, 42);
        let wrong = cid_of("not the previous record");
        for write in [update(&k, "changed"), delete(&k)] {
            let (mut parts, _) = event_parts(&before, &[write]);
            parts.ops[0].prev = Some(wrong.clone());

            let mut expected = before.clone();
            expected.insert(k.clone(), wrong.clone());
            match check(&parts) {
                Err(CommitEventError::PrevDataMismatch {
                    expected: e,
                    computed,
                }) => {
                    assert_eq!(e, root(&before));
                    assert_eq!(computed, root(&expected));
                }
                other => panic!("{other:?}"),
            }
        }
    }

    // ── the shape of ops ──

    #[test]
    fn two_ops_on_one_path_are_rejected() {
        let before = base(50);
        let k = fresh(1);
        let (mut parts, _) = event_parts(&before, &[create(&k, "new")]);
        let again = parts.ops[0].clone();
        parts.ops.push(again);
        match check(&parts) {
            Err(CommitEventError::DuplicatePath(path)) => assert_eq!(path, k),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_update_or_delete_without_prev_is_rejected() {
        let before = base(50);
        let k = nth(&before, 5);
        for write in [update(&k, "changed"), delete(&k)] {
            let (mut parts, _) = event_parts(&before, &[write]);
            parts.ops[0].prev = None;
            match check(&parts) {
                Err(CommitEventError::MissingPrev { path }) => assert_eq!(path, k),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn malformed_ops_are_rejected() {
        let before = base(50);
        let existing = nth(&before, 5);
        let some = || Some(cid_of("x"));
        let cases = [
            (
                RepoOpAction::Create,
                fresh(1),
                None,
                None,
                "create without a cid",
            ),
            (
                RepoOpAction::Create,
                fresh(1),
                some(),
                some(),
                "create with a prev",
            ),
            (
                RepoOpAction::Update,
                existing.clone(),
                None,
                some(),
                "update without a cid",
            ),
            (
                RepoOpAction::Delete,
                existing.clone(),
                some(),
                some(),
                "delete with a cid",
            ),
            (
                RepoOpAction::Create,
                "no-slash".into(),
                some(),
                None,
                "not a valid record path",
            ),
            (
                RepoOpAction::Create,
                "a/b/c".into(),
                some(),
                None,
                "not a valid record path",
            ),
            (
                RepoOpAction::Create,
                "coll/sp ace".into(),
                some(),
                None,
                "not a valid record path",
            ),
        ];
        for (action, path, cid, prev, why) in cases {
            let (mut parts, _) = event_parts(&before, &[create(&fresh(9), "new")]);
            parts.ops.push(RepoOp {
                action,
                path: path.clone(),
                cid,
                prev,
            });
            match check(&parts) {
                Err(CommitEventError::InvalidOp { path: p, reason }) => {
                    assert_eq!(p, path);
                    assert_eq!(reason, why);
                }
                other => panic!("{why}: {other:?}"),
            }
        }
    }

    // ── blocks ──

    /// Leave out any one block. The event either still verifies (the block
    /// was more than this check reads) or fails naming exactly that block,
    /// never as a mismatch.
    #[test]
    fn a_missing_block_is_named() {
        let before = base(300);
        let writes = [
            create(&fresh(1), "new"),
            update(&nth(&before, 20), "changed"),
            delete(&nth(&before, 200)),
        ];
        let (full, _) = event_parts(&before, &writes);
        check(&full).unwrap();

        let mut needed = Vec::new();
        for cid in full.blocks.cids() {
            let (mut parts, _) = event_parts(&before, &writes);
            parts.blocks.delete(&cid);
            match check(&parts) {
                Ok(_) => {}
                Err(CommitEventError::MissingBlock(missing)) => {
                    assert_eq!(missing, cid);
                    needed.push(cid);
                }
                Err(other) => panic!("without {cid}: {other}"),
            }
        }
        // The root, at least one node under it, and both new records.
        assert!(needed.contains(&full.data));
        assert!(needed.contains(&cid_of("new")));
        assert!(needed.contains(&cid_of("changed")));
        assert!(needed.len() >= 4, "{} blocks needed", needed.len());
    }

    /// With nothing but the commit, the first block wanted is the tree root.
    #[test]
    fn an_event_with_no_tree_blocks_names_the_root() {
        let (mut parts, _) = event_parts(&base(50), &[create(&fresh(1), "new")]);
        parts.blocks = BlockMap::new();
        match check(&parts) {
            Err(CommitEventError::MissingBlock(cid)) => assert_eq!(cid, parts.data),
            other => panic!("{other:?}"),
        }
    }

    /// A run of keyless nodes on top of the tree, far longer than a tree is
    /// deep, is refused before anything walks down it.
    #[test]
    fn an_unbounded_run_of_keyless_nodes_is_rejected() {
        let (mut parts, _) = event_parts(&base(50), &[create(&fresh(1), "new")]);
        let mut top = parts.data.clone();
        for _ in 0..20_000 {
            top = parts
                .blocks
                .add_value(&serialize_node_data(&NodeData {
                    left: Some(top),
                    entries: Vec::new(),
                }))
                .unwrap();
        }
        parts.data = top;
        match check(&parts) {
            Err(CommitEventError::Repo(RepoError::InvalidMst(why))) => {
                assert!(why.contains("keyless"), "{why}");
            }
            other => panic!("{other:?}"),
        }
    }

    // ── invert_ops on its own ──

    #[test]
    fn invert_ops_returns_the_previous_root() {
        let before = base(300);
        let writes = [
            create(&fresh(1), "new"),
            update(&nth(&before, 20), "changed"),
            delete(&nth(&before, 200)),
        ];
        let (parts, _) = event_parts(&before, &writes);
        let computed = invert_ops(&parts.data, &parts.ops, &parts.blocks).unwrap();
        assert_eq!(computed, root(&before));
        // No ops: the tree itself, and no block is read.
        assert_eq!(
            invert_ops(&parts.data, &[], &BlockMap::new()).unwrap(),
            parts.data
        );
    }
}
