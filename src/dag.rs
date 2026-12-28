//! Session-local, immutable workspace snapshots. RAM stays in the bounded undo stack.
use crate::{CapturedCowWorkspace, CloakError, CowEntrySnapshot, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct SnapshotNode {
    pub id: String,
    pub parent: Option<String>,
    /// Checkpoints on this node.
    pub names: Vec<String>,
    /// Branches whose tip is this node.
    pub branches: Vec<String>,
    pub head: bool,
}

/// Sorted absolute guest paths, including directory and symlink changes.
#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct SnapshotDiff {
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
}

pub(crate) fn guest_path(root: &str, rel: &str) -> String {
    format!("{}/{rel}", root.trim_end_matches('/'))
}

pub(crate) struct Overlay {
    pub mounts: Vec<CapturedCowWorkspace>,
    // Distinguish a new file from an override without consulting the mutable host at diff time.
    pub created: BTreeSet<String>,
}

type Digest32 = [u8; 32];

fn hash_field(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TreeEntry {
    File { blob: Digest32, mode: u32 },
    Dir { mode: u32 },
    Symlink { target: String },
}

/// Staged state of one `:cow` mount. File contents live in the blob store.
#[derive(Debug, PartialEq, Eq)]
struct MountTree {
    guest_path: String,
    entries: BTreeMap<String, TreeEntry>,
    deleted: Vec<String>,
}

/// Canonical manifest of all staged changes, in guest path order.
#[derive(Debug, PartialEq, Eq)]
struct Tree {
    mounts: Vec<MountTree>,
    created: BTreeSet<String>,
}

impl Tree {
    fn digest(&self) -> Digest32 {
        let mut hash = Sha256::new();
        hash.update(b"cloaksh-tree-v2");
        for ws in &self.mounts {
            hash.update(b"M");
            hash_field(&mut hash, ws.guest_path.as_bytes());
            for (path, entry) in &ws.entries {
                hash.update(b"E");
                hash_field(&mut hash, path.as_bytes());
                match entry {
                    TreeEntry::File { blob, mode } => {
                        hash.update(b"F");
                        hash.update(mode.to_be_bytes());
                        hash.update(blob);
                    }
                    TreeEntry::Dir { mode } => {
                        hash.update(b"D");
                        hash.update(mode.to_be_bytes());
                    }
                    TreeEntry::Symlink { target } => {
                        hash.update(b"L");
                        hash_field(&mut hash, target.as_bytes());
                    }
                }
            }
            for path in &ws.deleted {
                hash.update(b"X");
                hash_field(&mut hash, path.as_bytes());
            }
        }
        for path in &self.created {
            hash.update(b"A");
            hash_field(&mut hash, path.as_bytes());
        }
        hash.finalize().into()
    }

    fn paths(&self) -> BTreeMap<String, Option<&TreeEntry>> {
        let mut paths = BTreeMap::new();
        for ws in &self.mounts {
            for (rel, entry) in &ws.entries {
                paths.insert(guest_path(&ws.guest_path, rel), Some(entry));
            }
            for rel in &ws.deleted {
                paths.insert(guest_path(&ws.guest_path, rel), None);
            }
        }
        paths
    }

    fn diff(&self, other: &Self) -> SnapshotDiff {
        let left = self.paths();
        let right = other.paths();
        let mut diff = SnapshotDiff::default();
        for path in left.keys().chain(right.keys()).collect::<BTreeSet<_>>() {
            let a = left.get(path);
            let b = right.get(path);
            if a == b {
                continue;
            }
            // Missing overlay keys inherit the backing file unless the other side created it.
            let before = a.map_or(!other.created.contains(path), Option::is_some);
            let after = b.map_or(!self.created.contains(path), Option::is_some);
            match (before, after) {
                (true, true) => diff.modified.push(path.clone()),
                (true, false) => diff.deleted.push(path.clone()),
                (false, true) => diff.added.push(path.clone()),
                (false, false) => {}
            }
        }
        diff
    }
}

/// Deduplicated file contents and trees, keyed by SHA-256. Nodes are never dropped, so every
/// stored object stays reachable.
#[derive(Default, Clone)]
struct Store {
    blobs: BTreeMap<Digest32, Arc<Vec<u8>>>,
    trees: BTreeMap<Digest32, Arc<Tree>>,
}

impl Store {
    fn insert(&mut self, overlay: Overlay) -> Digest32 {
        let mut mounts: Vec<_> = overlay
            .mounts
            .into_iter()
            .map(|mut ws| {
                ws.deleted.sort();
                let entries = ws.entries.into_iter().map(|(path, entry)| {
                    let entry = match entry {
                        CowEntrySnapshot::File { data, mode } => {
                            let blob = Sha256::digest(&data).into();
                            self.blobs.entry(blob).or_insert_with(|| Arc::new(data));
                            TreeEntry::File { blob, mode }
                        }
                        CowEntrySnapshot::Dir { mode } => TreeEntry::Dir { mode },
                        CowEntrySnapshot::Symlink { target } => TreeEntry::Symlink { target },
                    };
                    (path, entry)
                });
                MountTree {
                    entries: entries.collect(),
                    guest_path: ws.guest_path,
                    deleted: ws.deleted,
                }
            })
            .collect();
        mounts.sort_by(|a, b| a.guest_path.cmp(&b.guest_path));
        let tree = Tree {
            mounts,
            created: overlay.created,
        };
        let digest = tree.digest();
        self.trees.entry(digest).or_insert_with(|| Arc::new(tree));
        digest
    }

    fn load(&self, tree: &Digest32) -> Vec<CapturedCowWorkspace> {
        let entry = |entry: &TreeEntry| match entry {
            TreeEntry::File { blob, mode } => CowEntrySnapshot::File {
                data: self.blobs[blob].to_vec(),
                mode: *mode,
            },
            TreeEntry::Dir { mode } => CowEntrySnapshot::Dir { mode: *mode },
            TreeEntry::Symlink { target } => CowEntrySnapshot::Symlink {
                target: target.clone(),
            },
        };
        self.trees[tree]
            .mounts
            .iter()
            .map(|ws| CapturedCowWorkspace {
                guest_path: ws.guest_path.clone(),
                entries: ws
                    .entries
                    .iter()
                    .map(|(path, e)| (path.clone(), entry(e)))
                    .collect(),
                deleted: ws.deleted.clone(),
            })
            .collect()
    }
}

#[derive(Clone)]
struct Node {
    parent: Option<String>,
    tree: Digest32,
}

#[derive(Default, Clone)]
pub(crate) struct Dag {
    store: Store,
    nodes: BTreeMap<String, Node>,
    names: BTreeMap<String, String>,
    branches: BTreeMap<String, String>,
    captures: BTreeMap<u64, String>,
    head: Option<String>,
    // The branch that follows `head`, if one is checked out.
    current: Option<String>,
}

impl Dag {
    /// Check a checkpoint name. Branches share the namespace and are never overwritten.
    pub fn validate_name(&self, name: &str) -> Result<()> {
        if name.is_empty()
            || name == "HEAD"
            || name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
            || name.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(CloakError::NoHistory(format!(
                "invalid checkpoint or branch name {name:?}"
            )));
        }
        if self.branches.contains_key(name) {
            return Err(CloakError::NoHistory(format!(
                "branch {name:?} already exists"
            )));
        }
        Ok(())
    }

    /// Check the name of a new branch, which must not hide a checkpoint.
    pub fn validate_branch(&self, name: &str) -> Result<()> {
        self.validate_name(name)?;
        if self.names.contains_key(name) {
            return Err(CloakError::NoHistory(format!(
                "checkpoint {name:?} already exists"
            )));
        }
        Ok(())
    }

    pub fn record(&mut self, overlay: Overlay, capture: Option<u64>, name: Option<&str>) -> String {
        let tree = self.store.insert(overlay);
        let id = match &self.head {
            Some(id) if self.nodes[id].tree == tree => id.clone(),
            parent => {
                let mut hash = Sha256::new();
                hash.update(b"cloaksh-node-v2");
                hash.update(parent.as_deref().unwrap_or_default());
                hash.update(tree);
                let id: String = hash
                    .finalize()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                let parent = parent.clone();
                self.nodes
                    .entry(id.clone())
                    .or_insert(Node { parent, tree });
                id
            }
        };
        if let Some(name) = name {
            self.names.insert(name.to_owned(), id.clone());
        }
        if let Some(n) = capture {
            self.captures.insert(n, id.clone());
        }
        self.move_head(Some(id.clone()));
        id
    }

    fn move_head(&mut self, id: Option<String>) {
        if let (Some(id), Some(branch)) = (&id, &self.current) {
            self.branches.insert(branch.clone(), id.clone());
        }
        self.head = id;
    }

    /// Create a branch at `reference` without switching to it.
    pub fn branch(&mut self, name: &str, reference: &str) -> Result<String> {
        self.validate_branch(name)?;
        let id = self.resolve(reference)?.to_owned();
        self.branches.insert(name.to_owned(), id.clone());
        Ok(id)
    }

    pub fn current_branch(&self) -> Option<&str> {
        self.current.as_deref()
    }

    pub fn restored(&mut self, id: u64) {
        self.move_head(self.captures.get(&id).cloned());
    }

    pub fn resolve(&self, reference: &str) -> Result<&str> {
        let id = if reference == "HEAD" {
            self.head.as_ref()
        } else {
            self.names
                .get(reference)
                .or_else(|| self.branches.get(reference))
                .or_else(|| self.nodes.get_key_value(reference).map(|(id, _)| id))
        };
        id.map(String::as_str)
            .ok_or_else(|| CloakError::NoHistory(format!("unknown snapshot {reference:?}")))
    }

    /// Move to `reference`. A branch name attaches that branch; a checkpoint name or ID detaches.
    pub fn checkout(
        &mut self,
        reference: &str,
        restore: impl FnOnce(&[CapturedCowWorkspace]) -> Result<()>,
    ) -> Result<String> {
        let id = self.resolve(reference)?.to_owned();
        restore(&self.store.load(&self.nodes[&id].tree))?;
        if reference != "HEAD" {
            self.current = self
                .branches
                .contains_key(reference)
                .then(|| reference.to_owned());
        }
        self.head = Some(id.clone());
        Ok(id)
    }

    fn tree(&self, reference: &str) -> Result<&Tree> {
        Ok(&self.store.trees[&self.nodes[self.resolve(reference)?].tree])
    }

    pub fn diff(&self, from: &str, to: &str) -> Result<SnapshotDiff> {
        Ok(self.tree(from)?.diff(self.tree(to)?))
    }

    pub fn list(&self) -> Vec<SnapshotNode> {
        let by_id = |refs: &BTreeMap<String, String>| {
            let mut names = BTreeMap::<String, Vec<String>>::new();
            for (name, id) in refs {
                names.entry(id.clone()).or_default().push(name.clone());
            }
            names
        };
        let mut names = by_id(&self.names);
        let mut branches = by_id(&self.branches);
        self.nodes
            .iter()
            .map(|(id, node)| SnapshotNode {
                id: id.clone(),
                parent: node.parent.clone(),
                names: names.remove(id).unwrap_or_default(),
                branches: branches.remove(id).unwrap_or_default(),
                head: self.head.as_ref() == Some(id),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(value: u8) -> Overlay {
        Overlay {
            mounts: vec![CapturedCowWorkspace {
                guest_path: "/work".into(),
                entries: BTreeMap::from([
                    (
                        "file".into(),
                        CowEntrySnapshot::File {
                            data: vec![0, value],
                            mode: 0o644,
                        },
                    ),
                    ("dir".into(), CowEntrySnapshot::Dir { mode: 0o755 }),
                    (
                        "link".into(),
                        CowEntrySnapshot::Symlink {
                            target: "file".into(),
                        },
                    ),
                ]),
                deleted: vec!["z".into(), "a".into()],
            }],
            created: BTreeSet::from(["/work/dir".into(), "/work/link".into()]),
        }
    }

    fn digest(overlay: Overlay) -> Digest32 {
        Store::default().insert(overlay)
    }

    #[test]
    fn canonical_ids_ignore_order_and_names_but_include_metadata() {
        let mut a = tree(1);
        let mut other = tree(2).mounts.remove(0);
        other.guest_path = "/other".into();
        a.mounts.push(other);
        let mut dag = Dag::default();
        let mut b = tree(1);
        b.mounts[0].deleted.reverse();
        b.mounts.insert(0, a.mounts[1].clone());
        let id = dag.record(a, Some(42), Some("a"));
        assert_eq!(id.len(), 64);
        assert_eq!(id, Dag::default().record(b, None, Some("b")));

        let mut states = BTreeSet::from([digest(tree(1)), digest(tree(2))]);
        for (path, entry) in [
            (
                "file",
                CowEntrySnapshot::File {
                    data: vec![0, 1],
                    mode: 0o755,
                },
            ),
            ("dir", CowEntrySnapshot::Dir { mode: 0o700 }),
            (
                "link",
                CowEntrySnapshot::Symlink {
                    target: "other".into(),
                },
            ),
        ] {
            let mut changed = tree(1);
            changed.mounts[0].entries.insert(path.into(), entry);
            assert!(states.insert(digest(changed)));
        }
        let mut changed = tree(1);
        changed.mounts[0].deleted.clear();
        assert!(states.insert(digest(changed)));
    }

    #[test]
    fn branching_reuses_nodes_and_preserves_siblings_after_undo_and_relabel() {
        let mut dag = Dag::default();
        let root = dag.record(tree(1), Some(1), Some("base"));
        assert_eq!(root, dag.record(tree(1), Some(2), Some("alias")));
        let left = dag.record(tree(2), Some(3), Some("tip"));
        dag.restored(2);
        let right = dag.record(tree(3), None, Some("tip"));
        assert_eq!(dag.resolve("tip").unwrap(), right);
        assert_eq!(dag.resolve(&left).unwrap(), left);
        dag.checkout("base", |_| Ok(())).unwrap();
        assert_eq!(dag.record(tree(2), None, None), left);
        let nodes = dag.list();
        assert_eq!(nodes.len(), 3);
        assert_eq!(
            nodes
                .iter()
                .filter(|n| n.parent.as_ref() == Some(&root))
                .count(),
            2
        );
        assert_eq!(nodes.iter().find(|n| n.head).unwrap().id, left);
        let mut fork = dag.clone();
        fork.record(tree(4), None, Some("child"));
        assert!(dag.resolve("child").is_err());
        assert_eq!(dag.resolve("HEAD").unwrap(), left);
    }

    #[test]
    fn invalid_refs_and_failed_replay_leave_head_unchanged() {
        let mut dag = Dag::default();
        for name in ["", "a b", "HEAD", &"f".repeat(64)] {
            assert!(dag.validate_name(name).is_err());
        }
        assert!(dag.resolve("HEAD").is_err());
        dag.record(tree(1), None, Some("root"));
        let head = dag.record(tree(2), None, None);
        assert!(dag.checkout("missing", |_| panic!()).is_err());
        assert!(
            dag.checkout("root", |_| Err(CloakError::Vm("replay failed".into())))
                .is_err()
        );
        assert!(dag.diff("root", "missing").is_err());
        assert_eq!(dag.resolve("HEAD").unwrap(), head);
    }

    #[test]
    fn directional_diffs_distinguish_base_overrides_and_whiteouts() {
        let mut dag = Dag::default();
        let mut clean = tree(1);
        clean.mounts[0].entries.clear();
        clean.mounts[0].deleted.clear();
        clean.created.clear();
        dag.record(clean, None, Some("clean"));
        dag.record(tree(1), None, Some("dirty"));
        let diff = dag.diff("clean", "dirty").unwrap();
        assert_eq!(diff.added, ["/work/dir", "/work/link"]);
        assert_eq!(diff.deleted, ["/work/a", "/work/z"]);
        assert_eq!(diff.modified, ["/work/file"]);
        let reverse = dag.diff("dirty", "clean").unwrap();
        assert_eq!(reverse.added, diff.deleted);
        assert_eq!(reverse.deleted, diff.added);
        assert_eq!(reverse.modified, diff.modified);
        assert_eq!(dag.diff("HEAD", "dirty").unwrap(), SnapshotDiff::default());
        dag.record(tree(2), None, None);
        assert_eq!(
            dag.diff("dirty", "HEAD").unwrap(),
            SnapshotDiff {
                modified: vec!["/work/file".into()],
                ..Default::default()
            }
        );
    }

    #[test]
    fn branches_advance_independently_and_follow_undo() {
        let mut dag = Dag::default();
        assert!(dag.branch("early", "HEAD").is_err());
        let base = dag.record(tree(1), None, Some("base"));
        for name in ["a", "b"] {
            assert_eq!(dag.branch(name, "base").unwrap(), base);
        }
        assert_eq!(dag.current_branch(), None);
        dag.record(tree(9), None, None);
        assert_eq!(dag.resolve("a").unwrap(), base);

        dag.checkout("a", |_| Ok(())).unwrap();
        dag.record(tree(2), Some(1), None);
        let a = dag.record(tree(3), Some(2), None);
        dag.checkout("b", |_| Ok(())).unwrap();
        let b = dag.record(tree(4), None, None);
        assert_eq!(
            [dag.resolve("a"), dag.resolve("b"), dag.resolve("base")].map(Result::unwrap),
            [&a, &b, &base]
        );
        assert_eq!(dag.diff("a", "b").unwrap().modified, ["/work/file"]);

        dag.checkout("a", |_| Ok(())).unwrap();
        dag.restored(1);
        assert_ne!(dag.resolve("a").unwrap(), a);
        assert_eq!(dag.resolve("a").unwrap(), dag.resolve("HEAD").unwrap());
        dag.checkout("HEAD", |_| Ok(())).unwrap();
        assert_eq!(dag.current_branch(), Some("a"));
        dag.checkout("base", |_| Ok(())).unwrap();
        assert_eq!(dag.current_branch(), None);

        // Branches and checkpoints share one namespace.
        assert!(dag.branch("base", "HEAD").is_err());
        assert!(dag.branch("a", "HEAD").is_err());
        assert!(dag.validate_name("a").is_err());
        assert!(dag.validate_name("base").is_ok());
        assert!(dag.branch("c", "missing").is_err());
        let node = dag.list().into_iter().find(|n| n.id == b).unwrap();
        assert_eq!((node.branches, node.names), (vec!["b".into()], vec![]));
    }

    /// Small deterministic generator (xorshift64), so failures reproduce from the seed.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    type State = BTreeMap<String, CowEntrySnapshot>;

    /// Host files present below every random state.
    fn host() -> State {
        let file = |data: &[u8]| CowEntrySnapshot::File {
            data: data.to_vec(),
            mode: 0o644,
        };
        BTreeMap::from([("p0".into(), file(b"h0")), ("p1".into(), file(b"h1"))])
    }

    /// Mutate one path of a complete guest-visible state.
    fn mutate(state: &mut State, rng: &mut Rng) {
        let path = format!("p{}", rng.below(5));
        let mode = [0o644, 0o755][rng.below(2) as usize];
        let entry = match rng.below(5) {
            0 => {
                state.remove(&path);
                return;
            }
            1 => CowEntrySnapshot::Dir { mode },
            2 => CowEntrySnapshot::Symlink {
                target: format!("p{}", rng.below(5)),
            },
            _ => CowEntrySnapshot::File {
                data: vec![rng.below(4) as u8; 16],
                mode,
            },
        };
        state.insert(path, entry);
    }

    /// Express a complete state as changes against the host.
    fn staged(state: &State) -> Overlay {
        let host = host();
        Overlay {
            created: state
                .keys()
                .filter(|p| !host.contains_key(*p))
                .map(|p| guest_path("/work", p))
                .collect(),
            mounts: vec![CapturedCowWorkspace {
                guest_path: "/work".into(),
                entries: state
                    .iter()
                    .filter(|(p, e)| host.get(*p) != Some(e))
                    .map(|(p, e)| (p.clone(), e.clone()))
                    .collect(),
                deleted: host
                    .keys()
                    .filter(|p| !state.contains_key(*p))
                    .cloned()
                    .collect(),
            }],
        }
    }

    #[test]
    fn random_histories_restore_exactly_diff_structurally_and_hold_no_garbage() {
        for seed in 1..=64 {
            let mut rng = Rng(seed);
            let mut dag = Dag::default();
            let mut state = host();
            let root = dag.record(staged(&state), None, None);
            let mut model = BTreeMap::from([(root, state.clone())]);
            let mut tips = BTreeMap::<String, String>::new();
            for step in 0..60 {
                match rng.below(6) {
                    0 => {
                        let name = format!("b{step}");
                        tips.insert(name.clone(), dag.branch(&name, "HEAD").unwrap());
                    }
                    1 if !tips.is_empty() => {
                        let index = rng.below(tips.len() as u64) as usize;
                        let (name, tip) = tips.iter().nth(index).unwrap();
                        let mut restored = Vec::new();
                        let id = dag
                            .checkout(name, |mounts| {
                                restored = mounts.to_vec();
                                Ok(())
                            })
                            .unwrap();
                        assert_eq!(&id, tip, "seed {seed}");
                        state = model[&id].clone();
                        assert_eq!(restored, staged(&state).mounts, "seed {seed}");
                    }
                    _ => {
                        mutate(&mut state, &mut rng);
                        let id = dag.record(staged(&state), None, None);
                        if let Some(name) = dag.current_branch() {
                            tips.insert(name.to_owned(), id.clone());
                        }
                        model.insert(id, state.clone());
                    }
                }
            }

            for (name, tip) in &tips {
                assert_eq!(dag.resolve(name).unwrap(), tip, "seed {seed}");
            }
            for (from, a) in &model {
                for (to, b) in &model {
                    let keys = |keep: &dyn Fn(&String) -> bool| -> Vec<String> {
                        let all: BTreeSet<_> = a.keys().chain(b.keys()).collect();
                        all.into_iter()
                            .filter(|p| keep(p))
                            .map(|p| guest_path("/work", p))
                            .collect()
                    };
                    let expected = SnapshotDiff {
                        added: keys(&|p| !a.contains_key(p)),
                        deleted: keys(&|p| !b.contains_key(p)),
                        modified: keys(&|p| a.contains_key(p) && b.contains_key(p) && a[p] != b[p]),
                    };
                    assert_eq!(dag.diff(from, to).unwrap(), expected, "seed {seed}");
                }
            }

            // The store holds each reachable object once and nothing else.
            assert_eq!(dag.nodes.len(), model.len());
            let trees: BTreeSet<_> = dag.nodes.values().map(|n| n.tree).collect();
            assert!(dag.store.trees.keys().eq(&trees), "seed {seed}");
            let contents: BTreeSet<_> = model
                .values()
                .flat_map(|s| staged(s).mounts.remove(0).entries.into_values())
                .filter_map(|e| match e {
                    CowEntrySnapshot::File { data, .. } => Some(data),
                    _ => None,
                })
                .collect();
            let blobs: BTreeSet<_> = dag.store.blobs.values().map(|b| b.to_vec()).collect();
            assert_eq!(blobs, contents, "seed {seed}");
            assert_eq!(dag.store.blobs.len(), contents.len(), "seed {seed}");
        }
    }
}
