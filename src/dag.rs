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
    pub names: Vec<String>,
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

impl Overlay {
    fn digest(&self) -> [u8; 32] {
        fn field(hash: &mut Sha256, bytes: &[u8]) {
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        }
        let mut hash = Sha256::new();
        hash.update(b"cloaksh-cow-v1");
        for ws in &self.mounts {
            hash.update(b"M");
            field(&mut hash, ws.guest_path.as_bytes());
            for (path, entry) in &ws.entries {
                hash.update(b"E");
                field(&mut hash, path.as_bytes());
                match entry {
                    CowEntrySnapshot::File { data, mode } => {
                        hash.update(b"F");
                        hash.update(mode.to_be_bytes());
                        field(&mut hash, data);
                    }
                    CowEntrySnapshot::Dir { mode } => {
                        hash.update(b"D");
                        hash.update(mode.to_be_bytes());
                    }
                    CowEntrySnapshot::Symlink { target } => {
                        hash.update(b"L");
                        field(&mut hash, target.as_bytes());
                    }
                }
            }
            for path in &ws.deleted {
                hash.update(b"X");
                field(&mut hash, path.as_bytes());
            }
        }
        for path in &self.created {
            hash.update(b"A");
            field(&mut hash, path.as_bytes());
        }
        hash.finalize().into()
    }

    fn paths(&self) -> BTreeMap<String, Option<&CowEntrySnapshot>> {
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

struct Node {
    parent: Option<String>,
    digest: [u8; 32],
    overlay: Overlay,
}

#[derive(Default, Clone)]
pub(crate) struct Dag {
    nodes: BTreeMap<String, Arc<Node>>,
    names: BTreeMap<String, String>,
    captures: BTreeMap<u64, String>,
    head: Option<String>,
}

impl Dag {
    pub fn validate_name(name: &str) -> Result<()> {
        if name.is_empty()
            || name == "HEAD"
            || name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
            || name.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(CloakError::NoHistory(format!(
                "invalid checkpoint name {name:?}"
            )));
        }
        Ok(())
    }

    pub fn record(
        &mut self,
        mut overlay: Overlay,
        capture: Option<u64>,
        name: Option<&str>,
    ) -> String {
        overlay
            .mounts
            .sort_by(|a, b| a.guest_path.cmp(&b.guest_path));
        for ws in &mut overlay.mounts {
            ws.deleted.sort();
        }
        let digest = overlay.digest();
        let id = match &self.head {
            Some(id) if self.nodes[id].digest == digest => id.clone(),
            parent => {
                let mut hash = Sha256::new();
                hash.update(b"cloaksh-node-v1");
                hash.update(parent.as_deref().unwrap_or_default());
                hash.update(digest);
                let id = format!("{:x}", hash.finalize());
                self.nodes.entry(id.clone()).or_insert_with(|| {
                    Arc::new(Node {
                        parent: parent.clone(),
                        digest,
                        overlay,
                    })
                });
                id
            }
        };
        if let Some(name) = name {
            self.names.insert(name.to_owned(), id.clone());
        }
        if let Some(n) = capture {
            self.captures.insert(n, id.clone());
        }
        self.head = Some(id.clone());
        id
    }

    pub fn restored(&mut self, id: u64) {
        self.head = self.captures.get(&id).cloned();
    }

    fn resolve(&self, reference: &str) -> Result<&str> {
        let id = if reference == "HEAD" {
            self.head.as_ref()
        } else {
            self.names
                .get(reference)
                .or_else(|| self.nodes.get_key_value(reference).map(|(id, _)| id))
        };
        id.map(String::as_str)
            .ok_or_else(|| CloakError::NoHistory(format!("unknown snapshot {reference:?}")))
    }

    pub fn checkout(
        &mut self,
        reference: &str,
        restore: impl FnOnce(&[CapturedCowWorkspace]) -> Result<()>,
    ) -> Result<String> {
        let id = self.resolve(reference)?.to_owned();
        restore(&self.nodes[&id].overlay.mounts)?;
        self.head = Some(id.clone());
        Ok(id)
    }

    pub fn diff(&self, from: &str, to: &str) -> Result<SnapshotDiff> {
        let left = &self.nodes[self.resolve(from)?].overlay;
        Ok(left.diff(&self.nodes[self.resolve(to)?].overlay))
    }

    pub fn list(&self) -> Vec<SnapshotNode> {
        let mut names = BTreeMap::<_, Vec<_>>::new();
        for (name, id) in &self.names {
            names.entry(id).or_default().push(name.clone());
        }
        self.nodes
            .iter()
            .map(|(id, node)| SnapshotNode {
                id: id.clone(),
                parent: node.parent.clone(),
                names: names.remove(id).unwrap_or_default(),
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

        let mut states = BTreeSet::from([tree(1).digest(), tree(2).digest()]);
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
            assert!(states.insert(changed.digest()));
        }
        let mut changed = tree(1);
        changed.mounts[0].deleted.clear();
        assert!(states.insert(changed.digest()));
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
            assert!(Dag::validate_name(name).is_err());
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
}
