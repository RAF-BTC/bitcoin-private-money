//! Incremental Merkle tree, depth 32, empty leaf 0, node H_MT(l, r) (spec §4). Owner: D.
//! Must support truncation for reorg rollback (spec §8.3) and authentication paths for wallets.
//!
//! Path convention: `bits[k] == true` means the node on the path at level k is the RIGHT child, so
//! the parent is H_MT(siblings[k], node); otherwise the parent is H_MT(node, siblings[k]).
use crate::poseidon::{hash, Tag};
use crate::Fr;
use ark_ff::Zero;
use std::sync::OnceLock;

pub const DEPTH: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerklePath {
    pub siblings: [Fr; DEPTH],
    pub bits: [bool; DEPTH],
}

/// zeros[k] = root of an empty subtree of height k (zeros[0] = empty leaf = 0).
fn zeros() -> &'static [Fr; DEPTH + 1] {
    static Z: OnceLock<[Fr; DEPTH + 1]> = OnceLock::new();
    Z.get_or_init(|| {
        let mut z = [Fr::zero(); DEPTH + 1];
        for k in 0..DEPTH {
            z[k + 1] = hash(Tag::Mt, &[z[k], z[k]]);
        }
        z
    })
}

/// levels[0] = leaves; levels[k][i] = node at height k covering leaves [i*2^k, (i+1)*2^k), where
/// missing right children are the empty-subtree roots. Invariant: levels[k].len() == ceil(n / 2^k)
/// for n leaves (levels is empty when n == 0).
#[derive(Clone, Default)]
pub struct Tree {
    levels: Vec<Vec<Fr>>,
}
impl Tree {
    pub fn new() -> Self {
        Tree { levels: Vec::new() }
    }

    fn node(&self, k: usize, i: usize) -> Fr {
        self.levels
            .get(k)
            .and_then(|l| l.get(i))
            .copied()
            .unwrap_or(zeros()[k])
    }

    /// Recompute the parent of node (k, i) up to the root.
    fn update_from(&mut self, mut i: usize) {
        for k in 0..DEPTH {
            let p = i >> 1;
            let parent = hash(Tag::Mt, &[self.node(k, 2 * p), self.node(k, 2 * p + 1)]);
            let lvl = &mut self.levels[k + 1];
            if p < lvl.len() {
                lvl[p] = parent;
            } else {
                lvl.push(parent);
            }
            i = p;
        }
    }

    /// Append a leaf, return its position.
    pub fn append(&mut self, cm: Fr) -> u64 {
        if self.levels.is_empty() {
            self.levels = vec![Vec::new(); DEPTH + 1];
        }
        let pos = self.levels[0].len();
        assert!((pos as u64) < (1u64 << DEPTH), "tree full");
        self.levels[0].push(cm);
        self.update_from(pos);
        pos as u64
    }
    pub fn len(&self) -> u64 {
        self.levels.first().map_or(0, |l| l.len() as u64)
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn root(&self) -> Fr {
        if self.is_empty() {
            zeros()[DEPTH]
        } else {
            self.levels[DEPTH][0]
        }
    }

    /// Drop leaves with position >= n.
    pub fn truncate(&mut self, n: u64) {
        if n >= self.len() {
            return;
        }
        if n == 0 {
            self.levels.clear();
            return;
        }
        let n = n as usize;
        for k in 0..=DEPTH {
            let keep = (n + (1 << k) - 1) >> k; // ceil(n / 2^k)
            self.levels[k].truncate(keep);
        }
        // the last node of every level may have lost its right child: recompute along the last leaf's path
        self.update_from(n - 1);
    }

    pub fn path(&self, pos: u64) -> Option<MerklePath> {
        if pos >= self.len() {
            return None;
        }
        let mut siblings = [Fr::zero(); DEPTH];
        let mut bits = [false; DEPTH];
        let mut i = pos as usize;
        for k in 0..DEPTH {
            siblings[k] = self.node(k, i ^ 1);
            bits[k] = i & 1 == 1;
            i >>= 1;
        }
        Some(MerklePath { siblings, bits })
    }
}
pub fn root_from_path(leaf: &Fr, path: &MerklePath) -> Fr {
    let mut cur = *leaf;
    for k in 0..DEPTH {
        cur = if path.bits[k] {
            hash(Tag::Mt, &[path.siblings[k], cur])
        } else {
            hash(Tag::Mt, &[cur, path.siblings[k]])
        };
    }
    cur
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference: root of n leaves computed level by level from scratch.
    fn naive_root(leaves: &[Fr]) -> Fr {
        let mut lvl = leaves.to_vec();
        for k in 0..DEPTH {
            lvl = lvl
                .chunks(2)
                .map(|c| {
                    hash(
                        Tag::Mt,
                        &[c[0], if c.len() == 2 { c[1] } else { zeros()[k] }],
                    )
                })
                .collect();
        }
        lvl.first().copied().unwrap_or(zeros()[DEPTH])
    }

    #[test]
    fn append_root_path_truncate() {
        let leaves: Vec<Fr> = (1..=9u64).map(Fr::from).collect();
        let mut t = Tree::new();
        assert_eq!(t.root(), zeros()[DEPTH]);
        assert_eq!(Tree::default().root(), t.root());
        let mut roots = vec![t.root()];
        for (i, l) in leaves.iter().enumerate() {
            assert_eq!(t.append(*l), i as u64);
            assert_eq!(t.root(), naive_root(&leaves[..=i]));
            roots.push(t.root());
            for p in 0..=i as u64 {
                assert_eq!(
                    root_from_path(&leaves[p as usize], &t.path(p).unwrap()),
                    t.root()
                );
            }
        }
        assert!(t.path(9).is_none());
        for n in (0..=9u64).rev() {
            let mut u = t.clone();
            u.truncate(n);
            assert_eq!(u.len(), n);
            assert_eq!(u.root(), roots[n as usize], "truncate to {n}");
            // appending after truncation gives the same tree as building from scratch
            if n < 9 {
                u.append(leaves[n as usize]);
                assert_eq!(u.root(), roots[n as usize + 1]);
            }
        }
    }

    #[test]
    fn wrong_path_fails() {
        let mut t = Tree::new();
        for v in 1..=5u64 {
            t.append(Fr::from(v));
        }
        let mut p = t.path(2).unwrap();
        p.bits[0] = !p.bits[0];
        assert_ne!(root_from_path(&Fr::from(3u64), &p), t.root());
    }
}
