//! RFC 6962 Merkle trees over prehashed leaves.

use aws_lc_rs::digest::{self, Context, SHA384};
use tm_package::PackageDigest;

pub(crate) type Hash = PackageDigest;

/// Hashes a leaf with the RFC 6962 leaf prefix.
pub(crate) fn leaf(bytes: &[u8]) -> Hash {
    let mut ctx = Context::new(&SHA384);
    ctx.update(&[0x00]);
    ctx.update(bytes);
    sha384_bytes(ctx.finish())
}

fn branch(left: &Hash, right: &Hash) -> Hash {
    let mut ctx = Context::new(&SHA384);
    ctx.update(&[0x01]);
    ctx.update(left.as_bytes());
    ctx.update(right.as_bytes());
    sha384_bytes(ctx.finish())
}

fn sha384_bytes(digest: digest::Digest) -> Hash {
    let mut hash = [0; 48];
    hash.copy_from_slice(digest.as_ref());
    Hash::from_bytes(hash)
}

// For size >= 2, the left subtree has the largest power of two strictly below size.
fn split(size: usize) -> usize {
    1 << (size - 1).ilog2()
}

/// Computes the root without padding or duplicating leaves.
pub(crate) fn root(leaves: &[Hash]) -> Hash {
    match leaves {
        [] => sha384_bytes(digest::digest(&SHA384, &[])),
        [hash] => *hash,
        _ => {
            let (left, right) = leaves.split_at(split(leaves.len()));
            branch(&root(left), &root(right))
        }
    }
}

/// The tree [`root`] computes, grown one leaf at a time in logarithmic memory.
#[derive(Default)]
#[allow(dead_code)] // Task 3 appends stream chunks to it.
pub(crate) struct Tree {
    // Roots of the complete subtrees, largest first: one per set bit of `count`.
    peaks: Vec<Hash>,
    count: usize,
}

#[allow(dead_code)] // Task 3 appends stream chunks to it.
impl Tree {
    pub(crate) fn push(&mut self, mut leaf: Hash) {
        for _ in 0..self.count.trailing_ones() {
            if let Some(left) = self.peaks.pop() {
                leaf = branch(&left, &leaf);
            }
        }
        self.peaks.push(leaf);
        self.count += 1;
    }

    pub(crate) fn root(&self) -> Hash {
        self.peaks
            .iter()
            .copied()
            .rev()
            .reduce(|right, left| branch(&left, &right))
            .unwrap_or_else(|| root(&[]))
    }

    pub(crate) fn count(&self) -> usize {
        self.count
    }
}

/// Returns sibling hashes from leaf to root for a zero-based index.
pub(crate) fn inclusion(leaves: &[Hash], index: usize) -> Option<Vec<Hash>> {
    if index >= leaves.len() {
        return None;
    }
    let mut path = Vec::new();
    inclusion_path(leaves, index, &mut path);
    Some(path)
}

fn inclusion_path(leaves: &[Hash], index: usize, path: &mut Vec<Hash>) {
    if leaves.len() == 1 {
        return;
    }
    let mid = split(leaves.len());
    let (left, right) = leaves.split_at(mid);
    if index < mid {
        inclusion_path(left, index, path);
        path.push(root(right));
    } else {
        inclusion_path(right, index - mid, path);
        path.push(root(left));
    }
}

/// Checks the exact position and consumes exactly the siblings dictated by the tree shape.
pub(crate) fn verify_inclusion(
    hash: Hash,
    index: usize,
    size: usize,
    path: &[Hash],
    expected: Hash,
) -> bool {
    if index >= size {
        return false;
    }
    let mut siblings = path.iter().rev();
    inclusion_root(hash, index, size, &mut siblings) == Some(expected) && siblings.next().is_none()
}

fn inclusion_root<'a>(
    hash: Hash,
    index: usize,
    size: usize,
    siblings: &mut impl Iterator<Item = &'a Hash>,
) -> Option<Hash> {
    if size == 1 {
        return Some(hash);
    }
    let mid = split(size);
    let sibling = siblings.next()?;
    if index < mid {
        Some(branch(
            &inclusion_root(hash, index, mid, siblings)?,
            sibling,
        ))
    } else {
        Some(branch(
            sibling,
            &inclusion_root(hash, index - mid, size - mid, siblings)?,
        ))
    }
}

/// Proves that the first `old_size` leaves form a prefix of `leaves`.
/// An empty prefix or identical sizes need no proof nodes.
pub(crate) fn consistency(leaves: &[Hash], old_size: usize) -> Option<Vec<Hash>> {
    if old_size > leaves.len() {
        return None;
    }
    let mut proof = Vec::new();
    if old_size != 0 && old_size != leaves.len() {
        consistency_path(leaves, old_size, true, &mut proof);
    }
    Some(proof)
}

fn consistency_path(leaves: &[Hash], old_size: usize, whole_prefix: bool, proof: &mut Vec<Hash>) {
    if old_size == leaves.len() {
        // The verifier already knows this subtree's root if it is the entire old tree.
        if !whole_prefix {
            proof.push(root(leaves));
        }
        return;
    }
    let mid = split(leaves.len());
    let (left, right) = leaves.split_at(mid);
    if old_size <= mid {
        consistency_path(left, old_size, whole_prefix, proof);
        proof.push(root(right));
    } else {
        consistency_path(right, old_size - mid, false, proof);
        proof.push(root(left));
    }
}

/// Checks an append-only proof between independently obtained roots.
pub(crate) fn verify_consistency(
    old_size: usize,
    new_size: usize,
    old_root: Hash,
    new_root: Hash,
    proof: &[Hash],
) -> bool {
    if old_size > new_size {
        return false;
    }
    if old_size == 0 && old_root != root(&[]) {
        return false;
    }
    if old_size == new_size {
        return proof.is_empty() && old_root == new_root;
    }
    if old_size == 0 {
        // The empty tree is a prefix of every tree, regardless of the new root.
        return proof.is_empty();
    }
    let mut nodes = proof.iter().rev();
    consistency_roots(old_size, new_size, Some(&old_root), &mut nodes) == Some((old_root, new_root))
        && nodes.next().is_none()
}

fn consistency_roots<'a>(
    old_size: usize,
    new_size: usize,
    whole_prefix_root: Option<&'a Hash>,
    nodes: &mut impl Iterator<Item = &'a Hash>,
) -> Option<(Hash, Hash)> {
    if old_size == new_size {
        let hash = *whole_prefix_root.or_else(|| nodes.next())?;
        return Some((hash, hash));
    }
    let mid = split(new_size);
    let sibling = nodes.next()?;
    if old_size <= mid {
        let (old, new) = consistency_roots(old_size, mid, whole_prefix_root, nodes)?;
        Some((old, branch(&new, sibling)))
    } else {
        let (old, new) = consistency_roots(old_size - mid, new_size - mid, None, nodes)?;
        Some((branch(sibling, &old), branch(sibling, &new)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_vectors() {
        // Computed separately with Python's hashlib.
        let [a, b, c, d] = [b"a", b"b", b"c", b"d"].map(|bytes| leaf(bytes));
        let ab = root(&[a, b]);
        let abc = root(&[a, b, c]);
        let abcd = root(&[a, b, c, d]);
        for (hash, expected) in [
            (
                root(&[]),
                "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
            ),
            (
                leaf(b""),
                "bec021b4f368e3069134e012c2b4307083d3a9bdd206e24e5f0d86e13d6636655933ec2b413465966817a9c208a11717",
            ),
            (
                a,
                "f5077c4b6e328b21e2f21192776daf9660ceaeaf40a1796b58bd9500b36aff2cb5acd79d2789f891541818315233ff6c",
            ),
            (
                ab,
                "26e9d850dd820b5bdc2222dcc574968efd2ea2ccaab694b444c48f479d31c395d6a8da9dfe865ceda1e3a89ac3a64470",
            ),
            (
                abc,
                "f558be2464938cd3266e7a25cc876fd6697768c8a8d312fb7013d006ab98686937d89ad92547b429ad69264c11fc538b",
            ),
            (
                abcd,
                "45b0cb2921be9c937ffb1e4fa870d03762780d56b1c0b32b805d0ba826b0915ed3eb39e6cb78831be4d7277d86e0271c",
            ),
        ] {
            let hex = hash.to_string();
            assert_eq!(hex, expected);
        }
        assert_eq!(inclusion(&[a, b, c], 1).as_deref(), Some([a, c].as_slice()));
        assert!(verify_inclusion(b, 1, 3, &[a, c], abc));
        assert_eq!(
            consistency(&[a, b, c, d], 3).as_deref(),
            Some([c, d, ab].as_slice())
        );
        assert!(verify_consistency(3, 4, abc, abcd, &[c, d, ab]));
    }

    #[test]
    fn inclusion_for_every_small_tree_and_position() {
        let leaves = (0..32).map(|i| leaf(&[i])).collect::<Vec<_>>();
        for size in 0..=leaves.len() {
            let tree = &leaves[..size];
            let expected = root(tree);
            assert_eq!(inclusion(tree, size), None);
            assert!(!verify_inclusion(
                Hash::default(),
                size,
                size,
                &[],
                expected
            ));
            for (index, &hash) in tree.iter().enumerate() {
                let mut path = inclusion(tree, index).expect("valid position");
                assert!(
                    verify_inclusion(hash, index, size, &path, expected),
                    "{index}/{size}"
                );
                for wrong in (0..size).filter(|&wrong| wrong != index) {
                    assert!(
                        !verify_inclusion(hash, wrong, size, &path, expected),
                        "{index} as {wrong}/{size}"
                    );
                }
                if !path.is_empty() {
                    assert!(!verify_inclusion(hash, index, size, &path[1..], expected));
                }
                path.push(hash);
                assert!(!verify_inclusion(hash, index, size, &path, expected));
            }
        }
        assert!(!verify_inclusion(
            Hash::default(),
            usize::MAX - 1,
            usize::MAX,
            &[],
            Hash::default()
        ));
    }

    #[test]
    fn consistency_for_every_small_prefix() {
        let leaves = (0..32).map(|i| leaf(&[i])).collect::<Vec<_>>();
        let wrong_root = leaf(b"not in the tree");
        for new_size in 0..=leaves.len() {
            let tree = &leaves[..new_size];
            let new_root = root(tree);
            assert_eq!(consistency(tree, new_size + 1), None);
            assert!(!verify_consistency(
                new_size + 1,
                new_size,
                new_root,
                new_root,
                &[]
            ));
            for old_size in 0..=new_size {
                let old_root = root(&tree[..old_size]);
                let mut proof = consistency(tree, old_size).expect("valid prefix");
                let verify = |prior, current, nodes: &[Hash]| {
                    verify_consistency(old_size, new_size, prior, current, nodes)
                };
                assert!(
                    verify(old_root, new_root, &proof),
                    "{old_size} to {new_size}"
                );
                assert!(!verify(wrong_root, new_root, &proof));
                if old_size != 0 || new_size == 0 {
                    assert!(!verify(old_root, wrong_root, &proof));
                }
                if !proof.is_empty() {
                    assert!(!verify(old_root, new_root, &proof[1..]));
                }
                proof.push(wrong_root);
                assert!(!verify(old_root, new_root, &proof));
            }
        }
        assert!(!verify_consistency(
            usize::MAX - 2,
            usize::MAX,
            Hash::default(),
            Hash::default(),
            &[]
        ));
    }

    #[test]
    fn a_tree_built_leaf_by_leaf_has_the_root_of_the_whole_list() {
        let leaves: Vec<Hash> = (0u32..130).map(|n| leaf(&n.to_be_bytes())).collect();
        let mut tree = Tree::default();
        for n in 0..leaves.len() {
            tree.push(leaves[n]);
            assert_eq!(tree.count(), n + 1);
            assert_eq!(tree.root(), root(&leaves[..=n]));
        }
    }
}
