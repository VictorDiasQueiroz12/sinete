//! Merkle trees over ledger entry hashes, in the style of RFC 6962
//! (Certificate Transparency) and RFC 9162 section 2.1.
//!
//! The tree commits to an ordered list of leaves. Leaf and interior nodes are
//! hashed with different one-byte prefixes, so a leaf can never be passed off
//! as an interior node (second-preimage resistance):
//!
//! ```text
//! leaf  = SHA-256(0x00 || data)
//! node  = SHA-256(0x01 || left || right)
//! MTH({})  = SHA-256()
//! MTH(D[n]) = node(MTH(D[0:k]), MTH(D[k:n]))   k = largest power of two < n
//! ```
//!
//! For the ledger, the leaf data of entry `i` is its 32-byte chain hash
//! ([`crate::ledger::Hash`]); see [`leaf_hash`]. The functions below take
//! leaf hashes (already prefixed and hashed), which keeps them usable with the
//! RFC test vectors and avoids rehashing large ranges.
//!
//! - [`root`] computes the tree head.
//! - [`inclusion_proof`] / [`verify_inclusion`] prove that one leaf is in a
//!   tree of a given size (RFC 9162 section 2.1.3).
//! - [`consistency_proof`] / [`verify_consistency`] prove that a tree of size
//!   `m` is a prefix of a tree of size `n` (RFC 9162 section 2.1.4).

use aws_lc_rs::digest;

use crate::ledger::Hash;

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// Why a proof did not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MerkleError {
    /// The index or sizes are out of range (index ≥ size, m > n, empty tree).
    #[error("proof parameters out of range")]
    OutOfRange,
    /// The proof has the wrong number of hashes for the given sizes.
    #[error("proof has the wrong length")]
    WrongLength,
    /// The proof is well formed but leads to a different root.
    #[error("proof does not match the root")]
    Mismatch,
}

/// The leaf hash of an arbitrary leaf: `SHA-256(0x00 || data)`.
#[must_use]
pub fn leaf_hash_of(data: &[u8]) -> Hash {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(&[LEAF_PREFIX]);
    ctx.update(data);
    finish(ctx)
}

/// The leaf hash of a ledger entry, from its chain hash.
#[must_use]
pub fn leaf_hash(entry_hash: &Hash) -> Hash {
    leaf_hash_of(&entry_hash.0)
}

/// An interior node: `SHA-256(0x01 || left || right)`.
#[must_use]
pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(&[NODE_PREFIX]);
    ctx.update(&left.0);
    ctx.update(&right.0);
    finish(ctx)
}

/// The root of the empty tree: `SHA-256()` of nothing.
#[must_use]
pub fn empty_root() -> Hash {
    finish(digest::Context::new(&digest::SHA256))
}

fn finish(ctx: digest::Context) -> Hash {
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    Hash(out)
}

/// Largest power of two strictly smaller than `n` (`n` ≥ 2).
fn split(n: usize) -> usize {
    debug_assert!(n >= 2);
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// The Merkle tree hash (root) of `leaves`, which are leaf hashes.
///
/// Runs in O(n) time and O(log n) extra space.
#[must_use]
pub fn root(leaves: &[Hash]) -> Hash {
    if leaves.is_empty() {
        return empty_root();
    }
    // Iterative fold over the "right edge" stack: equivalent to the recursive
    // definition, since the tree is a left-filled binary tree.
    let mut stack: Vec<(Hash, u32)> = Vec::new();
    for leaf in leaves {
        let mut node = *leaf;
        let mut height = 0u32;
        while let Some(&(top, h)) = stack.last() {
            if h != height {
                break;
            }
            stack.pop();
            node = node_hash(&top, &node);
            height += 1;
        }
        stack.push((node, height));
    }
    let mut acc: Option<Hash> = None;
    while let Some((node, _)) = stack.pop() {
        acc = Some(match acc {
            None => node,
            Some(right) => node_hash(&node, &right),
        });
    }
    acc.unwrap_or_else(empty_root)
}

/// The audit path for leaf `index` in the tree over `leaves` (RFC 6962
/// `PATH`). `None` if `index` is out of range.
#[must_use]
pub fn inclusion_proof(leaves: &[Hash], index: usize) -> Option<Vec<Hash>> {
    if index >= leaves.len() {
        return None;
    }
    let mut proof = Vec::new();
    path(index, leaves, &mut proof);
    Some(proof)
}

fn path(m: usize, d: &[Hash], out: &mut Vec<Hash>) {
    let n = d.len();
    if n <= 1 {
        return;
    }
    let k = split(n);
    if m < k {
        path(m, &d[..k], out);
        out.push(root(&d[k..]));
    } else {
        path(m - k, &d[k..], out);
        out.push(root(&d[..k]));
    }
}

/// Verifies that `leaf` (a leaf hash) is at `index` in the tree of
/// `tree_size` leaves whose root is `expected_root` (RFC 9162 2.1.3.2).
///
/// # Errors
///
/// [`MerkleError::OutOfRange`], [`MerkleError::WrongLength`] or
/// [`MerkleError::Mismatch`].
pub fn verify_inclusion(
    leaf: &Hash,
    index: u64,
    tree_size: u64,
    proof: &[Hash],
    expected_root: &Hash,
) -> Result<(), MerkleError> {
    if index >= tree_size {
        return Err(MerkleError::OutOfRange);
    }
    let mut fnode = index;
    let mut snode = tree_size - 1;
    let mut r = *leaf;
    for p in proof {
        if snode == 0 {
            return Err(MerkleError::WrongLength);
        }
        if fnode & 1 == 1 || fnode == snode {
            r = node_hash(p, &r);
            if fnode & 1 == 0 {
                while fnode & 1 == 0 && fnode != 0 {
                    fnode >>= 1;
                    snode >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    if snode != 0 {
        return Err(MerkleError::WrongLength);
    }
    if r == *expected_root {
        Ok(())
    } else {
        Err(MerkleError::Mismatch)
    }
}

/// The consistency proof between the first `m` leaves and all of `leaves`
/// (RFC 6962 `PROOF`). `None` if `m` is 0 or larger than `leaves.len()`.
/// The proof for `m == leaves.len()` is empty.
#[must_use]
pub fn consistency_proof(leaves: &[Hash], m: usize) -> Option<Vec<Hash>> {
    if m == 0 || m > leaves.len() {
        return None;
    }
    let mut proof = Vec::new();
    subproof(m, leaves, true, &mut proof);
    Some(proof)
}

fn subproof(m: usize, d: &[Hash], complete: bool, out: &mut Vec<Hash>) {
    let n = d.len();
    if m == n {
        if !complete {
            out.push(root(d));
        }
        return;
    }
    let k = split(n);
    if m <= k {
        subproof(m, &d[..k], complete, out);
        out.push(root(&d[k..]));
    } else {
        subproof(m - k, &d[k..], false, out);
        out.push(root(&d[..k]));
    }
}

/// Verifies that the tree of `old_size` leaves with root `old_root` is a
/// prefix of the tree of `new_size` leaves with root `new_root`
/// (RFC 9162 2.1.4.2).
///
/// # Errors
///
/// [`MerkleError::OutOfRange`], [`MerkleError::WrongLength`] or
/// [`MerkleError::Mismatch`].
pub fn verify_consistency(
    old_size: u64,
    new_size: u64,
    old_root: &Hash,
    new_root: &Hash,
    proof: &[Hash],
) -> Result<(), MerkleError> {
    if old_size == 0 || old_size > new_size {
        return Err(MerkleError::OutOfRange);
    }
    if old_size == new_size {
        if !proof.is_empty() {
            return Err(MerkleError::WrongLength);
        }
        return if old_root == new_root {
            Ok(())
        } else {
            Err(MerkleError::Mismatch)
        };
    }
    let mut proof = proof;
    let owned;
    if old_size.is_power_of_two() {
        let mut v = Vec::with_capacity(proof.len() + 1);
        v.push(*old_root);
        v.extend_from_slice(proof);
        owned = v;
        proof = &owned;
    }
    let (first, rest) = proof.split_first().ok_or(MerkleError::WrongLength)?;
    let mut fnode = old_size - 1;
    let mut snode = new_size - 1;
    while fnode & 1 == 1 {
        fnode >>= 1;
        snode >>= 1;
    }
    let mut fr = *first;
    let mut sr = *first;
    for c in rest {
        if snode == 0 {
            return Err(MerkleError::WrongLength);
        }
        if fnode & 1 == 1 || fnode == snode {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            if fnode & 1 == 0 {
                while fnode & 1 == 0 && fnode != 0 {
                    fnode >>= 1;
                    snode >>= 1;
                }
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    if snode != 0 {
        return Err(MerkleError::WrongLength);
    }
    if fr == *old_root && sr == *new_root {
        Ok(())
    } else {
        Err(MerkleError::Mismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Hash {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        Hash(out)
    }

    /// Leaves of the RFC 6962 test tree used by Certificate Transparency
    /// implementations (certificate-transparency-go `merkle_test.go`).
    fn ct_leaves() -> Vec<Hash> {
        let data: [&[u8]; 8] = [
            b"",
            b"\x00",
            b"\x10",
            b"\x20\x21",
            b"\x30\x31",
            b"\x40\x41\x42\x43",
            b"\x50\x51\x52\x53\x54\x55\x56\x57",
            b"\x60\x61\x62\x63\x64\x65\x66\x67\x68\x69\x6a\x6b\x6c\x6d\x6e\x6f",
        ];
        data.iter().map(|d| leaf_hash_of(d)).collect()
    }

    const CT_ROOTS: [&str; 8] = [
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    ];

    /// Straight recursive definition, to cross-check the iterative `root`.
    fn mth(d: &[Hash]) -> Hash {
        match d.len() {
            0 => empty_root(),
            1 => d[0],
            n => {
                let k = split(n);
                node_hash(&mth(&d[..k]), &mth(&d[k..]))
            }
        }
    }

    fn leaves(n: usize) -> Vec<Hash> {
        (0..n)
            .map(|i| leaf_hash(&Hash([u8::try_from(i % 251).unwrap(); 32])))
            .collect()
    }

    #[test]
    fn empty_root_is_sha256_of_nothing() {
        assert_eq!(
            empty_root(),
            hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(root(&[]), empty_root());
    }

    #[test]
    fn roots_match_rfc6962_vectors() {
        let l = ct_leaves();
        for (n, expected) in CT_ROOTS.iter().enumerate() {
            assert_eq!(root(&l[..=n]), hex(expected), "tree size {}", n + 1);
        }
    }

    #[test]
    fn iterative_root_matches_recursive_definition() {
        for n in 0..70 {
            let l = leaves(n);
            assert_eq!(root(&l), mth(&l), "size {n}");
        }
    }

    #[test]
    fn known_inclusion_proof() {
        // certificate-transparency-go: leaf 0 in a tree of 8.
        let l = ct_leaves();
        let proof = inclusion_proof(&l, 0).unwrap();
        let expected = [
            "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
        ];
        assert_eq!(proof, expected.map(hex));
    }

    #[test]
    fn every_inclusion_proof_verifies_and_tampering_is_detected() {
        for n in 1..34 {
            let l = leaves(n);
            let r = root(&l);
            for i in 0..n {
                let proof = inclusion_proof(&l, i).unwrap();
                let (iu, nu) = (i as u64, n as u64);
                assert_eq!(verify_inclusion(&l[i], iu, nu, &proof, &r), Ok(()));
                // Wrong leaf.
                let other = leaf_hash_of(b"forged");
                assert_eq!(
                    verify_inclusion(&other, iu, nu, &proof, &r),
                    Err(MerkleError::Mismatch)
                );
                // A flipped bit in any proof element.
                for j in 0..proof.len() {
                    let mut bad = proof.clone();
                    bad[j].0[0] ^= 1;
                    assert!(verify_inclusion(&l[i], iu, nu, &bad, &r).is_err());
                }
                // Truncated or extended proofs.
                if !proof.is_empty() {
                    assert!(verify_inclusion(&l[i], iu, nu, &proof[1..], &r).is_err());
                }
                let mut longer = proof.clone();
                longer.push(r);
                assert!(verify_inclusion(&l[i], iu, nu, &longer, &r).is_err());
                // Same proof, other index.
                if n > 1 {
                    let j = ((i + 1) % n) as u64;
                    assert!(verify_inclusion(&l[i], j, nu, &proof, &r).is_err());
                }
            }
            assert_eq!(
                verify_inclusion(&l[0], n as u64, n as u64, &[], &r),
                Err(MerkleError::OutOfRange)
            );
            assert_eq!(inclusion_proof(&l, n), None);
        }
    }

    #[test]
    fn known_consistency_proof() {
        // certificate-transparency-go: from 1 to 8 and from 6 to 8.
        let l = ct_leaves();
        assert_eq!(
            consistency_proof(&l, 1).unwrap(),
            [
                "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
                "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
                "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
            ]
            .map(hex)
        );
        assert_eq!(
            consistency_proof(&l, 6).unwrap(),
            [
                "0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a",
                "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
                "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
            ]
            .map(hex)
        );
    }

    #[test]
    fn every_consistency_proof_verifies_and_tampering_is_detected() {
        for n in 1..34 {
            let l = leaves(n);
            let new_root = root(&l);
            for m in 1..=n {
                let old_root = root(&l[..m]);
                let proof = consistency_proof(&l, m).unwrap();
                let (mu, nu) = (m as u64, n as u64);
                assert_eq!(
                    verify_consistency(mu, nu, &old_root, &new_root, &proof),
                    Ok(()),
                    "{m} -> {n}"
                );
                let mut wrong_old = old_root;
                wrong_old.0[31] ^= 1;
                assert!(verify_consistency(mu, nu, &wrong_old, &new_root, &proof).is_err());
                let mut wrong_new = new_root;
                wrong_new.0[0] ^= 1;
                assert!(verify_consistency(mu, nu, &old_root, &wrong_new, &proof).is_err());
                for j in 0..proof.len() {
                    let mut bad = proof.clone();
                    bad[j].0[5] ^= 0x80;
                    assert!(verify_consistency(mu, nu, &old_root, &new_root, &bad).is_err());
                }
                let mut longer = proof.clone();
                longer.push(new_root);
                assert!(verify_consistency(mu, nu, &old_root, &new_root, &longer).is_err());
            }
            assert_eq!(consistency_proof(&l, 0), None);
            assert_eq!(consistency_proof(&l, n + 1), None);
        }
        let r = root(&leaves(3));
        assert_eq!(
            verify_consistency(0, 3, &r, &r, &[]),
            Err(MerkleError::OutOfRange)
        );
        assert_eq!(
            verify_consistency(4, 3, &r, &r, &[]),
            Err(MerkleError::OutOfRange)
        );
    }

    #[test]
    fn rewritten_history_is_not_consistent() {
        let l = leaves(10);
        let old_root = root(&l[..6]);
        let mut rewritten = l.clone();
        rewritten[2] = leaf_hash_of(b"edited");
        let proof = consistency_proof(&rewritten, 6).unwrap();
        assert!(verify_consistency(6, 10, &old_root, &root(&rewritten), &proof).is_err());
    }

    #[test]
    fn leaves_and_nodes_are_domain_separated() {
        let a = Hash([1; 32]);
        let b = Hash([2; 32]);
        let mut concat = Vec::new();
        concat.extend_from_slice(&a.0);
        concat.extend_from_slice(&b.0);
        assert_ne!(leaf_hash_of(&concat), node_hash(&a, &b));
    }
}
