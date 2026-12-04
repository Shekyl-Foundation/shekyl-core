// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Membership-path assembly (CT-4).
//!
//! Given a transaction's drained leaves, produce the [`AssembledPaths`] an
//! FCMP++ membership proof consumes: one batch holding the reference block,
//! the tree's depth there, and each input's [`AssembledPath`] (the full child
//! chunk of each path node from leaf to root at the reference height). Gated
//! behind a correct root at the reference height: a path assembled against a
//! wrong tree is a wrong proof, so assembly applies the integrity gate (§3.3)
//! before building. The gate is [`CurveTreeClient::root_and_depth_at`]: one
//! reading supplies the root and the depth the batch is stamped with. A batch
//! reads its branches from the capture table and the frontier snapshot; an
//! input not registered is refused by name. The gate does not see those
//! branches; the spend's membership self-verify (the daemon's verifier, in
//! the signer) proves each path reaches the root, and only when it fails does
//! `verify_path_against_its_branches` fold the paths to name the layer
//! ([`AssembledPaths::diagnose`], `CA-7`). Sealing is the one place an
//! [`AssembledPath`] is made (R-25), and [`CurveTreeClient::assemble_paths`]
//! is the one place a batch is (R-26).
//!
//! ## Path layout (pinned to the FCMP++ prover at source)
//!
//! Matches `shekyl-oxide/crypto/fcmps/src/prover/mod.rs`'s `Path`
//! (`C::C1 = Selene`, `C::C2 = Helios`, `C::OC = Ed25519`):
//!
//! - The leaf chunk hashes to a **C1 (Selene)** point; its x-coordinates feed
//!   a **C2 (Helios)** node; that feeds C1; alternating upward. So the odd
//!   tree layers (1, 3, …) are Helios → [`AssembledPath::c2_layers`], and the
//!   even internal layers (2, 4, …) are Selene → [`AssembledPath::c1_layers`].
//! - Each branch is the **full child chunk** of the path node (siblings are
//!   not excluded); the prover pads each chunk to the layer width, so only the
//!   real children are emitted here.
//! - The topmost branch is the root node's children; the root *point* itself
//!   is excluded (it is supplied separately as the batch's
//!   [`TreeContext::tree_root`], the prover's `TreeRoot`). The C3 invariant
//!   `c1_layers.len() + c2_layers.len() + 1 == tree_depth` then holds (the
//!   leaf layer is the `+1`).
//!
//! See `docs/design/CURVE_TREE_CLIENT.md` §3.5 / §5.

use std::collections::BTreeMap;

use crate::client::{
    ChunkSpan, ClientError, CurveTreeClient, CAPTURED_IDENTITY_BYTES, CAPTURED_IDENTITY_CM_X_AT,
    CAPTURED_IDENTITY_COMMITMENT_AT, CAPTURED_IDENTITY_OUTPUT_KEY_AT, CURVE_ELEMENT_BYTES,
    NODE_CHILD_BYTES,
};
use crate::store::StoreError;
use crate::types::{
    AssembleInput, ChunkLeaf, CommitmentBytes, Gindex, OneTimePubkey, ReferenceBlock, TreeContext,
    TreePosition,
};
use shekyl_fcmp::tree::{
    chunk_width, hash_grow_helios, hash_grow_selene, helios_hash_init,
    helios_point_to_selene_scalar, key_image_generator, layer_is_selene, selene_hash_init,
    selene_point_to_helios_scalar, SCALARS_PER_LEAF, SELENE_CHUNK_WIDTH,
};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};

/// A locally-assembled FCMP++ membership path for one owned output, public
/// material only (no secrets, no `ZeroizeOnDrop`). The secret-bearing
/// `shekyl_tx_builder::types::SpendInput` is a *different* type; the
/// engine/2A signer maps this path into a `SpendInput` by adding secrets.
///
/// **A path only comes from the checked assembler (R-25).** Its fields are
/// private and its one constructor is this module's sealing step, which
/// only [`CurveTreeClient::assemble_paths`] reaches, and only inside an
/// [`AssembledPaths`] batch. So every path carries two checks: its branches
/// fold to the batch's root ([`ClientError::PathRootMismatch`]), and that
/// root is the reference block's header root as the wallet's own tree
/// computes it ([`ClientError::RootMismatch`]). No public constructor takes
/// the parts, checked or not: a self-consistent path to a made-up tree is
/// what this rules out. A path holds no tree of its own: the batch holds
/// the one tree all its paths are to ([`AssembledPaths::tree`]).
///
/// `c1_layers`/`c2_layers` are node x-coordinate scalars, each layer the
/// **full chunk including the path node** (siblings are not excluded),
/// ordered bottom-to-top, matching the FCMP++ prover's `Path`. The C3
/// invariant `c1_layers.len() + c2_layers.len() + 1 == tree_depth` holds on
/// a successful assembly (the leaf layer is the `+1`; the root layer is
/// excluded — it is the prover's `TreeRoot`).
///
/// A path is read, never built, outside this crate:
///
/// ```
/// fn branches(path: &shekyl_curve_tree::AssembledPath) -> usize {
///     path.c1_layers().len() + path.c2_layers().len()
/// }
/// ```
///
/// and a path cannot be written out from its parts:
///
/// ```compile_fail,E0451
/// use shekyl_curve_tree::AssembledPath;
///
/// let made_up = AssembledPath {
///     leaf_chunk: Vec::new(),
///     c1_layers: Vec::new(),
///     c2_layers: Vec::new(),
/// };
/// ```
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AssembledPath {
    /// The path leaf node's outputs (including the target), in chunk order.
    leaf_chunk: Vec<ChunkLeaf>,
    /// Selene-node chunks as x-coordinate scalars, bottom-to-top.
    c1_layers: Vec<Vec<[u8; 32]>>,
    /// Helios-node chunks as x-coordinate scalars, bottom-to-top.
    c2_layers: Vec<Vec<[u8; 32]>>,
}

/// An [`AssembledPath`] taken apart by [`AssembledPath::into_parts`]: plain
/// data, which no public function turns back into a path.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PathParts {
    /// The path leaf node's outputs (including the target), in chunk order.
    pub leaf_chunk: Vec<ChunkLeaf>,
    /// Selene-node chunks as x-coordinate scalars, bottom-to-top.
    pub c1_layers: Vec<Vec<[u8; 32]>>,
    /// Helios-node chunks as x-coordinate scalars, bottom-to-top.
    pub c2_layers: Vec<Vec<[u8; 32]>>,
}

/// Every membership path of one transaction, as the assembler made them
/// (R-26): the [`ReferenceBlock`] they were assembled against, the tree's
/// depth there, and each input's path beside the input it was asked for,
/// in the order the inputs were asked for.
///
/// Built only by [`CurveTreeClient::assemble_paths`], which the curve-tree
/// actor alone calls. Every path in a batch is to one tree by construction:
/// the batch holds that tree once ([`Self::tree`]) and no path carries its
/// own, so a reader has no agreement between paths to check. Tests build
/// one from parts only under the TEST_ONLY `test-paths` feature
/// (`AssembledPaths::from_parts_unchecked`).
///
/// A batch cannot be written out by hand:
///
/// ```compile_fail,E0451
/// use shekyl_curve_tree::{AssembledPaths, BlockHash, BlockHeight, CurveTreeRoot, ReferenceBlock};
///
/// let made_up = AssembledPaths {
///     reference: ReferenceBlock {
///         height: BlockHeight::from_raw(1),
///         curve_tree_root: CurveTreeRoot::EMPTY,
///         block_hash: BlockHash::NULL,
///     },
///     tree_depth: 1,
///     paths: Vec::new(),
/// };
/// ```
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AssembledPaths {
    /// The block every path was assembled against.
    reference: ReferenceBlock,
    /// The tree's depth at the reference block, from the same reading as
    /// the root the reference was checked against.
    tree_depth: u8,
    /// Each input and its path, in the order the inputs were asked for.
    paths: Vec<(AssembleInput, AssembledPath)>,
}

impl AssembledPaths {
    /// After a spend's membership self-verify failed: fold each path onto the
    /// batch's root and name the first step that refused, as
    /// [`ClientError::PathRootMismatch`]. `Ok(())` when every path folds, so
    /// the fault is not in the paths.
    ///
    /// Failure-only (Rick, 2026-11-30, `CA-7`): the fold's time follows the
    /// path's position, so it never runs on a spend that verified, and no
    /// caller retries around it.
    ///
    /// # Errors
    ///
    /// [`ClientError::PathRootMismatch`] with the [`PathRootFault`] of the
    /// first path that does not fold.
    pub fn diagnose(&self) -> Result<(), ClientError> {
        let tree = self.tree();
        for (_, path) in &self.paths {
            verify_path_against_its_branches(path, &tree).map_err(|fault| {
                ClientError::PathRootMismatch {
                    claimed: tree.tree_root,
                    fault,
                }
            })?;
        }
        Ok(())
    }

    /// The block every path was assembled against.
    #[must_use]
    pub fn reference(&self) -> &ReferenceBlock {
        &self.reference
    }

    /// The one tree every path in the batch is to: the reference block's
    /// hash, its header root and the tree's depth there.
    #[must_use]
    pub fn tree(&self) -> TreeContext {
        tree_at(&self.reference, self.tree_depth)
    }

    /// The number of paths, one per input asked for.
    #[must_use]
    pub fn len(&self) -> usize {
        self.paths.len()
    }

    /// Whether the batch holds no path.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// Each input and its path, in the order the inputs were asked for.
    pub fn paths(&self) -> impl ExactSizeIterator<Item = (&AssembleInput, &AssembledPath)> {
        self.paths.iter().map(|(input, path)| (input, path))
    }

    /// Each input and its path, for a reader that consumes them (a signer
    /// moving the branches into its spend inputs).
    pub fn into_paths(self) -> impl ExactSizeIterator<Item = (AssembleInput, AssembledPath)> {
        self.paths.into_iter()
    }

    /// A batch written from its parts with none of the assembler's checks,
    /// for tests only: compiled for this crate's own tests and under the
    /// TEST_ONLY `test-paths` feature, which only dev-dependency edges
    /// enable (`scripts/ci/check_test_only_features.py`).
    #[cfg(any(test, feature = "test-paths"))]
    #[must_use]
    pub fn from_parts_unchecked(
        reference: ReferenceBlock,
        tree_depth: u8,
        paths: Vec<(AssembleInput, PathParts)>,
    ) -> Self {
        Self {
            reference,
            tree_depth,
            paths: paths
                .into_iter()
                .map(|(input, parts)| {
                    (
                        input,
                        AssembledPath {
                            leaf_chunk: parts.leaf_chunk,
                            c1_layers: parts.c1_layers,
                            c2_layers: parts.c2_layers,
                        },
                    )
                })
                .collect(),
        }
    }
}

/// The tree a batch assembled against `reference` at `depth` is to.
fn tree_at(reference: &ReferenceBlock, depth: u8) -> TreeContext {
    TreeContext {
        reference_block: reference.block_hash,
        tree_root: reference.curve_tree_root,
        tree_depth: depth,
    }
}

impl AssembledPath {
    /// The path leaf node's outputs (including the target), in chunk order.
    #[must_use]
    pub fn leaf_chunk(&self) -> &[ChunkLeaf] {
        &self.leaf_chunk
    }

    /// Selene-node chunks as x-coordinate scalars, bottom-to-top.
    #[must_use]
    pub fn c1_layers(&self) -> &[Vec<[u8; 32]>] {
        &self.c1_layers
    }

    /// Helios-node chunks as x-coordinate scalars, bottom-to-top.
    #[must_use]
    pub fn c2_layers(&self) -> &[Vec<[u8; 32]>] {
        &self.c2_layers
    }

    /// The path's parts, for a reader that consumes them (a signer moving
    /// the branches into its spend input).
    #[must_use]
    pub fn into_parts(self) -> PathParts {
        PathParts {
            leaf_chunk: self.leaf_chunk,
            c1_layers: self.c1_layers,
            c2_layers: self.c2_layers,
        }
    }
}

/// Which step `verify_path_against_its_branches` refused.
///
/// The branch hash does not take the child as an input.
/// [`Self::ChildAbsent`] is the link that binds this leaf chunk to these
/// branches. [`Self::RootDisagrees`] is the comparison with
/// [`TreeContext::tree_root`]. The other arms are a path the fold cannot
/// walk: a point that does not convert, a hash that does not land, or a
/// branch count that is not `tree_depth`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PathRootFault {
    /// A leaf in the chunk does not convert to scalars.
    LeafRejected,
    /// The leaf chunk does not hash.
    LeafChunkRejected,
    /// Fewer branch layers than `tree_depth` accounts for.
    ShortPath,
    /// A path node does not convert to the scalar its parent stores.
    ChildRejected,
    /// A path node's scalar is not in its parent's branch.
    ChildAbsent,
    /// A branch does not hash.
    BranchRejected,
    /// More branch layers than `tree_depth` accounts for.
    LongPath,
    /// The folded root is not the root the path claims.
    RootDisagrees,
}

/// Fold an assembled path's own branches onto the root it claims.
///
/// The store gate is [`CurveTreeClient::root_and_depth_at`]: it checks the
/// reference's root and supplies the depth. The branches come from the route
/// that assembled the path — the capture table and the frontier snapshot, or
/// the rebuild of replay-held `entries`. [`TreeContext::tree_root`] is copied
/// from the reference, so the gate's two answers do not see the branches.
/// This fold reads the path.
///
/// Hash the leaf chunk to a Selene point. At each layer, convert that point
/// to the child scalar its parent stores, require the scalar to be present
/// in the branch, then hash the branch to the next point. Compare the last
/// point with `tree_root`.
///
/// Membership is the binding step. The branch hash does not take the child
/// as an input, so a correct root over another leaf's branches passes
/// without [`PathRootFault::ChildAbsent`]. The one-leaf replay fails at
/// [`PathRootFault::RootDisagrees`]: its own branch contains its leaf, and
/// the folded root is not the one the path claims.
///
/// Each node is `shekyl-fcmp`'s `hash_grow_*` at offset 0 from the layer's
/// init point, the same call [`shekyl_fcmp::tree::try_build_layers`] makes
/// per node. This is the path-shaped fold. It does not rebuild the tree,
/// and nothing else folds a path.
///
/// Membership is constant-time in the child's position (Shekyl `CA-7`): the
/// child is compared with every member of its branch and the results folded,
/// with no early exit. This is the wallet's own path, so where the spent
/// output sits must not decide how long the check takes.
///
/// `O(depth)`, against the `O(n)` rebuild above it.
///
/// # Errors
///
/// [`PathRootFault`] names the step that refused. The caller reports it as
/// [`ClientError::PathRootMismatch`].
pub(crate) fn verify_path_against_its_branches(
    path: &AssembledPath,
    tree: &TreeContext,
) -> Result<(), PathRootFault> {
    const ZERO: [u8; 32] = [0u8; 32];

    // Layer 0: the leaf chunk hashes to a Selene point.
    let mut leaf_scalars: Vec<[u8; 32]> =
        Vec::with_capacity(path.leaf_chunk.len() * SCALARS_PER_LEAF);
    for leaf in &path.leaf_chunk {
        let scalars = leaf.scalars().ok_or(PathRootFault::LeafRejected)?;
        leaf_scalars.extend_from_slice(&scalars);
    }
    let mut point = hash_grow_selene(&selene_hash_init(), 0, &ZERO, &leaf_scalars)
        .ok_or(PathRootFault::LeafChunkRejected)?;

    // Layers 1..depth: the child must be in its parent's branch, and the
    // branch hashes to the parent.
    let mut c1 = path.c1_layers.iter();
    let mut c2 = path.c2_layers.iter();
    for layer in 1..tree.tree_depth {
        let selene = layer_is_selene(layer);
        let branch = if selene { c1.next() } else { c2.next() }.ok_or(PathRootFault::ShortPath)?;

        let child = if selene {
            helios_point_to_selene_scalar(&point)
        } else {
            selene_point_to_helios_scalar(&point)
        }
        .ok_or(PathRootFault::ChildRejected)?;

        if !bool::from(branch_holds(branch, &child)) {
            return Err(PathRootFault::ChildAbsent);
        }

        point = if selene {
            hash_grow_selene(&selene_hash_init(), 0, &ZERO, branch)
        } else {
            hash_grow_helios(&helios_hash_init(), 0, &ZERO, branch)
        }
        .ok_or(PathRootFault::BranchRejected)?;
    }

    if c1.next().is_some() || c2.next().is_some() {
        return Err(PathRootFault::LongPath);
    }
    if point != tree.tree_root.to_bytes() {
        return Err(PathRootFault::RootDisagrees);
    }
    Ok(())
}

/// The tree position the wallet holds for `gindex`, found by a scan of
/// every owned position with no early exit (`CA-7`): the map is ordered by
/// position, so a scan that stopped at the match would take time that
/// follows the spent output's rank among the wallet's outputs.
fn owned_position(owned: &BTreeMap<u64, Gindex>, gindex: Gindex) -> Option<u64> {
    let mut found = Choice::from(0);
    let mut position = 0u64;
    for (p, g) in owned {
        let hit = g.to_raw().ct_eq(&gindex.to_raw());
        position = u64::conditional_select(&position, p, hit);
        found |= hit;
    }
    bool::from(found).then_some(position)
}

/// Is `child` among the branch's children? Every child is compared and the
/// results folded, with no early exit, so the child's position in its branch
/// does not decide how long this takes (Shekyl `CA-7`).
fn branch_holds(branch: &[[u8; 32]], child: &[u8; 32]) -> Choice {
    let mut found = Choice::from(0);
    for slot in branch {
        found |= slot.ct_eq(child);
    }
    found
}

/// The layer's children from the capture row when `closed`, else from the
/// frontier's open branch, selected in constant time over the layer's full
/// width: both are always read, each slot is a constant-time select, and the
/// count is selected the same way. A missing row or an empty branch selects
/// zeros; the caller refuses those states on the selected source.
///
/// Returned at the layer's full width with the real count beside it: a slot
/// past the count holds slot 0's bytes, so the caller converts every slot,
/// whatever the fill, and drops the padding after (`CA-7`: a newest-edge
/// chunk's fill follows the spent output's position, and the 2026-12-03
/// registered session measured the per-child conversion it skipped).
fn select_layer_source(
    closed: Choice,
    captured: Option<&[[u8; 32]]>,
    frontier: &[[u8; 32]],
    layer: u8,
) -> (Vec<[u8; 32]>, usize) {
    let width = chunk_width(layer);
    let mut out = vec![[0u8; 32]; width];
    for (j, slot) in out.iter_mut().enumerate() {
        let from_capture = captured
            .and_then(|c| c.get(j))
            .copied()
            .unwrap_or([0u8; 32]);
        let from_frontier = frontier.get(j).copied().unwrap_or([0u8; 32]);
        for (b, (f, c)) in slot.iter_mut().zip(from_frontier.iter().zip(&from_capture)) {
            *b = u8::conditional_select(f, c, closed);
        }
    }
    let captured_len = captured.map_or(0, <[[u8; 32]]>::len) as u64;
    let len =
        u64::conditional_select(&(frontier.len() as u64), &captured_len, closed).min(width as u64);
    let first = out[0];
    for (j, slot) in out.iter_mut().enumerate() {
        let real = (j as u64).ct_lt(&len);
        for (b, f) in slot.iter_mut().zip(&first) {
            *b = u8::conditional_select(f, b, real);
        }
    }
    (
        out,
        usize::try_from(len).expect("a chunk's width fits usize"),
    )
}

/// One curve element at a named offset in a capture row.
///
/// The encoder in `client::capture` writes the same offsets into a fixed
/// row. This read is written out beside it, so the two can disagree and a
/// pass can see it. A swapped offset moves both; the leaf rows the chunk is
/// also read from do not use the offsets, so a disagreement still fails the
/// oracle.
fn curve_element_at(row: &[u8], at: usize) -> [u8; CURVE_ELEMENT_BYTES] {
    let mut word = [0u8; CURVE_ELEMENT_BYTES];
    word.copy_from_slice(&row[at..at + CURVE_ELEMENT_BYTES]);
    word
}

/// Convert one layer's children to the scalars its parent's curve takes and
/// push them on the branch list for that curve.
///
/// Even layers are Selene nodes whose children are Helios points → Selene
/// scalars (C1); odd layers are Helios nodes whose children are Selene
/// points → Helios scalars (C2). The conversions are total for valid
/// consensus nodes (`node_conversions_are_total` in shekyl-fcmp) — but the
/// capture route hands this **persisted** bytes that were only
/// length-checked, and a 32-byte string that is not a point is a corrupt
/// row, not a programming error. So this is fallible, and an unconvertible
/// child is [`StoreError::CorruptMeta`]: a refusal the caller can classify
/// as a corrupt store, where an `expect` would have taken the wallet down
/// with it.
///
/// Every slot of `children` is converted, then the branch keeps the first
/// `count` (`CA-7`): the caller pads past the real children with slot 0, so
/// the conversions do not follow the layer's fill.
///
/// # Errors
///
/// [`StoreError::CorruptMeta`] if a child does not decode as a point of the
/// layer's curve.
fn push_branch(
    layer: u8,
    children: &[[u8; 32]],
    count: usize,
    c1_layers: &mut Vec<Vec<[u8; 32]>>,
    c2_layers: &mut Vec<Vec<[u8; 32]>>,
) -> Result<(), StoreError> {
    if layer_is_selene(layer) {
        let mut scalars = children
            .iter()
            .map(|p| {
                helios_point_to_selene_scalar(p).ok_or(StoreError::CorruptMeta(
                    "captured child is not a Helios point",
                ))
            })
            .collect::<Result<Vec<_>, _>>()?;
        scalars.truncate(count);
        c1_layers.push(scalars);
    } else {
        let mut scalars = children
            .iter()
            .map(|p| {
                selene_point_to_helios_scalar(p).ok_or(StoreError::CorruptMeta(
                    "captured child is not a Selene point",
                ))
            })
            .collect::<Result<Vec<_>, _>>()?;
        scalars.truncate(count);
        c2_layers.push(scalars);
    }
    Ok(())
}

/// The X3 check applied after resolving a leaf: the chunk leaf the capture
/// route decoded must carry the input's `(O, C)`.
fn refuse_identity_mismatch(
    input: &AssembleInput,
    output_key: OneTimePubkey,
    commitment: CommitmentBytes,
) -> Result<(), ClientError> {
    if output_key != input.output_key || commitment != input.commitment {
        return Err(ClientError::IdentityMismatch {
            gindex: input.gindex,
            expected_output_key: input.output_key,
            got_output_key: output_key,
            commitment_matched: commitment == input.commitment,
        });
    }
    Ok(())
}

/// Seal the path: the one place an [`AssembledPath`] is made (R-25).
///
/// No fold runs here (Rick, 2026-11-30, `CA-7`): the fold's time follows the
/// path's position, and the spend already proves the path reaches the root,
/// with the daemon's own verifier (the signer's membership self-verify). The
/// fold runs only after that self-verify fails, to name the layer
/// ([`AssembledPaths::diagnose`]).
fn seal_path(
    leaf_chunk: Vec<ChunkLeaf>,
    c1_layers: Vec<Vec<[u8; 32]>>,
    c2_layers: Vec<Vec<[u8; 32]>>,
    tree: &TreeContext,
) -> AssembledPath {
    // C3: the leaf layer is the `+1`; the root point is excluded. Holds by
    // construction of the walk `1..depth`. A violation is a logic bug.
    debug_assert_eq!(
        c1_layers.len() + c2_layers.len() + 1,
        usize::from(tree.tree_depth),
        "assembled path depth must match the tree depth"
    );
    AssembledPath {
        leaf_chunk,
        c1_layers,
        c2_layers,
    }
}

impl CurveTreeClient {
    /// Assemble every membership path for one transaction (`CT-6` increment 3,
    /// closeout row (a), with increment 5's capture route), as one sealed
    /// [`AssembledPaths`] batch (R-26): the reference block, the tree's depth
    /// there, and each input's path in the order of `inputs`.
    ///
    /// Each input resolves its owned leaf by its **`gindex`** — the tree's
    /// unique key, equal to the wallet's `TransferDetails.global_output_index`
    /// (X3, CT-5c). The carried `(output_key, commitment)` only *verifies*
    /// the resolution after the fact ([`ClientError::IdentityMismatch`]),
    /// catching a tree-vs-scanner numbering desync rather than performing
    /// the lookup.
    ///
    /// The caller supplies the full consensus anchor (height, root, hash) as
    /// one [`ReferenceBlock`], and the batch holds it. Reference-block
    /// *selection* (the validity-horizon arithmetic in [`crate::reference`],
    /// e.g. [`crate::reference::select_reference_height`]) is the caller's,
    /// against its own chain view; it is pure height arithmetic, not a
    /// `ReferenceBlock` constructor (§5).
    ///
    /// # One batch, not one path at a time
    ///
    /// Each path needs the position of one `gindex` and the branch at every
    /// layer above it. Only the position is per-input, so the batch is one
    /// gate and then one route, and every path in it is to the one tree that
    /// gate read. Assembling per input used to pay the rebuild
    /// once per input — `k · n`, where `k` is the input count and `n` the
    /// drained leaf count. The rebuild route pays `n` once. The capture
    /// route pays the chunks the paths actually touch.
    ///
    /// # The two routes
    ///
    /// [`Self::root_and_depth_at`] runs once, before any input work. It
    /// supplies the root the reference is checked against
    /// ([`ClientError::RootMismatch`] returns no paths) and the depth the
    /// batch holds.
    ///
    /// When every input has a resolved owned position, the batch is assembled
    /// from the capture table and the frontier snapshot at the reference
    /// height. A closed chunk is the table row. An open chunk at layer 1 and
    /// above is the snapshot's open branch. An open layer-0 chunk is a ranged
    /// read of its own tail, at most `SELENE_CHUNK_WIDTH - 1` rows. Each path
    /// carries its own branches, and `seal_path` folds them onto the batch's
    /// root ([`ClientError::PathRootMismatch`], `CT6_PROVING_STATE.md`
    /// §11.6).
    ///
    /// When any input is unregistered, the batch is rebuilt from replay-held
    /// `entries`. That is the route
    /// production spends take until the engine registrant names each owned
    /// output on open. The state-3 oracle
    /// `capture::a_path_from_captures_equals_the_rebuilt_one_with_every_foreign_leaf_gone`
    /// grades the registered route, and it is green. The rebuild stays until
    /// that registrant lands: the passes that exercise it
    /// (`batched_assembly_keeps_each_input_its_own_path`,
    /// `a_root_mismatch_refuses_the_whole_batch`,
    /// `a_mutated_leaf_chunk_is_absent_from_its_branch`) move onto registered
    /// fixtures with it, and the function is deleted then. On this route `n`
    /// is every drained leaf since genesis. `entries` only grows (`extend` on
    /// ingest, replaced wholesale by a rollback's rebuild), and a resume from
    /// a pruned store is refused ([`ClientError::ResumeFromPrunedStore`],
    /// F5). The 725-block replay window is a different quantity. The chain-age
    /// cost is `CT6_PROVING_STATE.md` §11.2.
    ///
    /// The structural pin is
    /// `ct6_oracle::capture::a_path_from_captures_equals_the_rebuilt_one_with_every_foreign_leaf_gone`:
    /// with the foreign leaves removed from `entries`, a registered batch
    /// assembles and the path equals the full-tree path. (Its predecessor,
    /// which asserted the refusal an unregistered batch meets on that shape,
    /// was retired when the equality became assertable.)
    ///
    /// # Duplicate inputs are not refused here
    ///
    /// Two inputs naming one `gindex` assemble two identical paths, exactly as
    /// the per-input loop did. Spending one output twice is caught by the
    /// key-image check at consensus, not by path assembly, and minting a
    /// second refusal here would put the same rule in two places.
    ///
    /// # Errors
    ///
    /// [`ClientError::RootMismatch`] if the root at `reference.height` does
    /// not match `reference.curve_tree_root`.
    /// [`ClientError::PathRootMismatch`] if an assembled path's own branches
    /// do not commit to the batch's root, or if the rebuild's layer count
    /// disagrees with the dispatcher's depth; [`PathRootFault`] names the
    /// step. [`ClientError::OutputNotDrained`] if a `gindex` is not a drained
    /// leaf at the reference height. [`ClientError::IdentityMismatch`] if the
    /// leaf at a `gindex` does not carry the expected `(output_key, commitment)`.
    /// The capture route also returns [`ClientError::ReferenceOutsideSnapshotRing`],
    /// [`ClientError::SnapshotLeafCountMismatch`], [`ClientError::CaptureMissing`],
    /// and [`ClientError::Frontier`] when the snapshot or the table cannot
    /// serve the path.
    pub fn assemble_paths(
        &self,
        inputs: &[AssembleInput],
        reference: &ReferenceBlock,
    ) -> Result<AssembledPaths, ClientError> {
        // The integrity gate and the depth from ONE dispatcher: the ring
        // snapshot where it covers the height, the count-keyed store path
        // otherwise. Reading depth beside it from a second derivation would
        // let the two describe different tree states.
        let (got, depth) = self.root_and_depth_at(reference.height)?;
        if got != reference.curve_tree_root {
            return Err(ClientError::RootMismatch {
                height: reference.height,
                expected: reference.curve_tree_root,
                got,
            });
        }

        // One route. Every path comes from the captures over its input and
        // the frontier snapshot, and nothing here reads `entries`. An input
        // reaches this registered — the curve-tree actor syncs a batch's
        // inputs before assembling — or it is refused by name.
        let tree = tree_at(reference, depth);
        let paths = self.assemble_from_captures(inputs, reference, &tree)?;
        Ok(AssembledPaths {
            reference: *reference,
            tree_depth: depth,
            paths: inputs.iter().copied().zip(paths).collect(),
        })
    }

    /// Assemble a batch from the **captured** chunks over each input and the
    /// frontier snapshot at the reference height — reading no drained leaf
    /// beyond the open leaf chunk's own tail.
    ///
    /// Every shortfall is a named refusal. The one that used to be a
    /// fallback — an input with no resolved owned position — is
    /// [`ClientError::OutputNotRegistered`] if the pair is not held and
    /// [`ClientError::OutputNotDrained`] if it is: the rebuild it fell back
    /// to was the `O(chain)` pass capture exists to remove, and keeping it
    /// would have left a door nothing closed.
    ///
    /// # Each layer, from one of two places
    ///
    /// A layer-`L` chunk over position `p` is **closed** at the reference
    /// height iff its end is strictly below the drained count — the one
    /// comparison the capture key, the rollback and the backfill share — and
    /// then its contents are fixed and come from the table. Otherwise it is
    /// the rightmost chunk at its layer, still open, and its children are the
    /// snapshot's [`Frontier::open_branches`](crate::frontier::Frontier::open_branches) entry for that layer. Layer 0
    /// is the exception in the open case. The snapshot persists that chunk's
    /// scalars and [`Frontier::open_branches`](crate::frontier::Frontier::open_branches) does not return them: it hashes
    /// them into the parent. The path types take sibling *points*, so the
    /// identities come from a ranged read of the chunk's own positions — at
    /// most `SELENE_CHUNK_WIDTH - 1` rows. That read is the open-leaf-chunk
    /// reader in `CT6_PROVING_STATE.md` §11.11.
    ///
    /// Positions are permanent once assigned, so `position < drained count`
    /// is both "drained at this height" and "every closed chunk over it has
    /// a key below the count".
    ///
    /// # Errors
    ///
    /// [`ClientError::OutputNotRegistered`] if an input has no resolved
    /// owned position and its pair is not held;
    /// [`ClientError::OutputNotDrained`] if that position is at or above the
    /// drained count at the reference height, or the pair is held with no
    /// position yet;
    /// [`ClientError::ReferenceOutsideSnapshotRing`] if the ring has no row
    /// there; [`ClientError::SnapshotLeafCountMismatch`] if the row's count
    /// is not the height's (C3); [`ClientError::CaptureMissing`] if a closed
    /// chunk's row lacks the layer; [`ClientError::IdentityMismatch`] if the
    /// leaf at the position does not carry the input's `(O, C)`;
    /// [`ClientError::PathRootMismatch`] from the artifact check;
    /// [`ClientError::Store`] on a read failure.
    fn assemble_from_captures(
        &self,
        inputs: &[AssembleInput],
        reference: &ReferenceBlock,
        tree: &TreeContext,
    ) -> Result<Vec<AssembledPath>, ClientError> {
        let depth = tree.tree_depth;
        let mut positions = Vec::with_capacity(inputs.len());
        for input in inputs {
            match owned_position(&self.owned_positions, input.gindex) {
                Some(position) => positions.push(position),
                // No resolved position. Two different states, told apart by
                // the registry: a pair that IS held has simply not drained
                // (the fold resolves a position at the drain, and a batch's
                // sync reconciles anything held-and-drained before this is
                // called), which is the §4.3 lookup miss; a pair that is not
                // held was never registered, or the sync reported it stale.
                None if self.owned_outputs.get(&input.gindex) == Some(&input.output_key) => {
                    return Err(ClientError::OutputNotDrained {
                        gindex: input.gindex,
                        output_key: input.output_key,
                    })
                }
                None => {
                    return Err(ClientError::OutputNotRegistered {
                        gindex: input.gindex,
                        output_key: input.output_key,
                    })
                }
            }
        }

        let cutoff = crate::reference::drained_through(reference.height);
        let drained_count = self.drained_leaf_count_at(cutoff);
        for (input, position) in inputs.iter().zip(&positions) {
            if *position >= drained_count {
                return Err(ClientError::OutputNotDrained {
                    gindex: input.gindex,
                    output_key: input.output_key,
                });
            }
        }

        let snapshot = self.snapshot_at(reference.height)?.ok_or(
            ClientError::ReferenceOutsideSnapshotRing {
                height: reference.height,
            },
        )?;
        if snapshot.leaf_count() != drained_count {
            return Err(ClientError::SnapshotLeafCountMismatch {
                height: reference.height,
                snapshot: snapshot.leaf_count(),
                expected: drained_count,
            });
        }
        let open = snapshot
            .open_branches()
            .map_err(|source| ClientError::Frontier {
                height: reference.height,
                source,
            })?;

        let mut paths = Vec::with_capacity(inputs.len());
        for (input, position) in inputs.iter().zip(positions) {
            let leaf_span = ChunkSpan::covering(position, 0);
            let leaf_chunk = self.leaf_chunk_at(leaf_span, drained_count)?;
            let offset =
                usize::try_from(position - leaf_span.start()).expect("an offset fits usize");
            let resolved = leaf_chunk.get(offset).ok_or(ClientError::CaptureMissing {
                end_leaf: leaf_span.end_leaf(),
                layer: 0,
            })?;
            refuse_identity_mismatch(input, resolved.output_key, resolved.commitment)?;

            let mut c1_layers: Vec<Vec<[u8; 32]>> = Vec::new();
            let mut c2_layers: Vec<Vec<[u8; 32]>> = Vec::new();
            for layer in 1..depth {
                // Both sources, every layer (Rick, 2026-11-30, `CA-7`): whether
                // the chunk over the position has closed follows the spent
                // output's position, so the capture row and the frontier's
                // open branch are both read and one is selected in constant
                // time.
                let span = ChunkSpan::covering(position, layer);
                let closed = span.end_leaf().ct_lt(&drained_count);
                let captured = match self.captured_children(span.end_leaf(), layer) {
                    Ok(children) => Some(children),
                    Err(ClientError::CaptureMissing { .. }) => None,
                    Err(other) => return Err(other),
                };
                let frontier = open
                    .get(usize::from(layer) - 1)
                    .cloned()
                    .unwrap_or_default();
                let (selected, count) =
                    select_layer_source(closed, captured.as_deref(), &frontier, layer);
                // Refusals, decided on the selected source only: a closed
                // chunk with no capture row, or an open chunk the frontier
                // holds nothing for (a state the advance cannot produce).
                let missing_capture = bool::from(closed) & captured.is_none();
                let empty_open = !bool::from(closed) & frontier.is_empty();
                if missing_capture {
                    return Err(ClientError::CaptureMissing {
                        end_leaf: span.end_leaf(),
                        layer,
                    });
                }
                if empty_open {
                    return Err(ClientError::Frontier {
                        height: reference.height,
                        source: crate::frontier::FrontierError::EmptyWithLeaves,
                    });
                }
                push_branch(layer, &selected, count, &mut c1_layers, &mut c2_layers)?;
            }

            paths.push(seal_path(leaf_chunk, c1_layers, c2_layers, tree));
        }
        Ok(paths)
    }

    /// The leaf chunk over `span` at a height with `drained_count` leaves:
    /// the capture body when the span has closed, the leaf rows while it is
    /// still open.
    ///
    /// Fixed work whatever the fill (Rick, 2026-11-30, `CA-7`): whether the
    /// span has closed, and how far its open tail reaches, follow the spent
    /// output's position. So both sources are read every time (the capture
    /// row, if one exists, and exactly one chunk width of row slots), each
    /// slot's three fields are selected in constant time, every slot derives
    /// its key-image generator (a slot past the real leaves takes slot 0's
    /// bytes, and is dropped after), and the count is selected the same way.
    /// Every row slot reads a row that exists: a slot past an open chunk's
    /// tail reads the chunk's first row, which the spent output's own chunk
    /// always has (the 2026-12-03 registered session's residual was a missing
    /// row's cheaper lookup). The chunk is the one the old read returned.
    fn leaf_chunk_at(
        &self,
        span: ChunkSpan,
        drained_count: u64,
    ) -> Result<Vec<ChunkLeaf>, ClientError> {
        let width = SELENE_CHUNK_WIDTH;
        let closed = span.end_leaf().ct_lt(&drained_count);
        let captured = match self.captured_body(span.end_leaf(), 0) {
            Ok(body) => Some(body),
            Err(ClientError::CaptureMissing { .. }) => None,
            Err(other) => return Err(other),
        };
        // The open tail's real count; a closed chunk's is the width.
        let tail = drained_count.saturating_sub(span.start()).min(width as u64);
        let count = u64::conditional_select(&tail, &(width as u64), closed);
        let slots: Vec<TreePosition> = (0..width as u64)
            .map(|j| {
                let real = j.ct_lt(&count);
                TreePosition::from_raw(u64::conditional_select(
                    &span.start(),
                    &(span.start() + j),
                    real,
                ))
            })
            .collect();
        let rows = self.store.read_leaf_rows(&slots)?;

        let full = width * CAPTURED_IDENTITY_BYTES;
        let capture_bad = captured.as_ref().is_none_or(|body| body.len() != full);
        let body = captured
            .as_ref()
            .filter(|body| body.len() == full)
            .cloned()
            .unwrap_or_else(|| vec![0u8; full]);

        let mut fields: Vec<[[u8; 32]; 3]> = Vec::with_capacity(width);
        let mut hole = Choice::from(0);
        for (j, row) in rows.iter().enumerate() {
            let at = j * CAPTURED_IDENTITY_BYTES;
            let from_capture = [
                curve_element_at(&body[at..], CAPTURED_IDENTITY_OUTPUT_KEY_AT),
                curve_element_at(&body[at..], CAPTURED_IDENTITY_COMMITMENT_AT),
                curve_element_at(&body[at..], CAPTURED_IDENTITY_CM_X_AT),
            ];
            let from_rows = row.as_ref().map_or([[0u8; 32]; 3], |entry| {
                [
                    *entry.identity.output_key.as_bytes(),
                    *entry
                        .identity
                        .commitment
                        .expect("drained leaf has a commitment")
                        .as_bytes(),
                    entry.cm_x(),
                ]
            });
            let real = (j as u64).ct_lt(&count);
            hole |= real & !closed & Choice::from(u8::from(row.is_none()));
            let mut slot = [[0u8; 32]; 3];
            for (out, (r, c)) in slot.iter_mut().zip(from_rows.iter().zip(&from_capture)) {
                for (b, (rb, cb)) in out.iter_mut().zip(r.iter().zip(c)) {
                    *b = u8::conditional_select(rb, cb, closed);
                }
            }
            fields.push(slot);
        }
        // Refusals, on the selected source only: a closed chunk with no
        // capture row of one full width, or a hole in an open tail.
        if bool::from(closed) & capture_bad {
            return Err(if captured.is_none() {
                ClientError::CaptureMissing {
                    end_leaf: span.end_leaf(),
                    layer: 0,
                }
            } else {
                StoreError::CorruptMeta("captured leaf chunk is not one full width").into()
            });
        }
        if bool::from(hole) {
            return Err(StoreError::CorruptMeta("a drained leaf row is missing").into());
        }

        let first = fields[0];
        let mut leaves = Vec::with_capacity(width);
        for (j, slot) in fields.iter().enumerate() {
            let real = (j as u64).ct_lt(&count);
            let mut chosen = [[0u8; 32]; 3];
            for (out, (s, f)) in chosen.iter_mut().zip(slot.iter().zip(&first)) {
                for (b, (sb, fb)) in out.iter_mut().zip(s.iter().zip(f)) {
                    *b = u8::conditional_select(fb, sb, real);
                }
            }
            let [output_key, commitment, cm_x] = chosen;
            leaves.push(ChunkLeaf {
                output_key: OneTimePubkey::from_bytes(output_key),
                key_image_gen: key_image_generator(&output_key),
                commitment: CommitmentBytes::from_bytes(commitment),
                cm_x,
            });
        }
        leaves.truncate(usize::try_from(count).expect("a chunk's width fits usize"));
        Ok(leaves)
    }

    /// The children of the closed layer-`layer` chunk that ended at
    /// `end_leaf`, from the capture table.
    fn captured_children(&self, end_leaf: u64, layer: u8) -> Result<Vec<[u8; 32]>, ClientError> {
        let body = self.captured_body(end_leaf, layer)?;
        let width = chunk_width(layer);
        if body.len() != width * NODE_CHILD_BYTES {
            return Err(
                StoreError::CorruptMeta("captured node chunk is not one full width").into(),
            );
        }
        Ok(body
            .chunks_exact(NODE_CHILD_BYTES)
            .map(|node| curve_element_at(node, 0))
            .collect())
    }

    /// The captured body at `(end_leaf, layer)`, or [`ClientError::CaptureMissing`].
    fn captured_body(&self, end_leaf: u64, layer: u8) -> Result<Vec<u8>, ClientError> {
        self.store
            .captured_chunks(TreePosition::from_raw(end_leaf))?
            .into_iter()
            .find(|chunk| chunk.layer == layer)
            .map(|chunk| chunk.bytes)
            .ok_or(ClientError::CaptureMissing { end_leaf, layer })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_position_finds_every_entry_and_refuses_an_absent_one() {
        let owned: BTreeMap<u64, Gindex> = [(5u64, 10u64), (9, 20), (40, 30)]
            .into_iter()
            .map(|(p, g)| (p, Gindex::from_raw(g)))
            .collect();
        assert_eq!(owned_position(&owned, Gindex::from_raw(10)), Some(5));
        assert_eq!(owned_position(&owned, Gindex::from_raw(20)), Some(9));
        assert_eq!(owned_position(&owned, Gindex::from_raw(30)), Some(40));
        assert_eq!(owned_position(&owned, Gindex::from_raw(99)), None);
        assert_eq!(owned_position(&BTreeMap::new(), Gindex::from_raw(10)), None);
    }

    #[test]
    fn an_open_layer_is_selected_at_full_width_padded_with_slot_zero() {
        let layer = 1;
        let width = chunk_width(layer);
        let frontier = [[1u8; 32], [2u8; 32]];
        let captured = vec![[7u8; 32]; width];

        let (open, count) = select_layer_source(Choice::from(0), Some(&captured), &frontier, layer);
        assert_eq!(count, 2);
        assert_eq!(open.len(), width);
        assert_eq!(&open[..2], &frontier);
        assert!(open[2..].iter().all(|slot| *slot == frontier[0]));

        let (closed, count) =
            select_layer_source(Choice::from(1), Some(&captured), &frontier, layer);
        assert_eq!(count, width);
        assert_eq!(closed, captured);
    }
}
