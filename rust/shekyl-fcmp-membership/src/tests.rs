// Provenance: from monero-oxide's `crypto/fcmps` (upstream monero-oxide/monero-oxide; the Shekyl
// fork, Shekyl-Foundation/monero-oxide), last vendored at fork commit 100473a166. First-party in
// shekyl-core since 2026-12-04; upstream changes are read and ported by review. Licence: MIT
// (LICENSE). See README.md, "Provenance".

#![allow(
    clippy::manual_is_multiple_of,
    reason = "inherited from the audited fcmps (Veridise), kept as audited; see README.md, \"Provenance\""
)]

use rand_core::OsRng;

use generic_array::typenum::U;

use shekyl_ciphersuite::{group::Group as _, Ciphersuite};
use shekyl_ec_divisors::{DivisorError, ScalarDecomposition};
use shekyl_ed25519::Ed25519;
use shekyl_helioselene::{Helios, Selene};
use shekyl_multiexp::multiexp_vartime;

use crate::{tree::hash_grow, *};

struct Ed25519Params;
impl DiscreteLogParameter for Ed25519Params {
    #[allow(clippy::as_conversions)]
    type ScalarBits = U<{ <<Ed25519 as Ciphersuite>::F as PrimeField>::NUM_BITS as usize }>;
}

struct SeleneParams;
impl DiscreteLogParameter for SeleneParams {
    #[allow(clippy::as_conversions)]
    type ScalarBits = U<{ <<Selene as Ciphersuite>::F as PrimeField>::NUM_BITS as usize }>;
}

struct HeliosParams;
impl DiscreteLogParameter for HeliosParams {
    #[allow(clippy::as_conversions)]
    type ScalarBits = U<{ <<Helios as Ciphersuite>::F as PrimeField>::NUM_BITS as usize }>;
}

#[derive(Clone)]
struct ShekylCurves;
impl FcmpCurves for ShekylCurves {
    type OC = Ed25519;
    type OcParameters = Ed25519Params;
    type C1 = Selene;
    type C1Parameters = SeleneParams;
    type C2 = Helios;
    type C2Parameters = HeliosParams;
}

#[allow(clippy::type_complexity)]
fn random_params(
    input_limit: usize,
) -> (
    <Ed25519 as Ciphersuite>::G,
    <Ed25519 as Ciphersuite>::G,
    <Ed25519 as Ciphersuite>::G,
    <Ed25519 as Ciphersuite>::G,
    <Ed25519 as Ciphersuite>::G,
    FcmpParams<ShekylCurves>,
) {
    let G = <Ed25519 as Ciphersuite>::G::random(&mut OsRng);
    let T = <Ed25519 as Ciphersuite>::G::random(&mut OsRng);
    let U = <Ed25519 as Ciphersuite>::G::random(&mut OsRng);
    let V = <Ed25519 as Ciphersuite>::G::random(&mut OsRng);
    let J = <Ed25519 as Ciphersuite>::G::random(&mut OsRng);

    let params = FcmpParams::<ShekylCurves>::new(
        shekyl_gbp::tests::insecure_test_generators::<_, Selene>(
            &mut OsRng,
            2 * (input_limit * 256),
        )
        .unwrap(),
        shekyl_gbp::tests::insecure_test_generators::<_, Helios>(
            &mut OsRng,
            2 * (input_limit * 128),
        )
        .unwrap(),
        <Selene as Ciphersuite>::G::random(&mut OsRng),
        <Helios as Ciphersuite>::G::random(&mut OsRng),
        G,
        T,
        U,
        V,
        J,
    );
    (G, T, U, V, J, params)
}

fn random_output() -> Output<<Ed25519 as Ciphersuite>::G> {
    let O = <Ed25519 as Ciphersuite>::G::random(&mut OsRng);
    let I = <Ed25519 as Ciphersuite>::G::random(&mut OsRng);
    let C = <Ed25519 as Ciphersuite>::G::random(&mut OsRng);
    Output::new(O, I, C).unwrap()
}

/// A random PQC leaf commitment point `CM` (in production `k·G_k + r·J`; here
/// any point, since the opening is proven against the blind's own `r`).
fn random_cm() -> <Ed25519 as Ciphersuite>::G {
    <Ed25519 as Ciphersuite>::G::random(&mut OsRng)
}
/// The leaf's 4th scalar: the commitment point's Wei25519 x-coordinate.
fn cm_x(cm: <Ed25519 as Ciphersuite>::G) -> <Selene as Ciphersuite>::F {
    <Ed25519 as Ciphersuite>::G::to_xy(cm).unwrap().0
}

fn flatten_output_scalars(
    output: &Output<<Ed25519 as Ciphersuite>::G>,
    h_pqc: &<Selene as Ciphersuite>::F,
) -> Vec<<Selene as Ciphersuite>::F> {
    let O = <Ed25519 as Ciphersuite>::G::to_xy(output.O).unwrap();
    let I = <Ed25519 as Ciphersuite>::G::to_xy(output.I).unwrap();
    let C = <Ed25519 as Ciphersuite>::G::to_xy(output.C).unwrap();
    vec![O.0, I.0, C.0, *h_pqc]
}

fn random_path(
    params: &FcmpParams<ShekylCurves>,
    layers: usize,
) -> (Path<ShekylCurves>, TreeRoot<Selene, Helios>) {
    assert!(layers >= 1);

    let mut leaves = vec![];
    let mut leaves_cm: Vec<<Ed25519 as Ciphersuite>::G> = vec![];
    while leaves.len() < LAYER_ONE_LEN {
        leaves.push(random_output());
        leaves_cm.push(random_cm());
    }
    let leaves_h_pqc: Vec<<Selene as Ciphersuite>::F> =
        leaves_cm.iter().map(|cm| cm_x(*cm)).collect();

    let output_idx =
        usize::try_from(OsRng.next_u64() % u64::try_from(leaves.len()).unwrap()).unwrap();
    let output = leaves[output_idx];
    let output_cm = leaves_cm[output_idx];

    let leaves_cm_x = leaves_h_pqc.clone();

    let mut selene_hash = Some({
        let mut scalars = vec![];
        for (output, h_pqc) in leaves.iter().zip(leaves_h_pqc.iter()) {
            scalars.extend(flatten_output_scalars(output, h_pqc));
        }
        let mut multiexp = vec![];
        for (scalar, point) in scalars.iter().zip(params.curve_1_generators.g_bold_slice()) {
            multiexp.push((*scalar, *point));
        }
        params.curve_1_hash_init + multiexp_vartime(&multiexp)
    });
    let mut helios_hash = None;

    let mut curve_2_layers = vec![];
    let mut curve_1_layers = vec![];
    loop {
        if layers == 1 {
            break;
        }

        let mut curve_2_layer = vec![];
        while curve_2_layer.len() < LAYER_TWO_LEN {
            curve_2_layer.push(<Selene as Ciphersuite>::G::random(&mut OsRng));
        }
        let layer_len = curve_2_layer.len();
        curve_2_layer[usize::try_from(OsRng.next_u64()).unwrap() % layer_len] =
            selene_hash.take().unwrap();
        let curve_2_layer = curve_2_layer
            .into_iter()
            .map(|point| <Selene as Ciphersuite>::G::to_xy(point).unwrap().0)
            .collect::<Vec<_>>();

        helios_hash = Some({
            let mut multiexp = vec![];
            for (scalar, point) in curve_2_layer
                .iter()
                .zip(params.curve_2_generators.g_bold_slice())
            {
                multiexp.push((*scalar, *point));
            }
            params.curve_2_hash_init + multiexp_vartime(&multiexp)
        });

        curve_2_layers.push(curve_2_layer);

        if (1 + curve_1_layers.len() + curve_2_layers.len()) == layers {
            break;
        }

        let mut curve_1_layer = vec![];
        while curve_1_layer.len() < LAYER_ONE_LEN {
            curve_1_layer.push(<Helios as Ciphersuite>::G::random(&mut OsRng));
        }
        let layer_len = curve_1_layer.len();
        curve_1_layer[usize::try_from(OsRng.next_u64()).unwrap() % layer_len] =
            helios_hash.take().unwrap();
        let curve_1_layer = curve_1_layer
            .into_iter()
            .map(|point| <Helios as Ciphersuite>::G::to_xy(point).unwrap().0)
            .collect::<Vec<_>>();

        selene_hash = Some({
            let mut multiexp = vec![];
            for (scalar, point) in curve_1_layer
                .iter()
                .zip(params.curve_1_generators.g_bold_slice())
            {
                multiexp.push((*scalar, *point));
            }
            params.curve_1_hash_init + multiexp_vartime(&multiexp)
        });

        curve_1_layers.push(curve_1_layer);

        if (1 + curve_1_layers.len() + curve_2_layers.len()) == layers {
            break;
        }
    }

    let root = if let Some(selene_hash) = selene_hash {
        TreeRoot::<Selene, Helios>::C1(selene_hash)
    } else {
        TreeRoot::<Selene, Helios>::C2(helios_hash.unwrap())
    };

    (
        Path {
            output,
            output_cm,
            leaves,
            leaves_cm_x,
            curve_2_layers,
            curve_1_layers,
        },
        root,
    )
}

fn random_paths(
    params: &FcmpParams<ShekylCurves>,
    layers: usize,
    paths: usize,
) -> (Vec<Path<ShekylCurves>>, TreeRoot<Selene, Helios>) {
    assert!(paths >= 1);
    assert!(paths <= LAYER_ONE_LEN.min(LAYER_TWO_LEN));

    let mut res = vec![];
    for _ in 0..paths {
        let (path, _root) = random_path(params, layers);
        res.push(path);
    }

    let root = if layers == 1 {
        let mut outputs = vec![];
        let mut outputs_h_pqc = vec![];
        for path in &res {
            outputs.push(path.output);
            outputs_h_pqc.push(cm_x(path.output_cm));
        }
        while outputs.len() < LAYER_ONE_LEN {
            outputs.push(random_output());
            outputs_h_pqc.push(cm_x(random_cm()));
        }

        let mut indices: Vec<usize> = (0..outputs.len()).collect();
        let mut shuffled_outputs = vec![];
        let mut shuffled_h_pqc = vec![];
        while !indices.is_empty() {
            let i =
                usize::try_from(OsRng.next_u64() % u64::try_from(indices.len()).unwrap()).unwrap();
            let idx = indices.swap_remove(i);
            shuffled_outputs.push(outputs[idx]);
            shuffled_h_pqc.push(outputs_h_pqc[idx]);
        }

        for path in &mut res {
            path.leaves = shuffled_outputs.clone();
            path.leaves_cm_x = shuffled_h_pqc.clone();
        }

        let mut new_leaves_layer = vec![];
        for (output, h_pqc) in shuffled_outputs.iter().zip(shuffled_h_pqc.iter()) {
            new_leaves_layer.extend(flatten_output_scalars(output, h_pqc));
        }

        TreeRoot::C1(
            hash_grow(
                &params.curve_1_generators,
                params.curve_1_hash_init,
                0,
                <Selene as Ciphersuite>::F::ZERO,
                &new_leaves_layer,
            )
            .unwrap(),
        )
    } else if (layers % 2) == 0 {
        let mut branch = vec![];
        for path in &res {
            branch.push(
                <Selene as Ciphersuite>::G::to_xy(
                    if let Some(branch) = path.curve_1_layers.last() {
                        hash_grow(
                            &params.curve_1_generators,
                            params.curve_1_hash_init,
                            0,
                            <Selene as Ciphersuite>::F::ZERO,
                            branch,
                        )
                        .unwrap()
                    } else {
                        let mut leaves_layer = vec![];
                        for (output, cm_x) in path.leaves.iter().zip(path.leaves_cm_x.iter()) {
                            let O = <Ed25519 as Ciphersuite>::G::to_xy(output.O).unwrap();
                            let I = <Ed25519 as Ciphersuite>::G::to_xy(output.I).unwrap();
                            let C = <Ed25519 as Ciphersuite>::G::to_xy(output.C).unwrap();
                            leaves_layer.extend(&[O.0, I.0, C.0, *cm_x]);
                        }

                        hash_grow(
                            &params.curve_1_generators,
                            params.curve_1_hash_init,
                            0,
                            <Selene as Ciphersuite>::F::ZERO,
                            &leaves_layer,
                        )
                        .unwrap()
                    },
                )
                .unwrap()
                .0,
            );
        }
        while branch.len() < LAYER_TWO_LEN {
            branch.push(<Helios as Ciphersuite>::F::random(&mut OsRng));
        }
        let mut shuffled_branch = vec![];
        while !branch.is_empty() {
            let i =
                usize::try_from(OsRng.next_u64() % u64::try_from(branch.len()).unwrap()).unwrap();
            shuffled_branch.push(branch.swap_remove(i));
        }

        for path in &mut res {
            *path.curve_2_layers.last_mut().unwrap() = shuffled_branch.clone();
        }

        TreeRoot::C2(
            hash_grow(
                &params.curve_2_generators,
                params.curve_2_hash_init,
                0,
                <Helios as Ciphersuite>::F::ZERO,
                &shuffled_branch,
            )
            .unwrap(),
        )
    } else {
        let mut branch = vec![];
        for path in &res {
            branch.push(
                <Helios as Ciphersuite>::G::to_xy({
                    let branch = path.curve_2_layers.last().unwrap();
                    hash_grow(
                        &params.curve_2_generators,
                        params.curve_2_hash_init,
                        0,
                        <Helios as Ciphersuite>::F::ZERO,
                        branch,
                    )
                    .unwrap()
                })
                .unwrap()
                .0,
            );
        }
        while branch.len() < LAYER_ONE_LEN {
            branch.push(<Selene as Ciphersuite>::F::random(&mut OsRng));
        }
        let mut shuffled_branch = vec![];
        while !branch.is_empty() {
            let i =
                usize::try_from(OsRng.next_u64() % u64::try_from(branch.len()).unwrap()).unwrap();
            shuffled_branch.push(branch.swap_remove(i));
        }

        for path in &mut res {
            *path.curve_1_layers.last_mut().unwrap() = shuffled_branch.clone();
        }

        TreeRoot::C1(
            hash_grow(
                &params.curve_1_generators,
                params.curve_1_hash_init,
                0,
                <Selene as Ciphersuite>::F::ZERO,
                &shuffled_branch,
            )
            .unwrap(),
        )
    };

    // Verify each of these paths are valid
    for path in &res {
        assert!(path.leaves.iter().any(|output| output == &path.output));

        let mut leaves_layer = vec![];
        for (output, cm_x) in path.leaves.iter().zip(path.leaves_cm_x.iter()) {
            let O = <Ed25519 as Ciphersuite>::G::to_xy(output.O).unwrap();
            let I = <Ed25519 as Ciphersuite>::G::to_xy(output.I).unwrap();
            let C = <Ed25519 as Ciphersuite>::G::to_xy(output.C).unwrap();
            leaves_layer.extend(&[O.0, I.0, C.0, *cm_x]);
        }

        let mut c1_hash = Some(
            <Selene as Ciphersuite>::G::to_xy(
                hash_grow(
                    &params.curve_1_generators,
                    params.curve_1_hash_init,
                    0,
                    <Selene as Ciphersuite>::F::ZERO,
                    &leaves_layer,
                )
                .unwrap(),
            )
            .unwrap()
            .0,
        );
        let mut c2_hash = None;

        let mut c1s = path.curve_1_layers.iter();
        let mut c2s = path.curve_2_layers.iter();
        loop {
            if let Some(layer) = c2s.next() {
                assert!(layer.iter().any(|leaf| leaf == &c1_hash.unwrap()));
                c1_hash = None;
                c2_hash = Some(
                    <Helios as Ciphersuite>::G::to_xy(
                        hash_grow(
                            &params.curve_2_generators,
                            params.curve_2_hash_init,
                            0,
                            <Helios as Ciphersuite>::F::ZERO,
                            layer,
                        )
                        .unwrap(),
                    )
                    .unwrap()
                    .0,
                );
            } else {
                assert!(c1s.next().is_none());
            }

            if let Some(layer) = c1s.next() {
                assert!(layer.iter().any(|leaf| leaf == &c2_hash.unwrap()));
                c2_hash = None;
                c1_hash = Some(
                    <Selene as Ciphersuite>::G::to_xy(
                        hash_grow(
                            &params.curve_1_generators,
                            params.curve_1_hash_init,
                            0,
                            <Selene as Ciphersuite>::F::ZERO,
                            layer,
                        )
                        .unwrap(),
                    )
                    .unwrap()
                    .0,
                );
            } else {
                assert!(c2s.next().is_none());
                break;
            }
        }
        match root {
            TreeRoot::C1(root) => {
                assert_eq!(
                    <Selene as Ciphersuite>::G::to_xy(root).unwrap().0,
                    c1_hash.unwrap()
                );
            }
            TreeRoot::C2(root) => {
                assert_eq!(
                    <Helios as Ciphersuite>::G::to_xy(root).unwrap().0,
                    c2_hash.unwrap()
                );
            }
        }
    }

    (res, root)
}

fn random_output_blinds(
    G: <Ed25519 as Ciphersuite>::G,
    T: <Ed25519 as Ciphersuite>::G,
    U: <Ed25519 as Ciphersuite>::G,
    V: <Ed25519 as Ciphersuite>::G,
    J: <Ed25519 as Ciphersuite>::G,
) -> OutputBlinds<<Ed25519 as Ciphersuite>::G> {
    let output_blinds_start = std::time::Instant::now();
    let res = OutputBlinds::new(
        OBlind::new(
            T,
            ScalarDecomposition::new(<Ed25519 as Ciphersuite>::F::random(&mut OsRng)).unwrap(),
        )
        .unwrap(),
        IBlind::new(
            U,
            V,
            ScalarDecomposition::new(<Ed25519 as Ciphersuite>::F::random(&mut OsRng)).unwrap(),
        )
        .unwrap(),
        IBlindBlind::new(
            T,
            ScalarDecomposition::new(<Ed25519 as Ciphersuite>::F::random(&mut OsRng)).unwrap(),
        )
        .unwrap(),
        CBlind::new(
            G,
            ScalarDecomposition::new(<Ed25519 as Ciphersuite>::F::random(&mut OsRng)).unwrap(),
        )
        .unwrap(),
        KBlind::new(
            J,
            ScalarDecomposition::new(<Ed25519 as Ciphersuite>::F::random(&mut OsRng)).unwrap(),
        )
        .unwrap(),
    );
    println!(
        "Output blinds took {}ms to calculate",
        output_blinds_start.elapsed().as_millis()
    );
    res
}

fn blind_branches(
    params: &FcmpParams<ShekylCurves>,
    branches: Branches<ShekylCurves>,
    output_blinds: Vec<OutputBlinds<<Ed25519 as Ciphersuite>::G>>,
) -> BranchesWithBlinds<ShekylCurves> {
    let branch_blinds_start = std::time::Instant::now();
    let mut branches_1_blinds = vec![];
    for _ in 0..branches.necessary_c1_blinds() {
        branches_1_blinds.push(
            BranchBlind::<<Selene as Ciphersuite>::G>::new(
                params.curve_1_generators.h(),
                ScalarDecomposition::new(<Selene as Ciphersuite>::F::random(&mut OsRng)).unwrap(),
            )
            .unwrap(),
        );
    }

    let mut branches_2_blinds = vec![];
    for _ in 0..branches.necessary_c2_blinds() {
        branches_2_blinds.push(
            BranchBlind::<<Helios as Ciphersuite>::G>::new(
                params.curve_2_generators.h(),
                ScalarDecomposition::new(<Helios as Ciphersuite>::F::random(&mut OsRng)).unwrap(),
            )
            .unwrap(),
        );
    }
    println!(
        "{} C1 branch blinds and {} C2 branch blinds took {}ms to calculate",
        branches.necessary_c1_blinds(),
        branches.necessary_c2_blinds(),
        branch_blinds_start.elapsed().as_millis()
    );

    branches
        .blind(output_blinds, branches_1_blinds, branches_2_blinds)
        .unwrap()
}

#[inline(never)]
fn verify_fn(
    iters: usize,
    batch: usize,
    proof: &Fcmp<ShekylCurves>,
    params: &FcmpParams<ShekylCurves>,
    root: TreeRoot<Selene, Helios>,
    layers: usize,
    inputs: &[Input<<Selene as Ciphersuite>::F>],
) {
    let mut times = vec![];
    for _ in 0..iters {
        let instant = std::time::Instant::now();

        let mut verifier_1 = shekyl_gbp::Generators::batch_verifier();
        let mut verifier_2 = shekyl_gbp::Generators::batch_verifier();

        for _ in 0..batch {
            proof
                .verify(
                    &mut OsRng,
                    &mut verifier_1,
                    &mut verifier_2,
                    params,
                    root,
                    layers,
                    inputs,
                )
                .unwrap();
        }

        assert!(params.curve_1_generators.verify(verifier_1));
        assert!(params.curve_2_generators.verify(verifier_2));

        times.push(instant.elapsed().as_millis());
    }
    times.sort_unstable();
    println!(
        "Median time to verify {batch} proof(s) was {}ms (n={iters})",
        times[times.len() / 2]
    );
}

fn input_for(
    output_blinds: &OutputBlinds<<Ed25519 as Ciphersuite>::G>,
    output: &Output<<Ed25519 as Ciphersuite>::G>,
    cm: <Ed25519 as Ciphersuite>::G,
) -> Input<<Selene as Ciphersuite>::F> {
    output_blinds.blind(output, cm).unwrap()
}

#[test]
fn a_blind_names_why_its_divisor_is_unusable() {
    let scalar =
        || ScalarDecomposition::new(<Ed25519 as Ciphersuite>::F::random(&mut OsRng)).unwrap();
    let identity = <Ed25519 as Ciphersuite>::G::identity();
    let refused = Some(UnusableDivisor::Divisor(DivisorError::IdentityPoint));
    assert_eq!(OBlind::new(identity, scalar()).err(), refused);
    assert_eq!(
        IBlind::new(<Ed25519 as Ciphersuite>::G::generator(), identity, scalar()).err(),
        refused
    );
    assert_eq!(KBlind::new(identity, scalar()).err(), refused);
}

#[test]
fn test_single_input() {
    let (G, T, U, V, J, params) = random_params(1);

    let output_blinds = || random_output_blinds(G, T, U, V, J);

    for layers in 1..=(TARGET_LAYERS + 1) {
        println!("Testing a proof with 1 input and {layers} layers");

        let (path, root) = random_path(&params, layers);
        let output = path.output;
        let cm = path.output_cm;

        let branches = Branches::new(vec![path]).unwrap();

        let output_blinds = output_blinds();
        let input = input_for(&output_blinds, &output, cm);

        let proof = Fcmp::prove(
            &mut OsRng,
            &params,
            blind_branches(&params, branches, vec![output_blinds]),
        )
        .unwrap();

        verify_fn(1, 1, &proof, &params, root, layers, &[input]);
    }
}

#[test]
fn test_multiple_inputs() {
    let (G, T, U, V, J, params) = random_params(8);

    let mut all_proofs = vec![];

    for paths in 2..=4 {
        for layers in 1..=4 {
            println!("Testing a proof with {paths} inputs and {layers} layers");

            let (paths, root) = random_paths(&params, layers, paths);

            let mut output_blinds = vec![];
            for _ in 0..paths.len() {
                output_blinds.push(random_output_blinds(G, T, U, V, J));
            }

            let mut inputs = vec![];
            for (path, ob) in paths.iter().zip(&output_blinds) {
                inputs.push(input_for(ob, &path.output, path.output_cm));
            }

            let branches = Branches::new(paths).unwrap();

            let proof = Fcmp::prove(
                &mut OsRng,
                &params,
                blind_branches(&params, branches, output_blinds),
            )
            .unwrap();
            all_proofs.push((root, layers, inputs.clone(), proof.clone()));

            verify_fn(1, 1, &proof, &params, root, layers, &inputs);
        }
    }

    let mut verifier_1 = shekyl_gbp::Generators::batch_verifier();
    let mut verifier_2 = shekyl_gbp::Generators::batch_verifier();

    for (root, layers, inputs, proof) in all_proofs {
        proof
            .verify(
                &mut OsRng,
                &mut verifier_1,
                &mut verifier_2,
                &params,
                root,
                layers,
                &inputs,
            )
            .unwrap();
    }
    assert!(params.curve_1_generators.verify(verifier_1));
    assert!(params.curve_2_generators.verify(verifier_2));
}

#[test]
fn test_malleated_proofs() {
    let (G, T, U, V, J, params) = random_params(2);

    for paths in [1, 2] {
        for layers in [1, 2] {
            let (paths_points, root) = random_paths(&params, layers, paths);

            let mut output_blinds = vec![];
            for _ in 0..paths {
                output_blinds.push(random_output_blinds(G, T, U, V, J));
            }

            let mut inputs = vec![];
            for (path, ob) in paths_points.iter().zip(&output_blinds) {
                inputs.push(input_for(ob, &path.output, path.output_cm));
            }

            let branches = Branches::new(paths_points).unwrap();

            let mut buf = vec![];
            {
                let proof = Fcmp::prove(
                    &mut OsRng,
                    &params,
                    blind_branches(&params, branches, output_blinds),
                )
                .unwrap();
                proof.write(&mut buf).unwrap();
            }

            for i in 0..buf.len() {
                let mut buf = buf.clone();
                let existing_byte = buf[i];
                while buf[i] == existing_byte {
                    buf[i] = u8::try_from(OsRng.next_u64() & u64::from(u8::MAX)).unwrap();
                }
                if let Ok(proof) = Fcmp::read(&mut buf.as_slice(), paths, layers) {
                    let mut verifier_1 = shekyl_gbp::Generators::batch_verifier();
                    let mut verifier_2 = shekyl_gbp::Generators::batch_verifier();

                    if proof
                        .verify(
                            &mut OsRng,
                            &mut verifier_1,
                            &mut verifier_2,
                            &params,
                            root,
                            layers,
                            &inputs,
                        )
                        .is_ok()
                    {
                        let valid = params.curve_1_generators.verify(verifier_1)
                            && params.curve_2_generators.verify(verifier_2);
                        assert!(!valid, "malleated proof yet still verified");
                    }
                }
            }
        }
    }
}

/// The binding-falsifier (Shekyl `PL-D3`): a verifier presented with a public
/// point `K` the leaf's commitment does not open to under the prover's blind
/// must reject — the leg binds the revealed key to the committed one.
#[test]
fn test_wrong_opening_fails() {
    let (G, T, U, V, J, params) = random_params(1);

    let output_blinds = random_output_blinds(G, T, U, V, J);

    let (path, root) = random_path(&params, 1);
    let output = path.output;
    let cm = path.output_cm;

    let branches = Branches::new(vec![path]).unwrap();

    // Use a WRONG K (a key the commitment does not open to) in the verifier input
    let mut input = output_blinds.blind(&output, cm).unwrap();
    input.K = <Ed25519 as Ciphersuite>::G::to_xy(random_cm()).unwrap();

    let blinded = blind_branches(&params, branches, vec![output_blinds]);
    let proof = Fcmp::prove(&mut OsRng, &params, blinded).unwrap();

    let mut verifier_1 = shekyl_gbp::Generators::batch_verifier();
    let mut verifier_2 = shekyl_gbp::Generators::batch_verifier();
    proof
        .verify(
            &mut OsRng,
            &mut verifier_1,
            &mut verifier_2,
            &params,
            root,
            1,
            &[input],
        )
        .unwrap();
    let valid = params.curve_1_generators.verify(verifier_1)
        && params.curve_2_generators.verify(verifier_2);
    assert!(!valid, "proof with a wrong opening (K) must not verify");
}

#[test]
fn prove_benchmark() {
    const RUNS: usize = 10;

    let (G, T, U, V, J, params) = random_params(8);

    for paths in 1..=4 {
        let mut set_size = 1u64;
        for i in 0..TARGET_LAYERS {
            if i % 2 == 0 {
                set_size *= u64::try_from(LAYER_ONE_LEN).unwrap();
            } else {
                set_size *= u64::try_from(LAYER_TWO_LEN).unwrap();
            }
        }

        let mut total_time = 0;
        for _ in 0..RUNS {
            let (paths_points, _root) = random_paths(&params, TARGET_LAYERS, paths);

            let branches = Branches::new(paths_points).unwrap();

            let prove_start = std::time::Instant::now();

            let mut output_blinds = vec![];
            for _ in 0..paths {
                output_blinds.push(random_output_blinds(G, T, U, V, J));
            }

            let proof = Fcmp::prove(
                &mut OsRng,
                &params,
                blind_branches(&params, branches, output_blinds),
            )
            .unwrap();

            core::hint::black_box(proof);

            total_time += prove_start.elapsed().as_millis();
        }
        #[allow(clippy::print_literal)]
        {
            println!(
                "{} for {RUNS} {}-input FCMPs with a set size of {} took an average of {}ms each",
                "Sequentially proving",
                paths,
                set_size,
                total_time / u128::try_from(RUNS).unwrap()
            );
        }
    }
}

#[test]
fn verify_benchmark() {
    let (G, T, U, V, J, params) = random_params(1);

    let (path, root) = random_path(&params, TARGET_LAYERS);
    let output = path.output;
    let cm = path.output_cm;

    let branches = Branches::new(vec![path]).unwrap();

    let output_blinds = random_output_blinds(G, T, U, V, J);
    let input = input_for(&output_blinds, &output, cm);

    let proof = Fcmp::prove(
        &mut OsRng,
        &params,
        blind_branches(&params, branches, vec![output_blinds]),
    )
    .unwrap();

    verify_fn(
        100,
        1,
        &proof,
        &params,
        root,
        TARGET_LAYERS,
        core::slice::from_ref(&input),
    );
    verify_fn(
        100,
        10,
        &proof,
        &params,
        root,
        TARGET_LAYERS,
        core::slice::from_ref(&input),
    );
    verify_fn(100, 100, &proof, &params, root, TARGET_LAYERS, &[input]);
}

#[test]
fn proof_sizes() {
    for inputs in 0..=256 {
        println!(
            "Proof size for {inputs} inputs: {}",
            Fcmp::<ShekylCurves>::proof_size(inputs, TARGET_LAYERS)
        );
    }
}
