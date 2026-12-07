use shekyl_curve_io::CompressedPoint;

use crate::biased_hash_to_point;

mod frozen_points;

#[test]
fn test_vectors() {
    // tests.txt file copied from monero repo
    // https://github.com/monero-project/monero/
    //   blob/ac02af92867590ca80b2779a7bbeafa99ff94dcb/tests/crypto/tests.txt
    let reader = include_str!("./tests.txt");

    for line in reader.lines() {
        let mut words = line.split_whitespace();
        let command = words.next().unwrap();

        match command {
            "check_key" => {
                let key = words.next().unwrap();
                let expected = match words.next().unwrap() {
                    "true" => true,
                    "false" => false,
                    _ => unreachable!("invalid result"),
                };

                let actual =
                    CompressedPoint(hex::decode(key).unwrap().try_into().unwrap()).decompress();
                assert_eq!(actual.is_some(), expected);
            }
            "hash_to_ec" => {
                let bytes = words.next().unwrap();
                let expected = words.next().unwrap();

                let actual = biased_hash_to_point(hex::decode(bytes).unwrap().try_into().unwrap());
                assert_eq!(hex::encode(actual.compress().to_bytes()), expected);
            }
            _ => unreachable!("unknown command"),
        }
    }
}

#[test]
fn single_and_multithreaded_generators() {
    use crate::{FcmpGenerators, FCMP_HELIOS_GENERATORS};
    use shekyl_helioselene::Helios;

    let single = FcmpGenerators::<Helios>::new_internal_singlethreaded(FCMP_HELIOS_GENERATORS);
    let multi =
        FcmpGenerators::<Helios>::new_internal_multithreaded(FCMP_HELIOS_GENERATORS).unwrap();
    assert_eq!(single.generators.g(), multi.generators.g());
    assert_eq!(single.generators.h(), multi.generators.h());
    assert_eq!(
        single.generators.g_bold_slice(),
        multi.generators.g_bold_slice()
    );
    assert_eq!(
        single.generators.h_bold_slice(),
        multi.generators.h_bold_slice()
    );
}

/// Each group generator is torsion-free (the checked constructor takes it),
/// and it is the dalek generator it is named after: the unchecked wrap in
/// `crate::ed25519` rests on both.
#[test]
fn the_group_generators_are_torsion_free() {
    use shekyl_ed25519::EdwardsPoint;
    let pairs: [(&str, &EdwardsPoint, &curve25519_dalek::EdwardsPoint); 5] = [
        ("T", &crate::ed25519::T, &crate::T),
        (
            "FCMP_PLUS_PLUS_U",
            &crate::ed25519::FCMP_PLUS_PLUS_U,
            &crate::FCMP_PLUS_PLUS_U,
        ),
        (
            "FCMP_PLUS_PLUS_V",
            &crate::ed25519::FCMP_PLUS_PLUS_V,
            &crate::FCMP_PLUS_PLUS_V,
        ),
        (
            "PQC_LEAF_COMMITMENT_G_K",
            &crate::ed25519::PQC_LEAF_COMMITMENT_G_K,
            &crate::PQC_LEAF_COMMITMENT_G_K,
        ),
        (
            "PQC_LEAF_COMMITMENT_J",
            &crate::ed25519::PQC_LEAF_COMMITMENT_J,
            &crate::PQC_LEAF_COMMITMENT_J,
        ),
    ];
    for (name, group, dalek) in pairs {
        assert_eq!(**group, *dalek, "{name} wraps its dalek generator");
        let checked = Option::<EdwardsPoint>::from(EdwardsPoint::from_dalek(*dalek));
        assert_eq!(checked, Some(*group), "{name} is torsion-free");
    }
}
