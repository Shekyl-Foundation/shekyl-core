// Provenance: forked from monero-oxide (Shekyl-Foundation/monero-oxide, fcmp++ lineage),
// originally `shekyl-oxide/generators`, last vendored at 2753111c50. Relocated in the
// shekyl-oxide un-vendor (slice 2); upstream changes are read through the upstream watch
// (rust/UPSTREAM_WATCH.toml).

use subtle::ConditionallySelectable;

use curve25519_dalek::edwards::EdwardsPoint;
use group::ff::{Field, PrimeField};
use shekyl_ed25519::FieldElement;

use crate::keccak256;

/// Curve25519's `A`, 486662.
const A: FieldElement =
    FieldElement::from_be_hex("0000000000000000000000000000000000000000000000000000000000076d06");
/// `-A`, `2 ** 255 - 19 - 486662`.
const NEGATIVE_A: FieldElement =
    FieldElement::from_be_hex("7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffff892e7");

fn elligator2_with_uniform_bytes_input(bytes: [u8; 32]) -> EdwardsPoint {
    /*
      Curve25519 is a Montgomery curve with equation `v^2 = u^3 + 486662 u^2 + u`.

      A Curve25519 point `(u, v)` may be mapped to an Ed25519 point `(x, y)` with the map
      `(sqrt(-(A + 2)) u / v, (u - 1) / (u + 1))`.
    */

    // Convert the uniform bytes to a FieldElement
    let r = {
        /*
          This isn't a wide reduction, implying it'd be biased, yet the bias should only be negligible
          due to the shape of the prime number. All elements within the prime field field have a
          `2 / 2^{256}` chance of being selected, except for the first 19 which have a `3 / 2^256`
          chance of being selected. In order for this 'third chance' (the bias) to be relevant, the
          hash function would have to output a number greater than or equal to:

            0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffda

          which is of negligible probability.
        */
        FieldElement::from_u256(&bytes)
    };

    // Per Section 5.5, take `u = 2`. This is the smallest quadratic non-residue in the field
    let ur_square = r.square().double();

    /*
      We know this is non-zero as:

      ```sage
      p = 2**255 - 19
      Mod((p - 1) * inverse_mod(2, p), p).is_square() == False
      ```
    */
    let one_plus_ur_square = FieldElement::ONE + ur_square;
    let one_plus_ur_square_inv = one_plus_ur_square
        .invert()
        .expect("unreachable modulo 2^{255} - 19 due to how `ur_square` was chosen");
    let upsilon = NEGATIVE_A * one_plus_ur_square_inv;
    /*
      Quoting section 5.5,
      "then \epsilon = 1 and x = \upsilon. Otherwise \epsilon = -1, x = \upsilon u r^2"

      Whereas in the specification present in Section 5.2, the expansion of the `u` coordinate when
      `\epsilon = -1` is `-\upsilon - A`. Per Section 5.2, in the "Second case",
      `= -\upsilon - A = \upsilon u r^2`. These two values are equivalent, yet the negation and
      subtract outperform a multiplication.
    */
    let other_candidate = -upsilon - A;

    /*
      Check if `\upsilon` is a valid `u` coordinate by checking for a solution for the square root
      of `\upsilon^3 + A \upsilon^2 + \upsilon`.
    */
    let epsilon = (((upsilon + A) * upsilon.square()) + upsilon)
        .sqrt()
        .is_some();
    let u = <FieldElement>::conditional_select(&other_candidate, &upsilon, epsilon);

    // Map from Curve25519 to Ed25519
    /*
      Elligator 2's specification in section 5.2 says to choose the negative square root as the
      `v` coordinate if `\upsilon` was chosen (as signaled by `\epsilon = 1`). The following
      chooses the odd `y` coordinate if `\upsilon` was chosen, which is functionally equivalent.
    */
    let res = curve25519_dalek::MontgomeryPoint(u.to_repr())
        .to_edwards(epsilon.unwrap_u8())
        .expect("neither Elligator 2 candidate was a square");

    // Ensure this point lies within the prime-order subgroup
    res.mul_by_cofactor()
}

/// Monero's `hash_to_ec` function.
///
/// This achieves parity with <https://github.com/monero-project/monero>
///   /blob/389e3ba1df4a6df4c8f9d116aa239d4c00f5bc78/src/crypto/crypto.cpp#L611, inlining the
/// `ge_fromfe_frombytes_vartime` function (<https://github.com/monero-project/monero>
///   /blob/389e3ba1df4a6df4c8f9d116aa239d4c00f5bc78/src/crypto/crypto-ops.c#L2309). This
/// implementation runs in constant time.
///
/// According to the original authors
/// (<https://web.archive.org/web/20201028121818/https://cryptonote.org/whitepaper.pdf>), this would
/// implement <https://arxiv.org/abs/0706.1448.> Shen Noether also describes the algorithm
/// (<https://web.getmonero.org/resources/research-lab/pubs/ge_fromfe.pdf>), yet without reviewing
/// its security and in a very straight-forward fashion.
///
/// In reality, this implements Elligator 2 as detailed in
/// "Elligator: Elliptic-curve points indistinguishable from uniform random strings"
/// (<https://eprint.iacr.org/2013/325>). Specifically, Section 5.5 details the application of
/// Elligator 2 to Curve25519, after which the result is mapped to Ed25519.
///
/// As this only applies Elligator 2 once, it's limited to a subset of points where a certain
/// derivative of their `u` coordinates (in Montgomery form) are quadratic residues. It's biased
/// accordingly.
pub fn biased_hash_to_point(bytes: [u8; 32]) -> EdwardsPoint {
    elligator2_with_uniform_bytes_input(keccak256(&bytes))
}

/// A non-biased hash to point.
///
/// This internally invokes `biased_hash_to_point` twice, summing the results, which has been
/// demonstrated to generate the entire elliptic curve with minimal bias.
pub fn hash_to_point(bytes: [u8; 32]) -> EdwardsPoint {
    use blake2::Digest;
    let hashed: [u8; 64] = blake2::Blake2b512::digest(bytes).into();
    elligator2_with_uniform_bytes_input(hashed[..32].try_into().unwrap())
        + elligator2_with_uniform_bytes_input(hashed[32..].try_into().unwrap())
}

#[test]
fn constants() {
    assert_eq!(A, FieldElement::from(486_662u64));
    assert_eq!(NEGATIVE_A, -A);
}
