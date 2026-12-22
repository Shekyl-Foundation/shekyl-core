//! Cross-language consensus parameters from `config/consensus_constants.json`.
//!
//! This crate's `build.rs` generates the values from that file.
//! The CT wire type is also consumed by `shekyl_multisig::intent` via its own
//! `include!` of a file generated from the same JSON.

include!(concat!(
    env!("OUT_DIR"),
    "/consensus_constants_generated.rs"
));

/// The bond floor. Generated once, in `shekyl-archival-retention`. This
/// crate used to emit a second copy of the same JSON key.
pub use shekyl_archival_retention::ARCHIVAL_BOND_FLOOR_ATOMIC;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archival_bond_floor_matches_gate4_calibration() {
        assert_eq!(ARCHIVAL_BOND_FLOOR_ATOMIC, 750_000_000);
    }
}
