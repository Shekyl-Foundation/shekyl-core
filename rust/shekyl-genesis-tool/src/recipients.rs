// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Genesis recipients file: schema, loading, and the allocation invariants.
//!
//! The on-disk schema is unchanged from the C++-tool era
//! (`{"network": …, "recipients": [{"label", "address", "amount_atomic"}]}`),
//! but validation is stricter: unknown keys are rejected (the old tool's
//! `amount_coins` escape hatch is gone) and addresses must be in canonical
//! (post-#327, ek_bind-tagged) form for the expected network.
//!
//! **The file is the allocation.** Who genesis pays and how much is the
//! published recipients file and nothing else (`docs/GENESIS_ALLOCATIONS.md`):
//! the tool holds no count, amount or total of its own to compare it with.
//! It refuses only what cannot become a genesis transaction — an address
//! that is not payable on the network, more outputs than a transaction
//! carries ([`MAX_OUTPUTS`]), or a sum that overflows. The sum is
//! [`checked_recipient_sum`]; a ceremony cohort calls the same function
//! before it draws a seed. Genesis's emission is the sum the file gives:
//! the validator accepts block 0's amount as configured (CEN-F11) and
//! counts it into `coins_generated`.

use std::path::Path;

use shekyl_address::{Network, ShekylAddress, PQC_PAYLOAD_LEN};
use shekyl_units::AtomicUnits;
use shekyl_wire::transaction::MAX_OUTPUTS;

use crate::{invalid, GenesisToolError};

/// The message both amount doors return when the coinbase sum does not fit
/// in `u64`. One string, so a ceremony and a recipients file cannot drift.
pub(crate) const RECIPIENT_SUM_OVERFLOWS: &str = "recipient amount sum overflows u64";

/// The coinbase amount sum. The recipients file and a ceremony cohort both
/// call this, so the two doors cannot disagree about overflow. An empty
/// iterator sums to [`AtomicUnits::ZERO`]: a leafless genesis coinbase is
/// valid (CEN-F4 exempts block 0 from the one-output rule). A ceremony
/// never asks for an empty set.
pub(crate) fn checked_recipient_sum(
    amounts: impl IntoIterator<Item = AtomicUnits>,
) -> Result<AtomicUnits, GenesisToolError> {
    AtomicUnits::checked_sum(amounts).ok_or_else(|| invalid(RECIPIENT_SUM_OVERFLOWS))
}

/// The recipients file, as committed at `config/genesis_recipients.<net>.json`.
#[derive(Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecipientsFile {
    /// Network name: the table row's, `"mainnet"` | `"testnet"` | `"stagenet"` | `"regtest"`.
    pub network: String,
    /// The genesis recipients, in output-index order.
    pub recipients: Vec<RecipientEntry>,
}

/// One recipient entry in the file.
#[derive(Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecipientEntry {
    /// Human-readable label (published; not consensus data).
    #[serde(default)]
    pub label: String,
    /// Full three-segment post-#327 address, canonical form.
    pub address: String,
    /// Allocation in atomic units (1 SKL = 10⁹ atomic).
    pub amount_atomic: u64,
}

/// A validated recipient: decoded address plus the canonical re-encoding
/// (the byte string the deterministic tx-key derivation commits to).
pub struct Recipient {
    /// Decoded address (spend/view keys + ML-KEM encap key).
    pub address: ShekylAddress,
    /// Canonical address string (round-tripped through encode).
    pub canonical: String,
    /// Allocation in atomic units.
    pub amount: u64,
    /// Label from the file.
    pub label: String,
}

/// Parse and validate a recipients file body for `expected` network.
///
/// Enforces: network match, no more recipients than a transaction has
/// outputs ([`MAX_OUTPUTS`]), an amount sum that fits `u64`, and every
/// address decodable **for that network**, PQC-payable, and already in
/// canonical form (so the committed file is exactly what the tx-key
/// derivation hashes). Counts and amounts are the file's own: nothing here
/// prefers one allocation to another.
pub fn parse_and_validate(
    json: &str,
    expected: Network,
) -> Result<Vec<Recipient>, GenesisToolError> {
    let file: RecipientsFile = serde_json::from_str(json)?;

    let want_net = expected.name();
    if file.network != want_net {
        return Err(invalid(format!(
            "recipients file is for network `{}`, expected `{want_net}`",
            file.network
        )));
    }

    // Genesis pays each recipient one output of its coinbase, and no
    // transaction carries more outputs than the wire admits.
    if file.recipients.len() > MAX_OUTPUTS {
        return Err(invalid(format!(
            "genesis pays each recipient one output, and a transaction carries at most \
             {MAX_OUTPUTS}; the file has {} recipients",
            file.recipients.len()
        )));
    }

    // The sum is the emission. Refuse an overflow before decoding addresses:
    // the arithmetic is the cheap check, and it is the same sum a ceremony
    // runs before it draws a seed. `from_raw` is the JSON edge.
    checked_recipient_sum(
        file.recipients
            .iter()
            .map(|entry| AtomicUnits::from_raw(entry.amount_atomic)),
    )?;

    let mut out = Vec::with_capacity(file.recipients.len());
    for (i, entry) in file.recipients.into_iter().enumerate() {
        let address = ShekylAddress::decode_for_network(&entry.address, expected)
            .map_err(|e| invalid(format!("recipient {i} address: {e:?}")))?;
        if address.ml_kem_encap_key.len() != PQC_PAYLOAD_LEN {
            return Err(invalid(format!(
                "recipient {i} address has no full ML-KEM segment ({} bytes, need \
                 {PQC_PAYLOAD_LEN}) — a display-form address cannot be paid",
                address.ml_kem_encap_key.len()
            )));
        }
        let canonical = address
            .encode()
            .map_err(|e| invalid(format!("recipient {i} address re-encode: {e:?}")))?;
        if canonical != entry.address {
            return Err(invalid(format!(
                "recipient {i} address is not in canonical form; commit the canonical \
                 encoding instead:\n{canonical}"
            )));
        }

        out.push(Recipient {
            address,
            canonical,
            amount: entry.amount_atomic,
            label: entry.label,
        });
    }

    Ok(out)
}

/// [`parse_and_validate`] over a file path.
pub fn load_and_validate(
    path: &Path,
    expected: Network,
) -> Result<Vec<Recipient>, GenesisToolError> {
    let body = std::fs::read_to_string(path).map_err(|e| {
        invalid(format!(
            "cannot read recipients file {}: {e}",
            path.display()
        ))
    })?;
    parse_and_validate(&body, expected)
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;
    use crate::builder::build_genesis_tx;
    use crate::wallets::wallets_from_seeds;

    /// `n` testnet addresses from fixed test seeds (no network's genesis
    /// pays these).
    fn addresses(n: usize) -> Vec<String> {
        let seeds: Vec<Zeroizing<[u8; 32]>> = (0..n)
            .map(|i| {
                let mut seed = *b"shekyl-geblock-recipients-test-0";
                seed[31] = u8::try_from(i).expect("test count fits u8");
                Zeroizing::new(seed)
            })
            .collect();
        wallets_from_seeds(Network::Testnet, &seeds)
            .expect("test wallets")
            .into_iter()
            .map(|w| w.address)
            .collect()
    }

    fn file(network: &str, entries: &[(String, u64)]) -> String {
        let recipients: Vec<RecipientEntry> = entries
            .iter()
            .enumerate()
            .map(|(i, (address, amount_atomic))| RecipientEntry {
                label: format!("test {i}"),
                address: address.clone(),
                amount_atomic: *amount_atomic,
            })
            .collect();
        serde_json::to_string(&RecipientsFile {
            network: network.to_owned(),
            recipients,
        })
        .expect("serialize")
    }

    /// The file is the allocation: any count genesis can pay, any amounts,
    /// and the build pays exactly what the file says.
    #[test]
    fn the_file_is_the_allocation() {
        let amounts = [
            20_000_000_000_000,
            20_000_000_000_000,
            60_000_000_000,
            1,
            123_456_789,
        ];
        let addrs = addresses(11);
        let entries: Vec<(String, u64)> = addrs
            .iter()
            .zip(amounts.iter().cycle())
            .map(|(a, m)| (a.clone(), *m))
            .collect();
        let recipients =
            parse_and_validate(&file("testnet", &entries), Network::Testnet).expect("valid");
        assert_eq!(recipients.len(), 11);
        let built = build_genesis_tx(Network::Testnet, &recipients).expect("build");
        let paid: Vec<u64> = built.tx.prefix.outputs.iter().map(|o| o.amount).collect();
        let asked: Vec<u64> = entries.iter().map(|(_, m)| *m).collect();
        assert_eq!(paid, asked);
    }

    #[test]
    fn more_recipients_than_a_transaction_has_outputs_is_refused() {
        let entries: Vec<(String, u64)> = addresses(MAX_OUTPUTS + 1)
            .into_iter()
            .map(|a| (a, 1))
            .collect();
        let err = parse_and_validate(&file("testnet", &entries), Network::Testnet)
            .err()
            .expect("refused");
        assert!(
            err.to_string().contains(&format!("at most {MAX_OUTPUTS}")),
            "{err}"
        );
        let at_cap: Vec<(String, u64)> =
            addresses(MAX_OUTPUTS).into_iter().map(|a| (a, 1)).collect();
        parse_and_validate(&file("testnet", &at_cap), Network::Testnet).expect("at the cap");
    }

    #[test]
    fn an_amount_sum_that_overflows_is_refused() {
        let entries: Vec<(String, u64)> = addresses(2).into_iter().map(|a| (a, u64::MAX)).collect();
        let err = parse_and_validate(&file("testnet", &entries), Network::Testnet)
            .err()
            .expect("refused");
        assert!(
            err.to_string()
                .contains("recipient amount sum overflows u64"),
            "{err}"
        );
    }

    /// Block 0 may pay nobody. CEN-F4 exempts genesis from the one-output
    /// coinbase rule, and an empty sum is zero, which fits.
    #[test]
    fn an_empty_file_is_a_leafless_coinbase() {
        let recipients =
            parse_and_validate(&file("testnet", &[]), Network::Testnet).expect("empty file");
        assert!(recipients.is_empty());
    }

    #[test]
    fn another_networks_file_is_refused() {
        let entries: Vec<(String, u64)> = addresses(1).into_iter().map(|a| (a, 1)).collect();
        let err = parse_and_validate(&file("stagenet", &entries), Network::Testnet)
            .err()
            .expect("refused");
        assert!(err.to_string().contains("expected `testnet`"), "{err}");
        let err = parse_and_validate(&file("stagenet", &entries), Network::Stagenet)
            .err()
            .expect("a testnet address on stagenet is refused");
        assert!(err.to_string().contains("recipient 0 address"), "{err}");
    }
}
