// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A network's recipients re-derived from the seeds its custodians hold
//! (NI-R11): every row keeps its label and amount and takes the address
//! its seed derives under today's derivation.
//!
//! A change to what an address carries moves every address string while
//! the seeds stay where they are: NI-R7's salt did, and the claim anchor
//! (OKC-D1) does, since the anchor frames two claim keys the old string
//! never held. Each custody file [`crate::wallets`] wrote is matched to the
//! row it was issued for, by the address it records or, where that row's
//! string was re-encoded after issue, by the label its first line names.
//! Every row needs exactly one file and every file one row, so a re-issue
//! is complete or refused.
//!
//! Nothing here prints or returns a seed: the words are read into
//! [`Zeroizing`] storage, turned into entropy, and dropped once the
//! account is derived.

use std::path::{Path, PathBuf};

use shekyl_address::Network;
use shekyl_crypto_pq::account::SEED_BYTES;
use shekyl_crypto_pq::bip39::entropy_from_mnemonic;
use zeroize::Zeroizing;

use crate::recipients::{RecipientEntry, RecipientsFile};
use crate::wallets::wallets_from_seeds;
use crate::{invalid, GenesisToolError};

/// The first line's lead, before the network's name: what
/// [`crate::wallets`] writes at the head of every custody file.
const HEADER_LEAD: &str = "Shekyl genesis wallet — ";

/// One custody file, read: where it was, the row label its header names,
/// the address it was issued with, and its seed.
pub struct CustodyFile {
    path: PathBuf,
    label: String,
    issued_address: String,
    seed: Zeroizing<[u8; SEED_BYTES]>,
}

impl CustodyFile {
    /// The label the header names, `ROLE N` for a header `ROLE #N`.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The address the file was issued with.
    pub fn issued_address(&self) -> &str {
        &self.issued_address
    }
}

/// Read the custody file at `path`, which must be one of `net`'s.
///
/// # Errors
///
/// The file cannot be read, its header is not a custody header for `net`,
/// it lacks an `address:` line or a seed, or the seed is not 24 valid
/// BIP-39 words. No error carries a word of the seed.
pub fn read_custody(path: &Path, net: Network) -> Result<CustodyFile, GenesisToolError> {
    let body = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| invalid(format!("cannot read custody file {}: {e}", path.display())))?,
    );
    parse_custody(&body, path, net)
}

fn parse_custody(body: &str, path: &Path, net: Network) -> Result<CustodyFile, GenesisToolError> {
    let shown = path.display();
    let mut lines = body.lines();
    let header = lines.next().unwrap_or_default();
    let named = header
        .strip_prefix(HEADER_LEAD)
        .ok_or_else(|| invalid(format!("{shown}: not a genesis custody file")))?;
    let label = named
        .strip_prefix(net.name())
        .and_then(|rest| rest.strip_prefix(' '))
        .ok_or_else(|| invalid(format!("{shown}: a custody file of another network")))?;
    let label = match label.rsplit_once(" #") {
        Some((role, index)) if index.parse::<u32>().is_ok() => format!("{role} {index}"),
        _ => label.to_owned(),
    };

    let mut issued_address = None;
    let mut seed = None;
    while let Some(line) = lines.next() {
        if let Some(address) = line.strip_prefix("address: ") {
            issued_address = Some(address.trim().to_owned());
        } else if line.starts_with("seed") {
            let words = lines
                .next()
                .ok_or_else(|| invalid(format!("{shown}: the seed line has no words after it")))?;
            seed = Some(
                entropy_from_mnemonic(words)
                    .map_err(|e| invalid(format!("{shown}: the seed does not read: {e:?}")))?,
            );
        }
    }
    Ok(CustodyFile {
        path: path.to_owned(),
        label,
        issued_address: issued_address
            .ok_or_else(|| invalid(format!("{shown}: no address line")))?,
        seed: seed.ok_or_else(|| invalid(format!("{shown}: no seed")))?,
    })
}

/// `file`'s rows, each with the address its custody file's seed derives
/// on `net` today; label, amount and order unchanged.
///
/// # Errors
///
/// `file` is another network's, a row is matched by no custody file or by
/// more than one, a custody file matches no row or more than one, or a
/// seed does not derive an account.
pub fn rederive(
    net: Network,
    file: &RecipientsFile,
    custody: &[CustodyFile],
) -> Result<RecipientsFile, GenesisToolError> {
    if file.network != net.name() {
        return Err(invalid(format!(
            "the recipients file is {}'s, not {}'s",
            file.network,
            net.name()
        )));
    }
    let matches = |row: &RecipientEntry, c: &CustodyFile| {
        c.issued_address == row.address || c.label == row.label
    };
    for c in custody {
        let rows = file.recipients.iter().filter(|row| matches(row, c)).count();
        if rows != 1 {
            return Err(invalid(format!(
                "{} matches {rows} rows; a custody file is one row's",
                c.path.display()
            )));
        }
    }
    let mut recipients = Vec::with_capacity(file.recipients.len());
    for row in &file.recipients {
        let mut held = custody.iter().filter(|c| matches(row, c));
        let (Some(c), None) = (held.next(), held.next()) else {
            return Err(invalid(format!(
                "row \"{}\" needs exactly one custody file",
                row.label
            )));
        };
        let wallet = wallets_from_seeds(net, std::slice::from_ref(&c.seed))?
            .pop()
            .ok_or_else(|| invalid("a seed gave no wallet"))?;
        recipients.push(RecipientEntry {
            label: row.label.clone(),
            address: wallet.address,
            amount_atomic: row.amount_atomic,
        });
    }
    Ok(RecipientsFile {
        network: file.network.clone(),
        recipients,
    })
}

#[cfg(test)]
mod tests {
    use shekyl_crypto_pq::bip39::mnemonic_from_entropy;

    use super::*;
    use crate::table::REGTEST_GENESIS_SEEDS;

    fn custody_body(net: Network, label: &str, address: &str, seed: &[u8; SEED_BYTES]) -> String {
        let words = mnemonic_from_entropy(seed).expect("a test seed has words");
        format!(
            "{HEADER_LEAD}{net} {label}\n\naddress: {address}\n\nseed (24 BIP-39 words):\n{w}\n",
            net = net.name(),
            w = words.as_str(),
        )
    }

    fn held(net: Network, label: &str, address: &str, seed: &[u8; SEED_BYTES]) -> CustodyFile {
        parse_custody(
            &custody_body(net, label, address, seed),
            Path::new("custody.txt"),
            net,
        )
        .expect("the test custody file reads")
    }

    fn today(seed: &[u8; SEED_BYTES]) -> String {
        wallets_from_seeds(Network::Regtest, &[Zeroizing::new(*seed)])
            .expect("a test seed derives")
            .remove(0)
            .address
    }

    fn row(label: &str, address: &str) -> RecipientEntry {
        RecipientEntry {
            label: label.to_owned(),
            address: address.to_owned(),
            amount_atomic: 7,
        }
    }

    fn file(rows: Vec<RecipientEntry>) -> RecipientsFile {
        RecipientsFile {
            network: Network::Regtest.name().to_owned(),
            recipients: rows,
        }
    }

    #[test]
    fn a_header_numbered_with_a_hash_names_the_cohort_label() {
        let c = held(
            Network::Regtest,
            "Founder allocation #3",
            "old",
            &REGTEST_GENESIS_SEEDS[0],
        );
        assert_eq!(c.label(), "Founder allocation 3");
        assert_eq!(c.issued_address(), "old");
        let c = held(
            Network::Regtest,
            "Foundation seed x",
            "old",
            &REGTEST_GENESIS_SEEDS[0],
        );
        assert_eq!(c.label(), "Foundation seed x");
    }

    #[test]
    fn a_row_takes_the_address_its_seed_derives_by_address_or_by_label() {
        let [a, b, ..] = REGTEST_GENESIS_SEEDS;
        let custody = [
            held(Network::Regtest, "Seed node one", "issued-a", &a),
            held(Network::Regtest, "Founder allocation #2", "issued-b", &b),
        ];
        let out = rederive(
            Network::Regtest,
            &file(vec![
                row("Seed node, first", "issued-a"),
                row("Founder allocation 2", "re-encoded-b"),
            ]),
            &custody,
        )
        .expect("every row has its file");
        let got: Vec<_> = out.recipients.iter().map(|r| r.address.clone()).collect();
        assert_eq!(got, [today(&a), today(&b)]);
        assert_eq!(out.recipients[0].label, "Seed node, first");
        assert_eq!(out.recipients[1].amount_atomic, 7);
    }

    #[test]
    fn a_re_issue_is_complete_or_refused() {
        let [a, b, ..] = REGTEST_GENESIS_SEEDS;
        let one = || held(Network::Regtest, "Wallet #1", "issued-a", &a);
        // A row no file matches.
        let rows = file(vec![
            row("Wallet 1", "issued-a"),
            row("Wallet 2", "issued-b"),
        ]);
        assert!(rederive(Network::Regtest, &rows, &[one()]).is_err());
        // A file no row matches.
        let other = held(Network::Regtest, "Wallet #9", "issued-z", &b);
        let rows = file(vec![row("Wallet 1", "issued-a")]);
        assert!(rederive(Network::Regtest, &rows, &[one(), other]).is_err());
        // Two files for one row.
        let twin = held(Network::Regtest, "Wallet #1", "issued-z", &b);
        assert!(rederive(Network::Regtest, &rows, &[one(), twin]).is_err());
        // Another network's recipients.
        let mut testnet = file(vec![row("Wallet 1", "issued-a")]);
        testnet.network = Network::Testnet.name().to_owned();
        assert!(rederive(Network::Regtest, &testnet, &[one()]).is_err());
    }

    #[test]
    fn a_custody_file_of_another_network_or_shape_is_refused() {
        let a = &REGTEST_GENESIS_SEEDS[0];
        let path = Path::new("custody.txt");
        let testnet = custody_body(Network::Testnet, "Wallet #1", "x", a);
        assert!(parse_custody(&testnet, path, Network::Regtest).is_err());
        assert!(parse_custody("not a custody file\n", path, Network::Regtest).is_err());
        let no_seed = format!("{HEADER_LEAD}regtest Wallet #1\naddress: x\n");
        assert!(parse_custody(&no_seed, path, Network::Regtest).is_err());
        let bad_words = format!(
            "{HEADER_LEAD}regtest Wallet #1\naddress: x\nseed (24 BIP-39 words):\n{}\n",
            ["abandon"; 24].join(" ")
        );
        assert!(parse_custody(&bad_words, path, Network::Regtest).is_err());
    }
}
