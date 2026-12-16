// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The enrollment words (`INPUT_GRAMMAR.md` IG-Q87) and this client's
//! channel key (IG-Q109).
//!
//! Enrollment runs over the channel or on the owner's leg, never on a
//! plaintext listener (`RPC_CHANNEL.md` §5): any local account reaches
//! those until RT-W12, and an enrollment made there would outlive them. So
//! these words do not use the shell's daemon client. Each picks its own
//! leg, in this order (Rick, 2026-11-15):
//!
//! 1. **A node on another host:** `daemon-bundle-file` is set. The channel
//!    to `daemon-endpoint` (through `daemon-socks` for an onion), as this
//!    client's key (`rpc-key-file`), which the node has enrolled with an
//!    `enroll` ceiling.
//! 2. **This computer's service** (RT-16: "this computer" is the service
//!    when one runs): the service's console leg, at its fixed name in the
//!    service's data directory, as the console key beside it (RT-O37). The
//!    data home is `shekyl-daemon-config`'s and the files' names
//!    `shekyl-rpc-rendezvous`'s, which the daemon uses too; none is
//!    restated here. A console key that is missing, unreadable or damaged
//!    is §4.5's console-key failure, and no other leg is tried.
//! 3. **This computer's daemon, run as this account:** the owner's leg
//!    (`LocalTarget`).
//!
//! Each word asks for every grant, and the node clamps the request to the
//! key's ceiling. What a key may enroll, change, list or remove is bounded by
//! that effective grant (`RPC_CHANNEL.md` §5, RT-O9.1), so a session asking
//! for `enroll` alone could enroll nothing beyond `enroll`.

use std::path::{Path, PathBuf};

use shekyl_rpc_client::wire;
use shekyl_rpc_client::RpcMethod;
use shekyl_rpc_grants::GrantSet;
use shekyl_rpc_transport::channel::default_key_file;
use shekyl_rpc_transport::channel::{
    bundle_text, create_client_key, fingerprint_hex, held_target, read_client_key, ChannelDaemon,
    Held,
};
use shekyl_rpc_types::hash::HashHex;
use shekyl_rpc_types::kinds::NoParams;
use shekyl_rpc_types::operator::{Ceiling, Command};
use shekyl_rpc_types::wire::rpc::{codes, ClientCeiling, ClientFingerprint};
use shekyl_wallet_rpc::Network;

use crate::node_leg::NodeLeg;
use crate::reply::Replies;
use crate::resolve::Enroll;

/// The authenticated endpoint used by the enrollment commands.
pub use shekyl_rpc_transport::channel::RemoteNode as Remote;

/// What the enrollment words need from the shell's options.
#[derive(Clone, Debug)]
pub struct EnrollOptions {
    /// The shell's network.
    pub network: Network,
    /// A node on another host, when `daemon-bundle-file` is set.
    pub remote: Option<Remote>,
    /// This client's channel key, `rpc-key-file` as given. Unset, it is
    /// [`default_key_file`]'s, found only by a word that reads the key: a
    /// shell whose account has no home runs every other word.
    pub key_file: Option<PathBuf>,
    /// How a reply names a command to this run (`crate::reply`).
    pub replies: Replies,
}

impl EnrollOptions {
    /// This client's channel key file.
    ///
    /// # Errors
    ///
    /// `rpc-key-file` is unset and the account has no home
    /// (`config.path.no-home`).
    fn key_file(&self) -> Result<PathBuf, String> {
        match &self.key_file {
            Some(path) => Ok(path.clone()),
            None => default_key_file(self.network),
        }
    }
}

/// Run one word.
///
/// # Errors
///
/// What the person reading it can act on.
pub fn run(options: &EnrollOptions, word: &Enroll) -> Result<String, String> {
    match word {
        Enroll::KeyCreate => return key_create(&options.key_file()?),
        Enroll::KeyShow => return key_show(&options.key_file()?, &options.replies),
        _ => {}
    }
    let leg = resolve_leg(options)?;
    match word {
        Enroll::ClientAdd {
            fingerprint,
            ceiling,
        } => {
            enrolling::<wire::RpcClientAdd>(
                &leg,
                &options.replies,
                &ClientCeiling {
                    fingerprint: hash(fingerprint)?,
                    ceiling: ceiling.clone(),
                },
                Sibling {
                    refused: codes::ENROLLED,
                    command: Command::ClientSet {
                        fingerprint,
                        ceiling: Ceiling::Chosen,
                    },
                    does: "changes its ceiling",
                },
            )?;
            Ok(format!("enrolled {fingerprint}"))
        }
        Enroll::ClientSet {
            fingerprint,
            ceiling,
        } => {
            enrolling::<wire::RpcClientSet>(
                &leg,
                &options.replies,
                &ClientCeiling {
                    fingerprint: hash(fingerprint)?,
                    ceiling: ceiling.clone(),
                },
                Sibling {
                    refused: codes::NOT_ENROLLED,
                    command: Command::ClientAdd { fingerprint },
                    does: "enrolls it",
                },
            )?;
            Ok(format!("changed {fingerprint}'s ceiling"))
        }
        Enroll::ClientRemove { fingerprint } => {
            leg.call_text::<wire::RpcClientRemove>(&ClientFingerprint {
                fingerprint: hash(fingerprint)?,
            })?;
            Ok(format!("removed {fingerprint}"))
        }
        Enroll::ClientList => {
            let clients = leg.call_text::<wire::RpcClientList>(&NoParams)?;
            if clients.is_empty() {
                return Ok("No clients are enrolled.".to_owned());
            }
            Ok(clients
                .iter()
                .map(|client| {
                    let ceiling: Vec<&str> = client.ceiling.iter().map(|g| g.as_str()).collect();
                    format!("{}  {}", client.fingerprint, ceiling.join(", "))
                })
                .collect::<Vec<_>>()
                .join("\n"))
        }
        Enroll::BundleShow => {
            let bundle = leg.call_text::<wire::RpcBundleShow>(&NoParams)?;
            Ok(bundle_text(&bundle.bundle.0))
        }
        Enroll::KeyCreate | Enroll::KeyShow => unreachable!("answered above"),
    }
}

fn hash(fingerprint: &str) -> Result<HashHex, String> {
    HashHex::from_hex(fingerprint).map_err(|error| error.to_string())
}

/// The leg one enrollment word runs on: the node on another host when
/// `daemon-bundle-file` is set, otherwise this computer's node
/// ([`NodeLeg::this_computer`]).
fn resolve_leg(options: &EnrollOptions) -> Result<NodeLeg, String> {
    let request = GrantSet::ALL;
    let Some(remote) = &options.remote else {
        return NodeLeg::this_computer(options.network, request);
    };
    // The key is read, never made: a node enrolls through a key it already
    // granted `enroll`, which a key made here cannot be.
    let target = match held_target(
        options.network,
        remote.leg.clone(),
        remote.bundle(options.network).map_err(|e| e.to_string())?,
        options.key_file.as_deref(),
    )
    .map_err(|e| e.to_string())?
    {
        Held::Ready(target) => target,
        Held::NoKey(path) => return Err(no_key_line(&path, &options.replies)),
    };
    ChannelDaemon::connect(&target, request, shekyl_rpc_transport::local::CALL_WITHIN)
        .map(NodeLeg::Channel)
        .map_err(|fault| fault.to_string())
}

/// `rpc key create`: a new key at `path`, this account's alone, refused if
/// one is there; its fingerprint, for the node's `rpc client add`.
fn key_create(path: &Path) -> Result<String, String> {
    create_client_key(path).map(|key| fingerprint_hex(key.public()))
}

/// `rpc key show`: this client's fingerprint.
fn key_show(path: &Path, replies: &Replies) -> Result<String, String> {
    read_client_key(path)?
        .map(|key| fingerprint_hex(key.public()))
        .ok_or_else(|| no_key_line(path, replies))
}

/// A word that reads this client's key found none at `path`. No word that
/// reads the key makes one; only a wallet opening its channel does (D2),
/// or [`Command::KeyCreate`]. The run's options chose the key's path, so
/// the reply names the command as `replies` do: its words, to give with
/// those options, or a one-shot's whole line, which carries them.
pub(crate) fn no_key_line(path: &Path, replies: &Replies) -> String {
    format!(
        "this client has no key at {}; {} makes one and prints its fingerprint for the node's \
         operator to enroll",
        path.display(),
        replies.subject(Command::KeyCreate)
    )
}

/// The word that does what an enrollment call meant, when the daemon
/// refuses it with `refused`: `rpc client add` of a fingerprint already
/// enrolled means `rpc client set`, and the reverse.
#[derive(Clone, Copy)]
struct Sibling<'a> {
    /// The refusal's code.
    refused: &'static str,
    /// The word that does what was meant.
    command: Command<'a>,
    /// What it does, after the word.
    does: &'static str,
}

/// One enrollment call. A refusal with `sibling`'s code names the sibling
/// word: the run's options chose the node (this computer's, or a remote
/// one), so the reply names it as `replies` do.
fn enrolling<M: RpcMethod>(
    leg: &NodeLeg,
    replies: &Replies,
    request: &M::Request,
    sibling: Sibling<'_>,
) -> Result<M::Reply, String> {
    leg.call::<M>(request)
        .map_err(|error| refused_with(&error.to_string(), error.refusal_code(), &sibling, replies))
}

/// A failed enrollment call's text: the daemon's refusal with `sibling`'s
/// code goes on with the sibling word; any other failure is as it was.
fn refused_with(
    text: &str,
    code: Option<&str>,
    sibling: &Sibling<'_>,
    replies: &Replies,
) -> String {
    if code == Some(sibling.refused) {
        format!(
            "{text}. {} {}.",
            replies.subject(sibling.command),
            sibling.does
        )
    } else {
        text.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An add the daemon refuses as already enrolled names the set that
    /// changes the ceiling, and a set it refuses as not enrolled names the
    /// add, each as the owner spells it; any other failure is left as it
    /// was. Red edit: drop the code check, and every failed add names a
    /// set.
    #[test]
    fn a_refused_enrollment_names_the_word_that_does_what_was_meant() {
        let fingerprint = "ab".repeat(32);
        let set = Sibling {
            refused: codes::ENROLLED,
            command: Command::ClientSet {
                fingerprint: &fingerprint,
                ceiling: Ceiling::Chosen,
            },
            does: "changes its ceiling",
        };
        let words = &Replies::Words;
        let said = refused_with(
            "refused: already enrolled",
            Some(codes::ENROLLED),
            &set,
            words,
        );
        assert_eq!(
            said,
            format!(
                "refused: already enrolled. `{}`, with the same options, changes its ceiling.",
                set.command.words()
            )
        );
        assert_eq!(
            refused_with("refused: beyond", Some(codes::BEYOND_CALLER), &set, words),
            "refused: beyond"
        );
        assert_eq!(refused_with("timed out", None, &set, words), "timed out");

        let add = Sibling {
            refused: codes::NOT_ENROLLED,
            command: Command::ClientAdd {
                fingerprint: &fingerprint,
            },
            does: "enrolls it",
        };
        let said = refused_with(
            "refused: not enrolled",
            Some(codes::NOT_ENROLLED),
            &add,
            words,
        );
        assert!(said.ends_with(&format!(
            "`{}`, with the same options, enrolls it.",
            add.command.words()
        )));
    }
}
