// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The daemon RPC's version (`RPC_WIRE.md` RW-Q6, RK-D25): the constants a
//! daemon reports in `version` and a client compares before it decodes
//! anything else, and what the current version is.

/// `CORE_RPC_VERSION_MAJOR`: 4 since the rename (RW-Q8). A major bump is a
/// wire no reader of the previous major decodes past the version read.
pub const CORE_RPC_VERSION_MAJOR: u32 = 4;
/// `CORE_RPC_VERSION_MINOR`. Each wire change takes the next minor and
/// writes its entry here; earlier entries are in git.
///
/// **Read the next number from this tree when the bump is written, never
/// carry it forward from a plan.** Two branches that each take the same
/// next minor merge character for character, because `= 0` → `= 1` is
/// textually identical whoever writes it; the second to merge takes the
/// number after the first.
///
/// 4.0: the rename (`RPC_WIRE.md` RW-Q8). Every method takes its
/// `INPUT_GRAMMAR.md` Part C path, as Part F and IG-Q94 amend it, and is
/// served as JSON-RPC on `/json_rpc` alone: no alias, no REST path, and
/// neither `.bin` method (RW-Q1, RW-Q2, RW-Q5). The envelope is strict
/// JSON-RPC 2.0 with named `params`. `status` leaves every reply, and every
/// failure is the error object with a class and a dotted diagnostic
/// (RW-Q3). Each value takes its kind's one encoding: amounts are decimal
/// atomic units, bodies base64, heights ordinals (RW-Q4, IG-Q45). The
/// version read is `version`, under no grant; its `version` key and value
/// are unchanged (RK-D25, RW-Q6). A 3.x reader of any 4.0 reply refuses it
/// after the version read reports the daemon newer. The method table and
/// its schema are `wire::TABLE` and `docs/generated/rpc_wire_schema.tsv`.
///
/// 4.1: `daemon_status` follows `RPC_CHANNEL.md` §6.1 (Rick, 2026-11-12).
/// Its base fields are `health`'s, liveness only; the chain's facts are a
/// part shown to `chain`, and `txpool_count` a part shown to `pool`. A
/// caller without the grant finds the part absent, never zero (RK-D23).
/// And a reply field a request switch selects is present exactly when the
/// request turned the switch on (RW-Q4 as amended): `pow` selects a
/// header's proof-of-work hash, never `null`; `prune` selects a
/// transaction's skeleton entry, the pruned body with the txid's operands,
/// where without it the entry is `{id, body}` (IG-Q55, IG-Q56).
///
/// 4.2: `daemon_status` carries the Tor status (`INPUT_GRAMMAR.md` §23 as
/// Part G and Rick's rulings of 2026-11-12 amend it). `hiding` joins the
/// base fields; `posture`, `origination`, `sync_connector`, `tor_quiet` and
/// `tor` are a part shown to `status`, in `shekyl-tor-status`'s types. Every
/// closed set there decodes a keyword this build does not know, and the
/// send flow reads such a value as not address-hiding.
///
/// 4.3: the 4b switch (`SO-D12`; `INPUT_GRAMMAR.md` IG-Q102). A block
/// header's `attestation_root` is `section_root`, the root of the block's
/// bundle section; `block_show` and `block_list` carry each block's
/// `section` (its bundle references) and the `section_body` list this node
/// holds for it; an `archival_claim_show` bond loses `complete_tree` (a
/// complete tree is never in an epoch's market, so it was always `false`),
/// and `served_epoch` names the last pass only inside the release
/// cooldown's window. A 4.2 reader refuses a 4.3 header and bond after the
/// version read reports the daemon newer.
///
/// 4.4: `daemon_status` reports the hasher's RandomX cache places
/// (`RANDOMX_CACHE_ACTOR.md` §5.6). `randomx_cache_places` joins the part
/// shown to `status`, beside `data_size`: the places the node's one hasher
/// has in use when the call is made, at most three. It is the quantity
/// HA-R2 caps, an upper bound on the RandomX cache memory, never a reading
/// of it: a place reserved for a build counts, and so does a derive still
/// filling its pages, and a cache whose 256 MiB is still being returned. A
/// caller without
/// the grant finds the part absent (RK-D23). A 4.3 reader of a 4.4 Status
/// part refuses the field it does not know after the version read reports
/// the daemon newer.
/// 4.5: a block carries `draws`, the draws the count rule issued at it,
/// `count(h)` (`ARCHIVAL_SERVE_CREDIT_SPEC.md` §4.3; Rick, 2026-11-14):
/// public consensus state every node writes at connect, which a filed
/// bundle's reference carries too (`SCS-P39`). Which pairs were drawn stays
/// secret until the reveal. `null` where the node holds no row: an
/// alternative block, or a height below the draw rows' floor. A 4.4 reader
/// refuses a 4.5 block after the version read reports the daemon newer.
///
/// 4.6: enrollment over the channel (RT-W10 step 4; `INPUT_GRAMMAR.md`
/// IG-Q87). Five methods under `enrol`: `rpc_client_add`, `rpc_client_set`,
/// `rpc_client_remove`, `rpc_client_list` and `rpc_bundle_show`. A ceiling
/// is named by grant and preset keywords and listed as its expanded grants.
///
/// 4.7: a channel session past its key's cap (`SESSIONS_PER_CLIENT`,
/// `RPC_CHANNEL.md` RT-O37) is answered with `OverResourceBound`,
/// diagnostic `bound.sessions`, and closed. A 4.6 client meets a code it
/// does not know only after the version read reports the daemon newer.
/// And `daemon_status`'s `tor_quiet` (PR #1404; `INPUT_GRAMMAR.md` IG-Q99,
/// amended) loses `{"empty": null}` and `{"failing": {"age": s}}`: it is
/// `null`, or `{"unreached": {"age": s}}` when peers are known, the Tor
/// Manager's onion-path reading has been impaired for `s` seconds of awake
/// time, and a Tor dial launched since failed. A 4.6 reader decodes
/// `unreached` as a key it does not know. And the grant keyword `enrol`,
/// named since alpha.11, is `enroll`: in a ceiling, in `daemon_status`'s
/// `grant`, and under the five methods 4.6 added. Grant keywords are a
/// closed set, so a 4.7 daemon refuses a ceiling or a configuration that
/// names `enrol`, and a 4.6 reader refuses a reply that lists `enroll`.
///
/// 4.8: a block carries `archival_cumulative`, the chain's cumulative
/// archival length through it (`WALLET_SIDE_STORE.md` `WSS-Q16`, IG-Q112;
/// Rick, 2026-11-18): the offset a wallet needs to place a shard's
/// transactions, read on the block read every wallet already makes, so no
/// shard-specific query names the shards it means to bond. `null` for an
/// alternative block. A 4.7 reader refuses a 4.8 block after the version
/// read reports the daemon newer.
///
/// 4.9: the onion's cause `published-elsewhere` (`TOR_SUPERVISOR.md` §4.5;
/// Rick, 2026-11-21): a directory holds this onion's descriptor at a counter
/// above any this node published, so another Tor holding its key publishes
/// it. A 4.8 reader decodes it as an onion cause it does not know.
///
/// 4.10: the onion's causes `guards-refused` and `guards-unfilled`
/// (`TOR_SUPERVISOR.md` §4.4, `TSR-W1`; IG-Q114): an onion that keeps its
/// second-layer guards is not published until they are pinned, and the
/// status says why when a pin did not take. A 4.9 reader decodes either as
/// an onion cause it does not know.
///
/// 4.11: `txpool_retired` goes from `daemon_status` and `mine_status`, and
/// `txpool_count` and `txpool_private_count` are counts, never `null`: the
/// pool has no file (Rick, 2026-11-28), so nothing retires it. A 4.10
/// reader that requires `txpool_retired` refuses a 4.11 reply after the
/// version read reports the daemon newer.
///
/// 4.12: the plaintext view listener holds the `view` preset alone
/// (RT-O33, RT-W12 step 3): `tx_submit`, `block_submit`, `block_template`
/// and `pow` (`submit`, `mining-work`) are refused on it with
/// `grant.outside`. A wallet submits over the channel or the owner's socket.
/// A 4.11 client that submitted on the view port is refused there; the
/// version read is unchanged.
///
/// 4.13: the plaintext view listener keeps the browser boundary
/// (`crate::endpoint::browser_boundary`; Rick, 2026-12-06). A POST whose
/// `Content-Type` is not `application/json` is HTTP 415, and a request
/// addressed by a name other than an IP literal or `localhost` is HTTP 421,
/// each with a JSON-RPC error body whose diagnostic is
/// `rpc.request.media-type` or `rpc.request.host`. A 4.12 client that posted
/// another media type, or addressed the listener by a hostname, is refused
/// there; the version read is unchanged.
///
/// 4.14: `tor.onion.age` in `daemon_status` counts the machine's sleep
/// while the onion is `reachable` (`TOR_SUPERVISOR_LIFT_ROUND.md` §11
/// item 3; Rick, 2026-12-05 and 2026-12-10). The figure is the age of the
/// probe that proved the onion, and that evidence aged through every sleep
/// since. No field, key or type changes: a 4.13 reader decodes a 4.14
/// reply, and reads as awake time a figure that can now be longer than the
/// node was awake. The ages of the other onion states, `tor.age` and
/// `tor_quiet`'s age stay awake time.
///
/// 4.15: the onion's cause `network-down` (`TOR_SUPERVISOR.md` §4.5; Rick,
/// 2026-12-11): while the managed Tor says it cannot reach its network, or
/// that no directory answers, the onion is `unreachable` for this cause
/// where it stayed `reachable` on the last probe's evidence. When Tor says
/// it reaches its network again the onion is `publishing` until the check
/// scheduled then comes back. A 4.14 reader decodes it as an onion cause it
/// does not know.
///
/// 4.16: `tor.onion` in `daemon_status` gains `directory`
/// (`TOR_PERSONA_HOST_ROUND.md` §1.1, `TSR-Q24`; Rick, 2026-12-10). It is
/// `null` unless the onion is `reachable`, and then one of `held` (more
/// than half of the directories the check counted hold this node's
/// descriptor) or `unmatched` (the check counted no directory, so the
/// probe alone decided). A `reachable` that rests on the probe alone is
/// thereby told apart from one the directories agreed with. A 4.15 reader
/// ignores the key; a 4.16 reader of a 4.15 reply reads `null`.
///
/// 4.17: `archival_claim_show` loses `slash_epoch`, the slash scheduler's
/// watermark (Rick, 2026-12-13). Its one reader was the wallet's check that
/// the watermark had reached a Release's anchor, which the L16 pin makes
/// always true at any block the cooldown admits
/// (`shekyl-archival-retention`'s `release_cooldown` module docs); the
/// check is deleted at the chain rule and in the wallet with it. A 4.16
/// reader of a 4.17 reply finds the key missing; this tree's wallet reads
/// a 4.17 reply.
///
/// 4.18: a shard the node cannot hand over says which of three states it is
/// in (`SHARD_VIEW_FETCH.md` `SV-D5`; Rick, 2026-12-17). `shard_fetch`
/// refuses `shard.unfinal` for a closed shard that is not final, with its
/// closing, final and current heights, and `shard.unheld` for a final one
/// nobody is bonded to; `shard.unavailable` is now only a fetch that tried
/// holders, and carries `holders`, `attempts` and each attempt's `outcomes`
/// in dial order. `shard_coverage` gains `unfinal`, the closed shards
/// that are not final, and its `served_count` is `null` for a shard no
/// settlement pass has priced (`SL-D17`), where it was `0`. A 4.17 reader
/// does not know the two new codes and cannot read a `null` count.
///
/// 4.19: `shard_show` hands a closed, final shard's whole body to the
/// caller (`MARKET_STAKE_ENTRY.md` `SL-D18`, `WALLET_SIDE_STORE.md`
/// `WSS-Q9`). It names only the shard; the daemon picks the holder,
/// fetches the shard as `shard_fetch` does and answers with the frame it
/// verified. It refuses with `shard_fetch`'s codes. A 4.18 daemon does not
/// serve the method.
///
/// 4.20: `shard_fetch` and `shard_show` refuse `shard.tor-down` when the
/// node's own Tor is down, before anybody is dialled
/// (`SHARD_VIEW_FETCH.md` `SV-D5`; Rick, 2026-12-20). `tor-down` among
/// `shard.unavailable`'s `outcomes` now means only a Tor lost while the
/// fetch ran, and is the last. A 4.19 reader does not know the code.
///
/// 4.21: `tx_submit` answers `queued` (`DAEMON_SUBMIT_VERDICT.md` §2.1;
/// Rick, 2026-12-20). A submission the node cannot judge at once, because
/// it is behind the chain or no proof worker is free, is delivered and not
/// judged: the pool holds it in its turn, and the call answers at once.
/// Offering the same bytes again answers `queued` until the verdict, then
/// the verdict. The offer is the client key's: it outlives the session that
/// made it. A key whose queued offers fill its share of the pool is
/// refused with `bound.queued`. A 4.20 reader parses `queued`
/// as an unknown verdict, its ambiguous arm, and offers the bytes again.
///
/// 4.22: `daemon_status`'s Status part carries `clock_behind`, about how
/// far behind other nodes' clocks this node's clock appears to be, or
/// `null` (`P2P_3_CHAIN_SYNC_BRIEF.md` CS-Q2 step 3; Rick, 2026-12-21). It
/// comes from the timestamps of peers' blocks, so it also stands without
/// Tor, whose reading is the onion's `clock-behind`. A 4.21 reader refuses
/// a 4.22 Status part, and a 4.22 reader a 4.21 one, each after the version
/// read reports which side is older.
///
/// 4.23: `shard_fetch` and `shard_show` refuse `shard.behind` when the
/// node's chain is further behind the best chain it has verified than a
/// holder allows a request's anchor to lag, before the shard's state is
/// read and before anybody is dialled (`SHARD_VIEW_FETCH.md` `SV-D5`). Such
/// a node's requests were refused by every holder as invalid, and counted
/// as `refused` among `shard.unavailable`'s `outcomes`. A 4.22 reader does
/// not know the code.
///
/// 4.24: `pow` refuses `daemon.busy` (class `NotReady`, parameter `depth`)
/// when the calls it already holds reach the depth of its lane, at once
/// and without queueing (Rick's review of #2004). A 4.23 daemon queued
/// every such call. A 4.23 reader does not know the code; its class says
/// to ask again later.
///
/// 4.25: `tor.fix` holds two more keywords (`TOR_BUNDLE_DISTRIBUTION.md`
/// TB-14; Rick, 2026-12-24). `system-package` stands in place of
/// `restore-managed` when the node's Tor is the operating system's package
/// (FreeBSD), and `upgrade-shekyl` or `system-package` is the version flag's
/// remedy, which `fix` now carries when `flagged` is true and no install
/// cause stands. A 4.24 reader reads either as an unknown fix and says to
/// update.
///
/// 4.26: a block read carries its section only when asked (`INPUT_GRAMMAR.md`
/// IG-Q136; Rick, 2026-12-26). `block_show` and `block_list` take a
/// `section` switch, off by default, and a block's `section` and
/// `section_body` are present exactly when it is on. A section grows with
/// the chain's bundles, not with the block's weight, so a reader that bounds
/// a block read's reply by the block's weight leaves the switch off. A 4.25
/// reader requires both keys on every block, so it refuses a 4.26 block
/// after the version read reports the daemon newer.
///
/// 4.27: every text, list and map in a reply the wallet reads states its
/// maximum on its shape (`RPC_WIRE.md` RW-Q3; Rick, 2026-12-26), and the
/// generated schema prints it: a diagnostic's code, message and parameter
/// map; `daemon_status`'s `revision`, `grant`, `sync_connector` and
/// `fix`; a rejection's consensus rule id; a block's, a transaction's and
/// a shard's body; a block's transactions and a transaction's outputs; and
/// `tx_list` and `chain_spent`, one entry for each item asked. The daemon
/// cuts a text past its maximum on a character boundary, ending it in
/// `…`, keeps a list's first entries, and refuses to build with a longer
/// version string. A reader refuses a text or a list past its maximum,
/// and keeps no more than `UNKNOWN_TAG_MAX` bytes of a keyword it does not
/// know. A 4.26 daemon never sent past these either; a 4.26 reader reads
/// every 4.27 reply.
///
/// 4.28: `archival_claim_show` carries `exit_outputs`, the hash of the
/// release outputs the bond record's join registered
/// (`REGISTERED_EXIT_OUTPUTS.md` REO-D2; Rick, 2026-12-28), in the reply's
/// persona half and `null` exactly when `joined_epoch` is. A release
/// connects only if its outputs hash to it (CEN-J38), so a wallet reads it
/// before it sends one and sends none whose outputs hash to anything else.
/// A 4.27 reader refuses the new key, so it refuses a 4.28 claim reply after
/// the version read reports the daemon newer.
///
/// 4.29: `archival_claim_show` returns the member's unclaimed epoch views
/// with bounded lists, the stored budget and each Served shard's market count and close.
///
/// 4.30: `archival_claim_show`'s `failure_count` is `interval_count` (Rick,
/// 2026-12-31): the bond record's interval-log length, a clean release's
/// zero-length entry included, which the release check reads. It is not
/// slash progress. A 4.29 reader refuses the reply, which lacks its key.
///
/// 4.31: two keywords that gave a word a second meaning are renamed (Rick,
/// 2027-01-01): a session's sync `mode` `reachable` is `in-cap`, inside the
/// reorg cap, beside `past-cap`; `reachable` keeps the onion's meaning. The
/// bootstrap's `pace` `held` is `unread`, the percent still and the pace not
/// yet callable from the window; `held` keeps its meaning of holding. A 4.30
/// reader refuses a `sync_status` or `peer_connections` reply that carries
/// `in-cap`, after the version read reports the daemon newer: the sync mode
/// is a closed set. Outside tests, the only reader of either method is
/// `shekyl-cli`'s peer and sync tables, released with `shekyld`; the wallet
/// engine calls neither, and the GUI reads neither. A 4.30 reader keeps
/// `unread` as a Tor keyword it does not know.
pub const CORE_RPC_VERSION_MINOR: u32 = 31;
/// `MAKE_CORE_RPC_VERSION(major, minor)` = `(major << 16) | minor`.
pub const CORE_RPC_VERSION: u32 = (CORE_RPC_VERSION_MAJOR << 16) | CORE_RPC_VERSION_MINOR;

/// `major.minor` from the packed constant, for operator-facing copy.
#[must_use]
pub fn core_rpc_version_string(packed: u32) -> String {
    format!("{}.{}", packed >> 16, packed & 0xffff)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `MAKE_CORE_RPC_VERSION(4, 31)` is `(4 << 16) | 31` = 262175. Each bump
    /// moves this pin; the packing does not change (RK-D25).
    #[test]
    fn core_rpc_version_packs_major_over_minor() {
        assert_eq!(CORE_RPC_VERSION, 262_175);
        assert_eq!(CORE_RPC_VERSION, (4 << 16) | 31);
        assert_eq!(CORE_RPC_VERSION_MAJOR, 4);
        assert_eq!(CORE_RPC_VERSION_MINOR, 31);
        assert_eq!(core_rpc_version_string(CORE_RPC_VERSION), "4.31");
        assert_eq!(core_rpc_version_string((3 << 16) | 70), "3.70");
    }
}
