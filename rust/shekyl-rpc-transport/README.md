# Shekyl RPC transport

Three things, because they must not disagree:

1. **Client.** `shekyl-rpc-client`'s `Rpc` trait implemented over HTTP(S) — a
   small, pooled `hyper` client owned in `http_client` (re-absorbed from the
   vendored `simple-request`, which this crate was relocated from) with an
   **optional SOCKS5h** proxy connector. The proxy always resolves the daemon
   hostname remotely, so the local resolver never sees it. Requires tokio.
2. **Listen classification.** `listen` (`classify_listen`,
   `parse_listen_addr`) is the one classifier for every Shekyl RPC listener
   — wallet and daemon — so "wildcard" and "loopback" mean one thing,
   IPv4-mapped spellings included (`docs/design/RPC_TRANSPORT_POSTURE.md`
   RT-1, RT-2). The refusals themselves stay with each listener.
3. **"This computer".** `local` (`LocalTarget`) dials a run-as-me daemon's
   owner's leg, found by the daemon's own rendezvous naming
   (`shekyl-rpc-rendezvous`): the socket on Unix, the pipe a
   rendezvous record names on Windows, one connection per call. "Not
   running" and a failed peer check are distinct failures (`LocalFault`);
   the peer check's is a security failure and is never retried
   (`docs/design/RPC_CHANNEL.md` RT-15, §7.1). The local legs' HTTP
   exchange lives here once, for every client. The account's root and the
   Unix peer's account come from `shekyl-os-account`, the leaf with no
   network stack that the daemon's process crate reads the same root from.

## Upstream

- **Origin.** monero-oxide's `simple-request` transport, now upstream's `monero-oxide/interface/daemon/simple-request`. Shekyl's transport has replaced the `simple-request` dependency with its own HTTP client and added the wallet's channels. It left monero-oxide's tree in the un-vendor's slice 2 (2026-06-25,
  `docs/completed/SHEKYL_OXIDE_UNVENDOR.md`), from the copy taken from Shekyl's fork at `2753111c50`,
  which stood on upstream `066229801a` (2026-06-05). It has been Shekyl's own code since, and diverges
  from upstream wherever Shekyl's protocol does. Licence: see `LICENSE`.
- **The upstream watch** (`rust/UPSTREAM_WATCH.toml`, `docs/SHEKYL_OXIDE_VENDORING.md`) maps
  upstream's `monero-oxide/interface/daemon/simple-request` to this crate, from 2026-12-04. Each upstream commit it lists is ported here or recorded
  below with its reason.

### Upstream commits read

| Upstream commit | What it changes | Taken? |
|---|---|---|
| `055accb` (#173) | `Authentication`'s `Debug` is written by hand so the password does not print. | Not needed: both credentials are `Zeroizing`, and the zeroize this workspace locks (1.9.2) prints a `Zeroizing` as `Zeroizing { .. }`; upstream's lock then had 1.8.2, which printed contents. `the_debug_form_of_an_authenticated_transport_holds_no_password` pins it. |
| `d5b2ee7` (#190) | Moves to `simple-request`'s `TokioClient`. | Not applicable: this crate no longer uses `simple-request`. |
| `5dd2013` (#189) | Readies the crates for publishing. | No: upstream's packaging. |
| `0556a8a` | The merge of upstream's `main` into `fcmp++`. | Nothing of its own: the commits it brought are read on their own. |
