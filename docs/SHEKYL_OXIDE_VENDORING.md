# The FCMP++ crypto's upstream: the upstream watch

Nothing in shekyl-core is vendored from monero-oxide. The FCMP++ crypto that once was is
first-party: six workspace crates, under the workspace lints, maintained here. So is the code
forked out of monero-oxide's application layer in the un-vendor's slice 2. Upstream changes to
the code all of them came from are read and ported by review. This document is how that
reading is kept honest, and the record of how the crates left the vendored set.

## The crates

| Crate | Directory | Upstream directory (`monero-oxide/monero-oxide`) | Audit |
|---|---|---|---|
| `shekyl-helioselene` | `rust/shekyl-helioselene` | `crypto/helioselene` | Veridise (curve choice; formal verification of `src/field/verified/`) |
| `shekyl-gbp` | `rust/shekyl-gbp` | `crypto/generalized-bulletproofs` | Cypher Stack; zkSecurity at upstream `f3660043e0` |
| `shekyl-gbp-circuit` | `rust/shekyl-gbp-circuit` | `crypto/fcmps/circuit-abstraction` | Veridise (with fcmps); Picus |
| `shekyl-ec-gadgets` | `rust/shekyl-ec-gadgets` | `crypto/fcmps/ec-gadgets` | Veridise (with fcmps) |
| `shekyl-ec-divisors` | `rust/shekyl-ec-divisors` | `crypto/divisors` | never audited |
| `shekyl-fcmp-membership` | `rust/shekyl-fcmp-membership` | `crypto/fcmps` | Veridise; Shekyl's PL-D3 additions are not audited |

Each crate's README has a Provenance section: its origin, its audits and what they covered,
every change since the audited commit, and the upstream commits it does not take with the
reason. Each source file starts with a provenance comment. The original licences (MIT) and
copyrights are unchanged (rule 92).

The crates forked out in slice 2, and two files adapted from monero-oxide's wallet, are
Shekyl's own code that diverged from upstream long ago. The watch reads the upstream paths
they came from all the same, because a fix there can matter here (the SAL's multisig
zeroization, `cc4812f`, arrived that way):

| Crate | Upstream path (`monero-oxide/monero-oxide`) |
|---|---|
| `shekyl-fcmp-proofs` | `monero-oxide/ringct/fcmp++` (the FCMP++ proof and its SAL) |
| `shekyl-curve-generators` | `monero-oxide/ringct/fcmp++/generators`, `monero-oxide/ringct/bulletproofs/generators`, `monero-oxide/ed25519/src/point.rs` |
| `shekyl-bulletproofs` | `monero-oxide/ringct/bulletproofs` |
| `shekyl-curve-io` | `monero-oxide/io`, `monero-oxide/ed25519/src/compressed_point.rs` |
| `shekyl-curve-primitives` | `monero-oxide/primitives`, the rest of `monero-oxide/ed25519` |
| `shekyl-rpc-client` | `monero-oxide/interface` |
| `shekyl-rpc-transport` | `monero-oxide/interface/daemon/simple-request` |
| `shekyl-scanner`, `shekyl-crypto-pq` | `monero-oxide/wallet/src/view_pair.rs` (and `scan.rs`, the scanner's) |

Each has an "Upstream" section in its README with the commits read and what became of them.
**Every crate whose sources carry the monero-oxide stamp is mapped:** `upstream_watch.py
--stamps`, with the grep gates, fails when one is not.

## The upstream watch

- **`rust/UPSTREAM_WATCH.toml`** names upstream's repository and branch
  (`monero-oxide/monero-oxide`, `fcmp++`), the last upstream commit reviewed (`reviewed`), and
  which upstream directory each crate came from. An upstream audit folder maps to the crates it
  audits, and `audits` itself maps to every crypto crate, so a new audit folder is listed too.
- **`scripts/ci/upstream_watch.py`** resolves upstream's tip. When the tip is past `reviewed`, it
  fetches upstream's history without file contents into a temporary repository, lists every
  commit since `reviewed` that touches a mapped path with the crates it concerns, and fails
  naming them. A path may carry its own `reviewed`: a newly mapped path starts at the upstream
  commit its crate left from. It refuses a `reviewed` commit that is not on upstream's branch.
  Nothing it fetches reaches a build. `--selftest` runs its rules on a local repository, and
  `--stamps` checks that every stamped crate is mapped, both with the bundled grep gates.
- **`.github/workflows/upstream-watch.yml`** runs it weekly (Monday 04:41 UTC) and on dispatch.

### Closing a red run

For each listed commit, in order:

1. **Read it** against the crate it concerns: what it changes, and whether it applies to
   Shekyl's code, which diverges from upstream where the crate's README says.
2. **Port it, or reject it.**
   - A port is an ordinary pull request on the crate. Its README logs the change under "Every
     change since the audited commit". A change to audited code is reviewed as one: say which
     audited region it touches.
   - A rejection is a row in the crate's README, "Upstream commits not taken", with a one-line
     reason. A rejection with a measurable condition for revisiting it states that condition.
3. **Check the genesis format.** `a_seeded_proof_is_pinned_byte_for_byte` (`shekyl-fcmp`) pins the
   prover's output. A port that moves a proof byte is a genesis-format change: re-vet the Q6
   freeze ([`design/GENESIS_TX_WIRE_FORMAT.md`](design/GENESIS_TX_WIRE_FORMAT.md) §6) before the
   digest is re-pinned.
4. **Advance `reviewed`** to the tip the run read, in the pull request that closes the last listed
   commit, and drop any path's own `reviewed`.

## What is not watched

- **`shekyl-ct-barrier`** is first-party and canonical here; another repository carries a
  hash-checked copy of it.
- **The Shekyl fork, `Shekyl-Foundation/monero-oxide`,** is not this code's upstream. It carried
  the crates while they were vendored and no gate reads it.

## How the crates left the vendored set

The crates had been held byte-identical to Shekyl's fork, pinned by a commit file and a content
manifest, with a weekly canary comparing the pin to the fork's tip. They became first-party
because Shekyl owns their future: they already diverged from upstream (the divisor calculator,
`fcmps`' PL-D3 leaf), and fixes of ours land in them (CA-2's in the field). `helioselene` left
first (2026-11-29), and set the template; the other five followed on 2026-12-04, in dependency
order (`generalized-bulletproofs`, `circuit-abstraction`, `ec-gadgets`, `divisors`, `fcmps`):

- **Move, then rename, then edit, as separate commits per crate.** `git mv` keeps the history. Each
  package takes a role-honest `shekyl-*` name, and first-party import sites follow; a pinned
  harness (`docs/formal/checkct/`) keeps its source and points at the new crate through a Cargo
  `package =` alias.
- **Workspace lints on inherited code.** Each crate is a workspace member under
  `[lints] workspace = true` and `-D warnings`. Audited code is never edited to satisfy a lint;
  a scoped `#[allow]` with a reason goes on that module instead. Code that is not audited (all of
  `shekyl-ec-divisors`, and Shekyl's PL-D3 additions in `shekyl-fcmp-membership`) is fixed.
- **Provenance.** The licence file and copyright stay. Each source file starts with a provenance
  comment (origin, the fork commit it left from, the licence). The README records the origin,
  the audits, and every change since the audited commit.
- **Lockfiles.** The workspace and fuzz lockfiles change minimally: new packages and renames only,
  checked with `--locked`.
- **Records.** Gates keyed on the old paths and package names follow them: the shipped-binary
  branch gate's subjects and its divisor allowlist (re-keyed to the same lines' text), the
  measurement ledger's path sets, the test-only feature registry.

With nothing vendored, the vendoring machinery was deleted: `rust/shekyl-oxide/` with
`UPSTREAM_MONERO_OXIDE_COMMIT` and `CRYPTO_CONTENT_MANIFEST.sha256`,
`scripts/ci/check_vendored_crypto_manifest.sh`, and the `vendored-crypto-content` and
`shekyl-oxide-divergence` workflows. The upstream watch replaces them. The first watch reviewed
upstream through `63e7e7d215`, the last of the 2026-11-26 commits Shekyl's fork had read. Its
first run on 2026-12-04 listed `676a83a` (boxing the discrete-logarithm gadget's arrays),
ported into `shekyl-ec-gadgets` and `shekyl-fcmp-membership`. The slice-2 crates' paths were
mapped the same day, from upstream `066229801a`, where their copies came from; their 14 commits
were read and recorded in each crate's README.
