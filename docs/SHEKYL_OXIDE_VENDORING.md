# The first-party crypto's upstreams: the upstream watch

Nothing in shekyl-core is vendored. The FCMP++ crypto that once was vendored from monero-oxide is
first-party: six workspace crates, under the workspace lints, maintained here. So is the code
forked out of monero-oxide's application layer in the un-vendor's slice 2, and so are serai's nine
crypto crates (FROST, its DKG, Schnorr signatures, multiexp, the Ed25519 group, the ciphersuite
trait and the transcripts) that came to the workspace from crates.io. Upstream changes to the code
all of them came from are read and ported by review. This document is how that reading is kept
honest, and the record of how the crates became first-party.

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

### From serai

Taken from crates.io, each the `.crate` whose SHA-256 the lockfile pinned, and audited by Cypher
Stack in March 2023 (serai's `/crypto` up to `669d2dbffc`, less Ed448). Each README's
"Provenance" section gives the serai commit its sources match, or says that none is established,
and every serai commit to its path since the audit.

| Crate | Directory | Published as | serai path (`serai-dex/serai`) | Watched |
|---|---|---|---|---|
| `shekyl-frost` | `rust/shekyl-frost` | `modular-frost` 0.11.1 | `crypto/frost` | crates.io releases (no serai commit established) |
| `shekyl-schnorr` | `rust/shekyl-schnorr` | `schnorr-signatures` 0.5.3 | `crypto/schnorr` | `next` from `8a1b56a928` |
| `shekyl-dkg` | `rust/shekyl-dkg` | `dkg` 0.6.1 | `crypto/dkg` | `next` from `104c0d4492` |
| `shekyl-dkg-dealer` | `rust/shekyl-dkg-dealer` | `dkg-dealer` 0.6.0 | `crypto/dkg/dealer` | `next` from `cc662cb591` |
| `shekyl-dkg-recovery` | `rust/shekyl-dkg-recovery` | `dkg-recovery` 0.6.0 | `crypto/dkg/recovery` | `next` from `cc662cb591` |
| `shekyl-multiexp` | `rust/shekyl-multiexp` | `multiexp` 0.5.2 | `crypto/multiexp` | `next` from `b26ac40677` |
| `shekyl-ed25519` | `rust/shekyl-ed25519` | `dalek-ff-group` 0.5.0 | `crypto/dalek-ff-group` | crates.io releases (no serai commit established) |
| `shekyl-ciphersuite` | `rust/shekyl-ciphersuite` | `ciphersuite` 0.4.2 | `crypto/ciphersuite` | `next` from `900a6612d7` |
| `shekyl-transcript` | `rust/shekyl-transcript` | `flexible-transcript` 0.3.4 | `crypto/transcript` | `next` from `900a6612d7` |

**Every crate whose sources carry an upstream's stamp is mapped to that upstream** (the stamp is
`monero-oxide` in the header of a file from there, `from serai's` in one from serai):
`upstream_watch.py --stamps`, with the grep gates, fails when one is not.

## The upstream watch

- **`rust/UPSTREAM_WATCH.toml`** lists the upstreams (`[[upstream]]`): monero-oxide
  (`monero-oxide/monero-oxide`, `fcmp++`) and serai (`serai-dex/serai`, `next`). Each names its
  repository and branch, the last commit reviewed (`reviewed`), its stamp, and which upstream
  path each crate came from. An upstream audit folder maps to the crates it audits, so a new
  audit is listed too. A `skipped` path holds code Shekyl does not take (serai's `dkg-evrf`,
  `dkg-musig` and `kp256` crates), with the reason. A crate with no established upstream commit
  is a `[[release]]` instead: its crates.io package and the last version reviewed. A pinned
  dependency, a crates.io package the workspace builds against at an exact pin and ports nothing
  from (fips203, fips204, fips205, and fn-dsa with its four sub-crates), is a `[[dependency]]`:
  its package, the last version read, and the document that records each reading.
- **`scripts/ci/upstream_watch.py`** resolves each upstream's tip. When the tip is past a
  reviewed commit, it fetches the history without file contents into a temporary repository and
  lists every commit on the branch's first-parent line since then that touches a mapped path,
  with the crates it concerns; a merge is one change, what it brings to the branch. For a
  release, it reads the package's entry in the crates.io index and lists every later version,
  yanked ones excepted. It fails naming what is unread. A path may carry its own `reviewed`: a
  newly mapped path starts at the upstream commit its crate left from. It refuses a `reviewed`
  commit that is not on the branch, and a reviewed version the index does not list. Nothing it
  fetches reaches a build. `--selftest` runs its rules on a local repository and a local index,
  and `--stamps` checks that every stamped crate is mapped, both with the bundled grep gates.
  `--stamps` also refuses a pinned dependency the lock does not hold, or holds at a version newer
  than the one read: a pin moves only to a release that was read.
- **`.github/workflows/upstream-watch.yml`** runs it on `dev`, where pins move and reviews are
  recorded, under `dev`'s copy of the workflow. Its weekly schedule (Monday 04:41 UTC) is
  `schedule-upstream-watch.yml`, which calls it at `@dev` and nothing else: a schedule runs the
  default branch's copy of a workflow, and `main`'s `rust/UPSTREAM_WATCH.toml` lags `dev`'s. A
  dispatch reads the branch it was dispatched on. The caller's schedule starts when it reaches
  `main`; until then the script is run by hand from a `dev` checkout each week.

### Closing a red run

For each listed commit (or release: its `.crate` read against the version reviewed), in order:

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
4. **Advance `reviewed`** to the tip the run read (for a release, the last version read), in the
   pull request that closes the last listed commit, and drop any path's own `reviewed`.

A pinned dependency's release is not ported: it is read against the pin (its changelog and its
diff from the version read), the reading is recorded in the entry's `record`, and `reviewed`
advances. Moving the pin is its own pull request, and re-runs what
[`design/CRYPTO_AUDIT.md`](design/CRYPTO_AUDIT.md)'s standing checks name for that crate: its
registered timing and the branch gate on every target.

## What is not watched

- **`shekyl-ct-barrier`** is first-party and canonical here; another repository carries a
  hash-checked copy of it.
- **The Shekyl fork, `Shekyl-Foundation/monero-oxide`,** is not this code's upstream. It carried
  the crates while they were vendored and no gate reads it.
- **serai's `std-shims` and `ff-group-tests`** stay crates.io dependencies: `std-shims` is a
  no-std compatibility layer with no cryptography, and `ff-group-tests` is a test-only conformance
  suite (a dev-dependency). The crypto closure holds both at their versions.
- **serai's `crypto/frost` and `crypto/dalek-ff-group` paths:** no commit there holds the sources
  `shekyl-frost` and `shekyl-ed25519` came from, so a commit after the nearest one could already
  be in them or not. Their crates.io releases are watched instead; a change serai makes there and
  never publishes is not listed.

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

## How serai's crates became first-party

The nine serai crates were crates.io dependencies until 2026-12-04, when they moved into the
workspace in dependents-first order (`modular-frost`, `schnorr-signatures`, `dkg-recovery`,
`dkg-dealer`, `dkg`, `multiexp`, `dalek-ff-group`, `ciphersuite`, `flexible-transcript`), with the
same three commits per crate as the monero-oxide crates:

- **Move.** The published `.crate` whose SHA-256 equals the lockfile's checksum, extracted as
  published less its packaging files (`.cargo_vcs_info.json`, `Cargo.toml.orig`, `Cargo.lock`);
  each manifest naming the package takes a `path` for its `version`. The checksum is in the move
  commit and the crate's README.
- **Rename.** The package and lib take their `shekyl-*` names; first-party import sites follow.
  Inside the moved serai crates and the pinned `checkct` harnesses, a renamed dependency keeps its
  old key as a `package =` alias, so their sources stay as published.
- **Lints, provenance, metadata.** As for the monero-oxide crates; serai's own lint tables give way
  to the workspace's, and the code is formatted with shekyl-core's rustfmt style (whitespace and
  import order only).

One structural change rode with them: `dalek-ff-group` 0.4.6 left the graph. `ciphersuite` 0.4.2
defined its Ed25519 and Ristretto suites over it; `shekyl-ed25519` (0.5.0) defines both, so those
definitions were removed from `shekyl-ciphersuite`, as serai's own `b63ef328` arranged. The
watch's first run over serai, on 2026-12-04, listed 38 commits on `next` after the crates'
sources, each to be read and ported or rejected like any listed commit.

