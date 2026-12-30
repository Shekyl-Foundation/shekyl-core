#!/usr/bin/env bash
# Copyright (c) 2025-2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# SA-3b domain-registry gate. Keeps docs/design/CRYPTO_DOMAIN_REGISTRY.tsv in
# lockstep with the code by blunt-but-firing tripwires. It does NOT parse call
# arguments (multi-line calls defeat that) and it does NOT grep by prefix.
#
# WHY call-site-anchored, not prefix-anchored: Shekyl's domain strings share no
# common prefix — "shekyl/", "shekyl-", "Shekyl ", "Monero ", "bulletproof" all
# occur. A "shekyl/"-anchored grep would silently miss shekyl-pqc-leaf,
# Shekyl FROST SAL v1, the frozen Monero DSTs, and more. That blind spot is the
# exact SA §3.1 defect this round exists to close, so the anchor is the mechanism
# entry point / the registered literal, never the spelling.
#
# WHAT THIS GATE GUARANTEES (honest scope — do not overclaim):
#   • Every *registered* row still has its literal at its defining file (and, when
#     the const column is a real identifier, a `const <name>:` definition site).
#     Catches: value change, rename, move, deletion of a registered domain.
#     Both checks see COMMENT-STRIPPED code only — a doc comment quoting the
#     bytes (or a `const NAME:` mention in prose) cannot satisfy a row after
#     the real definition changes. Registered literals must therefore never
#     contain `//` (none do; the stripper is line-comment based).
#   • Mech-1 (cSHAKE) and mech-3 free-form transcript labels cannot grow a new
#     call site without bumping a count-pin (those entry points always carry a
#     domain). Counts are likewise comment-stripped: a doc-comment code example
#     mentioning `cshake256_32(` does not move the pin.
#   • Every `frozen-inherited` row is documented in
#     docs/FROZEN_DOMAIN_SEPARATORS.md (the consequence table cannot silently
#     drop a frozen DST — this is why that doc is in the workflow trigger).
#   • Mech-7 (Noise BLAKE2s labels) cannot grow a new entry point without
#     bumping its count-pin. The entry points are the four consumers the
#     registry's mechanism-7 line names: the handshake hash's prologue
#     (`SymmetricState::new`, aliased `Sym::new` in shekyl-p2p-transport), the
#     record layer's header key (`hkdf_from_record_key`), and the RPC
#     channel's mac1 key and busy reply (`Blake2s256::new`, `Blake2sMac<`).
#   • Every production `const NAME: &[u8] = b"Noise_..."` declaration has an
#     excluded (mech x) row at its file. A Noise protocol name is mixed into a
#     handshake hash, and it is a standard pattern name, not a Shekyl domain
#     string, which is why it is excluded and not registered under mech 7.
#   • Mech IDs are well-formed (`1`..`7` or `x`).
#
# WHAT THIS GATE DOES NOT GUARANTEE:
#   • Completeness for mechanisms 2 (HKDF), 4 (Blake2b), 5 (keccak), 6 (SHA3-256
#     micro-bucket). Their entry points are general-purpose primitives used for
#     non-domain hashing too, so a call-site count is noise, not signal. A new
#     domain in those mechanisms without a registry row will NOT trip this gate.
#     Completeness there is a review duty (CBOM §3 + code review of new
#     Hkdf/Blake2b/keccak/Sha3_256 domain-like string sites) plus the
#     distinctness test once a row exists. Do not invent a half-broken inverse
#     scanner that creates false confidence (rule 15/16 pre-genesis cleanliness).
#   • For mech 7, a new label fed through an EXISTING entry point (one more
#     `update(...)` on the mac1 hasher, say) moves no pin. The pin catches a
#     new site; a new label at an old site is the same review duty as above.
#   • The protocol-name tripwire sees `const` declarations only. A bare
#     `b"Noise_..."` literal is a test fixture in this tree (shekyl-noise's
#     symmetric-state tests, the P2P BLAKE2b negative control); a production
#     protocol name is a named constant.
#
# TRIPWIRE 1 — row-presence + const binding (all rows, every mechanism).
# TRIPWIRE 2 — entry-point count-pins (mech 1 cSHAKE; mech 3 FROST transcript
#              free-form labels; mech 3 FROST ciphersuite ID/CONTEXT in
#              shekyl-fcmp-proofs — the four registered FROST forms are covered
#              between these pins and row-presence; mech 7 Noise BLAKE2s
#              labels).
# TRIPWIRE 3 — every production Noise protocol-name constant is an excluded
#              row at its file.
#
# Requires ripgrep (rg). CI installs it in an explicit step before this runs.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"
REGISTRY="docs/design/CRYPTO_DOMAIN_REGISTRY.tsv"
FROZEN_DOC="docs/FROZEN_DOMAIN_SEPARATORS.md"

if ! command -v rg >/dev/null 2>&1; then
  echo "FATAL: ripgrep (rg) not found — CI must install it before this gate." >&2
  exit 2
fi
if [[ ! -f "$REGISTRY" ]]; then
  echo "FATAL: registry not found at $REGISTRY" >&2
  exit 2
fi
if [[ ! -f "$FROZEN_DOC" ]]; then
  echo "FATAL: frozen-DST doc not found at $FROZEN_DOC" >&2
  exit 2
fi

fail=0

# Line-comment-stripped view of a source file: presence/const checks must see
# code, not prose — a doc comment quoting the registered bytes must NOT keep a
# row green after the real definition changed (that would break the gate's
# "catches value change" guarantee). Captured into a variable, NOT piped into
# `rg -q`: under pipefail, rg -q's early exit SIGPIPEs the stripper and turns a
# successful match into a pipeline failure (flaky by file size).
#
# BLOCK comments count as prose too. Stripping only `//` meant a definition
# disabled with `/* ... */` still satisfied the row-presence check — the same
# silent-green hole found in check_debit_auth_single_source.sh (2026-08-31),
# which is why both now share ONE stripper rather than a sed each. Verified a
# no-op against the current tree (114 literals, unchanged) before landing, so
# it re-pins nothing.
#
# `count_pattern` below uses the same stripper, for the same reason. An earlier
# revision left it on inline `//` stripping and justified that by asserting its
# failure direction was benign — see the note on `count_pattern` itself for why
# that was false, and why the conversion turned out to cost nothing.
code_only() { python3 "$REPO_ROOT/scripts/ci/strip_c_comments.py" "$1"; }

# Rule 47: the row-presence arm is only as good as the stripper, so assert the
# stripper before trusting it. A regression there would widen this gate in the
# passing direction without any row changing.
if ! python3 "$REPO_ROOT/scripts/ci/strip_c_comments.py" --self-test; then
  echo "FAIL: the comment stripper failed its own regression cases; the"
  echo "      row-presence check below reads its output."
  exit 1
fi

# Where a registered name is declared. Two forms bind a name to its literal:
# `const NAME:`, and a row of a label table, `<kind> NAME = b"...";`, which a
# macro turns into the const (the archival-p family in archival_p_label.rs:
# `wide NAME = ...;`, `seed NAME = ...;`, `slh NAME = ...;`). The row form is
# anchored to the start of a line and to one lowercase word before the name,
# so an assignment or a `let` cannot stand in for it. The trailing `:` or `=`
# anchors the exact name either way. POSIX classes only: rg and awk both read
# this.
decl_pattern() {
  printf '(const[[:space:]]+%s[[:space:]]*:)|(^[[:space:]]*(wide|seed|slh)[[:space:]]+%s[[:space:]]*=)' "$1" "$1"
}

# ── Tripwire 1: row-presence + const binding + frozen-doc cross-check ───────
# Tab is IFS whitespace, so a plain IFS=$'\t' read COLLAPSES adjacent tabs and
# shifts empty middle columns left (diverging from the Rust test's split('\t')).
# Re-delimit with unit separator (\x1f, not IFS whitespace) to keep empty
# fields in place.
rows=0
while IFS=$'\x1f' read -r mech literal file const status _binding _width _role _key _notes || [[ -n "${mech:-}" ]]; do
  [[ -z "${mech:-}" || "${mech:0:1}" == "#" ]] && continue
  rows=$((rows + 1))

  # Well-formed mechanism id (reject typos like "55" that would create a silent
  # collision bucket in the distinctness test).
  case "$mech" in
    1|2|3|4|5|6|7|x) ;;
    *)
      echo "BAD MECH ID: '$mech' (literal b\"$literal\") — expected 1..7 or x" >&2
      fail=1
      continue
      ;;
  esac

  # A retired label must NOT be in the code (the binding gate refuses its
  # reuse, rust/shekyl-crypto-pq/tests/domain_binding.rs); none of the
  # presence checks below applies to it.
  [[ "$status" == "retired" ]] && continue

  if [[ -z "$literal" || -z "$file" ]]; then
    echo "MALFORMED ROW: mech=$mech literal='$literal' file='$file' (need both)" >&2
    fail=1
    continue
  fi

  if [[ ! -f "$file" ]]; then
    echo "MISSING FILE: [$mech] $file (for literal b\"$literal\")" >&2
    fail=1
    continue
  fi

  # rg -F: fixed-string, so backslash escapes (\0, \x03) match the source's own
  # escapes verbatim. Accept either the byte-string form b"..." or the &str form
  # "..." — some frozen DSTs (the bulletproof generator names) are passed as
  # &str and .as_bytes()'d downstream. Searched over comment-stripped code only.
  code=$(code_only "$file")
  if ! rg -F -q -- "b\"$literal\"" <<<"$code" \
    && ! rg -F -q -- "\"$literal\"" <<<"$code"; then
    echo "NOT FOUND: b\"$literal\" (nor \"$literal\") in the CODE of $file  [mech $mech]" >&2
    fail=1
  fi

  # Const binding: when the const column is a real identifier (not a parenthesized
  # site descriptor like "(SeedDerivation inline)"), require a `const <leaf>:`
  # definition site in the same file — the trailing `:` anchors the exact name,
  # so a short registry name (SALT, LABEL) cannot be satisfied by a longer
  # declaration it prefixes (const SALT_KEM_DERIVE_V1). Multi-line const
  # initializers are fine — the `const` keyword, name, and `:` sit on the
  # declaration line even when the literal is on the next line (e.g.
  # SAL_MEMBERSHIP_ONLY_DST). Searched over comment-stripped code only.
  if [[ -n "$const" && "$const" != "("* ]]; then
    leaf="${const##*::}"
    if [[ -z "$leaf" ]]; then
      echo "BAD CONST: empty leaf from '$const' for b\"$literal\" in $file" >&2
      fail=1
    elif ! rg -q -- "$(decl_pattern "$leaf")" <<<"$code"; then
      echo "CONST MISSING: neither 'const $leaf:' nor a label-table row '<kind> $leaf =' found in the code of $file (row b\"$literal\" [mech $mech])" >&2
      fail=1
    else
      # The literal and the const must be the SAME declaration, not merely both
      # present in the file.
      #
      # Checked separately, the two tests above are independently satisfiable:
      # a rotated separator leaves the OLD literal in the file (as the retired
      # label a negative control needs) while the registered const now holds
      # the NEW one, and both greps pass over a row that is now false. That is
      # not hypothetical — `shekyl/archival-serve-challenge-leaf` hit it
      # exactly, and the gate stayed green on a stale row. The failure mode
      # arrives precisely when a domain separator is ROTATED, which is when
      # this registry matters most.
      # Terminate on a line whose LAST character is `;`, not on any `;`: a
      # declaration like `const X: [u8; 64] =` carries a semicolon inside its
      # array type, and stopping there would truncate the declaration one line
      # above its literal — reporting a mismatch for a row that is correct.
      decl=$(awk -v pat="$(decl_pattern "$leaf")" '
        $0 ~ pat { cap = 1 }
        cap {
          buf = buf $0 "\n"
          line = $0
          sub(/[[:space:]]+$/, "", line)
          if (line ~ /;$/) { printf "%s", buf; exit }
        }
      ' <<<"$code")
      if [[ -z "$decl" ]]; then
        echo "CONST UNTERMINATED: could not read the declaration of 'const $leaf' in $file (row b\"$literal\" [mech $mech])" >&2
        fail=1
      elif ! rg -F -q -- "\"$literal\"" <<<"$decl"; then
        echo "CONST/LITERAL MISMATCH: 'const $leaf' in $file does not hold b\"$literal\" [mech $mech]" >&2
        echo "  The literal exists in the file and the const exists in the file, but they are not the same declaration —" >&2
        echo "  the registry row is stale. This is what a rotated separator looks like: update the row to the const's" >&2
        echo "  current bytes, and give the retired literal its own row." >&2
        fail=1
      fi
    fi
  fi

  # Frozen-doc cross-check: every frozen-inherited row must be documented in
  # the consequence table — a rewrite of that doc cannot silently drop a
  # frozen DST while the gate stays green.
  if [[ "$status" == "frozen-inherited" ]] && ! rg -F -q -- "$literal" "$FROZEN_DOC"; then
    echo "FROZEN DST UNDOCUMENTED: b\"$literal\" ($file) has no entry in $FROZEN_DOC" >&2
    fail=1
  fi
done < <(tr '\t' '\037' < "$REGISTRY")
echo "row-presence: checked $rows registered literals"

# ── Tripwire 2: entry-point count-pins ──────────────────────────────────────
# Production trees only (exclude tests/benches/fuzz/examples dirs). Inline
# #[cfg(test)] sites in src/ are included in the pin by design: a new test that
# calls a domain-carrying entry point should still trip a look.
PROD_GLOBS=(-g 'rust/**/*.rs' -g '!**/tests/**' -g '!**/benches/**' -g '!**/fuzz/**' -g '!**/examples/**')

count_pattern() {
  # Count total matches (not lines) of a regex across production rust code,
  # with comments stripped by the SHARED stripper — whole files, not rg output
  # lines. Optional second arg: path scope (default: rust).
  #
  # It used to strip `//` inline with sed, and this comment used to claim the
  # residual failure could only be a spurious red (a commented example
  # INFLATING a pin). That was wrong, and wrong in the dangerous direction:
  # `/* cshake256_32(...) */` still matched, so block-commenting out a LIVE
  # call left the count unchanged and the gate never noticed the site had
  # gone. A silent green on a domain-separation mechanism, documented as safe
  # because the direction was asserted rather than measured.
  #
  # Converting was also free: all three pins are byte-identical under both
  # methods on the tree where this landed (43 / 2 / 2), so nothing is re-pinned
  # here and any future delta is a real change in live call sites.
  #
  # One interpreter start per pattern, not per file: `xargs` may split the
  # list, which is fine because every consumer reads this as one stream.
  local pattern=$1
  local scope=${2:-rust}
  rg --files "${PROD_GLOBS[@]}" "$scope" 2>/dev/null \
    | xargs python3 "$REPO_ROOT/scripts/ci/strip_c_comments.py" \
    | rg -o -- "$pattern" | wc -l | tr -d ' '
}

# --- mech 1: cSHAKE256 customization call sites ---
# SA-3c: 37 -> 40. snapshot-id retargeted cn_fast_hash -> cSHAKE, adding one
# production call site plus two in its rewritten domain-separation test (inline
# #[cfg(test)] sites are counted by design; see the header).
# PC-D3: 41 -> 43. The -v2 leaf-index separator's negative control hashes ONE
# preimage under both the live and the retired label to assert they differ, so
# it adds exactly two inline #[cfg(test)] sites and no production site.
# DRS-P0d: 43 -> 48. Three production sites (outer / chain / spent-elem) plus
# two #[cfg(test)] sites that hash under the same registered domains to pin
# XOR identity and the empty-chain preimage.
# DRS-0 slice A: 48 -> 50. Two production sites in
# rust/shekyl-chain-store/src/accumulator.rs -- SetAccumulator::toggle and
# AppendAccumulator::push. NEITHER ADDS A REGISTRY ROW, and that is a
# property of this registry worth stating rather than a gap to wave past:
# both take the customization as a CONSTRUCTOR PARAMETER
# (self.element_domain / self.chain_domain), so the domain literal lives at
# the CALL SITE, not at the hash site. Today every caller is a test using
# b"shekyl/test/..." fixtures. When DRS-E1 wires real tables to these
# accumulators, each table's domain becomes a production literal that MUST
# be registered below -- the literal-presence leg will see it there, but
# this count pin will NOT move, because the number of cSHAKE call sites
# stays at two however many tables are wired.
# SF-D8 (2026-09-13): `attestation_nonce()` and its one cSHAKE site were
# deleted with the v1 nonce-only countersignature (50 -> 49).
# PL-D3 (2026-09-14): 49 -> 54. Two production sites in
# rust/shekyl-crypto-pq/src/leaf_commitment.rs -- `pqc_key_scalar`
# (shekyl/pqc-leaf-key-v1, the 64-byte read) and `pqc_leaf_record`
# (shekyl/pqc-leaf-record-v1) -- plus three inline #[cfg(test)] sites: the
# domain-separation negative control hashes one preimage under both
# customizations (two sites) and the record test recomputes the record (one).
# S-CHAIN-W (2026-09-15, PR #757): 54 -> 56. One production site in
# rust/shekyl-chain-store/src/codec/undo.rs -- `post_image`
# (shekyl/chain-store/undo-log/post-image-v1, the undo entry's post-image
# digest) -- plus one inline #[cfg(test)] site: the domain-separation
# negative control hashes one preimage under an unrelated customization.
# Network id (2026-10-01): 57 -> 58. One production site in
# rust/shekyl-p2p-transport/src/prefix.rs -- `network_id_from_genesis`
# (shekyl/p2p-network-id-v1, first 16 bytes). The KAT calls that function;
# it does not add a second cSHAKE site.
# SF-D8 v3 (2026-10-04): 58 -> 59. One production site in
# rust/shekyl-archival-retention/src/pass_anchor.rs -- `PassDeliveryHasher::new`
# (shekyl/archival-pass-delivery-digest-v1, the nonce-salted digest of the
# response P delivered). `pass_delivery_digest` is that hasher run once, and
# the tests call those two; none adds a site.
# SV-D1 (2026-10-08): 59 -> 61. One production site in
# rust/shekyl-archival-retention/src/shard_view_hash.rs -- `ShardViewHasher::begin`
# (shekyl/archival-shard-view-hash-v1, the visualization's seed over a
# W-byte shard's archival bytes) -- plus one inline #[cfg(test)] site: the
# fold-equals-one-shot test rebuilds the documented preimage with
# `cshake256_32` under the same label.
# Settlement (2026-10-08): 61 -> 63. Two production sites in
# rust/shekyl-archival-retention/src/settlement_select.rs -- `candidate`
# (shekyl/archival-settlement-select-v1, the counted-draw selection) and
# `issued_draw_term` (shekyl/archival-issued-index-v1, one draw's term in
# its epoch's digest). The tests call those through `select_counted` and
# `issued_draw_term`; none adds a site.
# Slice C (2026-10-10): 63 -> 69. Four production sites in
# rust/shekyl-archival-retention/src/secret_draw.rs -- `stream`
# (shekyl/archival-draw-v1), `draw_commit` (shekyl/archival-draw-commit-v1),
# `challenge_nonce` (shekyl/archival-challenge-nonce-v1), and
# `serve_credit_batch_commitment` (shekyl/archival-serve-credit-batch-v1) --
# plus two production sites 2c landed in rust/shekyl-p-store/src/store.rs
# (`derive_store_key` / `slot_key`; shekyl/p-store-aead-v1,
# shekyl/p-store-slot-v1) that this pin records with the labels.
# The tests call those through the public functions; none adds a site.
# FN-DSA hybrid (2026-10-09, PR #1016): 69 stays 69. The two scheme domains
# (shekyl/archival-receipt-scheme-v1, shekyl/archival-witness-carrier-scheme-v1)
# are byte strings fed to the existing nested combiner's one cSHAKE site
# (hybrid_combiner.rs `preimage`). Neither has a signer yet, and neither
# adds a call site.
# Public urn (2026-10-10): 69 -> 68. challenge_assignment.rs is deleted.
# Its one test-only cshake256_32 site goes with it. The scheme-3 domains
# stay; receipt signing is the FN-DSA lane's increment.
# RT-W8: +2 (68 -> 70): `rendezvous_name` (shekyl/rpc-rendezvous-name-v1)
# and `static_fingerprint` (shekyl/rpc-static-fingerprint-v1) in
# shekyl-rpc-channel. Its tests call both through those functions and add
# no site.
# Bundle verifier, the scheme domain (2026-10-12): 70 stays 70.
# shekyl/archival-witness-bundle-scheme-v1 is a third byte string fed to the
# nested combiner's one cSHAKE site, as the receipt's and the carrier's are.
# Bundle verifier, the hashes (2026-10-12): 70 -> 73. Three production sites
# in rust/shekyl-archival-retention/src/bundle.rs -- `bundle_commitment`
# (shekyl/archival-serve-credit-bundle-v1), `bundle_prunable_hash`
# (shekyl/archival-bundle-prunable-v1) and `section_root`
# (shekyl/archival-bundle-root-v1). Their vectors were computed outside the
# tree and are pinned as hex, so the tests add no site.
# SCS-P39 (2026-10-12): 73 -> 74. One inline #[cfg(test)] site in
# rust/shekyl-archival-retention/src/bundle_tests.rs: the test that the
# bundle commitment is the hash of the kept part's one encoding followed by
# the records rebuilds that preimage and hashes it under the registered
# label (shekyl/archival-serve-credit-bundle-v1). No production site and no
# new domain.
# Slice C post-merge review (2026-10-13): 74 -> 75. One inline #[cfg(test)]
# site in rust/shekyl-archival-retention/src/secret_draw.rs: the
# specification's §5.2 negative control hashes the 68-byte preimage WITHOUT
# the attempt byte under the registered nonce label
# (shekyl/archival-challenge-nonce-v1) and asserts it matches no row. No
# production site and no new domain.
# CEN-H19 verification half (2026-10-15, ruling R3): 75 -> 76. One production
# site in rust/shekyl-bulletproofs/src/derived.rs (batch_weights_seed), the new
# domain shekyl/bp-plus-batch-weights-v1. Its tests (src/tests/derived.rs) sit
# under a tests/ directory and are outside the count.
# FCMP++ batch weights (2026-10-15, ruling R3 applied on #1081's review):
# 76 -> 78. One production site (`BatchWeights::seed`, which both verifies
# call under their own domain: shekyl/fcmp-pp-batch-weights-v1,
# shekyl/fcmp-membership-only-batch-weights-v1) and one #[cfg(test)] site.
# Both live in rust/shekyl-fcmp/src/batch_weights.rs (moved out of proof.rs
# with the statement; the count is unchanged).
# SO-D12 increment 2 (2026-10-17, ruling B): 78 -> 79. One production site
# in rust/shekyl-archival-retention/src/drawable_epoch.rs
# (`DrawableEpoch::digest`), the new domain
# shekyl/archival-drawable-epoch-v1. Its vectors were computed outside the
# tree and are pinned as hex, so the tests add no site.
# SO-D12 support draw (2026-10-23): 79 -> 82. Two production sites in
# rust/shekyl-archival-retention/src/support_draw.rs
# (`support_challenge_nonce`, `support_word`) under
# shekyl/archival-support-challenge-nonce-v1 and
# shekyl/archival-support-draw-v1, both already registered. One
# #[cfg(test)] site in the same file hashes the economy preimage under
# the existing draw label to show the support labels are not that label.
# NI-Q4 (2026-11-04): 82 -> 83. One production site in
# rust/shekyl-wire/src/transaction/signing_preimage.rs (`signed_hash`)
# under shekyl/fcmp-spend-signing-v1: the spend signature's hash binds the
# network id.
# Network name binding (2026-11-04, NI-R16; the signing envelope §2.6):
# 83 -> 84 (beside NI-Q4's site above). One site in rust/shekyl-network/src/tests.rs
# (`the_name_id_is_the_tags_cshake`) recomputes each row's name_id under
# the new domain shekyl/network-name-v1, registered with it. The rows hold
# name_id as constants, so production adds no call.
# NI PR 2's binding tests (2026-11-04, NI-F2, NI-F11, NI-F13): 84 -> 88.
# Four #[cfg(test)] sites under domains already registered, no production
# site: two in rust/shekyl-address/src/multisig_address.rs
# (`the_fingerprint_starts_with_the_networks_name`, which hashes the
# fingerprint input with and without the name), one in
# rust/shekyl-archival-retention/src/emission_wire.rs
# (`auth_msg_is_stable_role_separated_and_non_replayable`), one in
# rust/shekyl-crypto-pq/src/message_signing.rs (`armored_tamper_battery`).
# PR 2 had them at 87 against a pin of 83 before PR 1's site above joined.
# The signing envelope's frame (2026-11-04, NI_SIGNING_ENVELOPE §2.1, §2.6):
# 88 -> 91. Two production sites in rust/shekyl-network/src/envelope.rs, the
# 32- and 64-byte widths every framed domain hashes through (the domain is
# the caller's registered constant, not a literal here), and one
# #[cfg(test)] site in envelope/tests.rs that rebuilds the input by hand.
# Until the gate counts frame sites (the envelope §2.5), this count rises
# and falls as domains move onto frame.
# tx_signable and spend signing v2 (2026-11-04, the signing envelope §2.2):
# 91 -> 90. `signed_hash` in rust/shekyl-wire/src/transaction/signing_preimage.rs
# called cshake256_32 under shekyl/fcmp-spend-signing-v1; it and the new
# shekyl/tx-signable-v1 now reach cSHAKE only through frame.
# Message signing on the envelope (2026-11-04, the signing envelope §2.1):
# 90 -> 88. message_preimage in rust/shekyl-crypto-pq/src/message_signing.rs
# hashed the message under shekyl/msg-hash-v1 and the preimage under
# shekyl/msg-sign-v1; it frames [mode, segment, message] under
# shekyl/msg-sign-v2, and msg-hash-v1 is retired.
# Multisig fingerprint on the envelope (2026-11-04, the signing envelope
# §2.6): 88 -> 85. `address_fingerprint` in
# rust/shekyl-address/src/multisig_address.rs frames the payload under
# shekyl/multisig-address-v3 and the name_id; its cshake256_32 site and the
# two #[cfg(test)] sites that rebuilt the -v2 input by hand are gone.
# Emission auths on the envelope (2026-11-05, the signing envelope §2.2,
# §2.7): 85 -> 82. `auth_msg` and `auth_msgs` in
# rust/shekyl-archival-retention/src/emission_wire.rs called cshake256_64
# three times under the -v3 customizations; they frame the eight fields
# under shekyl/archival-emission-auth-{backing,claim}-v4 at 64 bytes.
# No retired rows before genesis (2026-11-05, Rick; the signing envelope
# §2.4): 82 -> 79. serve_credit_batch_commitment (secret_draw.rs, one
# production site) is deleted with shekyl/archival-serve-credit-batch-v1,
# and challenge.rs loses the retired -v1 leaf label's negative control (two
# #[cfg(test)] sites). shekyl/archival-witness-carrier-scheme-v1 goes too; a
# scheme domain, it had no call site of its own.
# Bundle commitment on the envelope (2026-11-05, Rick; the signing envelope
# §2.4, §2.7): 79 -> 77. `bundle_commitment` in
# rust/shekyl-archival-retention/src/bundle.rs called cshake256_32 under
# shekyl/archival-serve-credit-bundle-v1; it frames the kept part and the
# records under shekyl/archival-serve-credit-bundle-v2 and the network id
# at 64 bytes. The #[cfg(test)] site in bundle_tests.rs that rebuilt the
# -v1 preimage by hand goes with it.
# Genesis tx key on the envelope (2026-11-05, Rick; the signing envelope
# §2.4): 77 -> 76. `derive_genesis_tx_secret` in
# rust/shekyl-genesis-tool/src/txkey.rs called cshake256_32 under
# shekyl/genesis-txkey-v2 over the name string and the recipients; it frames
# the recipients under shekyl/genesis-txkey-v3 and the network's name_id.
# The attestation record (SO-D12 4b C7): 76 -> 75. `attestation_root` in
# rust/shekyl-archival-retention/src/attestation_wire.rs called cshake256_32
# under shekyl/archival-attestation-root-v1; it goes with the attestation
# record surface, which no block carries since the switch's C3.
# The serve-credit input (SO-D12 4b C7): 75 -> 72. challenge.rs's leaf
# index and fire height (shekyl/archival-serve-challenge-leaf-v2, -fire-v1)
# and wire.rs's response preimage (shekyl/archival-serve-credit-response-v1)
# go with the input they served.
# CF-1c (the chain forge): 72 -> 73. One site in
# rust/shekyl-chain-forge/src/seed.rs (`seed_for`), under the test-only
# domain shekyl/chain-forge/seed-v1. The crate is NOT_SHIPPED and its
# executor a test-kind target; the site is under src/ and so counted.
# The producer receipt's message-bound seed (`seed_for_message`) is a
# second call of the same customization: 73 -> 74.
# WSS-Q16 (the body-store fill): 74 -> 75. One production site in
# rust/shekyl-wire/src/shard_frame.rs (`rows_digest_step`, under
# shekyl/shard-rows-digest-v1). Its tests call the step, not cSHAKE, so they
# add no site.
# CF-4b (the trace's per-event digest): 75 -> 76. One production site in
# rust/shekyl-chain-store/src/tables_digest.rs (`tables_digest_v1`, under
# shekyl/chain-store/tables-digest/v1). Its tests call the function, not
# cSHAKE, so they add no site.
# The streamed tables digest (#1805): 76 -> 82, and the pattern now counts
# `Cshake256Stream::new(`, the incremental entry point. Without it a stream
# site was a cSHAKE call site the pin could not see: `tables_digest_v1`'s
# move to the stream read as one site gone. The six: the tables digest's
# production site moves from `cshake256_32` to the stream (net 0);
# `cshake256::<N>` itself now opens a stream (+1; its `CShake256Core::new`
# moved into the stream's constructor, net 0); the tables digest's test
# keeps the one-shot form as its reference (+1); the stream's tests in
# shekyl-crypto-hash hash under the one-shot once (+1) and open three
# streams (+3). No domain is added.
# The armored proofs (Rick, 2026-12-18): 82 -> 81. The armor codec in
# rust/shekyl-encoding/src/armor.rs is the one site that checksums an armored
# string, under the caller's domain (+1): shekyl/msg-sig-ck-v1 and the two new
# rows, shekyl/tx-proof-ck-v1 and shekyl/reserve-proof-ck-v1. The message
# signature's own checksum site and its test's recomputation go (-2); its
# tests read the checksum through the armor.
# The OKC-Q1 build slice 1 (OKC-D2) adds no site: shekyl/claim-anchor-v1
# is a NameDomain, framed through the envelope's one cSHAKE site.
# OKC-Q1 slice 2 (Rick, 2026-12-27): 81 -> 80. shekyl/ek-bind-v2 is a
# NameDomain; the address tag's own cshake256_32 site goes (-1).
# Then 80 -> 79: shekyl/archival-p-id-v2 is a NameDomain; the persona
# id's own cshake256_32 site in archival-retention's id.rs goes (-1).
# The transaction-key store (Rick, 2026-12-29): 79 -> 80.
# shekyl/tx-key-store-lookup-tag-v1 names a .txkeys record; its
# cshake256_32 site in shekyl-crypto-pq's tx_key_store.rs is new (+1).
MECH1_EXPECTED=80
mech1=$(count_pattern 'cshake256_(?:32|64)\(|CShake256Core::new\(|Cshake256Stream::new\(')
if [[ "$mech1" != "$MECH1_EXPECTED" ]]; then
  echo "COUNT DRIFT mech 1 (cSHAKE call sites): found $mech1, pinned $MECH1_EXPECTED." >&2
  echo "  A cSHAKE call site was added/removed. Register the new domain in $REGISTRY and update the pin." >&2
  fail=1
fi

# --- mech 3a: FROST free-form transcript labels ---
# Pins RecommendedTranscript::new and .domain_separate only — the two call sites
# that inject a free-form domain label. Does NOT cover Ed25519T::ID / ::CONTEXT
# (those are typed associated consts; covered by row-presence + const binding,
# and by the ciphersuite pin below scoped to shekyl-fcmp-proofs).
# serai's crates first-party (2026-12-04): 2 -> 10. shekyl-frost's sign.rs
# (FROST) and nonce.rs (nonce, commitments), three frozen rows (sign.rs's
# FROST_rho, built through A::Transcript::new, is rowed but not counted here); shekyl-schnorr's
# aggregate.rs (signatures, two sites, one excluded row: no Shekyl crate
# aggregated), until 2026-12-05 deleted it: 10 -> 8; shekyl-transcript's src/tests.rs (d, d1, d2, test-only rows,
# under cfg(any(test, feature = "tests")) in a file this count reads).
MECH3_TRANSCRIPT_EXPECTED=8
mech3_tx=$(count_pattern 'RecommendedTranscript::new\(|\.domain_separate\(')
if [[ "$mech3_tx" != "$MECH3_TRANSCRIPT_EXPECTED" ]]; then
  echo "COUNT DRIFT mech 3 (FROST transcript labels): found $mech3_tx, pinned $MECH3_TRANSCRIPT_EXPECTED." >&2
  echo "  A FROST transcript label site was added/removed. Register it in $REGISTRY and update the pin." >&2
  fail=1
fi

# --- mech 3b: FROST ciphersuite ID/CONTEXT associated consts ---
# Scoped to shekyl-fcmp-proofs (the only production FROST ciphersuite owner in
# our tree). Helios/Selene curve IDs in shekyl-helioselene are unrelated and
# out of scope. Catches a new production ID/CONTEXT declaration in the SAL path.
MECH3_CIPHERSUITE_EXPECTED=2
mech3_cs=$(count_pattern 'const (?:ID|CONTEXT):\s*&'\''static \[u8\]' rust/shekyl-fcmp-proofs)
if [[ "$mech3_cs" != "$MECH3_CIPHERSUITE_EXPECTED" ]]; then
  echo "COUNT DRIFT mech 3 (FROST ciphersuite ID/CONTEXT): found $mech3_cs, pinned $MECH3_CIPHERSUITE_EXPECTED." >&2
  echo "  A Ciphersuite::ID / Curve::CONTEXT site was added/removed in shekyl-fcmp-proofs." >&2
  echo "  Register the new domain in $REGISTRY and update the pin." >&2
  fail=1
fi

# --- mech 7: Noise BLAKE2s label entry points ---
# RT-W9 step 6 (2026-10-23, close-out D3): 32. The four consumers the
# registry's mechanism-7 line names, counted as mech 1 is (production trees,
# comments stripped, inline #[cfg(test)] sites included, a `fn` definition
# line included because it matches):
#   SymmetricState::new(  9  (rpc-channel handshake 1, shekyl-noise tests 8)
#   Sym::new(             3  (shekyl-p2p-transport's alias of SymmetricState;
#                             without the alias the P2P prologue sites are
#                             invisible)
#   hkdf_from_record_key( 14 (the definition, the classed framer's 4, the
#                             direction tests' 9)
#   Blake2s256::new(      4  (mac1 key 1, mix_hash 1, HMAC inner/outer 2)
#   Blake2sMac<           2  (the busy reply's keyed hasher: type, constructor)
# A new site is a new place a label can meet the handshake's BLAKE2s:
# register the label in $REGISTRY under mech 7 (or x, with the reason) and
# update the pin.
MECH7_EXPECTED=32
mech7=$(count_pattern 'SymmetricState::new\(|\bSym::new\(|hkdf_from_record_key\(|Blake2s256::new\(|Blake2sMac<')
if [[ "$mech7" != "$MECH7_EXPECTED" ]]; then
  echo "COUNT DRIFT mech 7 (Noise BLAKE2s label entry points): found $mech7, pinned $MECH7_EXPECTED." >&2
  echo "  A place where a label meets the handshake's BLAKE2s was added/removed. Register the label in $REGISTRY (mech 7) and update the pin." >&2
  fail=1
fi

echo "count-pins: mech1(cSHAKE)=$mech1 mech3(transcript)=$mech3_tx mech3(ciphersuite)=$mech3_cs mech7(noise)=$mech7"

# ── Tripwire 3: Noise protocol-name constants are excluded rows ─────────────
# Not a prefix grep for Shekyl domains (the header forbids those): `Noise_` is
# the Noise specification's own protocol-name format, and that is the whole
# reason these literals are rowed under x. Each production `const` holding one
# must have an x row naming that literal at that file, so removing the row
# rejects the literal by name instead of leaving it unseen.
protocol_names=0
while IFS= read -r file; do
  code=$(code_only "$file")
  while IFS= read -r literal; do
    [[ -z "$literal" ]] && continue
    protocol_names=$((protocol_names + 1))
    if ! awk -F'\t' -v lit="$literal" -v f="$file" \
        '$1 == "x" && $2 == lit && $3 == f { found = 1 } END { exit !found }' "$REGISTRY"; then
      echo "UNREGISTERED NOISE PROTOCOL NAME: b\"$literal\" in $file has no excluded (mech x) row in $REGISTRY" >&2
      echo "  A protocol name is mixed into the handshake hash. Row it under x with the reason, at this file." >&2
      fail=1
    fi
  done < <(rg -U -o -r '$1' \
      'const\s+[A-Za-z0-9_]+\s*:\s*&(?:'"'"'static\s+)?\[u8\]\s*=\s*b"(Noise_[^"]*)"' <<<"$code")
done < <(rg -l "${PROD_GLOBS[@]}" -F 'b"Noise_' rust 2>/dev/null | sort)
if [[ "$protocol_names" -eq 0 ]]; then
  # Rule 47: the subject must exist. Two protocol-name constants are in the
  # tree (the RPC channel's and the P2P handshake's); none found means the
  # scan is broken, not that the tree is clean.
  echo "PROTOCOL-NAME SCAN FOUND NOTHING: expected the RPC channel's and the P2P handshake's constants" >&2
  fail=1
fi
echo "protocol-names: checked $protocol_names Noise protocol-name constants"

if [[ "$fail" -ne 0 ]]; then
  echo "domain-registry gate: FAIL" >&2
  exit 1
fi
echo "domain-registry gate: PASS"
