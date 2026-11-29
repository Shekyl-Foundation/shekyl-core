#!/usr/bin/env bash
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# Checks that this copy of shekyl-prism's prism-ct-barrier still matches the
# shekyl-prism commit it was taken from (PROVENANCE.md).
#
# - PRISM_COMMIT names that commit.
# - PRISM_FILES.sha256 holds the SHA-256 of each file copied unchanged from it.
#
# This catches an edit to a copied file that leaves the hash file alone. It cannot catch an edit
# that changes both, or a copy taken from the wrong commit: check-prism-source.sh, run in CI
# against a shekyl-prism checkout, compares the files with shekyl-prism itself. Drift between the
# monero-oxide fork and shekyl-core's mirror of it is shekyl-core's content
# manifest's job (CRYPTO_CONTENT_MANIFEST.sha256). Nothing here fetches
# shekyl-prism: the hashes were taken from `git show <commit>:<path>` when the
# copy was made, and a new copy records new ones.
#
# Usage: check-provenance.sh   (from any directory; exit 0 only on a match)
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

# The subject: exactly these files are recorded, so an emptied or truncated
# record cannot pass by checking nothing.
expected_files=$'AUDIT.md\nLICENSE\nsrc/lib.rs'

commit="$(cat PRISM_COMMIT)"
if ! [[ "$commit" =~ ^[0-9a-f]{40}$ ]]; then
  echo "FAIL: PRISM_COMMIT is not a 40-hex commit: '$commit'" >&2
  exit 1
fi

recorded_files="$(awk '{print $2}' PRISM_FILES.sha256 | sort)"
if [ "$recorded_files" != "$expected_files" ]; then
  echo "FAIL: PRISM_FILES.sha256 records [$(echo $recorded_files)], expected [$(echo $expected_files)]" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha256_tool=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
  sha256_tool=(shasum -a 256)
else
  echo "FAIL: need sha256sum or shasum on PATH" >&2
  exit 1
fi

if ! "${sha256_tool[@]}" --check --strict PRISM_FILES.sha256; then
  echo "FAIL: this copy no longer matches shekyl-prism $commit (PROVENANCE.md)" >&2
  exit 1
fi

echo "OK: prism-ct-barrier matches shekyl-prism $commit"
