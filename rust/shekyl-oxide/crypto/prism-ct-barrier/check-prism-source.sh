#!/usr/bin/env bash
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# Compares this copy of prism-ct-barrier with shekyl-prism itself, at the commit PRISM_COMMIT
# names, file by file (PROVENANCE.md). check-provenance.sh compares the copy with hashes recorded
# beside it, so it cannot see an edit that also updates those hashes, or a copy taken from the
# wrong commit; this can.
#
# It reads a shekyl-prism git checkout it is given and fetches nothing itself. CI fetches
# shekyl-prism for this check only; no build fetches it.
#
# Usage: check-prism-source.sh PRISM_GIT_DIR   (exit 0 only if every file is identical)
set -euo pipefail

if [ $# -ne 1 ]; then
  echo "usage: $0 PRISM_GIT_DIR" >&2
  exit 2
fi
prism="$1"
cd "$(dirname "${BASH_SOURCE[0]}")"
commit="$(cat PRISM_COMMIT)"

# Each copied file and its path in shekyl-prism. The set must be the one PRISM_FILES.sha256
# records, so the two checks cover the same files.
declare -A source_of=(
  ["src/lib.rs"]="prism-ct-barrier/src/lib.rs"
  ["AUDIT.md"]="prism-ct-barrier/AUDIT.md"
  ["LICENSE"]="LICENSE"
)
mapped="$(printf '%s\n' "${!source_of[@]}" | sort)"
recorded="$(awk '{print $2}' PRISM_FILES.sha256 | sort)"
if [ "$mapped" != "$recorded" ]; then
  echo "FAIL: this script maps [$(echo $mapped)], PRISM_FILES.sha256 records [$(echo $recorded)]" >&2
  exit 1
fi

if ! git -C "$prism" cat-file -e "$commit^{commit}" 2>/dev/null; then
  echo "FAIL: $commit is not a commit in the shekyl-prism checkout at $prism" >&2
  exit 1
fi

status=0
for copy in $mapped; do
  if git -C "$prism" show "$commit:${source_of[$copy]}" | cmp -s - "$copy"; then
    echo "identical: $copy = shekyl-prism $commit:${source_of[$copy]}"
  else
    echo "FAIL: $copy differs from shekyl-prism $commit:${source_of[$copy]}" >&2
    status=1
  fi
done
[ "$status" -eq 0 ] && echo "OK: prism-ct-barrier is shekyl-prism $commit's, file for file"
exit "$status"
