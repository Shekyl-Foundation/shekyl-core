# Can a hash-based proof carry a Shekyl spend?

Could be ready with conditions. The proposed statement hides the recipient's authorization of a fresh hybrid verification key. Genesis eligibility depends on a reviewed proof of that statement, independent member approval, wallet recovery and a full-block measurement on the floor device.

**Status: OPEN — Stage 1 design review, 2026-12-30.** Source pin `578575746f`.

## Predictions recorded before the gate count

Engineering guesses for a fixed-size circuit with a private SLH-DSA-SHAKE-192s authorization per signer, a SHA3 binary tree with about a million notes, and one single-signer input. I expect 150–300 million AND gates per input and less than 2% of them in the ledger path. For a two-input, two-output Hinoki proof on four eligible floor cores my guesses are 150–600 KiB, 2–20 seconds to check and 2–15 minutes to prove if it fits memory. These are uncalibrated predictions, independent of published laptop results. Repeat the prediction exercise against the actual circuit and worker allowance before any authorized run.
