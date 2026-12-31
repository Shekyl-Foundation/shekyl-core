#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause

"""Stage 1 straight-line circuit cost model. No external packages or prover."""

KECCAK_AND = 24 * 1600
DIGEST_BITS = 256
POLICY_SEATS = 5
# HorizenLabs' Pallas width-3 Poseidon2, three multiplications per x^5.
POSEIDON_MUL = (3 * 8 + 56) * 3


def absorbs(message_bytes):
    """SHA3-256 or SHAKE256, short output; include suffix and pad."""
    return message_bytes // 136 + 1


def slh_verifier():
    """One private FIPS 205 SHAKE-192s verification of a 32-byte message."""
    n, layers, height, trees, fors_height, chains = 24, 7, 9, 17, 14, 51
    prefix = n + 32  # PK.seed and the uncompressed address
    chain_steps = layers * chains * 15
    path_nodes = trees * fors_height + layers * height
    permutations = (
        absorbs(3 * n + 2 + 32)  # R, pk, pure-SLH empty context header, message
        + trees * absorbs(prefix + n)  # FORS leaf F
        + path_nodes * absorbs(prefix + 2 * n)  # FORS and XMSS internal H
        + absorbs(prefix + trees * n)  # compress FORS roots
        + chain_steps * absorbs(prefix + n)  # fixed work, mask inactive steps
        + layers * absorbs(prefix + chains * n)  # compress WOTS public keys
    )
    # Per WOTS step, select a 192-bit state and compare a digit to a constant.
    # One conditional swap per authentication level; checksum sums 48 digits
    # into ten bits with two ANDs per full-adder bit; gate the final root.
    controls = (chain_steps * (8 * n + 4) + path_nodes * 8 * n
                + layers * 48 * 10 * 2 + 8 * n)
    return permutations, controls


def estimate(depth, inputs, outputs, *, backing=0, slots=POLICY_SEATS):
    legs = inputs + backing
    cert_perms, cert_controls = slh_verifier()
    # Policy digest over m,n and padded keys, anchor, destination, amount
    # commitment, outpoint wrapper, marker-key commitment, two join handles,
    # and role-specific authorization message. The backing leg omits N.
    roster = absorbs(1 + 2 + 48 * POLICY_SEATS)
    anchor_and_note = 4  # A, D, C and L
    key_and_handles = 3  # V and one B opening in each proof
    approval_message = 1
    per_leg = roster + anchor_and_note + key_and_handles + approval_message
    fixed_perms = per_leg * legs + inputs  # one N for each consuming input
    # Creation proves D and C per output. In both profiles all non-tree
    # commitments and all SLH calls keep their original SHA3/SHAKE encoding.
    common_perms = fixed_perms + 2 * outputs + slots * legs * cert_perms
    # Pairwise key inequality, zero padding, active/threshold/count logic.
    policy_controls = (POLICY_SEATS * (POLICY_SEATS - 1) // 2 * (384 + 2)
                       + POLICY_SEATS * (384 + 32) + 64)
    # 70-bit checked integer sums, including a public adjustment on each side.
    balance_controls = 2 * 70 * (inputs + outputs + 3)
    common_and = (common_perms * KECCAK_AND + legs * policy_controls
                  + legs * slots * cert_controls + balance_controls)
    nodes = depth * legs
    tree_and = nodes * (KECCAK_AND + DIGEST_BITS)
    # Mixed tree lifts a 256-bit leaf by compressing its two 128-bit limbs.
    # One multiplication per ordered child swap, plus one per direction bit
    # for Booleanity when represented in the prime field.
    field_mul = (nodes + legs) * POSEIDON_MUL + 2 * nodes
    return common_and + tree_and, tree_and, common_and, field_mul


def native_commitments(depth, inputs, outputs, *, backing=0):
    """Use Poseidon2 for all new note/policy/marker hashes; keep FIPS SHAKE."""
    legs = inputs + backing
    _, _, common_and, _ = estimate(depth, inputs, outputs, backing=backing)
    # The approval message and the standardized SLH verifier stay binary.
    byte_hashes_replaced = (absorbs(1 + 2 + 48 * POLICY_SEATS) + 7) * legs
    byte_hashes_replaced += inputs + 2 * outputs
    residual_and = common_and - byte_hashes_replaced * KECCAK_AND

    # Fixed-arity hashes with a domain/length IV and a rate of two fields.
    # Pack external byte strings into 128-bit limbs. A native digest is one
    # field. Each number below is an input field count before absorption.
    leg_arities = (16, 5, 3, 4, 4, 2, 6, 6)  # P,A,D,C,L,V, key B, main B
    leg_perms = sum((arity + 1) // 2 for arity in leg_arities)
    nodes = legs * depth
    permutations = leg_perms * legs + 4 * inputs + 4 * outputs + nodes
    return residual_and, permutations * POSEIDON_MUL + 2 * nodes


def approval_choices(depth, inputs, outputs, m, n, *, backing=0):
    """Comparable SHA3 costs for one roster and signer subset across the legs."""
    if not 1 <= m <= n <= POLICY_SEATS:
        raise ValueError("approval threshold and roster must satisfy 1 <= m <= n <= 5")
    legs = inputs + backing
    base = estimate(depth, inputs, outputs, backing=backing, slots=0)[0]
    # B = tag || V || U || z || W || seat. Old B is already counted twice.
    handle_bytes = 1 + 32 + 36 + 32 + 32 + 1
    assert absorbs(handle_bytes) == absorbs(1 + 32 + 36 + 32)
    # W = H(a) is new. The old approval-message hash pays for X = H(a,T,B).
    single = base + legs * KECCAK_AND
    # Public one-hot rows are derived by consensus from the signer bitmap.
    # Select the appropriate private roster key with n ANDs per output bit.
    group_slh = estimate(depth, inputs, outputs, backing=backing, slots=m)[0]
    group_slh += legs * m * n * 384
    # Additional members compute W, B and X. The main circuit also opens B.
    group_secret = single + legs * (m - 1) * 4 * KECCAK_AND
    group_secret += legs * m * n * DIGEST_BITS
    uniform = estimate(depth, inputs, outputs, backing=backing)[0]
    return single, group_slh, group_secret, uniform


def approval_wire(inputs, outputs, m):
    """Known wire terms for ordinary same-group spends, before proof frames."""
    # Class discriminator is common. Visible groups add n, m and bitmap per leg.
    extra_vs_slh = inputs * 32 * (2 * m - 1)  # extra handles and all responses
    extra_vs_single = inputs * (3 + 64 * (m - 1))
    single_room = 148_614 - 5_389 - 96 * inputs - 64 * outputs
    return extra_vs_slh, extra_vs_single, single_room


if __name__ == "__main__":
    capacities = (684, 2**20, 2**32, 2**64 - 1, (38 * 18)**7)
    print("SLH permutations and control AND allowance:", *slh_verifier())
    print("Per row: inputs, outputs, backing, SHA3 AND, tree AND, mixed AND, "
          "mixed field mul, native-commitment AND, native-commitment field mul")
    for leaves in capacities:
        depth = (leaves - 1).bit_length()
        print(f"\nleaves={leaves} binary_depth={depth}")
        for inputs, outputs, backing in [(1, 2, 0), (2, 2, 0), (4, 16, 0), (2, 2, 1)]:
            counts = estimate(depth, inputs, outputs, backing=backing)
            native = native_commitments(depth, inputs, outputs, backing=backing)
            print(inputs, outputs, backing, *counts, *native, sep="\t")
    print("\none-active-seat diagnostic at 2^20:", estimate(20, 1, 2, slots=1))
    print("\nApproval choices at depth 20: inputs, m, n, single, group SLH, "
          "group secret, uniform, extra bytes vs group SLH, vs single, single room")
    for inputs in (1, 2):
        for n in range(1, POLICY_SEATS + 1):
            for m in range(1, n + 1):
                print(inputs, m, n, *approval_choices(20, inputs, 2, m, n),
                      *approval_wire(inputs, 2, m), sep="\t")
