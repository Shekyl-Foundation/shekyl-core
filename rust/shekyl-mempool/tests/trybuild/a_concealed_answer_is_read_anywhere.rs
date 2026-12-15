// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

// The positive control for `a_concealed_answer_needs_the_walk.rs`: a
// concealed answer is matched on outside the pool, as the engine and the
// node's door do. Only building one is refused.
use shekyl_mempool::Admission;

fn concealed(admission: &Admission) -> bool {
    matches!(admission, Admission::Concealed(_))
}

fn main() {
    let _ = concealed;
}
