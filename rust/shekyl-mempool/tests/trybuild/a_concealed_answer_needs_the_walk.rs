// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

// F41 (POOL_OWNER_ROUND.md §5f): a concealed answer carries the pool's
// proof that the duplicate walked a fresh offer's path, and only that walk
// builds one. Nothing outside the pool can, so no fast path can answer a
// concealed duplicate sooner.
use shekyl_mempool::{Admission, FreshWork};

fn main() {
    let _ = Admission::Concealed(FreshWork { sealed: () });
}
