// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

// F-A (the review of #1634): a reservation borrows its door, so the door
// cannot close while one is held. A door's drop tells the owner its source
// closed; an offer sent after that would be held for a session that no
// longer exists.
use shekyl_mempool::owner::OutsideDoor;

fn close_first(door: OutsideDoor) {
    let reserved = door.reserve(1);
    drop(door);
    drop(reserved);
}

fn main() {
    let _ = close_first;
}
