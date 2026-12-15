// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

// The positive control: a reservation offered, or dropped, before its door
// closes compiles.
use shekyl_mempool::owner::{Carriage, OfferReply, OutsideDoor};
use shekyl_wire::Transaction;

fn offer_then_close(door: OutsideDoor, tx: Transaction, reply: Box<dyn OfferReply>) {
    if let Some(reserved) = door.reserve(tx.serialized_len()) {
        reserved.offer(tx, Carriage::Broadcast, reply);
    }
    drop(door);
}

fn release_then_close(door: OutsideDoor) {
    drop(door.reserve(1));
    drop(door);
}

fn main() {
    let _ = (offer_then_close, release_then_close);
}
