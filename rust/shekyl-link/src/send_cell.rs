// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The size of the cells this node sends (`WSZ-7`), and the one cell a
//! message's length does not count.
//!
//! There is no pace (Rick, 2026-12-31, `BA-T58`): a cell leaves when the
//! transport takes it. The cells are one size and open messages take
//! turns ([`crate::Sender`]).

use std::time::Duration;

use crate::cell::{SendBody, CELL_HEADER_LEN, NON_FINAL_BODY_FLOOR};
use crate::clock::{DEADLINE_ALLOWANCE, LINK_FLOOR_RATE};
use crate::message::MESSAGE_HEADER_LEN;

/// The length of every cell this node sends, header included (`WSZ-7`,
/// S1). A message's last cell is padded up to it. A sender's policy, not a
/// wire rule: a receiver takes any cell the header can describe (`WSZ-1`).
///
/// **PROVISIONAL** until the CPU and platform tests on the built layer
/// (`WSZ-8` step 5). The header is 0.7 % of it; it is twice the
/// receiver's floor.
pub const SEND_CELL_LEN: usize = 1024;

/// The body bytes of one cell this node sends.
pub const SEND_CELL_BODY: usize = SEND_CELL_LEN - CELL_HEADER_LEN;

/// The payload bytes a message's opening cell carries beside its header.
pub const SEND_OPENING_ROOM: usize = SEND_CELL_BODY - MESSAGE_HEADER_LEN;

// A cell that is not a message's last, and a dummy, meet the floor.
const _: () = assert!(SEND_CELL_BODY >= NON_FINAL_BODY_FLOOR);

/// The send cell's body, shown at compile time to be one every cell of a
/// message may have.
pub(crate) const SEND_BODY: SendBody = match SendBody::new(SEND_CELL_BODY) {
    Some(body) => body,
    None => panic!("a cell of the send length is one a reader takes"),
};

/// The wire bytes a message's length does not count that are not a share
/// of it: its header and the padding of its last cell, at most one cell.
/// With `turns` messages open on a link at [`LINK_FLOOR_RATE`], that
/// cell's turn comes round within this.
#[must_use]
pub const fn fixed_cost(turns: usize) -> Duration {
    let nanos =
        (SEND_CELL_LEN as u128 * turns as u128 * NANOS as u128).div_ceil(LINK_FLOOR_RATE as u128);
    let secs = nanos / NANOS as u128;
    if secs > u64::MAX as u128 {
        Duration::MAX
    } else {
        #[allow(clippy::cast_possible_truncation)] // Both guarded above.
        Duration::new(secs as u64, (nanos % NANOS as u128) as u32)
    }
}

/// Whether a link at [`LINK_FLOOR_RATE`] with `turns` messages open, each
/// sent in its turn, meets every one's deadline: the cell a message's
/// length does not count fits the allowance.
#[must_use]
pub const fn meets_deadlines(turns: usize) -> bool {
    fixed_cost(turns).as_nanos() <= DEADLINE_ALLOWANCE.as_nanos()
}

const NANOS: u64 = 1_000_000_000;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{fixed_cost, meets_deadlines, SEND_CELL_LEN};

    /// The figures, as the brief states them, and the fixed cost read at
    /// the link floor.
    ///
    /// Red edit: in `fixed_cost`, divide by `2 * LINK_FLOOR_RATE`. One
    /// cell with 21 messages open then reads 1.3125 s.
    #[test]
    fn the_figures() {
        assert_eq!(SEND_CELL_LEN, 1024);
        // One cell with 21 messages open, at 8 KiB/s: 2.625 s of the 30 s.
        assert_eq!(fixed_cost(21), Duration::from_nanos(2_625_000_000));
        assert!(meets_deadlines(21));
        // 240 turns is 30 s exactly, the whole allowance; one more is not.
        assert!(meets_deadlines(240));
        assert!(!meets_deadlines(241));
    }
}
