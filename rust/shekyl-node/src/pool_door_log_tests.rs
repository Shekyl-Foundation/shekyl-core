// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The node's count of a departure names no transaction (`RPC_CHANNEL.md`
//! §6.4, RT-O27).
//!
//! The pool's own tests share this binary and can be the first to reach
//! the count's callsite. `tracing` keeps the first answer it got for a
//! callsite, and with no subscriber that answer is never. `install` is
//! the subscriber for the process, asked on every event, and
//! `Departures::departed` calls it before the line.

use std::marker::PhantomData;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Once;

use shekyl_chain_rules::CenRow;
use shekyl_mempool::Departure;
use shekyl_types::TxHash;
use tracing::field::Visit;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

std::thread_local! {
    static LINES: std::cell::RefCell<Option<Vec<String>>> = const { std::cell::RefCell::new(None) };
}

static NEXT_SPAN: AtomicU64 = AtomicU64::new(1);

/// Installed once. The buffer is the calling thread's, so each test reads
/// only its own, and a callsite cannot stick at never.
struct Global;

impl Subscriber for Global {
    fn enabled(&self, meta: &Metadata<'_>) -> bool {
        meta.target() == "txpool" && LINES.with(|slot| slot.borrow().is_some())
    }

    fn register_callsite(&self, _: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        let id = NEXT_SPAN.fetch_add(1, Ordering::Relaxed);
        Id::from_u64(id.max(1))
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut line = String::new();
        event.record(&mut Fields(&mut line));
        LINES.with(|slot| {
            if let Some(lines) = slot.borrow_mut().as_mut() {
                lines.push(line);
            }
        });
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

/// Every field of one event, the message included. A hash recorded beside
/// the message (`%txid`, `?txid`) is in this text.
struct Fields<'a>(&'a mut String);

impl Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if !self.0.is_empty() {
            self.0.push(' ');
        }
        self.0.push_str(field.name());
        self.0.push('=');
        self.0.push_str(&format!("{value:?}"));
    }
}

/// The capture subscriber, before any departure line in this binary.
pub(super) fn install() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        tracing::subscriber::set_global_default(Global)
            .expect("no other global subscriber in this test binary");
    });
}

/// This thread's `txpool` lines, from `open` until drop.
///
/// `!Send`: the buffer is the thread's.
struct Capture {
    _thread: PhantomData<*const ()>,
}

impl Capture {
    fn open() -> Self {
        install();
        LINES.with(|slot| *slot.borrow_mut() = Some(Vec::new()));
        Self {
            _thread: PhantomData,
        }
    }

    fn text(&self) -> String {
        let _held = self._thread;
        LINES.with(|slot| {
            slot.borrow()
                .as_ref()
                .expect("the capture is open")
                .join("\n")
        })
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        LINES.with(|slot| *slot.borrow_mut() = None);
    }
}

fn one(why: Departure) -> String {
    let id = TxHash::from_bytes([0xab; 32]);
    let capture = Capture::open();
    super::Departures::default().departed(&[(id, why)]);
    capture.text()
}

/// **A drop is one count, and the transaction's hash is on no line.**
///
/// Red edits: put `%txid` on the count line; skip the `info` line; record
/// only the message field.
#[test]
fn a_drop_is_counted_and_its_hash_is_not_logged() {
    let text = one(Departure::Consensus(CenRow::I11));
    let hash = "ab".repeat(32);
    assert!(
        text.contains("expired by reference age: 1"),
        "the count is missing: {text:?}"
    );
    assert!(
        !text.contains(&hash),
        "the departure names the transaction: {text:?}"
    );
}

/// **A mined departure is the pool's ordinary leaving and adds no line.**
///
/// Red edit: count mined transactions.
#[test]
fn a_mined_departure_is_not_counted() {
    let text = one(Departure::Mined);
    assert!(text.is_empty(), "a mined departure was counted: {text:?}");
}
