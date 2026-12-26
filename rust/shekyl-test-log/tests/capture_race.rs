// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The race `capture` exists for, made to happen every time. This binary
//! holds one test, so no other test's dispatcher is registered beside it.

use tracing::Level;

fn line() {
    tracing::info!("the line both threads reach");
}

/// **A line another thread reached first is still captured**, and the
/// other thread's own line is not. The thread with no subscriber reaches
/// the callsite first and is joined before the test's thread logs.
/// Red edit: drop `Beside` from `scoped`, and the other thread caches the
/// callsite as never, so the capture is empty.
#[test]
fn a_line_another_thread_reached_first_is_captured() {
    let captured = shekyl_test_log::capture(Level::INFO);
    std::thread::spawn(line).join().expect("the other thread");
    line();
    let text = captured.text();
    assert_eq!(
        text.matches("the line both threads reach").count(),
        1,
        "this thread's line, and not the other's: {text:?}"
    );
}
