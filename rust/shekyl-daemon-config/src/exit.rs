// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The exit statuses for success, a refusal and a failure (IG-11), shared
//! by the daemon, the wallet server and the staking service's halves. The one way the daemon's start refusal
//! reaches the operator is `shekyl-daemon`'s `run::StartEnd`: standard
//! error, and the log file when it can be opened.

/// A run that did what it was asked, a service's stopped by its first
/// stop included.
pub const EXIT_OK: i32 = 0;
/// A configuration refusal.
pub const EXIT_REFUSED: i32 = 2;
/// A runtime failure.
pub const EXIT_FAILED: i32 = 1;
/// `shekyl-wallet-rpc`: the wallet named to open at start, or its password
/// file, is refused (SWR-Q2): the password file is missing, unreadable or
/// readable by another account; the wallet's files are missing, damaged or
/// of another network; the password is wrong; or another process holds the
/// wallet. Distinct from [`EXIT_REFUSED`] so a service manager's start
/// limit shows the cause, and not 3, which `shekyl-cli` already exits with
/// for an install whose fingerprint was not enrolled.
pub const EXIT_WALLET_REFUSED: i32 = 4;
