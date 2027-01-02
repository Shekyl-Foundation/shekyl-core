// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What tells the two halves apart in what they share: each half's crate
//! gives one [`Half`], and every step of [`crate::start::sequence`] reads
//! it.

use shekyl_locked_pages::Need;
use shekyl_options::Table;

/// One half of the staking service.
#[derive(Debug)]
pub struct Half {
    /// The half's option table (`INPUT_GRAMMAR.md` IG-Q132, IG-Q137). Its
    /// `binary` is the program's name, and the name of its data home.
    pub table: &'static Table,
    /// The help's one line on what the half does.
    pub purpose: &'static str,
    /// The units whose count is fixed for the process's life, each with
    /// its count: the plan step counts these and nothing else
    /// (`SECRET_STORAGE.md` LS-Q10, LS-Q12). A unit whose count the wallet
    /// states is counted from the half's slot-count record, in the slice
    /// that keeps it.
    pub fixed_units: &'static [(&'static Need, usize)],
}

impl Half {
    /// The program's name.
    #[must_use]
    pub const fn program(&self) -> &'static str {
        self.table.binary
    }
}
