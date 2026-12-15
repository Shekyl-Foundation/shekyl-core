// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A `#[cfg]` predicate, read the way this audit reads a build.
//!
//! A shipping build is never `cfg(test)`. A `feature` predicate is on only
//! when [`Enabled`] holds that feature. Every other predicate (`unix`,
//! `windows`, `target_os`, `debug_assertions`) is left open: the audit reads
//! every platform, and a line some such build compiles is a line it writes.
//! `not` of an open predicate stays open, so `not(unix)` is read too.

use std::collections::BTreeSet;

use super::lex::{line_of, Lexed, Token};

/// The features one build of a package turns on.
///
/// `cfg(feature = "name")` is on when `name` is here, spelled as the manifest
/// and the predicate spell it. `cfg(test)` is never on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Enabled {
    names: BTreeSet<String>,
}

impl Enabled {
    /// No feature on. Unconditional items are still read.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// The features `names` lists.
    #[must_use]
    pub fn from_names<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self {
            names: names.into_iter().map(|n| n.as_ref().to_owned()).collect(),
        }
    }

    #[must_use]
    pub(crate) fn contains(&self, name: &str) -> bool {
        self.names.contains(name)
    }
}

/// Whether a predicate holds for the builds this audit reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reach {
    /// Every such build compiles the item.
    Always,
    /// None of them does.
    Never,
    /// Some do: a target or a build profile. The item is read.
    Sometimes,
}

/// One `cfg` predicate.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Pred {
    /// `test`. Off for a shipping build.
    Test,
    /// `feature = "name"`.
    Feature(String),
    /// A predicate this audit does not decide.
    Open,
    All(Vec<Pred>),
    Any(Vec<Pred>),
    Not(Box<Pred>),
}

impl Pred {
    fn reach(&self, enabled: &Enabled) -> Reach {
        match self {
            Self::Test => Reach::Never,
            Self::Feature(name) => {
                if enabled.contains(name) {
                    Reach::Always
                } else {
                    Reach::Never
                }
            }
            Self::Open => Reach::Sometimes,
            Self::All(preds) => {
                let mut open = false;
                for pred in preds {
                    match pred.reach(enabled) {
                        Reach::Never => return Reach::Never,
                        Reach::Sometimes => open = true,
                        Reach::Always => {}
                    }
                }
                if open {
                    Reach::Sometimes
                } else {
                    Reach::Always
                }
            }
            Self::Any(preds) => {
                let mut open = false;
                for pred in preds {
                    match pred.reach(enabled) {
                        Reach::Always => return Reach::Always,
                        Reach::Sometimes => open = true,
                        Reach::Never => {}
                    }
                }
                if open {
                    Reach::Sometimes
                } else {
                    Reach::Never
                }
            }
            // `not(unix)` is still compiled on some platform. An open
            // predicate stays open under `not`.
            Self::Not(pred) => match pred.reach(enabled) {
                Reach::Always => Reach::Never,
                Reach::Never => Reach::Always,
                Reach::Sometimes => Reach::Sometimes,
            },
        }
    }
}

/// The `#[cfg(...)]` attribute at `i`, and the token index after its `]`.
/// `None` when the tokens there are not that attribute.
///
/// # Errors
/// The attribute is a `cfg` this audit cannot read. The scan stops rather
/// than guessing which items the build compiles.
pub(crate) fn cfg_attribute(
    src: &str,
    lexed: &Lexed,
    toks: &[Token],
    i: usize,
    enabled: &Enabled,
) -> Result<Option<(Reach, usize)>, String> {
    if !punct(toks, i, b'#') {
        return Ok(None);
    }
    attribute(src, lexed, toks, i, i + 1, enabled)
}

/// The inner `#![cfg(...)]` attribute at `i`, and the token index after its
/// `]`. It governs what encloses it: the whole file at the top of one, or
/// the block it opens (`mod m { #![cfg(test)] ... }`). `None` when the tokens
/// there are not that attribute.
///
/// # Errors
/// As [`cfg_attribute`].
pub(crate) fn inner_cfg_attribute(
    src: &str,
    lexed: &Lexed,
    toks: &[Token],
    i: usize,
    enabled: &Enabled,
) -> Result<Option<(Reach, usize)>, String> {
    if !(punct(toks, i, b'#') && punct(toks, i + 1, b'!')) {
        return Ok(None);
    }
    attribute(src, lexed, toks, i, i + 2, enabled)
}

/// A `cfg` attribute whose `[` is at `open`; `i` is its `#`, for messages.
fn attribute(
    src: &str,
    lexed: &Lexed,
    toks: &[Token],
    i: usize,
    open: usize,
    enabled: &Enabled,
) -> Result<Option<(Reach, usize)>, String> {
    if !(punct(toks, open, b'[')
        && ident(lexed, toks, open + 1, "cfg")
        && punct(toks, open + 2, b'('))
    {
        return Ok(None);
    }
    let (pred, mut next) = parse_pred(src, lexed, toks, open + 3)?;
    if !punct(toks, next, b')') {
        return Err(unclosed(lexed, toks, i, "predicate"));
    }
    next += 1;
    if !punct(toks, next, b']') {
        return Err(unclosed(lexed, toks, i, "attribute"));
    }
    Ok(Some((pred.reach(enabled), next + 1)))
}

fn unclosed(lexed: &Lexed, toks: &[Token], i: usize, what: &str) -> String {
    format!(
        "line {}: a cfg {what} does not close",
        line_of(lexed, toks[i].start)
    )
}

fn parse_pred(src: &str, lexed: &Lexed, toks: &[Token], i: usize) -> Result<(Pred, usize), String> {
    let Some(tok) = toks.get(i) else {
        return Err("a cfg predicate ended early".to_owned());
    };
    if ident(lexed, toks, i, "not") && punct(toks, i + 1, b'(') {
        let (pred, next) = parse_pred(src, lexed, toks, i + 2)?;
        if !punct(toks, next, b')') {
            return Err(unclosed(lexed, toks, i, "not"));
        }
        return Ok((Pred::Not(Box::new(pred)), next + 1));
    }
    if ident(lexed, toks, i, "all") && punct(toks, i + 1, b'(') {
        let (preds, next) = parse_list(src, lexed, toks, i + 1)?;
        return Ok((Pred::All(preds), next));
    }
    if ident(lexed, toks, i, "any") && punct(toks, i + 1, b'(') {
        let (preds, next) = parse_list(src, lexed, toks, i + 1)?;
        return Ok((Pred::Any(preds), next));
    }
    if tok.kind != super::lex::TokenKind::Ident {
        return Err(format!(
            "line {}: a cfg predicate is not a name",
            line_of(lexed, tok.start)
        ));
    }
    if punct(toks, i + 1, b'=') {
        let key = tok.text(lexed);
        let (value, next) = string_value(src, lexed, toks, i + 2)?;
        if key == "feature" {
            if value.is_empty() {
                return Err(format!(
                    "line {}: cfg(feature) names no feature",
                    line_of(lexed, tok.start)
                ));
            }
            return Ok((Pred::Feature(value), next));
        }
        return Ok((Pred::Open, next));
    }
    if tok.text(lexed) == "feature" {
        return Err(format!(
            "line {}: cfg(feature) names no feature",
            line_of(lexed, tok.start)
        ));
    }
    let pred = if tok.text(lexed) == "test" {
        Pred::Test
    } else {
        Pred::Open
    };
    Ok((pred, i + 1))
}

/// Predicates inside the `(...)` opened at `open`. The index is after the
/// closing `)`. An empty list is `all()` (true) or `any()` (false).
fn parse_list(
    src: &str,
    lexed: &Lexed,
    toks: &[Token],
    open: usize,
) -> Result<(Vec<Pred>, usize), String> {
    let mut i = open + 1;
    let mut preds = Vec::new();
    if punct(toks, i, b')') {
        return Ok((preds, i + 1));
    }
    loop {
        let (pred, next) = parse_pred(src, lexed, toks, i)?;
        preds.push(pred);
        if punct(toks, next, b')') {
            return Ok((preds, next + 1));
        }
        if !punct(toks, next, b',') {
            return Err(format!(
                "line {}: a cfg list is not comma-separated",
                line_of(lexed, toks[open].start)
            ));
        }
        i = next + 1;
        if punct(toks, i, b')') {
            return Ok((preds, i + 1));
        }
    }
}

fn string_value(
    src: &str,
    lexed: &Lexed,
    toks: &[Token],
    i: usize,
) -> Result<(String, usize), String> {
    let Some(quote) = toks.get(i) else {
        return Err("a cfg value ended early".to_owned());
    };
    if !quote.is_punct(b'"') {
        return Err(format!(
            "line {}: a cfg value is not a string",
            line_of(lexed, quote.start)
        ));
    }
    let Some((start, end)) = string_span(lexed, quote.end) else {
        return Err(format!(
            "line {}: a cfg string does not close",
            line_of(lexed, quote.start)
        ));
    };
    let close = toks.iter().position(|t| t.start == end).ok_or_else(|| {
        format!(
            "line {}: a cfg string does not close",
            line_of(lexed, quote.start)
        )
    })?;
    Ok((src[start..end].to_owned(), close + 1))
}

/// The contents span of the string literal whose body starts at `start`.
pub(crate) fn string_span(lexed: &Lexed, start: usize) -> Option<(usize, usize)> {
    lexed
        .string_spans
        .iter()
        .find(|(s, _)| *s == start)
        .copied()
}

fn punct(toks: &[Token], i: usize, byte: u8) -> bool {
    toks.get(i).is_some_and(|t| t.is_punct(byte))
}

fn ident(lexed: &Lexed, toks: &[Token], i: usize, name: &str) -> bool {
    toks.get(i).is_some_and(|t| t.is_ident(lexed, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reach_of(src: &str, enabled: &[&str]) -> Reach {
        let lexed = super::super::lex::lex(src);
        let toks = super::super::lex::tokens(&lexed);
        let enabled = Enabled::from_names(enabled.iter().copied());
        cfg_attribute(src, &lexed, &toks, 0, &enabled)
            .expect("parses")
            .expect("a cfg attribute")
            .0
    }

    #[test]
    fn test_is_off_and_an_enabled_feature_is_on() {
        assert_eq!(reach_of("#[cfg(test)] fn f() {}", &[]), Reach::Never);
        assert_eq!(
            reach_of("#[cfg(feature = \"pipeline\")] fn f() {}", &[]),
            Reach::Never
        );
        assert_eq!(
            reach_of("#[cfg(feature = \"pipeline\")] fn f() {}", &["pipeline"]),
            Reach::Always
        );
    }

    /// `all(feature, test)` is test-only whichever name comes first, and
    /// `any(test, feature)` is on only when the feature is. Red edit: match
    /// the predicate by the first token inside `all`.
    #[test]
    fn all_and_any_follow_the_feature_set() {
        assert_eq!(
            reach_of(
                "#[cfg(all(feature = \"conformance\", test))] fn f() {}",
                &["conformance"]
            ),
            Reach::Never
        );
        assert_eq!(
            reach_of(
                "#[cfg(all(feature = \"pipeline\", any(test, feature = \"forge\")))] fn f() {}",
                &["pipeline"]
            ),
            Reach::Never
        );
        assert_eq!(
            reach_of(
                "#[cfg(all(feature = \"pipeline\", any(test, feature = \"forge\")))] fn f() {}",
                &["pipeline", "forge"]
            ),
            Reach::Always
        );
        assert_eq!(
            reach_of("#[cfg(any(test, feature = \"h\"))] fn f() {}", &["h"]),
            Reach::Always
        );
        assert_eq!(
            reach_of("#[cfg(any(test, feature = \"h\"))] fn f() {}", &[]),
            Reach::Never
        );
    }

    /// An inner attribute reads as an outer one does, and an outer reader
    /// does not take it. Red edit: match `#!` in `cfg_attribute`.
    #[test]
    fn an_inner_cfg_is_read_by_its_own_reader() {
        let src = "#![cfg(any(test, feature = \"bench\"))] fn f() {}";
        let lexed = super::super::lex::lex(src);
        let toks = super::super::lex::tokens(&lexed);
        let none = Enabled::none();
        let bench = Enabled::from_names(["bench"]);
        assert_eq!(cfg_attribute(src, &lexed, &toks, 0, &none), Ok(None));
        let reach = |enabled: &Enabled| {
            inner_cfg_attribute(src, &lexed, &toks, 0, enabled)
                .expect("parses")
                .expect("an inner cfg")
                .0
        };
        assert_eq!(reach(&none), Reach::Never);
        assert_eq!(reach(&bench), Reach::Always);
    }

    /// A target predicate is open, and so is its negation: both platforms
    /// are builds this audit reads. Red edit: treat `unix` as off.
    #[test]
    fn a_target_predicate_stays_open_under_not() {
        assert_eq!(reach_of("#[cfg(windows)] fn f() {}", &[]), Reach::Sometimes);
        assert_eq!(
            reach_of("#[cfg(not(unix))] fn f() {}", &[]),
            Reach::Sometimes
        );
        assert_eq!(
            reach_of("#[cfg(all(windows, feature = \"x\"))] fn f() {}", &[]),
            Reach::Never
        );
        assert_eq!(
            reach_of("#[cfg(all(not(test), feature = \"x\"))] fn f() {}", &["x"]),
            Reach::Always
        );
    }
}
