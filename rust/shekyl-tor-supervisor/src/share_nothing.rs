// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Two instances in one process share nothing through this crate
//! (`TOR_SUPERVISOR_LIFT_ROUND.md` §5.1, `TSR-Q20`). The crate's source
//! declares no `static` and no `thread_local!`, names `OnceLock` and
//! `LazyLock` only in a `const` item, and registers no actor by name: kameo's `.register(` is
//! refused, and the timing engine's `.register(OwnerClass::…)`, which mints
//! an owner per instance, is the one `.register(` allowed. Comments and
//! string, character and raw-string literals are read as blanks, so a doc
//! line naming a refused form is not one. The gate reads every `.rs` file
//! under `src/`, this one included, and fails on the first refused form.

use std::path::{Path, PathBuf};

/// A refused form, by what it would share.
const REFUSED: [&str; 4] = ["thread_local!", "OnceLock", "LazyLock", ".register("];

/// The forms a `const` item may name: each use of a `const` is its own
/// value, so nothing is shared.
const ALLOWED_IN_CONST: [&str; 2] = ["OnceLock", "LazyLock"];

/// The one `.register(` allowed: the timing engine's owner, one per
/// instance.
const ALLOWED_REGISTER: &str = ".register(OwnerClass::";

/// `text` with comments and string, character and raw-string literals
/// blanked to spaces, newlines kept, so a hit's line number is its own.
fn code_of(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = chars.clone();
    let blank = |out: &mut Vec<char>, from: usize, to: usize| {
        for c in out.iter_mut().take(to).skip(from) {
            if *c != '\n' {
                *c = ' ';
            }
        }
    };
    let n = chars.len();
    let mut i = 0;
    while i < n {
        let rest = |k: usize| chars.get(i + k).copied();
        match chars[i] {
            '/' if rest(1) == Some('/') => {
                let end = chars[i..]
                    .iter()
                    .position(|c| *c == '\n')
                    .map_or(n, |p| i + p);
                blank(&mut out, i, end);
                i = end;
            }
            '/' if rest(1) == Some('*') => {
                let mut depth = 0usize;
                let mut j = i;
                while j < n {
                    if chars[j] == '/' && chars.get(j + 1) == Some(&'*') {
                        depth += 1;
                        j += 2;
                    } else if chars[j] == '*' && chars.get(j + 1) == Some(&'/') {
                        depth -= 1;
                        j += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        j += 1;
                    }
                }
                blank(&mut out, i, j);
                i = j;
            }
            'r' if matches!(rest(1), Some('"' | '#')) && raw_prefix(&chars, i) => {
                let hashes = chars[i + 1..].iter().take_while(|c| **c == '#').count();
                if chars.get(i + 1 + hashes) != Some(&'"') {
                    i += 1;
                    continue;
                }
                let close: Vec<char> = std::iter::once('"')
                    .chain(std::iter::repeat_n('#', hashes))
                    .collect();
                let body = i + 2 + hashes;
                let end = (body..n)
                    .find(|&j| chars[j..].starts_with(&close))
                    .map_or(n, |j| j + close.len());
                blank(&mut out, i, end);
                i = end;
            }
            '"' => {
                let mut j = i + 1;
                while j < n && chars[j] != '"' {
                    j += if chars[j] == '\\' { 2 } else { 1 };
                }
                let end = (j + 1).min(n);
                blank(&mut out, i, end);
                i = end;
            }
            '\'' => {
                // A character literal closes after its character, or after
                // its escape, whose own character is skipped (`'\''` closes
                // at its fourth). A lifetime (`'static`, `'a`) does not
                // close, and is code.
                let end = if rest(1) == Some('\\') {
                    chars
                        .get(i + 3..)
                        .and_then(|tail| tail.iter().position(|c| *c == '\''))
                        .map(|p| i + 3 + p + 1)
                } else if rest(2) == Some('\'') {
                    Some(i + 3)
                } else {
                    None
                };
                match end {
                    Some(end) => {
                        blank(&mut out, i, end);
                        i = end;
                    }
                    None => i += 1,
                }
            }
            _ => i += 1,
        }
    }
    out.into_iter().collect()
}

/// Whether the `r` at `i` opens a raw string: it starts a token, alone or
/// after the `b` of a raw byte string.
fn raw_prefix(chars: &[char], i: usize) -> bool {
    let starts = |at: usize| at == 0 || !is_ident(chars[at - 1]);
    starts(i) || (i > 0 && chars[i - 1] == 'b' && starts(i - 1))
}

/// Whether the code `line` opens a `const` item, whatever its visibility.
fn is_const_item(line: &str) -> bool {
    let mut rest = line.trim_start();
    if let Some(after) = rest.strip_prefix("pub") {
        rest = after.trim_start();
        if rest.starts_with('(') {
            rest = rest
                .find(')')
                .map_or("", |close| &rest[close + 1..])
                .trim_start();
        }
    }
    rest.starts_with("const ") && !rest.starts_with("const fn")
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Each refused form in `text`, as `line: form`. A `static` is the keyword
/// alone: not the `'static` lifetime, and not part of a longer name.
fn refused_in(text: &str) -> Vec<String> {
    let code = code_of(text);
    let mut found = Vec::new();
    for (number, line) in code.lines().enumerate() {
        let number = number + 1;
        let const_item = is_const_item(line);
        for (at, _) in line.match_indices("static") {
            let before = line[..at].chars().next_back();
            let after = line[at + "static".len()..].chars().next();
            if before.is_some_and(|c| is_ident(c) || c == '\'') || after.is_some_and(is_ident) {
                continue;
            }
            found.push(format!("{number}: static"));
        }
        for form in REFUSED {
            for (at, _) in line.match_indices(form) {
                if form == ".register(" && line[at..].starts_with(ALLOWED_REGISTER) {
                    continue;
                }
                if const_item && ALLOWED_IN_CONST.contains(&form) {
                    continue;
                }
                found.push(format!("{number}: {form}"));
            }
        }
    }
    found
}

/// Every `.rs` file under `dir`, in path order.
fn sources(dir: &Path, into: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("{}: {error}", dir.display()))
        .map(|entry| entry.expect("a directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            sources(&path, into);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            into.push(path);
        }
    }
}

/// **The crate declares nothing two instances could share** (§5.1). Every
/// source file under `src/` is read, the driver's among them, and none
/// holds a refused form. Red edit: add a `static`, a `thread_local!`, a
/// `OnceLock` or a `LazyLock` anywhere in the crate, or register an actor
/// by name.
#[test]
fn the_crate_declares_nothing_two_instances_could_share() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&root, &mut files);
    // The gate's subject is there to read (rule 47): the driver, the inbox
    // and this file.
    for expected in ["driver/mod.rs", "driver/inbox/mod.rs", "share_nothing.rs"] {
        assert!(
            files.iter().any(|file| file.ends_with(expected)),
            "{expected} was not read: {files:?}"
        );
    }
    let mut found = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file)
            .unwrap_or_else(|error| panic!("{}: {error}", file.display()));
        for hit in refused_in(&text) {
            found.push(format!("{}:{hit}", file.display()));
        }
    }
    assert!(found.is_empty(), "shared across instances: {found:#?}");
}

/// The gate bites each refused form, and passes what only names one.
#[test]
fn the_gate_refuses_each_form_and_passes_its_names() {
    for (source, form) in [
        ("static COUNT: AtomicU64 = AtomicU64::new(0);", "static"),
        (
            "pub(crate) static TABLE: Mutex<()> = Mutex::new(());",
            "static",
        ),
        ("fn f() { static SEEN: u8 = 0; }", "static"),
        ("thread_local! { static X: u8 = 0; }", "thread_local!"),
        ("let seen = OnceLock::new();", "OnceLock"),
        ("let table = LazyLock::new(|| 0);", "LazyLock"),
        ("const fn f() { let x = LazyLock::new(|| 0); }", "LazyLock"),
        (
            "kameo::spawn(actor).register(\"name\").await;",
            ".register(",
        ),
        ("actor.register(\"tor\")", ".register("),
    ] {
        let found = refused_in(source);
        assert!(
            found.iter().any(|hit| hit.ends_with(form)),
            "{form} not refused in {source:?}: {found:?}"
        );
    }
    for source in [
        "fn f(x: &'static str) -> Box<dyn Fn() + 'static> {}",
        "// a static, a OnceLock and a LazyLock, named in a comment",
        "/* thread_local! /* nested */ .register( */",
        "let s = \"static OnceLock .register(\";",
        "let s = r#\"static \"LazyLock\" .register(\"#;",
        "let b = br#\"static \"OnceLock\"\"#;",
        "let c = '\"'; let d = '\\''; fn g<'a>(x: &'a u8) {}",
        "let statics = 0; let unstatic = 1; let static_ish = 2;",
        "let owner = engine.register(OwnerClass::Housekeeping);",
        "const EMPTY: OnceLock<u8> = OnceLock::new();",
        "pub(crate) const TABLE: LazyLock<u8> = LazyLock::new(|| 0);",
    ] {
        assert_eq!(refused_in(source), Vec::<String>::new(), "{source:?}");
    }
}
