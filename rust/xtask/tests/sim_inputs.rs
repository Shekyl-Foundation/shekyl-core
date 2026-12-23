// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Literal inventory for ECONOMICS_SIM_INPUTS.md. Scan both source trees
//! independently of Cargo's selected features. Keep even zeros and ones:
//! either can be an economic choice. Never infer provenance from magnitude.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ImplItem, Item, Lit};

type Inventory = BTreeMap<String, Vec<String>>;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

// The purse and several decision tables are #[cfg(test)] instruments.
// Their ignored entry points and helpers are inputs too.
fn unit_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| a.path().is_ident("test"))
        && !attrs.iter().any(|a| a.path().is_ident("ignore"))
}

fn name(node: &impl ToTokens) -> String {
    node.to_token_stream().to_string().replace(' ', "")
}

struct Scan<'a> {
    inventory: &'a mut Inventory,
    scope: String,
    field: String,
}

impl Scan<'_> {
    fn within(&mut self, item: &str, visit: impl FnOnce(&mut Self)) {
        let start = self.scope.len();
        self.scope.push_str("::");
        self.scope.push_str(item);
        visit(self);
        self.scope.truncate(start);
    }

    fn at(&mut self, field: &str, visit: impl FnOnce(&mut Self)) {
        let start = self.field.len();
        if start > 0 {
            self.field.push('.');
        }
        self.field.push_str(field);
        visit(self);
        self.field.truncate(start);
    }

    fn record(&mut self, value: String) {
        let value = if self.field.is_empty() {
            value
        } else {
            format!("{}:{value}", self.field)
        };
        self.inventory
            .entry(self.scope.clone())
            .or_default()
            .push(value);
    }

    // Macro arguments are token trees, including vec! and json! data.
    // Parsing a macro as a list of Rust expressions would lose other DSLs.
    fn tokens(&mut self, stream: TokenStream) {
        let mut negative = false;
        for token in stream {
            let minus = matches!(&token, TokenTree::Punct(p) if p.as_char() == '-');
            match token {
                TokenTree::Group(g) => self.tokens(g.stream()),
                TokenTree::Literal(l) => {
                    let text = l.to_string();
                    if text.as_bytes()[0].is_ascii_digit() {
                        self.record(if negative { format!("-{text}") } else { text });
                    }
                }
                _ => {}
            }
            negative = minus;
        }
    }
}

impl<'ast> Visit<'ast> for Scan<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        let (attrs, item) = match node {
            Item::Fn(x) => (&x.attrs, name(&x.sig.ident)),
            Item::Const(x) => (&x.attrs, name(&x.ident)),
            Item::Static(x) => (&x.attrs, name(&x.ident)),
            Item::Impl(x) => (&x.attrs, name(&x.self_ty)),
            Item::Mod(x) => (&x.attrs, name(&x.ident)),
            Item::Struct(x) => (&x.attrs, name(&x.ident)),
            Item::Enum(x) => (&x.attrs, name(&x.ident)),
            Item::Trait(x) => (&x.attrs, name(&x.ident)),
            Item::Type(x) => (&x.attrs, name(&x.ident)),
            Item::Macro(x) => (
                &x.attrs,
                x.ident
                    .as_ref()
                    .map(name)
                    .unwrap_or_else(|| name(&x.mac.path)),
            ),
            _ => return visit::visit_item(self, node),
        };
        if !unit_test(attrs) {
            self.within(&item, |s| visit::visit_item(s, node));
        }
    }

    fn visit_impl_item(&mut self, node: &'ast ImplItem) {
        let (attrs, item) = match node {
            ImplItem::Fn(x) => (&x.attrs, name(&x.sig.ident)),
            ImplItem::Const(x) => (&x.attrs, name(&x.ident)),
            _ => return visit::visit_impl_item(self, node),
        };
        if !unit_test(attrs) {
            self.within(&item, |s| visit::visit_impl_item(s, node));
        }
    }

    fn visit_field_value(&mut self, field: &'ast syn::FieldValue) {
        self.at(&name(&field.member), |s| visit::visit_field_value(s, field));
    }

    fn visit_expr_assign(&mut self, assign: &'ast syn::ExprAssign) {
        self.visit_expr(&assign.left);
        self.at(&name(&assign.left), |s| s.visit_expr(&assign.right));
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        let mut pattern = &local.pat;
        if let syn::Pat::Type(typed) = pattern {
            pattern = &typed.pat;
        }
        if let syn::Pat::Ident(id) = pattern {
            self.at(&name(&id.ident), |s| visit::visit_local(s, local));
        } else {
            visit::visit_local(self, local);
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        match expr {
            Expr::Unary(x) if matches!(x.op, syn::UnOp::Neg(_)) => {
                self.at("-", |s| s.visit_expr(&x.expr))
            }
            Expr::Binary(x) if matches!(*x.right, Expr::Lit(_)) => {
                self.visit_expr(&x.left);
                self.at(&name(&x.op), |s| s.visit_expr(&x.right));
            }
            _ => visit::visit_expr(self, expr),
        }
    }

    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if let syn::Meta::List(list) = &attr.meta {
            self.at(&name(&list.path), |s| s.tokens(list.tokens.clone()));
        } else {
            visit::visit_attribute(self, attr);
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.at(&format!("{}!", name(&mac.path)), |s| {
            s.tokens(mac.tokens.clone())
        });
    }

    fn visit_lit(&mut self, lit: &'ast Lit) {
        if matches!(lit, Lit::Int(_) | Lit::Float(_)) {
            self.record(name(lit));
        }
    }
}

fn scan(inventory: &mut Inventory, scope: &str, source: &str) {
    let file = syn::parse_file(source).unwrap_or_else(|e| panic!("{scope}: {e}"));
    Scan {
        inventory,
        scope: scope.into(),
        field: String::new(),
    }
    .visit_file(&file);
}

fn tree(dir: &Path, prefix: &str, inventory: &mut Inventory) {
    for child in fs::read_dir(dir).unwrap() {
        let child = child.unwrap();
        let path = child.path();
        assert!(
            !child.file_type().unwrap().is_symlink(),
            "unexpected link in sim source tree: {}",
            path.display()
        );
        let scope = format!("{prefix}/{}", path.file_name().unwrap().to_str().unwrap());
        if path.is_dir() {
            tree(&path, &scope, inventory);
        } else if path.extension().is_some_and(|e| e == "rs") {
            scan(inventory, &scope, &fs::read_to_string(path).unwrap());
        }
    }
}

fn collect() -> Inventory {
    let mut found = Inventory::new();
    for (prefix, model) in [("E", "economics"), ("S", "staking")] {
        let before = found.len();
        tree(
            &root().join(format!("rust/shekyl-{model}-sim/src")),
            prefix,
            &mut found,
        );
        assert!(found.len() > before, "no numeric items in {model}");
    }
    for config in ["economics_params", "consensus_constants", "relay_policy"] {
        let file = root().join(format!("config/{config}.json"));
        let values: serde_json::Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
        let before = found.len();
        for (key, value) in values.as_object().unwrap() {
            if !key.starts_with('_') {
                let n = value
                    .as_u64()
                    .unwrap_or_else(|| panic!("{config}.{key} is not a u64"));
                found.insert(format!("{config}.{key}"), vec![n.to_string()]);
            }
        }
        assert!(found.len() > before, "empty {config}");
    }
    found
}

/// The class key points to a reviewed row of the census. New sites
/// never inherit a label from a file name, neighbour or literal value.
fn reviewed(manifest: &str, census: &str) -> Inventory {
    let table = census
        .split_once("### Source inventory key\n")
        .expect("missing census key")
        .1;
    let mut classes = BTreeSet::new();
    for row in table.lines().take_while(|line| !line.starts_with('#')) {
        if let Some(cells) = row.strip_prefix("| `") {
            let (label, explanation) = cells.split_once("` | ").expect("incomplete census key");
            assert!(!label.is_empty() && !explanation.trim_end_matches([' ', '|']).is_empty());
            assert!(classes.insert(label), "duplicate class {label}");
        }
    }
    let mut entries = Inventory::new();
    let mut used = BTreeSet::new();
    for line in manifest.lines() {
        let mut cells = line.split('\t');
        let label = cells.next().unwrap();
        let site = cells.next().expect("missing census site");
        let values = cells.next().expect("missing census values");
        assert!(
            cells.next().is_none() && !site.is_empty() && !values.is_empty(),
            "invalid record {line}"
        );
        assert!(
            classes.contains(label),
            "unclassified site {site} ({label})"
        );
        used.insert(label);
        let previous = entries.insert(site.into(), values.split(' ').map(str::to_owned).collect());
        assert!(previous.is_none(), "duplicate site {site}");
    }
    assert!(!entries.is_empty(), "empty census");
    assert_eq!(used, classes, "unused census class");
    entries
}

fn differences(expected: &Inventory, observed: &Inventory) -> Vec<String> {
    let mut errors = Vec::new();
    for (site, values) in observed {
        if expected.get(site) != Some(values) {
            let old = expected
                .get(site)
                .map_or_else(|| "unclassified".into(), |v| v.join(" "));
            errors.push(format!(
                "{site}\n  recorded {old}\n  observed {}",
                values.join(" ")
            ));
        }
    }
    for site in expected.keys() {
        if !observed.contains_key(site) {
            errors.push(format!("{site} no longer has a reader"));
        }
    }
    errors
}

#[test]
fn census_matches_both_simulators() {
    let found = collect();
    let expected = reviewed(
        include_str!("sim_inputs.tsv"),
        include_str!("../../../docs/design/ECONOMICS_SIM_INPUTS.md"),
    );
    let errors = differences(&expected, &found);
    assert!(
        errors.is_empty(),
        "Review changed inputs against ECONOMICS_SIM_INPUTS.md and update sim_inputs.tsv.\n{}",
        errors.join("\n")
    );
}

#[test]
fn changed_assignments_inline_factors_and_new_defaults_are_detected() {
    for (source, before, after, site) in [
        (
            include_str!("../../shekyl-staking-sim/src/coupled.rs"),
            "c.entry_per_epoch = 6;",
            "c.entry_per_epoch = 7;",
            "population",
        ),
        (
            include_str!("../../shekyl-staking-sim/src/coupled/serving.rs"),
            "grid_skl / (81.",
            "2.0 * grid_skl / (81.",
            "Prices::new",
        ),
        (
            include_str!("../../shekyl-economics-sim/src/engine.rs"),
            "run: Baseline::shipped(),",
            "run: Baseline::shipped(), new_default: 17,",
            "SimParams::default",
        ),
    ] {
        assert_eq!(source.matches(before).count(), 1, "stale mutation {before}");
        let read = |code: &str| {
            let mut map = Inventory::new();
            scan(&mut map, "source", code);
            map
        };
        let original = read(source);
        let mutated = read(&source.replace(before, after));
        let drift = differences(&original, &mutated);
        assert_eq!(drift.len(), 1, "mutation {after} yielded {drift:?}");
        assert!(drift[0].contains(site), "{drift:?}");
    }
}

#[test]
fn numeric_sites_include_ignored_reports_and_macro_arguments_but_skip_prose() {
    let mut found = Inventory::new();
    scan(
        &mut found,
        "sim",
        r##"
        #![cfg(test)]
        // const IGNORED: u32 = 42;
        #[test] fn unit() { check(17); }
        #[test] #[ignore] fn report() {
            /* 5 /* 6 */ */
            let text = r#"150 800 50"#;
            let draws = vec![0x12_u8, -2, 1.0e-3];
            C { step: 1, limit: 2 }
        }
    "##,
    );
    assert_eq!(found.len(), 1);
    assert_eq!(
        found["sim::report"],
        [
            "draws.vec!:0x12_u8",
            "draws.vec!:-2",
            "draws.vec!:1.0e-3",
            "step:1",
            "limit:2"
        ]
    );
}

#[test]
fn additions_and_removals_are_distinct_even_when_the_number_is_known() {
    let mut before = Inventory::new();
    let mut after = Inventory::new();
    scan(&mut before, "sim", "const COST: u64 = 1;");
    scan(&mut after, "sim", "const LIMIT: u64 = 1;");
    let drift = differences(&before, &after);
    assert_eq!(drift.len(), 2);
    assert!(drift[0].contains("sim::LIMIT") && drift[0].contains("unclassified"));
    assert!(drift[1].contains("sim::COST") && drift[1].contains("no longer"));
}

#[test]
#[should_panic(expected = "unclassified site")]
fn an_unlisted_class_cannot_authorize_a_record() {
    reviewed(
        "unknown\tsim::COST\t1",
        "### Source inventory key\n| `grid` | Cost sweep |",
    );
}
