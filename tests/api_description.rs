//! docs/API.md names every public item of the crate: each type, function, method, constant,
//! module, field and variant that a program can reach. The crate denies `unreachable_pub`, so
//! every item declared `pub` in `src/` is reachable from its root; this check reads them from the
//! source, each member with the type that owns it, and looks each up in the inline code of the
//! description: an item of its own by its name, a member as `Owner::name`, or by its name in a
//! section whose inline code names its owner too, and a variant's field in one span with its
//! variant, as `Variant { field }`, in such a section, as variants share the names of fields. It
//! reads the checkout, which a phone or an emulator the tests run in has not.
#![cfg(not(any(target_os = "android", target_os = "ios")))]

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};

/// The source file of the module that only fuzz builds have. The guide lists its items under
/// "Fuzz builds only", as members of `fuzzing`.
const FUZZ_ONLY: &str = "fuzzing.rs";

/// One public item: the type, enum or trait that owns it, if any, the variant of that enum whose
/// field it is, if it is one, its name, what it is, and the file that declares it.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Item {
    owner: Option<String>,
    variant: Option<String>,
    name: String,
    kind: &'static str,
    file: String,
}

impl fmt::Debug for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ", self.kind)?;
        for of in self.owner.iter().chain(&self.variant) {
            write!(f, "{of}::")?;
        }
        write!(f, "{} ({})", self.name, self.file)
    }
}

#[test]
fn every_public_item_is_named_in_the_api_description() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let description = Description::of(&text_of(&root.join("docs/API.md")));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let items: BTreeSet<Item> = files.iter().flat_map(|file| items_of(root, file)).collect();
    // The reading finds the items it must: a few the crate is sure to have, of each kind, each
    // in a file of its own.
    for (owner, name, kind) in [
        (None, "Secret", "struct"),
        (None, "equal_bytes", "fn"),
        (None, "strict_required", "fn"),
        (Some("Secret"), "push", "fn"),
        (Some("PrivateScreen"), "leave", "fn"),
        (Some("Worker"), "LEAST_END_GRACE", "const"),
        (Some("Isolation"), "no_core_dumps", "field"),
        (Some("StrictError"), "NotGuaranteed", "variant"),
        (Some("SecretError"), "capacity", "field"),
        (Some("Step"), "BYTES", "const"),
        (None, "Step16K", "struct"),
        (Some("fuzzing"), "terminal_filter", "fn"),
        (Some("fuzzing"), "PIPE_PREFIX", "const"),
    ] {
        assert!(
            items.iter().any(|item| item.owner.as_deref() == owner
                && item.name == name
                && item.kind == kind),
            "the reading of the source found no {kind} {owner:?} {name}"
        );
    }
    let missing: Vec<&Item> = items
        .iter()
        .filter(|item| !description.names(item))
        .collect();
    assert!(
        missing.is_empty(),
        "docs/API.md names none of these public items in its inline code: {missing:#?}"
    );
}

/// The public items of the source file `file`: those of the module of the fuzz builds as its
/// members, since their short names, such as `answer`, name other things elsewhere in the guide.
fn items_of(root: &Path, file: &Path) -> Vec<Item> {
    let shown = file.strip_prefix(root).unwrap().display().to_string();
    let mut items = public_items(&text_of(file), &shown);
    if file.ends_with(FUZZ_ONLY) {
        for item in &mut items {
            item.owner.get_or_insert_with(|| "fuzzing".to_owned());
        }
    }
    items
}

/// A file's text with one kind of line end: Git gives a checkout on Windows the other.
fn text_of(path: &Path) -> String {
    let text = std::fs::read_to_string(path).unwrap();
    text.replace("\r\n", "\n")
}

/// The description's first paragraph lists each public type that is `#[non_exhaustive]`, and no
/// other: a `match` written from it must compile outside the crate.
#[test]
fn the_types_that_may_grow_are_listed() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = text_of(&root.join("docs/API.md"));
    let (before, _) = text.split_once(" are `#[non_exhaustive]`").unwrap();
    let sentence = before.rsplit_once(". ").unwrap().1;
    let listed: BTreeSet<&str> = sentence.split('`').skip(1).step_by(2).collect();
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let mut marked = BTreeSet::new();
    for file in files {
        let source = text_of(&file);
        for after in source.split("#[non_exhaustive]\n").skip(1) {
            let declared = after.lines().find_map(|line| {
                line.strip_prefix("pub enum ")
                    .or_else(|| line.strip_prefix("pub struct "))
            });
            let name = declared.unwrap().split([' ', '<', '(', '{']).next();
            marked.insert(name.unwrap().to_owned());
        }
    }
    assert!(marked.contains("SecretError"), "{marked:?}");
    assert_eq!(listed, marked.iter().map(String::as_str).collect());
}

/// The module table of docs/TECHNICAL.md links every source file, but the crate's root and the
/// helpers of the tests.
#[test]
fn the_module_table_links_every_source_file() {
    const LEFT_OUT: [&str; 2] = ["src/lib.rs", "src/os/unix/test_support.rs"];
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = text_of(&root.join("docs/TECHNICAL.md"));
    let table = module_table(&text);
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let missing: Vec<String> = files
        .iter()
        .map(|file| {
            let path = file.strip_prefix(root).unwrap();
            let names: Vec<_> = path.iter().map(|name| name.to_str().unwrap()).collect();
            names.join("/")
        })
        .filter(|path| !LEFT_OUT.contains(&path.as_str()))
        .filter(|path| !table.contains(&format!("](../{path})")))
        .collect();
    assert!(missing.is_empty(), "the table links none of {missing:?}");
}

/// The section of docs/TECHNICAL.md that holds the module table, up to the next one.
fn module_table(text: &str) -> &str {
    let from = text.split_once("\n## Source modules\n").unwrap().1;
    from.split_once("\n## ").map_or(from, |(table, _)| table)
}

/// A link that stands only in a section after the module table is none of the table's.
#[test]
fn a_link_after_the_module_table_is_not_in_it() {
    let link = "[compare](../src/compare.rs)";
    let table = format!("| Comparing | {link} |\n");
    let within = format!("# Guide\n\n## Source modules\n\n{table}\n### Notes\n\nMore.\n");
    assert!(module_table(&within).contains(link));
    assert!(module_table(&within).contains("More."));
    let after = within.replace(&table, "") + "\n## What is planned\n\n" + link + "\n";
    assert!(after.contains(link) && !module_table(&after).contains(link));
}

/// The reading of a source finds each kind of public item with its owner, and the description
/// finds a member only beside its owner.
#[test]
fn the_reading_of_the_source_finds_each_kind_of_public_item() {
    let source = r#"
//! pub fn not_this(), a comment
pub(crate) fn inner() {}
pub struct Shown {
    pub field: u8,
    hidden: u8,
}
/// A kind.
#[non_exhaustive]
pub enum Kind {
    /// The first.
    First,
    Second { at: usize, by: u8 },
    Third(u8),
    Fourth {
        /// Its place.
        place: usize,
    },
}
impl Shown {
    pub const LIMIT: usize = 3;
    pub unsafe fn raw(&self) {
        let _ = format!("{{ {} }}", '}');
    }
    pub const fn made() -> Self { todo!() }
}
impl std::fmt::Display for Shown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("{")
    }
}
pub use crate::other::Reexported;
pub mod part;
pub trait Trait {}
pub type Alias = u8;
pub static TABLE: [u8; 2] = [0; 2];
pub trait Stepped: seal::Sealed {
    /// Its size.
    const BYTES: usize;
    fn walk(&self) {
        let _ = 1;
    }
}
mod seal {
    pub trait Sealed {}
}
macro_rules! made {
    ($($name:ident: $size:literal;)*) => {$(
        pub struct $name;
    )*};
}
made! {
    Made: 1;
    AlsoMade: 2;
}
#[cfg(test)]
static ONLY_IN_TESTS: u8 = 0;
#[cfg(test)]
pub fn only_for_tests() {}
pub fn after() {}
#[cfg(test)]
mod tests {
    pub fn left_out() {}
    mod deeper {
        pub fn left_out_too() {}
    }
}
pub fn past_the_tests() {}
#[cfg(test)]
mod tests_in_a_file;
pub fn past_their_file() {}
"#;
    let found: Vec<String> = public_items(source, "x.rs")
        .iter()
        .map(|item| format!("{item:?}"))
        .collect();
    let expected = [
        "struct Shown (x.rs)",
        "field Shown::field (x.rs)",
        "enum Kind (x.rs)",
        "variant Kind::First (x.rs)",
        "variant Kind::Second (x.rs)",
        "field Kind::Second::at (x.rs)",
        "field Kind::Second::by (x.rs)",
        "variant Kind::Third (x.rs)",
        "variant Kind::Fourth (x.rs)",
        "field Kind::Fourth::place (x.rs)",
        "const Shown::LIMIT (x.rs)",
        "fn Shown::raw (x.rs)",
        "fn Shown::made (x.rs)",
        "mod part (x.rs)",
        "trait Trait (x.rs)",
        "type Alias (x.rs)",
        "static TABLE (x.rs)",
        "trait Stepped (x.rs)",
        "const Stepped::BYTES (x.rs)",
        "fn Stepped::walk (x.rs)",
        "struct Made (x.rs)",
        "struct AlsoMade (x.rs)",
        "fn after (x.rs)",
        "fn past_the_tests (x.rs)",
        "fn past_their_file (x.rs)",
    ];
    assert_eq!(found, expected);
    let description = Description::of(
        "# One\n\nCall `Secret::push(&mut self)` or `f`; not *bare*.\n```\nhidden\n```\n\
         # Two\n\n`Worker` and `call`; `new` alone.\n### Filter for terminals\n\n`take`\n",
    );
    let item = |owner: Option<&str>, name: &str| Item {
        owner: owner.map(str::to_owned),
        variant: None,
        name: name.to_owned(),
        kind: "fn",
        file: String::new(),
    };
    assert!(description.names(&item(Some("Secret"), "push")));
    assert!(description.names(&item(None, "f")));
    assert!(description.names(&item(Some("Worker"), "call")));
    assert!(!description.names(&item(Some("Secret"), "call")));
    assert!(!description.names(&item(Some("Worker"), "push")));
    assert!(!description.names(&item(Some("Filter"), "new")));
    assert!(description.names(&item(Some("Filter"), "take")));
    assert!(!description.names(&item(None, "terminals")));
    assert!(!description.names(&item(None, "hidden")));
    assert!(!description.names(&item(None, "bare")));
}

/// Each field of each variant is looked for by itself, also where another variant of the enum has
/// one of the same name: the description must name it in one span with its own variant, in a
/// section that names the enum.
#[test]
fn a_field_is_looked_for_beside_its_own_variant() {
    let source = "pub enum Failed {\n    Early { at: u8, why: u8 },\n    Late {\n        \
                  /// Where.\n        at: u8,\n        why: u8,\n    },\n    Never(u8),\n}\n";
    let items: BTreeSet<Item> = public_items(source, "x.rs").into_iter().collect();
    assert_eq!(items.len(), 8, "{items:?}");
    let missing = |described: &str| -> Vec<String> {
        let description = Description::of(described);
        let missing = items.iter().filter(|item| !description.names(item));
        missing.map(|item| format!("{item:?}")).collect()
    };
    let whole =
        "# Saves\n\n`Failed`: `Early { at, why }` first, `Failed::Late { at, why }` or `Never`.";
    assert_eq!(missing(whole), Vec::<String>::new());
    for (described, field) in [
        ("Early { why }", "Early::at"),
        ("Early { at }", "Early::why"),
        ("Late { why }", "Late::at"),
        ("Late { at }", "Late::why"),
        ("Late { why, .. }", "Late::at"),
        // What a field is bound to, its type and the fields of what lies in it are none of them.
        ("Late { why: at, .. }", "Late::at"),
        ("Late { at: why }", "Late::why"),
        ("Late { why: Inner { at }, .. }", "Late::at"),
        ("Late { why: Pair<why, at> }", "Late::at"),
    ] {
        let variant = described.split(' ').next().unwrap();
        let without = whole.replace(&format!("{variant} {{ at, why }}"), described);
        assert_ne!(without, whole);
        assert_eq!(missing(&without), [format!("field Failed::{field} (x.rs)")]);
    }
    for described in [
        "Late { at: u8, why: Pair<u8, u8> }",
        "Late { why: Inner { at: 1 }, at }",
        "Late { ref at, why: _ }",
    ] {
        let shown = whole.replace("Late { at, why }", described);
        assert_ne!(shown, whole);
        assert_eq!(missing(&shown), Vec::<String>::new(), "{described}");
    }
    // A variant of a longer name is another, and so is one of another enum's section.
    let field = item(Some("Failed"), "at", "field", "x.rs");
    let field = Item {
        variant: Some("Late".to_owned()),
        ..field
    };
    for other in [
        "`Failed`: `TooLate { at }`",
        "`Failed`: `Late` and `at`",
        "`Other`: `Late { at }`",
        "`Failed` and `Other::Late { at }`",
        "`Failed`: `Other::Late { at }`, as `Late { why }`",
        "`Failed`: `Other:: Late { at }`",
        "`Failed`: `Other :: Late { at }`",
        "`Failed`: `Late` is `{ at }`",
    ] {
        assert!(!Description::of(other).names(&field), "{other}");
    }
    // Its own enum before it is no other, also where another's variant comes first in the span.
    for own in [
        "`Failed::Late { at }`",
        "`Failed :: Late { at }`",
        "`Failed`: `Other::Late { why } or Late { at }`",
    ] {
        assert!(Description::of(own).names(&field), "{own}");
    }
}

/// A member that a section names by another type's path is that type's, though the section names
/// the owner too.
#[test]
fn a_member_named_by_another_types_path_is_not_the_owners() {
    let push = item(Some("Secret"), "push", "fn", "src/protect.rs");
    for other in [
        "`Secret` or `Line::push`",
        "`Secret`: `Line::push(key)`",
        "`Secret`: `ClosedSecret::push`",
        "`Secret`: `Line:: push(key)`",
        "`Secret`: `Line ::push(key)`",
        "`Secret`: `Line ::  push(key)`",
    ] {
        assert!(!Description::of(other).names(&push), "{other}");
    }
    for own in [
        "`Secret`: `push`",
        "`Secret`: `Line::push`, `push(byte)`",
        "`Secret`: `fn push(byte)`",
        "`Secret:: push(byte)`",
        "`Secret ::push(byte)`",
    ] {
        assert!(Description::of(own).names(&push), "{own}");
    }
}

/// Each item of the fuzz builds is missed where the guide leaves it out, and no other is.
#[test]
fn a_fuzz_item_left_out_of_the_guide_is_missed() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let guide = text_of(&root.join("docs/API.md"));
    let items = items_of(root, &root.join("src").join(FUZZ_ONLY));
    assert!(items.len() >= 23, "{items:?}");
    let missing = |guide: &str| -> Vec<String> {
        let description = Description::of(guide);
        let missing = items.iter().filter(|item| !description.names(item));
        missing.map(|item| item.name.clone()).collect()
    };
    assert_eq!(missing(&guide), Vec::<String>::new());
    for item in &items {
        assert_eq!(
            missing(&without_word(&guide, &item.name)),
            [item.name.as_str()]
        );
    }
}

/// `text` with every `word` that stands by itself in it taken out.
fn without_word(text: &str, word: &str) -> String {
    let mut left = String::new();
    let mut from = 0;
    for (at, _) in text.match_indices(word) {
        let (before, after) = (&text[..at], &text[at + word.len()..]);
        if !before.ends_with(in_name) && !after.starts_with(in_name) {
            left.push_str(&text[from..at]);
            from = at + word.len();
        }
    }
    left + &text[from..]
}

/// Every `.rs` file under `folder`, in a stable order.
fn rust_files(folder: &Path, found: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

/// What the reading of a source is inside of: what kind of body, the item that owns its members,
/// the variant of an enum read last, and the depth of braces there.
struct Body {
    kind: BodyKind,
    owner: String,
    variant: Option<String>,
    depth: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BodyKind {
    /// A public `enum`, whose variants and their fields take no `pub` of their own.
    Enum,
    /// A public `trait`, whose items take none either.
    Trait,
    /// A public `struct`, whose public fields its members are.
    Struct,
    /// The inherent `impl` of a type, whose `pub` items its members are.
    Impl,
    /// The invocation of a macro that declares a public type for each of its lines, as `steps!`
    /// does, whose lines name them.
    Made,
    /// What no program can name: a module written inline without `pub`, as a sealed trait's,
    /// an implementation of a trait, whose items are the trait's, and items built for tests.
    Hidden,
}

/// The public items that `text`, the source of `file`, declares outside its tests, each member
/// with its owner. Re-exports (`pub use`) name items declared elsewhere, and a macro's patterns
/// (`pub struct $name`) none of their own: an invocation of such a macro of the file declares the
/// type each of its lines names, as `steps!` does.
fn public_items(text: &str, file: &str) -> Vec<Item> {
    let makers = declaring_macros(text);
    let mut items = Vec::new();
    let mut inside: Option<Body> = None;
    // Whether the item that comes next builds for tests only (`#[cfg(test)]`).
    let mut for_tests = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("#[cfg(test)]") {
            for_tests = true;
            continue;
        }
        if line.is_empty() || line.starts_with("//") || line.starts_with("#[") {
            continue;
        }
        if let Some(body) = inside.as_mut() {
            items.extend(member(body, line, file));
            body.depth = (body.depth + opened(line)).saturating_sub(closed(line));
            if body.depth == 0 {
                inside = None;
            }
            continue;
        }
        if std::mem::take(&mut for_tests) {
            if opened(line) > closed(line) {
                inside = Some(body(BodyKind::Hidden, "", line));
            }
            continue;
        }
        if line.starts_with("mod ") && line.ends_with('{') {
            inside = Some(body(BodyKind::Hidden, "", line));
            continue;
        }
        if (makers.iter()).any(|maker| line.starts_with(&format!("{maker}! {{"))) {
            inside = Some(body(BodyKind::Made, "", line));
            continue;
        }
        if line.starts_with("impl") && line.ends_with('{') {
            inside = Some(match impl_owner(line) {
                Some(owner) => body(BodyKind::Impl, owner, line),
                None => body(BodyKind::Hidden, "", line),
            });
            continue;
        }
        let Some(rest) = line.strip_prefix("pub ") else {
            continue;
        };
        if rest.contains('$') {
            continue;
        }
        let Some(found) = declared(rest, None, file) else {
            continue;
        };
        let kind = match found.kind {
            "enum" => Some(BodyKind::Enum),
            "trait" => Some(BodyKind::Trait),
            "struct" => Some(BodyKind::Struct),
            _ => None,
        };
        if let Some(kind) = kind
            && opened(line) > closed(line)
        {
            inside = Some(body(kind, &found.name, line));
        }
        items.push(found);
    }
    // A body whose end was missed would hide what comes after it.
    assert!(inside.is_none(), "a body of {file} does not end");
    items
}

/// The macros that `text` defines whose body declares a public type by a pattern
/// (`pub struct $name`), each of whose invocations declares the types its lines name.
fn declaring_macros(text: &str) -> Vec<&str> {
    (text.split("macro_rules! ").skip(1))
        .filter_map(|rest| {
            let end = rest.find(|c: char| !(c.is_alphanumeric() || c == '_'))?;
            let definition = rest.split("\n}").next()?;
            definition.contains("pub struct $").then_some(&rest[..end])
        })
        .collect()
}

/// The body that `line` opens, owned by `owner`.
fn body(kind: BodyKind, owner: &str, line: &str) -> Body {
    Body {
        kind,
        owner: owner.to_owned(),
        variant: None,
        depth: opened(line).saturating_sub(closed(line)),
    }
}

/// The members `line` declares in `body`: a variant and the fields written beside it, a field of
/// a variant written on lines of its own, a trait's item, a public field of a struct, a public
/// item of an `impl`.
fn member(body: &mut Body, line: &str, file: &str) -> Vec<Item> {
    let owner = Some(body.owner.as_str());
    let field_of = |variant: &Option<String>, name: &str| Item {
        variant: variant.clone(),
        ..item(owner, name, "field", file)
    };
    match (body.kind, body.depth) {
        (BodyKind::Enum, 1) => {
            let Some(name) = leading_identifier(line) else {
                return Vec::new();
            };
            body.variant = Some(name.to_owned());
            let mut found = vec![item(owner, name, "variant", file)];
            if let Some((_, fields)) = line.split_once('{') {
                let fields = fields.split('}').next().unwrap_or_default();
                found.extend(
                    fields
                        .split(',')
                        .filter_map(|field| field.split_once(':'))
                        .map(|(name, _)| field_of(&body.variant, name.trim())),
                );
            }
            found
        }
        (BodyKind::Enum, 2) => line
            .split_once(':')
            .filter(|(name, _)| is_identifier(name))
            .map(|(name, _)| vec![field_of(&body.variant, name)])
            .unwrap_or_default(),
        (BodyKind::Trait, 1) => declared(line, owner, file).into_iter().collect(),
        (BodyKind::Made, 1) => leading_identifier(line)
            .map(|name| vec![item(None, name, "struct", file)])
            .unwrap_or_default(),
        (BodyKind::Struct | BodyKind::Impl, 1) => line
            .strip_prefix("pub ")
            .and_then(|rest| match rest.split_once(':') {
                Some((name, _)) if is_identifier(name) => Some(item(owner, name, "field", file)),
                _ => declared(rest, owner, file),
            })
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

/// The type whose inherent `impl` `line` opens, as `impl<T: Zeroize> SecretVec<T> {` names
/// `SecretVec`; `None` for an implementation of a trait, or a macro's pattern.
fn impl_owner(line: &str) -> Option<&str> {
    let mut rest = line.strip_prefix("impl")?.trim_start();
    if rest.starts_with('<') {
        let mut depth = 0;
        let end = rest.find(|c| {
            depth += i32::from(c == '<') - i32::from(c == '>');
            depth == 0
        })?;
        rest = rest[end + 1..].trim_start();
    }
    if rest.contains(" for ") || rest.contains('$') {
        return None;
    }
    let end = rest
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    Some(&rest[..end]).filter(|name| !name.is_empty())
}

/// The item a declaration without its `pub` makes, such as `const fn new() -> Self` or
/// `type Full: AsMut<[u8]>`: its kind and name, after a function's qualifiers (`const`, `unsafe`,
/// `extern "C"`); `None` for a line that declares none, such as `use`.
fn declared(text: &str, owner: Option<&str>, file: &str) -> Option<Item> {
    let mut words = text
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|word| !word.is_empty())
        .peekable();
    let mut kind = words.next()?;
    while matches!(kind, "const" | "unsafe" | "async" | "extern" | "C")
        && words
            .peek()
            .is_some_and(|next| matches!(*next, "fn" | "unsafe" | "extern" | "C"))
    {
        kind = words.next()?;
    }
    let kind = match kind {
        "fn" => "fn",
        "struct" => "struct",
        "enum" => "enum",
        "trait" => "trait",
        "type" => "type",
        "static" => "static",
        "mod" => "mod",
        "const" => "const",
        _ => return None,
    };
    Some(item(owner, words.next()?, kind, file))
}

fn item(owner: Option<&str>, name: &str, kind: &'static str, file: &str) -> Item {
    Item {
        owner: owner.map(str::to_owned),
        variant: None,
        name: name.to_owned(),
        kind,
        file: file.to_owned(),
    }
}

fn is_identifier(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// The identifier a line of an enum's body starts with, such as a variant's name.
fn leading_identifier(line: &str) -> Option<&str> {
    let end = line
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(line.len());
    let name = &line[..end];
    name.starts_with(|c: char| c.is_ascii_uppercase())
        .then_some(name)
}

/// The code of `line`, without its string and character literals and its comment, whose braces
/// open and close nothing: a string's text, an escape, and a character such as `'{'`, which a
/// lifetime such as `'a` is not.
fn code_of(line: &str) -> String {
    let mut code = String::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                while let Some(inner) = chars.next() {
                    match inner {
                        '\\' => {
                            chars.next();
                        }
                        '"' => break,
                        _ => {}
                    }
                }
            }
            '\'' => {
                let rest: String = chars.clone().take(12).collect();
                let literal = if rest.starts_with('\\') {
                    rest.find('\'').filter(|&end| end > 1)
                } else {
                    rest.chars()
                        .nth(1)
                        .filter(|&next| next == '\'')
                        .map(|_| rest.chars().next().map_or(1, char::len_utf8))
                };
                if let Some(end) = literal {
                    for _ in 0..=rest[..end].chars().count() {
                        chars.next();
                    }
                }
            }
            '/' if chars.peek() == Some(&'/') => break,
            _ => code.push(c),
        }
    }
    code
}

fn opened(line: &str) -> usize {
    code_of(line).matches('{').count()
}

fn closed(line: &str) -> usize {
    code_of(line).matches('}').count()
}

/// The inline code of docs/API.md: the spans between single backticks outside fenced blocks,
/// whose examples show code without describing it, each with the number of its section, and the
/// identifiers of each section's heading and spans.
struct Description {
    spans: Vec<(usize, String)>,
    all: BTreeSet<String>,
    sections: Vec<BTreeSet<String>>,
}

impl Description {
    fn of(markdown: &str) -> Self {
        let mut spans = Vec::new();
        let mut sections = vec![BTreeSet::new()];
        let mut fenced = false;
        for line in markdown.lines() {
            if line.trim_start().starts_with("```") {
                fenced = !fenced;
                continue;
            }
            if fenced {
                continue;
            }
            // A heading names what its section describes, such as `### ClosedSecret`.
            if let Some(heading) = line.strip_prefix('#') {
                sections.push(identifiers(heading.trim_start_matches('#')).collect());
            }
            for span in line.split('`').skip(1).step_by(2) {
                spans.push((sections.len() - 1, span.to_owned()));
                let section = sections.last_mut().unwrap();
                section.extend(identifiers(span));
            }
        }
        // An item of its own is named by inline code alone, not by a heading's words.
        let all = (spans.iter())
            .flat_map(|(_, span)| identifiers(span))
            .collect();
        Self {
            spans,
            all,
            sections,
        }
    }

    /// Whether the description names `item`: an item of its own by its name, a member as
    /// `Owner::name` or by its name in a section that names its owner, a variant's field between
    /// the braces after its variant's name in such a section. A name that another type's path
    /// leads to counts for neither.
    fn names(&self, item: &Item) -> bool {
        let Some(owner) = &item.owner else {
            return self.all.contains(&item.name);
        };
        if let Some(variant) = &item.variant {
            return self.spans.iter().any(|(section, span)| {
                self.sections[*section].contains(owner)
                    && fields_shown(span, owner, variant).any(|field| field == item.name)
            });
        }
        let path = format!("{owner}::{}", item.name);
        self.spans.iter().any(|(section, span)| {
            let as_path = span.match_indices(&path).any(|(at, _)| {
                !span[..at].ends_with(in_name) && !span[at + path.len()..].starts_with(in_name)
            });
            let beside_owner = || {
                span.match_indices(&item.name).any(|(at, _)| {
                    may_be_of(owner, &span[..at])
                        && !span[at + item.name.len()..].starts_with(in_name)
                })
            };
            as_path || (self.sections[*section].contains(owner) && beside_owner())
        })
    }
}

/// Whether a name that comes after `before` in a span may be one of `owner`'s: it is no part of a
/// longer name, and no other type's path leads to it, also with spaces around its `::`, as Rust
/// takes them.
fn may_be_of(owner: &str, before: &str) -> bool {
    match before.trim_end().strip_suffix("::") {
        Some(path) => path.trim_end().rsplit(|c| !in_name(c)).next() == Some(owner),
        None => !before.ends_with(in_name),
    }
}

/// The fields named between the braces that follow `variant` in `span`, as `Early { at, why }`
/// names two of `Early`; none where a longer name ends with it, or its path makes it another
/// enum's.
fn fields_shown(span: &str, owner: &str, variant: &str) -> impl Iterator<Item = String> {
    let opening = format!("{variant} {{");
    let shown = span
        .match_indices(&opening)
        .filter(|(at, _)| may_be_of(owner, &span[..*at]));
    let fields = shown.flat_map(|(at, _)| labels(&span[at + opening.len()..]));
    fields.collect::<Vec<_>>().into_iter()
}

/// The fields that `inside` names, the text after an opening brace: of each part between commas up
/// to the brace that closes it, the word before a colon, or the last one where there is none. What
/// lies in brackets of its own, a type's or another pattern's, is passed over.
fn labels(inside: &str) -> Vec<String> {
    let mut parts = vec![String::new()];
    let mut depth = 0_usize;
    for c in inside.chars() {
        match c {
            '}' if depth == 0 => break,
            '{' | '(' | '[' | '<' => depth += 1,
            '}' | ')' | ']' | '>' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => parts.push(String::new()),
            _ if depth == 0 => parts.last_mut().unwrap().push(c),
            _ => {}
        }
    }
    let label = |part: String| {
        let label = part.split(':').next()?.split_whitespace().next_back()?;
        label.chars().all(in_name).then(|| label.to_owned())
    };
    parts.into_iter().filter_map(label).collect()
}

/// Whether an identifier may hold `c`.
fn in_name(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn identifiers(span: &str) -> impl Iterator<Item = String> + '_ {
    span.split(|c: char| !in_name(c))
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
}

#[test]
fn a_member_path_needs_both_identifier_boundaries() {
    let member = item(Some("Secret"), "locked", "fn", "src/protect.rs");
    assert!(Description::of("`crate::Secret::locked`").names(&member));
    for longer in [
        "`ClosedSecret::locked`",
        "`_Secret::locked`",
        "`Secret::locked_more`",
    ] {
        assert!(!Description::of(longer).names(&member));
    }
}
