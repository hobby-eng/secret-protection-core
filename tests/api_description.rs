//! docs/API.md names every public item of the crate: each type, function, method, constant,
//! module, field and variant that a program can reach. The crate denies `unreachable_pub`, so
//! every item declared `pub` in `src/` is reachable from its root; this check reads them from the
//! source, each member with the type that owns it, and looks each up in the inline code of the
//! description: an item of its own by its name, a member as `Owner::name`, or by its name in a
//! section whose inline code names its owner too, and a variant's field in one span with its
//! variant, as `Variant { field }`, in such a section, as variants share the names of fields. It
//! reads the checkout, which a phone or an emulator the tests run in has not.
//!
//! The source and the code in the guide are read by the grammar of Rust itself (`syn`), and the
//! guide by a parser of Markdown (`pulldown-cmark`): a reading of its own takes the one form it was
//! not made for in a wrong way. What the check makes of what they read knows some forms only, and
//! any other ends it.
#![cfg(not(any(target_os = "android", target_os = "ios")))]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[path = "api_description/guide.rs"]
mod guide;
#[path = "api_description/source.rs"]
mod source;

use guide::{Description, listed_before, table_links};
use source::{Item, growing_types, item, public_items};

/// The source file of the module that only fuzz builds have. The guide lists its items under
/// "Fuzz builds only", as members of `fuzzing`.
const FUZZ_ONLY: &str = "fuzzing.rs";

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
    let listed: BTreeSet<String> =
        listed_before(&text_of(&root.join("docs/API.md")), "#[non_exhaustive]")
            .into_iter()
            .collect();
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let marked: BTreeSet<String> = (files.iter())
        .flat_map(|file| growing_types(&text_of(file), &file.display().to_string()))
        .collect();
    assert!(marked.contains("SecretError"), "{marked:?}");
    assert_eq!(listed, marked);
}

/// The module table of docs/TECHNICAL.md links every source file, but the crate's root and the
/// helpers of the tests.
#[test]
fn the_module_table_links_every_source_file() {
    const LEFT_OUT: [&str; 2] = ["src/lib.rs", "src/os/unix/test_support.rs"];
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let table = table_links(&text_of(&root.join("docs/TECHNICAL.md")), SOURCE_MODULES);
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
        .filter(|path| !table.contains(&format!("../{path}")))
        .collect();
    assert!(missing.is_empty(), "the table links none of {missing:?}");
}

/// The section of docs/TECHNICAL.md that holds the module table.
const SOURCE_MODULES: &str = "Source modules";

/// Only a link in a row of that section counts: not one after it or beside the table, nor an
/// example of one, an image, one that a comment hides or one in a fenced block.
#[test]
fn only_a_link_of_the_module_table_counts() {
    let link = "[compare](../src/compare.rs)";
    let guide = |row: &str, beside: &str, after: &str| {
        let text = format!(
            "# Guide\n\n## Source modules\n\n| Area | Files |\n| --- | --- |\n\
             | Comparing | {row} |\n\n{beside}\n\n\
             ## What is planned\n\n| Area | Files |\n| --- | --- |\n| Later | {after} |\n"
        );
        table_links(&text, SOURCE_MODULES)
    };
    for row in [
        link.to_owned(),
        format!("`a \\| b` and {link}"),
        format!("<!-- hidden --> {link}"),
        "[`compare` it](../src/compare.rs)".to_owned(),
        format!("[a](b) {link}"),
        format!("**{link}**"),
    ] {
        let found = guide(&row, "", "");
        assert!(found.contains(&"../src/compare.rs".to_owned()), "{row}");
    }
    for (row, beside, after) in [
        ("", "", link),
        ("", link, ""),
        (&*format!("`{link}`"), "", ""),
        (&format!("``a ` {link}``"), "", ""),
        (&format!("!{link}"), "", ""),
        (&format!("<!-- {link} -->"), "", ""),
        // A cell more than the table has columns is not shown.
        (&format!("a | {link}"), "", ""),
        // Rows without a head are none.
        ("", &format!("| Example | {link} |"), ""),
        ("\\[compare](../src/compare.rs)", "", ""),
        ("[compare]\\(../src/compare.rs)", "", ""),
        ("", &format!("```\n| Example | {link} |\n```"), ""),
        ("", &format!("~~~text\n```\n| Example | {link} |\n~~~"), ""),
        ("", &format!("<!-- hidden\n| Example | {link} |\n-->"), ""),
    ] {
        assert_eq!(
            guide(row, beside, after),
            Vec::<String>::new(),
            "{row}{beside}"
        );
    }
    let within = format!("## Source modules\n\n### Of one system\n\n| {link} |\n| --- |\n");
    assert_eq!(table_links(&within, SOURCE_MODULES), ["../src/compare.rs"]);
}

/// A type is one that may grow by an attribute of its own, not by the text of a comment; one in a
/// place that the reading does not look at ends it.
#[test]
fn an_attribute_in_a_comment_marks_no_type() {
    let marked = |before: &str| growing_types(&format!("{before}\npub enum Kind {{ A }}"), "x.rs");
    for before in [
        "#[non_exhaustive]",
        "#[derive(Debug)] #[ non_exhaustive ]",
        "#[cfg_attr(unix, non_exhaustive)]",
    ] {
        assert_eq!(marked(before), ["Kind"], "{before}");
    }
    for before in [
        "",
        "// #[non_exhaustive]",
        "/* #[non_exhaustive] */",
        "/// #[non_exhaustive]",
        "#[doc = \"#[non_exhaustive]\"]",
        "#[non_exhaustive]\nenum Inner { B }",
    ] {
        assert_eq!(marked(before), Vec::<String>::new(), "{before}");
    }
    for elsewhere in [
        "mod a { #[non_exhaustive] pub enum Kind { A } }",
        "macro_rules! m { ($n:ident) => { #[non_exhaustive] pub struct $n; }; }",
        "fn a() { #[non_exhaustive] struct Inner; }",
    ] {
        let read = std::panic::catch_unwind(|| growing_types(elsewhere, "x.rs"));
        assert!(read.is_err(), "{elsewhere}");
    }
    let guide = "Text `Other`. `One` and `Two` are `#[non_exhaustive]`: `Three`.";
    assert_eq!(listed_before(guide, "#[non_exhaustive]"), ["One", "Two"]);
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
    pub fn told(&self) -> bool {
        if self.folder() == r"\Device\" {
            let _ = ['\'','}'];
        }
        say("one text over two lines, with a } in \
             the first and another } in the second") || {
            true // and a comment with a }
        }
    }
    pub fn after_the_texts(&self) {}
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
        "fn Shown::told (x.rs)",
        "fn Shown::after_the_texts (x.rs)",
        "use Reexported (x.rs)",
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

/// What builds for tests alone hides itself and nothing after it, wherever it stands; a field's
/// type names no field; and a form that the reading does not know ends it.
#[test]
fn each_form_of_an_item_is_read_by_the_grammar() {
    let read = |source: &str| -> Vec<String> {
        let items = public_items(source, "x.rs");
        items.iter().map(|item| format!("{item:?}")).collect()
    };
    let hidden = "#[cfg(test)]\n pub fn probe() {}\n";
    for (source, expected) in [
        (format!("pub struct S;\nimpl S {{\n{hidden}}}\npub fn live() {{}}"), &["struct S", "fn live"][..]),
        (format!("impl S {{\n{hidden} pub fn own() {{}}\n}}\n{hidden}pub fn live() {{}}"), &["fn S::own", "fn live"]),
        ("#[cfg(all(test, unix))] pub fn a() {}\n#[cfg(any(test, unix))] pub fn b() {}".to_owned(), &["fn b"]),
        ("#[cfg(any(test, all(unix, test)))] pub fn a() {}\n#[cfg(not(test))] pub fn b() {}".to_owned(), &["fn b"]),
        ("#[cfg(test)]\nimpl S { pub fn a() {} }\npub enum E { #[cfg(test)] A, B { #[cfg(test)] c: u8 } }".to_owned(), &["enum E", "variant E::B"]),
        ("pub enum E {\n V { a: Result<u8, std::io::Error> },\n}".to_owned(), &["enum E", "variant E::V", "field E::V::a"]),
        ("pub enum E { V { a: Pair<u8, fn(b: u8) -> u8>, c: [u8; 2] } W }".replace(" W", ", W"), &["enum E", "variant E::V", "field E::V::a", "field E::V::c", "variant E::W"]),
        ("pub struct S { pub a: Pair<u8, S>, b: u8, pub(crate) c: u8 }\npub struct T(pub u8);".to_owned(), &["struct S", "field S::a", "struct T"]),
        ("pub fn a() { struct Within; }\npub(crate) fn b() {}\npub mod m { pub fn c() {} }\nmod n { pub fn d() {} }".to_owned(), &["fn a", "mod m", "fn c", "fn d"]),
        ("pub use a::{b, c::D as E, f::{G}};\nuse a::h;\npub(crate) use a::i;".to_owned(), &["use b", "use E", "use G"]),
        ("#[macro_export]\nmacro_rules! m { () => {}; }\nmacro_rules! n { () => {}; }".to_owned(), &["macro m"]),
        ("mod m { impl crate::S { pub fn a() {} } mod n { impl S { pub fn b() {} } pub trait T { fn c(); } } }".to_owned(), &["fn S::a", "fn S::b"]),
        ("m! { A; }\nmacro_rules! m { ($($n:ident;)*) => { $(pub struct $n;)* }; }\nmod a { crate::m! { B; } }".to_owned(), &["struct A", "struct B"]),
        ("thread_local! { static A: u8 = 0; }\ncrate::os::thread_word! { static B; }".to_owned(), &[]),
        ("pub struct T(pub (u8, u8), pub(crate) u8, #[cfg(test)] pub u8);".to_owned(), &["struct T"]),
        ("impl<T: Pair<u8, u8>> a::S<T> where T: Copy { pub const A: u8 = 1; }\nimpl From<u8> for S { fn from(_: u8) -> S { S } }".to_owned(), &["const S::A"]),
    ] {
        let expected: Vec<String> = expected.iter().map(|item| format!("{item} (x.rs)")).collect();
        assert_eq!(read(&source), expected, "{source}");
    }
    for unknown in [
        "pub use a::*;",
        "pub union U { a: u8 }",
        "macro_rules! m { ($n:ident) => { pub fn $n() {} }; }",
        "macro_rules! m { ($n:ident) => { mod a { pub enum $n {} } }; }",
        "extern \"C\" { pub fn a(); }",
        // What a macro makes of its call, wherever that is defined.
        "macro_rules! m { ($($t:tt)*) => { $($t)* }; }\nm! { pub fn a() {} }",
        "macro_rules! m { ($i:item) => { $i }; }\nm! { pub fn a() {} }",
        "macro_rules! m { ($v:vis $n:ident) => { $v struct $n; }; }\nm! { pub S }",
        "std::thread_local! { pub static A: u8 = 0; }",
        "m! { A: 1; }",
        // A macro whose call would make a type that no line of it names first, or more than one.
        "macro_rules! m { ($($n:ident;)*) => { $(pub struct $n;)* }; }\n\
         macro_rules! outer { ($n:ident) => { m! { $n; } }; }\nouter! { A }",
        "macro_rules! outer { ($n:ident) => { crate::m! { $n; } }; }\nouter! { A }",
        "macro_rules! outer { ($n:ident) => { include!(\"a.rs\"); }; }\nouter! { A }",
        "macro_rules! m { ($($a:ident $b:ident;)*) => { $(pub struct $a; pub struct $b;)* }; }\n\
         m! { A B; }",
        "macro_rules! m { ($($a:ident $b:ident;)*) => { $(struct $a; pub struct $b;)* }; }\n\
         m! { A B; }",
        // The later of two macros of one name says nothing of what the earlier makes.
        "macro_rules! m { ($($n:ident;)*) => { $(pub struct $n;)* }; }\nm! { A; }\n\
         #[cfg(test)]\nmod tests { macro_rules! m { () => {}; } }",
        "crate::m! { A: 1; }",
        "include!(\"a.rs\");",
        "impl S { m! {} }",
        // An item that is public from within a body, or by an export of a hidden trait.
        "pub fn a() { pub struct Within; }",
        "fn a() { impl S { pub fn b() {} } }",
        "impl Tell for S { fn a() { impl S { pub fn b() {} } } }",
        "const A: u8 = { impl S { pub fn b() {} } 0 };",
        "mod m { pub trait T { fn a(); } }\npub use m::T;",
        "impl dyn Tell { pub fn a(&self) {} }",
        "pub fn a( {}",
    ] {
        assert!(
            std::panic::catch_unwind(|| read(unknown)).is_err(),
            "{unknown}"
        );
    }
}

/// Only code that a reader of the guide sees as code names an item, and only an item that no
/// other type's path leads to.
#[test]
fn only_code_the_reader_sees_names_an_item() {
    let equal = item(None, "equal_bytes", "fn", "x.rs");
    for shown in [
        "See `equal_bytes`.",
        "See `` equal_bytes ``",
        "- a\n  - `equal_bytes`\n",
        "1. a\n\n   `equal_bytes`\n",
        "See `compare::equal_bytes(a, b)`",
        "Not \\`this, `equal_bytes`",
        "`\u{2192}` leads to `equal_bytes`",
        "`'\u{2192}'.\"\u{e9}\u{1f511}\", equal_bytes`",
        "| a |\n| - |\n| `a \\| equal_bytes` |",
        "<https://example.org/a> `equal_bytes`",
        "```text\nhidden\n```\n`equal_bytes`",
        "~~~\n```\n~~~\n`equal_bytes`",
        "``` one line ``` and `equal_bytes`",
        "<!-- a\nb -->\n`equal_bytes`",
        "a <!-- b --> `equal_bytes`",
        // A quote, code over two lines, and each form of a heading and a table.
        "- > `equal_bytes`",
        "`a\nequal_bytes`",
        "`equal_bytes`\n===",
        "a | b\n--|--\n`a` | `equal_bytes`",
        "| a | b |\n| - | - |\n`equal_bytes`",
        "[`equal_bytes`](https://example.org/a)",
        "*`equal_bytes`* and ~~a~~",
        "- [ ] `equal_bytes`",
    ] {
        assert!(Description::of(shown).names(&equal), "{shown}");
    }
    for hidden in [
        // A backtick is no character of Rust's.
        "See ``a ` equal_bytes``",
        "See equal_bytes, `a` and `b`",
        "`\"equal_bytes\"` and `'e'`",
        "`\u{2192}\"equal_bytes\"`",
        "`r#\"\u{e9}\" equal_bytes\"#`",
        "`equal_bytes_more` or `not_equal_bytes`",
        "`Secret::equal_bytes`",
        "`Secret::<4>::equal_bytes`",
        "```\n    ```\n`equal_bytes`\n```",
        "```\n`equal_bytes`\n```",
        "~~~\n```\n`equal_bytes`\n~~~",
        "<!-- `equal_bytes` -->",
        "<!-- a\n`equal_bytes`\n-->",
        // A comment that begins a block hides the rest of the line it ends on.
        "<!-- a --> `equal_bytes`",
        "<!-- a\nb --> `equal_bytes`",
        "<!-- a --><b>`equal_bytes`</b>",
        "- <!-- a --> `equal_bytes`",
        "1. <!-- a --> `equal_bytes`",
        // Marks of both kinds end no block of code, nor does its end lie past the guide's.
        "```\n```~\n`equal_bytes`\n```",
        "```\n`equal_bytes`",
        "`a\n`equal_bytes`\nb`",
        // A cell more than the table has columns is not shown, and an image shows no code.
        "| a |\n| --- |\n| b | `equal_bytes` |",
        "![`equal_bytes`](a.png)",
        // A backtick without its other one.
        "See `equal_bytes",
        "See equal_bytes`",
        "See ``equal_bytes`",
        "See `equal_bytes``",
        "See \\`equal_bytes`",
        "| a | b |\n| - | - |\n| `a | equal_bytes` |",
        // Code by its indentation, also in a list, and what a quote holds.
        "    `equal_bytes`",
        "\t`equal_bytes`",
        "- a\n\n      `equal_bytes`",
        "-      `equal_bytes`",
        "1.      `equal_bytes`",
        "- -      `equal_bytes`",
        "> ```\n> `equal_bytes`\n> ```",
        "- ```\n  `equal_bytes`\n  ```",
        "[`equal_bytes`]: https://example.org/a",
    ] {
        assert!(!Description::of(hidden).names(&equal), "{hidden}");
    }
    // What HTML shows is not read.
    for unknown in [
        "<b>`equal_bytes`</b>",
        "a <!-- b --> <kbd>`equal_bytes`</kbd>",
        "<details>\n\n`equal_bytes`\n\n</details>",
    ] {
        let read = std::panic::catch_unwind(|| Description::of(unknown).names(&equal));
        assert!(read.is_err(), "{unknown}");
    }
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
        // Nor is the text of a literal, whose brace or quote ends nothing.
        ("Late { why: b'}' }", "Late::at"),
        ("Late { why: b'\\'', .. }", "Late::at"),
        ("Late { why: \", at, \" }", "Late::at"),
        // A variant named in a literal or a comment is no part of the code either.
        ("Late { why: 7, .. } => \"Late { at }\"", "Late::at"),
        ("Late { why: 7, .. } => \"Late { x }\"", "Late::at"),
        ("Late { why, .. } => r#\"\"Late { at }\"#", "Late::at"),
        ("Late { why, .. } // Late { at }", "Late::at"),
        ("Late { why, .. } /* Late { at } */", "Late::at"),
        ("Late { why, .. } /* /* */ Late { at } */", "Late::at"),
        ("Late { /* at, */ why }", "Late::at"),
        // An arrow in a type ends no bracket.
        ("Late { why: Pair<fn() -> u8, at> }", "Late::at"),
        ("Late { why: fn(at: u8) -> Pair<why, at> }", "Late::at"),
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
        "Late { why: b'a', at }",
        "Late { why: b'}', at }",
        "Late { why: ',' | '\\u{7d}' | '\\\\', at }",
        "Late { why: b'\\'' | b'}', at }",
        "Late { why: '\\''|'}', at }",
        "Late { why: \"}\" | \"\\\"}\", at }",
        "Late { why: r\"\\\", at }",
        "Late { why: br#\"\"}\"#, at }",
        "Late { why: &'a str, at }",
        "Late { why: Pair<'a, 'b>, at }",
        "Late { why: /* }, */ u8, at }",
        // Nor does a sign of comparison or a shift open one.
        "Late { why: 1 << 2, at }",
        "Late { why: 1 < 2, at }",
        "Late { why: Pair<fn() -> u8, u8>, at }",
        "Late { why: |x: u8| -> u8 { x }, at }",
        "Late { why, at, ..old }",
        "\"Late { why }\" => Late { why, at }",
    ] {
        let shown = whole.replace("Late { at, why }", described);
        assert_ne!(shown, whole);
        assert_eq!(missing(&shown), Vec::<String>::new(), "{described}");
    }
    // Without the brace that closes it, or with another bracket closed first, it is no pattern.
    for described in [
        "Late { at, why",
        "Late { at, why: Inner { x }",
        "Late { at, why: (u8 }",
        "Late { at, why: [u8) }",
        "Late { at, why )",
        "Late { at, why: \"}\"",
        "Late { at, why /* }",
    ] {
        let without = whole.replace("Late { at, why }", described);
        assert_ne!(without, whole);
        let all = [
            "variant Failed::Late (x.rs)",
            "field Failed::Late::at (x.rs)",
            "field Failed::Late::why (x.rs)",
        ];
        assert_eq!(missing(&without), all, "{described}");
    }
    // A section is the enum's by its heading too: by a word or by code, not by the text of a
    // literal or a comment in it.
    let elsewhere = "# Saves\n\n`Failed`: `Early { at, why }`, `Late { why }` or `Never`.\n\n";
    for (heading, owns) in [
        ("`Failed`", true),
        ("Failed", true),
        ("What `Failed` says", true),
        ("`Other`", false),
        ("`\"Failed\"`", false),
        ("`/* Failed */`", false),
        ("`x // Failed`", false),
        ("Other <!-- Failed -->", false),
        ("Other <!-- `Failed` -->", false),
        ("``Failed``", true),
        ("Other `` `Failed` ``", false),
    ] {
        let described = format!("{elsewhere}## {heading}\n\n`Late {{ at }}`\n");
        let lacks = ["field Failed::Late::at (x.rs)"];
        assert_eq!(missing(&described), lacks[usize::from(owns)..], "{heading}");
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

/// `text` with `x` in the place of every `word` that stands by itself in it.
fn without_word(text: &str, word: &str) -> String {
    let mut left = String::new();
    let mut from = 0;
    for (at, _) in text.match_indices(word) {
        let (before, after) = (&text[..at], &text[at + word.len()..]);
        if !before.ends_with(in_name) && !after.starts_with(in_name) {
            left.push_str(&text[from..at]);
            left.push('x');
            from = at + word.len();
        }
    }
    left + &text[from..]
}

/// Whether an identifier may hold `c`.
fn in_name(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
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
