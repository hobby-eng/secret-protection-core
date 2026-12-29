//! What a source file declares for the programs that use the crate, read by the grammar of Rust
//! itself (`syn`). A form that this reading does not know ends the check instead of being passed
//! over: every `pub` in the file has to belong to an item that the reading found or knows to be
//! none for a program, wherever it stands, and every macro called for its items has to be known.

use std::collections::BTreeMap;
use std::fmt;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use quote::ToTokens;
use syn::punctuated::Punctuated;
use syn::{Attribute, Fields, Ident, ImplItem, Meta, Token, TraitItem, Type, UseTree, Visibility};

/// One public item: the type, enum or trait that owns it, if any, the variant of that enum whose
/// field it is, if it is one, its name, what it is, and the file that declares it.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Item {
    pub(crate) owner: Option<String>,
    pub(crate) variant: Option<String>,
    pub(crate) name: String,
    pub(crate) kind: &'static str,
    pub(crate) file: String,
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

/// The public items that `text`, the source of `file`, declares outside its tests, each member
/// with its owner. A re-export (`pub use`) counts by the name it gives, and an invocation of a
/// macro of the file that declares types by a pattern (`pub struct $name`), as `steps!` does, by
/// the type that each of its lines names. The crate denies `unreachable_pub`, so an item of a
/// private module in the file counts too, but for a trait, which only the crate can name there.
pub(crate) fn public_items(text: &str, file: &str) -> Vec<Item> {
    let source = parsed(text, file);
    let mut reading = Reading {
        file,
        macros: BTreeMap::new(),
        sealed: Vec::new(),
        seen: 0,
        found: Vec::new(),
    };
    reading.definitions(&source.items);
    reading.items(&source.items, true);
    assert_eq!(
        reading.seen,
        count(source.to_token_stream(), &shows),
        "{file}: a public item in a form not known here"
    );
    for name in &reading.sealed {
        let shown = |item: &Item| item.kind == "use" && item.name == *name;
        assert!(
            !reading.found.iter().any(shown),
            "{file}: `pub use` of {name}"
        );
    }
    reading.found
}

/// The macros that a file may call for its items though it does not define them: none of them makes
/// a public item, `thread_word` as its own file is read.
const ELSEWHERE: [&str; 2] = ["thread_local", "thread_word"];
/// Those that a macro called for its items may call itself: no item can come from another one
/// unseen.
const WITHIN: [&str; 3] = ["concat", "stringify", "thread_local"];

/// The public types of `text` that may grow (`#[non_exhaustive]`), also those of which a variant
/// may.
pub(crate) fn growing_types(text: &str, file: &str) -> Vec<String> {
    let may_grow = |attrs: &[Attribute]| {
        (attrs.iter()).any(|attr| match &attr.meta {
            Meta::List(list) => list.path.is_ident("cfg_attr") && marks(attr) > 0,
            meta => meta.path().is_ident(GROWS),
        })
    };
    let source = parsed(text, file);
    let mut seen = 0;
    let declared = source.items.iter().filter_map(|item| {
        let (vis, name, grows) = match item {
            syn::Item::Enum(item) => {
                let of_variant = item.variants.iter().any(|v| may_grow(&v.attrs));
                (&item.vis, &item.ident, may_grow(&item.attrs) || of_variant)
            }
            syn::Item::Struct(item) => (&item.vis, &item.ident, may_grow(&item.attrs)),
            _ => return None,
        };
        seen += marks(item);
        Some((vis, name, grows))
    });
    let found = declared
        .filter(|(vis, _, grows)| *grows && public(vis))
        .map(|(_, name, _)| name.to_string())
        .collect();
    // Such as on a type that a macro makes or an inner module holds.
    assert_eq!(
        seen,
        marks(&source),
        "{file}: a type that may grow, not found"
    );
    found
}

const GROWS: &str = "non_exhaustive";

/// How often what may grow is marked in `part`.
fn marks(part: &impl ToTokens) -> usize {
    count(part.to_token_stream(), &|word, _| word == GROWS)
}

fn parsed(text: &str, file: &str) -> syn::File {
    syn::parse_file(text).unwrap_or_else(|error| panic!("{file} is no source: {error}"))
}

fn public(vis: &Visibility) -> bool {
    matches!(vis, Visibility::Public(_))
}

/// Whether what `attrs` stand before is built for tests alone: `#[cfg(test)]`, or a condition that
/// holds nowhere else, as `all(test, unix)` and unlike `any(test, unix)`.
fn for_tests(attrs: &[Attribute]) -> bool {
    fn only_in_tests(meta: &Meta) -> bool {
        let of_list = |every: bool| {
            let Meta::List(list) = meta else { return false };
            let parts = list
                .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                .unwrap();
            if every {
                !parts.is_empty() && parts.iter().all(only_in_tests)
            } else {
                parts.iter().any(only_in_tests)
            }
        };
        let path = meta.path();
        path.is_ident("test")
            || path.is_ident("all") && of_list(false)
            || path.is_ident("any") && of_list(true)
    }
    attrs
        .iter()
        .filter(|attr| attr.path().is_ident("cfg"))
        .any(|attr| only_in_tests(&attr.parse_args().unwrap()))
}

/// How many words of `tokens`, each with what follows it, `is` holds of, outside the literals and
/// comments.
fn count(tokens: TokenStream, is: &dyn Fn(&Ident, Option<&TokenTree>) -> bool) -> usize {
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    let of = |(at, token): (usize, &TokenTree)| match token {
        TokenTree::Ident(word) => usize::from(is(word, tokens.get(at + 1))),
        TokenTree::Group(group) => count(group.stream(), is),
        _ => 0,
    };
    tokens.iter().enumerate().map(of).sum()
}

/// Whether `word` before `next` makes something public: `pub`, unlike `pub(crate)` and its like.
fn shows(word: &Ident, next: Option<&TokenTree>) -> bool {
    let limited = |group: &proc_macro2::Group| {
        let first = group.stream().into_iter().next();
        group.delimiter() == Delimiter::Parenthesis
            && matches!(first, Some(TokenTree::Ident(to)) if ["crate", "self", "super", "in"].iter().any(|word| to == word))
    };
    word == "pub" && !matches!(next, Some(TokenTree::Group(group)) if limited(group))
}

/// What the definition of a macro says.
#[derive(Default)]
struct Macro {
    /// The first name that a call of it binds.
    first: Option<String>,
    /// The names after each `pub struct $` in it.
    types: Vec<String>,
    /// The macros it calls.
    calls: Vec<String>,
}

struct Reading<'a> {
    file: &'a str,
    /// The macros that the file defines, by their names.
    macros: BTreeMap<String, Macro>,
    /// The traits that a private module of the file hides.
    sealed: Vec<String>,
    /// How many `pub` belong to what was read: an item found, or one known to be none.
    seen: usize,
    found: Vec<Item>,
}

impl Reading<'_> {
    /// Goes past `part`, which is built for tests alone or holds nothing of its own to find.
    fn pass(&mut self, part: &impl ToTokens) {
        self.seen += count(part.to_token_stream(), &shows);
    }

    /// Whether `vis` is public, as something then counted as read.
    fn shown(&mut self, vis: &Visibility) -> bool {
        self.seen += usize::from(public(vis));
        public(vis)
    }

    /// Learns the macros that `items` define, also those that stand after a call.
    fn definitions(&mut self, items: &[syn::Item]) {
        for item in items {
            match item {
                syn::Item::Macro(item) => {
                    if let Some(name) = &item.ident {
                        let mut read = Macro::default();
                        self.definition(item.mac.tokens.clone(), &mut read);
                        if ELSEWHERE.iter().any(|known| name == known) {
                            assert!(!self.makes_types(&read), "{}: {name}", self.file);
                        }
                        let another = self.macros.insert(name.to_string(), read);
                        assert!(another.is_none(), "{}: two macros {name}", self.file);
                    }
                }
                syn::Item::Mod(item) => self.definitions(held_by(item)),
                _ => {}
            }
        }
    }

    /// Reads `items`, of the file itself or a public module in it where `outer`.
    fn items(&mut self, items: &[syn::Item], outer: bool) {
        for item in items {
            self.item(item, outer);
        }
    }

    fn item(&mut self, item: &syn::Item, outer: bool) {
        use syn::Item as Is;
        let (attrs, vis, kind, name) = match item {
            Is::Const(item) => (&item.attrs, &item.vis, "const", &item.ident),
            Is::Enum(item) => (&item.attrs, &item.vis, "enum", &item.ident),
            Is::Fn(item) => (&item.attrs, &item.vis, "fn", &item.sig.ident),
            Is::Mod(item) => (&item.attrs, &item.vis, "mod", &item.ident),
            Is::Static(item) => (&item.attrs, &item.vis, "static", &item.ident),
            Is::Struct(item) => (&item.attrs, &item.vis, "struct", &item.ident),
            Is::Trait(item) => (&item.attrs, &item.vis, "trait", &item.ident),
            Is::Type(item) => (&item.attrs, &item.vis, "type", &item.ident),
            Is::Impl(item) => return self.implementation(item),
            Is::Macro(item) => return self.invocation(item),
            Is::Use(item) => {
                if for_tests(&item.attrs) {
                    self.pass(item);
                } else if self.shown(&item.vis) {
                    self.exported(&item.tree);
                }
                return;
            }
            // Functions of other languages, which the crate declares for itself.
            Is::ForeignMod(item) => {
                let known = |item: &syn::ForeignItem| {
                    matches!(item, syn::ForeignItem::Fn(_) | syn::ForeignItem::Static(_))
                };
                assert!(item.items.iter().all(known), "{}: extern", self.file);
                return;
            }
            _ => panic!("{}: an item of a kind not known here", self.file),
        };
        if for_tests(attrs) {
            return self.pass(item);
        }
        let owner = name.to_string();
        if !self.shown(vis) {
            if let Is::Mod(item) = item {
                self.items(held_by(item), false);
            }
            return;
        }
        if !outer && kind == "trait" {
            return self.sealed.push(owner);
        }
        self.add(None, kind, &owner);
        match item {
            Is::Enum(item) => {
                for variant in &item.variants {
                    if for_tests(&variant.attrs) {
                        self.pass(variant);
                        continue;
                    }
                    let name = variant.ident.to_string();
                    self.add(Some(&owner), "variant", &name);
                    // A variant's fields take no `pub` of their own.
                    self.fields(&owner, Some(&name), &variant.fields);
                }
            }
            Is::Struct(item) => self.fields(&owner, None, &item.fields),
            Is::Trait(item) => self.members(&owner, &item.items),
            Is::Mod(item) => self.items(held_by(item), outer),
            _ => {}
        }
    }

    /// The named fields that a program can reach: all of a variant, the public ones of a struct.
    fn fields(&mut self, owner: &str, variant: Option<&str>, fields: &Fields) {
        for field in fields {
            if for_tests(&field.attrs) {
                self.pass(field);
            } else if (self.shown(&field.vis) || variant.is_some())
                && let Some(name) = &field.ident
            {
                self.add(Some(owner), "field", &name.to_string());
                self.found.last_mut().unwrap().variant = variant.map(str::to_owned);
            }
        }
    }

    /// The items of a public trait, which take no `pub`.
    fn members(&mut self, owner: &str, items: &[TraitItem]) {
        for item in items {
            let (attrs, kind, name) = match item {
                TraitItem::Const(item) => (&item.attrs, "const", &item.ident),
                TraitItem::Fn(item) => (&item.attrs, "fn", &item.sig.ident),
                TraitItem::Type(item) => (&item.attrs, "type", &item.ident),
                _ => panic!("{}: a part of {owner} not known here", self.file),
            };
            if for_tests(attrs) {
                self.pass(item);
            } else {
                self.add(Some(owner), kind, &name.to_string());
            }
        }
    }

    /// The public items of a type's own `impl`; those of a trait's are the trait's.
    fn implementation(&mut self, of: &syn::ItemImpl) {
        if for_tests(&of.attrs) {
            return self.pass(of);
        }
        if of.trait_.is_some() {
            return;
        }
        for item in &of.items {
            let (attrs, vis, kind, name) = match item {
                ImplItem::Const(item) => (&item.attrs, &item.vis, "const", &item.ident),
                ImplItem::Fn(item) => (&item.attrs, &item.vis, "fn", &item.sig.ident),
                ImplItem::Type(item) => (&item.attrs, &item.vis, "type", &item.ident),
                _ => panic!("{}: a part of an impl not known here", self.file),
            };
            if for_tests(attrs) {
                self.pass(item);
                continue;
            }
            if !self.shown(vis) {
                continue;
            }
            let Type::Path(owner) = &*of.self_ty else {
                panic!("{}: an impl of no named type has {name}", self.file);
            };
            let owner = owner.path.segments.last().unwrap().ident.to_string();
            self.add(Some(&owner), kind, &name.to_string());
        }
    }

    /// The names that a `pub use` gives: the last of each path, or the one after `as`.
    fn exported(&mut self, tree: &UseTree) {
        match tree {
            UseTree::Path(path) => self.exported(&path.tree),
            UseTree::Group(group) => group.items.iter().for_each(|tree| self.exported(tree)),
            UseTree::Name(name) => self.add(None, "use", &name.ident.to_string()),
            UseTree::Rename(renamed) => self.add(None, "use", &renamed.rename.to_string()),
            _ => panic!("{}: `pub use` of every name in a module", self.file),
        }
    }

    /// A macro's definition, which is a public item itself where it is exported, or an invocation.
    fn invocation(&mut self, item: &syn::ItemMacro) {
        if for_tests(&item.attrs) {
            return self.pass(item);
        }
        if let Some(name) = &item.ident {
            if item.attrs.iter().any(|a| a.path().is_ident("macro_export")) {
                self.add(None, "macro", &name.to_string());
            }
            // Each `pub` in it was looked at with the definition.
            return self.pass(item);
        }
        let name = item.mac.path.segments.last().unwrap().ident.to_string();
        let makes = self.macros.get(&name).map(|made| self.makes_types(made));
        let known = makes.or_else(|| ELSEWHERE.contains(&&*name).then_some(false));
        let Some(makes) = known else {
            panic!("{}: a call of {name}!, not known here", self.file);
        };
        if !makes {
            return;
        }
        let tokens: Vec<TokenTree> = item.mac.tokens.clone().into_iter().collect();
        let lines =
            tokens.split(|token| matches!(token, TokenTree::Punct(p) if p.as_char() == ';'));
        for line in lines.filter(|line| !line.is_empty()) {
            let Some(TokenTree::Ident(name)) = line.first() else {
                panic!("{}: a line of a macro names no type first", self.file);
            };
            self.add(None, "struct", &name.to_string());
        }
    }

    /// Whether each line of a call of the macro declares a public type, by the name it begins with;
    /// else the call declares nothing public. A macro that may do anything else ends the check.
    fn makes_types(&self, made: &Macro) -> bool {
        let known = |name: &String| WITHIN.contains(&name.as_str());
        assert!(
            made.calls.iter().all(known),
            "{}: a macro's calls {:?}",
            self.file,
            made.calls
        );
        match &*made.types {
            [] => false,
            [name] if made.first.as_ref() == Some(name) => true,
            names => panic!("{}: a macro's types {names:?}", self.file),
        }
    }

    /// Reads a macro's definition, whose public types are to come by a pattern, `pub struct $name`:
    /// any other public item it declared would be known by no name here, nor would one that it
    /// makes public where its call says so (`$vis`).
    fn definition(&self, tokens: TokenStream, read: &mut Macro) {
        let tokens: Vec<TokenTree> = tokens.into_iter().collect();
        let sign = |at: usize, is: char| matches!(tokens.get(at), Some(TokenTree::Punct(p)) if p.as_char() == is);
        let word = |at: usize| match tokens.get(at) {
            Some(TokenTree::Ident(word)) => Some(word.to_string()),
            _ => None,
        };
        for (at, token) in tokens.iter().enumerate() {
            match token {
                TokenTree::Group(group) => self.definition(group.stream(), read),
                TokenTree::Punct(p) if p.as_char() == ':' => {
                    let visible = word(at + 1).is_some_and(|kind| kind == "vis");
                    assert!(
                        !visible,
                        "{}: a macro's call says what is public",
                        self.file
                    );
                }
                TokenTree::Punct(p) if p.as_char() == '$' && sign(at + 2, ':') => {
                    read.first = read.first.take().or(word(at + 1));
                }
                TokenTree::Ident(shown) if shows(shown, tokens.get(at + 1)) => {
                    let by_pattern =
                        word(at + 1).is_some_and(|kind| kind == "struct") && sign(at + 2, '$');
                    let name = word(at + 3).filter(|_| by_pattern);
                    read.types
                        .extend(name.or_else(|| panic!("{}: a macro's public item", self.file)));
                }
                TokenTree::Ident(called)
                    if sign(at + 1, '!')
                        && matches!(tokens.get(at + 2), Some(TokenTree::Group(_))) =>
                {
                    read.calls.push(called.to_string());
                }
                _ => {}
            }
        }
    }

    fn add(&mut self, owner: Option<&str>, kind: &'static str, name: &str) {
        self.found.push(item(owner, name, kind, self.file));
    }
}

/// What a module holds in the file itself.
fn held_by(module: &syn::ItemMod) -> &[syn::Item] {
    (module.content.as_ref()).map_or(&[], |(_, held)| held.as_slice())
}

pub(crate) fn item(owner: Option<&str>, name: &str, kind: &'static str, file: &str) -> Item {
    Item {
        owner: owner.map(str::to_owned),
        variant: None,
        name: name.to_owned(),
        kind,
        file: file.to_owned(),
    }
}
