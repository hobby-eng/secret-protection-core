//! What a Markdown guide says as its reader on GitHub sees it: the inline code, links and headings,
//! read by a parser of Markdown (`pulldown-cmark`, which rustdoc uses too). What a reader sees as
//! something else, as the text of a fenced block or a comment, names nothing. The code is read by
//! the grammar of Rust (`syn`), so that a literal, a comment or half a bracket names nothing
//! either. HTML but for a comment ends the check, as this reading does not know what it shows.

use std::collections::BTreeSet;

use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};
use syn::parse::discouraged::Speculative;
use syn::parse::{Parse, ParseStream};
use syn::{Attribute, Expr, Ident, Pat, Token, Type};

use crate::source::Item;

/// A part of a block: its plain text, or the text of its inline code.
enum Piece {
    Text(String),
    Code(String),
}

/// A block of text, such as a paragraph, an item of a list or a table's cell: the level of a
/// heading, 0 for any other block, whether it is a cell, its parts, and where its links lead.
#[derive(Default)]
struct Block {
    heading: usize,
    cell: bool,
    pieces: Vec<Piece>,
    links: Vec<String>,
}

impl Block {
    fn text(&mut self, more: &str) {
        match self.pieces.last_mut() {
            Some(Piece::Text(text)) => text.push_str(more),
            _ => self.pieces.push(Piece::Text(more.to_owned())),
        }
    }
}

/// The blocks of `markdown` that its reader sees as text.
fn blocks(markdown: &str) -> Vec<Block> {
    // What GitHub adds to CommonMark.
    let github = Options::ENABLE_TABLES
        | Options::ENABLE_FOOTNOTES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_GFM;
    let comment = |html: &str| assert!(html.starts_with("<!--"), "HTML in the guide: {html}");
    let mut blocks = vec![Block::default()];
    // The text of an image stands in its place only where it is not shown, and a block of code is
    // no inline code.
    let (mut images, mut fenced) = (0, false);
    let mut html = None;
    for event in Parser::new_ext(markdown, github) {
        let block = blocks.last_mut().unwrap();
        match event {
            Event::Start(Tag::HtmlBlock) => html = Some(String::new()),
            Event::End(TagEnd::HtmlBlock) => comment(&html.take().unwrap()),
            Event::Html(line) => html.as_mut().unwrap().push_str(&line),
            Event::InlineHtml(tag) => comment(&tag),
            Event::Start(Tag::Image { .. }) => images += 1,
            Event::End(TagEnd::Image) => images -= 1,
            Event::Start(Tag::CodeBlock(_)) => fenced = true,
            Event::End(TagEnd::CodeBlock) => fenced = false,
            _ if images > 0 || fenced => {}
            Event::Start(Tag::Link { dest_url, .. }) => block.links.push(dest_url.into_string()),
            Event::Code(code) => block.pieces.push(Piece::Code(code.into_string())),
            Event::Text(text) => block.text(&text),
            Event::SoftBreak | Event::HardBreak => block.text(" "),
            // Marks within a text, which end no word of it.
            Event::Start(Tag::Emphasis | Tag::Strong | Tag::Strikethrough)
            | Event::End(
                TagEnd::Emphasis | TagEnd::Strong | TagEnd::Strikethrough | TagEnd::Link,
            ) => {}
            Event::Start(tag) => blocks.push(Block {
                heading: match tag {
                    Tag::Heading { level, .. } => level as usize,
                    _ => 0,
                },
                cell: matches!(tag, Tag::TableCell),
                ..Block::default()
            }),
            // What follows it, as the rest of an item after a paragraph in it, is no part of it.
            Event::End(_) => blocks.push(Block::default()),
            Event::Rule | Event::FootnoteReference(_) | Event::TaskListMarker(_) => {}
            Event::InlineMath(_) | Event::DisplayMath(_) => panic!("a formula in the guide"),
        }
    }
    blocks
}

/// Where the links in the tables of one section lead, up to the next heading of its level or a
/// higher one.
pub(crate) fn table_links(markdown: &str, section: &str) -> Vec<String> {
    let mut level = 0;
    let mut found = Vec::new();
    for block in blocks(markdown) {
        if block.heading > 0 && (level == 0 || block.heading <= level) {
            let heading: String = (block.pieces.iter())
                .map(|piece| match piece {
                    Piece::Text(text) | Piece::Code(text) => text.as_str(),
                })
                .collect();
            level = if heading == section { block.heading } else { 0 };
        } else if level > 0 && block.cell {
            found.extend(block.links);
        }
    }
    found
}

/// The inline code that stands before the code `mark` in the same sentence of `markdown`.
pub(crate) fn listed_before(markdown: &str, mark: &str) -> Vec<String> {
    let mut found = Vec::new();
    for block in blocks(markdown) {
        for piece in block.pieces {
            match piece {
                Piece::Code(code) if code == mark => return found,
                Piece::Code(code) => found.push(code),
                Piece::Text(text) if text.contains(". ") => found.clear(),
                Piece::Text(_) => {}
            }
        }
        found.clear();
    }
    panic!("no code {mark} in the guide")
}

/// The inline code of docs/API.md, each with the number of its section, and the names that each
/// section's heading and code hold.
pub(crate) struct Description {
    code: Vec<(usize, TokenStream)>,
    sections: Vec<BTreeSet<String>>,
}

impl Description {
    pub(crate) fn of(markdown: &str) -> Self {
        let mut code = Vec::new();
        let mut sections = vec![BTreeSet::new()];
        for block in blocks(markdown) {
            if block.heading > 0 {
                sections.push(BTreeSet::new());
            }
            for piece in block.pieces {
                let at = sections.len() - 1;
                match piece {
                    // A heading names what its section describes, such as `### ClosedSecret`, by
                    // its words too.
                    Piece::Text(text) if block.heading > 0 => {
                        let words = text.split(|c: char| !(c.is_alphanumeric() || c == '_'));
                        let words = words.filter(|word| !word.is_empty());
                        sections[at].extend(words.map(str::to_owned));
                    }
                    Piece::Text(_) => {}
                    // What is no code of Rust's, as half a bracket is none, names nothing.
                    Piece::Code(text) => {
                        if let Ok(tokens) = text.parse::<TokenStream>() {
                            any_name(&tokens, &mut |found| {
                                sections[at].insert(found.name.to_string());
                                false
                            });
                            code.push((at, tokens));
                        }
                    }
                }
            }
        }
        Self { code, sections }
    }

    /// Whether the description names `item`: an item of its own by its name, also after the path
    /// of a module, a member as `Owner::name` or by its name in a section that names its owner, a
    /// variant's field between the braces after its variant's name in such a section. A name that
    /// another type's path leads to counts for none of them.
    pub(crate) fn names(&self, item: &Item) -> bool {
        self.code.iter().any(|(section, code)| {
            let beside = |owner: &String| self.sections[*section].contains(owner);
            any_name(code, &mut |found| match (&item.owner, &item.variant) {
                (None, _) => *found.name == *item.name && found.path.may_be_module(),
                (Some(owner), None) => {
                    *found.name == *item.name && found.path.may_be_of(owner, beside(owner))
                }
                (Some(owner), Some(variant)) => {
                    *found.name == **variant
                        && beside(owner)
                        && found.path.may_be_of(owner, true)
                        && found
                            .fields
                            .is_some_and(|inside| fields(inside).contains(&item.name))
                }
            })
        })
    }
}

/// A name in code: what leads to it, and what stands between the braces right after it.
struct Name<'a> {
    name: &'a Ident,
    path: Path<'a>,
    fields: Option<&'a TokenStream>,
}

enum Path<'a> {
    None,
    /// The part before the last `::`.
    After(&'a Ident),
    /// A `::` with another thing before it, as `Secret::<4>::` and the global `::std`.
    Other,
}

impl Path<'_> {
    /// Whether a name after this path may be a member of `owner`, which `beside` says that the
    /// section names.
    fn may_be_of(&self, owner: &str, beside: bool) -> bool {
        match self {
            Path::None => beside,
            Path::After(last) => *last == owner,
            Path::Other => false,
        }
    }

    /// Whether this path may be a module's, whose names begin with a small letter.
    fn may_be_module(&self) -> bool {
        match self {
            Path::None => true,
            Path::After(last) => last.to_string().starts_with(char::is_lowercase),
            Path::Other => false,
        }
    }
}

/// Whether `is` holds of a name in `code`, also within its brackets.
fn any_name(code: &TokenStream, is: &mut dyn FnMut(&Name) -> bool) -> bool {
    let tokens: Vec<TokenTree> = code.clone().into_iter().collect();
    let colon = |at: usize, spacing: Option<Spacing>| {
        matches!(&tokens[at], TokenTree::Punct(p)
            if p.as_char() == ':' && spacing.is_none_or(|spacing| p.spacing() == spacing))
    };
    tokens.iter().enumerate().any(|(at, token)| match token {
        TokenTree::Group(group) => any_name(&group.stream(), is),
        TokenTree::Ident(name) => {
            let after_path = at >= 2 && colon(at - 1, None) && colon(at - 2, Some(Spacing::Joint));
            let path = match at.checked_sub(3).map(|before| &tokens[before]) {
                _ if !after_path => Path::None,
                Some(TokenTree::Ident(last)) => Path::After(last),
                _ => Path::Other,
            };
            let inside = match tokens.get(at + 1) {
                Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace => {
                    Some(group.stream())
                }
                _ => None,
            };
            is(&Name {
                name,
                path,
                fields: inside.as_ref(),
            })
        }
        _ => false,
    })
}

/// The fields that `inside` names, what stands between a variant's braces, as its declaration, a
/// pattern or a value writes them; none where it is none of these.
fn fields(inside: &TokenStream) -> Vec<String> {
    syn::parse2::<Named>(inside.clone()).map_or(Vec::new(), |named| named.0)
}

struct Named(Vec<String>);

impl Parse for Named {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let mut names = Vec::new();
        while !input.is_empty() {
            Attribute::parse_outer(input)?;
            // The rest of a pattern, or of a value where another follows it.
            if input.parse::<Option<Token![..]>>()?.is_some() {
                if !input.is_empty() {
                    input.parse::<Expr>()?;
                }
                break;
            }
            input.parse::<Option<Token![ref]>>()?;
            input.parse::<Option<Token![mut]>>()?;
            names.push(input.parse::<Ident>()?.to_string());
            if input.parse::<Option<Token![:]>>()?.is_some() {
                past_value(input)?;
            }
            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }
        Ok(Self(names))
    }
}

/// Goes past what a field is, up to the comma after it or the end: a type, a pattern or a value,
/// whose own commas and brackets each of these grammars knows.
fn past_value(input: ParseStream) -> syn::Result<()> {
    fn past<T>(input: ParseStream, parse: fn(ParseStream) -> syn::Result<T>) -> bool {
        let ahead = input.fork();
        let is = parse(&ahead).is_ok() && (ahead.is_empty() || ahead.peek(Token![,]));
        if is {
            input.advance_to(&ahead);
        }
        is
    }
    if past(input, Type::parse) || past(input, Pat::parse_multi) || past(input, Expr::parse) {
        Ok(())
    } else {
        Err(input.error("no type, pattern or value"))
    }
}
