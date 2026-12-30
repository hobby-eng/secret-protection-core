//! tokens OLD NEW: whether the Rust files below two folders say the same to the compiler once
//! comments are taken away. The lexer is that of `proc-macro2`, which gives a doc comment as the
//! attribute `#[doc = "..."]`: these are taken out, and counted, on both sides. Every other token
//! is compared by its kind, its text and, for punctuation, whether the next one follows at once.
//! Exit 1 where a file is missing on one side, cannot be read as tokens, or differs.
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// What `#[doc = "..."]` holds: a doc comment.
fn is_doc(group: &TokenTree) -> bool {
    let TokenTree::Group(group) = group else { return false };
    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
    group.delimiter() == Delimiter::Bracket
        && matches!(&inner[..], [TokenTree::Ident(name), TokenTree::Punct(is), TokenTree::Literal(_)]
            if name == "doc" && is.as_char() == '=')
}

fn flat(stream: TokenStream, out: &mut Vec<String>, docs: &mut Vec<String>) {
    let trees: Vec<TokenTree> = stream.into_iter().collect();
    let mut at = 0;
    while at < trees.len() {
        if matches!(&trees[at], TokenTree::Punct(hash) if hash.as_char() == '#') {
            let inner = usize::from(matches!(trees.get(at + 1), Some(TokenTree::Punct(not)) if not.as_char() == '!'));
            if let Some(group) = trees.get(at + 1 + inner).filter(|group| is_doc(group)) {
                docs.push(group.to_string());
                at += 2 + inner;
                continue;
            }
        }
        match &trees[at] {
            TokenTree::Group(group) => {
                out.push(format!("open {:?}", group.delimiter()));
                flat(group.stream(), out, docs);
                out.push(format!("close {:?}", group.delimiter()));
            }
            TokenTree::Ident(name) => out.push(format!("name {name}")),
            TokenTree::Punct(sign) => out.push(format!("sign {} {:?}", sign.as_char(), sign.spacing())),
            TokenTree::Literal(value) => out.push(format!("value {value}")),
        }
        at += 1;
    }
}

fn files(root: &Path, folder: &Path, found: &mut BTreeMap<PathBuf, String>) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(root, &path, found);
        } else if path.extension().is_some_and(|kind| kind == "rs") {
            found.insert(path.strip_prefix(root).unwrap().to_owned(), std::fs::read_to_string(&path).unwrap());
        }
    }
}

fn main() {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let [old, new] = &args[..] else { panic!("tokens OLD NEW") };
    let (mut before, mut after) = (BTreeMap::new(), BTreeMap::new());
    files(old, old, &mut before);
    files(new, new, &mut after);
    let same_names = before.keys().eq(after.keys());
    let (mut bytes_differ, mut code_differs, mut tokens) = (0, 0, 0);
    for (name, text) in &before {
        let Some(other) = after.get(name) else { continue };
        let read = |text: &str| {
            let (mut out, mut docs) = (Vec::new(), Vec::new());
            let stream: TokenStream = text.parse().unwrap_or_else(|error| panic!("{}: {error}", name.display()));
            flat(stream, &mut out, &mut docs);
            (out, docs)
        };
        let ((one, one_docs), (two, two_docs)) = (read(text), read(other));
        tokens += one.len();
        if text != other {
            bytes_differ += 1;
            println!("{}: other bytes, {} tokens and {}, {} lines of doc comments and {}", name.display(),
                one.len(), two.len(), one_docs.len(), two_docs.len());
        }
        if one != two {
            code_differs += 1;
            let at = one.iter().zip(&two).position(|(a, b)| a != b).unwrap_or(one.len().min(two.len()));
            println!("  THE CODE DIFFERS at token {at}: {:?} and {:?}", one.get(at), two.get(at));
        }
    }
    println!("{} files and {}, the same names: {same_names}; {bytes_differ} with other bytes; {tokens} tokens without comments; {code_differs} files whose tokens differ",
        before.len(), after.len());
    std::process::exit(i32::from(!same_names || code_differs > 0 || before.is_empty()));
}
