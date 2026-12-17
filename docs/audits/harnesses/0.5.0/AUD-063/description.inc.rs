// The path must begin at an identifier boundary as well as end at one.
#[test]
fn owner_prefix_is_not_a_match() {
    let member = item(Some("Secret"), "locked", "fn", "src/protect.rs");
    assert!(Description::of("`crate::Secret::locked`").names(&member));
    assert!(!Description::of("`ClosedSecret::locked`").names(&member));
}

#[test]
fn inventory_for_every_source_configuration() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let description = Description::of(&std::fs::read_to_string(root.join("docs/API.md")).unwrap());
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    files.sort();
    let mut total = 0usize;
    for path in files {
        let source = std::fs::read_to_string(&path).unwrap();
        let path = path.strip_prefix(root).unwrap().display().to_string();
        for item in public_items(&source, &path) {
            println!(
                "ITEM\t{}\t{}\t{}\t{}\t{}",
                path,
                item.kind,
                item.owner.as_deref().unwrap_or(""),
                item.name,
                description.names(&item)
            );
            total += 1;
        }
    }
    assert!(total > 0);
    println!("Declarations {total}");
}
