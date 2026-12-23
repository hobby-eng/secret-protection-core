// Append to tests/api_description.rs in memory. The reader and its tests stay unchanged.
#[test]
fn list_public_declarations() {
    use std::io::Write;
    use std::process::Command;

    let revision = std::env::var("REVISION").unwrap();
    let output = std::env::var("INVENTORY").unwrap();
    let mut writer = std::fs::File::create_new(output).unwrap();
    let read = |args: &[&str]| {
        let data = Command::new("git").args(args).output().unwrap();
        assert!(data.status.success());
        String::from_utf8(data.stdout).unwrap()
    };
    let mut count = 0;
    for f in read(&["ls-tree", "-r", "--name-only", &revision, "src"]).lines() {
        if !f.ends_with(".rs") || f.ends_with(FUZZ_ONLY) {
            continue;
        }
        let body = read(&["show", &format!("{revision}:{f}")]);
        for member in public_items(&body, f) {
            writeln!(
                writer,
                "{}\t{}\t{}\t{}",
                member.kind,
                member.owner.unwrap_or_default(),
                member.name,
                f
            )
            .unwrap();
            count += 1;
        }
    }
    assert!(count > 0);
    println!("{count} public declarations at {revision}");
}
