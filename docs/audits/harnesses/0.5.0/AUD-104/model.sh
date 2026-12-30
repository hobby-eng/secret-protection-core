#!/usr/bin/env bash
# Check the test oracle itself at 1cdb561, using only the fields it reads.
set -euo pipefail
s=src/files/under_another_name/sequences.rs
out=$(mktemp -d "${WORK:?private scratch folder}/model.XXXXXXXX")
{
    cat <<'RUST'
use std::{collections::BTreeSet, fs, path::PathBuf};
#[derive(Clone, Copy, PartialEq)]
enum Empties { Lasting, One }
#[derive(Clone, Copy)]
struct Mount {
    numbers_go: bool, renumbers: bool, unknown_driver: bool, without_modes: bool,
    times_in: Option<u32>, empties: Empties,
}
RUST
    sed -n '12,39p;60,99p;245,254p;263,314p' "$s"
    cat <<'RUST'
fn judge(tick: Option<u32>, replacement_survives: bool) -> Option<String> {
    let mut world = World {
        place: PathBuf::from("."), held: fs::File::open(".").unwrap(),
        what: What::Granted, name: "own".into(), others: 1,
        numbers: BTreeSet::new(), again: false, told: false,
        things: vec![
            Thing { names: vec!["other-1".into()], counts: true, empty: false, reused: false },
            Thing { names: vec!["own".into()], counts: false, empty: false, reused: false },
        ],
    };
    let mut names = vec!["other-1".into()];
    if replacement_survives { names.push("own".into()); }
    let mount = Mount { numbers_go: false, renumbers: false, unknown_driver: false,
        without_modes: false, times_in: tick, empties: Empties::Lasting };
    world.judged(mount, Clean, true, &names)
}
fn main() {
    for tick in [None, Some(1_000_000_000)] {
        assert_eq!(judge(tick, true), None);
        let result = judge(tick, false);
        println!("clock {tick:?}, model objection after loss {result:?}");
        assert!(result.is_some());
    }
}
RUST
} | rustc --edition=2024 -A dead_code - -o "$out/model"
"$out/model"
