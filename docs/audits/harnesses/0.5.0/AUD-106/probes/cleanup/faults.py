# Puts faults into the copy, each switched on by SPC_FAULT=n when the tests run, so one build serves all.
import pathlib, sys
root = pathlib.Path(sys.argv[1])
def edit(path, pairs):
    p = root / path; s = p.read_text()
    for old, new in pairs:
        assert s.count(old) == 1, (path, s.count(old), old)
        s = s.replace(old, new)
    p.write_text(s)
F = "crate::os::files::fault"
p = root / "src/os/files.rs"; s = p.read_text()
s += '''
/// AUD-106 only: whether the fault numbered `n` is on (SPC_FAULT).
#[cfg(test)]
pub(crate) fn fault(n: u32) -> bool {
    static ON: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        let on = std::env::var("SPC_FAULT").ok();
        on.and_then(|on| on.parse().ok()).unwrap_or(0)
    }) == n
}
#[cfg(not(test))]
pub(crate) const fn fault(_: u32) -> bool {
    false
}
'''
p.write_text(s)
edit("src/os/files/place/left.rs", [
 # 1: what lay at the staged name before is not sought any more.
 ("sought.extend(last.filter(|seen| !given || seen.is(&going.mark, folder)));",
  f"sought.extend(last.filter(|seen| !{F}(1) && (!given || seen.is(&going.mark, folder))));"),
 # 5: what was last known elsewhere is dropped once the drive took the removal.
 ("let last = last.filter(stays);", f"let last = last.filter(stays).filter(|_| !{F}(5));"),
 # 7: whatever lies at the staged name goes.
 ("let found = match still(dir, name, identity) {",
  f"let identity = if {F}(7) {{ None }} else {{ identity }};\n        let found = match still(dir, name, identity) {{"),
 # 13: one found again is sought on.
 ("for again in sought.extract_if(.., |seen| seen.is(&going.mark, folder)) {",
  f"for again in sought.extract_if(.., |seen| !{F}(13) && seen.is(&going.mark, folder)) {{"),
 # 14: a removal clears what is known of other names, whatever the count of names was.
 ("if mark.had_one_name() {", f"if {F}(14) || mark.had_one_name() {{"),
 # 18: the refusal told since is not asked for the first name.
 ("if *untold { Ok(()) } else { unrefused(first) }", f"if *untold || {F}(18) {{ Ok(()) }} else {{ unrefused(first) }}"),
])
edit("src/os/files/place/known.rs", [
 # 2: a list that cannot tell counts as a no.
 ("self.elsewhere.get_or_insert_with(|| self.drive.clone());",
  f"if !{F}(2) {{ self.elsewhere.get_or_insert_with(|| self.drive.clone()); }}"),
 # 11: the number that the held file has now is not asked.
 ("let held = self.held.as_ref();", f"let held = self.held.as_ref().filter(|_| !{F}(11));"),
 # 16: no list at all counts as a no.
 ("None => return none_there(self.elsewhere.is_some() || self.mark.is_none()),",
  f"None if {F}(16) => return Ok(()),\n            None => return none_there(self.elsewhere.is_some() || self.mark.is_none()),"),
])
edit("src/os/files/mark.rs", [
 # 3: the time a file was made in finds nothing.
 ("let made = made.and_then(|made| by_time.get(&made));",
  f"let made = made.filter(|_| !{F}(3)).and_then(|made| by_time.get(&made));"),
 # 4: a removal accounts for the original also where numbers go.
 ("numbers_go(folder) == Some(false) && self.is(removed, false)",
  f"({F}(4) || numbers_go(folder) == Some(false)) && self.is(removed, false)"),
 # 8: a later file with the number is taken for the copy.
 ("&& !is_later(found.born, self.born)\n", f"&& ({F}(8) || !is_later(found.born, self.born))\n"),
 # 9: the held file is always said to be gone.
 ("Some(if gone { Names::Gone } else { Names::Any })",
  f"Some(if gone || {F}(9) {{ Names::Gone }} else {{ Names::Any }})"),
 # 10: what a file system keeps under a name of its own is not found by its length.
 ("Names::Kept => self.len == found.len && !is_later(found.written, self.written),",
  f"Names::Kept => !{F}(10) && self.len == found.len && !is_later(found.written, self.written),"),
 # 19: names a file system hides a file under are not known.
 ("let hiding = is_hiding(&name);", f"let hiding = !{F}(19) && is_hiding(&name);"),
])
edit("src/os/files/drive.rs", [
 # 6: refusals are ignored.
 ("if self.refused() == self.before {", f"if {F}(6) || self.refused() == self.before {{"),
])
edit("src/os/files/place/within.rs", [
 # 12: what was removed always takes the place of what was made.
 (".filter(|made| made.accounted_for_by(&gone, self.folder.as_file()))",
  f".filter(|made| {F}(12) || made.accounted_for_by(&gone, self.folder.as_file()))"),
])
edit("src/os/files/removal.rs", [
 # 15: a listing that fails is not told.
 ("taken = taken.and(Err(error));", f"if !{F}(15) {{ taken = taken.and(Err(error)); }}"),
])
edit("src/os/files/place.rs", [
 # 17: the first look over a reservation takes a file that holds something.
 ("Ok(Some(found)) if is_folder(&found) || found.st_size == 0 => {}",
  f"Ok(Some(found)) if {F}(17) || is_folder(&found) || found.st_size == 0 => {{}}"),
])
print("faults in place")
