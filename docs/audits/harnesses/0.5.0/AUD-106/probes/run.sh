#!/usr/bin/env bash
# run.sh WORK [findings|all]: builds the programs of this folder against the crate of this repository
# (or of TREE) in WORK, a new folder on a disk, and lets them try the library from outside.
#   findings  each finding of AUD-106 that a program can show on Linux, its control beside it (the default)
#   all       that, and what was tried around them without a finding (some minutes)
# Exit 0 when each finding shows as the report describes it and each control and other check holds.
# Once a finding is repaired its line says NOT SHOWN and the exit is 1. Made-up bytes only.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(realpath -m "${1:?a new folder on a disk}"); part=${2:-findings}
tree=$(realpath "${TREE:-$here/../../../../../..}")
mkdir "$work" || exit 2
mkdir "$work/out" "$work/files"
cp -r "$here"/{processes,isolation,memory,saving,terminal} "$work/"
sed -i "s|path = \"\(\.\./\)*\.\.\"|path = \"$tree\"|" "$work"/*/Cargo.toml
export CARGO_TARGET_DIR=$work/target WORK=$work/files PROGRAMS=$work/target
build() { cargo build -q --offline --manifest-path "$work/$1/Cargo.toml" "${@:2}" || exit 2; }
build processes --features more; build saving; build terminal; build isolation --release
build terminal --release; build memory --release; mv "$work/target/release/allocator" "$work/target/allocator-plain"
build memory --release --features zeroing
d=$work/target/debug r=$work/target/release out=$work/out
echo "built against $(sed -n 's/^version = "\(.*\)"/\1/p' "$tree/Cargo.toml" | head -n 1) in $(basename "$tree")"

# Each part on its own log; the parts do not depend on each other. A shell lets what it starts in the
# background ignore Ctrl+C, which the programs at a terminal must not: `keys_end` gives them the default back.
keys_end=(env --default-signal=INT --default-signal=QUIT)
(for name in one-key early-signal fork; do timeout 100 "${keys_end[@]}" "$d/processes" "$name"; done) >"$out/keys.log" 2>&1 &
(for name in given-up parent-first; do timeout 100 "${keys_end[@]}" "$d/processes" "$name"; done) >"$out/workers.log" 2>&1 &
# On every processor, then on one, where the kernel lets go of an ended thread later.
(echo "== every processor"; timeout 200 "$r/isolation-probe" all 100
 echo "== one processor"; taskset -c "$(taskset -cp $$ | sed 's/.*[,: -]//')" timeout 200 "$r/isolation-probe" all 60) >"$out/isolation.log" 2>&1 &
(for state in plain locked leaked-below; do echo "== $state"; timeout 60 "$r/aud106-memory" "$state"; done
 echo "== the system's allocator"; timeout 60 "$work/target/allocator-plain"
 echo "== ZeroingAllocator"; timeout 60 "$r/allocator") >"$out/memory.log" 2>&1 &
(timeout 60 "$d/forked" "$work/files/forked"; timeout 60 python3 "$work/saving/killed.py" "$d/one" "$work/files/killed") >"$out/saving.log" 2>&1 &
(cd "$work/terminal" && for script in latin2 history shownafter screenshell opens keys "early line 1000 0.00012" "early line-stop 200"; do
  set -- $script; echo "== $1 ${2:-}"; timeout 200 "${keys_end[@]}" python3 "$1.py" "${@:2}"; done
 sed -n '/write(3, "start"/,$s/.*open[a-z0-9]*(AT_FDCWD, \("[^"]*"\).*/a hidden reading opens \1/p' "$work/files/opens.trace") >"$out/terminal.log" 2>&1 &
wait

failed=0
finding() { # LOG PATTERN WHAT: the lines that show it below
  if command grep -qE -- "$2" "$out/$1.log"; then echo "  shown      $3"; command grep -E -- "$2" "$out/$1.log" | head -n "${4:-1}" | cut -c1-200 | sed 's/^ */               /'; else echo "  NOT SHOWN  $3"; failed=1; fi
}
holds() { # LOG PATTERN WHAT
  if command grep -qE -- "$2" "$out/$1.log"; then echo "  control    $3"; else echo "  CONTROL FAILS  $3"; failed=1; fi
}
echo "findings that a program can show here:"
finding keys '^ +20 x first Some\(Interrupt\), repeated Some|x first Some\(Interrupt\), repeated Some\(Interrupt\), work ran 2, no call' "one Ctrl+C is counted twice by a command that the program runs"
holds keys '^ +5 x first Some\(Interrupt\), repeated None, work ran 1, no call' "the same step started by itself counts it once"
finding keys 'the work ran for it within 2 s: false' "a signal between install and on_stop_signal does not reach the work"
holds keys 'the work ran for the next one: true' "the next signal reaches it"
finding keys 'the child drops its copy of the Worker.*next call: Err' "a child of fork that drops its copy ends the parent's worker"
holds keys 'the child ends by _exit.*next call: Ok' "a child that touches nothing leaves it alone"
finding workers 'within: .*echo false' "a worker given up at a hidden line leaves the echo off"
holds workers 'saved: .*echo true' "TerminalState put back has it on"
finding workers 'SIGKILL: .*3 s later its worker is Some' "a worker computes on after its program was killed"
awk '/^== /{on=$2" "$3} /^[a-z]+ after /{at=$0} /whole=(false|Err)|^ +[0-9]+ x secretmem=0/{print on": "at, $0}' "$out/isolation.log" | tr -s ' ' >"$out/late.log"
finding late '(enter|require) after (join|scope|stack|command):' "right after a thread has ended, isolation holds one thread alone" 12
finding late 'secret after (join|scope|stack|command): .*secretmem=0' "right after a thread has ended, a first secret gets no secret memory" 8
if command grep -q ' after none:' "$out/late.log"; then echo "  CONTROL FAILS  without an ended thread nothing is missing"; failed=1; else echo "  control    without an ended thread nothing is missing"; fi
finding isolation '^first secret, stack: secretmem=0 locked=true' "a first secret made on a protected stack gets no secret memory"
holds isolation '^first secret, none: secretmem=1 locked=true' "one made on the main thread gets it"
awk '/^== /{at=$0} /^copies of the mark/{print at": "$0}' "$out/memory.log" >"$out/stack.log"
finding stack '== locked: .*with_cleared_stack: [1-9]' "with a page of the stack locked by other code nothing is cleared"
holds stack '== plain: .*with_cleared_stack: 0;' "without a lock no copy is left"
finding saving '1 the file once the child dropped its copy: Err' "a child of fork that drops a reserved file removes the parent's saved file"
holds saving '3 the file: Ok\(12\)' "a child that ends by exit leaves it"
finding saving "killed left -rw------- \.staging-[0-9a-f]{16}/saved b'public words'" "a killed save leaves its hidden folder with the words"
finding saving 'a later process .*left: \[\]' "a later process does not name it"
finding terminal "Latin-1 letter in the middle +said b'Err\(InvalidData\)', shown b'.*ort.*next reader gets b'ort" "a byte that is no UTF-8 ends a hidden line, and the rest is shown"
holds terminal "the same word in UTF-8 +said b'Ok\(Entered\).*next reader gets b''" "the same word in UTF-8 is read whole"
finding terminal 'Ctrl\+C typed +exit -2: screen STILL UP' "Ctrl+C without handlers leaves a private screen up"
holds terminal 'Enter-like end +exit 0: screen left and cleared' "an ordinary end clears and leaves it"
finding terminal "x1b\[M' +line b'a'" "a key that sends ESC [ M takes the next keys with it"
finding terminal 'a hidden reading opens "/proc/self/' "a hidden reading opens files of /proc"
finding terminal "\(-2, 'ECHO OFF'" "a Ctrl+C in the instant of the switch ends a program without handlers with the echo off"
finding terminal "Ok\(Entered\) Some\(Interrupt\)', 'key dropped, waited on" "a signal just before a hidden reading does not end it"
wiped=$(awk '/^== Zero/{on=1} on && / freed, /{for (i = 1; i < NF; i++) {if ($(i+1) == "freed,") a += $i; if ($(i+1) == "of") b += $i}} END {print b + 0 " of " a + 0}' "$out/memory.log")
plain=$(awk '/^== the system/{on=1} /^== Zero/{on=0} on && / freed, /{for (i = 1; i < NF; i++) {if ($(i+1) == "freed,") a += $i; if ($(i+1) == "of") b += $i}} END {print b + 0 " of " a + 0}' "$out/memory.log")
echo "ZeroingAllocator, which no test of the crate watches: $wiped blocks freed with a secret in them; $plain without it"
case $wiped in "0 of "[1-9]*) ;; *) failed=1 ;; esac

if [ "$part" = all ]; then
  echo "tried without a finding:"
  (timeout 300 "$d/processes" starts 300; for name in limits few-descriptors deaths commands awake own-handler; do echo "== $name"; timeout 120 "${keys_end[@]}" "$d/processes" "$name"; done) >"$out/lives.log" 2>&1 &
  (timeout 300 "$d/matrix" "$work/files/matrix") >"$out/matrix.log" 2>&1 &
  (timeout 900 python3 "$work/saving/faults.py" "$d/one" "$work/files/faults") >"$out/faults.log" 2>&1 &
  (mkdir "$work/files/calls"; timeout 900 bash "$work/saving/every-call.sh" "$d/one" "$work/files/calls" file folder beside-file beside-folder open-file failing-file reserved granted) >"$out/calls.log" 2>&1 &
  (cd "$work/terminal"; for script in ways typed ends shell2; do echo "== $script"; timeout 300 "${keys_end[@]}" python3 "$script.py"; done) >"$out/ways.log" 2>&1 &
  (cd "$work/terminal"; timeout 600 "${keys_end[@]}" python3 leftover.py) >"$out/leftover.log" 2>&1 &
  (timeout 300 "$r/filter") >"$out/filter.log" 2>&1 &
  wait
  holds lives '^300 starts, .*after \(3, 1, 38, ' "300 starts of a worker leave no descriptor, thread or mapping behind"
  holds lives '^200 commands, .*children \[\]$' "200 commands leave no child behind"
  holds matrix '^1084 runs, 0 wrong, left \[\]$' "1,084 saves under every kind of name, path, umask and writer: whole and private, or nothing made"
  holds faults 'wrong: 0$' "$(command grep -o '^[0-9]* runs with a failing call' "$out/faults.log"): no false Ok, and what stays is named"
  if [ "$(command grep -c ', 0 odd$' "$out/calls.log")" = 8 ]; then echo "  control    each call of the system in eight kinds of save refused, $(awk '{for (i = 2; i <= NF; i++) if ($i == "runs,") n += $(i-1)} END {print n}' "$out/calls.log") runs: nothing odd"; else echo "  CONTROL FAILS  each call of a save refused"; failed=1; fi
  holds ways '^bad 0$' "every way out of a hidden reading puts the settings back"
  if command grep -q 'settings back True' "$out/leftover.log" && ! command grep -qv "next reader \['left 0'\].*settings back True$" "$out/leftover.log"; then echo "  control    $(wc -l <"$out/leftover.log") pastes: nothing of them reaches the next reader"; else echo "  CONTROL FAILS  pastes"; failed=1; fi
  holds filter ' faults 0$' "the terminal filter against a judge of its own, $(cat "$out/filter.log")"
fi
echo "exit $failed"; exit $failed
