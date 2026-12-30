#!/usr/bin/env bash
# Whether an ordinary user counts as root in user namespaces, one of them inside another, for
# AUD-100-SEC001. WORK: a new folder on a disk. Needs bubblewrap and unshare, no root, and a user who is not
# root. CRATE: a copy of the library. Exit 0 where the answer is `Confirmed` each time: no root.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); wrong=0
program=$(bash "$HERE/program.sh" namespace ${CRATE:+"$CRATE"}) || exit 2
run() { local map said; map=$("${@:2}" cat /proc/self/uid_map | xargs) || exit 2; said=$("${@:2}" "$program") || exit 2
  [ "$said" = Confirmed ] && echo "right: $1 (map $map): $said" || { echo "WRONG: $1 (map $map): $said"; wrong=1; }; }
run "no namespace" env
run "bubblewrap" bwrap --bind / / --proc /proc
run "bubblewrap with a /dev of its own, two namespaces" bwrap --bind / / --dev /dev --proc /proc
run "the user as 0" unshare --user --map-root-user
exit $wrong
