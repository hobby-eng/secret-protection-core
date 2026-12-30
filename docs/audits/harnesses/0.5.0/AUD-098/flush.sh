#!/usr/bin/env bash
# Two saves that fail together on a drive that fails one flush, for AUD-098-FUN007: how many of the
# lost removals are told by an answer or by remove_left. WORK: a new folder on a disk. Needs a C
# compiler and Linux. Where the second save still looks at the drive as the first one flushes, it waits for
# that flush, and the wanted order cannot come: about one time in ten, which is then tried again.
# CRATE: a changed copy of the library, instead of the repository. Exit 0 where both are told, 1 where one is not.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); WORK=$(realpath -m "${WORK:?}"); mkdir -p "$WORK"
program=$(WORK=$WORK bash "$HERE/program.sh" cleanup ${CRATE:+"$CRATE"}) && cc -shared -fPIC -o "$WORK/flush.so" "$HERE/flush.c" -ldl -lpthread || exit 2
for gate in 0 1; do
  echo "== $([ $gate = 0 ] && echo 'every flush goes through' || echo 'the first flush fails')"
  for try in 1 2 3 4 5 6; do
    folder=$(mktemp -d "$WORK/flush-XXXX")
    told=$(FOLDER=$folder GATE=$gate LD_PRELOAD=$WORK/flush.so "$program" saves "$folder" 2); code=$?
    [ $code = 3 ] && [ $try != 6 ] || break
  done
  [ $code = 0 ] || exit 2
  echo "${told//$WORK\//}"; count=$(grep -E '^(told|left) ' <<< "$told" | awk '{print $2}' | sort -u | wc -l)
  echo "$count of 2 are told"; [ $gate = 0 ] || [ "$count" = 2 ] || wrong=1
  [ $gate = 1 ] || [ "$count" = 0 ] || exit 2
done
exit ${wrong:-0}
