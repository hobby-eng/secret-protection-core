#!/usr/bin/env bash
# Memcheck over the comparisons, with every byte of both values marked secret. The comparison that
# stops at the first difference comes first: if Memcheck does not report it, the rest shows nothing.
# From the repository's root: memcheck.sh FOLDER_OF_THE_BUILT_PROGRAMS [VALGRIND]
set -uo pipefail
programs=$1 valgrind=${2:-valgrind}
check() { "$valgrind" --error-exitcode=99 --track-origins=yes "$programs/mark_compare" "$1"; }
"$valgrind" --version
echo "== the comparison that must be reported"
check leaky
code=$?
if [ "$code" -ne 99 ]; then
  echo "exit $code, not 99: the planted fault was not reported"
  exit 2
fi
echo "== the library's comparisons, which must not be"
check equal
code=$?
echo "exit $code"
exit "$code"
