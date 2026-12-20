#!/usr/bin/env bash
# Public Linux fixtures only. Run in the checkout under review.
set -euo pipefail
dir=docs/audits/harnesses/0.5.0
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/aud064-regressions}"
unset SECRET_PROTECTION_CORE_WORKER SPC_AUD062_RESTARTED
run-capped -- cargo build --locked --manifest-path "$dir/AUD-062/Cargo.toml"
p="$CARGO_TARGET_DIR/debug/spc-audit-062"
for role in pipes keys c1 streams mapping limits window worker save text strict; do
  timeout 15 "$p" "$role"
done
prlimit --memlock=0:0 timeout 10 "$p" count
for occurrence in 1 2; do
  trace=$(timeout 10 strace -f -qq -e trace=waitid,wait4 \
    -e "inject=waitid:error=EPERM:when=$occurrence" "$p" wait 2>&1)
  grep -Fq '(INJECTED)' <<< "$trace"
  grep -Fq 'Was a child still waitable? false' <<< "$trace"
done
timeout 10 "$p" session | grep -F 'Leader Refused, retained terminal true'
trace=$(timeout 10 strace -qq -e trace=getsid,ioctl -e inject=getsid:error=EPERM "$p" session 2>&1)
grep -Fq '(INJECTED)' <<< "$trace"
grep -F 'Leader Unknown, retained terminal true' <<< "$trace"
if grep -Fq TIOCNOTTY <<< "$trace"; then
  echo 'Unexpected terminal detach attempt' >&2
  exit 1
fi
# Keep the literal argument quoted through both the shell and the service manager.
SPC_PUBLIC_TEST=blue timeout 15 "$p" restart 'archive-${SPC_PUBLIC_TEST}.txt' | grep -F 'Restart Forbidden,'
run-capped -- cargo build --locked --manifest-path "$dir/AUD-063/Cargo.toml"
for suite in contracts edges; do
  run-capped -- cargo test --locked --manifest-path "$dir/AUD-063/Cargo.toml" \
    --test "$suite" -- --test-threads=1 </dev/null 2>&1 | cat
done
p="$CARGO_TARGET_DIR/debug/spc-audit-063"
timeout 25 "$p" exchange
prlimit --memlock=0:0 timeout 10 "$p" accounting
