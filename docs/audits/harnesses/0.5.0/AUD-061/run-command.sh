#!/usr/bin/env bash
set -euo pipefail

if (( $# < 2 )); then
  echo "usage: run-command.sh NAME COMMAND [ARG ...]" >&2
  exit 2
fi

repo=$(git rev-parse --show-toplevel)
cd "$repo"
name=$1
shift
evidence="docs/audits/AUD-061-evidence"
mkdir -p "$evidence"
log="$evidence/$name.log"
record="$evidence/$name.command.json"
command_line=$(printf '%q ' "$@")
command_line=${command_line% }
json_command=${command_line//\\/\\\\}
json_command=${json_command//\"/\\\"}
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
set +e
"$@" >"$log" 2>&1
status=$?
set -e
ended=$(date -u +%Y-%m-%dT%H:%M:%SZ)
sum=$(sha256sum "$log")
sha=${sum%% *}
printf '{\n  "command": "%s",\n  "cwd": "%s",\n  "startedUtc": "%s",\n  "endedUtc": "%s",\n  "exitCode": %d,\n  "log": "%s",\n  "logSha256": "%s"\n}\n' \
  "$json_command" "$repo" "$started" "$ended" "$status" "$log" "$sha" >"$record"
echo "$name: exit $status; log $sha"
exit "$status"
