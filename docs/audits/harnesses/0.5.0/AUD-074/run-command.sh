#!/usr/bin/env bash
# Runs one command of AUD-074 from the repository's root and keeps its output and a record of it:
# NAME.log and NAME.command.json (command, UTC start and end, exit code, the log's SHA-256) in
# docs/audits/AUD-074-evidence/, or in the folder EVIDENCE names. Exits with the command's own
# status.
set -euo pipefail

if (( $# < 2 )); then
  echo "usage: run-command.sh NAME COMMAND [ARG ...]" >&2
  exit 2
fi

repo=$(git rev-parse --show-toplevel)
cd "$repo"
name=$1
shift
evidence=${EVIDENCE:-docs/audits/AUD-074-evidence}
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
printf '{\n  "command": "%s",\n  "startedUtc": "%s",\n  "endedUtc": "%s",\n  "exitCode": %d,\n  "log": "%s",\n  "logSha256": "%s"\n}\n' \
  "$json_command" "$started" "$ended" "$status" "$log" "$sha" >"$record"
echo "$name: exit $status; log $sha"
exit "$status"
