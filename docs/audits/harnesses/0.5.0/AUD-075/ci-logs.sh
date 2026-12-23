#!/usr/bin/env bash
# AUD-075: fetches the logs of every job of the CI run RUN (by default the run of the audited
# commit), checks that the run tested COMMIT, and hands them to ci-counts.py. Reads GitHub with the
# `gh` command, writes ci-jobs.tsv and ci-job-<id>.log into the evidence folder.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
repo=hobby-eng/secret-protection-core
run=${RUN:-51204397411}
commit=${COMMIT:-f80b51f5e5b9a6c83a5829c771ada18e0c815b63}
evidence=${EVIDENCE:-docs/audits/AUD-075-evidence}
mkdir -p "$evidence"
head=$(gh api "repos/$repo/actions/runs/$run" --jq '.head_sha')
[ "$head" = "$commit" ] || { echo "run $run tested $head, not $commit" >&2; exit 1; }
gh api "repos/$repo/actions/runs/$run/jobs?per_page=100" --paginate \
  --jq '.jobs[] | [.id, .name, .conclusion, .started_at, .completed_at] | @tsv' > "$evidence/ci-jobs.tsv"
cut -f1 "$evidence/ci-jobs.tsv" | xargs -P 6 -I{} sh -c \
  'gh api --allow-escape-sequences "repos/$1/actions/jobs/{}/logs" > "$2/ci-job-{}.log"' _ "$repo" "$evidence"
python3 -I docs/audits/harnesses/0.5.0/AUD-075/ci-counts.py "$evidence"
