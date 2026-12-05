#!/usr/bin/env bash
# warm-check.sh <project dir> prints the median wall time in ms of `glint check . -o summary`
# run on an unchanged project with a warm cache: the speed reference of glint itself.
#
# One untimed run comes first: the first run after a glint install or a code change
# refills the cache, and that cold run is not the warm speed (the first gate after an
# install is measured by the job:glint task rows). The measured runs are akit's timeit:
# up to 5 runs while 45 s (GLINT_WARM_BUDGET_S) have not passed, at least one, so a
# slower glint gives fewer runs and a bigger number, not a timeout the nightly comparison
# would read as "no data". The whole command keeps within 60 s (GLINT_WARM_LIMIT_S): the
# warm-up takes its share of the limit and of the budget. Exit 1 without an "Error:" line
# on stderr is a run that reported findings; any other failure ends with glint's exit code.
set -uo pipefail

[ "$#" -eq 1 ] || { echo "usage: warm-check.sh <project dir>" >&2; exit 2; }
cd "$1" || exit 2
glint="${GLINT:-glint}"
limit_ms=$(( ${GLINT_WARM_LIMIT_S:-60} * 1000 ))
budget_ms=$(( ${GLINT_WARM_BUDGET_S:-45} * 1000 ))

start=$(date +%s%3N)
errors=$("$glint" check . -o summary 2>&1 >/dev/null)
code=$?
warm_ms=$(( $(date +%s%3N) - start ))
if { [ "$code" -ne 0 ] && [ "$code" -ne 1 ]; } || grep -q 'Error:' <<<"$errors"; then
	printf '%s\n' "$errors" | tail -c 65536 >&2
	[ "$code" -ne 0 ] || code=1
	exit "$code"
fi

left_ms=$(( limit_ms - warm_ms ))
[ "$left_ms" -ge 1 ] || left_ms=1
[ "$budget_ms" -le "$left_ms" ] || budget_ms=$left_ms
exec timeit --runs 5 --budget "${budget_ms}ms" --limit "${left_ms}ms" \
	--ok-exit 0,1 --fail-on-stderr 'Error:' -- "$glint" check . -o summary
