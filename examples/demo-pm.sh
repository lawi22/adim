#!/bin/sh
# The M7 demo: from a one-line brief, the PM agent proposes a coder and a
# tester, you approve, and the engagement reaches review with the PM's
# cited report. You reject once; the PM reports on the second iteration
# and you promote. Run it with `make demo-pm` on a fresh stack: the
# scripted PM proposes for eng-0001.
set -eu
adim=${ADIM:-adim}
repos=${ADIM_REPOS:?set ADIM_REPOS}

say() { printf '\n== %s\n' "$*"; }

# wait_for waits until `adim engagement show` or `adim review` prints $2.
wait_for() {
	i=0
	until $adim $1 2>/dev/null | grep -q "$2"; do
		i=$((i + 1))
		[ $i -lt 300 ] || { echo "timed out waiting for: $2"; exit 1; }
		sleep 1
	done
}

say "A new engagement on toy-repo, with a one-line brief"
id=$($adim engagement new -repo toy-repo | awk '{print $1}')
$adim brief "$id" "Users lose the last page of results."

say "You start the PM"
$adim pm start "$id" -yes

say "The PM proposes; you approve"
wait_for "engagement show $id" "proposed"
$adim approve "$id" -yes

say "Iteration 1: the review, with the PM's report"
wait_for "review $id" "PM report"
$adim review "$id"

say "You reject with feedback; the PM starts again"
$adim reject "$id" -feedback "Remove the hard-coded API key from pager/config.go."

say "Iteration 2: the review"
wait_for "review $id" "iteration 2 (in_review)"
wait_for "review $id" "PM report"
$adim review "$id"

say "You promote"
$adim promote "$id" -yes
git -C "$repos/toy-repo" log -1 --format='%H%n%n%B' "adim/$id"
$adim audit verify
