#!/bin/sh
# The M6 demo: you, as the PM, staff a coder and a tester on the toy repo,
# review what they did, reject the first iteration, and promote the
# second. Run it with `make demo`, against the stack in scripted mode.
set -eu
adim=${ADIM:-adim}
repos=${ADIM_REPOS:?set ADIM_REPOS}
here=$(dirname "$0")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

say() { printf '\n== %s\n' "$*"; }

# wait_review waits until the engagement is in review and its checks are done.
wait_review() {
	i=0
	while :; do
		out=$($adim review "$1" 2>/dev/null || true)
		case $out in
		*"(in_review)"*"Checks SHA-256"* | *"(in_review)"*"could not run"*) return 0 ;;
		esac
		i=$((i + 1))
		[ $i -lt 300 ] || { echo "timed out waiting for the review of $1"; exit 1; }
		sleep 1
	done
}

say "A new engagement on toy-repo"
id=$($adim engagement new -repo toy-repo | awk '{print $1}')
$adim brief "$id" "Users lose the last page of results when the count is not a multiple of the page size."

say "You, as the PM, propose a coder and a tester"
for w in coder-1 tester-1; do
	sed "s/^engagement: .*/engagement: $id/" "$here/manifests/$w.yaml" > "$tmp/$w.yaml"
done
$adim propose "$id" -rationale "A coder fixes the bug; a tester checks the fix." "$tmp/coder-1.yaml" "$tmp/tester-1.yaml"
$adim approve "$id" -yes

say "Iteration 1: review"
wait_review "$id"
$adim review "$id"

say "The secret scan failed, so promotion is refused"
$adim promote "$id" -yes || true

say "You reject with feedback"
$adim reject "$id" -feedback "Remove the hard-coded API key from pager/config.go."

say "Iteration 2: review"
wait_review "$id"
$adim review "$id"

say "You promote"
$adim promote "$id" -yes
git -C "$repos/toy-repo" log -1 --stat --format='%H%n%n%B' "adim/$id"
$adim audit verify
