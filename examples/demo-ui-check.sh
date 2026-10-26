#!/bin/sh
# Starts adim ui, hands its link to the live browser test, and stops it.
set -eu
log=$(mktemp)
bin/adim ui > "$log" 2>&1 &
pid=$!
trap 'kill $pid 2>/dev/null; rm -f "$log"' EXIT
i=0
until grep -q '#s=' "$log"; do
	i=$((i + 1)); [ $i -lt 50 ] || { cat "$log"; exit 1; }
	sleep 0.1
done
ADIM_UI_URL=$(grep -o 'http://[^ ]*#s=[0-9a-f]*' "$log") \
	go test -tags browser -count=1 -v -timeout 20m -run TestBrowserScriptedDemo ./internal/ui/
