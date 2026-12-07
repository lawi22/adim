#!/bin/sh
# Starts `adim demo` (a fresh demo stack and its UI), hands the UI's link
# to the live browser test, and stops the UI; the demo stack keeps running
# until `adim down`.
set -eu
log=$(mktemp)
bin/adim demo -images local > "$log" 2>&1 &
pid=$!
trap 'kill $pid 2>/dev/null; rm -f "$log"' EXIT
i=0
until grep -q '#s=' "$log"; do
	i=$((i + 1)); [ $i -lt 600 ] || { cat "$log"; exit 1; }
	kill -0 $pid 2>/dev/null || { cat "$log"; exit 1; }
	sleep 0.2
done
ADIM_UI_URL=$(grep -o 'http://[^ ]*#s=[0-9a-f]*' "$log") \
	go test -tags browser -count=1 -v -timeout 20m -run TestBrowserScriptedDemo ./internal/ui/
