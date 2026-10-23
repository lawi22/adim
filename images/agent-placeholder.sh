#!/bin/sh
# M3 placeholder for the agent: it records what the worker can and cannot
# do, edits the workspace, and exits. M5 replaces this image with the real
# adim-agent and the Go toolchain.
set -eu
report=/workspace/ADIM_PLACEHOLDER.md
check() { if sh -c "$2" 2>/dev/null; then echo "- $1: yes"; else echo "- $1: no"; fi; }
{
	echo "# Placeholder run of $ADIM_ENGAGEMENT/$ADIM_WORKER"
	echo
	echo "- uid: $(id -u)"
	check "write /workspace" "touch /workspace/.probe && rm /workspace/.probe"
	check "write /baseline" "touch /baseline/.probe"
	check "write the root filesystem" "touch /.probe"
	check "see the Docker socket" "test -e /var/run/docker.sock"
	check "see the audit log" "test -e /var/lib/adim/audit.jsonl"
} > "$report"
if [ -f /workspace/README.md ]; then
	echo "Edited by $ADIM_WORKER in its sandbox." >> /workspace/README.md
fi
