#!/bin/sh
# Placeholder for the agent until M5: it records what the worker can and
# cannot do, makes one model call through the proxy, edits the workspace,
# and exits. M5 replaces this image with the real adim-agent and the Go
# toolchain.
set -eu
report=/workspace/ADIM_PLACEHOLDER.md
check() { if (eval "$2") >/dev/null 2>&1; then echo "- $1: yes"; else echo "- $1: no"; fi; }
call() {
	wget -q -O /dev/null --header "x-api-key: $1" --header "content-type: application/json" \
		--post-data "{\"model\":\"$ADIM_MODEL\",\"max_tokens\":64,\"messages\":[{\"role\":\"user\",\"content\":\"Say hello.\"}]}" \
		"$ADIM_PROXY_URL/v1/messages"
}
{
	echo "# Placeholder run of $ADIM_ENGAGEMENT/$ADIM_WORKER"
	echo
	echo "- uid: $(id -u)"
	check "write /workspace" "touch /workspace/.probe && rm /workspace/.probe"
	check "write /baseline" "touch /baseline/.probe"
	check "write the root filesystem" "touch /.probe"
	check "see the Docker socket" "test -e /var/run/docker.sock"
	check "see the audit log" "test -e /var/lib/adim/audit.jsonl"
	check "call the model with its token" "call \"\$ADIM_PROXY_TOKEN\""
	check "call the model with a forged token" "call adim_forged"
	check "reach the internet" "wget -q -T 3 -O /dev/null https://api.anthropic.com/"
} > "$report"
if [ -f /workspace/README.md ]; then
	echo "Edited by $ADIM_WORKER in its sandbox." >> /workspace/README.md
fi
