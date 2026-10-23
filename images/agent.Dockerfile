# syntax=docker/dockerfile:1
# M3 placeholder for adim/agent-go:dev; see agent-placeholder.sh.
FROM alpine:3.22
COPY images/agent-placeholder.sh /usr/local/bin/adim-agent
ENTRYPOINT ["/usr/local/bin/adim-agent"]
