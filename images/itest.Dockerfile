# syntax=docker/dockerfile:1
# Runs integration test binaries in the broker's place: with the Docker
# socket and the state volume, as adimd runs in deploy/compose.yaml.
FROM alpine:3.22
RUN apk add --no-cache git
