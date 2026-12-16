#!/bin/bash
# deploy.sh — 交叉编译 linux 二进制
set -euo pipefail
cd "$(dirname "$0")"
GOOS=linux GOARCH=amd64 go build -o mac-egress-proxy-linux-amd64 .
ls -la mac-egress-proxy-linux-amd64
