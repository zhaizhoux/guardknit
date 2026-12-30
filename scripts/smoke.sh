#!/usr/bin/env bash
set -euo pipefail

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

go build -o "$TMP_DIR/guardknit" ./cmd/guardknit

"$TMP_DIR/guardknit" version | grep -q "guardknit v"

"$TMP_DIR/guardknit" demo > "$TMP_DIR/demo.txt"
grep -q "GK001" "$TMP_DIR/demo.txt"
grep -q "GK002" "$TMP_DIR/demo.txt"
grep -q "GK003" "$TMP_DIR/demo.txt"
grep -q "100/100 (Grade A)" "$TMP_DIR/demo.txt"

"$TMP_DIR/guardknit" eval examples/eval.jsonl --html "$TMP_DIR/report.html" --fail-on none > /dev/null
grep -q "<svg" "$TMP_DIR/report.html"

echo "smoke test passed"
