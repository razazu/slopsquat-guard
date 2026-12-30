#!/usr/bin/env bash
set -euo pipefail

hook=$(grep -o '"command": "[^"]*' ~/.claude/settings.json | cut -d'"' -f4)
echo "Registered command: $hook"

expect() {
  local status=0
  printf '{"tool_name":"Bash","tool_input":{"command":"%s"}}' "$2" | bash -c "$hook" || status=$?
  echo "exit $status, expected $1: $2"
  test "$status" -eq "$1"
}

expect 0 "npm install react"
expect 0 "pip install requests"
expect 2 "npm install slopsquat-guard-missing-package"
expect 2 "pip install slopsquat-guard-missing-package"
