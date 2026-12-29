#!/usr/bin/env bash
# slopsquat-guard installer
# Copies slopsquat-guard.py to ~/.claude/hooks/ and registers it as a PreToolUse hook.
# Backs up settings.json before modifying.
#
# Usage:
#   ./install.sh              # install or update
#   ./install.sh --uninstall  # remove the hook from settings.json (keeps script file)

set -euo pipefail

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

CLAUDE_DIR="${HOME}/.claude"
HOOKS_DIR="${CLAUDE_DIR}/hooks"
SETTINGS="${CLAUDE_DIR}/settings.json"
SCRIPT_NAME="slopsquat-guard.py"
SCRIPT_DEST="${HOOKS_DIR}/${SCRIPT_NAME}"
SCRIPT_URL="https://raw.githubusercontent.com/razazu/slopsquat-guard/main/${SCRIPT_NAME}"
INSTALLER_PATH="${BASH_SOURCE[0]:-}"
DOWNLOAD_FILE=""
PYTHON=""

cleanup() {
  if [[ -n "${DOWNLOAD_FILE}" ]]; then
    rm -f "${DOWNLOAD_FILE}"
  fi
}
trap cleanup EXIT

say()  { printf "${GREEN}==>${NC} %s\n" "$1"; }
warn() { printf "${YELLOW}==>${NC} %s\n" "$1"; }
fail() { printf "${RED}==>${NC} %s\n" "$1" >&2; exit 1; }

require_python() {
  local candidate
  for candidate in python3 python "py -3"; do
    if ${candidate} -c 'import sys; sys.exit(sys.version_info < (3, 8))' >/dev/null 2>&1 </dev/null; then
      PYTHON="${candidate}"
      return
    fi
  done
  fail "No working Python 3.8+ found (tried python3, python and py -3). Please install Python first."
}

ensure_settings() {
  mkdir -p "${CLAUDE_DIR}"
  if [[ ! -f "${SETTINGS}" ]]; then
    echo '{}' > "${SETTINGS}"
    say "Created empty ${SETTINGS}"
  fi
}

backup_settings() {
  local stamp
  stamp=$(date +%s)
  cp "${SETTINGS}" "${SETTINGS}.bak.${stamp}"
  say "Backed up settings.json to settings.json.bak.${stamp}"
}

download_script() {
  command -v curl >/dev/null 2>&1 || fail "curl not found in PATH. Clone the repo and run ./install.sh instead."
  DOWNLOAD_FILE=$(mktemp)
  curl -fsSL "${SCRIPT_URL}" -o "${DOWNLOAD_FILE}" || fail "Could not download ${SCRIPT_URL}. Nothing was installed."
  say "Downloaded ${SCRIPT_NAME}"
}

update_settings() {
  ${PYTHON} - "$1" "${SETTINGS}" "${2:-}" <<'PY'
import json, pathlib, sys

action, settings_file, hook_command = sys.argv[1:4]
settings_path = pathlib.Path(settings_file)
data = json.loads(settings_path.read_text(encoding="utf-8-sig"))
hooks = data.setdefault("hooks", {})

entries = []
removed = 0
for entry in hooks.get("PreToolUse") or []:
    inner = entry.get("hooks") or []
    kept = [h for h in inner if "slopsquat-guard.py" not in (h.get("command") or "")]
    if len(kept) == len(inner):
        entries.append(entry)
        continue
    removed += len(inner) - len(kept)
    if kept:
        entries.append({**entry, "hooks": kept})

if action == "register":
    entries.append({
        "matcher": "Bash|PowerShell",
        "hooks": [{"type": "command", "command": hook_command, "timeout": 30}],
    })
    print("hook registered for Bash and PowerShell")
else:
    print(f"removed {removed} slopsquat-guard registration(s)")

if entries:
    hooks["PreToolUse"] = entries
else:
    hooks.pop("PreToolUse", None)
settings_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
PY
}

install_hook() {
  require_python

  local source_script
  if [[ -n "${INSTALLER_PATH}" && -f "$(dirname "${INSTALLER_PATH}")/${SCRIPT_NAME}" ]]; then
    source_script="$(dirname "${INSTALLER_PATH}")/${SCRIPT_NAME}"
  else
    download_script
    source_script="${DOWNLOAD_FILE}"
  fi

  ensure_settings
  mkdir -p "${HOOKS_DIR}"

  cp "${source_script}" "${SCRIPT_DEST}"
  chmod +x "${SCRIPT_DEST}"
  say "Installed ${SCRIPT_DEST}"

  backup_settings
  update_settings register "${PYTHON} ~/.claude/hooks/${SCRIPT_NAME}"

  say "Hook registered in ${SETTINGS}"
  say "Done. New Claude Code sessions will check package installs."
}

uninstall_hook() {
  require_python
  ensure_settings
  backup_settings
  update_settings remove
  warn "Hook removed from settings.json. The script file at ${SCRIPT_DEST} was kept; delete it manually if desired."
}

case "${1:-}" in
  --uninstall|uninstall)
    uninstall_hook
    ;;
  ""|--install|install)
    install_hook
    ;;
  *)
    cat <<EOF
Usage:
  $0              Install or update the slopsquat-guard hook
  $0 --uninstall  Remove the hook from settings.json
EOF
    exit 1
    ;;
esac
