#!/usr/bin/env sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$SCRIPT_DIR"

# ── Privilege enforcement ────────────────────────────────────────────────────
# Metasploit requires root for raw-socket operations and certain modules.
# Re-exec the entire script under sudo, preserving env and the venv Python,
# so every subprocess (nmap, msfconsole) also runs as root from the start.
UPDATE_CVE_DB=0
for arg in "$@"; do
    if [ "$arg" = "--update-cve-db" ]; then
        UPDATE_CVE_DB=1
    fi
done
if [ "$UPDATE_CVE_DB" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    echo "[*] Not running as root — re-launching with sudo..."
    exec sudo \
        PYTHONPATH="${PYTHONPATH:-}" \
        XDG_CACHE_HOME="${XDG_CACHE_HOME:-$HOME/.cache}" \
        MSF_MODULES_PATH="${MSF_MODULES_PATH:-}" \
        MSFCONSOLE_PATH="${MSFCONSOLE_PATH:-}" \
        LHOST="${LHOST:-}" \
        LPORT="${LPORT:-}" \
        "$0" "$@"
fi
# ────────────────────────────────────────────────────────────────────────────

VENV_PY="$SCRIPT_DIR/.venv/bin/python"
if [ -x "$VENV_PY" ]; then
    PYTHON_CMD="$VENV_PY"
elif command -v python3 >/dev/null 2>&1; then
    PYTHON_CMD="$(command -v python3)"
else
    echo "[!] No Python interpreter found." >&2
    exit 1
fi

if [ -f "$SCRIPT_DIR/.env" ]; then
    set -a
    # shellcheck disable=SC1091
    . "$SCRIPT_DIR/.env"
    set +a
fi

export PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}"
exec "$PYTHON_CMD" "$SCRIPT_DIR/autosploit.py" "$@"