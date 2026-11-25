#!/usr/bin/env sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$SCRIPT_DIR"

if ! command -v python3 >/dev/null 2>&1; then
    echo "[!] python3 is required but was not found in PATH." >&2
    exit 1
fi

if ! command -v nmap >/dev/null 2>&1; then
    echo "[!] Warning: nmap was not found in PATH. Install nmap before running live scans." >&2
fi

VENV_DIR="$SCRIPT_DIR/.venv"
if [ ! -d "$VENV_DIR" ]; then
    echo "[+] Creating virtual environment at $VENV_DIR..."
    python3 -m venv "$VENV_DIR"
fi

PY_BIN="$VENV_DIR/bin/python"
PIP_BIN="$VENV_DIR/bin/pip"

echo "[+] Upgrading pip, setuptools, and wheel..."
"$PY_BIN" -m pip install --upgrade pip setuptools wheel

echo "[+] Installing project dependencies..."
"$PIP_BIN" install -r "$SCRIPT_DIR/requirements.txt"

echo "[+] Installing autosploit_v2 in editable mode..."
"$PIP_BIN" install --no-build-isolation --no-deps -e "$SCRIPT_DIR"

if [ ! -f "$SCRIPT_DIR/.env" ] && [ -f "$SCRIPT_DIR/.env.example" ]; then
    echo "[+] Creating .env from .env.example..."
    cp "$SCRIPT_DIR/.env.example" "$SCRIPT_DIR/.env"
    echo "[i] Populate SHODAN_API_KEY and NVD_API_KEY in $SCRIPT_DIR/.env before running live enrichment."
fi

chmod +x "$SCRIPT_DIR/install.sh"
if [ -f "$SCRIPT_DIR/start.sh" ]; then
    chmod +x "$SCRIPT_DIR/start.sh"
fi

echo "[+] Setup complete."