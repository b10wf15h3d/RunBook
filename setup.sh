#!/usr/bin/env bash
# One-command setup for RunBook on Kali Linux. Safe to run again.
# Run with: bash setup.sh
set -euo pipefail
cd "$(dirname "$0")"
chmod +x run.sh tests/fakebin/* 2>/dev/null || true

if [[ $EUID -eq 0 ]]; then
  echo "Run this as your normal user, not root. RunBook and the tools it starts should not run as root."
  exit 1
fi

python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
  || { echo "RunBook needs Python 3.11 or newer."; exit 1; }

echo "Creating virtual environment in .venv"
python3 -m venv .venv
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -r requirements-dev.txt

if [[ ! -f config.toml ]]; then
  cp config.example.toml config.toml
  echo "Created config.toml"
fi

echo
echo "Checking tools:"
missing=()
for tool in nmap whatweb nikto feroxbuster ffuf testssl nuclei katana; do
  if command -v "$tool" >/dev/null 2>&1; then
    echo "  found    $tool"
  else
    echo "  missing  $tool"
    [[ $tool == testssl ]] && missing+=("testssl.sh") || missing+=("$tool")
  fi
done
if [[ ! -d /usr/share/seclists ]]; then
  echo "  missing  seclists (wordlists for Feroxbuster)"
  missing+=("seclists")
fi
if (( ${#missing[@]} )); then
  echo
  echo "Install the missing tools with:"
  echo "  sudo apt update && sudo apt install -y ${missing[*]}"
fi

echo
echo "Running tests"
.venv/bin/python -m pytest -q

echo
echo "Setup complete. Start RunBook with:  ./run.sh"
