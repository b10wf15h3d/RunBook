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
for tool in nmap httpx-toolkit whatweb wafw00f nikto feroxbuster ffuf testssl nuclei katana; do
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
if command -v shcheck.py >/dev/null 2>&1 || [[ -x "$HOME/.local/bin/shcheck.py" ]]; then
  echo "  found    shcheck.py"
else
  echo "  missing  shcheck.py (install with: pipx install shcheck)"
  command -v pipx >/dev/null 2>&1 || missing+=("pipx")
fi
if (( ${#missing[@]} )); then
  echo
  echo "Install the missing tools with:"
  echo "  sudo apt update && sudo apt install -y ${missing[*]}"
fi

# Optional: let RunBook's Tool check page install missing tools without a password.
# The rule only allows "apt-get update" and "apt-get install -y <package>" for these packages.
RULE=/etc/sudoers.d/runbook-installs
PACKAGES="nmap httpx-toolkit katana whatweb wafw00f testssl.sh nikto nuclei feroxbuster ffuf seclists pipx"
if [[ -t 0 && ! -f $RULE ]]; then
  echo
  echo "RunBook can install missing tools from its Tool check page. This needs a sudo rule that"
  echo "lets $(id -un) run only these commands without a password:"
  echo "  apt-get update"
  echo "  apt-get install -y <one of: $PACKAGES>"
  read -r -p "Add the rule? [y/N] " answer
  if [[ $answer =~ ^[Yy]$ ]]; then
    apt=$(command -v apt-get)
    cmds="$apt update"
    for p in $PACKAGES; do cmds+=", $apt install -y $p"; done
    tmp=$(mktemp)
    echo "$(id -un) ALL=(root) NOPASSWD: $cmds" > "$tmp"
    if sudo visudo -cf "$tmp" >/dev/null; then
      sudo install -m 0440 -o root -g root "$tmp" "$RULE"
      echo "Added $RULE. Remove it any time with: sudo rm $RULE"
    else
      echo "The sudo rule didn't validate, so it wasn't added. Install tools from a terminal instead."
    fi
    rm -f "$tmp"
  fi
fi

echo
echo "Running tests"
.venv/bin/python -m pytest -q

echo
echo "Setup complete. Start RunBook with:  ./run.sh"
