#!/usr/bin/env bash
# RunBook setup for Kali Linux (and other Debian-based systems). Safe to run again at any time.
#
#   bash setup.sh                 install everything, asking before installing tools
#   bash setup.sh --yes           don't ask: install all missing tools
#   bash setup.sh --no-tools      only set up RunBook itself, not the testing tools
#   bash setup.sh --skip-tests    don't run the quick check at the end
#   bash setup.sh --tests         run the whole test suite at the end (a few minutes)
#   bash setup.sh --sudo-rule     add the Tool check install rule without asking (see below)
#   bash setup.sh --sudo-nmap     also let nmap run as root without a password, which amounts to full root
#   bash setup.sh --nmap-caps     give nmap raw socket capabilities without asking (for UDP and SYN scans)
#
# What it does, on a fresh Kali build:
#   1. Installs what RunBook needs from apt: Python 3 with venv support.
#   2. Creates (or repairs) the .venv virtual environment and installs RunBook's Python packages.
#   3. Creates config.toml from config.example.toml if there isn't one.
#   4. Installs any missing testing tools from apt, shcheck and droopescan with pipx, and Nuclei's templates.
#   5. Optionally gives nmap raw socket capabilities, so UDP and SYN scans run without sudo.
#   6. Optionally adds a sudo rule so the Tool check page can install tools later.
#   7. Checks that RunBook starts and its tools load (or runs the whole test suite, with --tests).
set -uo pipefail
cd "$(dirname "$0")"

ASSUME_YES=0; INSTALL_TOOLS=1; RUN_TESTS=quick; SUDO_RULE=ask; SUDO_NMAP=ask; NMAP_CAPS=ask
for arg in "$@"; do
  case $arg in
    -y|--yes) ASSUME_YES=1 ;;
    --no-tools) INSTALL_TOOLS=0 ;;
    --skip-tests) RUN_TESTS=no ;;
    --tests) RUN_TESTS=all ;;
    --sudo-rule) SUDO_RULE=yes ;;
    --sudo-nmap) SUDO_RULE=yes; SUDO_NMAP=yes ;;
    --nmap-caps) NMAP_CAPS=yes ;;
    -h|--help) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $arg (see bash setup.sh --help)"; exit 2 ;;
  esac
done

# --- output helpers ----------------------------------------------------------------
if [[ -t 1 ]]; then BOLD=$'\e[1m'; GREEN=$'\e[32m'; YELLOW=$'\e[33m'; RED=$'\e[31m'; RESET=$'\e[0m'
else BOLD=""; GREEN=""; YELLOW=""; RED=""; RESET=""; fi
step()  { echo; echo "${BOLD}== $* ==${RESET}"; }
ok()    { echo "  ${GREEN}ok${RESET}       $*"; }
warn()  { echo "  ${YELLOW}warning${RESET}  $*"; WARNINGS+=("$*"); }
fail()  { echo; echo "${RED}Setup stopped:${RESET} $*"; exit 1; }
WARNINGS=()
TOOLS_MISSING=0

confirm() {   # confirm "question" -> 0 for yes. Default yes; --yes answers yes; no terminal answers yes.
  (( ASSUME_YES )) && return 0
  [[ -t 0 ]] || return 0
  local answer; read -r -p "$1 [Y/n] " answer
  [[ -z $answer || $answer =~ ^[Yy] ]]
}

APT_UPDATED=0
apt_install() {   # apt_install pkg... : installs with sudo, updating the package lists once
  (( APT_UPDATED )) || { sudo apt-get -o DPkg::Lock::Timeout=300 update || return 1; APT_UPDATED=1; }
  sudo env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y "$@"
}
apt_available() { apt-cache show "$1" >/dev/null 2>&1; }

# --- 0. preflight --------------------------------------------------------------------
step "Checking the system"
[[ $EUID -ne 0 ]] || fail "Run this as your normal user, not root (sudo is used where needed).
RunBook and the tools it starts shouldn't run as root."
command -v apt-get >/dev/null || fail "This script needs apt (Kali, Debian or Ubuntu)."
if [[ -r /etc/os-release ]]; then
  . /etc/os-release
  [[ ${ID:-} == kali ]] && ok "${PRETTY_NAME:-Kali Linux}" || warn "Not Kali (${PRETTY_NAME:-unknown}). Some tools may not be available from apt."
fi
# With --no-tools, sudo is only used if Python's venv support is missing or another option asks for it.
if (( INSTALL_TOOLS )); then
  command -v sudo >/dev/null || fail "sudo isn't installed. As root, run: apt-get install -y sudo, and add $(id -un) to the sudo group."
  echo "  sudo may ask for your password to install packages."
  sudo -v || fail "sudo didn't work for $(id -un). Check that your user can use sudo."
fi

# --- 1. Python ------------------------------------------------------------------------
step "Python"
need=()
command -v python3 >/dev/null || need+=(python3)
if command -v python3 >/dev/null; then
  # A fresh Kali has Python but not its venv support (ensurepip), which is a separate package.
  python3 -c 'import ensurepip, venv' 2>/dev/null || need+=(python3-venv)
fi
if (( ${#need[@]} )); then
  echo "  installing ${need[*]}"
  if ! apt_install "${need[@]}"; then
    # Fall back to the version-specific package name, e.g. python3.14-venv
    ver=$(python3 -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")' 2>/dev/null || true)
    [[ -n $ver ]] && apt_install "python$ver-venv" || fail "Couldn't install Python's venv support. Try: sudo apt install python3-venv"
  fi
fi
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
  || fail "RunBook needs Python 3.11 or newer; this system has $(python3 --version 2>&1)."
python3 -c 'import ensurepip, venv' 2>/dev/null || fail "Python's venv support still isn't available. Try: sudo apt install python3-venv"
ok "$(python3 --version) with venv support"

# --- 2. Virtual environment and Python packages ----------------------------------------------
step "RunBook's Python packages"
if [[ -d .venv ]] && ! .venv/bin/python -m pip --version >/dev/null 2>&1; then
  echo "  removing a broken .venv left by an earlier attempt"
  rm -rf .venv
fi
if [[ ! -d .venv ]]; then
  python3 -m venv .venv || fail "Couldn't create the virtual environment in .venv."
  ok "created .venv"
fi
# What's installed is recorded in .venv, so running setup again doesn't fetch it all again. Another Python version
# or a change to either file installs it afresh.
wanted=$({ .venv/bin/python --version; cat requirements.txt requirements-dev.txt; } 2>&1 | sha256sum | cut -d' ' -f1)
if [[ $(cat .venv/.runbook-packages 2>/dev/null) == "$wanted" ]] && .venv/bin/python -c 'import fastapi, pytest, sqlmodel, uvicorn' 2>/dev/null; then
  ok "already installed"
else
  .venv/bin/python -m pip install --quiet --upgrade pip || warn "Couldn't upgrade pip; continuing with the installed version."
  .venv/bin/python -m pip install --quiet -r requirements-dev.txt \
    || fail "Couldn't install RunBook's Python packages. Check your internet connection, then run bash setup.sh again."
  echo "$wanted" > .venv/.runbook-packages
  ok "installed from requirements-dev.txt"
fi

# Git already stores these as executable; this repairs a copy that lost the bit. Files starting with _
# are helpers, not tools: changing their mode would show as a local edit and block git pull.
chmod +x run.sh 2>/dev/null || true
for tool in tests/fakebin/*; do
  [[ $(basename "$tool") == _* ]] || chmod +x "$tool" 2>/dev/null || true
done
if [[ ! -f config.toml ]]; then
  cp config.example.toml config.toml
  ok "created config.toml"
else
  ok "config.toml already exists"
fi

# --- 3. Testing tools -------------------------------------------------------------------------
step "Testing tools"
# command:package pairs. "dir:" entries are checked as folders.
TOOLS=(
  nmap:nmap httpx-toolkit:httpx-toolkit katana:katana whatweb:whatweb wafw00f:wafw00f
  testssl:testssl.sh nikto:nikto nuclei:nuclei feroxbuster:feroxbuster ffuf:ffuf
  ssh-audit:ssh-audit dig:bind9-dnsutils chromium:chromium wpscan:wpscan joomscan:joomscan
  subfinder:subfinder snmp-check:snmpcheck enum4linux-ng:enum4linux-ng nxc:netexec
  ike-scan:ike-scan dnsrecon:dnsrecon rsync:rsync
  dir:/usr/share/seclists:seclists pipx:pipx
)
missing=()
for entry in "${TOOLS[@]}"; do
  if [[ $entry == dir:* ]]; then
    rest=${entry#dir:}; path=${rest%%:*}; pkg=${rest##*:}
    [[ -d $path ]] && ok "$pkg" || missing+=("$pkg")
  else
    cmd=${entry%%:*}; pkg=${entry##*:}
    command -v "$cmd" >/dev/null && ok "$pkg" || missing+=("$pkg")
  fi
done

if (( ${#missing[@]} )); then
  echo "  missing: ${missing[*]}"
  if (( INSTALL_TOOLS )) && confirm "Install the missing tools with apt now?"; then
    (( APT_UPDATED )) || { sudo apt-get -o DPkg::Lock::Timeout=300 update && APT_UPDATED=1; }
    available=(); unavailable=()
    for pkg in "${missing[@]}"; do apt_available "$pkg" && available+=("$pkg") || unavailable+=("$pkg"); done
    if (( ${#available[@]} )); then
      if apt_install "${available[@]}"; then ok "installed ${available[*]}"
      else warn "apt couldn't install: ${available[*]}"; TOOLS_MISSING=1; fi
    fi
    if (( ${#unavailable[@]} )); then
      warn "not available from your apt sources: ${unavailable[*]}. On Kali, check /etc/apt/sources.list uses kali-rolling."
      TOOLS_MISSING=1
    fi
  else
    warn "tools not installed: ${missing[*]}. Install later with: sudo apt install -y ${missing[*]}"; TOOLS_MISSING=1
  fi
fi

# shcheck isn't packaged for Kali; it's installed per user with pipx into ~/.local/bin.
if command -v shcheck.py >/dev/null || [[ -x "$HOME/.local/bin/shcheck.py" ]]; then
  ok "shcheck"
elif (( INSTALL_TOOLS )) && command -v pipx >/dev/null; then
  # RunBook adds ~/.local/bin to its own PATH, so pipx's note about PATH doesn't apply; only show output on failure.
  if out=$(pipx install shcheck 2>&1); then ok "installed shcheck with pipx"
  else echo "$out" | tail -5; warn "pipx couldn't install shcheck. Try: pipx install shcheck"; TOOLS_MISSING=1; fi
else
  warn "shcheck not installed. Install pipx, then run: pipx install shcheck"; TOOLS_MISSING=1
fi

# droopescan isn't packaged for Kali either. Its last release needs two packages Python 3.12 dropped
# (imp and distutils), which pipx adds to its own environment.
DROOPE_FIX="zombie-imp setuptools"
if command -v droopescan >/dev/null || [[ -x "$HOME/.local/bin/droopescan" ]]; then
  ok "droopescan"
elif (( INSTALL_TOOLS )) && command -v pipx >/dev/null; then
  if out=$(pipx install droopescan 2>&1 && pipx inject droopescan $DROOPE_FIX 2>&1); then ok "installed droopescan with pipx"
  else echo "$out" | tail -5; warn "pipx couldn't install droopescan. Try: pipx install droopescan && pipx inject droopescan $DROOPE_FIX"; TOOLS_MISSING=1; fi
else
  warn "droopescan not installed. Install pipx, then run: pipx install droopescan && pipx inject droopescan $DROOPE_FIX"; TOOLS_MISSING=1
fi

# Nuclei needs its templates before its first scan. RunBook runs Nuclei with update checks off.
if command -v nuclei >/dev/null; then
  # The checksum list is one of the last files in the download, so a folder without it was cut short.
  if [[ -s "$HOME/nuclei-templates/templates-checksum.txt" || -s "$HOME/.local/nuclei-templates/templates-checksum.txt" ]]; then
    ok "nuclei templates"
  elif (( INSTALL_TOOLS )); then
    echo "  downloading nuclei templates"
    nuclei -update-templates -silent >/dev/null 2>&1 && ok "nuclei templates" \
      || warn "couldn't download nuclei templates. Run: nuclei -update-templates"
  fi
fi

# --- 4. Optional: nmap capabilities for UDP and SYN scans -----------------------------------------
# UDP (-sU) and SYN (-sS) scans need raw sockets. Instead of running scans with sudo, nmap itself is
# given only the network capabilities it needs; RunBook then adds --privileged to those scans.
# Updating nmap replaces the file and removes them: run this again, or use Set capabilities in Tool check.
CAPS="cap_net_raw,cap_net_admin,cap_net_bind_service+eip"
SETCAP=/usr/sbin/setcap; [[ -x $SETCAP ]] || SETCAP=$(command -v setcap || echo /usr/sbin/setcap)
NMAP_CMD=$(command -v nmap >/dev/null && readlink -f "$(command -v nmap)" || true)
# Kali's /usr/bin/nmap is a script that starts /usr/lib/nmap/nmap. Capabilities go on the program itself.
NMAP_BIN=$NMAP_CMD
if [[ -n $NMAP_CMD && $(head -c 2 "$NMAP_CMD" | tr -d '\0') == '#!' ]]; then
  while read -r program; do
    program=$(readlink -f "$program")
    [[ -x $program && $program != "$NMAP_CMD" ]] && { NMAP_BIN=$program; break; }
  done < <(tail -n +2 "$NMAP_CMD" | grep -aoE '/[A-Za-z0-9_./+-]*/nmap\b')
fi
# Tried rather than looked up: where the capabilities are kept differs between systems. It scans one local port.
raw_scans_work() { timeout 20 nmap --privileged -sU -Pn -n -p 9 127.0.0.1 >/dev/null 2>&1; }
if [[ -n $NMAP_BIN ]] && (( EUID != 0 )); then
  step "Nmap UDP and SYN scans"
  if raw_scans_work; then
    ok "nmap can already run them"
  else
    set_caps=0
    if [[ $NMAP_CAPS == yes ]]; then
      set_caps=1
    elif [[ -t 0 ]] && (( ! ASSUME_YES )); then
      echo "  RunBook's Nmap UDP panel and SYN scans need raw socket access. Rather than running scans with"
      echo "  sudo, nmap can be given just the network capabilities it needs:"
      echo "    sudo setcap $CAPS $NMAP_BIN"
      echo "  Any user on this machine could then send raw packets with nmap. It doesn't give root."
      read -r -p "  Set nmap's capabilities? [y/N] " answer
      [[ $answer =~ ^[Yy]$ ]] && set_caps=1
    fi
    if (( set_caps )); then
      [[ -x $SETCAP ]] || apt_install libcap2-bin      # has setcap; a minimal system may not
      if sudo "$SETCAP" "$CAPS" "$NMAP_BIN" && raw_scans_work; then ok "nmap capabilities set ($NMAP_BIN)"
      else warn "couldn't set nmap's capabilities. Try: sudo setcap $CAPS $NMAP_BIN"; fi
    else
      warn "nmap can't open raw sockets: Nmap UDP and SYN scans won't run. Set them later from Tool check or with: bash setup.sh --nmap-caps"
    fi
  fi
fi

# --- 5. Optional sudo rule for the Tool check page ----------------------------------------------
RULE=/etc/sudoers.d/runbook-installs
PACKAGES="nmap httpx-toolkit katana whatweb wafw00f testssl.sh nikto nuclei feroxbuster ffuf ssh-audit bind9-dnsutils chromium seclists pipx wpscan joomscan subfinder snmpcheck enum4linux-ng netexec ike-scan dnsrecon rsync"
rule_state=missing
rule_text=""
manage_rule=1
# With --no-tools the rule is left alone unless an option asks for it: reading it needs sudo.
(( INSTALL_TOOLS )) || [[ $SUDO_RULE == yes ]] || manage_rule=0
if (( manage_rule )) && [[ -f $RULE ]]; then
  rule_state=current
  rule_text=$(sudo cat "$RULE" 2>/dev/null)
  # A rule added by an older RunBook doesn't cover tools added since. The file is readable only by root.
  for p in $PACKAGES; do
    grep -qE -- "install -y $p(,|\$)" <<<"$rule_text" || rule_state=outdated
  done
  if [[ -n $NMAP_BIN ]]; then
    grep -qF -- "setcap ${CAPS//,/\\,} $NMAP_BIN" <<<"$rule_text" || rule_state=outdated
  fi
  [[ $rule_state == current ]] && ok "sudo rule for Tool check installs ($RULE)"
fi
# Does the rule already let nmap itself run as root (with any options)?
has_nmap=0
[[ -n $NMAP_CMD ]] && grep -qE -- "(NOPASSWD:|,) *$NMAP_CMD(,|\$)" <<<"$rule_text" && has_nmap=1
write_rule=0
(( manage_rule )) && [[ $rule_state != current ]] && write_rule=1
# An explicit option changes a rule that is otherwise up to date: --sudo-rule takes nmap out, --sudo-nmap adds it.
if [[ $SUDO_RULE == yes && $rule_state == current ]]; then
  [[ $SUDO_NMAP == yes && $has_nmap == 0 ]] && write_rule=1
  [[ $SUDO_NMAP != yes && $has_nmap == 1 ]] && write_rule=1
fi
rule_written=0
if (( write_rule )); then
  if [[ $rule_state == missing ]]; then verb=Add; done_word=added; else verb=Update; done_word=updated; fi
  add_rule=0; add_nmap=0
  if [[ $SUDO_RULE == yes ]]; then
    add_rule=1
    [[ $SUDO_NMAP == yes ]] && add_nmap=1
  elif [[ -t 0 ]] && (( ! ASSUME_YES )); then
    step "Installing tools from RunBook (optional)"
    if [[ $rule_state == outdated ]]; then
      echo "  Your sudo rule for the Tool check page was added by an older RunBook and doesn't cover the"
      echo "  newer tools. Updating it lets $(id -un) run only these commands without a password:"
    else
      echo "  RunBook's Tool check page can install missing tools for you. That needs a sudo rule"
      echo "  letting $(id -un) run only these commands without a password:"
    fi
    echo "    apt-get update"
    echo "    apt-get install -y <one of: $PACKAGES>"
    [[ -n $NMAP_BIN ]] && echo "    setcap $CAPS $NMAP_BIN   (to restore nmap's capabilities after an update)"
    read -r -p "  $verb the rule? [y/N] " answer
    [[ $answer =~ ^[Yy]$ ]] && add_rule=1
    if (( add_rule )) && [[ -n $NMAP_BIN ]]; then
      echo
      echo "  A separate choice. When nmap's capabilities aren't set, RunBook can run UDP and SYN scans through"
      echo "  sudo instead. That needs nmap in the rule with any options, and nmap can run scripts, so it is the"
      echo "  same as giving $(id -un), and anything running as $(id -un), full root access without a password."
      echo "  Setting nmap's capabilities does those scans without it."
      read -r -p "  Let nmap run as root without a password? [y/N] " answer
      [[ $answer =~ ^[Yy]$ ]] && add_nmap=1
    fi
  elif [[ $rule_state == outdated ]]; then
    warn "$RULE doesn't cover the newer tools. Run: bash setup.sh --sudo-rule"
  fi
  if (( add_rule )); then
    apt=$(command -v apt-get)
    cmds="$apt update"
    for p in $PACKAGES; do cmds+=", $apt install -y $p"; done
    # Commas inside a command's arguments must be escaped in sudoers.
    [[ -n $NMAP_BIN ]] && cmds+=", $SETCAP ${CAPS//,/\\,} $NMAP_BIN"
    # sudo nmap, the fallback for UDP and SYN scans, only when asked for: it amounts to full root.
    (( add_nmap )) && [[ -n $NMAP_CMD ]] && cmds+=", $NMAP_CMD"
    tmp=$(mktemp)
    echo "$(id -un) ALL=(root) NOPASSWD: $cmds" > "$tmp"
    if sudo visudo -cf "$tmp" >/dev/null; then
      sudo install -m 0440 -o root -g root "$tmp" "$RULE"
      ok "$done_word $RULE (remove it any time with: sudo rm $RULE)"
      rule_written=1
      (( has_nmap && ! add_nmap )) && warn "nmap was taken out of the sudo rule. UDP and SYN scans now need its capabilities (bash setup.sh --nmap-caps)"
    else
      warn "the sudo rule didn't validate, so it wasn't changed"
    fi
    rm -f "$tmp"
  fi
fi
if (( has_nmap && ! rule_written )) && [[ $SUDO_NMAP != yes ]]; then
  warn "$RULE lets nmap run as root without a password, which amounts to full root access. Take it out with: bash setup.sh --sudo-rule"
fi

# --- 6. Tests --------------------------------------------------------------------------------
if [[ $RUN_TESTS == quick ]]; then
  step "Checking RunBook"
  .venv/bin/python -m pytest -q tests/test_scope.py tests/test_smoke.py \
    || fail "RunBook didn't pass its quick check. Please report the output above. For the whole suite: bash setup.sh --tests"
elif [[ $RUN_TESTS == all ]]; then
  step "Running RunBook's tests"
  echo "  (these use stand-in tools, so they don't touch the network or any target)"
  .venv/bin/python -m pytest -q || fail "Some tests failed. RunBook may still start, but please report the output above."
fi

# --- summary --------------------------------------------------------------------------------
step "Done"
if (( ${#WARNINGS[@]} )); then
  echo "  Setup finished with ${#WARNINGS[@]} warning(s):"
  for w in "${WARNINGS[@]}"; do echo "    - $w"; done
  (( TOOLS_MISSING )) && echo "  RunBook works without the missing tools; their panels show a warning until they're installed."
fi
echo "  Start RunBook with:  ./run.sh"
echo "  Then, from your laptop:  ssh -L 8000:127.0.0.1:8000 $(id -un)@<this machine>  and open http://localhost:8000"
