#!/usr/bin/env bash
# Raspberry Pi NIDS setup. Installs packages and a Python virtual environment.
# It does NOT change firewall rules, routing, network configuration or sudoers.
#
#   ./scripts/setup.sh            # install system packages (sudo apt) + venv + Python deps
#   ./scripts/setup.sh --no-apt   # skip apt (packages already installed / no sudo)
set -euo pipefail

cd "$(dirname "$0")/.."
PROJECT_DIR="$(pwd)"

if [[ "${1:-}" != "--no-apt" ]]; then
    echo "==> Installing system packages (python3-venv, libpcap, tcpdump for BPF filter compilation)"
    sudo apt-get update
    sudo apt-get install -y python3 python3-venv python3-pip libpcap0.8 tcpdump
fi

echo "==> Creating virtual environment in .venv"
if [[ ! -x .venv/bin/python ]]; then
    python3 -m venv .venv
fi
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt

mkdir -p data logs results

echo "==> Python: $(.venv/bin/python --version) on $(uname -m)"
if [[ -r /proc/device-tree/model ]]; then
    echo "==> Hardware: $(tr -d '\0' < /proc/device-tree/model)"
fi

echo "==> Available network interfaces"
.venv/bin/python main.py --list-interfaces

cat <<MSG

Setup complete. Next steps (run from ${PROJECT_DIR}):
  .venv/bin/python -m pytest -q tests          # automated tests
  .venv/bin/python main.py --demo              # synthetic demo, no privileges
  .venv/bin/python main.py --interface eth0    # live monitoring (capture helper via sudo)
Dashboard: http://127.0.0.1:8080  (remote: ssh -L 8080:127.0.0.1:8080 <user>@<pi-address>)
MSG
