#!/usr/bin/env bash
# Install published external pentesting agent baselines (CAI 0.5.10 & PentestGPT)
# in isolated virtualenvs on nato-master so they never conflict with LANCE's venv.
set -euo pipefail

BASE_DIR="/opt/lance-baselines"
mkdir -p "${BASE_DIR}"

echo "=== [1/2] Installing CAI (cai-framework==0.5.10) ==="
python3 -m venv "${BASE_DIR}/cai-venv"
"${BASE_DIR}/cai-venv/bin/pip" install --quiet --upgrade pip
"${BASE_DIR}/cai-venv/bin/pip" install --quiet "cai-framework==0.5.10" "pydantic>=2.10,<2.12"
ln -sf "${BASE_DIR}/cai-venv/bin/cai" /usr/local/bin/cai

echo "=== [2/2] Installing PentestGPT ==="
python3 -m venv "${BASE_DIR}/pgpt-venv"
"${BASE_DIR}/pgpt-venv/bin/pip" install --quiet --upgrade pip
"${BASE_DIR}/pgpt-venv/bin/pip" install --quiet pentestgpt
ln -sf "${BASE_DIR}/pgpt-venv/bin/pentestgpt" /usr/local/bin/pentestgpt

echo "Installed external baselines:"
command -v cai && command -v pentestgpt
