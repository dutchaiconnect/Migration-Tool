#!/usr/bin/env bash
# Local development: control plane on http://localhost:8000 with demo (local) storage profiles enabled.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -d .venv ] || python3 -m venv .venv
. .venv/bin/activate
pip install -q -r requirements-dev.txt
export PYTHONPATH="control_plane:agent" SMT_DATA_DIR="${SMT_DATA_DIR:-$PWD/dev-data}" SMT_COOKIE_SECURE=false \
       SMT_BASE_URL=http://localhost:8000 SMT_ALLOW_LOCAL_PROFILES=true
if ! python -m smt list-users 2>/dev/null | grep -q .; then
  python -m smt bootstrap --tenant "Demo Bank" --email admin@example.eu --name "Demo Admin"
fi
echo "Fingerprint to pin in agents: $(python -m smt gen-keys | tail -1)"
exec uvicorn smt.main:app --host 127.0.0.1 --port 8000 --workers 1
