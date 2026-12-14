#!/bin/sh
set -eu
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
interpreter=${COMPANY_CONNECT_PYTHON:-}
if [ -z "$interpreter" ] && [ -x "$project_dir/.venv/bin/python" ]; then
    interpreter="$project_dir/.venv/bin/python"
fi
exec "${interpreter:-python3}" -B "$project_dir/app.py" "$@"
