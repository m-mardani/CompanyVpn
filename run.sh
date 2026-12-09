#!/bin/sh
set -eu
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "${COMPANY_CONNECT_PYTHON:-python3}" -B "$project_dir/app.py" "$@"
