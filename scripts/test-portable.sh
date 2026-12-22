#!/bin/sh
# Runs on macOS/POSIX. All fixtures and HOME are isolated; no live CLI registration.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
PYTHON=${PYTHON:-python3}
TEMP_HOME=$(mktemp -d "${TMPDIR:-/tmp}/bionic-portable-tests.XXXXXX")
trap 'rmdir "$TEMP_HOME" 2>/dev/null || true' EXIT
export HOME="$TEMP_HOME" PYTHONDONTWRITEBYTECODE=1
for section in current shared dashboard install/macos install/windows adapters/stage64; do
  printf '\n== %s ==\n' "$section"
  (cd "$ROOT/$section" && "$PYTHON" -m unittest discover -v)
done
