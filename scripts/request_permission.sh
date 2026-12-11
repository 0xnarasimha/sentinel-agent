#!/usr/bin/env bash
# Pop a desktop polkit (pkexec) authorization prompt.
# Usage:
#   scripts/request_permission.sh              # prompt only (approve = exit 0)
#   scripts/request_permission.sh <cmd...>     # prompt, then run cmd as root
# The dashboard's "Request permission" button calls this with no arguments.
set -u
if ! command -v pkexec >/dev/null 2>&1; then
  echo "pkexec not available on this system" >&2
  exit 127
fi
if [ "$#" -eq 0 ]; then
  exec pkexec --disable-environment /bin/true
fi
exec pkexec --disable-environment "$@"
