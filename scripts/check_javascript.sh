#!/usr/bin/env bash
# Check the syntax of the JavaScript files named on the command line, or of all our own.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [ "$#" -eq 0 ]; then
  own="$(git ls-files '*.js' '*.mjs' ':!static/vendor')"
  IFS=$'\n'
  # shellcheck disable=SC2086  # one argument per line
  set -- $own
  [ "$#" -gt 0 ] || { echo "Found no JavaScript files." >&2; exit 1; }
fi
failed=0
for file in "$@"; do
  node --check "$file" || failed=1
done
echo "Checked $# JavaScript files."
exit "$failed"
