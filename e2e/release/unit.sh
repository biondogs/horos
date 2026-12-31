#!/bin/bash
# All unit tests of a checkout, one process per test file, six at a time. Usage: unit.sh [output dir]
set -u
. "$(dirname "$0")/lib.sh"
out=${1:-$HOROS_OUT/unit}; mkdir -p "$out"; rm -f "$out"/*.txt "$out"/*.rc
out=$(cd "$out" && pwd); export PYTHONPATH="$HOROS_SDK" OUT="$out"
cd "$repo" || exit 2
one() {
  t=$(mktemp -d /tmp/hu.XXXXXX)
  TMPDIR=$t python3 -m unittest "tests.$1" > "$OUT/$1.txt" 2>&1
  echo "$?" > "$OUT/$1.rc"
  rm -rf "$t"
}
export -f one
# shellcheck disable=SC2012
ls -S tests/test_*.py | sed 's#.*/##; s#\.py$##' | xargs -n1 -P6 bash -c 'one "$0"'
files=$(ls tests/test_*.py | wc -l | tr -d ' ')
ran=$(ls "$out"/*.rc | wc -l | tr -d ' ')
bad=$(grep -Lx 0 "$out"/*.rc | sed 's#.*/##; s#\.rc$##' | tr '\n' ' ')
tests=$(sed -nE 's/^Ran ([0-9]+) tests? in.*/\1/p' "$out"/*.txt | paste -sd+ - | bc)
skipped=$(sed -nE 's/.*skipped=([0-9]+).*/\1/p' "$out"/*.txt | paste -sd+ - | bc)
echo "UNIT files $ran/$files tests $tests skipped ${skipped:-0} failing: ${bad:-none}"
[ -z "$bad" ] && [ "$ran" = "$files" ]
