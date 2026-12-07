#!/usr/bin/env bash
# shellcheck disable=SC2001 # sed is clearer than the parameter expansion for these
# Run the ctest tests that carry a label, one ctest run per test, so that the GitHub Actions log shows each test
# as a collapsible group, with its result line next to it.
#
#   usage (from the build dir): run-ctest-groups.sh <label> [ctest args...]
#
# The verbose output of a test is folded into its group. Outside the group go the result line and, when the test
# failed, the end of its output (where pytest prints the failures) and an error annotation. A failing test does not
# stop the next ones; the exit code is 1 when any of them failed or when the label matches nothing.

label=${1:?usage: run-ctest-groups.sh <label> [ctest args...]}
shift

# ctest -N lists the tests: "  Test #2: pytest-integ-v1.6.23"; tr: a native ctest.exe may end the lines with CRLF
list=$(ctest "$@" -N -L "$label" </dev/null | tr -d '\r' | sed -nE 's/^ *Test +#[0-9]+: (.+)$/\1/p')
if [[ -z "$list" ]]; then
  echo "::error::no test with the label '${label}'"
  exit 1
fi

echo "${label} tests:"
sed 's/^/  /' <<<"$list"

out=$(mktemp)
failed=()
while read -r name; do
  # -R takes a regular expression: match the name exactly
  pattern="^$(sed 's/[][\.*^$+?(){}|]/\\&/g' <<<"$name")\$"

  echo "::group::${name}"
  # stdin from /dev/null: the test must not read the rest of the list
  ctest "$@" -R "$pattern" -VV --no-compress-output </dev/null 2>&1 | tee "$out"
  rc=${PIPESTATUS[0]}
  echo "::endgroup::"

  # "1/1 Test  #2: pytest-integ-v1.6.23 ......   Passed   20.76 sec"
  grep -E '^[0-9]+/[0-9]+ +Test +#' "$out" | tr -d '\r' | sed -E 's|^[0-9]+/[0-9]+ +||'
  if [[ $rc -ne 0 ]]; then
    failed+=("$name")
    echo "::error title=${name}::ctest exited with ${rc}, the output of the test is in the group above"
    echo "---- end of the output of ${name}"
    # up to the result line: what follows it is the ctest summary
    sed -n '/^[0-9]*\/[0-9]* *Test *#/q;p' "$out" | tail -n 100 | tr -d '\r'
    echo "----"
  fi
done <<<"$list"
rm -f "$out"

if [[ ${#failed[@]} -gt 0 ]]; then
  echo "::error::failed ${label} tests: ${failed[*]}"
  exit 1
fi
