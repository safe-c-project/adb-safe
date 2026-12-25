#!/bin/bash
# test.sh BUILDDIR [gtest args]: runs adb_test, key_test and incremental_test with a throwaway HOME, since the tests
# and adb itself write to ~/.android. Prints the failures and the totals; the log stays in BUILDDIR.
B=$(cd "$1" && pwd) && shift || exit 2
HOME=$(mktemp -d) && export HOME
trap 'rm -rf "$HOME"' EXIT
mkdir "$HOME/.android"
rc=0
for t in adb_test key_test incremental_test; do
  # A test that hangs or crashes must not look like a pass: perl's alarm keeps the exit status.
  (cd "$B" && perl -e 'alarm 240; exec @ARGV or exit 127' ./$t "$@") > "$B/$t.log" 2>&1
  r=$?
  [ $r = 0 ] || rc=1
  echo "$t exit=$r"
  grep -E '^\[  (FAILED|PASSED|SKIPPED) |tests ran|ERROR: AddressSanitizer|WARNING: ThreadSanitizer|SUMMARY' "$B/$t.log" | grep -v ' ms)$'
done
exit $rc
