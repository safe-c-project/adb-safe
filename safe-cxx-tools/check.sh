#!/bin/bash
# check.sh BUILDDIR [-a] [file...]: checks sources with -fsafe-cxx -fsyntax-only, with the flags of
# BUILDDIR/compile_commands.json, and prints distinct errors per source: in the file itself, in
# adb's own headers, and elsewhere. No file: the ones in ported.txt. -a: every adb source.
# The errors go to BUILDDIR/check/<file>.log. Exits 1 if a checked file has an error of its own.
B=$(cd "$1" && pwd) && shift || exit 2
T=$(cd "$(dirname "$0")" && pwd)
A=${ADB_SRC:-$(cd "$T/.." && pwd)}
if [ "$1" = -a ]; then
  set -- $(jq -r '.[].file' "$B/compile_commands.json" | grep "^$A/" | sed "s|^$A/||" | grep -v -E '_test\.cpp|test_utils|/tests/|^build|safe-cxx-tools' | sort -u)
elif [ $# = 0 ]; then
  set -- $(cat "$T/ported.txt")
fi
mkdir -p "$B/check"
one() {
  f=$1 B=$2 A=$3
  cmd=$(jq -r --arg f "$A/$f" '[.[] | select(.file == $f)][0].command // empty' "$B/compile_commands.json")
  [ -n "$cmd" ] || { echo "$f: no compile command"; exit 1; }
  cxx=${cmd%% *}
  log=$B/check/$(echo "$f" | tr / _).log
  args=$(echo "${cmd#* }" | sed -E 's/ -o [^ ]+//; s/ -fsafe-cxx//')
  cd "$B"
  # Bounds are left to hardened libc++, which a -fsafe-cxx build of these files has.
  $cxx $args -fsafe-cxx -fsafe-c-bounds=runtime -isystem "$(dirname "$cxx")/../share/safe-cxx-std" \
    -fsyntax-only -ferror-limit=0 -fno-caret-diagnostics > "$log" 2>&1
  rc=$?
  e=$(grep -E ': (fatal )?error: ' "$log" | sort -u)
  own=$(echo "$e" | grep -c "^$A/$f:")
  hdr=$(echo "$e" | grep "^$A/" | grep -vc "^$A/$f:")
  all=$(echo "$e" | grep -c .)
  printf '%-48s own=%-4s adb-headers=%-4s other=%-4s rc=%s\n' "$f" "$own" "$hdr" "$((all - own - hdr))" "$rc"
  # A crash or a fatal error is not a clean file.
  [ "$own" = 0 ] && ! grep -qE 'fatal error|Stack dump|PLEASE submit' "$log" && [ $rc -le 1 ]
}
export -f one
printf '%s\n' "$@" | xargs -P 5 -I{} bash -c 'one "$@"' _ {} "$B" "$A" | sort
exit ${PIPESTATUS[1]}
