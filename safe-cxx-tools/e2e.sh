#!/bin/bash
# End-to-end test of the adb in build dir $1 against fake_device.ts on loopback. Prints a transcript
# to compare between builds. Uses a temporary HOME and port 5099, with USB, mdns and the emulator
# scan off, so that it never touches a real device or the user's own server.
A=$(cd "$1" && pwd)/adb; D=$(cd "$(dirname "$0")" && pwd); W=$(mktemp -d); PORT=${ADB_E2E_PORT:-5099}
export HOME=$W ANDROID_USER_HOME=$W ADB_MDNS=0 ADB_USB=0 ADB_EMU=0
bun "$D/fake_device.ts" > "$W/port" & FAKE=$!; disown
trap 'perl -e "alarm 10; exec @ARGV" "$A" -P $PORT kill-server 2>/dev/null; kill $FAKE; rm -rf "$W"' EXIT
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$W/port" ] && break; sleep 0.3; done
S=127.0.0.1:$(cat "$W/port")
clean(){ sed -E "s#$W#TMP#g; s#$S#DEVICE#g; s/[0-9.]+ MB\/s.*/RATE/; s/transport_id:[0-9]+/ID/; s/tcp:[0-9]+/tcp:N/g; s/^[0-9]+$/PORT/"; }
run(){ echo "\$ adb $*" | clean; perl -e 'alarm 30; exec @ARGV' "$A" -P $PORT "$@" > "$W/out" 2>&1; rc=$?; head -8 "$W/out" | clean; echo "  rc=$rc"; }
dd if=/dev/urandom of="$W/blob" bs=1024 count=3000 2>/dev/null; : > "$W/empty"

run start-server
run connect "$S"
run devices -l
run get-state
run features
run shell echo hi
run shell fail
run shell -T -x old
perl -e 'alarm 30; exec @ARGV' "$A" -P $PORT shell big 5000000 2>/dev/null | cksum
run push "$W/blob" /data/blob
run push "$W/empty" /data/empty
run pull /data/blob "$W/back"
cmp "$W/blob" "$W/back" && echo "round trip ok"
run pull /data/empty "$W/empty2"
run pull /data/missing "$W/x"
run ls /data
mkdir "$W/dir"; for i in 1 2 3 4 5; do echo "file $i" > "$W/dir/f$i"; done
run push "$W/dir" /data/
run forward tcp:0 tcp:7
P=$("$A" -P $PORT forward tcp:0 tcp:7)
(printf 'echo me'; sleep 1) | nc -w 2 127.0.0.1 "$P"; echo
run forward --list
run forward --remove tcp:$P
run forward --remove-all
run forward --list
for i in 1 2 3 4 5 6 7 8; do "$A" -P $PORT shell par $i 2>/dev/null & done | sort
run disconnect "$S"
run devices
run shell gone
run kill-server
