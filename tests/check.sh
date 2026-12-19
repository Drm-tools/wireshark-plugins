#!/bin/sh
# Regression check: generate the test captures and run tshark over them
# with the installed plugins.
#
# usage: tests/check.sh [tshark]
#
# Fails if tshark crashes, reports a dissector bug, or if known-good
# decodes in normal.pcap / modee.pcap are missing. To look for memory
# errors, build the plugins with -fsanitize=address, then run with
# LD_PRELOAD=$(gcc -print-file-name=libasan.so) and
# WIRESHARK_DEBUG_WMEM_OVERRIDE=simple.
set -u
TSHARK=${1:-tshark}
DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT
python3 -I "$(dirname "$0")/gen_captures.py" "$DIR" || exit 1
fail=0

for f in "$DIR"/*.pcap; do
  for pass in "" "-2"; do
    if ! "$TSHARK" -r "$f" $pass -V > "$DIR/out.txt" 2> "$DIR/err.txt"; then
      echo "FAIL: tshark exited with an error on $(basename "$f") $pass"; fail=1
    fi
    if grep -q "Dissector bug" "$DIR/out.txt"; then
      echo "FAIL: dissector bug in $(basename "$f") $pass"; fail=1
    fi
  done
done

expect() {
  if ! grep -qF -- "$2" "$DIR/$1.txt"; then
    echo "FAIL: $1: missing \"$2\""; fail=1
  fi
}
"$TSHARK" -r "$DIR/normal.pcap" -V > "$DIR/normal.txt" 2>/dev/null
"$TSHARK" -r "$DIR/modee.pcap" -V > "$DIR/modee.txt" 2>/dev/null
expect normal "Type 1: label for service 0: Rádió Ö"
expect normal "Type 8: Date & Time 19/12/2026 (61393) 21:30 (local time offset +1.0 h)"
expect normal "MJD: 61393"
expect normal "Type 10: FAC channel parameters for the next configuration"
expect normal "95000 kHz"
expect normal "text in stream 0: 54585421"
expect normal "MOT directory, transport id 4660, segment 0"
expect normal "Latitude: -33.875000"
expect normal "heading: 270"
expect normal "signal strength: -10.500000 dBuV"
expect normal "str0 BER 0.060000 (300/5000)"
expect normal "Pilots 2 offset 5 block exponent -3"
expect normal "Date & Time (fmjd) 2026-12-19 21:30:00.0000 UTC"
expect normal "Info: Hello ü"
expect modee "Robustness: Mode E (4)"
expect modee "Service parameters 2"
expect modee "audio sample rate: 48 kHz (7)"
if grep -q "Malformed" "$DIR/normal.txt" "$DIR/modee.txt"; then
  echo "FAIL: malformed packet in a well-formed capture"; fail=1
fi

[ $fail = 0 ] && echo "all checks passed"
exit $fail
