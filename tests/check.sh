#!/bin/sh
# Regression check: generate the test captures and run tshark over them
# with the installed plugins.
#
# usage: tests/check.sh [tshark]
#
# Fails if tshark crashes, reports a dissector bug, or if known-good
# decodes are missing, or Follow MOT Stream or Export Objects does not give
# back the MOT objects in mot.pcap and mot_repeat.pcap. To look for memory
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
reject() {
  if grep -qF -- "$2" "$DIR/$1.txt"; then
    echo "FAIL: $1: unexpected \"$2\""; fail=1
  fi
}
# expect_frames capture filter "frame numbers": the frames that match filter
expect_frames() {
  got=$("$TSHARK" -r "$DIR/$1.pcap" -Y "$2" -T fields -e frame.number 2>/dev/null | tr '\n' ' ' | sed 's/ $//')
  if [ "$got" != "$3" ]; then
    echo "FAIL: $1: frames matching \"$2\" are \"$got\", expected \"$3\""; fail=1
  fi
}
# expect_fields capture field "values": one value per frame
expect_fields() {
  got=$("$TSHARK" -r "$DIR/$1.pcap" -T fields -e "$2" 2>/dev/null | tr '\n' ' ' | sed 's/ $//')
  if [ "$got" != "$3" ]; then
    echo "FAIL: $1: $2 is \"$got\", expected \"$3\""; fail=1
  fi
}
for c in normal modee badcrc badtag sdcmisc rscimisc; do
  "$TSHARK" -r "$DIR/$c.pcap" -V > "$DIR/$c.txt" 2>/dev/null
done
"$TSHARK" -r "$DIR/reconfig.pcap" -Y "frame.number==5" -V > "$DIR/reconfig5.txt" 2>/dev/null
"$TSHARK" -r "$DIR/badcrc.pcap" -Y "frame.number==3" -V > "$DIR/badcrc3.txt" 2>/dev/null
expect normal "Type 1: label for service 0: Rádió Ö"
expect normal "Type 8: Date & Time 19/12/2026 (61393) 21:30 (local time offset +1.0 h)"
expect normal "MJD: 61393"
expect normal "Type 10: FAC channel parameters for the next configuration"
expect normal "95000 kHz"
expect normal "text in stream 0: 54585421"
expect normal "MOT directory, transport id 4660, segment 0"
# TS 102 349 rgps: DD + (M + mm/65536)/60, the minutes add whatever the sign
expect normal "Latitude: -32.125000"
expect normal "Longitude: -69.329167"
expect normal "heading: 270"
expect normal "signal strength: -10.500000 dBuV"
expect normal "str0 BER 0.060000 (300/5000)"
expect normal "Pilots 2 offset 5 block exponent -3"
expect normal "Date & Time (fmjd) 2026-12-19 21:30:00.0000 UTC"
expect normal "Info: Hello ü"
expect modee "Robustness: Mode E (4)"
expect modee "Service parameters 2"
expect modee "audio sample rate: 48 kHz (7)"
# mode E: four logical frames per super frame, middle two told apart by
# the toggle flag; mode E labels for the channel parameters
expect_fields modee drm-fac.frame_number "0 1 2 3"
expect modee "Interleaver Depth: 600 ms (0)"
expect modee "MSC Mode: 16-QAM (0)"
expect modee "SDC Mode: 4-QAM, code rate 0.5 (0)"
# mode E FAC: CRC in bits 108-115, then 4 alignment bits (TS 102 820 5.1.3)
expect_fields modee drm-fac.crc_ok "True True True True"
# protection level 1 with 16-QAM in mode E has code rate 0.41
expect modee "Protection (part A): 1 (code rate 0.41)"
# a FAC or SDC with a bad CRC is shown but changes nothing
expect badcrc "Bad FAC CRC"
expect badcrc "Bad SDC CRC"
# frame 3's bad FAC claims a reserved MSC mode; the good SDC next to it is
# still read with the 64-QAM code rates of the last good FAC
expect badcrc3 "Protection (part B): 1 (code rate 0.6)"
reject badcrc "audio in stream 1"
expect_frames badcrc "drm-packet" "1 2 3"
# packet FEC (type 14) holds until the reconfiguration, and a smaller
# multiplex description drops the stream it no longer lists
expect_frames reconfig "drm-packet" "4"
expect reconfig5 "stream 1 (not described by SDC)"
expect reconfig5 "audio in stream 0"
# a tag item running past the end: DRM-DI still decodes the ones before it
expect badtag "DRM Fast Access Channel (FAC)"
expect badtag "xxxx claims 800 bytes, but only 2 are left in the tag packet"
expect badtag "robm is 2 bytes long, expected 1"
# SDC: CA parameters, a zero-length type 10 (transmission ends at the
# reconfiguration) that must not hide the entities after it, xHE-AAC rates
expect sdcmisc "Audio CA: True"
expect sdcmisc "transmission is discontinued at the reconfiguration"
expect sdcmisc "audio sample rate: 9.6 kHz (0)"
expect sdcmisc "Service Descriptor: Warning/Alarm announcement active (30)"
expect_frames sdcmisc "drm-packet" "1"
# packet mode reassembly
expect_frames evil_ci "drm-packet.ci_gap" "1"
expect_frames evil_reasm "len(drm-packet.data_unit) == 211" "1"
# RSCI with long interleaving: the MSC data lags its FAC/SDC by 4 frames
# (TS 102 349 clause 5.3.2), so the audio description holds until frame 7;
# frames 1-3 have no earlier state yet and use the current one
expect_frames rsci_long "drm-msc.str0.audio" "1 2 3 5 6 7"
expect_frames rsci_short "drm-msc.str0.audio" "1 2 3"
# RSCI revision check (TS 102 349 V4.2.1 is revision 5.0), rgps fields
# not available one at a time, rdbv is 16n bits
expect rscimisc "RSCI revision 6.0 is newer than the newest one decoded here (5.x)"
reject normal "is newer than the newest one decoded here"
# RSCI 4.x (TS 102 349 V3.1.1) is decoded as 5.0, with a warning; only
# frame 4 of rscimisc is revision 4
expect rscimisc "RSCI revision 4.0 (TS 102 349 V3.1.1) is decoded as revision 5.0 (V4.2.1)"
expect_frames rscimisc "drm-di.rsci4" "4"
expect_frames rsci_long "drm-di.rsci4" ""
# RSCI before 4.0: decoded as 5.0 with a warning, which before 3.2 also
# mentions the corrected rgps rule
expect_frames rscimisc "drm-di.rsci_old" "5 6"
expect_frames rscimisc "_ws.expert.message contains \"corrected in revision 3.2\"" "6"
expect rscimisc "RSCI revision 3.2 is older than 4.0 and is decoded as 5.0 (TS 102 349 V4.2.1): rafs, reas, rama and mode E items may be shown wrongly"
reject normal "is older than 4.0"
expect rscimisc "Latitude: 47.070805"
expect rscimisc "longitude not available"
expect rscimisc "rdbv is 3 bytes long, expected a multiple of 2"
# MOT: objects are reassembled from their segments, whatever segment the
# capture starts with; a body in directory mode takes its header from the
# last complete directory
"$TSHARK" -r "$DIR/mot.pcap" -V > "$DIR/mot.txt" 2>/dev/null
expect mot "MOT Header, news.txt"
expect mot "Content name: dir ä.txt"
expect mot "Object, transport id 4662, dir ä.txt"
expect_frames mot "mot.body" "4 7 8 10"
# a whole object has an entry of its own at the top level, like a
# reassembled IP datagram; mot.object shows only the frames with one
expect_frames mot "mot.object" "4 7 8 10"
expect_frames mot "mot.object.tid == 4662" "8 10"
expect_frames mot "mot.object.name == \"news.txt\"" "4 7"
if ! grep -q "^Reassembled MOT object, Transport Id: 4661, news.txt, " "$DIR/mot.txt"; then
  echo "FAIL: mot: no top level entry for the reassembled object"; fail=1
fi
expect_frames mot "mot.header.from_directory == 9" "10"
expect_frames mot "mot.tid == 4662" "7 8 9 10"
# Follow MOT Stream: a transport id's header and body, each version once
# however often the carousel repeats it; the same transport id on another
# packet id is a separate object (gen_captures.py writes the expected data)
for pass in "" "-2"; do
  for tid in 4661 4662 2; do
    "$TSHARK" -q -r "$DIR/mot.pcap" $pass -z follow,mot,raw,$tid 2>/dev/null |
      grep -E "$(printf '^\t?[0-9a-f]+$')" | sort > "$DIR/mot_$tid.got"
    if ! cmp -s "$DIR/mot_$tid.got" "$DIR/mot_$tid.expect"; then
      echo "FAIL: mot: follow,mot,raw,$tid $pass is not the object that was sent"; fail=1
    fi
  done
done
# Export Objects, with every data group sent three times: whole objects, a
# transport id used twice, and what there is of an object that is cut off;
# nothing for an object whose start was missed. One pass and two (as in the
# GUI) must agree.
for pass in "" "-2"; do
  "$TSHARK" -q -r "$DIR/mot_repeat.pcap" $pass --export-objects "mot,$DIR/got$pass" > /dev/null 2>&1
  if ! diff -r "$DIR/export" "$DIR/got$pass"; then
    echo "FAIL: mot_repeat: --export-objects mot $pass did not give the files that were sent"; fail=1
  fi
done
"$TSHARK" -q -r "$DIR/mot_repeat.pcap" -z follow,mot,raw,8196 > "$DIR/mot_cut.txt" 2>/dev/null
expect mot_cut "MOT body (incomplete)"
# MOT header parameters, pictures shown by Wireshark's own dissectors, and
# how much of an unfinished object is there
"$TSHARK" -r "$DIR/mot_image.pcap" -V > "$DIR/mot_image.txt" 2>/dev/null
expect mot_image "(TriggerTime), 6 byte value: Dec 23, 2026 07:47:12.345"
expect mot_image "(TriggerTime), 4 byte value: now"
expect mot_image "(VersionNumber), 1 byte value: 34"
expect mot_image "(RetransmissionDistance), 4 byte value: 60.5 s"
expect mot_image "(Expiration), 1 byte value: 0 days 1 h 30 min"
expect mot_image "(Expiration), 4 byte value: never"
expect mot_image "(MimeType), 9 byte value: image/png"
expect mot_image "(CategoryID/SlideID), 2 byte value: category 2, slide 7"
expect mot_image "Parameter 0x25 (ScopeStart)"
expect_frames mot_image "png.ihdr.width == 5" "1"
expect_frames mot_image "image-jfif" "2"
# the broken JPEG must not hide what comes after it in the frame
expect_frames mot_image "mot.object.name == \"broken.jpg\" && mot.tid == 12291" "2"
expect_frames mot_image "mot.object.name == \"late.jpg\"" ""
expect_frames mot_image "mot.segments.received == 3 && mot.segments.total == 4" "4"
"$TSHARK" -r "$DIR/rsci_long.pcap" -V > "$DIR/rsci_long.txt" 2>/dev/null
if grep -q "Malformed" "$DIR/normal.txt" "$DIR/modee.txt" "$DIR/badcrc.txt" "$DIR/sdcmisc.txt" "$DIR/rsci_long.txt" "$DIR/mot.txt"; then
  echo "FAIL: malformed packet in a well-formed capture"; fail=1
fi

[ $fail = 0 ] && echo "all checks passed"
exit $fail
