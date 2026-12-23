# wireshark-plugins

DRM and MOT dissectors for [Wireshark](https://www.wireshark.org/), originally
written for Ethereal by Julian Cable (British Broadcasting Corporation) and
ported to the modern Wireshark 4.x plugin API.

## What's inside

| Module | Protocols | References |
|---|---|---|
| `mdi/` → `drm-di` plugin | DRM MDI/DI, FAC, SDC (data entities 0–12 and 14), MSC streams 0–3, DRM packet mode, RSCI | ETSI TS 102 820 V4.1.1 (MDI), ETSI ES 201 980 (DRM), ETSI TS 102 349 V4.2.1 (RSCI, protocol revision 5.0) |
| `mot/` → `mot` plugin | MOT (Multimedia Object Transfer) data groups, directory, segmentation | ETSI EN 301 234 / DAB MOT |

These plugins dissect the **payload** of the ETSI Distribution & Communication
Protocol. The DCP transport itself (AF/PFT layers, fragment reassembly and
Reed-Solomon FEC) is already part of Wireshark's main tree
(`epan/dissectors/packet-dcp-etsi.c`, ETSI TS 102 821). The `drm-di` plugin
takes over DCP-AF payload type `T` (the `dcp-af.pt` table): it runs
Wireshark's own DCP-TPL dissector and then, when the `*ptr` tag says `DMDI`
or `RSCI`, dissects the whole tag packet. (The in-tree `dcp-tpl.ptr` table is
keyed by individual tag names, not by the `*ptr` protocol type, so it cannot
be used for this.) The full decode chain is:

```
UDP → DCP-PFT → DCP-AF → DCP-TPL → DRM-DI → FAC / SDC / MSC → packet mode → MOT
      (in-tree Wireshark)              (these plugins)
```

The MOT plugin attaches heuristically to the `drm-packet-mode` table exposed
by the DRM packet mode dissector, and only claims data units that are MOT
data groups with a good CRC. It therefore needs the `drm-di` plugin; on its
own it loads but does nothing.

What the FAC and SDC signal (robustness mode, MSC mode, which streams are
audio or packet mode, packet lengths) is remembered per conversation and
used to decode later frames. Only FAC and SDC blocks with a good CRC change
it, and the stream descriptions are dropped when the FAC reconfiguration
index counts down to 0 or the SDC multiplex description (type 0) changes.

Other dissectors can hook into the MSC through the heuristic lists
`drm-msc` (any stream), `drm-msc.audio`, `drm-msc.text` and `drm-msc.data`.
Each is called with a `drm_msc_ctx_t *` (see `mdi/drm-data.h`) as its data
argument, giving the stream number and what the SDC said about it. The
`drm-packet-mode` list gets the same, with `packet_id` set to the packet id
of the data unit (it is -1 everywhere else).

## Reassembled MOT objects

The frame that completes an object has an entry **Reassembled MOT object**
at the top level of the packet details, much as a reassembled IP datagram
has: transport id, name, size, the list of segments with links to their
frames, the MOT header and the whole body. The body also has its own tab
in the packet bytes, "Reassembled MOT object" and the transport id.

| Display filter | Shows |
|---|---|
| `mot.object` | only frames in which an object was completed |
| `mot.object.tid == 56878` | the same, for one transport id |
| `mot.object.name == "bce.jpg"` | the same, by name |

JPEG, PNG and GIF bodies are decoded by Wireshark's own dissectors, inside
the entry, so filters such as `image-jfif` work. The format is taken from
the MimeType parameter or else from the content type; compressed and
scrambled bodies are not decoded.

Until an object is complete, the Info column says how much of it has come
so far, e.g. `[transmitter.jpg: 18 of 20 segments]` (`mot.segments.received`
and `mot.segments.total`). The total comes from the last segment or, before
that is there, from the body size in the MOT header; without either only
the count is shown.

`mot.object.size` is the size of the body. A carousel that sends a whole
object again completes it again, so it can show more than once. An object
of a single segment counts too; one that is not complete does not.

## Saving MOT objects as files

**File → Export Objects → MOT…** lists the MOT bodies in the capture (the
pictures of a slideshow, for example) under the name in their MOT header,
with a preview, and saves them. With TShark:

```sh
tshark -q -r capture.pcap --export-objects mot,output_dir
```

- Each version of an object is listed once, however often it is repeated.
- An object that is not complete is saved up to its first missing segment,
  as `name.incomplete.jpg`; the Hostname column says how much of it is
  there. An object whose first segment is missing is not listed.
- An object without a header is named `mot_` and its transport id.
- Directories and scrambled bodies are not listed.

## Following MOT objects

The MOT plugin reassembles each MOT object (header, body or directory)
from its segments, whatever segment the capture starts with and however
often the carousel repeats it, and offers it to **Follow MOT Stream**, by
transport id, much as Follow HTTP Stream shows a request and its response:

- **Wireshark**: filter for the transport id, e.g. `mot.tid == 4661`, select
  one of the packets and choose Analyze → Follow → MOT Stream (or Follow →
  MOT Stream in the packet list's context menu). The MOT header is shown
  as the client side (red), the body as the server side (blue). To save the
  object itself, use Export Objects, or pick the direction that starts with "MOT body", Show as
  "Raw", and Save as….
- **TShark**: `tshark -r capture.pcap -q -z follow,mot,raw,4661` (or
  `ascii`, `hex`, `yaml`, …): the header lines come first, the body lines
  are indented by a tab.

What the stream holds:

- Each version of the header and of the body once, in the order they were
  complete. Of an object that is not complete, the part before the first
  missing segment, with "(incomplete)" in the name of that side. A
  carousel repeat of the same bytes is left out; an object that
  changes under the same transport id shows each version.
- In header mode the header is the reassembled MOT header (data group
  type 3). In directory mode it is the object's entry in the last MOT
  directory complete before the body; a body complete before any
  directory has no header.
- Following the transport id of a directory shows the directory (data
  group type 6, or 7 as sent if it is compressed).
- Objects are reassembled per DRM stream and packet id, so two packet
  streams using the same transport id do not mix, but Follow MOT Stream
  shows both of them.
- Following from a selected packet uses the transport id of the first MOT
  data group in it. At the boundary between two objects that may be the
  one before; use the filter, or tshark, to pick the other.

Useful fields: `mot.tid` (every data group), `mot.reassembled.in` (where
the object is complete), `mot.body`, `mot.header.content_name`,
`mot.header.content_type`, `mot.dir.entry.tid` and
`mot.header.from_directory` (the directory a header was taken from),
`mot.repeat_of` (a repeat of the segment that completed the object) and
`mot.body_size_mismatch` (the body is not as long as its header says).

## Requirements

- Wireshark **4.4 or later** (4.4 and 4.6 are both supported; see
  `mdi/drm-compat.h`). The plugins must be rebuilt for each major.minor
  Wireshark version: binary compatibility is not guaranteed across
  releases and Wireshark refuses to load plugins built for a different
  version. CMake stops with an error if it finds an older Wireshark.
- Wireshark **development headers**: the include tree and either
  `WiresharkConfig.cmake` or `wireshark.pc`. Debian and Ubuntu's
  `libwireshark-dev` ship only `wireshark.pc`, which CMake falls back to.
  Debian 13 (trixie) packages Wireshark 4.4; Ubuntu 24.04 packages 4.2,
  which is too old. Distribution packages often split these into a `-dev`/`-devel`
  package; if you build Wireshark yourself, install them with:

  ```sh
  sudo ninja install install-headers
  # or:
  sudo cmake --install <builddir> --component Unspecified Development
  ```

- CMake ≥ 3.16, a C compiler, and pkg-config.
- GLib development packages (Wireshark's headers include GLib's):
  `libglib2.0-dev` on Debian/Ubuntu, `glib2-devel` on Fedora/RHEL.
  If you hit `gcrypt.h: No such file or directory`, also install
  `libgcrypt-dev` / `libgcrypt-devel`.

## Building and installing

```sh
mkdir build && cd build
cmake -G Ninja ..
ninja
sudo ninja install          # installs into Wireshark's plugin directory
```

If `WiresharkConfig.cmake` is not in a standard CMake search path, point
CMake at your Wireshark installation prefix:

```sh
cmake -G Ninja -DCMAKE_PREFIX_PATH=/opt/wireshark ..
```

Alternatively, copy the built plugins directly into the plugin directory of
the Wireshark installation that CMake found:

```sh
ninja copy_plugin
```

You can also install manually: copy `drm-di.so`/`drm-di.dll` and
`mot.so`/`mot.dll` into the `epan` folder of your Wireshark plugins directory
(Help → About Wireshark → Folders shows the personal and global plugin
paths). Restart Wireshark afterwards.

### Windows

Build from a Visual Studio developer command prompt with the Wireshark
development files installed, e.g.:

```bat
cmake -G "Visual Studio 17 2022" -DCMAKE_PREFIX_PATH="C:\Program Files\Wireshark" ..
cmake --build . --config Release
```

Then copy the resulting `drm-di.dll` and `mot.dll` into the `plugins\epan`
directory of your Wireshark installation (or use `cmake --install`).

The Windows build is not covered by CI. The regular Wireshark installer
does not include the development headers and libraries, so `CMAKE_PREFIX_PATH`
has to point at a Wireshark build or development installation of the same
version.

## Verifying it works

1. Open Wireshark and check Help → About Wireshark → Plugins: `drm-di` and
   `mot` should be listed.
2. Load a DRM/MDI-over-DCP capture (DCP is detected heuristically on UDP, or
   use Decode As… → `DCP (ETSI)` on the relevant UDP port).
3. The packet details should show `DRM-DI` with `DRM Fast Access Channel`,
   `DRM Service Data Channel (SDC)` and MSC stream subtrees; display filters
   `drm-di`, `drm-fac`, `drm-sdc`, `drm-msc`, `drm-packet`, `mot` are
   available.
4. Analyze → Follow should list `MOT Stream`, enabled on MOT packets.

## Tests

`.github/workflows/build-linux.yml` builds both plugins on x64 and arm64 in
Debian trixie (Wireshark 4.4) and Debian testing (newest packaged
Wireshark) containers, installs them, runs `tests/check.sh` against the
packaged tshark, and uploads `drm-di.so` and `mot.so` as artifacts.

`tests/gen_captures.py` writes a set of synthetic DRM captures (MDI with
FAC, SDC, audio and a packet mode stream carrying MOT, an RSCI frame, a
robustness mode E frame, and some deliberately hostile packet mode
streams, FAC/SDC blocks with bad CRCs, a reconfiguration, a truncated
tag item, RSCI streams with long and short interleaving, and a MOT
carousel in header and directory mode, with the data Follow MOT Stream
must give back). `tests/check.sh` generates them and runs `tshark` over each,
one pass and two, with the installed plugins:

```sh
tests/check.sh            # or: tests/check.sh /path/to/tshark
```

It fails if tshark crashes or reports a dissector bug, or if any of a
list of known-good decodes is missing. The script describes how to run
the same captures under AddressSanitizer.

The original port was also checked against a real recording,
[hf.pcap.gz](https://github.com/Drm-tools/drm-test-recordings/blob/b569f62b784250cd6e561967928639f06752c3db/SourceForge-migration/DRM%20sample%20recordings/hf.pcap.gz),
with Wireshark 4.7.3 on Manjaro (built with GNU Make rather than Ninja).

## History

- 2006–2007: original Ethereal plugins (BBC). The DCP transport part was
  merged into the Wireshark main tree as `packet-dcp-etsi.c`; the DRM
  payload dissectors remained out-of-tree.
- 2026: ported to the Wireshark 4.4 out-of-tree plugin API (CMake build,
  modern tvbuff/proto/conversation/wmem APIs, new plugin entry points).
- 2026: review fixes: packet mode memory safety (heap overflow, reassembly
  over-read, use after free across files), per-frame multiplex state,
  field layouts brought in line with ES 201 980 V4 (RM flag, robustness
  mode E, xHE-AAC), TS 102 349 (RSCI) and TS 102 820 (MDI timestamp), a
  real heuristic for MOT, and the regression captures in `tests/`.
- 2026: FAC and SDC blocks with a bad CRC no longer change the multiplex
  state; stream descriptions are reset on reconfiguration; mode E FAC frame
  numbers and labels; a truncated tag item no longer stops the DRM decode;
  the MOT plugin loads cleanly without `drm-di`.
- 2026: ETSI conformance fixes: the mode E FAC CRC is read from bits
  108-115, before the 4 alignment bits (TS 102 820 clause 5.1.3); RSCI GPS
  minutes always add to the signed degrees (TS 102 349 `rgps`); a
  zero-length SDC type 10 entity, or any entity too short for its layout,
  no longer hides the rest of the SDC block; SDC type 2 shows Short Id and
  CA flags; type 9 sampling rate and audio mode tables follow ES 201 980
  V4.2.1 (xHE-AAC 9.6 and 12 kHz, MPEG Surround mode); protection levels
  show the code rate for the current constellation, mode E included;
  hierarchical modulation, DAB Band I and L-band codes are shown as
  reserved, as in V4; FAC service descriptor 30 and application ids follow
  ES 201 980 V4 and TS 101 968 V1.4.1.
- 2026: RSCI follows TS 102 349 V4.2.1 (protocol revision 5.0): with long
  interleaving (or in robustness mode E) the MSC streams of an RSCI frame
  are decoded with the FAC and SDC of the frame 4 (5) frames earlier, as
  clause 5.3 has them, found by the `dlfc` count; a warning for RSCI
  revisions newer than 5.x; `rgps` latitude and longitude are "not
  available" one at a time; an `rdbv` of odd length is flagged; `cbws`,
  `cbwg` and `rmer` labels corrected.
- 2026: RSCI revision 4.x streams (TS 102 349 V3.1.1) get a warning: they
  are decoded as revision 5.0, whose `rafs` reads 17 or more audio units as
  "partly unknown", while 4.x uses 20 and 40 for CELP and HVXC.
- 2026: RSCI revisions older than 4.0 get a warning too (`drm-di.rsci_old`):
  tag items have changed since, and before 3.2 the `rgps` position rule was
  different.
- 2026: MOT objects are reassembled from their segments (Wireshark's
  reassembly, keyed by DRM stream, packet id, data group type and
  transport id), with the MOT header core and ContentName decoded and the
  directory's objects listed; Follow MOT Stream (`-z follow,mot,…`) shows
  a transport id's header and body; new field `mot.tid`. The packet mode
  dissector passes the packet id to its sub-dissectors
  (`drm_msc_ctx_t.packet_id`).

- 2026: MOT bodies can be saved with Export Objects; an object cut off by
  the end of the capture is no longer dropped; repeated data groups no
  longer leave stale segments behind for the next object with the same
  transport id. Checked against `RTLwithSlideshow_ModeB_10kHz.pcap`.
- 2026: MOT header parameters of EN 301 234 and SlideShow (TS 101 499) are
  named and decoded (`mot.param.time`, `mot.param.value`, `mot.param.text`);
  pictures in reassembled objects are decoded; the Info column shows the
  progress of unfinished objects.

## Disclaimer

Layers above the MSC (such as MOT), the reconfiguration process and the time conversion have not been verified. Nothing tested with Mode-E.

The code reflects the latest ETSI as of writing. Older (and of course newer) versions are not covered.

## Upgrading from 1.1.0

The ETSI conformance fixes change a few display filter fields:

- `drm-sdc.ca_id` is gone (it showed the entity type byte, not a CA
  system id). SDC type 2 now has `drm-sdc.short_id`, `drm-sdc.audio_ca`,
  `drm-sdc.data_ca` and `drm-sdc.ca_data`.
- `drm-sdc.prot_hier` and `drm-sdc.data_len_hier` are gone: ES 201 980 V4
  has no hierarchical modulation.
- New: `drm-fac.alignment` (mode E) and `drm-sdc.mps_mode`.
- `drm-di.rgps.lat` and `drm-di.rgps.long` change value for southern and
  western positions (now per TS 102 349).

## Upgrading from 1.0.0

Some names changed in 1.1.0; saved filters, colouring rules or Enabled
Protocols settings that use them need updating:

- GPS fields moved under `drm-di.rgps.*`: `drm-di.altitude`, `drm-di.speed`
  and `drm-di.heading` are now `drm-di.rgps.altitude`, `drm-di.rgps.speed`
  and `drm-di.rgps.heading`.
- `drm-di.cfre` is an integer in Hz (it was a float in kHz); `drm-di.rser`
  and `drm-di.cser` are signed.
- The per-stream heuristic lists `drm-msc.strN.audio|text|data` are
  replaced by `drm-msc.audio`, `drm-msc.text` and `drm-msc.data`, and the
  packet mode heuristic `drm_packet_mode_str0`…`str3` by `drm_packet_mode`.
- `drm-sdc.length` and `drm-sdc.version` were never filled in and are gone.

## License

GPL-2.0-or-later — see [LICENSE.md](LICENSE.md).
