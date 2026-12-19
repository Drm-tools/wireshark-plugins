# wireshark-plugins

DRM and MOT dissectors for [Wireshark](https://www.wireshark.org/), originally
written for Ethereal by Julian Cable (British Broadcasting Corporation) and
ported to the modern Wireshark 4.x plugin API.

## What's inside

| Module | Protocols | References |
|---|---|---|
| `mdi/` → `drm-di` plugin | DRM MDI/DI, FAC, SDC (data entities 0–12), MSC streams 0–3, DRM packet mode, RSCI | ETSI TS 102 820 (MDI), ETSI ES 201 980 (DRM), ETSI TS 102 349 (RSCI) |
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
by the DRM packet mode dissector.

## Requirements

- Wireshark **4.4.x** (the plugins must be rebuilt for each major.minor
  Wireshark version; binary compatibility is not guaranteed across releases
  and Wireshark refuses to load plugins built for a different version).
- Wireshark **development headers** (`WiresharkConfig.cmake` and the include
  tree). Distribution packages often split these into a `-dev`/`-devel`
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

## Verifying it works

1. Open Wireshark and check Help → About Wireshark → Plugins: `drm-di` and
   `mot` should be listed.
2. Load a DRM/MDI-over-DCP capture (DCP is detected heuristically on UDP, or
   use Decode As… → `DCP (ETSI)` on the relevant UDP port).
3. The packet details should show `DRM-DI` with `DRM Fast Access Channel`,
   `DRM Service Data Channel (SDC)` and MSC stream subtrees; display filters
   `drm-di`, `drm-fac`, `drm-sdc`, `drm-msc`, `drm-packet`, `mot` are
   available.
   
## Tests

Tested with Wireshark 4.7.3 with [https://github.com/Drm-tools/drm-test-recordings/blob/b569f62b784250cd6e561967928639f06752c3db/SourceForge-migration/DRM%20sample%20recordings/hf.pcap.gz](hf.pcap.gz file) on Manjaro. For build the test used GNU Make rather then ninja.

## History

- 2006–2007: original Ethereal plugins (BBC). The DCP transport part was
  merged into the Wireshark main tree as `packet-dcp-etsi.c`; the DRM
  payload dissectors remained out-of-tree.
- 2026: ported to the Wireshark 4.4 out-of-tree plugin API (CMake build,
  modern tvbuff/proto/conversation/wmem APIs, new plugin entry points).
  Protocol decoding logic is unchanged apart from fixes required by the
  modern API (duplicate field abbreviations, field type/width corrections).
  The port was verified by API review against the Wireshark 4.4 headers,
  not by a compile test.

## License

GPL-2.0-or-later — see [LICENSE.md](LICENSE.md).
