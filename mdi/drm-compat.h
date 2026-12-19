/* drm-compat.h
 * Small shims so the DRM/MOT plugins build against every supported
 * Wireshark release (4.4 and later).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef DRM_COMPAT_H
#define DRM_COMPAT_H

#include <wireshark.h>
#include <epan/packet.h>

#if WIRESHARK_VERSION_MAJOR < 4 || (WIRESHARK_VERSION_MAJOR == 4 && WIRESHARK_VERSION_MINOR < 4)
#error "These plugins need Wireshark 4.4 or later"
#endif

/* 4.6 renamed the *_new() table lookups to *_with_data(). */
#if WIRESHARK_VERSION_MAJOR == 4 && WIRESHARK_VERSION_MINOR < 6
#define dissector_try_string_with_data(table, s, tvb, pinfo, tree, add_name, data) \
  dissector_try_string_new(table, s, tvb, pinfo, tree, add_name, data)
#define dissector_try_uint_with_data(table, u, tvb, pinfo, tree, add_name, data) \
  dissector_try_uint_new(table, u, tvb, pinfo, tree, add_name, data)
#endif

#endif
