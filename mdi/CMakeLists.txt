# CMakeLists.txt
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
#

include(WiresharkPlugin)

# Plugin name and version info (major minor micro extra)
set_module_info(drm_di 0 0 1 0)

set(DISSECTOR_SRC
	packet-drm-di.c
 packet-drm-fac.c
 packet-drm-msc.c
 packet-drm-sdc.c
 packet-drm-rsci.c
 packet-drm-packet-mode.c
 crcdrm.c
 reassemble2.c
)

add_wireshark_epan_plugin_library(drm_di)

#
# Editor modelines  -  https://www.wireshark.org/tools/modelines.html
#
# Local variables:
# c-basic-offset: 8
# tab-width: 8
# indent-tabs-mode: t
# End:
#
# vi: set shiftwidth=8 tabstop=8 noexpandtab:
# :indentSize=8:tabSize=8:noTabs=false:
#