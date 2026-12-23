# CMakeLists.txt
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
#

cmake_minimum_required(VERSION 3.16)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
	project(drm_di C)
endif()

include(WiresharkPlugin OPTIONAL)

# Plugin name and version info (major minor micro extra)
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

if(COMMAND add_wireshark_epan_plugin_library)
	set_module_info(drm_di 0 0 1 0)
	add_wireshark_epan_plugin_library(drm_di)
else()
	find_package(PkgConfig REQUIRED)
	pkg_check_modules(GLIB REQUIRED IMPORTED_TARGET glib-2.0)
	pkg_check_modules(WIRESHARK REQUIRED wireshark)

	add_library(drm_di MODULE ${DISSECTOR_SRC})
	target_include_directories(drm_di PRIVATE ${WIRESHARK_INCLUDE_DIRS})
	target_compile_options(drm_di PRIVATE ${WIRESHARK_CFLAGS_OTHER} -Wall)
	target_link_libraries(drm_di PRIVATE PkgConfig::GLIB ${CMAKE_DL_LIBS})
	target_link_options(drm_di PRIVATE -Wl,-soname,drm_di.so -Wl,--export-dynamic -Wl,--discard-none)
	set_target_properties(drm_di PROPERTIES PREFIX "")
endif()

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