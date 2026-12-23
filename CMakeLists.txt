# CMakeLists.txt
#
# Out-of-tree build for the DRM/MOT Wireshark plugins.
# Modeled on doc/plugins.example from the Wireshark source tree.
#
# Requires Wireshark development headers (WiresharkConfig.cmake) to be
# installed, e.g. via the "Development" component / install-headers target
# of a Wireshark build, or a distribution -dev/-devel package.
#
# SPDX-License-Identifier: GPL-2.0-or-later

cmake_minimum_required(VERSION 3.16)

project(wireshark-plugins VERSION 1.1.0
	DESCRIPTION "DRM (MDI/FAC/SDC/MSC/RSCI/packet mode) and MOT dissectors for Wireshark"
	LANGUAGES C)

find_package(PkgConfig REQUIRED)

# Prefer Wireshark's own CMake package. Debian and Ubuntu's libwireshark-dev
# only ship wireshark.pc, so fall back to pkg-config and recreate what the
# rest of this file uses from WiresharkConfig.cmake.
find_package(Wireshark CONFIG QUIET)
if(NOT Wireshark_FOUND)
	pkg_check_modules(WIRESHARK REQUIRED IMPORTED_TARGET wireshark)
	pkg_get_variable(WIRESHARK_PLUGINDIR wireshark plugindir)
	if(NOT WIRESHARK_PLUGINDIR)
		message(FATAL_ERROR "wireshark.pc does not define plugindir")
	endif()
	add_library(epan INTERFACE IMPORTED)
	target_link_libraries(epan INTERFACE PkgConfig::WIRESHARK)
	set(Wireshark_VERSION "${WIRESHARK_VERSION}")
	set(Wireshark_INSTALL_PREFIX "${WIRESHARK_PREFIX}")
	set(Wireshark_PLUGINS_ENABLED TRUE)
	# absolute: install() and copy_plugin both accept that
	set(Wireshark_PLUGIN_LIBDIR "${WIRESHARK_PLUGINDIR}")
	set(Wireshark_PLUGIN_INSTALL_DIR "${WIRESHARK_PLUGINDIR}")
	message(STATUS "Using Wireshark ${Wireshark_VERSION} from pkg-config, plugins go to ${WIRESHARK_PLUGINDIR}")
endif()

# The sources use the Wireshark 4.4 plugin API (see mdi/drm-compat.h for the
# shims covering later renames). Older releases cannot load them.
if(DEFINED Wireshark_VERSION AND Wireshark_VERSION VERSION_LESS 4.4)
	message(FATAL_ERROR "Wireshark ${Wireshark_VERSION} found, but these plugins need 4.4 or later")
endif()

# Wireshark's public headers include GLib's. Some installations do not
# propagate GLib's include directories through the exported epan target,
# so query GLib via pkg-config and apply its compile options (include
# directories plus any other cflags such as -pthread or -D defines) and
# libraries to both plugins below.
pkg_check_modules(GLIB2 REQUIRED glib-2.0)

if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
	set(CMAKE_INSTALL_PREFIX "${Wireshark_INSTALL_PREFIX}"
		CACHE PATH "Installation prefix" FORCE
	)
endif()

if(NOT Wireshark_PLUGINS_ENABLED)
	message(WARNING "Wireshark was compiled without support for plugins")
endif()

# External plugins must define HAVE_SSIZE_T for the plugin toolchain.
include(CheckTypeSize)
check_type_size("ssize_t" SSIZE_T)

set(CMAKE_C_VISIBILITY_PRESET hidden)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
	set(CMAKE_C_FLAGS "-Wall -Wextra ${CMAKE_C_FLAGS}")
endif()

add_compile_definitions(
	VERSION="${PROJECT_VERSION}"
	$<$<BOOL:${HAVE_SSIZE_T}>:HAVE_SSIZE_T>
)

# DRM bundle: MDI/DI + FAC + SDC + MSC + RSCI + packet mode.
# Hooks into the in-tree DCP (ETSI) dissector by taking over DCP-AF payload
# type 'T' ("dcp-af.pt"); see proto_reg_handoff_drm_di().
add_library(drm-di MODULE
	mdi/packet-drm-di.c
	mdi/packet-drm-fac.c
	mdi/packet-drm-sdc.c
	mdi/packet-drm-msc.c
	mdi/packet-drm-rsci.c
	mdi/packet-drm-packet-mode.c
	mdi/reassemble2.c
	mdi/crcdrm.c
)
set_target_properties(drm-di PROPERTIES PREFIX "" DEFINE_SYMBOL "")
target_include_directories(drm-di PRIVATE mdi)
target_link_libraries(drm-di epan)

# MOT (Multimedia Object Transfer), hooks onto "drm-packet-mode".
add_library(mot MODULE
	mot/packet-mot.c
	mdi/crcdrm.c
)
set_target_properties(mot PROPERTIES PREFIX "" DEFINE_SYMBOL "")
target_include_directories(mot PRIVATE mdi)
target_link_libraries(mot epan)

# Apply GLib's pkg-config header options and libraries to both plugins.
#   GLIB2_INCLUDE_DIRS   - the -I part of `pkg-config --cflags glib-2.0`
#   GLIB2_CFLAGS_OTHER   - the remaining cflags (non -I flags)
#   GLIB2_LINK_LIBRARIES - full paths of the libraries to link
# SYSTEM keeps -Wall -Wextra from flagging warnings inside GLib's headers.
foreach(_plugin drm-di mot)
	target_include_directories(${_plugin} SYSTEM PRIVATE ${GLIB2_INCLUDE_DIRS})
	target_compile_options(${_plugin} PRIVATE ${GLIB2_CFLAGS_OTHER})
	target_link_libraries(${_plugin} ${GLIB2_LINK_LIBRARIES})
endforeach()

# Normal installation target to CMAKE_INSTALL_PREFIX (relocatable with
# DESTDIR or cmake --install). By default CMAKE_INSTALL_PREFIX is configured
# for Wireshark's system installation prefix.
install(TARGETS drm-di mot
	LIBRARY DESTINATION "${Wireshark_PLUGIN_LIBDIR}/epan" NAMELINK_SKIP
)

# Convenience target: copy the plugins straight into the plugin dir of the
# Wireshark installation found by find_package (no install prefix involved).
add_custom_target(copy_plugin
	COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:drm-di> "${Wireshark_PLUGIN_INSTALL_DIR}/epan"
	COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:mot> "${Wireshark_PLUGIN_INSTALL_DIR}/epan"
	COMMENT "Installing plugins to: ${Wireshark_PLUGIN_INSTALL_DIR}/epan"
)