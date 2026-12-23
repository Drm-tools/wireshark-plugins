/* crcdrm.h
 * DRM CRC calculation (ETSI ES 201 980 annex D)
 * Copyright 2006, British Broadcasting Corporation
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef _CRCDRM_H
#define _CRCDRM_H

#include <stdint.h>
#include <stddef.h>

/* Bit-by-bit CRC as used by DRM FAC (8 bit, poly 0x11d) and
 * SDC / packet mode (16 bit, poly 0x11021). */
unsigned long crc_drm(const uint8_t *data, size_t bytesize,
	unsigned short num_crc_bits, unsigned long crc_gen, int invert);

#endif
