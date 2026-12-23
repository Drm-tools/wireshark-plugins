/* crcdrm.c
 * Bit-by-bit CRC used by the DRM FAC, SDC and packet mode, and by MOT
 * data groups (ETSI ES 201 980 annex D).
 * Copyright 2006, British Broadcasting Corporation
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Starts from all ones and inverts the result. Run over a block followed
 * by its transmitted CRC, it returns a constant: 0x3b for the 8-bit FAC
 * CRC (generator 0x11d) and 0xe2f0 for the 16-bit CRC (0x11021).
 */

#include "crcdrm.h"

unsigned long crc_drm(const unsigned char *data, size_t bytesize,
	unsigned short num_crc_bits, unsigned long crc_gen, int invert)
{
	unsigned long crc_holder, ones, i, msb, databit;
	signed short j;

	ones = (1 << num_crc_bits) - 1;
	crc_holder = ones;
	for (i=0; i<bytesize; i++)
		for (j=7; j>=0; j--)
		{
			crc_holder <<= 1;
			msb = crc_holder >> num_crc_bits;
			databit = (data[i] >> j) & 1;
			if ((msb ^ databit) != 0)
				crc_holder = crc_holder ^ crc_gen;
			crc_holder = crc_holder & ones;
		}
	if (invert)
		crc_holder = crc_holder ^ ones; /* invert checksum */
	return crc_holder;
}
