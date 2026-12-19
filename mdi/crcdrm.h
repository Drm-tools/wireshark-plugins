#ifndef CRCDRM_H
#define CRCDRM_H

#include <stddef.h>

unsigned long crc_drm(const unsigned char *data, size_t bytesize,
	unsigned short num_crc_bits, unsigned long crc_gen, int invert);

#endif
