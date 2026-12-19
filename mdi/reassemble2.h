/******************************************************************************\
 * Copyright (c) 2007 British Broadcasting Corporation
 *
 * Author(s):
 *	Julian Cable
 *
 * Description:
 *	See reassemble2.c
 *
 ******************************************************************************
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
\******************************************************************************/

#ifndef REASSEMBLE2_H_INCLUDED
#define REASSEMBLE2_H_INCLUDED

#include <stdbool.h>

/* Upper bounds on one reassembled object. A DRM packet mode data unit is
 * at most 8215 bytes (ES 201 980); these leave room but stop a crafted
 * capture from growing an object without limit. */
#define REASSEMBLER_MAX_SEGMENTS 16384
#define REASSEMBLER_MAX_SIZE     65536

typedef struct _reassembler* reassembler;

reassembler reassembler_new(void);
void reassembler_delete(reassembler r);
bool reassembler_ready(reassembler r);

/* Store a copy of segment number seg. Segments may arrive in any order and
 * may have different sizes. Returns false, and ignores the segment, when it
 * would exceed the limits above or lies beyond the last segment. */
bool reassembler_add_segment(reassembler r,
            const void* data, unsigned size, unsigned seg, bool last);

/* Total size of the object; only meaningful once reassembler_ready(). */
unsigned reassembler_reassembled_size(reassembler r);

/* Copy the object to data_out. Returns the number of bytes written, or 0
 * when the object is not complete or does not fit in max_size. */
unsigned reassembler_reassemble(reassembler r, void* data_out, unsigned max_size);

#endif
