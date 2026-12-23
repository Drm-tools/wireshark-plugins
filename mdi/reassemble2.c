/******************************************************************************\
 * Copyright (c) 2007 British Broadcasting Corporation
 *
 * Author(s):
 *	Julian Cable
 *
 * Description:
 *	General Purpose Packet Reassemblers for data packet mode, MOT and PFT
 *
 ******************************************************************************
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
\******************************************************************************/

#include "reassemble2.h"
#include <wsutil/wmem/wmem.h>
#include <epan/wmem_scopes.h>  /* wmem_file_scope() */

#include <string.h>

/* Every segment keeps its own length: segments of one object need not be
 * the same size (a padded packet can come anywhere in a data unit), and
 * copying a fixed "segment size" out of each one read past the end of the
 * shorter ones. */
typedef struct _segment
{
	const unsigned char* data;   /* NULL: not received yet */
	unsigned size;
} segment;

struct _reassembler
{
	segment* seg;
	unsigned allocated;          /* entries in seg[] */
	unsigned count;              /* 1 + highest segment number seen */
	unsigned total;              /* bytes received so far */
	int last_segment_num;        /* -1 until the last segment arrives */
	bool ready;
};

reassembler reassembler_new(void)
{
  reassembler r = wmem_new0(wmem_file_scope(), struct _reassembler);
  r->last_segment_num = -1;
  return r;
}

void reassembler_delete(reassembler r)
{
  (void)r;
  /* nothing to do: memory is owned by the wmem file scope */
}

bool reassembler_ready(reassembler r)
{
  return r != NULL && r->ready;
}

static bool grow(reassembler r, unsigned needed)
{
  unsigned n;
  segment* s;

  if (needed <= r->allocated)
    return true;
  n = r->allocated ? r->allocated : 16;
  while (n < needed)
    n *= 2;
  if (n > REASSEMBLER_MAX_SEGMENTS)
    n = REASSEMBLER_MAX_SEGMENTS;
  s = wmem_alloc0_array(wmem_file_scope(), segment, n);
  if (r->count > 0)
    memcpy(s, r->seg, r->count * sizeof(segment));
  r->seg = s;
  r->allocated = n;
  return true;
}

static bool complete(reassembler r)
{
  unsigned i;

  if (r->last_segment_num < 0)
    return false;
  for (i = 0; i <= (unsigned)r->last_segment_num; i++)
    if (r->seg[i].data == NULL)
      return false;
  return true;
}

bool reassembler_add_segment(
  reassembler r,
  const void* data, unsigned size,
  unsigned seg, bool last)
{
  unsigned char* copy;

  if (r == NULL || r->ready)
    return false;
  if (seg >= REASSEMBLER_MAX_SEGMENTS)
    return false;
  if (r->last_segment_num >= 0 && seg > (unsigned)r->last_segment_num)
    return false;
  if (size > REASSEMBLER_MAX_SIZE - r->total)
    return false;
  if (!grow(r, seg + 1))
    return false;
  if (r->seg[seg].data != NULL)
    return true; /* duplicate: keep the first copy */

  /* never NULL, even for an empty segment */
  copy = (unsigned char*)wmem_alloc(wmem_file_scope(), size ? size : 1);
  if (size)
    memcpy(copy, data, size);
  r->seg[seg].data = copy;
  r->seg[seg].size = size;
  r->total += size;
  if (seg >= r->count)
    r->count = seg + 1;

  if (last && r->last_segment_num < 0) {
    unsigned i;
    r->last_segment_num = (int)seg;
    /* forget anything received beyond the last segment */
    for (i = seg + 1; i < r->count; i++) {
      if (r->seg[i].data != NULL) {
        r->total -= r->seg[i].size;
        r->seg[i].data = NULL;
        r->seg[i].size = 0;
      }
    }
    r->count = seg + 1;
  }

  r->ready = complete(r);
  return true;
}

unsigned reassembler_reassembled_size(reassembler r)
{
  if (r == NULL || !r->ready)
    return 0;
  return r->total;
}

unsigned reassembler_reassemble(reassembler r, void* data_out, unsigned max_size)
{
  unsigned i, size;
  unsigned char *dest = (unsigned char*)data_out;

  if (r == NULL || !r->ready)
    return 0;
  size = r->total;
  if (max_size < size)
    return 0;
  for (i = 0; i <= (unsigned)r->last_segment_num; i++) {
    memcpy(dest, r->seg[i].data, r->seg[i].size);
    dest += r->seg[i].size;
  }
  return size;
}
