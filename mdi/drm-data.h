/* drm-data.h
 * Multiplex state shared by the DRM DI sub-dissectors.
 * Copyright 2006, British Broadcasting Corporation
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef DRM_DATA_H
#define DRM_DATA_H

#include <stdbool.h>
#include <stdint.h>
#include "reassemble2.h"

typedef struct _packet_stream_t {
  bool data_unit_indicator;
  uint8_t application_domain;
} packet_stream_t;

typedef struct _stream_t {
  bool valid;                 /* described by SDC type 5 or 9 */
  bool audio_not_data;
  uint8_t audio_coding;
  bool sbr;
  uint8_t audio_mode;
  uint8_t sampling_rate_index;
  bool text_active;
  bool enhancement_flag;
  uint8_t coder_field;
  bool packet_mode_indicator;
  uint16_t packet_length;
  bool packet_fec;            /* SDC type 14: packet stream FEC in use */
  packet_stream_t data_services[4];
} stream_t;

/* What the FAC and SDC have signalled so far for one multiplex. */
typedef struct _drm_data_t {
  uint16_t maj, min;
  uint8_t robm;
  bool rm_flag;               /* FAC RM flag: robustness mode E */
  int spectral_occupancy;
  int interleaver_depth;
  int msc_mode;
  int sdc_mode;
  stream_t stream_data[4];
} drm_data_t;

/* First-pass reassembly state for one packet id of one packet mode stream. */
typedef struct _packet_flow_t {
  reassembler r;              /* NULL when no data unit is in progress */
  int next_segment;
  int last_ci;                /* -1 before the first packet */
} packet_flow_t;

/* Per-conversation state. It is only read and written on the first,
 * in-order pass over the capture; later passes work from the per-frame
 * snapshots taken by dissect_di(). */
typedef struct _drm_conv_t {
  drm_data_t live;
  packet_flow_t flow[4][4];   /* [stream][packet id] */
} drm_conv_t;

/* Handed by the MSC dissector to its heuristic sub-dissectors as "data". */
typedef struct _drm_msc_ctx_t {
  drm_data_t *drm;
  int stream;
} drm_msc_ctx_t;

#endif
