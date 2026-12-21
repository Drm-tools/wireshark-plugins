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
#include <string.h>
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

/* Longest SDC type 0 body we keep: protection byte + 4 stream descriptions */
#define DRM_MUX_DESC_MAX (1 + 4 * 3)

/* What the FAC and SDC have signalled so far for one multiplex.
 * Only FAC blocks and SDC blocks with a good CRC change it. */
typedef struct _drm_data_t {
  uint16_t maj, min;
  uint8_t robm;
  bool fac_seen;              /* a good FAC has set the fields below */
  bool rm_flag;               /* FAC RM flag: robustness mode E */
  int spectral_occupancy;
  int interleaver_depth;
  int msc_mode;
  int sdc_mode;
  uint8_t recon_index;        /* FAC reconfiguration index, last seen */
  uint8_t mux_desc_len;       /* SDC type 0 (this configuration), last seen */
  uint8_t mux_desc[DRM_MUX_DESC_MAX];
  stream_t stream_data[4];
} drm_data_t;

/* Forget everything the SDC said about the streams, e.g. when the
 * multiplex is reconfigured. The next SDC block describes them again. */
static inline void
drm_forget_streams(drm_data_t *d)
{
  memset(d->stream_data, 0, sizeof(d->stream_data));
  d->mux_desc_len = 0;
}

/* First-pass reassembly state for one packet id of one packet mode stream. */
typedef struct _packet_flow_t {
  reassembler r;              /* NULL when no data unit is in progress */
  int next_segment;
  int last_ci;                /* -1 before the first packet */
} packet_flow_t;

/* RSCI frames whose multiplex state is kept, so MSC data can be read with
 * the FAC/SDC it belongs to: 4 frames back with long interleaving, 5 in
 * robustness mode E (TS 102 349 clause 5.3). A power of two, at least 6. */
#define DRM_HIST_LEN 8

/* Per-conversation state. It is only read and written on the first,
 * in-order pass over the capture; later passes work from the per-frame
 * snapshots taken by dissect_di(). */
typedef struct _drm_conv_t {
  drm_data_t live;
  packet_flow_t flow[4][4];   /* [stream][packet id] */
  /* RSCI: the state at the end of recent frames, by dlfc % DRM_HIST_LEN */
  drm_data_t hist[DRM_HIST_LEN];
  uint32_t hist_dlfc[DRM_HIST_LEN];
  bool hist_valid[DRM_HIST_LEN];
} drm_conv_t;

/* Handed by the MSC dissector to its heuristic sub-dissectors as "data".
 * The packet mode dissector hands a copy with packet_id set to the packet
 * id (0-3) of the data unit; everywhere else packet_id is -1. */
typedef struct _drm_msc_ctx_t {
  drm_data_t *drm;
  int stream;
  int packet_id;
} drm_msc_ctx_t;

#endif
