/* packet-drm-packet-mode.c
 * Routines for Digital Radio Mondiale packet mode data streams
 * Copyright 2007, British Broadcasting Corporation
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <epan/packet.h>
#include <epan/proto_data.h>
#include <epan/expert.h>
#include <wsutil/wmem/wmem.h>
#include <string.h>
#include "packet-drm-di.h"
#include "drm-data.h"
#include "reassemble2.h"
#include "crcdrm.h"

int proto_drm_packet_mode = -1;

static bool dissect_msc_packet_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data);

/* What the first pass found out about one packet, kept for later passes.
 * Stored per frame in a map keyed by (stream, packet number in the stream). */
#define PM_DU_DROPPED_GAP   0x01  /* continuity index jumped: data unit dropped */
#define PM_DU_DROPPED_CRC   0x02  /* CRC error: data unit dropped */
#define PM_DU_NO_START      0x04  /* no first packet seen for this data unit */
#define PM_DU_TOO_LONG      0x08  /* data unit exceeds the reassembly limits */

typedef struct _pm_result_t {
  uint8_t *du;        /* reassembled data unit completed by this packet */
  unsigned du_size;
  uint8_t flags;
} pm_result_t;

#define PM_KEY(s, n) GUINT_TO_POINTER((((unsigned)(s)) << 24 | ((n) & 0xffffff)) + 1)

/* Initialize the subtree pointers */
static int ett_msc_data = -1;
static int ett_msc_data_payload = -1;

static heur_dissector_list_t msc_packet_heur_list;

static int hf_packet_first = -1;
static int hf_packet_last = -1;
static int hf_packet_id = -1;
static int hf_packet_ppi = -1;
static int hf_packet_ci = -1;
static int hf_packet_len = -1;
static int hf_packet_crc = -1;
static int hf_packet_crc_ok = -1;
static int hf_packet_data = -1;
static int hf_packet_padding = -1;
static int hf_packet_du = -1;
static int hf_packet_trailing = -1;

static expert_field ei_packet_bad_crc = EI_INIT;
static expert_field ei_packet_bad_len = EI_INIT;
static expert_field ei_packet_gap = EI_INIT;
static expert_field ei_packet_no_start = EI_INIT;
static expert_field ei_packet_too_long = EI_INIT;
static expert_field ei_packet_trailing = EI_INIT;

void
proto_reg_handoff_drm_packet_mode(void)
{
  heur_dissector_add("drm-msc.data", dissect_msc_packet_data,
      "DRM packet mode", "drm_packet_mode", proto_drm_packet_mode, HEURISTIC_ENABLE);
}

void
proto_register_drm_packet_mode(void)
{
  static hf_register_info hf[] = {
    {&hf_packet_first,
     {"first packet flag", "drm-packet.first_flag",
      FT_BOOLEAN, 8, NULL, 0x80,
      "packet is first in a sequence", HFILL}
     },
    {&hf_packet_last,
     {"last packet flag", "drm-packet.last_flag",
      FT_BOOLEAN, 8, NULL, 0x40,
      "packet is last in a sequence", HFILL}
     },
    {&hf_packet_id,
     {"id", "drm-packet.id",
      FT_UINT8, BASE_DEC, NULL, 0x30,
      "packet id", HFILL}
     },
    {&hf_packet_ppi,
     {"padded packet indicator", "drm-packet.ppi_flag",
      FT_BOOLEAN, 8, NULL, 0x08,
      "packet is shorter than max", HFILL}
     },
    {&hf_packet_ci,
     {"continuity indicator", "drm-packet.ci",
      FT_UINT8, BASE_DEC, NULL, 0x7,
      "Packet Sequence Number", HFILL}
     },
    {&hf_packet_len,
     {"length", "drm-packet.len",
      FT_UINT8, BASE_DEC, NULL, 0,
      "length in bytes of the payload", HFILL}
     },
    {&hf_packet_data,
      {"data", "drm-packet.data",
       FT_BYTES, BASE_NONE, NULL, 0,
       "data", HFILL}
     },
    {&hf_packet_padding,
      {"padding", "drm-packet.padding",
       FT_BYTES, BASE_NONE, NULL, 0,
       "padding", HFILL}
     },
    {&hf_packet_crc,
     {"crc", "drm-packet.crc",
      FT_UINT16, BASE_HEX, NULL, 0,
      "crc", HFILL}
     },
    {&hf_packet_crc_ok,
     {"CRC OK", "drm-packet.crc_ok",
      FT_BOOLEAN, BASE_NONE, NULL, 0,
      "CRC OK", HFILL}
     },
    {&hf_packet_du,
     {"data unit", "drm-packet.data_unit",
      FT_BYTES, BASE_NONE, NULL, 0,
      "complete data unit", HFILL}
     },
    {&hf_packet_trailing,
     {"trailing bytes", "drm-packet.trailing",
      FT_BYTES, BASE_NONE, NULL, 0,
      "stream bytes after the last whole packet", HFILL}
     }
    };

  static ei_register_info ei[] = {
    { &ei_packet_bad_crc,
      { "drm-packet.bad_crc", PI_CHECKSUM, PI_WARN,
        "Bad packet CRC", EXPFILL }},
    { &ei_packet_bad_len,
      { "drm-packet.bad_len", PI_MALFORMED, PI_ERROR,
        "Useful data length is larger than the packet", EXPFILL }},
    { &ei_packet_gap,
      { "drm-packet.ci_gap", PI_SEQUENCE, PI_WARN,
        "Continuity index gap: packets lost, data unit dropped", EXPFILL }},
    { &ei_packet_no_start,
      { "drm-packet.no_start", PI_SEQUENCE, PI_NOTE,
        "No first packet seen for this data unit", EXPFILL }},
    { &ei_packet_too_long,
      { "drm-packet.too_long", PI_MALFORMED, PI_ERROR,
        "Data unit too long, reassembly abandoned", EXPFILL }},
    { &ei_packet_trailing,
      { "drm-packet.trailing.expert", PI_MALFORMED, PI_WARN,
        "Stream length is not a whole number of packets", EXPFILL }}
  };

  /* Setup protocol subtree array */
  static int *ett[] = {
    &ett_msc_data,
    &ett_msc_data_payload
  };
  expert_module_t *expert_pm;

  proto_drm_packet_mode = proto_register_protocol("DRM Packet Mode",
      "DRM-Packet-Mode", "drm-packet");

  proto_register_field_array(proto_drm_packet_mode, hf, array_length(hf));
  proto_register_subtree_array(ett, array_length(ett));
  expert_pm = expert_register_protocol(proto_drm_packet_mode);
  expert_register_field_array(expert_pm, ei, array_length(ei));

  /* subdissector code: called with the reassembled (or single-packet)
   * data unit, and a drm_msc_ctx_t * as data, with packet_id set */
  msc_packet_heur_list = register_heur_dissector_list("drm-packet-mode", proto_drm_packet_mode);
}

/*
6.6.1 Packet structure
The packet is made up as follows:
- header 8 bits.
- data field n bytes.
- CRC 16 bits.
The header contains information to describe the packet.
The data field contains the data intended for a particular service. The length of the data field is indicated by use of data
entity 5, see clause 6.4.3.6.
Cyclic Redundancy Check (CRC): this 16-bit CRC shall be calculated on the header and the data field. It shall use the
generator polynomial G16 (x) = x16 + x12 + x5 + 1 (see annex D).
6.6.1.1 Header
The header consists of the following fields:
- first flag 1 bit.
- last flag 1 bit.
- packet Id 2 bits.
- Padded Packet Indicator (PPI) 1 bit.
- Continuity Index (CI) 3 bits.
The following definitions apply:
First flag, Last flag: these flags are used to identify particular packets which form a succession of packets. The flags
are assigned as follows:
First flag Last flag The packet is:
0 0 : an intermediate packet;
0 1 : the last packet of a data unit;
1 0 : the first packet of a data unit;
1 1 : the one and only packet of a data unit.
Packet Id: this 2-bit field indicates the Packet Id of this packet.
Padded Packet Indicator: this 1-bit flag indicates whether the data field carries padding or not, as follows:
0: no padding is present: all data bytes in the data field are useful;
1: padding is present: the first byte gives the number of useful data bytes in the data field.
Continuity index: this 3-bit field shall increment by one modulo-8 for each packet with this packet Id.
*/

/* First pass only: feed one packet into the data unit reassembly of its
 * packet id and return what later passes need to know about it. */
static pm_result_t
reassemble_packet(packet_flow_t *flow, const uint8_t *payload, unsigned payload_len,
    bool first, bool last, uint8_t ci, bool crc_ok)
{
  pm_result_t res = { NULL, 0, 0 };
  bool gap = flow->last_ci >= 0 && ci != ((flow->last_ci + 1) & 7);

  if (!crc_ok) {
    /* the header may be corrupt too: drop what we have and resync */
    if (flow->r != NULL)
      res.flags |= PM_DU_DROPPED_CRC;
    flow->r = NULL;
    flow->last_ci = -1;
    return res;
  }
  flow->last_ci = ci;
  if (gap && flow->r != NULL) {
    res.flags |= PM_DU_DROPPED_GAP;
    flow->r = NULL;
  }
  if (first && last) {
    /* a one-packet data unit: nothing to reassemble */
    flow->r = NULL;
    return res;
  }
  if (first) {
    flow->r = reassembler_new();
    flow->next_segment = 0;
  }
  if (flow->r == NULL) {
    res.flags |= PM_DU_NO_START;
    return res;
  }
  if (!reassembler_add_segment(flow->r, payload, payload_len,
          (unsigned)flow->next_segment, last)) {
    res.flags |= PM_DU_TOO_LONG;
    flow->r = NULL;
    return res;
  }
  flow->next_segment++;
  if (last) {
    if (reassembler_ready(flow->r)) {
      res.du_size = reassembler_reassembled_size(flow->r);
      res.du = (uint8_t *)wmem_alloc(wmem_file_scope(), res.du_size ? res.du_size : 1);
      reassembler_reassemble(flow->r, res.du, res.du_size);
    }
    reassembler_delete(flow->r);
    flow->r = NULL;
  }
  return res;
}

static void
dissect_one_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
    drm_msc_ctx_t *ctx, unsigned packet_no, wmem_map_t **results)
{
  int s = ctx->stream;
  stream_t *stream_data = &ctx->drm->stream_data[s];
  drm_conv_t *conv = get_drm_conv(pinfo);
  uint8_t header = tvb_get_uint8(tvb, 0);
  bool first = (header & 0x80) != 0;
  bool last = (header & 0x40) != 0;
  uint8_t id = (header & 0x30) >> 4;
  bool ppi = (header & 0x08) != 0;
  uint8_t ci = header & 0x07;
  unsigned field_len = stream_data->packet_length;   /* data field, >= 1 */
  unsigned payload_start, payload_len, pad_bytes;
  unsigned offset = 0;
  proto_tree *pkt_tree;
  proto_item *ti, *ri;
  tvbuff_t *new_tvb = NULL;
  const unsigned len = tvb_captured_length(tvb);
  const uint8_t *crc_buf = tvb_memdup(pinfo->pool, tvb, 0, len);
  bool crc_ok = crc_drm((const char *)crc_buf, len, 16, 0x11021, 1) == 0xe2f0;
  pm_result_t *res = NULL;

  if (ppi) {
    payload_start = 2;
    payload_len = tvb_get_uint8(tvb, 1);
  } else {
    payload_start = 1;
    payload_len = field_len;
  }

  ti = proto_tree_add_protocol_format(tree, proto_drm_packet_mode, tvb, 0, -1,
      "packet with id=%u, first=%d last=%d ci=%u length=%u",
      id, first, last, ci, payload_len);
  pkt_tree = proto_item_add_subtree(ti, ett_msc_data_payload);
  proto_tree_add_item(pkt_tree, hf_packet_first, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(pkt_tree, hf_packet_last, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(pkt_tree, hf_packet_id, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(pkt_tree, hf_packet_ppi, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(pkt_tree, hf_packet_ci, tvb, offset, 1, ENC_BIG_ENDIAN);
  offset++;
  if (ppi) {
    proto_item *li = proto_tree_add_item(pkt_tree, hf_packet_len, tvb, offset, 1, ENC_BIG_ENDIAN);
    offset++;
    /* the length byte itself takes one byte of the data field */
    if (payload_len > field_len - 1) {
      expert_add_info(pinfo, li, &ei_packet_bad_len);
      payload_len = field_len - 1;
    }
    pad_bytes = field_len - 1 - payload_len;
  } else {
    proto_item *li = proto_tree_add_uint(pkt_tree, hf_packet_len, tvb, 0, 0, payload_len);
    proto_item_set_generated(li);
    pad_bytes = 0;
  }
  if (payload_len > 0)
    proto_tree_add_item(pkt_tree, hf_packet_data, tvb, offset, payload_len, ENC_NA);
  offset += payload_len;
  if (pad_bytes > 0) {
    proto_tree_add_item(pkt_tree, hf_packet_padding, tvb, offset, pad_bytes, ENC_NA);
    offset += pad_bytes;
  }
  ri = proto_tree_add_item(pkt_tree, hf_packet_crc, tvb, offset, 2, ENC_BIG_ENDIAN);
  proto_item_append_text(ri, " (%s)", crc_ok ? "Ok" : "bad");
  if (!crc_ok)
    expert_add_info(pinfo, ri, &ei_packet_bad_crc);
  ri = proto_tree_add_boolean(pkt_tree, hf_packet_crc_ok, tvb, offset, 2, crc_ok);
  proto_item_set_generated(ri);

  if (!stream_data->data_services[id].data_unit_indicator) {
    /* every packet is a data unit of its own */
    if (crc_ok && payload_len > 0)
      new_tvb = tvb_new_subset_length(tvb, payload_start, payload_len);
  } else {
    pm_result_t local;
    if (conv != NULL) {
      /* first pass: run the reassembly and remember the outcome */
      local = reassemble_packet(&conv->flow[s][id],
          tvb_memdup(pinfo->pool, tvb, payload_start, payload_len),
          payload_len, first, last, ci, crc_ok);
      res = &local;
      if (local.du != NULL || local.flags != 0) {
        pm_result_t *stored;
        if (*results == NULL) {
          *results = wmem_map_new(wmem_file_scope(), g_direct_hash, g_direct_equal);
          p_add_proto_data(wmem_file_scope(), pinfo, proto_drm_packet_mode, 0, *results);
        }
        stored = wmem_new(wmem_file_scope(), pm_result_t);
        *stored = local;
        wmem_map_insert(*results, PM_KEY(s, packet_no), stored);
      }
    } else if (*results != NULL) {
      res = (pm_result_t *)wmem_map_lookup(*results, PM_KEY(s, packet_no));
    }
    if (res != NULL) {
      if (res->flags & PM_DU_DROPPED_GAP)
        expert_add_info(pinfo, ti, &ei_packet_gap);
      if (res->flags & PM_DU_DROPPED_CRC)
        expert_add_info(pinfo, ti, &ei_packet_bad_crc);
      if (res->flags & PM_DU_NO_START)
        expert_add_info(pinfo, ti, &ei_packet_no_start);
      if (res->flags & PM_DU_TOO_LONG)
        expert_add_info(pinfo, ti, &ei_packet_too_long);
    }
    if (first && last) {
      if (crc_ok && payload_len > 0)
        new_tvb = tvb_new_subset_length(tvb, payload_start, payload_len);
    } else if (res != NULL && res->du != NULL) {
      new_tvb = tvb_new_child_real_data(tvb, res->du, res->du_size, res->du_size);
      add_new_data_source(pinfo, new_tvb, "Reassembled Data Unit");
    }
  }

  if (new_tvb) {
    heur_dtbl_entry_t *hdtbl_entry = NULL;
    /* tell the sub-dissector which packet id the data unit came from */
    drm_msc_ctx_t du_ctx = *ctx;
    du_ctx.packet_id = id;
    if (!dissector_try_heuristic(msc_packet_heur_list, new_tvb, pinfo, tree, &hdtbl_entry, &du_ctx)) {
      proto_item *di = proto_tree_add_item(tree, hf_packet_du, new_tvb, 0, -1, ENC_NA);
      proto_item_append_text(di, " (%u bytes, stream %d, packet id %u)",
          tvb_reported_length(new_tvb), s, id);
    }
  }
}

static bool
dissect_msc_packet_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
  drm_msc_ctx_t *ctx = (drm_msc_ctx_t *)data;
  unsigned packet_len, offset = 0, packet_no = 0;
  unsigned len = tvb_captured_length(tvb);
  proto_item *ti;
  proto_tree *packet_tree;
  stream_t *sd;
  wmem_map_t *results;

  if (ctx == NULL || ctx->drm == NULL || ctx->stream < 0 || ctx->stream > 3)
    return false;
  sd = &ctx->drm->stream_data[ctx->stream];
  if (!sd->valid || sd->audio_not_data || !sd->packet_mode_indicator)
    return false;
  if (sd->packet_length == 0)   /* not a valid packet length (1-255) */
    return false;
  if (sd->packet_fec)           /* FEC frames (SDC type 14) are not decoded */
    return false;

  ti = proto_tree_add_protocol_format(tree, proto_drm_packet_mode, tvb, 0, -1,
      "DRM data in stream %d", ctx->stream);
  packet_tree = proto_item_add_subtree(ti, ett_msc_data);

  results = (wmem_map_t *)p_get_proto_data(wmem_file_scope(), pinfo, proto_drm_packet_mode, 0);
  packet_len = sd->packet_length + 3;
  proto_item_append_text(ti, " %u byte packets", packet_len);
  while (offset + packet_len <= len) {
    tvbuff_t *new_tvb = tvb_new_subset_length(tvb, offset, packet_len);
    dissect_one_packet(new_tvb, pinfo, packet_tree, ctx, packet_no, &results);
    offset += packet_len;
    packet_no++;
  }
  if (offset < len) {
    proto_item *pi = proto_tree_add_item(packet_tree, hf_packet_trailing, tvb, offset, -1, ENC_NA);
    expert_add_info(pinfo, pi, &ei_packet_trailing);
  }
  return true;
}
