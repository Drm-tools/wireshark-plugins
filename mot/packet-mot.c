/* packet-mot.c
 * Routines for ETSI DAB/DRM MOT Protocol
 * Copyright 2006, British Broadcasting Corporation
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Hooks as a heuristic dissector onto the "drm-packet-mode" table provided
 * by the DRM packet mode dissector (mdi/packet-drm-packet-mode.c).
 */

#define WS_BUILD_DLL
#include <wireshark.h>
#include <wsutil/plugins.h>
#include <epan/packet.h>
#include <epan/prefs.h>
#include <string.h>

WS_DLL_PUBLIC_DEF const char plugin_version[] = "1.0.0";
WS_DLL_PUBLIC_DEF const int plugin_want_major = WIRESHARK_VERSION_MAJOR;
WS_DLL_PUBLIC_DEF const int plugin_want_minor = WIRESHARK_VERSION_MINOR;

WS_DLL_PUBLIC void plugin_register(void);
WS_DLL_PUBLIC uint32_t plugin_describe(void);

/* forward reference */
void proto_register_mot(void);
void proto_reg_handoff_mot(void);
static bool dissect_mot(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data);
static bool dissect_data_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree);

static int proto_mot = -1;

/* Initialize the subtree pointers */
static gint ett_mot = -1;
static gint ett_mot_payload = -1;

static int hf_ext_flag = -1;
static int hf_crc_flag = -1;
static int hf_seg_flag = -1;
static int hf_ua_flag = -1;
static int hf_data_group_type = -1;
static int hf_ci = -1;
static int hf_ri = -1;
static int hf_ext_field = -1;
static int hf_seglast = -1;
static int hf_segnum = -1;
static int hf_dg_data = -1;
static int hf_dg_crc = -1;
static int hf_uafrfa = -1;
static int hf_uaftid_flag = -1;
static int hf_uafli = -1;
static int hf_uaftid = -1;
static int hf_uafadr = -1;
static int hf_dir_cf = -1;
static int hf_dir_size = -1;
static int hf_dir_no_objects = -1;
static int hf_dir_period = -1;
static int hf_dir_segsize = -1;
static int hf_dir_ext_len = -1;
static int hf_seg_rep = -1;
static int hf_seg_size = -1;

void
plugin_register(void)
{
  static proto_plugin plug;

  plug.register_protoinfo = proto_register_mot;
  plug.register_handoff = proto_reg_handoff_mot;
  proto_register_plugin(&plug);
}

uint32_t
plugin_describe(void)
{
  return WS_PLUGIN_DESC_DISSECTOR;
}

void
proto_register_mot(void)
{
  static hf_register_info hf_mot[] = {
    {&hf_ext_flag,
     {"Extension Flag", "mot.dg.extflag",
      FT_BOOLEAN, 8, NULL, 0x80,
      "Extension field presence", HFILL}
     },
    {&hf_crc_flag,
     {"CRC Flag", "mot.dg.crcflag",
      FT_BOOLEAN, 8, NULL, 0x40,
      "CRC presence", HFILL}
     },
    {&hf_seg_flag,
     {"Segment Flag", "mot.dg.segflag",
      FT_BOOLEAN, 8, NULL, 0x20,
      "Segmented", HFILL}
     },
    {&hf_ua_flag,
     {"User access flag", "mot.dg.uaflag",
      FT_BOOLEAN, 8, NULL, 0x10,
      "user access field presence", HFILL}
     },
    {&hf_data_group_type,
     {"data group type", "mot.dg.type",
      FT_UINT8, BASE_DEC, NULL, 0x0f,
      "type of data group", HFILL}
     },
    {&hf_ci,
     {"continuity index", "mot.dg.ci",
      FT_UINT8, BASE_DEC, NULL, 0xf0,
      "sequence no", HFILL}
     },
    {&hf_ri,
     {"repetition index", "mot.dg.ri",
      FT_UINT8, BASE_DEC, NULL, 0x0f,
      "repeat count", HFILL}
     },
    {&hf_ext_field,
     {"extension field", "mot.dg.ext",
      FT_UINT16, BASE_HEX, NULL, 0x00,
      "ext field", HFILL}
     },
    {&hf_segnum,
     {"Segment", "mot.dg.session.segment",
      FT_UINT16, BASE_DEC, NULL, 0x7fff,
      "segment number", HFILL}
     },
    {&hf_seglast,
     {"last", "mot.dg.session.last_segment",
      FT_BOOLEAN, 16, NULL, 0x8000,
      "last segment", HFILL}
     },
    {&hf_uafrfa,
     {"rfa", "mot.dg.uaf.rfa",
      FT_UINT8, BASE_HEX, NULL, 0xe0,
      "reserved", HFILL}
     },
    {&hf_uaftid_flag,
     {"tid flag", "mot.dg.uaf.tid_flag",
      FT_BOOLEAN, 8, NULL, 0x10,
      "transport id present flag", HFILL}
     },
    {&hf_uafli,
     {"length", "mot.dg.uaf.li",
      FT_UINT8, BASE_DEC, NULL, 0x0f,
      "uaf length", HFILL}
     },
    {&hf_uaftid,
     {"tid", "mot.dg.uaf.tid",
      FT_UINT16, BASE_HEX, NULL, 0,
      "transport id", HFILL}
     },
    {&hf_uafadr,
     {"address", "mot.dg.uaf.address",
      FT_BYTES, BASE_NONE, NULL, 0,
      "end user address field", HFILL}
     },
    {&hf_dg_data,
     {"data", "mot.dg.data",
      FT_BYTES, BASE_NONE, NULL, 0,
      "data field", HFILL}
     },
    {&hf_dg_crc,
     {"CRC", "mot.dg.crc",
      FT_UINT16, BASE_HEX, NULL, 0x00,
      "crc field", HFILL}
     },
    {&hf_dir_cf,
     {"compression flag", "mot.dir.cf",
      FT_BOOLEAN, 8, NULL, 0x80,
      "compression flag", HFILL}
     },
    {&hf_dir_size,
     {"size", "mot.dir.size",
      FT_UINT32, BASE_DEC, NULL, 0x3FFFFFFF,
      "directory size", HFILL}
     },
    {&hf_dir_no_objects,
     {"no of objects", "mot.dir.count",
      FT_UINT16, BASE_DEC, NULL, 0,
      "no of objects", HFILL}
     },
    {&hf_dir_period,
     {"period", "mot.dir.period",
      FT_UINT24, BASE_DEC, NULL, 0,
      "carousel period", HFILL}
     },
    {&hf_dir_segsize,
     {"segment size", "mot.dir.segsize",
      FT_UINT16, BASE_DEC, NULL, 0x1FFF,
      "segment size", HFILL}
     },
    {&hf_dir_ext_len,
     {"extension length", "mot.dir.extlen",
      FT_UINT16, BASE_DEC, NULL, 0,
      "extension length", HFILL}
     },
    {&hf_seg_rep,
     {"repetition count", "mot.segmentation.rep",
      FT_UINT16, BASE_DEC, NULL, 0xE000,
      "repetition count", HFILL}
     },
    {&hf_seg_size,
     {"segment size", "mot.segmentation.segsize",
      FT_UINT16, BASE_DEC, NULL, 0x1FFF,
      "segment size", HFILL}
     }
    };

  /* Setup protocol subtree array */
  static gint *ett[] = {
    &ett_mot,
    &ett_mot_payload
  };

  proto_mot = proto_register_protocol("Multimedia Object Transfer",
      "MOT", "mot");

  prefs_register_protocol(proto_mot, proto_reg_handoff_mot);
  proto_register_field_array(proto_mot, hf_mot, array_length(hf_mot));
  proto_register_subtree_array(ett, array_length(ett));
}

void
proto_reg_handoff_mot(void)
{
  heur_dissector_add("drm-packet-mode", dissect_mot,
      "MOT over DRM packet mode", "mot_drm_packet_mode", proto_mot, HEURISTIC_ENABLE);
}

static int
dissect_extension_header(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree,
    guint16 start_offset)
{
  guint offset = start_offset;
  guint8 header = tvb_get_uint8(tvb, offset++);
  guint8 paramid = header & 0x3f;
  guint16 datalen = 0;

  switch (header >> 6) {
    case 0:
      datalen = 0;
      break;
    case 1:
      datalen = 1;
      break;
    case 2:
      datalen = 4;
      break;
    case 3:
      datalen = tvb_get_uint8(tvb, offset);
      if (datalen & 0x80) {
        datalen = tvb_get_ntohs(tvb, offset) & 0x7fff;
        offset += 2;
      } else {
        offset++;
      }
      break;
  }
  offset += datalen;
  proto_tree_add_protocol_format(tree, proto_mot, tvb, start_offset, offset - start_offset,
      "parameter 0x%x with %d byte value", paramid, datalen);
  return offset;
}

static void
dissect_dg6(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
  guint offset = 0;
  guint16 ext_len;
  proto_tree *dir_tree;
  proto_item *dir_ti = proto_tree_add_protocol_format(tree, proto_mot, tvb, 0, -1,
      "MOT Directory");

  dir_tree = proto_item_add_subtree(dir_ti, ett_mot);
  proto_tree_add_item(dir_tree, hf_dir_cf, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(dir_tree, hf_dir_size, tvb, offset, 4, ENC_BIG_ENDIAN);
  offset += 4;
  proto_tree_add_item(dir_tree, hf_dir_no_objects, tvb, offset, 2, ENC_BIG_ENDIAN);
  offset += 2;
  proto_tree_add_item(dir_tree, hf_dir_period, tvb, offset, 3, ENC_BIG_ENDIAN);
  offset += 3;
  proto_tree_add_item(dir_tree, hf_dir_segsize, tvb, offset, 2, ENC_BIG_ENDIAN);
  offset += 2;
  proto_tree_add_item(dir_tree, hf_dir_ext_len, tvb, offset, 2, ENC_BIG_ENDIAN);
  ext_len = tvb_get_ntohs(tvb, offset);
  offset += 2;
  if (ext_len > 0) {
    guint16 n = offset;
    offset += ext_len;
    while (n < offset)
      n = dissect_extension_header(tvb, pinfo, dir_tree, n);
  }
}

static bool
dissect_data_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
  guint offset = 0;
  /* data group header EN 300 401 para 5.3.3.1 */
  guint8 header0 = tvb_get_uint8(tvb, offset++);
  gboolean extflag = (header0 >> 7) & 1;
  gboolean crcflag = (header0 >> 6) & 1;
  gboolean segflag = (header0 >> 5) & 1;
  gboolean uaflag = (header0 >> 4) & 1;
  guint8 dgtype = header0 & 0xf;
  guint8 header1 = tvb_get_uint8(tvb, offset++);
  guint8 ci = (header1 >> 4) & 0xf;
  guint8 ri = header1 & 0xf;
  tvbuff_t *new_tvb;
  proto_tree *dg_tree;
  proto_item *dg_ti;

  if (extflag) {
    offset += 2;
  }

  dg_ti = proto_tree_add_protocol_format(tree, proto_mot, tvb, 0, -1,
      "Data Group type %d", dgtype);
  dg_tree = proto_item_add_subtree(dg_ti, ett_mot);
  offset = 0;
  proto_tree_add_item(dg_tree, hf_ext_flag, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(dg_tree, hf_crc_flag, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(dg_tree, hf_seg_flag, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(dg_tree, hf_ua_flag, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(dg_tree, hf_data_group_type, tvb, offset, 1, ENC_BIG_ENDIAN);
  offset++;
  proto_tree_add_item(dg_tree, hf_ci, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(dg_tree, hf_ri, tvb, offset, 1, ENC_BIG_ENDIAN);
  offset++;
  if (extflag) {
    proto_tree_add_item(dg_tree, hf_ext_field, tvb, offset, 2, ENC_BIG_ENDIAN);
    offset += 2;
  }
  if (segflag || uaflag) {
    proto_item *ti;
    proto_tree *sess_tree;
    guint8 hdr = 0;
    guint16 li = 0, len = 0;
    if (segflag) {
      len = 2;
    }
    if (uaflag) {
      hdr = tvb_get_uint8(tvb, offset + len);
      li = hdr & 0x0f;
      len = len + 1 + li;
    }
    ti = proto_tree_add_protocol_format(dg_tree, proto_mot, tvb, offset, len,
        "Session Header");
    sess_tree = proto_item_add_subtree(ti, ett_mot);
    if (segflag) {
      guint16 segnum = tvb_get_ntohs(tvb, offset);
      segnum = segnum & 0x7fff;
      proto_tree_add_item(sess_tree, hf_seglast, tvb, offset, 2, ENC_BIG_ENDIAN);
      proto_tree_add_item(sess_tree, hf_segnum, tvb, offset, 2, ENC_BIG_ENDIAN);
      offset += 2;
      proto_item_append_text(dg_ti, " seg %d", segnum);
    }
    if (uaflag) {
      proto_tree_add_item(sess_tree, hf_uafrfa, tvb, offset, 1, ENC_BIG_ENDIAN);
      proto_tree_add_item(sess_tree, hf_uaftid_flag, tvb, offset, 1, ENC_BIG_ENDIAN);
      proto_tree_add_item(sess_tree, hf_uafli, tvb, offset, 1, ENC_BIG_ENDIAN);
      offset++;
      if (hdr & 0x10) {
        guint16 tid = tvb_get_ntohs(tvb, offset);
        proto_tree_add_item(sess_tree, hf_uaftid, tvb, offset, 2, ENC_BIG_ENDIAN);
        offset += 2;
        li -= 2;
        proto_item_append_text(dg_ti, " transport id %d", tid);
      }
      if (li > 0)
        proto_tree_add_item(sess_tree, hf_uafadr, tvb, offset, li, ENC_NA);
      offset += li;
    }
  }
  proto_tree_add_item(dg_tree, hf_seg_rep, tvb, offset, 2, ENC_BIG_ENDIAN);
  proto_tree_add_item(dg_tree, hf_seg_size, tvb, offset, 2, ENC_BIG_ENDIAN);
  offset += 2;

  if (crcflag) {
    guint payload_len = tvb_captured_length(tvb) - offset - 2;
    proto_tree_add_item(tree, hf_dg_data, tvb, offset, payload_len, ENC_NA);
    new_tvb = tvb_new_subset_length(tvb, offset, payload_len);
    offset += payload_len;
    proto_tree_add_item(tree, hf_dg_crc, tvb, offset, 2, ENC_BIG_ENDIAN);
  } else {
    new_tvb = tvb_new_subset_remaining(tvb, offset);
    proto_tree_add_item(tree, hf_dg_data, tvb, offset, -1, ENC_NA);
  }
  switch (dgtype) {
    case 6:
      dissect_dg6(new_tvb, pinfo, tree);
      break;
    default:
      break;
  }
  /* ci/ri are decoded for the info column text above; keep them referenced */
  (void)ci;
  (void)ri;
  return true;
}

static bool
dissect_mot(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  proto_tree *mot_tree;
  proto_item *ti = proto_tree_add_protocol_format(tree, proto_mot, tvb, 0, -1,
      "Multimedia Object Transfer (MOT)");

  mot_tree = proto_item_add_subtree(ti, ett_mot);
  dissect_data_group(tvb, pinfo, mot_tree);
  return true;
}