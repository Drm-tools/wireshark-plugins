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
 * Ref: ETSI EN 300 401 clause 5.3.3 (MSC data groups),
 *      ETSI EN 301 234 (MOT)
 *
 * Hooks as a heuristic dissector onto the "drm-packet-mode" table provided
 * by the DRM packet mode dissector (mdi/packet-drm-packet-mode.c).
 */

#define WS_BUILD_DLL
#include <wireshark.h>
#include <wsutil/plugins.h>
#include <epan/packet.h>
#include <epan/expert.h>
#include <string.h>
#include "drm-compat.h"
#include "crcdrm.h"

#ifndef VERSION
#define VERSION "1.1.0"
#endif

WS_DLL_PUBLIC_DEF const char plugin_version[] = VERSION;
WS_DLL_PUBLIC_DEF const int plugin_want_major = WIRESHARK_VERSION_MAJOR;
WS_DLL_PUBLIC_DEF const int plugin_want_minor = WIRESHARK_VERSION_MINOR;

WS_DLL_PUBLIC void plugin_register(void);
WS_DLL_PUBLIC uint32_t plugin_describe(void);

void proto_register_mot(void);
void proto_reg_handoff_mot(void);
static bool dissect_mot(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data);

static int proto_mot = -1;

/* Initialize the subtree pointers */
static int ett_mot = -1;
static int ett_mot_dg = -1;
static int ett_mot_session = -1;
static int ett_mot_dir = -1;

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
static int hf_dg_crc_ok = -1;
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

static expert_field ei_mot_bad_length = EI_INIT;

static const value_string dg_type_vals[] = {
	{ 3,	"MOT header" },
	{ 4,	"MOT body" },
	{ 5,	"MOT body (scrambled)" },
	{ 6,	"MOT directory" },
	{ 7,	"MOT directory (compressed)" },
	{ 0,	NULL }
};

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
      FT_UINT8, BASE_DEC, VALS(dg_type_vals), 0x0f,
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
    {&hf_dg_crc_ok,
     {"CRC OK", "mot.dg.crc_ok",
      FT_BOOLEAN, BASE_NONE, NULL, 0,
      "CRC OK", HFILL}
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

  static ei_register_info ei[] = {
    { &ei_mot_bad_length,
      { "mot.bad_length", PI_MALFORMED, PI_ERROR,
        "Length field does not fit the data group", EXPFILL }}
  };

  /* Setup protocol subtree array */
  static int *ett[] = {
    &ett_mot,
    &ett_mot_dg,
    &ett_mot_session,
    &ett_mot_dir
  };
  expert_module_t *expert_mot;

  proto_mot = proto_register_protocol("Multimedia Object Transfer",
      "MOT", "mot");

  proto_register_field_array(proto_mot, hf_mot, array_length(hf_mot));
  proto_register_subtree_array(ett, array_length(ett));
  expert_mot = expert_register_protocol(proto_mot);
  expert_register_field_array(expert_mot, ei, array_length(ei));
}

void
proto_reg_handoff_mot(void)
{
  /* The list comes from the drm-di plugin. Without it there is nothing
   * to attach to, and heur_dissector_add() would report a dissector bug. */
  if (find_heur_dissector_list("drm-packet-mode") == NULL) {
    ws_info("MOT: the drm-di plugin is not loaded, MOT over DRM packet mode is not available");
    return;
  }
  heur_dissector_add("drm-packet-mode", dissect_mot,
      "MOT over DRM packet mode", "mot_drm_packet_mode", proto_mot, HEURISTIC_ENABLE);
}

/* Parsed data group headers (EN 300 401 clause 5.3.3), checked before
 * anything is added to the tree so the heuristic can say no cleanly. */
typedef struct {
  bool extflag, crcflag, segflag, uaflag;
  uint8_t dgtype, ci, ri;
  bool last;
  unsigned segnum;
  bool has_tid;
  unsigned tid;
  unsigned uaf_len;        /* user access field length (li) */
  unsigned seg_hdr_offset; /* MOT segmentation header */
  unsigned data_offset;    /* segment data */
  unsigned data_len;
  unsigned seg_size;       /* from the segmentation header */
} mot_dg_t;

static bool
parse_data_group(tvbuff_t *tvb, packet_info *pinfo, mot_dg_t *dg)
{
  unsigned len = tvb_captured_length(tvb);
  unsigned offset = 2;
  uint8_t h0, h1;

  if (len < 2)
    return false;
  h0 = tvb_get_uint8(tvb, 0);
  h1 = tvb_get_uint8(tvb, 1);
  memset(dg, 0, sizeof(*dg));
  dg->extflag = (h0 & 0x80) != 0;
  dg->crcflag = (h0 & 0x40) != 0;
  dg->segflag = (h0 & 0x20) != 0;
  dg->uaflag = (h0 & 0x10) != 0;
  dg->dgtype = h0 & 0x0f;
  dg->ci = h1 >> 4;
  dg->ri = h1 & 0x0f;

  /* MOT uses data group types 3-7, always segmented and always with a
   * transport id in the user access field. */
  if (dg->dgtype < 3 || dg->dgtype > 7 || !dg->segflag || !dg->uaflag)
    return false;
  if (dg->extflag)
    offset += 2;
  if (offset + 3 > len)
    return false;
  dg->last = (tvb_get_uint8(tvb, offset) & 0x80) != 0;
  dg->segnum = tvb_get_ntohs(tvb, offset) & 0x7fff;
  offset += 2;
  {
    uint8_t uah = tvb_get_uint8(tvb, offset);
    dg->has_tid = (uah & 0x10) != 0;
    dg->uaf_len = uah & 0x0f;
    if (!dg->has_tid || dg->uaf_len < 2)
      return false;
    offset++;
    if (offset + dg->uaf_len > len)
      return false;
    dg->tid = tvb_get_ntohs(tvb, offset);
    offset += dg->uaf_len;
  }
  dg->seg_hdr_offset = offset;
  if (offset + 2 + (dg->crcflag ? 2u : 0u) > len)
    return false;
  dg->seg_size = tvb_get_ntohs(tvb, offset) & 0x1fff;
  dg->data_offset = offset + 2;
  dg->data_len = len - dg->data_offset - (dg->crcflag ? 2 : 0);

  if (dg->crcflag) {
    /* CRC over the whole data group (CCITT, inverted, as DRM packets) */
    const uint8_t *buf = (const uint8_t *)tvb_memdup(pinfo->pool, tvb, 0, len);
    return crc_drm((const char *)buf, len, 16, 0x11021, 1) == 0xe2f0;
  }
  /* no CRC to go by: the segment size must match */
  return dg->seg_size == dg->data_len;
}

static unsigned
dissect_extension_header(tvbuff_t *tvb, proto_tree *tree, unsigned start_offset)
{
  unsigned offset = start_offset;
  uint8_t header = tvb_get_uint8(tvb, offset++);
  uint8_t paramid = header & 0x3f;
  unsigned datalen = 0;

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
      "parameter 0x%x with %u byte value", paramid, datalen);
  return offset;
}

/* Directory header; only segment 0 of a directory starts with it. */
static void
dissect_dg6(tvbuff_t *tvb, proto_tree *tree)
{
  unsigned offset = 0;
  unsigned ext_len, end;
  proto_tree *dir_tree;

  dir_tree = proto_tree_add_subtree(tree, tvb, 0, -1, ett_mot_dir, NULL, "MOT Directory");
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
  end = offset + ext_len;
  while (offset < end)
    offset = dissect_extension_header(tvb, dir_tree, offset);
}

static bool
dissect_mot(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  mot_dg_t dg;
  proto_item *ti, *ci;
  proto_tree *mot_tree, *dg_tree;
  unsigned offset = 0;
  tvbuff_t *seg_tvb;

  if (!parse_data_group(tvb, pinfo, &dg))
    return false;

  col_set_str(pinfo->cinfo, COL_PROTOCOL, "MOT");
  col_append_sep_fstr(pinfo->cinfo, COL_INFO, " ", "%s tid %u seg %u%s",
      val_to_str_const(dg.dgtype, dg_type_vals, "?"), dg.tid, dg.segnum,
      dg.last ? " (last)" : "");

  ti = proto_tree_add_protocol_format(tree, proto_mot, tvb, 0, -1,
      "Multimedia Object Transfer (MOT), %s, transport id %u, segment %u",
      val_to_str_const(dg.dgtype, dg_type_vals, "?"), dg.tid, dg.segnum);
  mot_tree = proto_item_add_subtree(ti, ett_mot);

  dg_tree = proto_tree_add_subtree_format(mot_tree, tvb, 0, -1, ett_mot_dg, NULL,
      "Data Group type %u", dg.dgtype);
  proto_tree_add_item(dg_tree, hf_ext_flag, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(dg_tree, hf_crc_flag, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(dg_tree, hf_seg_flag, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(dg_tree, hf_ua_flag, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(dg_tree, hf_data_group_type, tvb, offset, 1, ENC_BIG_ENDIAN);
  offset++;
  proto_tree_add_item(dg_tree, hf_ci, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(dg_tree, hf_ri, tvb, offset, 1, ENC_BIG_ENDIAN);
  offset++;
  if (dg.extflag) {
    proto_tree_add_item(dg_tree, hf_ext_field, tvb, offset, 2, ENC_BIG_ENDIAN);
    offset += 2;
  }

  {
    proto_tree *sess_tree = proto_tree_add_subtree(dg_tree, tvb, offset,
        dg.seg_hdr_offset - offset, ett_mot_session, NULL, "Session Header");
    proto_tree_add_item(sess_tree, hf_seglast, tvb, offset, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(sess_tree, hf_segnum, tvb, offset, 2, ENC_BIG_ENDIAN);
    offset += 2;
    proto_tree_add_item(sess_tree, hf_uafrfa, tvb, offset, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(sess_tree, hf_uaftid_flag, tvb, offset, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(sess_tree, hf_uafli, tvb, offset, 1, ENC_BIG_ENDIAN);
    offset++;
    proto_tree_add_item(sess_tree, hf_uaftid, tvb, offset, 2, ENC_BIG_ENDIAN);
    if (dg.uaf_len > 2)
      proto_tree_add_item(sess_tree, hf_uafadr, tvb, offset + 2, dg.uaf_len - 2, ENC_NA);
    offset += dg.uaf_len;
  }

  /* MOT segmentation header */
  proto_tree_add_item(dg_tree, hf_seg_rep, tvb, offset, 2, ENC_BIG_ENDIAN);
  ci = proto_tree_add_item(dg_tree, hf_seg_size, tvb, offset, 2, ENC_BIG_ENDIAN);
  if (dg.seg_size != dg.data_len)
    expert_add_info_format(pinfo, ci, &ei_mot_bad_length,
        "Segment size %u, but the segment carries %u bytes", dg.seg_size, dg.data_len);
  offset += 2;

  seg_tvb = tvb_new_subset_length(tvb, offset, dg.data_len);
  if (dg.data_len > 0)
    proto_tree_add_item(dg_tree, hf_dg_data, tvb, offset, dg.data_len, ENC_NA);
  offset += dg.data_len;
  if (dg.crcflag) {
    ci = proto_tree_add_item(dg_tree, hf_dg_crc, tvb, offset, 2, ENC_BIG_ENDIAN);
    proto_item_append_text(ci, " (Ok)");  /* the heuristic only accepts good CRCs */
    ci = proto_tree_add_boolean(dg_tree, hf_dg_crc_ok, tvb, offset, 2, true);
    proto_item_set_generated(ci);
  }

  if (dg.dgtype == 6 && dg.segnum == 0)
    dissect_dg6(seg_tvb, mot_tree);
  return true;
}
