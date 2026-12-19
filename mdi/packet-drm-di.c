/* packet-drm-di.c
 * Routines for Digital Radio Mondiale Multiplex Distribution Interface Protocol
 * Copyright 2007, British Broadcasting Corporation
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Protocol info
 * Ref: ETSI DRM MDI (ETSI TS 102 820)
 *      ETSI DRM RSCI (ETSI TS 102 349)
 *
 * This plugin hooks into the in-tree DCP (ETSI) dissector (packet-dcp-etsi.c)
 * via its "dcp-tpl.ptr" tag table, and adds the DRM payload layers:
 * MDI/DI, FAC, SDC, MSC, DRM packet mode and RSCI.
 */

#define WS_BUILD_DLL
#include <wireshark.h>
#include <wsutil/plugins.h>
#include <epan/packet.h>
#include <epan/proto_data.h>
#include <epan/conversation.h>
#include <string.h>
#include <time.h>
#include "packet-drm-di.h"
#include "drm-data.h"

WS_DLL_PUBLIC_DEF const char plugin_version[] = "1.0.0";
WS_DLL_PUBLIC_DEF const int plugin_want_major = WIRESHARK_VERSION_MAJOR;
WS_DLL_PUBLIC_DEF const int plugin_want_minor = WIRESHARK_VERSION_MINOR;

WS_DLL_PUBLIC void plugin_register(void);
WS_DLL_PUBLIC uint32_t plugin_describe(void);

void MjdToDate(guint32 Mjd, guint32 *Year, guint32 *Month, guint32 *Day);

/* forward reference */
static int dissect_di(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data);

static dissector_table_t di_dissector_table;

int proto_drm_di = -1;

static dissector_handle_t di_handle;
static dissector_handle_t fac_handle;

static int hf_di_tlv = -1;
static int hf_di_robm = -1;
static int hf_di_utco = -1;
static int hf_di_tist = -1;
static int hf_di_tist_s = -1;
static int hf_di_tist_ms = -1;
static int hf_di_dlfc = -1;

/* Initialize the subtree pointers */
static gint ett_di = -1;

static const value_string robm_vals[] = {
	{ 0x0,	"Mode A" },
	{ 0x1,	"Mode B" },
	{ 0x2,	"Mode C" },
	{ 0x3,	"Mode D" },
	{ 0,	NULL }
};

drm_data_t *
get_drm_data(packet_info *pinfo)
{
  return (drm_data_t *)p_get_proto_data(wmem_file_scope(), pinfo, proto_drm_di, 0);
}

static int
dissect_di(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  proto_tree *di_tree;
  guint offset = 0;
  proto_item *ti;
  conversation_t *conversation;
  drm_data_t *drm_data;

  /* Look up the conversation and keep the multiplex description there,
   * so that later packets (FAC/SDC/MSC) can use the signalled parameters. */
  conversation = find_conversation(pinfo->num, &pinfo->src, &pinfo->dst,
      conversation_pt_to_conversation_type(pinfo->ptype),
      pinfo->srcport, pinfo->destport, 0);
  if (conversation == NULL) {
    conversation = conversation_new(pinfo->num, &pinfo->src, &pinfo->dst,
        conversation_pt_to_conversation_type(pinfo->ptype),
        pinfo->srcport, pinfo->destport, 0);
  }
  drm_data = (drm_data_t *)conversation_get_proto_data(conversation, proto_drm_di);
  if (drm_data == NULL) {
    drm_data = wmem_new0(wmem_file_scope(), drm_data_t);
    conversation_add_proto_data(conversation, proto_drm_di, drm_data);
  }
  /* let the sub-dissectors fill in our data structure */
  p_add_proto_data(wmem_file_scope(), pinfo, proto_drm_di, 0, drm_data);

  /* Clear out stuff in the info column */
  col_clear(pinfo->cinfo, COL_INFO);
  col_set_str(pinfo->cinfo, COL_PROTOCOL, "DRM-DI");

  ti = proto_tree_add_item(tree, proto_drm_di, tvb, 0, -1, ENC_NA);
  di_tree = proto_item_add_subtree(ti, ett_di);

  while (offset < tvb_captured_length(tvb)) {
    char *tag = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, 4, ENC_ASCII);
    offset += 4;
    guint32 bits = tvb_get_ntohl(tvb, offset);
    offset += 4;
    guint32 bytes = bits / 8;
    if (bits % 8)
      bytes++;
    if (strcmp(tag, "*ptr") == 0) {
      drm_data->maj = tvb_get_ntohs(tvb, offset + 4);
      drm_data->min = tvb_get_ntohs(tvb, offset + 6);
      char *prot = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, 4, ENC_ASCII);
      proto_item_append_text(ti, " %s rev %d.%d", prot, drm_data->maj, drm_data->min);
    } else if (strcmp(tag, "robm") == 0) {
      if (bytes == 1) {
        drm_data->robm = tvb_get_uint8(tvb, offset);
        proto_tree_add_item(di_tree, hf_di_robm, tvb, offset, 1, ENC_BIG_ENDIAN);
      } else {
        proto_tree_add_protocol_format(di_tree, proto_drm_di, tvb, offset, 0,
            "robm (not synced)");
      }
    } else if (strcmp(tag, "tist") == 0) {
      guint64 seconds = tvb_get_ntoh64(tvb, offset);
      guint16 ms = seconds & 0x3ff;
      seconds = (seconds >> 10) & 0xffffffffffULL;
      drm_data->tist.secs = (time_t)seconds;
      drm_data->tist.nsecs = 1000000UL * ms;
      proto_tree_add_item(di_tree, hf_di_utco, tvb, offset, 2, ENC_BIG_ENDIAN);
      proto_tree_add_time(di_tree, hf_di_tist, tvb, offset, 8, &drm_data->tist);
      time_t epoch = 946684800L + drm_data->tist.secs;
      struct tm *ts = gmtime(&epoch);
      if (ts != NULL) {
        proto_tree_add_protocol_format(di_tree, proto_drm_di, tvb, offset, 8,
            "tist %04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
            ts->tm_year + 1900, ts->tm_mon + 1, ts->tm_mday,
            ts->tm_hour, ts->tm_min, ts->tm_sec, ms);
      }
    } else if (strcmp(tag, "dlfc") == 0) {
      proto_tree_add_item(di_tree, hf_di_dlfc, tvb, offset, bytes, ENC_BIG_ENDIAN);
    } else {
      tvbuff_t *next_tvb = tvb_new_subset_length(tvb, offset, bytes);
      if (!dissector_try_string_with_data(di_dissector_table, tag, next_tvb,
              pinfo, di_tree, true, NULL)) {
        proto_tree_add_protocol_format(di_tree, proto_drm_di, tvb, offset, bytes,
            "%s", tag);
      }
    }
    offset += bytes;
  }
  return tvb_captured_length(tvb);
}

/* The in-tree DCP-TPL dissector (packet-dcp-etsi.c, dissect_tpl) looks up
 * each tag item by its *tag name* ("*ptr", "fac_", "sdc_", ...) in the
 * "dcp-tpl.ptr" table and hands over only that item's value. It never
 * dispatches on the protocol type carried in the *ptr value ("DMDI",
 * "RSCI"), so registering those strings there means dissect_di() is never
 * called. Instead we take over DCP-AF payload type 'T', run Wireshark's own
 * TPL dissector first (so the generic tag list stays visible), and then run
 * dissect_di() over the complete tag packet when *ptr says DMDI or RSCI.
 * DAB EDI ("DETI") and other users of DCP are left alone. */
static dissector_handle_t tpl_handle;     /* in-tree "dcp-tpl" */
static dissector_handle_t tpl_drm_handle; /* ours, on "dcp-af.pt" 'T' */

static bool
tpl_is_drm(tvbuff_t *tvb)
{
  unsigned offset = 0;
  unsigned len = tvb_captured_length(tvb);

  while (offset + 8 <= len) {
    uint32_t bits = tvb_get_ntohl(tvb, offset + 4);
    uint32_t bytes = bits / 8 + ((bits % 8) ? 1 : 0);
    if (tvb_memeql(tvb, offset, (const uint8_t *)"*ptr", 4) == 0) {
      if (bytes < 4 || offset + 12 > len)
        return false;
      return tvb_memeql(tvb, offset + 8, (const uint8_t *)"DMDI", 4) == 0 ||
             tvb_memeql(tvb, offset + 8, (const uint8_t *)"RSCI", 4) == 0;
    }
    if (bytes > len - offset - 8)
      break;
    offset += 8 + bytes;
  }
  return false;
}

static int
dissect_tpl_drm(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
  if (tpl_handle != NULL)
    call_dissector_with_data(tpl_handle, tvb, pinfo, tree, data);

  if (tpl_is_drm(tvb))
    call_dissector_with_data(di_handle, tvb, pinfo, tree, data);

  return tvb_captured_length(tvb);
}

void
proto_reg_handoff_drm_di(void)
{
  di_handle = create_dissector_handle(dissect_di, proto_drm_di);

  /* Plugin hand-offs run after the built-in ones, so this replaces the
   * in-tree 'T' -> "dcp-tpl" entry. Use dissector_add_uint(), not
   * dissector_change_uint(): the latter is the Decode As API and is undone
   * when Wireshark resets Decode As entries while loading preferences. */
  tpl_handle = find_dissector("dcp-tpl");
  tpl_drm_handle = create_dissector_handle(dissect_tpl_drm, proto_drm_di);
  dissector_add_uint("dcp-af.pt", 'T', tpl_drm_handle);

  /* Named registration so the SDC type 10 element can call the FAC
   * dissector via find_dissector("drm-fac"). */
  fac_handle = register_dissector("drm-fac", dissect_fac, proto_drm_fac);
  dissector_add_string("drm-di.tag", "fac_", fac_handle);

  register_sdc_dissectors(proto_drm_di);
  register_msc_dissectors(proto_drm_di);
  register_rsci_dissectors(proto_drm_di);
  proto_reg_handoff_drm_packet_mode();
}

void
proto_register_drm_di(void)
{
  static hf_register_info hf[] = {
    {&hf_di_tlv,
     {"tag", "drm-di.tlv",
      FT_BYTES, BASE_NONE, NULL, 0,
      "Tag Packet", HFILL}
     },
    {&hf_di_robm,
     {"Robustness", "drm-di.robm",
      FT_UINT8, BASE_DEC, VALS(robm_vals), 0,
      "Robustness Mode", HFILL}
     },
    {&hf_di_utco,
     {"Leap seconds", "drm-di.utco",
      FT_UINT16, BASE_DEC, NULL, 0xfffc,
      "leap seconds since DRM t0", HFILL}
     },
    {&hf_di_tist,
     {"tist", "drm-di.tist",
      FT_RELATIVE_TIME, BASE_NONE, NULL, 0,
      "time since DRM t0", HFILL}
     },
    {&hf_di_tist_s,
     {"seconds", "drm-di.tist.seconds",
      FT_UINT64, BASE_DEC, NULL, 0,
      "seconds since DRM t0", HFILL}
     },
    {&hf_di_tist_ms,
     {"milliseconds", "drm-di.tist.ms",
      FT_UINT16, BASE_DEC, NULL, 0x3ff,
      "milliseconds", HFILL}
     },
    {&hf_di_dlfc,
     {"Frame Number", "drm-di.dlfc",
      FT_UINT32, BASE_DEC, NULL, 0,
      "logical frame number", HFILL}
     }
  };

  /* Setup protocol subtree array */
  static gint *ett[] = {
    &ett_di
  };

  proto_drm_di = proto_register_protocol("DRM Distribution Interfaces, DI",
      "DRM-DI", "drm-di");

  proto_register_field_array(proto_drm_di, hf, array_length(hf));
  proto_register_subtree_array(ett, array_length(ett));

  /* subdissector code */
  di_dissector_table = register_dissector_table("drm-di.tag", "DI Tag Packet",
      proto_drm_di, FT_STRING, STRING_CASE_SENSITIVE);

  proto_register_drm_fac(proto_drm_di);
  proto_register_drm_sdc(proto_drm_di);
  proto_register_drm_msc(proto_drm_di);
  proto_register_drm_rsci(proto_drm_di);
  proto_register_drm_packet_mode();
}

void
plugin_register(void)
{
  static proto_plugin plug;

  plug.register_protoinfo = proto_register_drm_di;
  plug.register_handoff = proto_reg_handoff_drm_di;
  proto_register_plugin(&plug);
}

uint32_t
plugin_describe(void)
{
  return WS_PLUGIN_DESC_DISSECTOR;
}