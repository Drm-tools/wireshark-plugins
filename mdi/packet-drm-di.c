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
 * Ref: ETSI DRM MDI (ETSI TS 102 820 V4.1.1)
 *      ETSI DRM RSCI (ETSI TS 102 349 V4.2.1, protocol revision 5.0)
 *
 * This plugin takes over DCP-AF payload type 'T' from the in-tree DCP (ETSI)
 * dissector (packet-dcp-etsi.c), still runs the in-tree TAG packet dissector,
 * and adds the DRM payload layers: MDI/DI, FAC, SDC, MSC, DRM packet mode
 * and RSCI.
 */

#define WS_BUILD_DLL
#include <wireshark.h>
#include <wsutil/plugins.h>
#include <epan/packet.h>
#include <epan/proto_data.h>
#include <epan/conversation.h>
#include <epan/expert.h>
#include <epan/exceptions.h>
#include <epan/show_exception.h>
#include <string.h>
#include <time.h>
#include "../wireshark-compat.h"
#include "packet-drm-di.h"
#include "drm-data.h"

#ifndef VERSION
#define VERSION "1.1.0"
#endif

WS_DLL_PUBLIC_DEF const char plugin_version[] = VERSION;
WS_DLL_PUBLIC_DEF const int plugin_want_major = WIRESHARK_VERSION_MAJOR;
WS_DLL_PUBLIC_DEF const int plugin_want_minor = WIRESHARK_VERSION_MINOR;

WS_DLL_PUBLIC void plugin_register(void);
WS_DLL_PUBLIC uint32_t plugin_describe(void);

static dissector_table_t di_dissector_table;

int proto_drm_di = -1;
int hf_drm_text = -1;

static dissector_handle_t di_handle;
static dissector_handle_t fac_handle;

static int hf_di_robm = -1;
static int hf_di_utco = -1;
static int hf_di_tist = -1;
static int hf_di_tist_s = -1;
static int hf_di_tist_ms = -1;
static int hf_di_tist_utc = -1;
static int hf_di_dlfc = -1;
static int hf_di_info = -1;

static expert_field ei_di_bad_length = EI_INIT;
static expert_field ei_di_new_revision = EI_INIT;
static expert_field ei_di_rsci4 = EI_INIT;
static expert_field ei_di_rsci_old = EI_INIT;

/* Newest RSCI protocol revision this plugin follows: 5.0, ETSI TS 102 349
 * V4.2.1 (clause 6.6). A newer major revision may change existing tag
 * items, so its packets are decoded with a warning. */
#define RSCI_MAJOR_SUPPORTED 5

/* Initialize the subtree pointers */
static int ett_di = -1;
static int ett_di_tist = -1;

static const value_string robm_vals[] = {
	{ 0x0,	"Mode A" },
	{ 0x1,	"Mode B" },
	{ 0x2,	"Mode C" },
	{ 0x3,	"Mode D" },
	{ 0x4,	"Mode E" },
	{ 0,	NULL }
};

/* Seconds from the Unix epoch to the DRM epoch, 2000-01-01T00:00:00 UTC. */
#define DRM_EPOCH_UNIX 946684800

/* Per-dissection pointers, kept in pinfo->pool. */
typedef struct {
  drm_data_t *data;
  drm_conv_t *conv;
  drm_data_t *msc;  /* state for the MSC streams, if not data; see get_drm_msc_data() */
} drm_pinfo_t;

/* What dissect_di() needs to know about a tag packet before its items. */
typedef struct {
  bool is_rsci;
  bool has_dlfc;
  uint32_t dlfc;
} di_packet_info_t;

drm_data_t *
get_drm_data(packet_info *pinfo)
{
  drm_pinfo_t *p = (drm_pinfo_t *)p_get_proto_data(pinfo->pool, pinfo, proto_drm_di, 0);
  return p ? p->data : NULL;
}

drm_conv_t *
get_drm_conv(packet_info *pinfo)
{
  drm_pinfo_t *p = (drm_pinfo_t *)p_get_proto_data(pinfo->pool, pinfo, proto_drm_di, 0);
  return p ? p->conv : NULL;
}

drm_data_t *
get_drm_msc_data(packet_info *pinfo)
{
  drm_pinfo_t *p = (drm_pinfo_t *)p_get_proto_data(pinfo->pool, pinfo, proto_drm_di, 0);
  if (p == NULL)
    return NULL;
  return p->msc ? p->msc : p->data;
}

/* How many RSCI frames the MSC data lags its FAC and SDC (TS 102 349
 * clauses 5.3.1-5.3.3): none with short interleaving, 4 with long
 * interleaving (modes A-D), 5 with the fixed interleaver of mode E. */
static unsigned
rsci_msc_delay(const drm_data_t *d)
{
  if (!d->fac_seen)
    return 0;
  if (d->rm_flag)
    return 5;
  return d->interleaver_depth == 0 ? 4 : 0;
}

/* First pass, RSCI: the state at the end of frame dlfc - delay, if it was
 * seen; the MSC data in frame dlfc belongs with that frame's FAC and SDC. */
static drm_data_t *
rsci_delayed_state(drm_conv_t *conv, const di_packet_info_t *info)
{
  unsigned delay, idx;
  uint32_t want;

  if (!info->is_rsci || !info->has_dlfc)
    return NULL;
  delay = rsci_msc_delay(&conv->live);
  if (delay == 0)
    return NULL;
  want = info->dlfc - delay;  /* the count wraps modulo 2^32 */
  idx = want % DRM_HIST_LEN;
  if (!conv->hist_valid[idx] || conv->hist_dlfc[idx] != want)
    return NULL;  /* not seen (capture start, lost frame): use the current state */
  return &conv->hist[idx];
}

/* Choose the state this dissection of the frame works on; see get_drm_data()
 * and get_drm_msc_data(). */
static void
setup_drm_state(packet_info *pinfo, const di_packet_info_t *info)
{
  drm_pinfo_t *p = (drm_pinfo_t *)p_get_proto_data(pinfo->pool, pinfo, proto_drm_di, 0);
  if (p != NULL)
    return; /* a second tag packet in the same frame keeps the same state */

  conversation_t *conversation = find_or_create_conversation(pinfo);
  drm_conv_t *conv = (drm_conv_t *)conversation_get_proto_data(conversation, proto_drm_di);
  if (conv == NULL) {
    conv = wmem_new0(wmem_file_scope(), drm_conv_t);
    for (int s = 0; s < 4; s++)
      for (int id = 0; id < 4; id++)
        conv->flow[s][id].last_ci = -1;
    conversation_add_proto_data(conversation, proto_drm_di, conv);
  }

  drm_data_t *start = (drm_data_t *)p_get_proto_data(wmem_file_scope(), pinfo, proto_drm_di, 0);
  drm_data_t *msc = (drm_data_t *)p_get_proto_data(wmem_file_scope(), pinfo, proto_drm_di, 1);
  p = wmem_new0(pinfo->pool, drm_pinfo_t);
  if (!PINFO_FD_VISITED(pinfo)) {
    if (start == NULL) {
      drm_data_t *delayed = rsci_delayed_state(conv, info);
      start = wmem_new(wmem_file_scope(), drm_data_t);
      *start = conv->live;
      p_add_proto_data(wmem_file_scope(), pinfo, proto_drm_di, 0, start);
      if (delayed != NULL) {
        msc = wmem_new(wmem_file_scope(), drm_data_t);
        *msc = *delayed;
        p_add_proto_data(wmem_file_scope(), pinfo, proto_drm_di, 1, msc);
      }
    }
    p->data = &conv->live;
    p->conv = conv;
  } else {
    p->data = wmem_new0(pinfo->pool, drm_data_t);
    if (start != NULL)
      *p->data = *start;
    p->conv = NULL;
  }
  if (msc != NULL) {
    /* a scratch copy: MSC sub-dissectors get a non-const pointer */
    p->msc = wmem_new(pinfo->pool, drm_data_t);
    *p->msc = *msc;
  }
  p_add_proto_data(pinfo->pool, pinfo, proto_drm_di, 0, p);
}

static void
dissect_tist(tvbuff_t *tvb, unsigned offset, proto_tree *tree)
{
  proto_item *ti;
  proto_tree *t;
  uint64_t v = tvb_get_ntoh64(tvb, offset);
  uint32_t utco = (uint32_t)(v >> 50);
  uint64_t seconds = (v >> 10) & UINT64_C(0xffffffffff);
  uint32_t ms = (uint32_t)(v & 0x3ff);
  nstime_t ts;

  /* TS 102 820: seconds count DRM time, which is UTC + UTCO. */
  ts.secs = (time_t)(DRM_EPOCH_UNIX + (int64_t)seconds - (int64_t)utco);
  ts.nsecs = (ms < 1000) ? (int)(ms * 1000000) : 0;

  ti = proto_tree_add_time(tree, hf_di_tist_utc, tvb, offset, 8, &ts);
  t = proto_item_add_subtree(ti, ett_di_tist);
  proto_tree_add_bits_item(t, hf_di_utco, tvb, offset * 8, 14, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(t, hf_di_tist_s, tvb, offset * 8 + 14, 40, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(t, hf_di_tist_ms, tvb, offset * 8 + 54, 10, ENC_BIG_ENDIAN);
  ts.secs = (time_t)seconds;
  ti = proto_tree_add_time(t, hf_di_tist, tvb, offset, 8, &ts);
  proto_item_set_generated(ti);
}

/* One tag item. item_tvb holds exactly the item's value, so a short item
 * throws here instead of reading the header of the next one. */
static void
dissect_di_item(tvbuff_t *tvb, tvbuff_t *item_tvb, unsigned offset, const char *tag,
    packet_info *pinfo, proto_tree *di_tree, proto_item *ti, drm_data_t *drm_data)
{
  unsigned bytes = tvb_reported_length(item_tvb);

  if (strcmp(tag, "*ptr") == 0) {
    if (bytes != 8) {
      proto_tree_add_expert_format(di_tree, pinfo, &ei_di_bad_length, item_tvb, 0, bytes,
          "*ptr is %u bytes long, expected 8", bytes);
      return;
    }
    drm_data->maj = tvb_get_ntohs(item_tvb, 4);
    drm_data->min = tvb_get_ntohs(item_tvb, 6);
    char *prot = (char *)tvb_get_string_enc(pinfo->pool, item_tvb, 0, 4, ENC_ASCII);
    proto_item_append_text(ti, " %s rev %u.%u", prot, drm_data->maj, drm_data->min);
    /* TS 102 349 clause 6.6: a new major revision may change existing tag
     * items, and older implementations should not rely on decoding it. */
    if (strcmp(prot, "RSCI") == 0 && drm_data->maj > RSCI_MAJOR_SUPPORTED)
      proto_tree_add_expert_format(di_tree, pinfo, &ei_di_new_revision, item_tvb, 4, 4,
          "RSCI revision %u.%u is newer than the newest one decoded here (%u.x); "
          "items may be shown wrongly", drm_data->maj, drm_data->min, RSCI_MAJOR_SUPPORTED);
    /* Revisions before 4.0 (TS 102 349 V1.x): revision 4.0 changed fac_,
     * rdmo, rpsd, rpir, cdmo and crec for robustness mode E and rafs and reas
     * for CELP and HVXC, and 5.0 changed rafs, reas and rama again. Before
     * 3.2 the rgps position rule was different (corrected in 3.2). */
    if (strcmp(prot, "RSCI") == 0 && drm_data->maj < 4)
      proto_tree_add_expert_format(di_tree, pinfo, &ei_di_rsci_old, item_tvb, 4, 4,
          "RSCI revision %u.%u is older than 4.0 and is decoded as %u.0 (TS 102 349 V4.2.1): "
          "rafs, reas, rama and mode E items may be shown wrongly%s",
          drm_data->maj, drm_data->min, RSCI_MAJOR_SUPPORTED,
          (drm_data->maj < 3 || (drm_data->maj == 3 && drm_data->min < 2))
            ? "; rgps uses the rule corrected in revision 3.2" : "");
    /* Revision 4.x (TS 102 349 V3.1.1) still has CELP and HVXC audio, with
     * 20 or 40 audio units per super frame in rafs; revision 5.0 reads a
     * count of 17 or more as "partly unknown" (xHE-AAC), as decoded here. */
    if (strcmp(prot, "RSCI") == 0 && drm_data->maj == 4)
      proto_tree_add_expert_format(di_tree, pinfo, &ei_di_rsci4, item_tvb, 4, 4,
          "RSCI revision %u.%u (TS 102 349 V3.1.1) is decoded as revision %u.0 (V4.2.1): "
          "rafs counts of 17 or more (CELP and HVXC audio) are shown as \"partly unknown\"",
          drm_data->maj, drm_data->min, RSCI_MAJOR_SUPPORTED);
  } else if (strcmp(tag, "robm") == 0) {
    if (bytes == 1) {
      drm_data->robm = tvb_get_uint8(item_tvb, 0);
      proto_tree_add_item(di_tree, hf_di_robm, item_tvb, 0, 1, ENC_BIG_ENDIAN);
    } else if (bytes == 0) {
      proto_tree_add_protocol_format(di_tree, proto_drm_di, item_tvb, 0, 0,
          "robm (not synced)");
    } else {
      proto_tree_add_expert_format(di_tree, pinfo, &ei_di_bad_length, item_tvb, 0, bytes,
          "robm is %u bytes long, expected 1", bytes);
    }
  } else if (strcmp(tag, "tist") == 0) {
    if (bytes == 8)
      dissect_tist(item_tvb, 0, di_tree);
    else
      proto_tree_add_expert_format(di_tree, pinfo, &ei_di_bad_length, item_tvb, 0, bytes,
          "tist is %u bytes long, expected 8", bytes);
  } else if (strcmp(tag, "dlfc") == 0) {
    if (bytes == 4)
      proto_tree_add_item(di_tree, hf_di_dlfc, item_tvb, 0, 4, ENC_BIG_ENDIAN);
    else
      proto_tree_add_expert_format(di_tree, pinfo, &ei_di_bad_length, item_tvb, 0, bytes,
          "dlfc is %u bytes long, expected 4", bytes);
  } else if (strcmp(tag, "info") == 0) {
    proto_tree_add_item(di_tree, hf_di_info, item_tvb, 0, bytes, ENC_UTF_8);
  } else {
    /* An empty item makes its dissector return 0 even when it has
     * added an "(not synced)" entry, so only label unknown tags. */
    if (!dissector_try_string_with_data(di_dissector_table, tag, item_tvb,
            pinfo, di_tree, true, NULL) &&
        dissector_get_string_handle(di_dissector_table, tag) == NULL) {
      proto_tree_add_protocol_format(di_tree, proto_drm_di, tvb, offset, bytes,
          "%s", tag);
    }
  }
}

/* Find the protocol (*ptr) and the frame count (dlfc) before the items are
 * dissected: tag items may come in any order (TS 102 349 clause 6.3). */
static void
scan_di_packet(tvbuff_t *tvb, di_packet_info_t *info)
{
  unsigned offset = 0;
  unsigned len = tvb_captured_length(tvb);

  memset(info, 0, sizeof(*info));
  while (len - offset >= 8) {
    uint32_t bits = tvb_get_ntohl(tvb, offset + 4);
    uint32_t bytes = bits / 8 + ((bits % 8) ? 1 : 0);
    if (bytes > len - offset - 8)
      break;
    if (tvb_memeql(tvb, offset, (const uint8_t *)"*ptr", 4) == 0 && bytes >= 4)
      info->is_rsci = tvb_memeql(tvb, offset + 8, (const uint8_t *)"RSCI", 4) == 0;
    else if (tvb_memeql(tvb, offset, (const uint8_t *)"dlfc", 4) == 0 && bytes == 4) {
      info->has_dlfc = true;
      info->dlfc = tvb_get_ntohl(tvb, offset + 8);
    }
    offset += 8 + bytes;
  }
}

static int
dissect_di(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  proto_tree *di_tree;
  unsigned offset = 0;
  unsigned len = tvb_captured_length(tvb);
  proto_item *ti;
  drm_data_t *drm_data;
  drm_conv_t *conv;
  di_packet_info_t info;

  scan_di_packet(tvb, &info);
  setup_drm_state(pinfo, &info);
  drm_data = get_drm_data(pinfo);

  /* Clear out stuff in the info column */
  col_clear(pinfo->cinfo, COL_INFO);
  col_set_str(pinfo->cinfo, COL_PROTOCOL, "DRM-DI");

  ti = proto_tree_add_item(tree, proto_drm_di, tvb, 0, -1, ENC_NA);
  di_tree = proto_item_add_subtree(ti, ett_di);

  while (offset < len) {
    char *tag;
    uint32_t bits, bytes;

    if (len - offset < 8) {
      proto_tree_add_expert_format(di_tree, pinfo, &ei_di_bad_length, tvb, offset,
          len - offset, "Truncated tag item header");
      break;
    }
    tag = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, 4, ENC_ASCII);
    bits = tvb_get_ntohl(tvb, offset + 4);
    bytes = bits / 8 + ((bits % 8) ? 1 : 0);
    offset += 8;
    if (bytes > len - offset)
      proto_tree_add_expert_format(di_tree, pinfo, &ei_di_bad_length, tvb, offset - 8,
          len - offset + 8, "%s claims %u bytes, but only %u are left in the tag packet",
          tag, bytes, len - offset);
    /* Every tag item has its own length, so a malformed one must not
     * stop the items after it (the MSC streams, typically) from being
     * dissected. The sub-tvb throws, inside the TRY, if the item runs
     * past the end of the packet. */
    TRY {
      tvbuff_t *item_tvb = tvb_new_subset_length(tvb, offset, bytes);
      dissect_di_item(tvb, item_tvb, offset, tag, pinfo, di_tree, ti, drm_data);
    }
    CATCH_NONFATAL_ERRORS {
      show_exception(tvb, pinfo, di_tree, EXCEPT_CODE, GET_MESSAGE);
    }
    ENDTRY;
    if (bytes > len - offset)
      break;
    offset += bytes;
  }

  /* First pass, RSCI: keep this frame's final state, for the MSC data that
   * comes out of the de-interleaver in a later frame. */
  conv = get_drm_conv(pinfo);
  if (conv != NULL && info.is_rsci && info.has_dlfc) {
    unsigned idx = info.dlfc % DRM_HIST_LEN;
    conv->hist[idx] = conv->live;
    conv->hist_dlfc[idx] = info.dlfc;
    conv->hist_valid[idx] = true;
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
  /* The in-tree TPL dissector throws at the first tag item that runs past
   * the end of the packet; catch that so DRM-DI, which copes with such
   * items one at a time, still runs. */
  if (tpl_handle != NULL) {
    TRY {
      call_dissector_with_data(tpl_handle, tvb, pinfo, tree, data);
    }
    CATCH_NONFATAL_ERRORS {
      show_exception(tvb, pinfo, tree, EXCEPT_CODE, GET_MESSAGE);
    }
    ENDTRY;
  }

  /* call_dissector_only(): when DRM-DI is disabled, add nothing. */
  if (tpl_is_drm(tvb))
    call_dissector_only(di_handle, tvb, pinfo, tree, data);

  return tvb_captured_length(tvb);
}

void
proto_reg_handoff_drm_di(void)
{
  int proto_tpl;

  /* Plugin hand-offs run after the built-in ones, so this replaces the
   * in-tree 'T' -> "dcp-tpl" entry. Use dissector_add_uint(), not
   * dissector_change_uint(): the latter is the Decode As API and is undone
   * when Wireshark resets Decode As entries while loading preferences.
   *
   * The replacement handle belongs to DCP-TPL, not to DRM-DI, so that
   * disabling DRM-DI still leaves the generic TAG packet decode (DAB EDI
   * and other DCP users included) in place. */
  tpl_handle = find_dissector("dcp-tpl");
  proto_tpl = proto_get_id_by_filter_name("dcp-tpl");
  tpl_drm_handle = create_dissector_handle(dissect_tpl_drm,
      proto_tpl >= 0 ? proto_tpl : proto_drm_di);
  dissector_add_uint("dcp-af.pt", 'T', tpl_drm_handle);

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
    {&hf_di_robm,
     {"Robustness", "drm-di.robm",
      FT_UINT8, BASE_DEC, VALS(robm_vals), 0,
      "Robustness Mode", HFILL}
     },
    {&hf_di_utco,
     {"Leap seconds (UTCO)", "drm-di.utco",
      FT_UINT16, BASE_DEC, NULL, 0,
      "Offset between DRM time and UTC, in seconds", HFILL}
     },
    {&hf_di_tist_utc,
     {"Timestamp", "drm-di.tist.utc",
      FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL, 0,
      "DRM timestamp converted to UTC", HFILL}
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
      FT_UINT16, BASE_DEC, NULL, 0,
      "milliseconds", HFILL}
     },
    {&hf_di_dlfc,
     {"Frame Number", "drm-di.dlfc",
      FT_UINT32, BASE_DEC, NULL, 0,
      "logical frame number", HFILL}
     },
    {&hf_di_info,
     {"Info", "drm-di.info",
      FT_STRING, BASE_NONE, NULL, 0,
      "Free-form information text", HFILL}
     }
  };

  static ei_register_info ei[] = {
    { &ei_di_bad_length,
      { "drm-di.bad_length", PI_MALFORMED, PI_ERROR,
        "Tag item has the wrong length", EXPFILL }},
    { &ei_di_new_revision,
      { "drm-di.new_revision", PI_PROTOCOL, PI_WARN,
        "Protocol revision newer than this dissector supports", EXPFILL }},
    { &ei_di_rsci4,
      { "drm-di.rsci4", PI_PROTOCOL, PI_WARN,
        "RSCI revision 4.x decoded as revision 5.0", EXPFILL }},
    { &ei_di_rsci_old,
      { "drm-di.rsci_old", PI_PROTOCOL, PI_WARN,
        "RSCI revision older than 4.0 decoded as revision 5.0", EXPFILL }}
  };

  /* Setup protocol subtree array */
  static int *ett[] = {
    &ett_di,
    &ett_di_tist
  };
  expert_module_t *expert_di;

  proto_drm_di = proto_register_protocol("DRM Distribution Interfaces, DI",
      "DRM-DI", "drm-di");

  proto_register_field_array(proto_drm_di, hf, array_length(hf));
  proto_register_subtree_array(ett, array_length(ett));
  expert_di = expert_register_protocol(proto_drm_di);
  expert_register_field_array(expert_di, ei, array_length(ei));

  di_handle = register_dissector("drm-di", dissect_di, proto_drm_di);

  /* subdissector code */
  di_dissector_table = register_dissector_table("drm-di.tag", "DI Tag Packet",
      proto_drm_di, FT_STRING, STRING_CASE_SENSITIVE);

  proto_register_drm_fac(proto_drm_di);
  proto_register_drm_sdc(proto_drm_di);
  proto_register_drm_msc(proto_drm_di);
  proto_register_drm_rsci(proto_drm_di);
  proto_register_drm_packet_mode();

  /* Named registration, so others can call the FAC dissector. */
  fac_handle = register_dissector("drm-fac", dissect_fac, proto_drm_fac);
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
